// What the official CLI keeps in data.json: the server, the account, and the
// last sync as the server sent it. The user key is stored encrypted with the
// session key, which only the caller has, in BW_SESSION.

use anyhow::Context as _;
use rand::RngCore as _;
use serde_json::{json, Value};

use super::{fail, prompt, BwError, BW_VERSION};

#[derive(serde::Serialize, serde::Deserialize, Default, Clone)]
#[serde(default)]
pub struct Urls {
    pub base: Option<String>,
    pub web_vault: Option<String>,
    pub api: Option<String>,
    pub identity: Option<String>,
}

impl Urls {
    fn part(&self, own: Option<&String>, path: &str, cloud: &str) -> String {
        own.cloned()
            .or_else(|| {
                self.base.as_ref().map(|base| format!("{base}{path}"))
            })
            .unwrap_or_else(|| cloud.to_string())
    }

    pub fn api(&self) -> String {
        self.part(self.api.as_ref(), "/api", "https://api.bitwarden.com")
    }

    pub fn identity(&self) -> String {
        self.part(
            self.identity.as_ref(),
            "/identity",
            "https://identity.bitwarden.com",
        )
    }

    pub fn web_vault(&self) -> String {
        self.part(self.web_vault.as_ref(), "", "https://vault.bitwarden.com")
    }

    pub fn send(&self) -> String {
        if self.base.is_none() && self.web_vault.is_none() {
            "https://send.bitwarden.com/#".to_string()
        } else {
            format!("{}/#/send/", self.web_vault())
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct Account {
    pub id: String,
    pub email: String,
    access_token: String,
    refresh_token: Option<String>,
    api_key: Option<(String, String)>,
    pub kdf: Value,
    key: String,
    session_key: Option<String>,
    pub last_sync: String,
    pub sync: Value,
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
#[serde(default)]
pub struct State {
    pub urls: Urls,
    device_id: String,
    pub account: Option<Account>,
}

pub struct Store {
    file: std::path::PathBuf,
    pub state: State,
    session: Option<String>,
    http: reqwest::blocking::Client,
}

impl Store {
    pub fn load(session: Option<String>) -> anyhow::Result<Self> {
        let file = rbw::dirs::bw_file();
        Ok(Self {
            state: read(&file)?,
            file,
            session,
            http: http_client()?,
        })
    }

    // runs f on what is on disk now, since two commands can run at once
    pub fn update(
        &mut self,
        f: impl FnOnce(&mut State),
    ) -> anyhow::Result<()> {
        let dir = self.file.parent().context("no data directory")?;
        std::fs::create_dir_all(dir)?;
        let lock = std::fs::File::create(self.file.with_extension("lock"))?;
        rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockExclusive)?;
        self.state = read(&self.file)?;
        f(&mut self.state);
        rbw::db::write_atomic(&self.file, &serde_json::to_vec(&self.state)?)?;
        Ok(())
    }

    pub fn update_account(
        &mut self,
        f: impl FnOnce(&mut Account),
    ) -> anyhow::Result<()> {
        self.update(|state| {
            if let Some(account) = &mut state.account {
                f(account);
            }
        })
    }

    pub fn account(&self) -> anyhow::Result<&Account> {
        self.state
            .account
            .as_ref()
            .ok_or_else(|| fail("You are not logged in."))
    }

    pub fn session_user_key(&self) -> Option<rbw::locked::Keys> {
        let session = rbw::base64::decode(self.session.as_ref()?).ok()?;
        let session = keys(&session)?;
        let key = self.state.account.as_ref()?.session_key.as_ref()?;
        keys(&decrypt_bytes(key, &session).ok()?)
    }

    pub fn start_session(
        &mut self,
        user_key: &rbw::locked::Keys,
    ) -> anyhow::Result<String> {
        let mut session = [0; 64];
        rand::rng().fill_bytes(&mut session);
        let session_keys = keys(&session).context("invalid session key")?;
        let encrypted = encrypt_bytes(user_key.as_bytes(), &session_keys)?;
        self.update_account(|account| account.session_key = Some(encrypted))?;
        Ok(rbw::base64::encode(session))
    }

    pub fn lock(&mut self) -> anyhow::Result<()> {
        self.update_account(|account| account.session_key = None)
    }

    pub fn unlock(
        &self,
        password: &str,
    ) -> anyhow::Result<rbw::locked::Keys> {
        let account = self.account()?;
        // the sync has the current key derivation settings, the login those
        // of its day
        let current = &account.sync["userDecryption"]["masterPasswordUnlock"];
        let (salt, kdf, key) = if current["kdf"].is_object() {
            (
                current["salt"].as_str().unwrap_or(&account.email),
                kdf_from(&current["kdf"], "kdfType", "")?,
                current["masterKeyEncryptedUserKey"]
                    .as_str()
                    .unwrap_or(&account.key),
            )
        } else {
            (
                account.email.as_str(),
                kdf_from(&account.kdf, "kdf", "kdf")?,
                account.key.as_str(),
            )
        };
        let identity = kdf.identity(salt, password)?;
        let user_key = decrypt_bytes(key, &identity.keys).map_err(|_| {
            fail("Cryptography error, The decryption operation failed")
        })?;
        keys(&user_key).context("unsupported account key")
    }

    pub fn login(&mut self, login: &Login) -> anyhow::Result<()> {
        if self.state.device_id.is_empty() {
            let id = uuid::Uuid::new_v4().to_string();
            self.update(|state| state.device_id = id)?;
        }
        let (token, api_key) = match login {
            Login::ApiKey { id, secret } => (
                self.api_key_token(id, secret)?,
                Some((id.clone(), secret.clone())),
            ),
            Login::Sso {
                identifier,
                method,
                code,
            } => (
                self.sso_token(
                    identifier.as_deref(),
                    *method,
                    code.as_deref(),
                )?,
                None,
            ),
            Login::Password {
                email,
                password,
                method,
                code,
                interactive,
            } => (
                self.password_token(
                    email,
                    password,
                    *method,
                    code.as_deref(),
                    *interactive,
                )?,
                None,
            ),
        };
        let access_token = text(&token, "access_token")?;
        let (last_sync, sync) = self.fetch_vault(&access_token)?;
        let account = Account {
            id: text(&sync["profile"], "id")?,
            email: text(&sync["profile"], "email")?,
            access_token,
            refresh_token: token["refresh_token"]
                .as_str()
                .map(str::to_string),
            api_key,
            key: text(&token, "key")
                .or_else(|_| text(&token, "Key"))
                .or_else(|_| text(&sync["profile"], "key"))
                .map_err(|_| {
                    fail(
                        "Your account has no master password. Set one in the \
                         web vault, then log in again.",
                    )
                })?,
            kdf: lower_keys(&token),
            session_key: None,
            last_sync,
            sync,
        };
        self.update(|state| state.account = Some(account))
    }

    pub fn sync(&mut self) -> anyhow::Result<()> {
        self.request("GET", "/accounts/revision-date", None)?;
        let token = self.account()?.access_token.clone();
        let (last_sync, sync) = self.fetch_vault(&token)?;
        self.update_account(|account| {
            account.last_sync = last_sync;
            account.sync = sync;
        })
    }

    fn fetch_vault(&self, token: &str) -> anyhow::Result<(String, Value)> {
        let url =
            format!("{}/sync?excludeDomains=true", self.state.urls.api());
        let sync =
            parse(&self.fetch("GET", &url, Some(token), &Body::None)?)?;
        Ok((super::now(), sync))
    }

    // a request to the API as the logged in user
    pub fn request(
        &mut self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> anyhow::Result<Value> {
        let url = format!("{}{path}", self.state.urls.api());
        let body = body.map_or(Body::None, |b| Body::Json(b.clone()));
        parse(&self.fetch_as_user(method, &url, &body)?)
    }

    pub fn upload(
        &mut self,
        target: &Value,
        name: &str,
        file: Vec<u8>,
    ) -> anyhow::Result<()> {
        let url = text(target, "url")?;
        // FileUploadType: 0 is the server itself, 1 is Azure storage
        if target["fileUploadType"] == json!(1) {
            self.fetch("PUT", &url, None, &Body::Azure(file))?;
            return Ok(());
        }
        // a self-hosted server may leave out its own address
        let url = if url.starts_with('/') {
            format!("{}{url}", self.state.urls.api())
        } else {
            url
        };
        self.fetch_as_user(
            "POST",
            &url,
            &Body::File(name.to_string(), file),
        )?;
        Ok(())
    }

    pub fn download(&self, url: &str) -> anyhow::Result<Vec<u8>> {
        let res = self.fetch("GET", url, None, &Body::None);
        if let Some(status) = status(&res) {
            return Err(fail(&format!(
                "A {status} error occurred while downloading the attachment."
            )));
        }
        res
    }

    fn fetch_as_user(
        &mut self,
        method: &str,
        url: &str,
        body: &Body,
    ) -> anyhow::Result<Vec<u8>> {
        let token = self.account()?.access_token.clone();
        let res = self.fetch(method, url, Some(&token), body);
        if status(&res) != Some(401) {
            return res;
        }
        let token = self.refresh()?;
        self.fetch(method, url, Some(&token), body)
    }

    fn refresh(&mut self) -> anyhow::Result<String> {
        let account = self.account()?.clone();
        let token = match (&account.refresh_token, &account.api_key) {
            (Some(refresh_token), _) => self.token(&[
                ("grant_type", "refresh_token"),
                ("client_id", "cli"),
                ("refresh_token", refresh_token),
            ]),
            (None, Some((id, secret))) => self.api_key_token(id, secret),
            (None, None) => Err(fail("You are not logged in.")),
        };
        // the server no longer accepts this login
        if matches!(status(&token), Some(400 | 401)) {
            self.update(|state| state.account = None)?;
            return Err(fail("You are not logged in."));
        }
        let token = token?;
        let access_token = text(&token, "access_token")?;
        self.update_account(|account| {
            account.access_token.clone_from(&access_token);
            if let Some(new) = token["refresh_token"].as_str() {
                account.refresh_token = Some(new.to_string());
            }
        })?;
        Ok(access_token)
    }

    pub fn token(&self, fields: &[(&str, &str)]) -> anyhow::Result<Value> {
        let url = format!("{}/connect/token", self.state.urls.identity());
        self.token_at(&url, fields)
    }

    pub fn token_at(
        &self,
        url: &str,
        fields: &[(&str, &str)],
    ) -> anyhow::Result<Value> {
        let form = fields
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        parse(&self.fetch("POST", url, None, &Body::Form(form))?)
    }

    fn api_key_token(&self, id: &str, secret: &str) -> anyhow::Result<Value> {
        self.token(&[
            ("grant_type", "client_credentials"),
            ("scope", "api"),
            ("client_id", id),
            ("client_secret", secret),
            ("deviceType", device_type()),
            ("deviceIdentifier", &self.state.device_id),
            ("deviceName", "rbw"),
        ])
        .map_err(|e| match e.downcast_ref::<HttpError>() {
            Some(http) if http.body["error"] == json!("invalid_client") => {
                fail("client_id or client_secret is incorrect. Try again.")
            }
            _ => e,
        })
    }

    fn password_token(
        &self,
        email: &str,
        password: &str,
        method: Option<u8>,
        code: Option<&str>,
        interactive: bool,
    ) -> anyhow::Result<Value> {
        let email = email.trim().to_lowercase();
        let url = format!("{}/accounts/prelogin", self.state.urls.identity());
        let body = Body::Json(json!({ "email": email }));
        let prelogin = parse(&self.fetch("POST", &url, None, &body)?)?;
        let kdf = kdf_from(&prelogin, "kdf", "kdf")?;
        kdf.refuse_downgrade()?;
        let hash = kdf.identity(&email, password)?.master_password_hash;
        let hash = rbw::base64::encode(hash.hash());
        let base = [
            ("grant_type", "password"),
            ("scope", "api offline_access"),
            ("client_id", "cli"),
            ("username", email.as_str()),
            ("password", hash.as_str()),
        ];
        let email_request =
            json!({ "email": email, "masterPasswordHash": hash });
        self.two_step_token(&base, email_request, method, code, interactive)
    }

    fn sso_token(
        &self,
        identifier: Option<&str>,
        method: Option<u8>,
        code: Option<&str>,
    ) -> anyhow::Result<Value> {
        let client =
            rbw::api::Client::new("", "", &self.state.urls.web_vault(), None);
        let (sso_code, verifier, redirect) = tokio::runtime::Runtime::new()?
            .block_on(client.obtain_sso_code(identifier))
            .map_err(|_| fail("Something went wrong. Try again."))?;
        let base = [
            ("grant_type", "authorization_code"),
            ("scope", "api offline_access"),
            ("client_id", "cli"),
            ("code", sso_code.as_str()),
            ("code_verifier", verifier.as_str()),
            ("redirect_uri", redirect.as_str()),
        ];
        let email_request = json!({ "email": null });
        self.two_step_token(&base, email_request, method, code, true)
    }

    // a token, after the second step or the new device code if it needs one
    fn two_step_token(
        &self,
        base: &[(&str, &str)],
        email_request: Value,
        method: Option<u8>,
        code: Option<&str>,
        interactive: bool,
    ) -> anyhow::Result<Value> {
        let device = [
            ("deviceType", device_type()),
            ("deviceIdentifier", self.state.device_id.as_str()),
            ("deviceName", "rbw"),
        ];
        let base = [base, &device].concat();
        let with =
            |extra: &[(&str, &str)]| self.token(&[&base[..], extra].concat());

        let first = with(&[]);
        let Err(e) = first else { return first };
        let Some(error) = e.downcast_ref::<HttpError>().map(|e| &e.body)
        else {
            return Err(e);
        };
        if error["error"] == json!("device_error") {
            if !interactive {
                return Err(fail("Code is required."));
            }
            let otp = prompt(
                "New device verification required. Enter OTP sent to login \
                 email:",
                false,
            )?;
            return with(&[("newDeviceOtp", &otp)]);
        }
        let Some(providers) = error["TwoFactorProviders2"].as_object() else {
            return Err(e);
        };
        // authenticator app, email and YubiKey, as in the official CLI
        let supported: Vec<u8> = [0, 1, 3]
            .into_iter()
            .filter(|p| providers.contains_key(&p.to_string()))
            .collect();
        let provider = match (method, supported.as_slice()) {
            (_, []) => {
                return Err(fail("No providers available for this client."))
            }
            (Some(method), list) if list.contains(&method) => method,
            (_, [only]) => *only,
            _ if !interactive => {
                return Err(fail("Login failed. No provider selected."))
            }
            (_, list) => {
                let answer = prompt(
                    "Two-step login method (0 authenticator app, 1 email, \
                     3 YubiKey):",
                    false,
                )?;
                answer
                    .trim()
                    .parse()
                    .ok()
                    .filter(|p| list.contains(p))
                    .ok_or_else(|| fail("Login failed."))?
            }
        };
        let code = if let Some(code) = code {
            code.to_string()
        } else {
            if provider == 1 {
                let url = format!(
                    "{}/two-factor/send-email-login",
                    self.state.urls.api()
                );
                let mut request = email_request;
                request["deviceIdentifier"] =
                    self.state.device_id.clone().into();
                let session = &error["SsoEmail2faSessionToken"];
                if session.is_string() {
                    request["ssoEmail2FaSessionToken"] = session.clone();
                }
                let body = Body::Json(request);
                self.fetch("POST", &url, None, &body)?;
            }
            if !interactive {
                return Err(fail("Code is required."));
            }
            prompt("Two-step login code:", false)?
        };
        with(&[
            ("twoFactorToken", code.trim()),
            ("twoFactorProvider", &provider.to_string()),
            ("twoFactorRemember", "0"),
        ])
    }

    pub fn fetch(
        &self,
        method: &str,
        url: &str,
        token: Option<&str>,
        body: &Body,
    ) -> anyhow::Result<Vec<u8>> {
        // the official CLI has the same check and the same way around it
        if !url.starts_with("https://")
            && std::env::var("BWCLI_ENV").as_deref() != Ok("development")
        {
            return Err(fail(
                "Error: Insecure URL not allowed. All URLs must use HTTPS.",
            ));
        }
        let mut req = self.http.request(method.parse()?, url);
        if let Some(token) = token {
            req = req.bearer_auth(token);
        }
        req = match body {
            Body::None => req,
            Body::Json(json) => req.json(json),
            Body::Form(fields) => req.form(fields),
            Body::Azure(file) => {
                req.header("x-ms-blob-type", "BlockBlob").body(file.clone())
            }
            Body::File(name, file) => {
                let boundary = uuid::Uuid::new_v4().simple().to_string();
                let mut form = format!(
                    "--{boundary}\r\nContent-Disposition: form-data; \
                     name=\"data\"; filename=\"{name}\"\r\nContent-Type: \
                     application/octet-stream\r\n\r\n"
                )
                .into_bytes();
                form.extend(file);
                form.extend(format!("\r\n--{boundary}--\r\n").bytes());
                req.header(
                    "Content-Type",
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(form)
            }
        };
        let res = req.send().map_err(|e| {
            fail(&format!("FetchError: request to {url} failed, reason: {e}"))
        })?;
        let status = res.status();
        let bytes = res.bytes()?.to_vec();
        if status.is_success() {
            return Ok(bytes);
        }
        Err(HttpError {
            status: status.as_u16(),
            body: serde_json::from_slice(&bytes).unwrap_or_default(),
        }
        .into())
    }
}

pub enum Login {
    Sso {
        identifier: Option<String>,
        method: Option<u8>,
        code: Option<String>,
    },
    ApiKey {
        id: String,
        secret: String,
    },
    Password {
        email: String,
        password: String,
        method: Option<u8>,
        code: Option<String>,
        interactive: bool,
    },
}

pub enum Body {
    None,
    Json(Value),
    Form(Vec<(String, String)>),
    File(String, Vec<u8>),
    Azure(Vec<u8>),
}

#[derive(Debug)]
pub struct HttpError {
    pub status: u16,
    pub body: Value,
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let body = &self.body;
        let first_validation = ["validationErrors", "ValidationErrors"]
            .iter()
            .filter_map(|key| body[key].as_object())
            .flat_map(serde_json::Map::values)
            .find_map(|errors| errors[0].as_str())
            .filter(|message| !message.is_empty());
        let message = first_validation
            .or_else(|| body["ErrorModel"]["Message"].as_str())
            .or_else(|| body["errorModel"]["message"].as_str())
            .or_else(|| body["message"].as_str())
            .or_else(|| body["error_description"].as_str())
            .filter(|message| !message.is_empty());
        match message {
            Some(message) => f.write_str(message),
            None => write!(f, "The server answered with {}.", self.status),
        }
    }
}

impl std::error::Error for HttpError {}

pub fn status<T>(res: &anyhow::Result<T>) -> Option<u16> {
    let e = res.as_ref().err()?.downcast_ref::<HttpError>()?;
    Some(e.status)
}

fn http_client() -> anyhow::Result<reqwest::blocking::Client> {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert("Bitwarden-Client-Name", "cli".parse()?);
    headers.insert("Bitwarden-Client-Version", BW_VERSION.parse()?);
    headers.insert("Device-Type", device_type().parse()?);
    let mut client = reqwest::blocking::Client::builder()
        .user_agent(concat!("rbw/", env!("CARGO_PKG_VERSION")))
        .timeout(None)
        .connect_timeout(std::time::Duration::from_secs(30))
        .default_headers(headers);
    // how Node programs, and so scripts that call bw, trust a private CA
    if let Some(file) = std::env::var_os("NODE_EXTRA_CA_CERTS") {
        let pem = std::fs::read(&file).with_context(|| {
            format!("failed to read {}", file.to_string_lossy())
        })?;
        for cert in reqwest::Certificate::from_pem_bundle(&pem)? {
            client = client.add_root_certificate(cert);
        }
    }
    Ok(client.build()?)
}

fn read(file: &std::path::Path) -> anyhow::Result<State> {
    match std::fs::read(file) {
        Ok(json) => serde_json::from_slice(&json)
            .with_context(|| format!("failed to parse {}", file.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Ok(official_settings(&file.with_file_name("data.json")))
        }
        Err(e) => Err(e)
            .with_context(|| format!("failed to read {}", file.display())),
    }
}

// a program that switches from the official CLI to this one has already set
// the server there, and does not set it again
fn official_settings(file: &std::path::Path) -> State {
    let data: Value = std::fs::read(file)
        .ok()
        .and_then(|json| serde_json::from_slice(&json).ok())
        .unwrap_or_default();
    let url = |name: &str| {
        data["global_environment_environment"]["urls"][name]
            .as_str()
            .map(str::to_string)
    };
    State {
        urls: Urls {
            base: url("base"),
            web_vault: url("webVault"),
            api: url("api"),
            identity: url("identity"),
        },
        device_id: data["global_applicationId_appId"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        account: None,
    }
}

// https://github.com/bitwarden/server/blob/main/src/Core/Enums/DeviceType.cs
const fn device_type() -> &'static str {
    if cfg!(target_os = "macos") {
        "24"
    } else {
        "25"
    }
}

pub struct Kdf {
    pub ty: rbw::api::KdfType,
    pub iterations: u32,
    pub memory: Option<u32>,
    pub parallelism: Option<u32>,
}

impl Kdf {
    // A hostile server could ask for so few rounds that the hash it gets
    // reveals the master password. The limits are those of the official CLI.
    fn refuse_downgrade(&self) -> anyhow::Result<()> {
        let limits = match self.ty {
            rbw::api::KdfType::Pbkdf2 => {
                vec![("PBKDF2 iterations", Some(self.iterations), 5000)]
            }
            rbw::api::KdfType::Argon2id => vec![
                ("Argon2 iterations", Some(self.iterations), 2),
                ("Argon2 memory", self.memory, 16),
                ("Argon2 parallelism", self.parallelism, 1),
            ],
        };
        for (name, value, min) in limits {
            let value = value.unwrap_or_default();
            if value < min {
                return Err(fail(&format!(
                    "{name} must be at least {min}, but was {value}; \
                     possible pre-login downgrade attack detected."
                )));
            }
        }
        Ok(())
    }

    fn identity(
        &self,
        salt: &str,
        password: &str,
    ) -> anyhow::Result<rbw::identity::Identity> {
        Ok(rbw::identity::Identity::new(
            salt,
            &locked(password),
            self.ty,
            self.iterations,
            self.memory,
            self.parallelism,
        )?)
    }

    // the key of an export, whose salt is not an email address
    pub fn export_key(
        &self,
        salt: &str,
        password: &str,
    ) -> anyhow::Result<rbw::locked::Keys> {
        Ok(rbw::identity::Identity::with_salt(
            salt,
            &locked(password),
            self.ty,
            self.iterations,
            self.memory,
            self.parallelism,
        )?
        .keys)
    }

    // whoever made an export chose these, so they must not take all memory
    pub fn is_within_limits(&self) -> bool {
        match self.ty {
            rbw::api::KdfType::Pbkdf2 => {
                (5000..=2_000_000).contains(&self.iterations)
            }
            rbw::api::KdfType::Argon2id => {
                (2..=10).contains(&self.iterations)
                    && self.memory.is_some_and(|m| (16..=1024).contains(&m))
                    && self.parallelism.is_some_and(|p| (1..=16).contains(&p))
            }
        }
    }
}

fn locked(password: &str) -> rbw::locked::Password {
    let mut locked = rbw::locked::Vec::new();
    locked.extend(password.bytes());
    rbw::locked::Password::new(locked)
}

// the server spells these kdfIterations or iterations, depending on the place
pub fn kdf_from(json: &Value, ty: &str, prefix: &str) -> anyhow::Result<Kdf> {
    let number = |name: &str| {
        let key = if prefix.is_empty() {
            name.to_lowercase()
        } else {
            format!("{prefix}{name}")
        };
        json[key].as_u64().and_then(|n| u32::try_from(n).ok())
    };
    Ok(Kdf {
        ty: serde_json::from_value(json[ty].clone())
            .context("the server sent no key derivation settings")?,
        iterations: number("Iterations")
            .context("the server sent no key derivation settings")?,
        memory: number("Memory"),
        parallelism: number("Parallelism"),
    })
}

fn lower_keys(token: &Value) -> Value {
    ["Kdf", "KdfIterations", "KdfMemory", "KdfParallelism"]
        .iter()
        .map(|key| {
            let lower = format!("k{}", &key[1..]);
            let value = if token[key].is_null() {
                &token[&lower]
            } else {
                &token[key]
            };
            (lower, value.clone())
        })
        .collect::<serde_json::Map<_, _>>()
        .into()
}

pub fn parse(bytes: &[u8]) -> anyhow::Result<Value> {
    if bytes.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_slice(bytes)
        .context("the server did not answer with JSON")
}

pub fn text(json: &Value, key: &str) -> anyhow::Result<String> {
    json[key].as_str().map(str::to_string).ok_or_else(|| {
        BwError::new(format!("the server sent no {key}")).into()
    })
}

pub fn keys(bytes: &[u8]) -> Option<rbw::locked::Keys> {
    if bytes.len() != 64 {
        return None;
    }
    let mut locked = rbw::locked::Vec::new();
    locked.extend(bytes.iter().copied());
    Some(rbw::locked::Keys::new(locked))
}

pub fn encrypt_bytes(
    plain: &[u8],
    keys: &rbw::locked::Keys,
) -> anyhow::Result<String> {
    Ok(
        rbw::cipherstring::CipherString::encrypt_symmetric(keys, plain)?
            .to_string(),
    )
}

pub fn decrypt_bytes(
    encrypted: &str,
    keys: &rbw::locked::Keys,
) -> anyhow::Result<Vec<u8>> {
    let encrypted = rbw::cipherstring::CipherString::new(encrypted)?;
    // without a MAC the server could change the text unnoticed
    anyhow::ensure!(
        !matches!(
            encrypted,
            rbw::cipherstring::CipherString::Symmetric { mac: None, .. }
        ),
        "the text has no MAC"
    );
    Ok(encrypted.decrypt_symmetric(keys, None)?)
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn urls_follow_the_base() {
        let cloud = Urls::default();
        assert_eq!(cloud.api(), "https://api.bitwarden.com");
        assert_eq!(cloud.send(), "https://send.bitwarden.com/#");
        let own = Urls {
            base: Some("https://v.example".to_string()),
            identity: Some("https://id.example".to_string()),
            ..Urls::default()
        };
        assert_eq!(own.api(), "https://v.example/api");
        assert_eq!(own.identity(), "https://id.example");
        assert_eq!(own.send(), "https://v.example/#/send/");
    }

    #[test]
    fn takes_the_server_from_the_official_cli() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("data.json"),
            r#"{"global_applicationId_appId": "device",
                "global_environment_environment":
                    {"urls": {"base": "https://v.example", "api": null}}}"#,
        )
        .unwrap();
        let state = read(&dir.path().join("rbw-bw.json")).unwrap();
        assert_eq!(state.urls.api(), "https://v.example/api");
        assert_eq!(state.device_id, "device");
        assert!(state.account.is_none());
    }

    #[test]
    fn refuses_a_weak_key_derivation() {
        let check =
            |json| kdf_from(&json, "kdf", "kdf").unwrap().refuse_downgrade();
        assert!(check(json!({"kdf": 0, "kdfIterations": 5000})).is_ok());
        assert!(check(json!({"kdf": 0, "kdfIterations": 4999})).is_err());
        let argon = |memory| {
            json!({"kdf": 1, "kdfIterations": 3, "kdfMemory": memory,
                   "kdfParallelism": 4})
        };
        assert!(check(argon(64)).is_ok());
        assert!(check(argon(15)).is_err());
    }

    #[test]
    fn refuses_text_without_a_mac() {
        let key = keys(&[7; 64]).unwrap();
        let encrypted = encrypt_bytes(b"secret", &key).unwrap();
        assert_eq!(decrypt_bytes(&encrypted, &key).unwrap(), b"secret");
        let (without_mac, _) = encrypted.rsplit_once('|').unwrap();
        assert!(decrypt_bytes(without_mac, &key).is_err());
    }

    #[test]
    fn shows_the_servers_message() {
        let error = |body| HttpError { status: 400, body }.to_string();
        assert_eq!(
            error(
                json!({"ErrorModel": {"Message": "Incorrect client_secret"}})
            ),
            "Incorrect client_secret"
        );
        assert_eq!(
            error(json!({"validationErrors": {"Name": ["Too long."]}})),
            "Too long."
        );
        assert_eq!(error(Value::Null), "The server answered with 400.");
    }
}
