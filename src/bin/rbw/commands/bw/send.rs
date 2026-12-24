use anyhow::Context as _;
use serde_json::{json, Map, Value};

use super::args::Line;
use super::store::{
    decrypt_bytes, encrypt_bytes, keys, parse, status, text, Body, HttpError,
    Store,
};
use super::vault::{
    array, decrypt, decrypt_file, encrypt_file, is_guid, Vault,
};
use super::{
    fail, iso, not_found, prompt, read_file, save_file, several_found,
    Response,
};

const TEXT: u64 = 0;
const FILE: u64 = 1;

const EMAIL: u64 = 0;
const PASSWORD: u64 = 1;
const NO_AUTH: u64 = 2;

const DAY: f64 = 86400.0;

pub fn template(name: &str) -> anyhow::Result<Value> {
    let (ty, text, file) = match name {
        "send.text" | "text" => (
            TEXT,
            json!({ "text": "Text contained in the send.", "hidden": false }),
            Value::Null,
        ),
        "send.file" | "file" => (
            FILE,
            Value::Null,
            json!({ "fileName": "file attachment location" }),
        ),
        _ => return Err(fail("Unknown template object.")),
    };
    Ok(new_send("Send name", ty, &text, &file, 7.0))
}

fn new_send(
    name: &str,
    ty: u64,
    text: &Value,
    file: &Value,
    days: f64,
) -> Value {
    json!({
        "object": "send",
        "name": name,
        "notes": "Some notes about this send.",
        "type": ty,
        "text": text,
        "file": file,
        "maxAccessCount": null,
        "deletionDate": in_days(days),
        "expirationDate": null,
        "password": null,
        "emails": null,
        "disabled": false,
        "hideEmail": false,
    })
}

fn in_days(days: f64) -> Option<String> {
    let delay = std::time::Duration::try_from_secs_f64(days * DAY).ok()?;
    let date = std::time::SystemTime::now().checked_add(delay)?;
    Some(humantime::format_rfc3339_millis(date).to_string())
}

// the request that `bw send <data>` stands for
pub fn quick(line: &Line, data: &str) -> anyhow::Result<Value> {
    let days = line.value("deleteInDays").unwrap_or("7");
    let days = days.trim().parse().unwrap_or(f64::NAN);
    let mut send = if line.flag("file") {
        let path = std::path::absolute(data)?;
        if !path.exists() {
            return Err(fail("data path does not exist"));
        }
        let name = file_name(&path)?;
        let file = json!({ "fileName": path.to_string_lossy() });
        new_send(&name, FILE, &Value::Null, &file, days)
    } else {
        let name = uuid::Uuid::new_v4().to_string();
        let text = json!({ "text": data, "hidden": line.flag("hidden") });
        new_send(&name, TEXT, &text, &Value::Null, days)
    };
    if let Some(name) = line.value("name") {
        send["name"] = name.into();
    }
    send["notes"] = line.value("notes").into();
    Ok(send)
}

fn file_name(path: &std::path::Path) -> anyhow::Result<String> {
    Ok(path
        .file_name()
        .context("the path has no file name")?
        .to_string_lossy()
        .into_owned())
}

pub fn list(vault: &Vault) -> anyhow::Result<Vec<Value>> {
    let sends = &vault.store.account()?.sync["sends"];
    let mut shown = array(sends)
        .iter()
        .map(|send| show(vault, send))
        .collect::<anyhow::Result<Vec<_>>>()?;
    shown.sort_by_cached_key(|send| {
        send["name"].as_str().unwrap_or_default().to_lowercase()
    });
    Ok(shown)
}

pub fn find(vault: &Vault, term: &str) -> anyhow::Result<Value> {
    if is_guid(term) {
        return show(vault, stored(vault, term)?);
    }
    let term = term.trim().to_lowercase();
    if term.is_empty() {
        return Err(not_found());
    }
    let has = |value: &Value| {
        value
            .as_str()
            .is_some_and(|s| s.to_lowercase().contains(&term))
    };
    let starts = |value: &Value| {
        term.len() >= 8
            && value
                .as_str()
                .is_some_and(|s| s.to_lowercase().starts_with(&term))
    };
    let mut found: Vec<Value> = list(vault)?
        .into_iter()
        .filter(|send| {
            has(&send["name"])
                || has(&send["notes"])
                || has(&send["text"]["text"])
                || has(&send["file"]["fileName"])
                || starts(&send["id"])
                || starts(&send["accessId"])
        })
        .collect();
    match found.len() {
        0 => Err(not_found()),
        1 => Ok(found.remove(0)),
        _ => Err(several_found(
            found.iter().map(|send| send["id"].clone()).collect(),
        )),
    }
}

fn stored<'a>(vault: &'a Vault, id: &str) -> anyhow::Result<&'a Value> {
    array(&vault.store.account()?.sync["sends"])
        .iter()
        .find(|send| send["id"] == *id)
        .ok_or_else(not_found)
}

pub fn create(
    vault: &mut Vault,
    line: &Line,
    request: &Value,
) -> anyhow::Result<Value> {
    if date(&request["deletionDate"])
        .is_none_or(|date| date <= std::time::SystemTime::now())
    {
        return Err(fail(
            "Must specify a valid deletion date after the current time",
        ));
    }
    let expiration = &request["expirationDate"];
    if !expiration.is_null() && date(expiration).is_none() {
        return Err(fail("Unable to parse expirationDate: Invalid Date"));
    }
    let mut request = request.clone();
    if request["maxAccessCount"].is_null() {
        let max = line.value("maxAccessCount").map(super::parse_int);
        request["maxAccessCount"] = max.flatten().into();
    }
    fill_auth(line, &mut request)?;

    let (path, file) =
        match request["type"].as_u64() {
            Some(FILE) => {
                if !vault.has_premium()? {
                    return Err(fail(
                        "Premium status is required to use this feature.",
                    ));
                }
                // --file is a flag of send, but takes a path in send create
                let path = request["file"]["fileName"]
                    .as_str()
                    .or_else(|| line.value("file").filter(|f| !f.is_empty()))
                    .ok_or_else(|| {
                        fail(
                        "Must specify a file to Send either with the --file \
                         option or in the request JSON.",
                    )
                    })?;
                let path = std::path::PathBuf::from(path);
                let name = file_name(&path)?;
                let file = read_file(&path)?;
                request["file"] = json!({ "fileName": name });
                ("/sends/file/v2", Some(file))
            }
            Some(TEXT) => {
                let text = request["text"]["text"]
                    .as_str()
                    .or_else(|| line.value("text"))
                    .ok_or_else(|| {
                        fail(
                        "Must specify text content to Send either with the \
                         --text option or in the request JSON.",
                    )
                    })?;
                let hidden = request["text"]["hidden"]
                    .as_bool()
                    .unwrap_or_else(|| line.flag("hidden"));
                request["text"] = json!({ "text": text, "hidden": hidden });
                ("/sends", None)
            }
            Some(2) => {
                return Err(fail(
                    "Item type Send functionality not yet available",
                ))
            }
            _ => return Err(fail(
                "Unknown Send type undefined. Valid types are: file, text",
            )),
        };

    let mut key = [0; 16];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut key);
    let mut body = encrypt(vault, &request, &key)?;
    let Some(file) = file else {
        let saved = vault.store.request("POST", path, Some(&body))?;
        return remember(vault, &saved);
    };
    let file = encrypt_file(&file, &derive(&key)?)?;
    body["fileLength"] = file.len().into();
    let name = text(&body["file"], "fileName")?;
    let target = vault.store.request("POST", path, Some(&body))?;
    let saved = target["sendResponse"].clone();
    if let Err(e) = vault.store.upload(&target, &name, file) {
        // the upload error is the one to show
        let _ = vault.store.request(
            "DELETE",
            &format!("/sends/{}", text(&saved, "id")?),
            None,
        );
        return Err(e);
    }
    remember(vault, &saved)
}

pub fn edit(
    vault: &mut Vault,
    line: &Line,
    request: &Value,
) -> anyhow::Result<Value> {
    let mut request = request.clone();
    let id = line
        .value("itemid")
        .or_else(|| request["id"].as_str())
        .filter(|id| !id.is_empty())
        .ok_or_else(|| fail("`itemid` was not provided."))?
        .to_lowercase();
    // on an edit the options win over the request
    if let Some(password) = line.value("password") {
        request["password"] = password.into();
    }
    if line.flag("emails") {
        request["emails"] = Value::Null;
    }
    fill_auth(line, &mut request)?;
    let send = stored(vault, &id)?;
    if send["type"] != request["type"] {
        return Err(fail("Cannot change a Send's type"));
    }
    if send["type"] == json!(FILE) && !vault.has_premium()? {
        return Err(fail("Premium status is required to use this feature."));
    }
    let key = decrypt_bytes(&text(send, "key")?, &vault.user_key)?;
    let body = encrypt(vault, &request, &key)?;
    let saved =
        vault
            .store
            .request("PUT", &format!("/sends/{id}"), Some(&body))?;
    remember(vault, &saved)
}

pub fn remove_password(vault: &mut Vault, id: &str) -> anyhow::Result<Value> {
    stored(vault, id)?;
    let path = format!("/sends/{id}/remove-password");
    let saved = vault.store.request("PUT", &path, None)?;
    remember(vault, &saved)
}

pub fn delete(vault: &mut Vault, id: &str) -> anyhow::Result<()> {
    stored(vault, id)?;
    vault
        .store
        .request("DELETE", &format!("/sends/{id}"), None)?;
    vault.forget("sends", id)
}

fn remember(vault: &mut Vault, saved: &Value) -> anyhow::Result<Value> {
    vault.remember("sends", saved)?;
    show(vault, saved)
}

fn fill_auth(line: &Line, request: &mut Value) -> anyhow::Result<()> {
    if request["password"].is_null() {
        request["password"] = line.value("password").into();
    }
    if request["emails"].is_null() {
        request["emails"] =
            line.value("emails").map(emails).transpose()?.into();
    }
    let has_password = request["password"]
        .as_str()
        .is_some_and(|password| !password.trim().is_empty());
    let has_emails = !array(&request["emails"]).is_empty();
    request["authType"] = match (has_emails, has_password) {
        (true, true) => {
            return Err(fail(
                "--password and --emails are mutually exclusive.",
            ))
        }
        (true, false) => EMAIL,
        (false, true) => PASSWORD,
        (false, false) => NO_AUTH,
    }
    .into();
    if !has_password {
        request["password"] = Value::Null;
    }
    Ok(())
}

fn emails(input: &str) -> anyhow::Result<Vec<String>> {
    if input.starts_with('[') {
        return serde_json::from_str(input)
            .map_err(|_| fail("Invalid JSON format for email list"));
    }
    let list: Vec<String> = input
        .split([',', ' '])
        .filter(|email| !email.is_empty())
        .map(str::to_string)
        .collect();
    if let Some(email) = list.iter().find(|email| !email.contains('@')) {
        return Err(fail(&format!("Invalid email address: {email}")));
    }
    Ok(list)
}

fn encrypt(
    vault: &Vault,
    request: &Value,
    key: &[u8],
) -> anyhow::Result<Value> {
    let send_key = derive(key)?;
    let field = |value: &Value| -> anyhow::Result<Value> {
        match value.as_str() {
            Some(s) => Ok(encrypt_bytes(s.as_bytes(), &send_key)?.into()),
            None => Ok(Value::Null),
        }
    };
    let password =
        request["password"].as_str().map(|p| password_hash(p, key));
    let emails: Vec<&str> = array(&request["emails"])
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let utc = |value: &Value| {
        date(value).map(|d| humantime::format_rfc3339_millis(d).to_string())
    };
    let mut body = json!({
        "type": request["type"],
        "authType": request["authType"],
        "key": encrypt_bytes(key, &vault.user_key)?,
        "password": password,
        "maxAccessCount": request["maxAccessCount"],
        "expirationDate": utc(&request["expirationDate"]),
        "deletionDate": utc(&request["deletionDate"]),
        "disabled": request["disabled"] == true,
        "hideEmail": request["hideEmail"] == true,
        "emails": (!emails.is_empty()).then(|| emails.join(",")),
        "name": field(&json!(request["name"].as_str().unwrap_or_default()))?,
        "notes": field(&request["notes"])?,
    });
    if request["type"] == json!(TEXT) {
        body["text"] = json!({
            "text": field(&request["text"]["text"])?,
            "hidden": request["text"]["hidden"] == true,
        });
    } else {
        body["file"] = json!({
            "fileName": field(&request["file"]["fileName"])?,
        });
    }
    Ok(body)
}

fn show(vault: &Vault, send: &Value) -> anyhow::Result<Value> {
    let key = decrypt_bytes(&text(send, "key")?, &vault.user_key)?;
    let access_id = text(send, "accessId")?;
    let access_url = format!(
        "{}{access_id}/{}",
        vault.store.state.urls.send(),
        rbw::base64::encode_url_safe_no_pad(&key)
    );
    let emails: Vec<&str> = send["emails"]
        .as_str()
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|email| !email.is_empty())
        .collect();
    let mut shown = decrypt_content(send, &derive(&key)?)?;
    let content: Vec<(String, Value)> = ["name", "notes", "text", "file"]
        .iter()
        .filter_map(|key| shown.shift_remove_entry(*key))
        .collect();
    let (about, data): (Vec<_>, Vec<_>) = content
        .into_iter()
        .partition(|(key, _)| key == "name" || key == "notes");

    let mut send_json = Map::new();
    send_json.insert("object".into(), "send".into());
    send_json.insert("id".into(), send["id"].clone());
    send_json.insert("accessId".into(), access_id.into());
    send_json.insert("accessUrl".into(), access_url.into());
    send_json.extend(about);
    send_json.insert("key".into(), rbw::base64::encode(&key).into());
    send_json.insert("type".into(), send["type"].clone());
    if !send["maxAccessCount"].is_null() {
        send_json
            .insert("maxAccessCount".into(), send["maxAccessCount"].clone());
    }
    send_json.insert("accessCount".into(), send["accessCount"].clone());
    for key in ["revisionDate", "deletionDate", "expirationDate"] {
        send_json.insert(key.into(), iso(&send[key]));
    }
    send_json
        .insert("passwordSet".into(), (!send["password"].is_null()).into());
    send_json.insert("emails".into(), emails.into());
    send_json.insert("disabled".into(), send["disabled"].clone());
    send_json.insert("hideEmail".into(), send["hideEmail"].clone());
    send_json.insert("authType".into(), send["authType"].clone());
    send_json.extend(data);
    Ok(send_json.into())
}

fn decrypt_content(
    send: &Value,
    key: &rbw::locked::Keys,
) -> anyhow::Result<Map<String, Value>> {
    let mut shown = Map::new();
    for name in ["name", "notes"] {
        if let Some(encrypted) = send[name].as_str() {
            shown.insert(name.into(), decrypt(encrypted, key)?.into());
        }
    }
    if send["type"] == json!(TEXT) {
        let text = &send["text"];
        let plain = match text["text"].as_str() {
            Some(encrypted) => decrypt(encrypted, key)?.into(),
            None => Value::Null,
        };
        shown.insert(
            "text".into(),
            json!({ "text": plain, "hidden": text["hidden"] == true }),
        );
    } else {
        let file = &send["file"];
        shown.insert(
            "file".into(),
            json!({
                "id": file["id"],
                "size": file["size"],
                "sizeName": file["sizeName"],
                "fileName": decrypt(&text(file, "fileName")?, key)?,
            }),
        );
    }
    Ok(shown)
}

fn derive(key: &[u8]) -> anyhow::Result<rbw::locked::Keys> {
    let mut derived = [0; 64];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(b"bitwarden-send"), key)
        .expand(b"send", &mut derived)
        .ok()
        .context("failed to derive the Send's key")?;
    keys(&derived).context("failed to derive the Send's key")
}

fn password_hash(password: &str, key: &[u8]) -> String {
    let hash = pbkdf2::pbkdf2_hmac_array::<sha2::Sha256, 32>(
        password.as_bytes(),
        key,
        100_000,
    );
    rbw::base64::encode(hash)
}

fn date(value: &Value) -> Option<std::time::SystemTime> {
    let date = value.as_str()?;
    humantime::parse_rfc3339_weak(date)
        .or_else(|_| humantime::parse_rfc3339(&format!("{date}T00:00:00Z")))
        .ok()
}

struct Server {
    api: String,
    identity: String,
}

const CLOUD: [&str; 2] = ["com", "eu"];

// A Send's token is asked for and used at the server that has the Send, so a
// link to another server never sees anything of the configured one.
fn server(store: &Store, url: &url::Url) -> (Server, bool) {
    let origin = url.origin().ascii_serialization();
    for region in CLOUD {
        if origin == format!("https://send.bitwarden.{region}")
            || origin == format!("https://vault.bitwarden.{region}")
        {
            let server = Server {
                api: format!("https://api.bitwarden.{region}"),
                identity: format!("https://identity.bitwarden.{region}"),
            };
            return (server, true);
        }
    }
    let urls = &store.state.urls;
    let same = |own: String| {
        url::Url::parse(&own)
            .is_ok_and(|own| own.origin().ascii_serialization() == origin)
    };
    if same(urls.web_vault()) || same(urls.api()) {
        let server = Server {
            api: urls.api(),
            identity: urls.identity(),
        };
        return (server, true);
    }
    let server = Server {
        api: format!("{origin}/api"),
        identity: format!("{origin}/identity"),
    };
    (server, false)
}

pub fn receive(
    store: &Store,
    line: &Line,
    url: &str,
    interactive: bool,
) -> anyhow::Result<Response> {
    let url = url::Url::parse(url)
        .map_err(|_| fail("Failed to parse the provided Send url"))?;
    let (server, trusted) = server(store, &url);
    if !trusted {
        if !interactive {
            return Err(fail(
                "Send access will not be attempted: the domain in the Send \
                 URL does not match the configured domain. Run interactively \
                 in order to override.",
            ));
        }
        let origin = url.origin().ascii_serialization();
        let answer = prompt(
            &format!(
                "You are attempting to access a Send hosted on {origin} but \
                 your CLI is configured for {}. Do not proceed if you do not \
                 trust {origin}. Do you want to proceed? (y/N)",
                store.state.urls.web_vault()
            ),
            false,
        )?;
        if !answer.trim().to_lowercase().starts_with('y') {
            return Err(fail("Send access cancelled."));
        }
    }
    let mut parts = url.fragment().unwrap_or_default().rsplit('/');
    let (Some(key), Some(id)) = (
        parts.next().filter(|key| !key.is_empty()),
        parts.next().filter(|id| !id.is_empty()),
    ) else {
        return Err(fail(
            "Failed to parse url, the url provided is not a valid Send url",
        ));
    };
    let key = rbw::base64::decode_url_safe_no_pad(key).map_err(|_| {
        fail("Failed to parse url, the url provided is not a valid Send url")
    })?;

    let token = access_token(store, line, &server, id, &key, interactive)?;
    let post = |path: &str| -> anyhow::Result<Value> {
        let url = format!("{}/sends/access{path}", server.api);
        let res = store.fetch("POST", &url, Some(&token), &Body::None);
        if status(&res) == Some(404) {
            return Err(not_found());
        }
        parse(&res?)
    };
    let send = post("")?;
    let send_key = derive(&key)?;
    let content = decrypt_content(&send, &send_key)?;
    if line.flag("obj") {
        let mut shown = Map::new();
        shown.insert("object".into(), "send-access".into());
        shown.insert("id".into(), send["id"].clone());
        shown.insert("name".into(), content["name"].clone());
        shown.insert("type".into(), send["type"].clone());
        for key in ["text", "file"] {
            if let Some(value) = content.get(key) {
                shown.insert(key.into(), value.clone());
            }
        }
        return Ok(Response::Json(shown.into()));
    }
    if send["type"] == json!(TEXT) {
        return Ok(Response::File {
            name: String::new(),
            content: text(&content["text"], "text")?.into_bytes(),
        });
    }
    let id = text(&content["file"], "id")?;
    let target = post(&format!("/file/{id}"))?;
    let file = store.download(&text(&target, "url")?)?;
    save_file(
        line,
        decrypt_file(&file, &send_key)?,
        text(&content["file"], "fileName")?,
    )
}

fn access_token(
    store: &Store,
    line: &Line,
    server: &Server,
    id: &str,
    key: &[u8],
    interactive: bool,
) -> anyhow::Result<String> {
    let url = format!("{}/connect/token", server.identity);
    let request = |extra: &[(&str, &str)]| {
        let base = [
            ("grant_type", "send_access"),
            ("client_id", "send"),
            ("scope", "api.send.access"),
            ("send_id", id),
        ];
        store.token_at(&url, &[&base[..], extra].concat())
    };
    // what the server wants to know, or that it refuses
    let wants = |res: &anyhow::Result<Value>| {
        res.as_ref()
            .err()
            .and_then(|e| e.downcast_ref::<HttpError>())
            .and_then(|e| e.body["send_access_error_type"].as_str())
            .unwrap_or_default()
            .to_string()
    };

    let mut res = request(&[]);
    match wants(&res).as_str() {
        "send_id_invalid" | "send_id_required" => return Err(not_found()),
        "password_hash_b64_required" => {
            let password = match super::given_password(
                line,
                line.value("password"),
                false,
            )? {
                Some(password) => password,
                None if interactive => prompt("Send password:", true)?,
                None => String::new(),
            };
            if password.is_empty() {
                return Err(fail("Password required"));
            }
            let hash = password_hash(&password, key);
            res = request(&[("password_hash_b64", &hash)]);
            if wants(&res) == "password_hash_b64_invalid" {
                return Err(fail("Invalid password"));
            }
        }
        "email_required" => {
            if !interactive {
                return Err(fail(
                    "Email verification required. Run in interactive mode.",
                ));
            }
            let email = prompt("Enter your email address:", false)?;
            let email = email.trim();
            res = request(&[("email", email)]);
            if wants(&res).starts_with("email_and_otp_required") {
                let otp = prompt(
                    "Enter the verification code sent to your email:",
                    false,
                )?;
                res = request(&[("email", email), ("otp", otp.trim())]);
                if wants(&res).starts_with("email_and_otp_required") {
                    return Err(fail("Invalid email or verification code"));
                }
            }
        }
        _ => {}
    }
    text(&res?, "access_token")
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn dates_and_emails_parse_like_bw() {
        assert!(date(&json!("2026-12-29T18:20:04.000Z")).is_some());
        assert!(date(&json!("2026-12-29")).is_some());
        assert!(date(&json!("soon")).is_none());
        assert_eq!(emails("a@b.c, d@e.f").unwrap(), ["a@b.c", "d@e.f"]);
        assert_eq!(emails(r#"["a@b.c"]"#).unwrap(), ["a@b.c"]);
        assert!(emails("nobody").is_err());
    }

    #[test]
    fn a_send_to_another_server_stays_there() {
        let mut store = Store::load(None).unwrap();
        store.state.urls = super::super::store::Urls {
            base: Some("https://v.example".to_string()),
            ..Default::default()
        };
        let at = |url: &str| {
            let url = url::Url::parse(url).unwrap();
            let (server, trusted) = server(&store, &url);
            (server.identity, trusted)
        };
        assert_eq!(
            at("https://v.example/#/send/a/b"),
            ("https://v.example/identity".to_string(), true)
        );
        assert_eq!(
            at("https://send.bitwarden.com/#a/b"),
            ("https://identity.bitwarden.com".to_string(), true)
        );
        assert_eq!(
            at("https://send.bitwarden.com.evil.example/#a/b"),
            (
                "https://send.bitwarden.com.evil.example/identity"
                    .to_string(),
                false
            )
        );
    }
}
