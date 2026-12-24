// The official Bitwarden CLI, as far as programs that call `bw` can tell:
// the same commands, output, errors and exit codes. It has its own login and
// session key (BW_SESSION), as they do, and does not use rbw's agent.
// Checked against bw 2026.11.2.

use std::io::{BufRead as _, IsTerminal as _, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};

use anyhow::Context as _;
use serde_json::{json, Value};

use args::{Line, Parsed};
use store::{Body, Login, Store};
use vault::{Filter, Vault};

mod admin;
mod args;
mod export;
mod import;
mod send;
mod serve;
mod store;
mod vault;

const BW_VERSION: &str = "2026.11.2";

#[derive(Debug)]
struct BwError {
    message: String,
    data: Option<Value>,
}

impl BwError {
    const fn new(message: String) -> Self {
        Self {
            message,
            data: None,
        }
    }
}

impl std::fmt::Display for BwError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for BwError {}

fn fail(message: &str) -> anyhow::Error {
    BwError::new(message.to_string()).into()
}

fn not_found() -> anyhow::Error {
    fail("Not found.")
}

fn several_found(ids: Vec<Value>) -> anyhow::Error {
    let mut message = "More than one result was found. Try getting a \
                       specific object by `id` instead. The following \
                       objects were found:"
        .to_string();
    for id in &ids {
        message.push('\n');
        message.push_str(id.as_str().unwrap_or_default());
    }
    BwError {
        message,
        data: Some(ids.into()),
    }
    .into()
}

fn unsupported(what: &str) -> anyhow::Error {
    fail(&format!("`{what}` is not supported by rbw's bw."))
}

enum Response {
    Nothing,
    Text(String),
    Message {
        title: String,
        message: Option<String>,
        raw: Option<String>,
    },
    Json(Value),
    Template(Value),
    List(Vec<Value>),
    File {
        name: String,
        content: Vec<u8>,
    },
}

fn message(title: &str) -> Response {
    Response::Message {
        title: title.to_string(),
        message: None,
        raw: None,
    }
}

pub fn main(argv: &[String]) -> ! {
    let line = match args::parse(argv) {
        Ok(Parsed::Run(line)) => line,
        Ok(Parsed::Help(help)) => {
            println!("{help}");
            std::process::exit(0);
        }
        Ok(Parsed::Version) => {
            println!("{BW_VERSION}");
            std::process::exit(0);
        }
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    let res = run(&line).and_then(|response| print(&line, response));
    let Err(e) = res else {
        std::process::exit(0);
    };
    if !line.global("quiet") {
        if line.global("response") {
            // nothing is left to report a failed write to
            let _ = write_out(&to_json(&line, &error_json(&e)));
        } else {
            eprint!("{e:#}");
            if std::io::stderr().is_terminal() {
                eprintln!();
            }
        }
    }
    std::process::exit(i32::from(!line.global("cleanexit")));
}

fn print(line: &Line, response: Response) -> anyhow::Result<()> {
    if let Response::File { content, .. } = &response {
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(content)?;
        stdout.flush()?;
    }
    if line.global("quiet") {
        return Ok(());
    }
    if line.global("response") {
        return write_out(&to_json(line, &success_json(response)));
    }
    let out = match response {
        Response::Nothing | Response::File { .. } => return Ok(()),
        Response::Text(text) => text,
        Response::Message { raw, .. } if line.global("raw") => {
            raw.unwrap_or_default()
        }
        Response::Message { title, message, .. } => match message {
            Some(message) => format!("{title}\n{message}"),
            None => title,
        },
        Response::Json(json) | Response::Template(json) => {
            to_json(line, &json)
        }
        Response::List(list) => to_json(line, &list.into()),
    };
    write_out(&out)
}

fn success_json(response: Response) -> Value {
    let data = match response {
        Response::Nothing | Response::File { .. } => None,
        Response::Text(text) => {
            Some(json!({ "object": "string", "data": text }))
        }
        Response::Message {
            title,
            message,
            raw,
        } => {
            let mut json = json!({
                "noColor": false,
                "object": "message",
                "title": title,
                "message": message,
            });
            if let Some(raw) = raw {
                json["raw"] = raw.into();
            }
            Some(json)
        }
        Response::Json(json) => Some(json),
        Response::Template(json) => {
            Some(json!({ "object": "template", "template": json }))
        }
        Response::List(list) => {
            Some(json!({ "object": "list", "data": list }))
        }
    };
    let mut json = json!({ "success": true });
    if let Some(data) = data {
        json["data"] = data;
    }
    json
}

fn error_json(e: &anyhow::Error) -> Value {
    let mut json = json!({ "success": false, "message": format!("{e:#}") });
    let data = e.downcast_ref::<BwError>().and_then(|e| e.data.as_ref());
    if let Some(data) = data {
        json["data"] = data.clone();
    }
    json
}

fn to_json(line: &Line, json: &Value) -> String {
    if line.global("pretty") {
        format!("{json:#}")
    } else {
        json.to_string()
    }
}

// like bw, ends the line only on a terminal
fn write_out(out: &str) -> anyhow::Result<()> {
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(out.as_bytes())?;
    if stdout.is_terminal() && !out.is_empty() {
        stdout.write_all(b"\n")?;
    }
    stdout.flush()?;
    Ok(())
}

fn run(line: &Line) -> anyhow::Result<Response> {
    let session = line
        .value("session")
        .map(str::to_string)
        .or_else(|| std::env::var("BW_SESSION").ok());
    if line.command == ["serve"] {
        Store::load(None)?.account()?;
        return serve::run(line, session);
    }
    run_with(line, session)
}

fn run_with(
    line: &Line,
    session: Option<String>,
) -> anyhow::Result<Response> {
    let mut store = Store::load(session)?;
    let arg = |i| line.arg(i).unwrap_or_default();
    match line.command.as_slice() {
        ["login"] => login(line, store),
        ["logout"] => {
            store.account()?;
            store.update(|state| state.account = None)?;
            Ok(message("You have logged out."))
        }
        ["lock"] => {
            store.account()?;
            store.lock()?;
            Ok(message("Your vault is locked."))
        }
        ["unlock"] => unlock(line, store),
        ["sync"] => {
            let last_sync = store.account()?.last_sync.clone();
            if line.flag("last") {
                return Ok(Response::Text(last_sync));
            }
            store
                .sync()
                .map_err(|e| fail(&format!("Syncing failed: {e:#}")))?;
            Ok(message("Syncing complete."))
        }
        ["status"] => Ok(Response::Template(status(&store))),
        ["generate"] => Ok(Response::Text(generate(line))),
        ["encode"] => {
            if std::io::stdin().is_terminal() {
                return Err(fail("No stdin was piped in."));
            }
            Ok(Response::Text(rbw::base64::encode(read_stdin()?)))
        }
        ["config"] => config(line, store),
        ["receive"] | ["send", "receive"] => {
            send::receive(&store, line, arg(0), interactive(line))
        }
        ["send", "template"] => {
            Ok(Response::Template(send::template(arg(0))?))
        }
        ["send"] => {
            let request = send::quick(line, arg(0))?;
            let mut vault = open(line, store)?;
            Ok(Response::Json(send::create(&mut vault, line, &request)?))
        }
        ["send", command] => {
            run_send(line, open(line, store)?, command, arg(0))
        }
        ["list"] => {
            check_object(
                arg(0),
                &[
                    "items",
                    "folders",
                    "collections",
                    "org-collections",
                    "org-members",
                    "organizations",
                ],
            )?;
            list(line, open(line, store)?, arg(0))
        }
        ["get"] => {
            check_object(
                arg(0),
                &[
                    "item",
                    "username",
                    "password",
                    "uri",
                    "totp",
                    "notes",
                    "exposed",
                    "attachment",
                    "folder",
                    "collection",
                    "org-collection",
                    "organization",
                    "template",
                    "fingerprint",
                    "send",
                ],
            )?;
            get(line, open(line, store)?, arg(0), arg(1))
        }
        ["create"] => {
            check_object(
                arg(0),
                &["item", "attachment", "folder", "org-collection"],
            )?;
            create(line, open(line, store)?, arg(0))
        }
        ["edit"] => {
            check_object(
                arg(0),
                &["item", "item-collections", "folder", "org-collection"],
            )?;
            edit(line, open(line, store)?, arg(0), &arg(1).to_lowercase())
        }
        ["delete"] => {
            check_object(
                arg(0),
                &["item", "attachment", "folder", "org-collection"],
            )?;
            delete(line, open(line, store)?, arg(0), &arg(1).to_lowercase())
        }
        ["restore"] => {
            check_object(arg(0), &["item"])?;
            open(line, store)?.restore_item(&arg(1).to_lowercase())?;
            Ok(Response::Nothing)
        }
        ["archive"] => {
            check_object(arg(0), &["item"])?;
            open(line, store)?.archive_item(&arg(1).to_lowercase())?;
            Ok(Response::Nothing)
        }
        ["move" | "share"] => {
            let mut vault = open(line, store)?;
            Ok(Response::Json(vault.share_item(
                &arg(0).to_lowercase(),
                &arg(1).to_lowercase(),
                &request(line, 2)?,
            )?))
        }
        ["confirm"] => {
            check_object(arg(0), &["org-member"])?;
            let mut vault = open(line, store)?;
            admin::confirm_member(line, &mut vault, &arg(1).to_lowercase())?;
            Ok(Response::Nothing)
        }
        ["report"] => {
            check_object(arg(0), &["password-health"])?;
            Ok(Response::List(password_health(line, &open(line, store)?)?))
        }
        ["completion"] => match line.value("shell") {
            Some("zsh") => Ok(message(&args::zsh_completion())),
            None | Some("") => Err(fail("`shell` option was not provided.")),
            Some(_) => Err(fail("Unsupported shell.")),
        },
        ["update"] => find_update(&store),
        ["sdk-version"] => Ok(Response::Text(
            concat!("rbw ", env!("CARGO_PKG_VERSION")).to_string(),
        )),
        ["export"] => export::run(line, &mut open(line, store)?),
        ["import"] => import::run(line, open(line, store)?),
        command => Err(unsupported(&format!("bw {}", command.join(" ")))),
    }
}

fn check_object(object: &str, allowed: &[&str]) -> anyhow::Result<()> {
    if allowed.contains(&object) {
        return Ok(());
    }
    Err(fail(&format!(
        "Unknown object \"{object}\". Allowed objects are: {}.",
        allowed.join(", ")
    )))
}

fn interactive(line: &Line) -> bool {
    !line.global("nointeraction")
}

// the vault, unlocked with the session key or else the master password
fn open(line: &Line, store: Store) -> anyhow::Result<Vault> {
    store.account()?;
    if let Some(user_key) = store.session_user_key() {
        return Vault::new(store, user_key);
    }
    if !interactive(line) {
        return Err(fail("Vault is locked."));
    }
    let user_key = store.unlock(&prompt("Master password:", true)?)?;
    Vault::new(store, user_key)
}

fn login(line: &Line, mut store: Store) -> anyhow::Result<Response> {
    if line.flag("check") {
        store.account()?;
        return Ok(message("You are logged in!"));
    }
    if let Some(account) = &store.state.account {
        return Err(fail(&format!(
            "You are already logged in as {}.",
            account.email
        )));
    }
    let interactive = interactive(line);
    if line.flag("sso") && interactive {
        let identifier = line.value("sso").filter(|id| !id.is_empty());
        let method = login_method(line)?;
        let code = line.value("code").map(str::to_string);
        store.login(&Login::Sso {
            identifier: identifier.map(str::to_string),
            method,
            code,
        })?;
        return Ok(logged_in());
    }
    if line.flag("apikey") {
        let ask = |variable: &str, name: &str| {
            let value = match std::env::var(variable) {
                Ok(value) => value,
                Err(_) if interactive => prompt(&format!("{name}:"), false)?,
                Err(_) => String::new(),
            };
            if value.trim().is_empty() {
                return Err(fail(&format!("{name} is required.")));
            }
            Ok(value)
        };
        let id = ask("BW_CLIENTID", "client_id")?;
        let secret = ask("BW_CLIENTSECRET", "client_secret")?;
        if !id.starts_with("user") {
            return Err(fail(
                "Invalid API Key; Organization API Key currently not \
                 supported",
            ));
        }
        store.login(&Login::ApiKey { id, secret })?;
        return Ok(logged_in());
    }

    let email = match line.arg(0) {
        Some(email) if !email.is_empty() => email.to_string(),
        _ if interactive => prompt("Email address:", false)?,
        _ => String::new(),
    };
    if email.trim().is_empty() {
        return Err(fail("Email address is required."));
    }
    if !email.contains('@') {
        return Err(fail("Email address is invalid."));
    }
    let password = match given_password(line, line.arg(1), false)? {
        Some(password) => password,
        None if interactive => prompt("Master password:", true)?,
        None => String::new(),
    };
    if password.is_empty() {
        return Err(fail("Master password is required."));
    }
    let method = login_method(line)?;
    let login = Login::Password {
        email,
        password: password.clone(),
        method,
        code: line.value("code").map(str::to_string),
        interactive,
    };
    store.login(&login).map_err(|e| {
        if e.to_string() != "Username or password is incorrect. Try again." {
            return e;
        }
        let web_vault = store.state.urls.web_vault();
        fail(&format!(
            "Invalid master password. Confirm your email is correct and your \
             account was created on {}.",
            web_vault.trim_start_matches("https://")
        ))
    })?;
    let user_key = store.unlock(&password)?;
    let session = store.start_session(&user_key)?;
    Ok(session_message("You are logged in!", session))
}

fn login_method(line: &Line) -> anyhow::Result<Option<u8>> {
    match line.value("method").map(parse_int) {
        None => Ok(None),
        Some(Some(method @ 0..=8)) => Ok(u8::try_from(method).ok()),
        Some(_) => Err(fail("Invalid two-step login method.")),
    }
}

// after a login without the master password
fn logged_in() -> Response {
    Response::Message {
        title: "You are logged in!".to_string(),
        message: Some(
            "\nTo unlock your vault, use the `unlock` command. ex:\n\
             $ bw unlock"
                .to_string(),
        ),
        raw: None,
    }
}

fn unlock(line: &Line, mut store: Store) -> anyhow::Result<Response> {
    store.account()?;
    if line.flag("check") {
        return match store.session_user_key() {
            Some(_) => Ok(message("Vault is unlocked!")),
            None => Err(fail("Vault is locked.")),
        };
    }
    let password =
        match given_password(line, line.arg(0), true)? {
            Some(password) => password,
            None if interactive(line) => prompt("Master password:", true)?,
            None => return Err(fail(
                "Master password is required. Try again in interactive mode \
                 or provide a password file or environment variable.",
            )),
        };
    let user_key = store.unlock(&password)?;
    let session = store.start_session(&user_key)?;
    Ok(session_message("Your vault is now unlocked!", session))
}

fn session_message(title: &str, session: String) -> Response {
    Response::Message {
        title: title.to_string(),
        message: Some(format!(
            "\nTo unlock your vault, set your session key to the \
             `BW_SESSION` environment variable. ex:\n\
             $ export BW_SESSION=\"{session}\"\n\
             > $env:BW_SESSION=\"{session}\"\n\n\
             You can also pass the session key to any command with the \
             `--session` option. ex:\n\
             $ bw list items --session {session}"
        )),
        raw: Some(session),
    }
}

// the password from the command line, a file or the environment
fn given_password(
    line: &Line,
    argument: Option<&str>,
    warn: bool,
) -> anyhow::Result<Option<String>> {
    if let Some(password) = argument.filter(|p| !p.is_empty()) {
        return Ok(Some(password.to_string()));
    }
    if let Some(file) = line.value("passwordfile") {
        let content = read_file(std::path::Path::new(file))?;
        let content = String::from_utf8(content)?;
        let first = content.lines().next().unwrap_or_default();
        return Ok(Some(first.to_string()).filter(|p| !p.is_empty()));
    }
    let Some(variable) = line.value("passwordenv") else {
        return Ok(None);
    };
    let password = std::env::var(variable).ok().filter(|p| !p.is_empty());
    if password.is_none() && warn {
        eprintln!("Warning: Provided passwordenv {variable} is not set");
    }
    Ok(password)
}

fn prompt(question: &str, hidden: bool) -> anyhow::Result<String> {
    use rustix::termios::{
        tcgetattr, tcsetattr, LocalModes, OptionalActions,
    };

    let stdin = std::io::stdin();
    eprint!("? {question} ");
    let shown = if hidden && stdin.is_terminal() {
        let shown = tcgetattr(&stdin)?;
        let mut quiet = shown.clone();
        quiet.local_modes.remove(LocalModes::ECHO);
        tcsetattr(&stdin, OptionalActions::Flush, &quiet)?;
        Some(shown)
    } else {
        None
    };
    let mut answer = String::new();
    let read = stdin.lock().read_line(&mut answer);
    if let Some(shown) = shown {
        tcsetattr(&stdin, OptionalActions::Now, &shown)?;
        eprintln!();
    }
    if read? == 0 {
        return Err(fail("No answer was given."));
    }
    Ok(answer.trim_end_matches(['\r', '\n']).to_string())
}

fn status(store: &Store) -> Value {
    let mut status = json!({
        "serverUrl": store.state.urls.base,
        "lastSync": store.state.account.as_ref().map(|a| &a.last_sync),
    });
    let Some(account) = &store.state.account else {
        status["status"] = "unauthenticated".into();
        return status;
    };
    status["userEmail"] = account.email.clone().into();
    status["userId"] = account.id.clone().into();
    let unlocked = store.session_user_key().is_some();
    status["status"] = if unlocked { "unlocked" } else { "locked" }.into();
    status
}

fn config(line: &Line, mut store: Store) -> anyhow::Result<Response> {
    if line.arg(0).map(str::to_lowercase).as_deref() != Some("server") {
        return Err(fail("Unknown setting."));
    }
    let given = line.arg(1).filter(|url| !url.trim().is_empty());
    let has_option = ["web-vault", "api", "identity"]
        .iter()
        .chain(&["icons", "notifications", "events"])
        .any(|name| line.flag(name));
    if given.is_none() && !has_option {
        let url = store.state.urls.base;
        return Ok(Response::Text(
            url.unwrap_or_else(|| "https://bitwarden.com".to_string()),
        ));
    }
    if store.state.account.is_some() {
        return Err(fail("Logout required before server config update."));
    }
    let base = given.filter(|url| {
        !["null", "bitwarden.com", "https://bitwarden.com"].contains(url)
    });
    let option = |name: &str| line.value(name).and_then(full_url);
    let urls = store::Urls {
        base: base.and_then(full_url),
        web_vault: option("web-vault"),
        api: option("api"),
        identity: option("identity"),
    };
    store.update(|state| state.urls = urls)?;
    Ok(message("Saved setting `config`."))
}

fn full_url(url: &str) -> Option<String> {
    let url = url.trim().trim_end_matches('/');
    if url.is_empty() {
        None
    } else if url.starts_with("https://") || url.starts_with("http://") {
        Some(url.to_string())
    } else {
        Some(format!("https://{url}"))
    }
}

fn list(
    line: &Line,
    mut vault: Vault,
    what: &str,
) -> anyhow::Result<Response> {
    let search = line.value("search").filter(|s| !s.trim().is_empty());
    let organization = line.value("organizationid");
    let found = match what {
        "items" => vault.list_items(&Filter {
            search,
            url: line.value("url"),
            folder: line.value("folderid"),
            collection: line.value("collectionid"),
            organization,
            trash: line.flag("trash"),
            archived: line.flag("archived") && vault.has_premium()?,
        })?,
        "folders" => vault.list_folders(search)?,
        "collections" => vault.list_collections(search, organization)?,
        "organizations" => vault.list_organizations(search)?,
        _ => {
            let organization =
                organization.filter(|id| !id.is_empty()).ok_or_else(
                    || fail("`organizationid` option is required."),
                )?;
            if what == "org-members" {
                vault.list_org_members(organization)?
            } else {
                vault.list_org_collections(organization, search)?
            }
        }
    };
    Ok(Response::List(found))
}

fn get(
    line: &Line,
    mut vault: Vault,
    what: &str,
    id: &str,
) -> anyhow::Result<Response> {
    Ok(match what {
        "item" => {
            Response::Json(vault::show(&vault.find_item(id, |_| true)?))
        }
        "username" | "password" | "uri" | "totp" | "notes" => {
            Response::Text(get_field(&vault, what, id)?)
        }
        "exposed" => {
            let password = get_field(&vault, "password", id)?;
            let count = times_exposed(&vault.store, &password)?;
            Response::Text(count.to_string())
        }
        "attachment" => {
            let item = line
                .value("itemid")
                .filter(|id| !id.is_empty())
                .ok_or_else(|| fail("--itemid <itemid> required."))?;
            let (name, file) = vault.attachment(item, id)?;
            save_file(line, file, name)?
        }
        "folder" | "collection" | "organization" => {
            Response::Json(vault.find_named(what, id)?)
        }
        // bw prints this error as if it was the template
        "template" if id == "send.text" || id == "send.file" => {
            Response::Json(json!({
                "success": false,
                "message": format!(
                    "Invalid template object. Use `bw send template {id}` \
                     instead."
                ),
            }))
        }
        "template" => Response::Template(template(&id.to_lowercase())?),
        "fingerprint" => {
            Response::Text(vault.fingerprint(&id.to_lowercase())?)
        }
        "send" => return Err(fail("Unknown object.")),
        _ => {
            let id = id.to_lowercase();
            Response::Json(admin::get_collection(line, &mut vault, &id)?)
        }
    })
}

fn get_field(vault: &Vault, field: &str, id: &str) -> anyhow::Result<String> {
    let value = |item: &Value| {
        let value = match field {
            "notes" => &item["notes"],
            "uri" => &item["login"]["uris"][0]["uri"],
            _ => &item["login"][field],
        };
        value
            .as_str()
            .filter(|value| !value.trim().is_empty())
            .map(str::to_string)
    };
    let item = vault.find_item(id, |item| value(item).is_some())?;
    // shown, since a user may not be allowed to see the password
    let value = value(&vault::show(&item)).ok_or_else(|| {
        let name = if field == "totp" { "TOTP" } else { field };
        fail(&format!("No {name} available for this login."))
    })?;
    if field == "totp" {
        return super::generate_totp(&value)
            .map_err(|_| fail("Couldn't generate TOTP code."));
    }
    Ok(value)
}

// asks Have I Been Pwned, which gets only the first digits of the hash
fn times_exposed(store: &Store, password: &str) -> anyhow::Result<u64> {
    use sha1::Digest as _;

    let hash = format!("{:X}", sha1::Sha1::digest(password));
    let (start, end) = hash.split_at(5);
    let url = format!("https://api.pwnedpasswords.com/range/{start}");
    let hashes = store.fetch("GET", &url, None, &Body::None)?;
    Ok(String::from_utf8(hashes)?
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(rest, _)| *rest == end)
        .and_then(|(_, count)| count.trim().parse().ok())
        .unwrap_or(0))
}

fn password_health(line: &Line, vault: &Vault) -> anyhow::Result<Vec<Value>> {
    let password = |item: &Value| -> Option<String> {
        let password = item["login"]["password"].as_str()?;
        (item["type"] == 1 && !password.is_empty())
            .then(|| password.to_string())
    };
    let logins: Vec<(Value, String)> = vault
        .items()?
        .into_iter()
        .filter(|item| !item["deletedDate"].is_string())
        .filter_map(|item| password(&item).map(|p| (item, p)))
        .collect();
    let check_exposed = !line.flag("no-check-exposed");
    if !line.global("quiet") {
        let count = logins.len();
        if check_exposed {
            eprintln!("Checking {count} logins against Have I Been Pwned...");
        } else {
            eprintln!("Analyzing {count} logins...");
        }
    }
    let mut passwords = std::collections::BTreeMap::new();
    for (_, password) in &logins {
        *passwords.entry(password.as_str()).or_insert(0) += 1;
    }
    let mut exposed = std::collections::HashMap::new();
    if check_exposed {
        let all: Vec<&str> = passwords.keys().copied().collect();
        // a request takes about 0.1 s, too long for a large vault one by one
        for some in all.chunks(16) {
            let store = &vault.store;
            std::thread::scope(|scope| {
                let checks: Vec<_> = some
                    .iter()
                    .map(|p| (*p, scope.spawn(|| times_exposed(store, p))))
                    .collect();
                for (password, check) in checks {
                    // unwrap is safe because the check does not panic
                    exposed.insert(password, check.join().unwrap());
                }
            });
        }
    }
    Ok(logins
        .iter()
        .map(|(item, password)| {
            let reused = passwords[password.as_str()];
            let found = exposed.get(password.as_str());
            let count = found
                .and_then(|found| found.as_ref().ok())
                .filter(|count| **count > 0);
            let error = found.and_then(|found| found.as_ref().err());
            json!({
                "object": "password-health",
                "id": item["id"],
                "name": item["name"],
                "passwordStrength": strength(
                    password,
                    item["login"]["username"].as_str().unwrap_or_default(),
                ),
                "reuseCount": (reused > 1).then_some(reused),
                "exposed": count.is_some(),
                "exposedCount": count,
                "exposedError": error.map(ToString::to_string),
            })
        })
        .collect())
}

fn strength(password: &str, username: &str) -> u8 {
    let name = username.split_once('@').map_or("", |(name, _)| name);
    let name = name.trim().to_lowercase();
    let inputs: Vec<&str> = name
        .split(|c: char| !c.is_alphanumeric())
        .filter(|part| !part.is_empty())
        .collect();
    zxcvbn::zxcvbn(password, &inputs).score().into()
}

fn find_update(store: &Store) -> anyhow::Result<Response> {
    let api = env!("CARGO_PKG_REPOSITORY").replacen(
        "github.com/",
        "api.github.com/repos/",
        1,
    );
    let url = format!("{api}/releases/latest");
    let release = store.fetch("GET", &url, None, &Body::None);
    if let Some(status) = store::status(&release) {
        return Err(fail(&format!("Error contacting update API: {status}")));
    }
    let release = store::parse(&release?)?;
    let tag = store::text(&release, "tag_name")?;
    if tag == concat!("v", env!("CARGO_PKG_VERSION")) {
        return Ok(message("No update available."));
    }
    let url = store::text(&release, "html_url")?;
    let notes = release["body"].as_str().unwrap_or_default();
    let gap = if notes.is_empty() { "" } else { "\n\n" };
    Ok(Response::Message {
        title: format!("A new version is available: {tag}"),
        message: Some(format!(
            "{notes}{gap}You can download this update at {url}"
        )),
        raw: Some(url),
    })
}

fn template(name: &str) -> anyhow::Result<Value> {
    let access = json!({
        "id": "00000000-0000-0000-0000-000000000000",
        "readOnly": false,
        "hidePasswords": false,
        "manage": false,
    });
    Ok(match name {
        "item" => json!({
            "type": 1,
            "favorite": false,
            "reprompt": 0,
            "name": "Item name",
            "notes": "Some notes about this item.",
            "fields": [],
            "passwordHistory": [],
        }),
        "item.field" => json!({
            "type": 0,
            "name": "Field name",
            "value": "Some value",
        }),
        "item.login" => json!({
            "uris": [],
            "username": "jdoe",
            "password": "myp@ssword123",
            "totp": "JBSWY3DPEHPK3PXP",
            "httpAuthenticationEnabled": false,
            "fido2Credentials": [],
        }),
        "item.login.uri" => json!({ "uri": "https://google.com" }),
        "item.card" => json!({
            "cardholderName": "John Doe",
            "brand": "visa",
            "number": "4242424242424242",
            "expMonth": "04",
            "expYear": "2023",
            "code": "123",
        }),
        "item.identity" => json!({
            "title": "Mr",
            "firstName": "John",
            "middleName": "William",
            "lastName": "Doe",
            "address1": "123 Any St",
            "address2": "Apt #123",
            "city": "New York",
            "state": "NY",
            "postalCode": "10001",
            "country": "US",
            "company": "Acme Inc.",
            "email": "john@company.com",
            "phone": "5555551234",
            "ssn": "000-123-4567",
            "username": "jdoe",
            "passportNumber": "US-123456789",
            "licenseNumber": "D123-12-123-12333",
        }),
        "item.securenote" => json!({ "type": 0 }),
        "item.bankaccount" => {
            return Err(fail("Bank account item type is not available."))
        }
        "item.driverslicense" => {
            return Err(fail("Driver's license item type is not available."))
        }
        "item.passport" => {
            return Err(fail("Passport item type is not available."))
        }
        "folder" => json!({ "name": "Folder name" }),
        "collection" => json!({
            "organizationId": "00000000-0000-0000-0000-000000000000",
            "name": "Collection name",
            "externalId": null,
        }),
        "item-collections" => json!(["collection-id1", "collection-id2"]),
        "org-collection" => json!({
            "organizationId": "00000000-0000-0000-0000-000000000000",
            "name": "Collection name",
            "externalId": null,
            "groups": [access, access],
            "users": [access, access],
        }),
        _ => return Err(fail("Unknown template object.")),
    })
}

fn required<'a>(line: &'a Line, name: &str) -> anyhow::Result<&'a str> {
    line.value(name)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| fail(&format!("`{name}` option is required.")))
}

fn create(
    line: &Line,
    mut vault: Vault,
    what: &str,
) -> anyhow::Result<Response> {
    let created = match what {
        "attachment" => {
            let item = required(line, "itemid")?.to_lowercase();
            let path = std::path::absolute(required(line, "file")?)?;
            if !path.exists() {
                return Err(fail(&format!(
                    "Cannot find file at {}",
                    path.display()
                )));
            }
            let name = path
                .file_name()
                .ok_or_else(|| fail("File name not provided."))?;
            vault.create_attachment(
                &item,
                &name.to_string_lossy(),
                &read_file(&path)?,
            )?
        }
        "item" => vault.create_item(&request(line, 1)?)?,
        "folder" => vault.save_folder(None, &request(line, 1)?)?,
        _ => {
            let request = request(line, 1)?;
            admin::save_collection(line, &mut vault, None, &request)?
        }
    };
    Ok(Response::Json(created))
}

fn edit(
    line: &Line,
    mut vault: Vault,
    what: &str,
    id: &str,
) -> anyhow::Result<Response> {
    let request = request(line, 2)?;
    let edited = match what {
        "item" => vault.edit_item(id, &request)?,
        "item-collections" => vault.edit_item_collections(id, &request)?,
        "folder" => vault.save_folder(Some(id), &request)?,
        _ => admin::save_collection(line, &mut vault, Some(id), &request)?,
    };
    Ok(Response::Json(edited))
}

fn delete(
    line: &Line,
    mut vault: Vault,
    what: &str,
    id: &str,
) -> anyhow::Result<Response> {
    match what {
        "item" => vault.delete_item(id, line.flag("permanent"))?,
        "attachment" => {
            let item = required(line, "itemid")?;
            vault.delete_attachment(&item.to_lowercase(), id)?;
        }
        "folder" => vault.delete_folder(id)?,
        _ => admin::delete_collection(line, &mut vault, id)?,
    }
    Ok(Response::Nothing)
}

fn run_send(
    line: &Line,
    mut vault: Vault,
    command: &str,
    id: &str,
) -> anyhow::Result<Response> {
    Ok(Response::Json(match command {
        "list" => return Ok(Response::List(send::list(&vault)?)),
        "get" => {
            let send = send::find(&vault, id)?;
            if line.flag("text") {
                let text = send["text"]["text"].as_str();
                return Ok(Response::File {
                    name: String::new(),
                    content: text.unwrap_or_default().as_bytes().to_vec(),
                });
            }
            send
        }
        "create" => send::create(&mut vault, line, &request(line, 0)?)?,
        "edit" => send::edit(&mut vault, line, &request(line, 0)?)?,
        "remove-password" => send::remove_password(&mut vault, id)?,
        _ => {
            send::delete(&mut vault, id)?;
            return Ok(Response::Nothing);
        }
    }))
}

// Base64-encoded JSON from the command line or stdin. Like Node, takes both
// alphabets, with and without padding.
fn request(line: &Line, i: usize) -> anyhow::Result<Value> {
    let encoded = match line.arg(i).filter(|arg| !arg.is_empty()) {
        Some(arg) => arg.to_string(),
        None if std::io::stdin().is_terminal() => String::new(),
        None => String::from_utf8(read_stdin()?)?,
    };
    if encoded.is_empty() {
        return Err(fail("`requestJson` was not provided."));
    }
    decode_request(&encoded)
        .ok_or_else(|| fail("Error parsing the encoded request data."))
}

fn decode_request(encoded: &str) -> Option<Value> {
    let encoded: String = encoded
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=')
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            c => c,
        })
        .collect();
    let json = rbw::base64::decode_url_safe_no_pad(encoded).ok()?;
    serde_json::from_slice(&json)
        .ok()
        .filter(|json: &Value| json.is_object() || json.is_array())
}

fn read_stdin() -> anyhow::Result<Vec<u8>> {
    let mut input = vec![];
    std::io::stdin().read_to_end(&mut input)?;
    Ok(input)
}

fn read_file(path: &std::path::Path) -> anyhow::Result<Vec<u8>> {
    std::fs::read(path)
        .with_context(|| format!("failed to read {}", path.display()))
}

fn save_file(
    line: &Line,
    content: Vec<u8>,
    name: String,
) -> anyhow::Result<Response> {
    let output = line.value("output").filter(|output| !output.is_empty());
    if output.is_none() && line.global("raw") {
        return Ok(Response::File { name, content });
    }
    let path = std::path::absolute(output_path(output, &name))?;
    if let Some(dir) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
        .and_then(|mut out| out.write_all(&content))
        .map_err(|_| {
            fail(&format!("Cannot save file to {}", path.display()))
        })?;
    let path = path.display().to_string();
    Ok(Response::Message {
        title: format!("Saved {path}"),
        message: None,
        raw: Some(path),
    })
}

// The name comes from whoever made the attachment or Send, so only its last
// part counts: "../../.zshrc" must not leave the directory.
fn output_path(output: Option<&str>, name: &str) -> std::path::PathBuf {
    let name = std::path::Path::new(name)
        .file_name()
        .unwrap_or_else(|| "bitwarden_file".as_ref());
    match output {
        None => name.into(),
        Some(dir) if dir.ends_with('/') => {
            std::path::Path::new(dir).join(name)
        }
        Some(path) => path.into(),
    }
}

// JavaScript's parseInt: the number at the start of the text
fn parse_int(text: &str) -> Option<i64> {
    let text = text.trim();
    let digits = text.strip_prefix(['-', '+']).unwrap_or(text);
    let end = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    let number: i64 = digits[..end].parse().ok()?;
    Some(if text.starts_with('-') {
        -number
    } else {
        number
    })
}

fn generate(line: &Line) -> String {
    use rand::seq::{IndexedRandom as _, SliceRandom as _};
    use rand::Rng as _;

    let mut rng = rand::rng();
    let number = |name: &str, default: i64, min: i64| {
        let number = line.value(name).and_then(parse_int).unwrap_or(default);
        usize::try_from(number.max(min)).unwrap_or_default()
    };
    if line.flag("passphrase") {
        let count = number("words", 6, 3);
        let mut words: Vec<String> =
            rbw::pwgen::pwgen(rbw::pwgen::Type::Diceware, count)
                .split(' ')
                .map(str::to_string)
                .collect();
        if line.flag("capitalize") {
            for word in &mut words {
                word[..1].make_ascii_uppercase();
            }
        }
        if line.flag("includeNumber") {
            let i = rng.random_range(0..words.len());
            words[i].push_str(&rng.random_range(0..10).to_string());
        }
        let separator = match line.value("separator").unwrap_or("-") {
            "space" => " ".to_string(),
            "empty" => String::new(),
            other => other.chars().take(1).collect(),
        };
        return words.join(&separator);
    }

    let classes = [
        ("uppercase", "ABCDEFGHJKLMNPQRSTUVWXYZ", "IO", 1),
        ("lowercase", "abcdefghijkmnopqrstuvwxyz", "l", 1),
        ("number", "23456789", "01", number("minNumber", 1, 0)),
        ("special", "!@#$%^&*", "", number("minSpecial", 1, 0)),
    ];
    let all_but_special = !classes.iter().any(|(name, ..)| line.flag(name));
    let mut all = vec![];
    let mut password = vec![];
    for (name, characters, ambiguous, min) in classes {
        if line.flag(name) || (all_but_special && name != "special") {
            let mut class: Vec<char> = characters.chars().collect();
            if !line.flag("ambiguous") {
                class.extend(ambiguous.chars());
            }
            // unwrap is safe because no class is empty
            password.extend(
                std::iter::repeat_with(|| *class.choose(&mut rng).unwrap())
                    .take(min),
            );
            all.extend(class);
        }
    }
    let rest = number("length", 14, 5).saturating_sub(password.len());
    // unwrap is safe because at least one class is on
    password.extend(
        std::iter::repeat_with(|| *all.choose(&mut rng).unwrap()).take(rest),
    );
    password.shuffle(&mut rng);
    password.into_iter().collect()
}

fn now() -> String {
    humantime::format_rfc3339_millis(std::time::SystemTime::now()).to_string()
}

// a date with milliseconds, as JavaScript prints it
fn iso(date: &Value) -> Value {
    date.as_str()
        .and_then(|date| humantime::parse_rfc3339(date).ok())
        .map_or_else(
            || date.clone(),
            |date| humantime::format_rfc3339_millis(date).to_string().into(),
        )
}

#[cfg(test)]
mod test {
    use super::*;

    fn generated(args: &str) -> String {
        let argv: Vec<String> = std::iter::once("generate")
            .chain(args.split_whitespace())
            .map(str::to_string)
            .collect();
        match args::parse(&argv) {
            Ok(Parsed::Run(line)) => generate(&line),
            _ => panic!("{args}"),
        }
    }

    #[test]
    fn generates_like_bw() {
        // minimums win over the length
        let password = generated("-uln --length 5 --minNumber 4");
        assert_eq!(password.len(), 6);
        let digits = password.chars().filter(char::is_ascii_digit).count();
        assert_eq!(digits, 4);
        assert_eq!(generated("-s").len(), 14);
        assert!(!generated("-s").contains(|c: char| c.is_alphanumeric()));
        assert_eq!(generated("--length abc").len(), 14);
        assert_eq!(generated("--length 1").len(), 5);
        assert!(
            !generated("--ambiguous --length 2000").contains(['I', 'l', '0'])
        );

        let phrase = generated("-p --words 1 -c --separator space");
        assert_eq!(phrase.split(' ').count(), 3);
        assert!(phrase.starts_with(|c: char| c.is_ascii_uppercase()));
        assert!(generated("-p --includeNumber")
            .contains(|c: char| c.is_ascii_digit()));
    }

    #[test]
    fn decodes_requests_like_node() {
        let json = json!({ "a": "??>>" });
        for encoded in ["eyJhIjoiPz8+PiJ9\n", "eyJhIjoiPz8-PiJ9"] {
            assert_eq!(decode_request(encoded), Some(json.clone()));
        }
        assert_eq!(decode_request("%%%"), None);
        assert_eq!(decode_request("bnVsbA=="), None);
    }

    #[test]
    fn a_file_name_cannot_choose_the_directory() {
        let path = |output, name| {
            output_path(output, name).to_string_lossy().into_owned()
        };
        assert_eq!(path(None, "../../.zshrc"), ".zshrc");
        assert_eq!(path(Some("out/"), "/etc/passwd"), "out/passwd");
        assert_eq!(path(Some("out/a.txt"), "x"), "out/a.txt");
        assert_eq!(path(None, ".."), "bitwarden_file");
    }

    #[test]
    fn urls_and_dates_are_completed() {
        assert_eq!(
            full_url(" localhost:18080/ ").as_deref(),
            Some("https://localhost:18080")
        );
        assert_eq!(full_url("http://a//").as_deref(), Some("http://a"));
        assert_eq!(
            iso(&json!("2026-12-24T18:18:42.991456Z")),
            json!("2026-12-24T18:18:42.991Z")
        );
        assert_eq!(iso(&Value::Null), Value::Null);
    }
}
