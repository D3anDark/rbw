// Reads the files that other password managers export. A parser fills an
// Import with items shaped like the requests of `bw create item`.

use serde_json::{json, Value};

use super::args::Line;
use super::store::{self, HttpError};
use super::vault::{array, decrypt, merge, Vault};
use super::{fail, given_password, message, prompt, read_file, Response};

mod dashlane;
mod enpass;
mod json;
mod kdbx;
mod keeper;
mod lastpass;
mod logins;
mod mixed;
mod onepassword;
mod protonpass;
mod xml;

pub type Parser = fn(&mut Import, &str) -> anyhow::Result<()>;

pub type Formats = &'static [(&'static str, Parser)];

const FORMATS: [Formats; 11] = [
    &[("bitwardencsv", bitwarden_csv)],
    dashlane::FORMATS,
    enpass::FORMATS,
    json::FORMATS,
    keeper::FORMATS,
    lastpass::FORMATS,
    logins::FORMATS,
    mixed::FORMATS,
    onepassword::FORMATS,
    protonpass::FORMATS,
    xml::FORMATS,
];

pub const TEXT: u8 = 0;
pub const HIDDEN: u8 = 1;
pub const BOOLEAN: u8 = 2;

pub const CARD: u8 = 3;
pub const IDENTITY: u8 = 4;

// what people call these in the free-form fields of other programs
pub const USERNAMES: &[&str] = &[
    "account #",
    "benutzername",
    "card#",
    "e-mail",
    "email",
    "first name",
    "form_loginname",
    "id",
    "last name",
    "log",
    "login",
    "login id",
    "login name",
    "loginid",
    "mail",
    "member",
    "member #",
    "name",
    "nom",
    "personlogin",
    "user",
    "user id",
    "user name",
    "userid",
    "username",
    "wpname",
];
pub const PASSWORDS: &[&str] = &[
    "code",
    "code word",
    "codeword",
    "form_pw",
    "key",
    "key phrase",
    "key word",
    "keyphrase",
    "keyword",
    "license key",
    "p",
    "pass",
    "pass phrase",
    "pass word",
    "passphrase",
    "passwd",
    "password",
    "passwort",
    "personpwd",
    "pin",
    "pw",
    "pwd",
    "pword",
    "reg #",
    "secret",
    "secret word",
    "serial",
    "serial#",
    "wppassword",
];
pub const URIS: &[&str] = &[
    "address",
    "adresse",
    "host",
    "host name",
    "hostname",
    "href",
    "hyper link",
    "hyper ref",
    "hyperlink",
    "link",
    "ort",
    "server",
    "site",
    "uri",
    "url",
    "web",
    "web site",
    "web-site",
    "website",
];

const NOT_A_FILE_PASSWORD: &str =
    "Import file password is required. Provide \
     --passwordfile or --passwordenv, or run interactively.";

#[derive(Default)]
pub struct Import {
    pub for_organization: bool,
    pub items: Vec<Value>,
    // folders, or collections when the import is for an organization
    pub folders: Vec<String>,
    // which item is in which folder, by index
    pub relations: Vec<(usize, usize)>,
    // what could not be imported: its name and why
    pub skipped: Vec<(String, &'static str)>,
}

impl Import {
    pub fn push(&mut self, mut item: Value) {
        if is_blank(&item["name"]) {
            item["name"] = "--".into();
        }
        if is_blank(&item["notes"]) {
            item["notes"] = Value::Null;
        }
        self.items.push(item);
    }

    // An item can be in many collections but only in one folder.
    pub fn next_in_tags<'a>(&mut self, tags: impl Iterator<Item = &'a str>) {
        if !self.for_organization {
            for tag in tags.take(1) {
                self.next_in_folder(tag);
            }
            return;
        }
        for tag in tags {
            let collection = self.index_of(tag);
            self.relations.push((self.items.len(), collection));
        }
    }

    // puts the item that is pushed next in a folder, made with its parents
    pub fn next_in_folder(&mut self, name: &str) {
        if let Some(folder) = self.folder(name) {
            self.relations.push((self.items.len(), folder));
        }
    }

    pub fn folder(&mut self, name: &str) -> Option<usize> {
        if name.trim().is_empty() {
            return None;
        }
        let name = name.replace('\\', "/");
        let name = name.trim_start_matches('/');
        let folder = self.index_of(name);
        let mut parent = name;
        while let Some((shorter, _)) = parent.rsplit_once('/') {
            self.index_of(shorter);
            parent = shorter;
        }
        Some(folder)
    }

    pub fn index_of(&mut self, name: &str) -> usize {
        if let Some(i) = self.folders.iter().position(|f| f == name) {
            return i;
        }
        self.folders.push(name.to_string());
        self.folders.len() - 1
    }
}

pub fn wrong_format() -> anyhow::Error {
    fail(
        "Data is not formatted correctly. Please check your import file and \
         try again.",
    )
}

pub fn new_login() -> Value {
    json!({ "type": 1, "name": null, "notes": null, "fields": [], "login": {} })
}

pub fn is_blank(value: &Value) -> bool {
    value.as_str().is_none_or(|s| s.trim().is_empty())
}

// the text, or null when it is blank
pub fn or_null(text: &str) -> Value {
    if text.trim().is_empty() {
        Value::Null
    } else {
        text.into()
    }
}

pub fn add_note(item: &mut Value, text: &str) {
    let notes = item["notes"].as_str().unwrap_or_default();
    item["notes"] = format!("{notes}{text}").into();
}

// a custom field, or a line of the notes when the value is too long for one
pub fn add_field(item: &mut Value, name: &str, value: &str, kind: u8) {
    if value.trim().is_empty() {
        return;
    }
    let name = if name.trim().is_empty() { "" } else { name };
    if value.encode_utf16().count() > 200
        || value.trim().contains(['\r', '\n'])
    {
        add_note(item, &format!("{name}: {}\n", lines(value).join("\n")));
        return;
    }
    push_field(item, name, value, kind);
}

// a custom field, whatever it holds
pub fn push_field(item: &mut Value, name: &str, value: &str, kind: u8) {
    if !item["fields"].is_array() {
        item["fields"] = json!([]);
    }
    let field = json!({ "type": kind, "name": name, "value": value });
    item["fields"].as_array_mut().unwrap().push(field);
}

pub fn plain(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        Value::Object(parts) => {
            let parts: Vec<String> = parts
                .values()
                .map(plain)
                .filter(|part| !part.is_empty())
                .collect();
            parts.join(", ")
        }
        other => other.to_string(),
    }
}

// sets what is still blank, and says whether it did
pub fn fill(
    item: &mut Value,
    section: &str,
    key: &str,
    value: impl Into<Value>,
) -> bool {
    if !is_blank(&item[section][key]) {
        return false;
    }
    item[section][key] = value.into();
    true
}

pub fn become_type(item: &mut Value, ty: u8) {
    item["type"] = ty.into();
    let section = if ty == CARD { "card" } else { "identity" };
    item[section] = json!({});
}

pub fn set_card_number(item: &mut Value, number: &str) {
    item["card"]["number"] = or_null(number);
    item["card"]["brand"] = brand(number).into();
}

fn brand(number: &str) -> Option<&'static str> {
    let prefix =
        |length| number.get(..length).and_then(|digits| digits.parse().ok());
    let (two, three, four, six): (u32, u32, u32, u32) = (
        prefix(2)?,
        prefix(3).unwrap_or(0),
        prefix(4).unwrap_or(0),
        prefix(6).unwrap_or(0),
    );
    let is_mastercard = number.len() == 16
        && number.bytes().all(|b| b.is_ascii_digit())
        && ((51..=55).contains(&two) || (2221..=2720).contains(&four));
    if number.starts_with('4') {
        Some("Visa")
    } else if is_mastercard {
        Some("Mastercard")
    } else if two == 34 || two == 37 {
        Some("Amex")
    } else if four == 6011
        || two == 65
        || (622_126..=622_925).contains(&six)
        || (622_644..=622_649).contains(&six)
    {
        Some("Discover")
    } else if two == 36 || (300..=305).contains(&three) {
        Some("Diners Club")
    } else if (3528..=3589).contains(&four) {
        Some("JCB")
    } else {
        None
    }
}

// sets the fields of a section from columns
pub fn copy(
    item: &mut Value,
    section: &str,
    row: &Row,
    columns: &[(&str, &str)],
) {
    for (key, column) in columns {
        item[section][*key] = or_null(row.text(column));
    }
}

pub fn copy_others(item: &mut Value, row: &Row, known: &[&str]) {
    for (name, value) in &row.cells {
        if !known.contains(&name.as_str()) {
            add_field(item, name, value, TEXT);
        }
    }
}

// as JavaScript's toUTCString
pub fn utc_string(seconds: i64) -> Option<String> {
    let time = jiff::Timestamp::from_second(seconds).ok()?;
    Some(time.strftime("%a, %d %b %Y %H:%M:%S GMT").to_string())
}

pub fn lines(text: &str) -> Vec<&str> {
    text.split('\n')
        .flat_map(|line| line.strip_suffix('\r').unwrap_or(line).split('\r'))
        .collect()
}

pub fn set_uris<'a>(
    item: &mut Value,
    uris: impl IntoIterator<Item = &'a str>,
) {
    item["login"]["uris"] = uris
        .into_iter()
        .map(fix_uri)
        .filter(|uri| !uri.is_empty())
        .map(|uri| json!({ "uri": uri }))
        .collect();
}

fn fix_uri(uri: &str) -> String {
    let uri = uri.trim();
    let uri = if !uri.contains("://") && uri.contains('.') {
        format!("http://{uri}")
    } else {
        uri.to_string()
    };
    uri.chars().take(1000).collect()
}

pub fn name_from_url(url: &str) -> Option<String> {
    let host = super::vault::host_name(url.trim())?;
    Some(host.strip_prefix("www.").unwrap_or(&host).to_string())
}

// "4/27" and "04 / 2027"; false when it is something else
pub fn set_expiration(item: &mut Value, expiration: &str) -> bool {
    let expiration: String =
        expiration.chars().filter(|c| !c.is_whitespace()).collect();
    let Some((month, year)) = expiration.split_once('/') else {
        return false;
    };
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    let month_number = month.parse().unwrap_or(0);
    if !digits(month)
        || !digits(year)
        || month.len() > 2
        || !(1..=12).contains(&month_number)
        || !(year.len() == 2
            || year.len() == 4 && year.starts_with(['1', '2']))
    {
        return false;
    }
    item["card"]["expMonth"] = month_number.to_string().into();
    item["card"]["expYear"] = if year.len() == 2 {
        format!("20{year}").into()
    } else {
        year.into()
    };
    true
}

pub fn set_full_name(item: &mut Value, name: &str) {
    let parts: Vec<&str> = name.split(' ').collect();
    let (first, middle, last) = match parts.as_slice() {
        [first] => (*first, "", String::new()),
        [first, last] => (*first, "", (*last).to_string()),
        [first, middle, last @ ..] => (*first, *middle, last.join(" ")),
        [] => return,
    };
    let names = [
        ("firstName", first),
        ("middleName", middle),
        ("lastName", &last),
    ];
    for (key, name) in names {
        if !name.trim().is_empty() {
            item["identity"][key] = name.into();
        }
    }
}

// a login without a user name, password and URI is a note
pub fn to_note_if_empty(item: &mut Value) {
    let login = &item["login"];
    if item["type"] == 1
        && is_blank(&login["username"])
        && is_blank(&login["password"])
        && array(&login["uris"]).is_empty()
    {
        to_note(item);
    }
}

pub fn to_note(item: &mut Value) {
    item["type"] = 2.into();
    item["secureNote"] = json!({ "type": 0 });
}

pub struct Row {
    pub cells: Vec<(String, String)>,
    // cells after the last named column
    pub extra: Vec<String>,
}

impl Row {
    pub fn get(&self, name: &str) -> Option<&str> {
        let cell = self.cells.iter().find(|(column, _)| column == name);
        cell.map(|(_, value)| value.as_str())
    }

    // a missing column is empty
    pub fn text(&self, name: &str) -> &str {
        self.get(name).unwrap_or_default()
    }

    // the first of the columns that is not blank
    pub fn first(&self, names: &[&str]) -> &str {
        let mut cells = names.iter().map(|name| self.text(name));
        cells
            .find(|cell| !cell.trim().is_empty())
            .unwrap_or_default()
    }
}

pub fn csv_with_header(text: &str) -> anyhow::Result<Vec<Row>> {
    with_header(csv_rows(text)?)
}

pub fn with_header(rows: Vec<Vec<String>>) -> anyhow::Result<Vec<Row>> {
    let mut rows = rows.into_iter();
    let header = rows.next().ok_or_else(wrong_format)?;
    let rows: Vec<Row> = rows
        .map(|mut row| {
            let extra = row.split_off(row.len().min(header.len()));
            let cells = header.iter().cloned().zip(row).collect();
            Row { cells, extra }
        })
        .collect();
    if rows.is_empty() {
        return Err(wrong_format());
    }
    Ok(rows)
}

pub fn csv_rows(text: &str) -> anyhow::Result<Vec<Vec<String>>> {
    // programs in some languages separate with other characters: take the one
    // that gives the most even rows, then the longest
    let mut best: Option<(usize, usize, u8)> = None;
    for delimiter in *b",\t|;" {
        let rows = csv_rows_by(text, delimiter)?;
        let sample = &rows[..rows.len().min(10)];
        let cells: usize = sample.iter().map(Vec::len).sum();
        let uneven: usize = sample
            .windows(2)
            .map(|pair| pair[0].len().abs_diff(pair[1].len()))
            .sum();
        let is_better = best
            .is_none_or(|(least, most, _)| uneven <= least && cells > most);
        if cells * 100 > sample.len() * 199 && is_better {
            best = Some((uneven, cells, delimiter));
        }
    }
    csv_rows_by(text, best.map_or(b',', |(_, _, delimiter)| delimiter))
}

pub fn csv_rows_by(
    text: &str,
    delimiter: u8,
) -> anyhow::Result<Vec<Vec<String>>> {
    let text = lines(text).join("\n");
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .delimiter(delimiter)
        .from_reader(text.trim().as_bytes());
    let rows = reader
        .records()
        .map(|row| Ok(row?.iter().map(str::to_string).collect()))
        .collect::<Result<Vec<_>, csv::Error>>()
        .map_err(|_| wrong_format())?;
    if rows.is_empty() {
        return Err(wrong_format());
    }
    Ok(rows)
}

pub fn run(line: &Line, mut vault: Vault) -> anyhow::Result<Response> {
    let organization = line.value("organizationid");
    if let Some(org) = organization {
        vault.require_import_access(org)?;
    }
    if line.flag("formats") {
        let formats = names().join("\n");
        return Ok(Response::Message {
            title: "Supported input formats:".to_string(),
            message: Some(formats.clone()),
            raw: Some(formats),
        });
    }
    let format = line
        .arg(0)
        .ok_or_else(|| fail("`format` was not provided."))?;
    if format == "onepassword" {
        return Err(fail(
            "1Password (direct) signs in to the vendor instead of reading a \
             file, so it cannot be imported with the CLI.",
        ));
    }
    let path = line
        .arg(1)
        .filter(|path| !path.is_empty())
        .ok_or_else(|| fail("`filepath` was not provided."))?;
    let format = match (format, path.to_lowercase().rsplit_once('.')) {
        ("keeper", Some((_, "csv"))) => "keepercsv",
        ("keeper", Some((_, "json"))) => "keeperjson",
        ("keeper", _) => return Err(fail(
            "Cannot determine Keeper file type. Use a .csv or .json file.",
        )),
        (format, _) => format,
    };
    let mut import = Import {
        for_organization: organization.is_some(),
        ..Import::default()
    };
    if format == "keepasskdbx" {
        let file = read_file(std::path::Path::new(path))
            .map_err(|_| fail(&format!("Could not read file: {path}")))?;
        if file.is_empty() {
            return Err(fail("Import file was empty."));
        }
        let password = file_password(line)?;
        let key_file = line
            .value("keyfile")
            .map(|path| read_file(std::path::Path::new(path)))
            .transpose()?;
        kdbx::read(&mut import, &file, &password, key_file.as_deref())?;
        submit(&mut vault, &import, organization)?;
        vault.store.sync()?;
        let count = import.items.len();
        return Ok(message(&format!("Imported {count} item(s) from {path}")));
    }
    let text = file_text(format, path)?;
    if text.is_empty() {
        return Err(fail("Import file was empty."));
    }
    match format {
        "bitwardenjson" | "bitwardenpasswordprotected" => {
            bitwarden_json(&mut import, &text, line, &vault)?;
        }
        _ => {
            let parser = parser(format)
                .ok_or_else(|| fail("Proper importer type required."))?;
            parser(&mut import, &text)?;
        }
    }
    check(&import)?;
    submit(&mut vault, &import, organization)?;
    vault.store.sync()?;

    let title = format!("Imported {path}");
    if import.skipped.is_empty() {
        return Ok(message(&title));
    }
    let skipped: Vec<String> = import
        .skipped
        .iter()
        .map(|(name, reason)| {
            let name = if name.trim().is_empty() {
                "(unidentified item)"
            } else {
                name
            };
            format!("  - {name}: {reason}")
        })
        .collect();
    let details = format!(
        "{} item(s) could not be imported and were skipped:\n{}",
        skipped.len(),
        skipped.join("\n")
    );
    Ok(Response::Message {
        title,
        message: Some(details.clone()),
        raw: Some(details),
    })
}

fn parsers() -> impl Iterator<Item = &'static (&'static str, Parser)> {
    FORMATS.into_iter().flatten()
}

fn parser(format: &str) -> Option<Parser> {
    parsers()
        .find(|(name, _)| *name == format)
        .map(|(_, parser)| *parser)
}

fn names() -> Vec<&'static str> {
    let mut names: Vec<&str> = parsers()
        .map(|(name, _)| *name)
        .chain(["bitwardenjson", "keepasskdbx", "keeper"])
        .collect();
    names.sort_unstable();
    names
}

fn file_text(format: &str, path: &str) -> anyhow::Result<String> {
    let path = std::path::Path::new(path);
    let extension = path.extension().and_then(|ext| ext.to_str());
    let inside = match (format, extension) {
        ("1password1pux", Some("1pux")) => Some("export.data"),
        ("protonpass", Some("zip")) => Some("Proton Pass/data.json"),
        _ => None,
    };
    let bytes = read_file(path)?;
    let bytes = match inside {
        None => bytes,
        Some(name) => {
            let mut archive =
                zip::ZipArchive::new(std::io::Cursor::new(bytes))
                    .map_err(|_| wrong_format())?;
            let mut file =
                archive.by_name(name).map_err(|_| wrong_format())?;
            let mut content = vec![];
            std::io::Read::read_to_end(&mut file, &mut content)?;
            content
        }
    };
    let text = String::from_utf8_lossy(&bytes);
    Ok(text.strip_prefix('\u{feff}').unwrap_or(&text).to_string())
}

fn check(import: &Import) -> anyhow::Result<()> {
    if import.items.is_empty() && import.folders.is_empty() {
        return Err(fail("Nothing was imported."));
    }
    let is_bad = |item: &Value| {
        (item["name"].is_null() || item["name"] == "--")
            && item["type"] == 1
            && is_blank(&item["login"]["password"])
    };
    let items = &import.items;
    let samples = [items.first(), items.get(items.len() / 2), items.last()];
    if samples.iter().all(|item| item.is_some_and(is_bad)) {
        return Err(wrong_format());
    }
    if import.for_organization && import.relations.len() < items.len() {
        return Err(fail("File contains unassigned items."));
    }
    Ok(())
}

fn submit(
    vault: &mut Vault,
    import: &Import,
    organization: Option<&str>,
) -> anyhow::Result<()> {
    let mut items = vec![];
    for item in &import.items {
        let mut item = item.clone();
        item["organizationId"] = organization.into();
        let mut body =
            vault.encrypt_item(&merge(&item, &Value::Null), &Value::Null)?;
        body["archivedDate"] = item["archivedDate"].clone();
        items.push(body);
    }
    let owner = json!({ "organizationId": organization });
    let folders = import
        .folders
        .iter()
        .map(|name| {
            Ok(json!({
                "name": vault.encrypt_for(&owner, name)?,
                "organizationId": organization,
            }))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let relations: Vec<Value> = import
        .relations
        .iter()
        .map(|(item, folder)| json!({ "key": item, "value": folder }))
        .collect();
    let mut body = json!({
        "ciphers": items,
        "folders": [],
        "folderRelationships": [],
    });
    let kind = if organization.is_some() {
        "collection"
    } else {
        "folder"
    };
    body[format!("{kind}s")] = folders.into();
    body[format!("{kind}Relationships")] = relations.into();
    let path = organization.map_or_else(
        || "/ciphers/import".to_string(),
        |org| format!("/ciphers/import-organization?organizationId={org}"),
    );
    vault
        .store
        .request("POST", &path, Some(&body))
        .map(|_| ())
        .map_err(|e| match e.downcast_ref::<HttpError>() {
            Some(error) => rejected(import, error).unwrap_or(e),
            None => e,
        })
}

// which items the server refused: Ciphers[3].Login.Uris[0]
fn rejected(import: &Import, error: &HttpError) -> Option<anyhow::Error> {
    let mut messages = vec![];
    for (key, value) in error.body["validationErrors"].as_object()? {
        let (kind, rest) = key.split_once('[')?;
        let i: usize = rest.split(']').next()?.parse().ok()?;
        let value = array(value)
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(",");
        let (prefix, kind, name) = match kind {
            "Ciphers" => {
                let item = import.items.get(i)?;
                let kinds = ["Login", "SecureNote", "Card", "Identity"];
                let ty = usize::try_from(item["type"].as_u64()?).ok()?;
                (
                    format!("[{}] ", i + 1),
                    *kinds.get(ty.checked_sub(1)?).unwrap_or(&"SshKey"),
                    item["name"].as_str()?,
                )
            }
            "Folders" => {
                (String::new(), "Folder", import.folders.get(i)?.as_str())
            }
            "Collections" => {
                (String::new(), "Collection", import.folders.get(i)?.as_str())
            }
            _ => continue,
        };
        messages.push(format!("{prefix}[{kind}] \"{name}\": {value}"));
    }
    (!messages.is_empty()).then(|| fail(&messages.join("\n\n")))
}

fn bitwarden_csv(import: &mut Import, text: &str) -> anyhow::Result<()> {
    for row in csv_with_header(text)? {
        let cell = |name| row.text(name);
        let either =
            |a, b| if cell(a).is_empty() { cell(b) } else { cell(a) };
        if import.for_organization {
            for collection in cell("collections").split(',') {
                import.next_in_folder(collection);
            }
        } else {
            import.next_in_folder(cell("folder"));
        }
        let mut item = new_login();
        item["name"] = or_null(cell("name"));
        item["notes"] = or_null(cell("notes"));
        item["favorite"] = (!import.for_organization
            && !["", "0"].contains(&cell("favorite").trim()))
        .into();
        item["reprompt"] =
            super::parse_int(cell("reprompt")).unwrap_or(0).into();
        item["archivedDate"] = or_null(cell("archivedDate"));
        for line in lines(cell("fields")) {
            if let Some((name, value)) = line.rsplit_once(": ") {
                let value = if value.is_empty() {
                    Value::Null
                } else {
                    value.into()
                };
                item["fields"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({ "type": 0, "name": name, "value": value }));
            }
        }
        if cell("type").eq_ignore_ascii_case("note") {
            to_note(&mut item);
        } else {
            item["login"] = json!({
                "username": or_null(either("login_username", "username")),
                "password": or_null(either("login_password", "password")),
                "totp": or_null(either("login_totp", "totp")),
            });
            // the cell is itself a line of CSV
            let uris = either("login_uri", "uri");
            if !uris.trim().is_empty() {
                let uris = csv_rows(uris)?.remove(0);
                set_uris(&mut item, uris.iter().map(String::as_str));
            }
        }
        import.push(item);
    }
    Ok(())
}

fn bitwarden_json(
    import: &mut Import,
    text: &str,
    line: &Line,
    vault: &Vault,
) -> anyhow::Result<()> {
    let mut json: Value =
        serde_json::from_str(text).map_err(|_| wrong_format())?;
    if json["passwordProtected"] == true {
        let text = decrypt_export(&json, line)?;
        json = serde_json::from_str(&text).map_err(|_| wrong_format())?;
    }
    if !json["items"].is_array() {
        return Err(wrong_format());
    }
    let encrypted = json["encrypted"] == true;
    if encrypted {
        vault.check_export_key(
            &json["encKeyValidation_DO_NOT_EDIT"],
            line.value("organizationid"),
        )?;
    }

    let from_organization = json["collections"].is_array();
    let folders = array(
        &json[if from_organization {
            "collections"
        } else {
            "folders"
        }],
    );
    let mut indexes = std::collections::HashMap::new();
    if from_organization == import.for_organization {
        for folder in folders {
            let mut name =
                folder["name"].as_str().unwrap_or_default().to_string();
            if encrypted {
                name = decrypt(&name, vault.owner_key(folder)?)?;
            }
            let id = folder["id"].as_str().unwrap_or_default();
            indexes.insert(id.to_string(), import.folders.len());
            import.folders.push(name);
        }
    }

    for item in array(&json["items"]) {
        let mut plain = item.clone();
        if encrypted {
            plain["organizationId"] = line.value("organizationid").into();
            plain = vault.decrypt_item(&plain)?;
        }
        let parents = if import.for_organization {
            array(&item["collectionIds"]).to_vec()
        } else {
            vec![item["folderId"].clone()]
        };
        for parent in parents {
            let index = parent.as_str().and_then(|id| indexes.get(id));
            if let Some(index) = index {
                import.relations.push((import.items.len(), *index));
            }
        }
        plain["folderId"] = Value::Null;
        if let Some(history) = plain["passwordHistory"].as_array_mut() {
            history.truncate(5);
        }
        import.push(plain);
    }
    Ok(())
}

fn decrypt_export(json: &Value, line: &Line) -> anyhow::Result<String> {
    let (Some(salt), Some(check), Some(data)) = (
        json["salt"].as_str(),
        json["encKeyValidation_DO_NOT_EDIT"].as_str(),
        json["data"].as_str(),
    ) else {
        return Err(wrong_format());
    };
    let kdf = store::kdf_from(json, "kdfType", "kdf")
        .ok()
        .filter(store::Kdf::is_within_limits)
        .ok_or_else(|| {
            fail(
                "This file uses unsupported encryption settings and cannot be \
                 imported.",
            )
        })?;
    let password = file_password(line)?;
    let key = kdf.export_key(salt, &password)?;
    decrypt(check, &key).map_err(|_| wrong_password())?;
    decrypt(data, &key)
}

pub fn wrong_password() -> anyhow::Error {
    fail(
        "Invalid file password, please use the password you entered when you \
         created the export file.",
    )
}

pub fn file_password(line: &Line) -> anyhow::Result<String> {
    if let Some(password) = given_password(line, None, true)? {
        return Ok(password);
    }
    if !super::interactive(line) {
        return Err(fail(NOT_A_FILE_PASSWORD));
    }
    prompt("Import file password:", true)
}

#[cfg(test)]
pub mod test {
    use super::*;

    pub fn parse(format: &str, text: &str) -> Import {
        let mut import = Import::default();
        parser(format).unwrap()(&mut import, text).unwrap();
        import
    }

    #[test]
    fn reads_bitwarden_csv() {
        let import = parse(
            "bitwardencsv",
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,\
             login_username,login_password,login_totp\r\n\
             A/B,1,login,Site,,\"a: b\nc: \",1,\"a.com,https://b.com\",u,p,\r\n\
             ,,note,Note,text,,0,,,,",
        );
        assert_eq!(import.folders, ["A/B", "A"]);
        assert_eq!(import.relations, [(0, 0)]);
        let login = &import.items[0];
        assert_eq!(login["favorite"], true);
        assert_eq!(login["fields"][0]["name"], "a");
        assert_eq!(login["fields"][1]["value"], Value::Null);
        assert_eq!(login["login"]["uris"][0]["uri"], "http://a.com");
        assert_eq!(login["login"]["uris"][1]["uri"], "https://b.com");
        assert_eq!(import.items[1]["type"], 2);
    }

    #[test]
    fn helpers_work_like_bw() {
        let mut item = new_login();
        assert!(set_expiration(&mut item, "04 / 27"));
        assert_eq!(item["card"], json!({"expMonth": "4", "expYear": "2027"}));
        assert!(!set_expiration(&mut item, "13/27"));
        set_full_name(&mut item, "Ann Maria van Dam");
        assert_eq!(item["identity"]["middleName"], "Maria");
        assert_eq!(item["identity"]["lastName"], "van Dam");
        add_field(&mut item, "pin", "1", HIDDEN);
        add_field(&mut item, "long", "a\r\nb", TEXT);
        assert_eq!(item["fields"][0]["type"], 1);
        assert_eq!(item["notes"], "long: a\nb\n");
        assert_eq!(lines("a\r\nb\rc\nd"), ["a", "b", "c", "d"]);
        assert_eq!(
            name_from_url("https://www.a.com/x").as_deref(),
            Some("a.com")
        );
    }
}
