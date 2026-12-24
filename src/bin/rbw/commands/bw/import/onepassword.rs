use anyhow::Context as _;
use serde_json::{json, Value};

use super::{
    add_field, become_type, csv_rows, fill, is_blank, lines, new_login,
    or_null, plain, set_card_number, set_full_name, set_uris, to_note,
    to_note_if_empty, utc_string, with_header, wrong_format, Formats, Import,
    Row, BOOLEAN, CARD, HIDDEN, IDENTITY, TEXT,
};
use crate::commands::bw::vault::array;

pub const FORMATS: Formats = &[
    ("1password1pif", one_pif),
    ("1password1pux", one_pux),
    ("1passwordmaccsv", |i, t| csv(i, t, mac_type)),
    ("1passwordwincsv", |i, t| csv(i, t, win_type)),
];

const LOGIN: u8 = 1;
const SSH_KEY: u8 = 5;

// where the parts of a person go
const PERSON: [(&str, &str); 7] = [
    ("firstname", "firstName"),
    ("lastname", "lastName"),
    ("initial", "middleName"),
    ("defphone", "phone"),
    ("company", "company"),
    ("email", "email"),
    ("username", "username"),
];

fn csv(
    import: &mut Import,
    text: &str,
    type_of: fn(&Row) -> u8,
) -> anyhow::Result<()> {
    const PERSON: [(&str, &str); 7] = [
        ("first name", "firstName"),
        ("initial", "middleName"),
        ("last name", "lastName"),
        ("username", "username"),
        ("email", "email"),
        ("default phone", "phone"),
        ("company", "company"),
    ];
    const SKIPPED: [&str; 9] = [
        "ainfo",
        "autosubmit",
        "notesplain",
        "ps",
        "scope",
        "tags",
        "title",
        "uuid",
        "notes",
    ];

    // quotes are escaped with a backslash
    let mut rows = csv_rows(&text.replace("\\\"", "\"\""))?;
    let original = rows[0].clone();
    for name in &mut rows[0] {
        *name = name.to_lowercase();
    }
    for row in with_header(rows)? {
        if row.text("title").trim().is_empty() {
            continue;
        }
        let mut item = new_login();
        item["name"] = row.text("title").into();
        let notes = [row.first(&["notesplain"]), row.first(&["notes"])];
        item["notes"] = format!("{}\n{}\n", notes[0], notes[1]).into();
        let ty = type_of(&row);
        if ty != LOGIN {
            become_type(&mut item, ty);
        }
        let mut email = "";
        for ((name, value), original) in row.cells.iter().zip(&original) {
            if value.trim().is_empty() {
                continue;
            }
            let done = match ty {
                CARD => add_to_card(&mut item, name, value),
                IDENTITY => PERSON.iter().any(|(part, key)| {
                    name.contains(part)
                        && fill(&mut item, "identity", key, value.as_str())
                }),
                _ => add_to_login(&mut item, name, value),
            };
            if done
                || SKIPPED.contains(&name.as_str())
                || name.starts_with("section:")
                || name.starts_with("section ")
            {
                continue;
            }
            if name == "email" && ty == LOGIN && email.is_empty() {
                email = value;
                continue;
            }
            if name == "type"
                && ["Login", "Secure Note", "Credit Card", "Identity"]
                    .contains(&value.as_str())
            {
                continue;
            }
            if name == "created date" || name == "modified date" {
                let date = value.trim().parse().ok().and_then(utc_string);
                let name = format!("1Password {original}");
                add_field(&mut item, &name, &date.unwrap_or_default(), TEXT);
                continue;
            }
            let is_secret = ["password", "key", "secret"]
                .iter()
                .any(|word| name.contains(word));
            let kind = if is_secret { HIDDEN } else { TEXT };
            add_field(&mut item, original, value, kind);
        }
        // an email address is the user name when there is no other
        if email.contains("://")
            || !fill(&mut item, "login", "username", or_null(email))
        {
            add_field(&mut item, "email", email, TEXT);
        }
        to_note_if_empty(&mut item);
        import.push(item);
    }
    Ok(())
}

fn mac_type(row: &Row) -> u8 {
    match row.text("type") {
        "Credit Card" => CARD,
        "Identity" => IDENTITY,
        _ => LOGIN,
    }
}

// the columns are named after sections: "credit card 1: number"
fn win_type(row: &Row) -> u8 {
    let has = |suffixes: &[&str]| {
        row.cells.iter().any(|(name, value)| {
            !value.trim().is_empty()
                && suffixes.iter().any(|suffix| {
                    name.split_once(": ").is_some_and(|(section, name)| {
                        section.ends_with(|c: char| c.is_ascii_digit())
                            && name.starts_with(suffix)
                    })
                })
        })
    };
    if has(&["first name", "initial", "last name", "email"]) {
        IDENTITY
    } else if has(&["number"]) && has(&["expiry date"]) {
        CARD
    } else {
        LOGIN
    }
}

fn add_to_login(item: &mut Value, name: &str, value: &str) -> bool {
    match name {
        "username" | "password" => fill(item, "login", name, value),
        "url" | "urls" if array(&item["login"]["uris"]).is_empty() => {
            set_uris(item, lines(value));
            true
        }
        _ => false,
    }
}

fn add_to_card(item: &mut Value, name: &str, value: &str) -> bool {
    if name.contains("verification number") {
        return fill(item, "card", "code", value);
    }
    if name.contains("number") && is_blank(&item["card"]["number"]) {
        set_card_number(item, value);
        return true;
    }
    if name.contains("cardholder name") {
        return fill(item, "card", "cardholderName", value);
    }
    if !name.contains("expiry date") || !is_blank(&item["card"]["expYear"]) {
        return false;
    }
    // 01/2030, or 01/31/2030 from Windows
    let parts: Vec<&str> = value.split('/').collect();
    let ([month, year] | [month, _, year]) = parts.as_slice() else {
        return false;
    };
    let month = month.strip_prefix('0').unwrap_or(month);
    item["card"]["expMonth"] = or_null(month);
    item["card"]["expYear"] = year.chars().take(4).collect::<String>().into();
    true
}

// lines of JSON between lines of separators
fn one_pif(import: &mut Import, text: &str) -> anyhow::Result<()> {
    for line in lines(text).into_iter().filter(|l| l.starts_with('{')) {
        let source: Value =
            serde_json::from_str(line).map_err(|_| wrong_format())?;
        if source["trashed"] == true {
            continue;
        }
        let mut item = new_login();
        // exported on Windows from an OPVault
        let is_opvault = !is_blank(&source["hmac"]);
        let details = if is_opvault {
            let overview = &source["overview"];
            item["name"] = overview["title"].clone();
            set_uris(&mut item, texts(&overview["URLs"], "u"));
            let details = &source["details"];
            if !is_blank(&details["ccnum"]) || !is_blank(&details["cvv"]) {
                become_type(&mut item, CARD);
            } else if !is_blank(&details["firstname"])
                || !is_blank(&details["address1"])
            {
                become_type(&mut item, IDENTITY);
            }
            details
        } else {
            item["name"] = source["title"].clone();
            let favorite = &source["openContents"]["faveIndex"];
            item["favorite"] =
                favorite.as_f64().is_some_and(|i| i != 0.0).into();
            match source["typeName"].as_str().unwrap_or_default() {
                "securenotes.SecureNote" => to_note(&mut item),
                "wallet.financial.CreditCard" => {
                    become_type(&mut item, CARD);
                }
                "identities.Identity"
                | "wallet.government.DriversLicense"
                | "wallet.government.Passport" => {
                    become_type(&mut item, IDENTITY);
                }
                _ => {}
            }
            &source["secureContents"]
        };
        if item["type"] == LOGIN {
            item["login"]["password"] =
                or_null(details["password"].as_str().unwrap_or_default());
            let mut uris = texts(&details["URLs"], "url");
            if uris.is_empty() {
                uris.extend(source["location"].as_str());
            }
            if !uris.is_empty() {
                set_uris(&mut item, uris);
            }
        }
        let notes = details["notesPlain"].as_str().unwrap_or_default();
        if !notes.trim().is_empty() {
            let notes = lines(notes).join("\n");
            item["notes"] = format!("{notes}\n").into();
        }
        item["passwordHistory"] = history(&details["passwordHistory"]);
        for field in array(&details["fields"]) {
            let id = field["designation"].as_str();
            add_pif_field(
                &mut item,
                field,
                id,
                &field["value"],
                &field["name"],
            );
        }
        for section in array(&details["sections"]) {
            for field in array(&section["fields"]) {
                let id = field["n"].as_str();
                add_pif_field(&mut item, field, id, &field["v"], &field["t"]);
            }
        }
        to_note_if_empty(&mut item);
        import.push(item);
    }
    Ok(())
}

fn texts<'a>(list: &'a Value, key: &str) -> Vec<&'a str> {
    array(list)
        .iter()
        .filter_map(|entry| entry[key].as_str())
        .collect()
}

fn add_pif_field(
    item: &mut Value,
    field: &Value,
    id: Option<&str>,
    value: &Value,
    name: &Value,
) {
    let id = id.unwrap_or_default();
    if id == "address" && item["type"] == IDENTITY {
        add_address(item, value);
        return;
    }
    let mut text = plain(value);
    if field["k"] == "date" {
        text = value.as_i64().and_then(utc_string).unwrap_or(text);
    }
    if text.trim().is_empty() {
        return;
    }
    let done = if item["type"] == LOGIN {
        match id {
            "username" | "password" => fill(item, "login", id, text.as_str()),
            _ if id.starts_with("TOTP_") => {
                fill(item, "login", "totp", text.as_str())
            }
            _ => false,
        }
    } else if item["type"] == CARD {
        add_card_part(item, id, &text)
    } else {
        item["type"] == IDENTITY && add_person_part(item, id, &text)
    };
    let name = name.as_str().filter(|name| !name.trim().is_empty());
    let name = name.unwrap_or("no_name");
    if done || name == "password" && is_in_history(item, &text) {
        return;
    }
    let kind = if field["k"] == "concealed" {
        HIDDEN
    } else {
        TEXT
    };
    add_field(item, name, &text, kind);
}

fn add_card_part(item: &mut Value, id: &str, text: &str) -> bool {
    match id {
        "ccnum" if is_blank(&item["card"]["number"]) => {
            set_card_number(item, text);
            true
        }
        "cvv" => fill(item, "card", "code", text),
        "cardholder" => fill(item, "card", "cardholderName", text),
        // 203001
        "expiry" if text.len() == 6 && text.is_ascii() => {
            let month = &text[4..];
            let month = month.strip_prefix('0').unwrap_or(month);
            fill(item, "card", "expMonth", month)
                && fill(item, "card", "expYear", &text[..4])
        }
        "type" => true,
        _ => false,
    }
}

fn add_person_part(item: &mut Value, id: &str, text: &str) -> bool {
    let key = PERSON.iter().find(|(part, _)| *part == id);
    key.is_some_and(|(_, key)| fill(item, "identity", key, text))
}

fn add_address(item: &mut Value, address: &Value) {
    let text = |key: &str| address[key].as_str().unwrap_or_default();
    let parts = [
        ("address1", text("street")),
        ("city", text("city")),
        ("postalCode", text("zip")),
        ("state", text("state")),
    ];
    for (key, part) in parts {
        item["identity"][key] = or_null(part);
    }
    item["identity"]["country"] = or_null(&text("country").to_uppercase());
}

fn history(entries: &Value) -> Value {
    let mut entries: Vec<(i64, &str)> = array(entries)
        .iter()
        .filter_map(|e| Some((e["time"].as_i64()?, e["value"].as_str()?)))
        .filter(|(_, password)| !password.trim().is_empty())
        .collect();
    entries.sort_by_key(|(time, _)| std::cmp::Reverse(*time));
    entries
        .into_iter()
        .take(5)
        .filter_map(|(time, password)| {
            // in seconds, or in milliseconds when it is long
            let time = if time >= 1_000_000_000_000 {
                jiff::Timestamp::from_millisecond(time)
            } else {
                jiff::Timestamp::from_second(time)
            };
            let time = format!("{:.3}", time.ok()?);
            Some(json!({ "lastUsedDate": time, "password": password }))
        })
        .collect()
}

fn is_in_history(item: &Value, password: &str) -> bool {
    let history = array(&item["passwordHistory"]);
    history.iter().any(|old| old["password"] == *password)
}

fn one_pux(import: &mut Import, text: &str) -> anyhow::Result<()> {
    let data: Value =
        serde_json::from_str(text).map_err(|_| wrong_format())?;
    let vaults = data["accounts"][0]["vaults"]
        .as_array()
        .ok_or_else(wrong_format)?;
    for source in vaults.iter().flat_map(|vault| array(&vault["items"])) {
        match read_pux_item(source) {
            Ok(item) => {
                let tag = source["overview"]["tags"][0].as_str();
                import.next_in_folder(&capitalized(tag.unwrap_or_default()));
                import.push(item);
            }
            Err(reason) => {
                let id = source["uuid"].as_str().unwrap_or_default();
                import.skipped.push((id.to_string(), reason));
            }
        }
    }
    Ok(())
}

fn capitalized(text: &str) -> String {
    let mut result = String::new();
    let mut in_word = false;
    for c in text.trim().chars() {
        let starts = !in_word && (c.is_ascii_alphanumeric() || c == '_');
        in_word = !c.is_whitespace() && (in_word || starts);
        result.push(if starts { c.to_ascii_uppercase() } else { c });
    }
    result
}

fn read_pux_item(source: &Value) -> Result<Value, &'static str> {
    let details = &source["details"];
    if !details.is_object() {
        return Err("could not be imported");
    }
    let mut item = new_login();
    let category = source["categoryUuid"].as_str().unwrap_or_default();
    match category {
        // credit card, bank account
        "002" | "101" => become_type(&mut item, CARD),
        // identity, licenses, membership, passport, rewards, social security
        "004" | "103" | "104" | "105" | "106" | "107" | "108" => {
            become_type(&mut item, IDENTITY);
        }
        // note, software license, email account, medical record
        "003" | "100" | "111" | "113" => to_note(&mut item),
        "114" => {
            item["type"] = SSH_KEY.into();
            item["sshKey"] = json!({});
        }
        _ => {}
    }
    item["favorite"] = (source["favIndex"] == 1).into();
    item["name"] = source["overview"]["title"].clone();
    set_uris(&mut item, texts(&source["overview"]["urls"], "url"));
    item["passwordHistory"] = history(&details["passwordHistory"]);
    for field in array(&details["loginFields"]) {
        let value = field["value"].as_str().unwrap_or_default();
        let id = field["designation"].as_str().unwrap_or_default();
        if ["username", "password"].contains(&id) && !value.is_empty() {
            item["type"] = LOGIN.into();
            item["login"][id] = value.into();
            continue;
        }
        let checked = if value.is_empty() { "false" } else { "true" };
        let (value, kind) = match field["fieldType"].as_str() {
            Some("P") => (value, HIDDEN),
            Some("C") => (checked, BOOLEAN),
            _ => (value, TEXT),
        };
        let name = field["name"].as_str().unwrap_or_default();
        add_field(&mut item, name, value, kind);
    }
    if category == "005" {
        item["login"]["password"] =
            or_null(details["password"].as_str().unwrap_or_default());
    }
    for section in array(&details["sections"]) {
        for field in array(&section["fields"]) {
            add_pux_field(&mut item, category, section, field)?;
        }
    }
    let notes = details["notesPlain"].as_str().unwrap_or_default();
    item["notes"] = or_null(lines(notes).join("\n").trim_end());
    if source["state"] == "archived" {
        item["archivedDate"] = super::super::now().into();
    }
    to_note_if_empty(&mut item);
    Ok(item)
}

fn add_pux_field(
    item: &mut Value,
    category: &str,
    section: &Value,
    field: &Value,
) -> Result<(), &'static str> {
    // {"string": "x"}
    let value = field["value"].as_object().and_then(|v| v.iter().next());
    let Some((kind, value)) = value else {
        return Ok(());
    };
    let id = field["id"].as_str().unwrap_or_default();
    let title = field["title"].as_str().unwrap_or_default();
    if kind == "sshKey" && item["type"] == SSH_KEY {
        let key = value["metadata"]["privateKey"]
            .as_str()
            .or_else(|| value["privateKey"].as_str())
            .unwrap_or_default();
        item["sshKey"] =
            ssh_key(key, "").map_err(|_| "SSH key could not be imported")?;
        return Ok(());
    }
    let mut text = plain(value);
    if kind == "date" {
        text = value.as_i64().and_then(utc_string).unwrap_or(text);
    }
    let provider = value["provider"].as_str().unwrap_or_default();
    if kind == "email" {
        text = value["email_address"].as_str().unwrap_or_default().into();
    }
    if text.is_empty() {
        return Ok(());
    }

    let done = if item["type"] == LOGIN {
        let is_host = category == "110" && id == "url"
            || category == "112" && title == "hostname";
        match title {
            "username" | "password" => {
                fill(item, "login", title, text.as_str())
            }
            "credential" if category == "112" => {
                fill(item, "login", "password", text.as_str())
            }
            _ if id.starts_with("TOTP_") => {
                fill(item, "login", "totp", text.as_str())
            }
            _ if is_host && array(&item["login"]["uris"]).is_empty() => {
                set_uris(item, [text.as_str()]);
                true
            }
            _ => false,
        }
    } else if item["type"] == CARD {
        let id = if category == "101" && id == "owner" {
            "cardholder"
        } else {
            id
        };
        add_card_part(item, id, &text)
    } else if item["type"] == IDENTITY {
        let id = if kind == "email" { "email" } else { id };
        if kind == "address" {
            add_address(item, value);
            return Ok(());
        }
        add_person_part(item, id, &text)
            || add_document_part(item, category, id, &text)
    } else {
        false
    };
    if !(done || title == "password" && is_in_history(item, &text)) {
        if field["guarded"] == true {
            item["reprompt"] = 1.into();
        }
        let section = section["title"].as_str().unwrap_or_default();
        let name = if title.trim().is_empty() {
            section
        } else {
            title
        };
        let kind = if kind == "concealed" { HIDDEN } else { TEXT };
        add_field(item, name, &text, kind);
    }
    add_field(item, "provider", provider, TEXT);
    Ok(())
}

// parts of licenses, passports and cards of clubs that a person has too
fn add_document_part(
    item: &mut Value,
    category: &str,
    id: &str,
    text: &str,
) -> bool {
    let key = match (category, id) {
        ("103" | "106", "fullname")
        | ("104" | "108", "name")
        | ("105" | "107", "member_name") => {
            if !is_blank(&item["identity"]["firstName"]) {
                return false;
            }
            set_full_name(item, text);
            return true;
        }
        ("103", "address") => "address1",
        ("103" | "104", "country") | ("106", "issuing_country") => "country",
        ("103" | "104", "state") => "state",
        ("103", "number") => "licenseNumber",
        ("105", "org_name") | ("107", "company_name") => "company",
        ("105", "phone") => "phone",
        ("106", "number") => "passportNumber",
        ("108", "number") => "ssn",
        _ => return false,
    };
    fill(item, "identity", key, text)
}

pub fn ssh_key(pem: &str, password: &str) -> anyhow::Result<Value> {
    use pkcs8::DecodePrivateKey as _;
    use ssh_key::{private, PrivateKey};

    let key = if pem.contains("OPENSSH") {
        let key = PrivateKey::from_openssh(pem)?;
        if key.is_encrypted() {
            key.decrypt(password)?
        } else {
            key
        }
    } else {
        let bad =
            |_| anyhow::anyhow!("not a private key, or a wrong password");
        let (label, mut der) = pkcs8::SecretDocument::from_pem(pem)
            .map_err(|e| bad(e.into()))?;
        if label == "ENCRYPTED PRIVATE KEY" {
            der = pkcs8::EncryptedPrivateKeyInfo::try_from(der.as_bytes())
                .map_err(bad)?
                .decrypt(password)
                .map_err(bad)?;
        }
        if let Ok(rsa) = rsa::RsaPrivateKey::from_pkcs8_der(der.as_bytes()) {
            return shown(&PrivateKey::from(private::RsaKeypair::try_from(
                rsa,
            )?));
        }
        let info =
            pkcs8::PrivateKeyInfo::try_from(der.as_bytes()).map_err(bad)?;
        anyhow::ensure!(info.algorithm.oid.to_string() == "1.3.101.112");
        // an octet string in the octet string
        let seed = info
            .private_key
            .strip_prefix(&[4, 32])
            .and_then(|seed| seed.try_into().ok())
            .context("not an Ed25519 key")?;
        PrivateKey::from(private::Ed25519Keypair::from_seed(seed))
    };
    shown(&key)
}

fn shown(key: &ssh_key::PrivateKey) -> anyhow::Result<Value> {
    use ssh_key::{HashAlg, LineEnding};

    Ok(json!({
        "privateKey": key.to_openssh(LineEnding::LF)?.as_str(),
        "publicKey": key.public_key().to_openssh()?,
        "keyFingerprint": key.fingerprint(HashAlg::Sha256).to_string(),
    }))
}

#[cfg(test)]
mod test {
    use super::super::test::parse;
    use super::*;

    #[test]
    fn reads_csv_from_mac_and_windows() {
        let import = parse(
            "1passwordmaccsv",
            "title,type,Username,email,URLs,notes,API Key\n\
             A,Login,,e@a.com,\"a.com\nb.com\",\"x \\\"y\\\"\",k",
        );
        let item = &import.items[0];
        assert_eq!(item["login"]["username"], "e@a.com");
        assert_eq!(item["login"]["uris"][1]["uri"], "http://b.com");
        assert_eq!(item["notes"], "\nx \"y\"\n");
        assert_eq!(item["fields"][0]["name"], "API Key");
        assert_eq!(item["fields"][0]["type"], HIDDEN);
        let import = parse(
            "1passwordwincsv",
            "TITLE,Card 1: number,Card 1: expiry date,Card 1: verification \
             number\nA,4111,01/31/2030,9",
        );
        let card = &import.items[0]["card"];
        assert_eq!(card["expMonth"], "1");
        assert_eq!(card["expYear"], "2030");
        assert_eq!(card["code"], "9");
    }

    #[test]
    fn reads_1pif() {
        let import = parse(
            "1password1pif",
            r#"{"title":"A","typeName":"x","location":"a.com","secureContents":{
"#
            .replace("{\n", r#"{"notesPlain":"n","fields":[
                {"designation":"username","value":"u"},
                {"designation":"password","value":"p"}],"sections":[{"fields":
                [{"n":"TOTP_1","v":"t"},{"k":"date","t":"d","v":86400}]}],
                "passwordHistory":[{"value":"old","time":1}]}}"#)
            .replace('\n', "")
            .as_str(),
        );
        let item = &import.items[0];
        assert_eq!(item["login"]["totp"], "t");
        assert_eq!(item["login"]["uris"][0]["uri"], "http://a.com");
        let date = "Fri, 02 Jan 1970 00:00:00 GMT";
        assert_eq!(item["fields"][0]["value"], date);
        let old = &item["passwordHistory"][0];
        assert_eq!(old["lastUsedDate"], "1970-01-01T00:00:01.000Z");
    }

    #[test]
    fn reads_1pux() {
        let field = |id: &str, kind: &str, value: Value| json!({ "id": id, "title": id, "value": { kind: value } });
        let item = |category: &str, fields: Vec<Value>| {
            json!({
                "uuid": "x", "categoryUuid": category,
                "overview": { "title": "A", "tags": ["my tag"] },
                "details": { "sections": [{ "fields": fields }] },
            })
        };
        let data = json!({ "accounts": [{ "vaults": [{ "items": [
            item("106", vec![
                field("fullname", "string", json!("Ann Lee")),
                field("number", "string", json!("7")),
            ]),
            item("002", vec![field("expiry", "monthYear", json!(203_004))]),
            item("114", vec![
                field("key", "sshKey", json!({ "privateKey": "bad" })),
            ]),
        ]}]}]});
        let import = parse("1password1pux", &data.to_string());
        assert_eq!(import.folders, ["My Tag"]);
        assert_eq!(import.items[0]["identity"]["passportNumber"], "7");
        assert_eq!(import.items[1]["card"]["expMonth"], "4");
        let skipped = ("x".to_string(), "SSH key could not be imported");
        assert_eq!(import.skipped, [skipped]);
    }

    #[test]
    fn converts_ssh_keys() {
        // the seed is 32 zero bytes
        let pem = "-----BEGIN PRIVATE KEY-----\n\
            MC4CAQAwBQYDK2VwBCIEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n\
            -----END PRIVATE KEY-----\n";
        let key = ssh_key(pem, "").unwrap();
        let public = key["publicKey"].as_str().unwrap();
        assert!(public.starts_with("ssh-ed25519 "));
        let again = ssh_key(key["privateKey"].as_str().unwrap(), "").unwrap();
        assert_eq!(again, key);
    }
}
