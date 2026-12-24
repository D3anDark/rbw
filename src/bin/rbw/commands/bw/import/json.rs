use serde_json::Value;

use super::{
    add_field, add_note, become_type, copy_others, fail, fill, is_blank,
    new_login, or_null, plain, set_card_number, set_expiration, set_uris,
    to_note, to_note_if_empty, wrong_format, Formats, Import, Row, BOOLEAN,
    CARD, HIDDEN, PASSWORDS, TEXT, URIS,
};
use crate::commands::bw::vault::array;

pub const FORMATS: Formats = &[
    ("avastjson", avast),
    ("fsecurefsk", fsecure),
    ("gnomejson", gnome),
    ("passkyjson", passky),
    ("passmanjson", passman),
    ("passwordbossjson", password_boss),
    ("psonojson", psono),
];

fn read(text: &str) -> anyhow::Result<Value> {
    serde_json::from_str(text).map_err(|_| wrong_format())
}

fn text<'a>(value: &'a Value, name: &str) -> &'a str {
    value[name].as_str().unwrap_or_default()
}

fn avast(import: &mut Import, json: &str) -> anyhow::Result<()> {
    let json = read(json)?;
    if json.is_null() {
        return Err(wrong_format());
    }
    for source in array(&json["logins"]) {
        let mut item = new_login();
        item["name"] = or_null(text(source, "custName"));
        item["notes"] = or_null(text(source, "note"));
        item["login"]["username"] = or_null(text(source, "loginName"));
        item["login"]["password"] = or_null(text(source, "pwd"));
        set_uris(&mut item, [text(source, "url")]);
        import.push(item);
    }
    for source in array(&json["notes"]) {
        let mut item = new_login();
        to_note(&mut item);
        item["name"] = or_null(text(source, "label"));
        item["notes"] = or_null(text(source, "text"));
        import.push(item);
    }
    for source in array(&json["cards"]) {
        let mut item = new_login();
        become_type(&mut item, CARD);
        item["name"] = or_null(text(source, "custName"));
        item["notes"] = or_null(text(source, "note"));
        set_card_number(&mut item, text(source, "cardNumber"));
        item["card"]["cardholderName"] = or_null(text(source, "holderName"));
        item["card"]["code"] = or_null(text(source, "cvv"));
        let date = &source["expirationDate"];
        item["card"]["expMonth"] = or_null(&plain(&date["month"]));
        item["card"]["expYear"] = or_null(&plain(&date["year"]));
        import.push(item);
    }
    Ok(())
}

fn fsecure(import: &mut Import, json: &str) -> anyhow::Result<()> {
    const LOGIN: u8 = 1;
    const CREDIT_CARD: u8 = 2;

    let json = read(json)?;
    let entries = json["data"].as_object().ok_or_else(wrong_format)?;
    for entry in entries.values() {
        let mut item = new_login();
        item["name"] = or_null(text(entry, "service"));
        item["notes"] = or_null(text(entry, "notes"));
        item["favorite"] =
            entry["favorite"].as_i64().is_some_and(|f| f > 0).into();
        if entry["type"] == LOGIN {
            item["login"]["username"] = or_null(text(entry, "username"));
            item["login"]["password"] = or_null(text(entry, "password"));
            set_uris(&mut item, [text(entry, "url")]);
        } else if entry["type"] == CREDIT_CARD {
            become_type(&mut item, CARD);
            item["card"]["cardholderName"] = or_null(text(entry, "username"));
            item["card"]["code"] = or_null(text(entry, "creditCvv"));
            set_card_number(&mut item, text(entry, "creditNumber"));
            let expiry = text(entry, "creditExpiry");
            if !set_expiration(&mut item, expiry) {
                add_field(&mut item, "Expiration", expiry, TEXT);
            }
            add_field(&mut item, "PIN", text(entry, "password"), TEXT);
        } else {
            continue;
        }
        to_note_if_empty(&mut item);
        import.push(item);
    }
    Ok(())
}

fn gnome(import: &mut Import, json: &str) -> anyhow::Result<()> {
    let json = read(json)?;
    let rings = json.as_object().ok_or_else(wrong_format)?;
    if rings.is_empty() {
        return Err(wrong_format());
    }
    for (ring, secrets) in rings {
        for secret in array(secrets) {
            let url = text(secret, "display_name");
            if ring.trim().is_empty() || !url.starts_with("http") {
                continue;
            }
            import.next_in_folder(ring);
            let mut item = new_login();
            let name =
                url.replacen("http://", "", 1).replacen("https://", "", 1);
            item["name"] = name.chars().take(30).collect::<String>().into();
            item["login"]["password"] = or_null(text(secret, "secret"));
            set_uris(&mut item, [url]);
            let attributes = &secret["attributes"];
            item["login"]["username"] =
                or_null(text(attributes, "username_value"));
            for (name, value) in attributes.as_object().into_iter().flatten()
            {
                if !["username_value", "xdg:schema"].contains(&name.as_str())
                {
                    add_field(&mut item, name, &plain(value), TEXT);
                }
            }
            to_note_if_empty(&mut item);
            import.push(item);
        }
    }
    Ok(())
}

fn passky(import: &mut Import, json: &str) -> anyhow::Result<()> {
    let json = read(json)?;
    let records = array(&json["passwords"]);
    if records.is_empty() {
        return Err(wrong_format());
    }
    if json["encrypted"] == true {
        return Err(fail("Unable to import an encrypted passky backup."));
    }
    for record in records {
        let mut item = new_login();
        item["name"] = or_null(text(record, "website"));
        item["notes"] = or_null(text(record, "message"));
        item["login"]["username"] = or_null(text(record, "username"));
        item["login"]["password"] = or_null(text(record, "password"));
        set_uris(&mut item, [text(record, "website")]);
        to_note_if_empty(&mut item);
        import.push(item);
    }
    Ok(())
}

fn passman(import: &mut Import, json: &str) -> anyhow::Result<()> {
    let json = read(json)?;
    if array(&json).is_empty() {
        return Err(wrong_format());
    }
    for source in array(&json) {
        import.next_in_folder(text(&source["tags"][0], "text"));
        let mut item = new_login();
        item["name"] = or_null(text(source, "label"));
        item["login"]["username"] = or_null(text(source, "username"));
        let email = text(source, "email");
        if !email.trim().is_empty()
            && !fill(&mut item, "login", "username", email)
        {
            add_note(&mut item, &format!("Email: {email}\n"));
        }
        add_note(&mut item, text(source, "description"));
        item["login"]["password"] = or_null(text(source, "password"));
        item["login"]["totp"] = or_null(text(&source["otp"], "secret"));
        set_uris(&mut item, [text(source, "url")]);
        for field in array(&source["custom_fields"]) {
            if ["text", "password"].contains(&text(field, "field_type")) {
                let value = plain(&field["value"]);
                add_field(&mut item, text(field, "label"), &value, TEXT);
            }
        }
        to_note_if_empty(&mut item);
        import.push(item);
    }
    Ok(())
}

fn password_boss(import: &mut Import, json: &str) -> anyhow::Result<()> {
    let json = read(json)?;
    if json.is_array() {
        for source in array(&json) {
            import.next_in_folder(text(source, "folder"));
            import.push(boss_item(source));
        }
        return Ok(());
    }

    // the format before 2024
    let sources = json["items"].as_array().ok_or_else(wrong_format)?;
    let mut ids = vec![];
    for folder in array(&json["folders"]) {
        ids.push(&folder["id"]);
        import.folders.push(text(folder, "name").to_string());
    }
    for source in sources {
        let folder = ids.iter().position(|id| **id == source["folder"]);
        if let Some(folder) = folder {
            // the official CLI makes no collections from these folders
            if !import.for_organization {
                import.relations.push((import.items.len(), folder));
            }
        }
        if source["identifiers"].is_object() {
            import.push(old_boss_item(source));
        }
    }
    Ok(())
}

fn boss_item(source: &Value) -> Value {
    const KNOWN: &[&str] = &[
        "customFields",
        "folder",
        "id",
        "itemType",
        "itemTypeName",
        "logoColor",
        "name",
        "notes",
        "tags",
    ];
    const KNOWN_OF_LOGIN: &[&str] = &["password", "totp", "url", "username"];
    const KNOWN_OF_CARD: &[&str] = &[
        "cardNumber",
        "cardType",
        "expirationDate",
        "issueDate",
        "issuingBank",
        "nameOnCard",
        "pin",
        "securityCode",
    ];

    let mut item = new_login();
    item["name"] = or_null(text(source, "name"));
    item["notes"] = or_null(text(source, "notes"));
    let is_card = source["itemTypeName"] == "CreditCard";
    let mut known = if is_card {
        KNOWN_OF_CARD
    } else {
        KNOWN_OF_LOGIN
    }
    .to_vec();
    known.extend(KNOWN);
    if is_card {
        become_type(&mut item, CARD);
        set_card_number(&mut item, text(source, "cardNumber"));
        item["card"]["cardholderName"] = or_null(text(source, "nameOnCard"));
        item["card"]["code"] = or_null(text(source, "securityCode"));
        set_card_date(&mut item, text(source, "expirationDate"));
        for (name, key, kind) in [
            ("Issuing Bank", "issuingBank", TEXT),
            ("Issue Date", "issueDate", TEXT),
            ("PIN", "pin", HIDDEN),
        ] {
            add_field(&mut item, name, &plain(&source[key]), kind);
        }
    } else {
        for key in ["username", "password", "totp"] {
            item["login"][key] = or_null(text(source, key));
        }
        set_uris(&mut item, [text(source, "url")]);
        let email = text(source, "email");
        if !email.trim().is_empty()
            && fill(&mut item, "login", "username", email)
        {
            known.push("email");
        }
    }
    for field in array(&source["customFields"]) {
        let value = plain(&field["value"]);
        add_field(&mut item, text(field, "name"), &value, TEXT);
    }
    let tags: Vec<String> =
        array(&source["tags"]).iter().map(plain).collect();
    add_field(&mut item, "Tags", &tags.join(", "), TEXT);
    for (name, value) in source.as_object().into_iter().flatten() {
        if !known.contains(&name.as_str()) {
            let is_secret = PASSWORDS.contains(&name.to_lowercase().as_str());
            let kind = if is_secret { HIDDEN } else { TEXT };
            add_field(&mut item, name, &plain(value), kind);
        }
    }
    to_note_if_empty(&mut item);
    item
}

fn old_boss_item(source: &Value) -> Value {
    let mut item = new_login();
    item["name"] = or_null(text(source, "name"));
    set_uris(&mut item, [text(source, "login_url")]);
    let is_card = source["type"] == "CreditCard";
    if is_card {
        become_type(&mut item, CARD);
    }
    for (name, value) in source["identifiers"].as_object().unwrap() {
        if name == "custom_fields" {
            for field in array(value) {
                let value = plain(&field["value"]);
                add_field(&mut item, text(field, "name"), &value, TEXT);
            }
            continue;
        }
        let value = plain(value);
        if value.trim().is_empty() || name == "ignoreItemInSecurityScore" {
            continue;
        }
        let no_uris = array(&item["login"]["uris"]).is_empty();
        match name.as_str() {
            "notes" => {
                let notes =
                    value.replace("\\r\\n", "\n").replace("\\n", "\n");
                item["notes"] =
                    format!("{notes}{}", text(&item, "notes")).into();
            }
            "cardNumber" if is_card => set_card_number(&mut item, &value),
            "nameOnCard" if is_card => {
                item["card"]["cardholderName"] = value.into();
            }
            "security_code" if is_card => item["card"]["code"] = value.into(),
            "expires" if is_card => set_card_date(&mut item, &value),
            "cardType" if is_card => {}
            "username" | "email"
                if !is_card && is_blank(&item["login"]["username"]) =>
            {
                item["login"]["username"] = value.into();
            }
            "password" | "totp" if !is_card => {
                item["login"][name] = value.into();
            }
            _ if !is_card && no_uris && URIS.contains(&name.as_str()) => {
                set_uris(&mut item, [value.as_str()]);
            }
            _ => add_field(&mut item, name, &value, TEXT),
        }
    }
    to_note_if_empty(&mut item);
    item
}

fn set_card_date(item: &mut Value, date: &str) {
    let day = date.split('T').next().unwrap_or_default();
    if let Ok(date) = day.parse::<jiff::civil::Date>() {
        item["card"]["expMonth"] = date.month().to_string().into();
        item["card"]["expYear"] = date.year().to_string().into();
    }
}

fn psono(import: &mut Import, json: &str) -> anyhow::Result<()> {
    let json = read(json)?;
    if json.is_null() {
        return Err(wrong_format());
    }
    add_psono_folders(import, array(&json["folders"]), "");
    add_psono_items(import, array(&json["items"]), "");
    Ok(())
}

fn add_psono_folders(import: &mut Import, folders: &[Value], parent: &str) {
    for folder in folders {
        let inner = array(&folder["folders"]);
        let items = array(&folder["items"]);
        let name = text(folder, "name");
        let path = if parent.trim().is_empty() {
            name.to_string()
        } else {
            format!("{parent}/{name}")
        };
        add_psono_folders(import, inner, &path);
        if !items.is_empty() {
            add_psono_items(import, items, &path);
        } else if !inner.is_empty() {
            import.folder(&path);
        }
    }
}

fn add_psono_items(import: &mut Import, sources: &[Value], folder: &str) {
    for source in sources {
        import.next_in_folder(folder);
        import.push(psono_item(source));
    }
}

fn psono_item(source: &Value) -> Value {
    let mut item = new_login();
    let ty = text(source, "type");
    // the names of the parts begin with the type
    let prefix = match ty {
        "website_password"
        | "application_password"
        | "totp"
        | "bookmark"
        | "note"
        | "environment_variables" => ty,
        _ => return item,
    };
    let key = |part: &str| format!("{prefix}_{part}");
    let get = |part: &str| or_null(text(source, &key(part)));
    item["name"] = get("title");
    item["notes"] = get("notes");
    let mut known = vec!["title", "notes"];
    match ty {
        "website_password" | "application_password" => {
            item["login"]["username"] = get("username");
            item["login"]["password"] = get("password");
            known.extend(["username", "password"]);
        }
        "totp" => {
            item["login"]["totp"] = get("code");
            known.push("code");
        }
        "note" | "environment_variables" => to_note(&mut item),
        _ => {}
    }
    if ty == "website_password" || ty == "bookmark" {
        set_uris(&mut item, [text(source, &key("url"))]);
        known.push("url");
    }
    if ty == "website_password" {
        for (part, kind) in [("auto_submit", BOOLEAN), ("url_filter", TEXT)] {
            let name = key(part);
            add_field(&mut item, &name, &plain(&source[&name]), kind);
            known.push(part);
        }
    }
    if ty == "environment_variables" {
        for variable in array(&source[key("variables")]) {
            let value = plain(&variable["value"]);
            add_field(&mut item, text(variable, "key"), &value, TEXT);
        }
        known.push("variables");
    }
    let mut known: Vec<String> = known.into_iter().map(key).collect();
    known.extend(["type".to_string(), "name".to_string()]);
    if ty == "website_password" {
        known.extend(["autosubmit".to_string(), "urlfilter".to_string()]);
    }
    let cells = source.as_object().into_iter().flatten();
    let row = Row {
        cells: cells.map(|(k, v)| (k.clone(), plain(v))).collect(),
        extra: vec![],
    };
    let known: Vec<&str> = known.iter().map(String::as_str).collect();
    copy_others(&mut item, &row, &known);
    item
}

#[cfg(test)]
mod test {
    use super::super::test::parse;
    use super::super::*;

    #[test]
    fn reads_simple_lists() {
        let import = parse(
            "avastjson",
            r#"{"logins":[{"custName":"A","pwd":"p","url":"a.com"}],
            "notes":[{"label":"N","text":"t"}],"cards":[{"custName":"C",
            "cardNumber":"4111","expirationDate":{"month":2,"year":2030}}]}"#,
        );
        assert_eq!(import.items[0]["login"]["password"], "p");
        assert_eq!(import.items[1]["notes"], "t");
        assert_eq!(import.items[2]["card"]["expYear"], "2030");
        let import = parse(
            "fsecurefsk",
            r#"{"data":{"1":{"type":1,"service":"A","username":"u",
            "password":"p","url":"a.com","favorite":1},"2":{"type":2,
            "service":"B","creditNumber":"4111","creditExpiry":"soon",
            "password":"12"},"3":{"type":9}}}"#,
        );
        assert_eq!(import.items.len(), 2);
        assert_eq!(import.items[0]["favorite"], true);
        assert_eq!(import.items[1]["fields"][0]["name"], "Expiration");
        assert_eq!(import.items[1]["fields"][1]["name"], "PIN");
        let import = parse(
            "gnomejson",
            r#"{"Login":[{"display_name":"https://a.com/x","secret":"p",
            "attributes":{"username_value":"u","xdg:schema":"s","k":"v"}},
            {"display_name":"wifi"}]}"#,
        );
        assert_eq!(import.items.len(), 1);
        assert_eq!(import.items[0]["name"], "a.com/x");
        assert_eq!(import.items[0]["fields"].as_array().unwrap().len(), 1);
        let import = parse(
            "passmanjson",
            r#"[{"label":"A","username":"u","email":"e","description":"d",
            "tags":[{"text":"T"}],"otp":{"secret":"s"}}]"#,
        );
        assert_eq!(import.folders, ["T"]);
        assert_eq!(import.items[0]["notes"], "Email: e\nd");
        let import = parse(
            "passkyjson",
            r#"{"passwords":[{"website":"a.com","username":"u"}]}"#,
        );
        assert_eq!(import.items[0]["name"], "a.com");
    }

    #[test]
    fn reads_both_password_boss_formats() {
        let import = parse(
            "passwordbossjson",
            r#"[{"name":"A","itemTypeName":"Login","folder":"F","email":"e",
            "password":"p","tags":["x","y"],"other":3},{"name":"C",
            "itemTypeName":"CreditCard","expirationDate":"2030-02-01T00:00",
            "pin":"1"}]"#,
        );
        assert_eq!(import.items[0]["login"]["username"], "e");
        assert_eq!(import.items[0]["fields"][0]["value"], "x, y");
        assert_eq!(import.items[0]["fields"][1]["value"], "3");
        assert_eq!(import.items[1]["card"]["expMonth"], "2");
        let import = parse(
            "passwordbossjson",
            r#"{"folders":[{"id":"1","name":"F"}],"items":[{"name":"A",
            "folder":"1","identifiers":{"notes":"a\\nb","username":"u",
            "email":"e","custom_fields":[{"name":"n","value":"v"}]}}]}"#,
        );
        assert_eq!(import.relations, [(0, 0)]);
        assert_eq!(import.items[0]["notes"], "a\nb");
        assert_eq!(import.items[0]["fields"][0]["name"], "email");
    }

    #[test]
    fn reads_psono_folders() {
        let import = parse(
            "psonojson",
            r#"{"folders":[{"name":"A","folders":[{"name":"B","items":[
            {"type":"website_password","name":"x","website_password_title":"T",
            "website_password_password":"p","website_password_url":"a.com",
            "website_password_auto_submit":false,"extra":1}]}]},
            {"name":"empty"}],"items":[{"type":"environment_variables",
            "environment_variables_title":"E","environment_variables_variables":
            [{"key":"k","value":"v"}]}]}"#,
        );
        assert_eq!(import.folders, ["A/B", "A"]);
        let fields = import.items[0]["fields"].as_array().unwrap();
        assert_eq!(fields[0]["type"], BOOLEAN);
        assert_eq!(fields[1]["name"], "extra");
        assert_eq!(import.items[1]["type"], 2);
        assert_eq!(import.items[1]["fields"][0]["value"], "v");
    }
}
