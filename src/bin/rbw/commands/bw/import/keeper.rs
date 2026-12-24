use std::collections::HashMap;

use serde_json::{Map, Value};

use super::onepassword::ssh_key;
use super::{
    add_field, become_type, csv_rows, new_login, or_null, push_field,
    set_card_number, set_uris, to_note, to_note_if_empty, wrong_format,
    Formats, Import, CARD, HIDDEN, IDENTITY, TEXT,
};
use crate::commands::bw::vault::array;

pub const FORMATS: Formats = &[("keepercsv", csv), ("keeperjson", json)];

// folder, title, login, password, URL, notes, shared folder, then pairs of a
// name and a value
fn csv(import: &mut Import, text: &str) -> anyhow::Result<()> {
    for row in csv_rows(text)? {
        let [folder, title, login, password, url, notes, rest @ ..] =
            row.as_slice()
        else {
            continue;
        };
        import.next_in_folder(folder);
        let mut item = new_login();
        item["name"] = or_null(title);
        item["notes"] = or_null(notes.trim_end());
        item["login"]["username"] = or_null(login);
        item["login"]["password"] = or_null(password);
        set_uris(&mut item, [url.as_str()]);
        for [name, value] in rest.get(1..).unwrap_or_default().as_chunks().0 {
            if name == "TFC:Keeper" {
                item["login"]["totp"] = value.as_str().into();
            } else {
                add_field(&mut item, name, value, TEXT);
            }
        }
        import.push(item);
    }
    Ok(())
}

fn json(import: &mut Import, text: &str) -> anyhow::Result<()> {
    let json: Value =
        serde_json::from_str(text).map_err(|_| wrong_format())?;
    let records = array(&json["records"]);
    if records.is_empty() {
        return Err(wrong_format());
    }
    for folder in array(&json["shared_folders"]) {
        import.folder(&folder_name(&folder["path"]));
    }
    let mut numbers = HashMap::new();
    for record in records {
        for folder in array(&record["folders"]) {
            for kind in ["folder", "shared_folder"] {
                import.next_in_folder(&folder_name(&folder[kind]));
            }
        }
        // a string or a number
        numbers.insert(record["uid"].to_string(), import.items.len());
        import.push(read(record));
    }
    // a record can show a field of another record
    for (item, record) in records.iter().enumerate() {
        for (key, ids) in
            record["references"].as_object().into_iter().flatten()
        {
            let (ty, _) = split_key(key);
            let ty = ty.strip_suffix("Ref").unwrap_or(ty);
            for id in list(ids) {
                let Some(other) = numbers.get(&id.to_string()) else {
                    continue;
                };
                let fields = array(&import.items[*other]["fields"]);
                let field = fields.iter().find(|field| field["name"] == ty);
                if let Some(field) = field.cloned() {
                    add(&mut import.items[item], ty, &field["value"], TEXT);
                }
            }
        }
    }
    Ok(())
}

// Keeper writes a backslash in a name twice
fn folder_name(name: &Value) -> String {
    let name = name.as_str().unwrap_or_default();
    name.replace("\\\\", "-").replace('/', "-")
}

fn list(value: &Value) -> Vec<Value> {
    match value {
        Value::Array(values) => values.clone(),
        Value::Null => vec![],
        value => vec![value.clone()],
    }
}

// a field, unless the value is empty, of any length
fn add(item: &mut Value, name: &str, value: &Value, kind: u8) {
    let value = match value {
        Value::Null | Value::Bool(false) => return,
        Value::String(text) => text.clone(),
        value => value.to_string(),
    };
    if !value.is_empty() && value != "0" {
        push_field(item, name, &value, kind);
    }
}

fn read(record: &Value) -> Value {
    let get = |name: &str| or_null(record[name].as_str().unwrap_or_default());
    let mut item = new_login();
    item["name"] = get("title");
    item["notes"] = get("notes");
    item["login"]["username"] = get("login");
    item["login"]["password"] = get("password");
    set_uris(
        &mut item,
        [record["login_url"].as_str().unwrap_or_default()],
    );
    let mut custom = record["custom_fields"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    match record["$type"].as_str().unwrap_or_default() {
        "bankCard" => read_card(&mut item, &mut custom),
        "driverLicense" => {
            let key = "$accountNumber:dlNumber";
            read_identity(&mut item, &mut custom, "licenseNumber", key);
        }
        "ssnCard" => {
            let key = "$accountNumber:identityNumber";
            read_identity(&mut item, &mut custom, "ssn", key);
        }
        "passport" => {
            let key = "$accountNumber:passportNumber";
            read_identity(&mut item, &mut custom, "passportNumber", key);
        }
        "sshKeys" if !read_ssh_key(&mut item, &mut custom) => {
            to_note(&mut item);
            let passphrase = item["login"]["password"].clone();
            add(&mut item, "Passphrase", &passphrase, HIDDEN);
        }
        _ => {}
    }
    add_custom(&mut item, &custom);
    to_note_if_empty(&mut item);
    item
}

// keys can end with a number: "$name::1"
fn base(key: &str) -> &str {
    let Some((name, number)) = key.rsplit_once(':') else {
        return key;
    };
    if number.len() == 1 && number.bytes().all(|b| b.is_ascii_digit()) {
        name.strip_suffix(':').unwrap_or(name)
    } else {
        key
    }
}

fn take(custom: &mut Map<String, Value>, name: &str) -> Value {
    let key = custom.keys().find(|key| base(key) == name).cloned();
    key.and_then(|key| custom.shift_remove(&key))
        .unwrap_or_default()
}

fn part(value: &Value, name: &str) -> String {
    match &value[name] {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

// types other than logins show these as fields
fn login_to_fields(item: &mut Value) {
    let login = item["login"].take();
    add(item, "Username", &login["username"], TEXT);
    add(item, "Password", &login["password"], HIDDEN);
    for uri in array(&login["uris"]) {
        add(item, "URL", &uri["uri"], TEXT);
    }
    item["login"] = serde_json::json!({});
}

fn read_card(item: &mut Value, custom: &mut Map<String, Value>) {
    become_type(item, CARD);
    let card = take(custom, "$paymentCard");
    set_card_number(item, &part(&card, "cardNumber"));
    item["card"]["code"] = or_null(&part(&card, "cardSecurityCode"));
    let holder = take(custom, "$text:cardholderName");
    item["card"]["cardholderName"] = holder;
    let expiration = part(&card, "cardExpirationDate");
    let parts: Vec<&str> = expiration.split('/').collect();
    if let [month, year] = parts.as_slice() {
        item["card"]["expMonth"] = (*month).into();
        item["card"]["expYear"] = (*year).into();
    } else {
        add(item, "Expiration date", &expiration.into(), TEXT);
    }
    add(item, "PIN", &take(custom, "$pinCode"), HIDDEN);
    login_to_fields(item);
}

fn read_identity(
    item: &mut Value,
    custom: &mut Map<String, Value>,
    number: &str,
    key: &str,
) {
    become_type(item, IDENTITY);
    item["identity"][number] = take(custom, key);
    let name = take(custom, "$name");
    for (key, name_part) in [
        ("firstName", "first"),
        ("middleName", "middle"),
        ("lastName", "last"),
    ] {
        item["identity"][key] = or_null(&part(&name, name_part));
    }
    login_to_fields(item);
}

fn read_ssh_key(item: &mut Value, custom: &mut Map<String, Value>) -> bool {
    let pair = custom.iter().find(|(key, _)| base(key) == "$keyPair");
    let Some(pem) = pair.map(|(_, pair)| part(pair, "privateKey")) else {
        return false;
    };
    let password = item["login"]["password"].as_str().unwrap_or_default();
    let Ok(key) = ssh_key(&pem, password) else {
        return false;
    };
    item["type"] = 5.into();
    item["sshKey"] = key;
    login_to_fields(item);
    take(custom, "$keyPair");
    let host = take(custom, "$host");
    add(item, "Hostname", &host["hostName"], TEXT);
    add(item, "Port", &host["port"], TEXT);
    true
}

// "$type:name:1"
fn split_key(key: &str) -> (&str, &str) {
    let (ty, name) = key
        .strip_prefix('$')
        .map_or(("", key), |key| key.split_once(':').unwrap_or((key, "")));
    let (ty, name) = (ty.trim(), name.trim());
    let bytes = name.as_bytes();
    match bytes {
        [.., b':', digit] if digit.is_ascii_digit() => {
            (ty, &name[..name.len() - 2])
        }
        _ => (ty, name),
    }
}

fn add_custom(item: &mut Value, custom: &Map<String, Value>) {
    for (key, value) in custom {
        let (ty, name) = split_key(key);
        let name = [name, ty, key]
            .into_iter()
            .find(|name| !name.is_empty())
            .unwrap_or_default();
        let is_login = item["type"] == 1;
        let mut values = list(value);
        match ty {
            "oneTimeCode" => {
                if is_login && !values.is_empty() {
                    item["login"]["totp"] = values.remove(0);
                }
                for code in &values {
                    add(item, "TOTP", code, HIDDEN);
                }
            }
            "url" => {
                let mut other = new_login();
                set_uris(&mut other, values.iter().filter_map(Value::as_str));
                for uri in array(&other["login"]["uris"]) {
                    if is_login {
                        item["login"]["uris"]
                            .as_array_mut()
                            .unwrap()
                            .push(uri.clone());
                    } else {
                        add(item, "URL", &uri["uri"], TEXT);
                    }
                }
            }
            _ => {
                for value in &values {
                    add_custom_value(item, ty, name, value);
                }
            }
        }
    }
}

fn add_custom_value(item: &mut Value, ty: &str, name: &str, value: &Value) {
    let parts = |names: &[&str]| -> Vec<String> {
        let parts = names.iter().map(|name| part(value, name));
        parts.filter(|part| !part.is_empty()).collect()
    };
    let text = match ty {
        "appFiller" => return,
        "host" => {
            add(item, "Hostname", &value["hostName"], TEXT);
            return add(item, "Port", &value["port"], TEXT);
        }
        "keyPair" => {
            add(item, "Public key", &value["publicKey"], TEXT);
            return add(item, "Private key", &value["privateKey"], HIDDEN);
        }
        "securityQuestion" => {
            add(item, "Security question", &value["question"], TEXT);
            let answer = &value["answer"];
            return add(item, "Security question answer", answer, HIDDEN);
        }
        "pinCode" | "secret" => return add(item, name, value, HIDDEN),
        "date" | "birthDate" | "expirationDate" => local_time(value),
        "name" => parts(&["first", "middle", "last"]).join(" "),
        "address" => {
            parts(&["street1", "street2", "city", "state", "zip", "country"])
                .join(", ")
        }
        "phone" => {
            let phone = [
                ("region", "(", ")"),
                ("number", "", ""),
                ("ext", "ext. ", ""),
                ("type", "(", ")"),
            ];
            join_parts(value, &phone, " ")
        }
        "bankAccount" => {
            let other = part(value, "otherType");
            let kind = if other.is_empty() {
                "accountType"
            } else {
                "otherType"
            };
            let account = [
                (kind, "Type: ", ""),
                ("accountNumber", "Account Number: ", ""),
                ("routingNumber", "Routing Number: ", ""),
            ];
            join_parts(value, &account, ", ")
        }
        _ => return add(item, name, value, TEXT),
    };
    add(item, name, &text.trim().into(), TEXT);
}

fn join_parts(
    value: &Value,
    parts: &[(&str, &str, &str)],
    between: &str,
) -> String {
    let parts: Vec<String> = parts
        .iter()
        .map(|(name, before, after)| (part(value, name), before, after))
        .filter(|(part, _, _)| !part.is_empty())
        .map(|(part, before, after)| format!("{before}{part}{after}"))
        .collect();
    parts.join(between)
}

// as JavaScript shows a time in English
fn local_time(value: &Value) -> String {
    let time = match value {
        Value::Number(ms) => ms
            .as_i64()
            .and_then(|ms| jiff::Timestamp::from_millisecond(ms).ok()),
        Value::String(text) => text.parse().ok().or_else(|| {
            // a day alone is in UTC
            let day: jiff::civil::Date = text.parse().ok()?;
            let day = day.to_zoned_datetime(jiff::tz::TimeZone::UTC).ok()?;
            Some(day.timestamp())
        }),
        _ => None,
    };
    let zone = jiff::tz::TimeZone::system();
    time.map(|time| {
        let time = time.to_zoned_datetime(zone);
        time.strftime("%-m/%-d/%Y, %-I:%M:%S %p").to_string()
    })
    .unwrap_or_default()
}

#[cfg(test)]
mod test {
    use super::super::test::parse;
    use super::*;

    #[test]
    fn reads_csv_pairs() {
        let import = parse(
            "keepercsv",
            "F\\G,A,u,p,a.com,n,,TFC:Keeper,s,k,v\n,B,u,p,,,",
        );
        assert_eq!(import.folders, ["F/G", "F"]);
        assert_eq!(import.items[0]["login"]["totp"], "s");
        assert_eq!(import.items[0]["fields"][0]["name"], "k");
        assert_eq!(import.items.len(), 2);
    }

    #[test]
    fn reads_json_records() {
        let import = parse(
            "keeperjson",
            r#"{"shared_folders":[{"path":"S/x"}],"records":[
            {"uid":"1","title":"A","login":"u","$type":"login",
            "login_url":"a.com","custom_fields":{"$oneTimeCode::1":["s","t"],
            "$url:more":"b.com","$name::1":{"first":"Ann","last":"Lee"},
            "$phone:home":{"region":"PL","number":"1"},"free:2":"x"},
            "folders":[{"folder":"F"}],
            "references":{"$cardRef::1":[2]}},
            {"uid":2,"title":"C","$type":"bankCard","login":"u",
            "custom_fields":{"$paymentCard::1":{"cardNumber":"4111",
            "cardExpirationDate":"02/2030"},"card":"seen"}},
            {"title":"P","$type":"passport","custom_fields":{
            "$accountNumber:passportNumber:1":"7","$name":{"first":"Ann"}}},
            {"title":"K","$type":"sshKeys","password":"p","custom_fields":
            {"$keyPair::1":{"privateKey":"bad"}}}]}"#,
        );
        assert_eq!(import.folders, ["S-x", "F"]);
        let login = &import.items[0];
        assert_eq!(login["login"]["totp"], "s");
        assert_eq!(login["login"]["uris"][1]["uri"], "http://b.com");
        let fields: Vec<(&str, &str)> = array(&login["fields"])
            .iter()
            .map(|f| (f["name"].as_str(), f["value"].as_str()))
            .map(|(name, value)| (name.unwrap(), value.unwrap()))
            .collect();
        let expected = [
            ("TOTP", "t"),
            ("name", "Ann Lee"),
            ("home", "(PL) 1"),
            ("free", "x"),
            ("card", "seen"),
        ];
        assert_eq!(fields, expected);
        assert_eq!(import.items[1]["card"]["expYear"], "2030");
        assert_eq!(import.items[1]["fields"][0]["name"], "Username");
        assert_eq!(import.items[2]["identity"]["passportNumber"], "7");
        assert_eq!(import.items[2]["identity"]["firstName"], "Ann");
        assert_eq!(import.items[3]["type"], 2);
        assert_eq!(import.items[3]["fields"][0]["name"], "Passphrase");
    }
}
