use serde_json::Value;

use super::{
    add_field, become_type, fail, new_login, or_null, plain, set_card_number,
    set_uris, to_note, wrong_format, Formats, Import, CARD, HIDDEN, IDENTITY,
    TEXT,
};
use crate::commands::bw::vault::array;

pub const FORMATS: Formats = &[("protonpass", json)];

const TRASHED: u8 = 2;
const SSH_KEY: u8 = 5;

const IDENTITY_PARTS: &[(&str, &str)] = &[
    ("email", "email"),
    ("phone", "phoneNumber"),
    ("company", "company"),
    ("ssn", "socialSecurityNumber"),
    ("licenseNumber", "licenseNumber"),
    ("passportNumber", "passportNumber"),
    ("address1", "organization"),
    ("address2", "streetAddress"),
    ("city", "city"),
    ("state", "stateOrProvince"),
    ("postalCode", "zipOrPostalCode"),
    ("country", "countryOrRegion"),
];

fn json(import: &mut Import, text: &str) -> anyhow::Result<()> {
    let json: Value =
        serde_json::from_str(text).map_err(|_| wrong_format())?;
    let vaults = json["vaults"].as_object().ok_or_else(wrong_format)?;
    if json["encrypted"] == true {
        return Err(fail(
            "Importing encrypted files is currently not supported.",
        ));
    }
    for vault in vaults.values() {
        for source in array(&vault["items"]) {
            if source["state"] == TRASHED {
                continue;
            }
            import.next_in_folder(vault["name"].as_str().unwrap_or_default());
            import.push(read(source));
        }
    }
    Ok(())
}

fn read(source: &Value) -> Value {
    let data = &source["data"];
    let content = &data["content"];
    let get =
        |name: &str| or_null(content[name].as_str().unwrap_or_default());
    let mut item = new_login();
    item["name"] = data["metadata"]["name"].clone();
    item["notes"] = data["metadata"]["note"].clone();
    item["favorite"] = (source["pinned"] == true).into();
    let mut sections = array(&content["sections"]);
    match data["type"].as_str().unwrap_or_default() {
        "login" => {
            sections = &[];
            let urls = array(&content["urls"]).iter();
            set_uris(&mut item, urls.filter_map(Value::as_str));
            item["login"]["username"] = get("itemUsername");
            item["login"]["password"] = get("password");
            item["login"]["totp"] = get("totpUri");
            let email = get("itemEmail");
            if item["login"]["username"].is_null() {
                item["login"]["username"] = email;
            } else {
                add_field(&mut item, "email", &plain(&email), TEXT);
            }
        }
        "alias" => {
            sections = &[];
            let alias = source["aliasEmail"].as_str().unwrap_or_default();
            item["login"]["username"] = or_null(alias);
        }
        "note" => {
            sections = &[];
            to_note(&mut item);
        }
        "creditCard" => {
            sections = &[];
            become_type(&mut item, CARD);
            item["card"]["cardholderName"] = get("cardholderName");
            set_card_number(&mut item, &plain(&get("number")));
            item["card"]["code"] = get("verificationNumber");
            // 2030-02
            let expiration = plain(&get("expirationDate"));
            if let Some((year, month)) = expiration.split_once('-') {
                let month = month.get(..2).unwrap_or(month);
                item["card"]["expYear"] = year.into();
                item["card"]["expMonth"] =
                    month.trim_start_matches('0').into();
            }
            add_field(&mut item, "PIN", &plain(&get("pin")), HIDDEN);
        }
        "identity" => {
            sections = &[];
            read_identity(&mut item, content);
        }
        "sshKey" => {
            item["type"] = SSH_KEY.into();
            item["sshKey"] = serde_json::json!({
                "privateKey": plain(&content["privateKey"]),
                "publicKey": plain(&content["publicKey"]),
                "keyFingerprint": plain(&content["fingerprint"]),
            });
        }
        "custom" => to_note(&mut item),
        "wifi" => {
            to_note(&mut item);
            let password = plain(&get("password"));
            add_field(&mut item, "Password", &password, HIDDEN);
            add_field(&mut item, "SSID", &plain(&get("ssid")), TEXT);
            let security = match content["security"].as_u64() {
                Some(1) => "WPA",
                Some(2) => "WPA2",
                Some(3) => "WPA3",
                Some(4) => "WEP",
                _ if content["security"].is_null() => "",
                _ => "Unknown",
            };
            add_field(&mut item, "Security", security, TEXT);
        }
        _ => {
            to_note(&mut item);
            add_extra(&mut item, &data["extraFields"]);
            for (name, value) in content.as_object().into_iter().flatten() {
                if name == "sections" {
                    add_sections(&mut item, sections);
                } else if value.is_string() || value.is_number() {
                    add_field(&mut item, name, &plain(value), TEXT);
                }
            }
            return item;
        }
    }
    add_extra(&mut item, &data["extraFields"]);
    add_sections(&mut item, sections);
    item
}

fn read_identity(item: &mut Value, content: &Value) {
    const NAMES: [&str; 4] =
        ["fullName", "firstName", "middleName", "lastName"];

    become_type(item, IDENTITY);
    let [full, mut first, mut middle, mut last] =
        NAMES.map(|name| plain(&content[name]));
    let parts: Vec<&str> = full.split_whitespace().collect();
    if let Some(name) = parts.first() {
        first = (*name).to_string();
    }
    if let [_, middles @ .., name] = parts.as_slice() {
        last = (*name).to_string();
        if !middles.is_empty() {
            middle = middles.join(" ");
        }
    }
    item["identity"]["firstName"] = or_null(&first);
    item["identity"]["middleName"] = or_null(&middle);
    item["identity"]["lastName"] = or_null(&last);
    for (key, name) in IDENTITY_PARTS {
        item["identity"][*key] = or_null(&plain(&content[*name]));
    }
    let floor = plain(&content["floor"]);
    let address = format!("{floor} {}", plain(&content["county"]));
    item["identity"]["address3"] = or_null(address.trim());
    for (name, value) in content.as_object().into_iter().flatten() {
        match name.as_str() {
            "extraSections" => add_sections(item, array(value)),
            "extraPersonalDetails"
            | "extraAddressDetails"
            | "extraContactDetails"
            | "extraWorkDetails" => {
                add_extra(item, value);
            }
            "floor" | "county" => {}
            name if NAMES.contains(&name) => {}
            name if IDENTITY_PARTS.iter().any(|(_, n)| *n == name) => {}
            name => add_field(item, name, &plain(value), TEXT),
        }
    }
}

fn add_sections(item: &mut Value, sections: &[Value]) {
    for section in sections {
        add_extra(item, &section["sectionFields"]);
    }
}

fn add_extra(item: &mut Value, fields: &Value) {
    for field in array(fields) {
        let (part, kind) = match field["type"].as_str().unwrap_or_default() {
            "totp" => ("totpUri", HIDDEN),
            "timestamp" => ("timestamp", TEXT),
            "hidden" => ("content", HIDDEN),
            _ => ("content", TEXT),
        };
        let name = field["fieldName"].as_str().unwrap_or_default();
        add_field(item, name, &plain(&field["data"][part]), kind);
    }
}

#[cfg(test)]
mod test {
    use super::super::test::parse;
    use super::*;

    #[test]
    fn reads_each_type() {
        let import = parse(
            "protonpass",
            r#"{"vaults":{"1":{"name":"V","items":[
            {"state":1,"pinned":true,"data":{"type":"login",
            "metadata":{"name":"A"},"content":{"itemUsername":"u",
            "itemEmail":"e","urls":["https://a.com"]},"extraFields":[
            {"fieldName":"t","type":"totp","data":{"totpUri":"s"}}]}},
            {"state":2,"data":{"type":"note"}},
            {"state":1,"data":{"type":"creditCard","metadata":{"name":"C"},
            "content":{"number":"4111","expirationDate":"2030-02"}}},
            {"state":1,"data":{"type":"identity","metadata":{"name":"I"},
            "content":{"fullName":"Ann Maria Lee","floor":"2","x":"y"}}},
            {"state":1,"data":{"type":"wifi","metadata":{"name":"W"},
            "content":{"ssid":"s","security":2}}}]}}}"#,
        );
        assert_eq!(import.folders, ["V"]);
        assert_eq!(import.items.len(), 4);
        assert_eq!(import.items[0]["fields"][1]["type"], HIDDEN);
        assert_eq!(import.items[1]["card"]["expMonth"], "2");
        assert_eq!(import.items[2]["identity"]["middleName"], "Maria");
        assert_eq!(import.items[2]["identity"]["address3"], "2");
        assert_eq!(import.items[2]["fields"][0]["name"], "x");
        assert_eq!(import.items[3]["fields"][1]["value"], "WPA2");
    }
}
