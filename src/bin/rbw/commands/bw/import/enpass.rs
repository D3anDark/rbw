use std::collections::HashMap;

use serde_json::Value;

use super::{
    add_field, become_type, csv_rows, fill, is_blank, new_login, or_null,
    set_card_number, set_expiration, set_uris, to_note, to_note_if_empty,
    wrong_format, Formats, Import, CARD, HIDDEN, TEXT,
};
use crate::commands::bw::vault::array;

pub const FORMATS: Formats = &[("enpasscsv", csv), ("enpassjson", json)];

// a title, pairs of a label and a value, and a note if one is left
fn csv(import: &mut Import, text: &str) -> anyhow::Result<()> {
    for (i, row) in csv_rows(text)?.iter().enumerate() {
        let [title, rest @ ..] = row.as_slice() else {
            continue;
        };
        if rest.is_empty() || i == 0 && title.eq_ignore_ascii_case("title") {
            continue;
        }
        let mut item = new_login();
        item["name"] = or_null(title);
        let (pairs, note) = rest.as_chunks::<2>();
        if let [note] = note {
            item["notes"] = or_null(note);
        }
        let labels: Vec<String> =
            pairs.iter().map(|[label, _]| normal(label)).collect();
        let has = |label: &str| labels.iter().any(|l| l == label);
        let is_login =
            ["username", "password", "email", "e-mail", "url", "website"]
                .into_iter()
                .any(has);
        if has("cardholder") && has("number") && has("expiry date") {
            become_type(&mut item, CARD);
        } else if !is_login {
            to_note(&mut item);
        }
        let mut uris = vec![];
        for (pair, label) in pairs.iter().zip(&labels) {
            let value = pair[1].as_str();
            if value.trim().is_empty() {
                continue;
            }
            let key = match label.as_str() {
                "url" | "website" if item["type"] == 1 => {
                    uris.push(value);
                    continue;
                }
                "username" | "email" | "e-mail" => "username",
                "password" => "password",
                "totp" | "one-time code" => "totp",
                "cardholder" => "ccName",
                "number" => "ccNumber",
                "cvc" => "ccCvc",
                "expiry date" => "ccExpiry",
                "type" => "ccType",
                _ => "",
            };
            let done = if item["type"] == CARD {
                add_to_card(&mut item, key, value)
            } else {
                item["type"] == 1
                    && ["username", "password", "totp"].contains(&key)
                    && fill(&mut item, "login", key, value)
            };
            if done {
                continue;
            }
            match pair[0].strip_prefix('*') {
                Some(label) => {
                    add_field(&mut item, label.trim(), value, HIDDEN);
                }
                None => add_field(&mut item, &pair[0], value, TEXT),
            }
        }
        if item["type"] == 1 {
            set_uris(&mut item, uris);
        }
        import.push(item);
    }
    Ok(())
}

// a star marks a secret
fn normal(label: &str) -> String {
    label
        .strip_prefix('*')
        .unwrap_or(label)
        .trim()
        .to_lowercase()
}

fn add_to_card(item: &mut Value, ty: &str, value: &str) -> bool {
    match ty {
        "ccType" => true,
        "ccName" => fill(item, "card", "cardholderName", value),
        "ccCvc" => fill(item, "card", "code", value),
        "ccNumber" if is_blank(&item["card"]["number"]) => {
            set_card_number(item, value);
            true
        }
        "ccExpiry" => {
            is_blank(&item["card"]["expYear"]) && set_expiration(item, value)
        }
        _ => false,
    }
}

fn json(import: &mut Import, text: &str) -> anyhow::Result<()> {
    let data: Value =
        serde_json::from_str(text).map_err(|_| wrong_format())?;
    if array(&data["items"]).is_empty() {
        return Err(wrong_format());
    }
    let folders = add_folders(import, array(&data["folders"]));
    for source in array(&data["items"]) {
        let folder = source["folders"][0].as_str();
        if let Some(folder) = folder.and_then(|id| folders.get(id)) {
            // the official CLI makes no collections from these folders
            if !import.for_organization {
                import.relations.push((import.items.len(), *folder));
            }
        }
        let mut item = new_login();
        item["name"] = source["title"].clone();
        item["favorite"] =
            source["favorite"].as_i64().is_some_and(|f| f > 0).into();
        let note = source["note"].as_str().unwrap_or_default();
        item["notes"] = or_null(note.trim_end());
        let fields: Vec<&Value> = array(&source["fields"])
            .iter()
            .filter(|f| !is_blank(&f["value"]) && f["type"] != "section")
            .collect();
        let template = source["template_type"].as_str().unwrap_or_default();
        let is_login = template.starts_with("login.")
            || template.starts_with("password.")
            || !template.contains("identity.")
                && fields.iter().any(|field| field["type"] == "password");
        if template.starts_with("creditcard.") {
            become_type(&mut item, CARD);
        }
        let mut uris = vec![];
        for field in fields {
            let ty = field["type"].as_str().unwrap_or_default();
            let value = field["value"].as_str().unwrap_or_default();
            let done = match ty {
                _ if item["type"] == CARD => {
                    add_to_card(&mut item, ty, value)
                }
                _ if !is_login => false,
                "username" | "email" => {
                    fill(&mut item, "login", "username", value)
                }
                "password" | "totp" => fill(&mut item, "login", ty, value),
                "url" => {
                    uris.push(value.to_string());
                    true
                }
                ".Android#" => {
                    uris.push(android_uri(value));
                    true
                }
                _ => false,
            };
            if !done {
                let is_secret = field["sensitive"] == 1;
                let kind = if is_secret { HIDDEN } else { TEXT };
                let label = field["label"].as_str().unwrap_or_default();
                add_field(&mut item, label, value, kind);
            }
        }
        if item["type"] == 1 {
            set_uris(&mut item, uris.iter().map(String::as_str));
        }
        to_note_if_empty(&mut item);
        import.push(item);
    }
    Ok(())
}

// android://<signature>==@<package>
fn android_uri(value: &str) -> String {
    let app = value.strip_prefix("androidapp://").unwrap_or(value);
    let app = app.strip_prefix("android://").unwrap_or(app);
    let app = app.split_once("==@").map_or(app, |(_, package)| package);
    format!("androidapp://{app}")
}

// makes the folders and gives their numbers by id
fn add_folders<'a>(
    import: &mut Import,
    folders: &'a [Value],
) -> HashMap<&'a str, usize> {
    let by_id: HashMap<&str, &Value> = folders
        .iter()
        .filter_map(|folder| Some((folder["uuid"].as_str()?, folder)))
        .collect();
    let mut numbers = HashMap::new();
    for folder in folders {
        let Some(id) = folder["uuid"].as_str() else {
            continue;
        };
        let mut path = vec![];
        let mut current = Some(folder);
        while let Some(folder) = current {
            let title = folder["title"].as_str().unwrap_or_default().trim();
            path.insert(0, title);
            // no name, or in itself
            if title.is_empty() || path.len() > folders.len() {
                path.clear();
                break;
            }
            let parent = folder["parent_uuid"].as_str();
            current = parent.and_then(|id| by_id.get(id)).copied();
        }
        if !path.is_empty() {
            numbers.insert(id, import.folders.len());
            import.folders.push(path.join("/"));
        }
    }
    numbers
}

#[cfg(test)]
mod test {
    use super::super::test::parse;
    use super::*;

    #[test]
    fn csv_labels_say_the_type() {
        let import = parse(
            "enpasscsv",
            "Title,Field,Value\nA,Username,u,*Password,p,URL,a.com,*PIN,1,n\n\
             C,Cardholder,Ann,Number,4111,Expiry date,02/30,Type,Visa\n\
             N,just a note\nX,Color,red",
        );
        assert_eq!(import.items[0]["login"]["password"], "p");
        assert_eq!(import.items[0]["fields"][0]["name"], "PIN");
        assert_eq!(import.items[0]["fields"][0]["type"], HIDDEN);
        assert_eq!(import.items[0]["notes"], "n");
        assert_eq!(import.items[1]["card"]["expYear"], "2030");
        assert_eq!(import.items[2]["notes"], "just a note");
        assert_eq!(import.items[3]["type"], 2);
        assert_eq!(import.items[3]["fields"][0]["value"], "red");
    }

    #[test]
    fn json_has_nested_folders() {
        let import = parse(
            "enpassjson",
            r#"{"folders":[{"uuid":"1","title":"A"},
            {"uuid":"2","title":"B","parent_uuid":"1"},
            {"uuid":"3","title":"loop","parent_uuid":"3"}],
            "items":[{"title":"x","folders":["2"],"template_type":"login.a",
            "favorite":1,"fields":[{"type":"username","value":"u"},
            {"type":".Android#","value":"android://k==@com.app"},
            {"type":"text","label":"l","value":"v","sensitive":1}]}]}"#,
        );
        assert_eq!(import.folders, ["A", "A/B"]);
        assert_eq!(import.relations, [(0, 1)]);
        let item = &import.items[0];
        assert_eq!(item["login"]["uris"][0]["uri"], "androidapp://com.app");
        assert_eq!(item["fields"][0]["type"], HIDDEN);
    }
}
