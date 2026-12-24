// Tables and texts whose rows are of several types or carry free-form fields.

use serde_json::{json, Value};

use super::{
    add_field, add_note, become_type, copy, copy_others, csv_rows_by,
    csv_with_header, fill, is_blank, lines, new_login, or_null, push_field,
    set_card_number, set_expiration, set_full_name, set_uris, to_note,
    to_note_if_empty, with_header, wrong_format, Formats, Import, CARD,
    HIDDEN, IDENTITY, PASSWORDS, TEXT, URIS, USERNAMES,
};
use crate::commands::bw::{parse_int, vault::array};

pub const FORMATS: Formats = &[
    ("buttercupcsv", buttercup),
    ("clipperzhtml", clipperz),
    ("delineacsv", delinea),
    ("encryptrcsv", encryptr),
    ("kasperskytxt", |import, text| {
        kaspersky(import, text);
        Ok(())
    }),
    ("msecurecsv", msecure),
    ("mykicsv", myki),
    ("netwrixpasswordsecure", netwrix),
    ("nordpasscsv", nordpass),
    ("padlockcsv", padlock),
    ("passpackcsv", passpack),
    ("passwordxpcsv", passwordxp),
    ("remembearcsv", remembear),
    ("roboformcsv", roboform),
    ("truekeycsv", truekey),
    ("zohovaultcsv", zohovault),
];

// the label says where a value goes, unless something is there already
pub fn add_by_label(item: &mut Value, label: &str, value: &str) {
    if label.trim().is_empty() || value.trim().is_empty() {
        return;
    }
    let lower = label.to_lowercase();
    let is = |names: &[&str]| names.contains(&lower.as_str());
    if is(PASSWORDS) && fill(item, "login", "password", value)
        || is(USERNAMES) && fill(item, "login", "username", value)
    {
        return;
    }
    if is(URIS) && array(&item["login"]["uris"]).is_empty() {
        set_uris(item, [value]);
        return;
    }
    add_field(item, label, value, TEXT);
}

fn buttercup(import: &mut Import, text: &str) -> anyhow::Result<()> {
    const KNOWN: [&str; 9] = [
        "!group_id",
        "!group_name",
        "!type",
        "title",
        "username",
        "password",
        "url",
        "note",
        "id",
    ];

    for row in csv_with_header(text)? {
        import.next_in_folder(row.text("!group_name"));
        let mut item = new_login();
        item["name"] = or_null(row.text("title"));
        copy(
            &mut item,
            "login",
            &row,
            &[("username", "username"), ("password", "password")],
        );
        set_uris(&mut item, [row.first(&["URL", "url", "Url"])]);
        let notes = row.first(&["note", "Note", "notes", "Notes"]);
        item["notes"] = or_null(notes);
        for (name, value) in &row.cells {
            if !KNOWN.contains(&name.to_lowercase().as_str()) {
                add_field(&mut item, name, value, TEXT);
            }
        }
        import.push(item);
    }
    Ok(())
}

fn delinea(import: &mut Import, text: &str) -> anyhow::Result<()> {
    for row in csv_with_header(text)? {
        import.next_in_folder(row.text("Folder"));
        let mut item = new_login();
        item["name"] = or_null(row.text("Secret Name"));
        item["notes"] = or_null(row.text("Notes"));
        let mut known = vec!["Secret Name", "Folder", "Notes"];
        if row.text("URL").is_empty() {
            to_note(&mut item);
        } else {
            set_uris(&mut item, [row.text("URL")]);
            let columns =
                [("username", "Username"), ("password", "Password")];
            copy(&mut item, "login", &row, &columns);
            known.extend(["URL", "Username", "Password"]);
        }
        for (name, value) in &row.cells {
            if known.contains(&name.as_str()) || value.trim().is_empty() {
                continue;
            }
            let kind = if name == "Password" { HIDDEN } else { TEXT };
            push_field(&mut item, name, value, kind);
        }
        import.push(item);
    }
    Ok(())
}

fn encryptr(import: &mut Import, text: &str) -> anyhow::Result<()> {
    for row in csv_with_header(text)? {
        let mut item = new_login();
        item["name"] = or_null(row.text("Label"));
        let notes = [row.text("Notes"), row.text("Text")];
        let notes: Vec<&str> =
            notes.into_iter().filter(|n| !n.trim().is_empty()).collect();
        item["notes"] = or_null(&notes.join("\n\n"));
        match row.text("Entry Type") {
            "Password" => {
                let columns =
                    [("username", "Username"), ("password", "Password")];
                copy(&mut item, "login", &row, &columns);
                set_uris(&mut item, [row.text("Site URL")]);
            }
            "Credit Card" => {
                become_type(&mut item, CARD);
                let columns =
                    [("cardholderName", "Name on card"), ("code", "CVV")];
                copy(&mut item, "card", &row, &columns);
                set_card_number(&mut item, row.text("Card Number"));
                let expiry = row.text("Expiry").split_once('/');
                if let Some((month, year)) = expiry {
                    item["card"]["expMonth"] =
                        parse_int(month).map(|m| m.to_string()).into();
                    item["card"]["expYear"] = parse_int(year)
                        .map(|y| y.saturating_add(2000).to_string())
                        .into();
                }
            }
            _ => {}
        }
        to_note_if_empty(&mut item);
        import.push(item);
    }
    Ok(())
}

// Sections of entries. An entry is lines of "label: value" and ends with
// "---"; a comment or text runs to its end.
fn kaspersky(import: &mut Import, text: &str) {
    let mut sections: [Vec<Vec<(&str, String)>>; 3] = Default::default();
    let mut section = None;
    let mut entry: Vec<(&str, String)> = vec![];
    for line in lines(text) {
        if line == "---" {
            if let Some(section) = section {
                let entries: &mut Vec<_> = &mut sections[section];
                entries.push(std::mem::take(&mut entry));
            }
            continue;
        }
        if let Some((label, value)) = entry.last_mut() {
            if *label == "Comment" || *label == "Text" {
                value.push('\n');
                value.push_str(line);
                continue;
            }
        }
        if let Some((label, value)) = line.split_once(':') {
            let value = value.get(1..).unwrap_or_default().to_string();
            entry.push((label, value));
        } else if entry.is_empty() {
            let names = ["Notes", "Websites", "Applications"];
            section = names.iter().position(|n| *n == line).or(section);
        }
    }
    let [notes, websites, applications] = sections;
    let get = |entry: &[(&str, String)], label| {
        let found = entry.iter().find(|(l, _)| *l == label);
        found.map_or("", |(_, value)| value).to_string()
    };
    for note in notes.iter().filter(|entry| !entry.is_empty()) {
        let mut item = new_login();
        item["name"] = or_null(&get(note, "Name"));
        item["notes"] = or_null(&get(note, "Text"));
        import.push(item);
    }
    let logins = websites.iter().chain(&applications);
    for login in logins.filter(|entry| !entry.is_empty()) {
        let mut item = new_login();
        let name = get(login, "Website name") + &get(login, "Application");
        let account = get(login, "Login name");
        let names: Vec<&str> = [name.as_str(), &account]
            .into_iter()
            .filter(|name| !name.trim().is_empty())
            .collect();
        item["name"] = or_null(&names.join(": "));
        item["notes"] = or_null(&get(login, "Comment"));
        item["login"]["username"] = or_null(&get(login, "Login"));
        item["login"]["password"] = or_null(&get(login, "Password"));
        set_uris(&mut item, [get(login, "Website URL").as_str()]);
        import.push(item);
    }
}

// Name|item, type, folder, notes, then values as "label|number|value".
fn msecure(import: &mut Import, text: &str) -> anyhow::Result<()> {
    fn label(cell: &str) -> Option<&str> {
        let mut parts = cell.splitn(3, '|');
        let (label, number) = (parts.next()?, parts.next()?);
        parts.next()?;
        let is_number = number.bytes().all(|b| b.is_ascii_digit());
        is_number.then_some(label)
    }
    fn value(cell: &str) -> &str {
        cell.splitn(3, '|').nth(2).unwrap_or_default()
    }

    for row in csv_rows_by(text, b',')? {
        let [name, ty, folder, rest @ ..] = row.as_slice() else {
            continue;
        };
        if folder != "Unassigned" {
            import.next_in_folder(folder);
        }
        let at = |i: usize| row.get(i).map_or("", String::as_str);
        let by_label = |name| {
            let cell = row.iter().find(|cell| label(cell) == Some(name));
            cell.map_or("", |cell| value(cell))
        };
        let mut item = new_login();
        let name = name.split('|').next().unwrap_or_default();
        item["name"] = or_null(name);
        match ty.as_str() {
            "Web Logins" | "Login" => {
                item["login"]["username"] = or_null(value(at(5)));
                item["login"]["password"] = or_null(value(at(6)));
                set_uris(&mut item, [value(at(4))]);
                item["notes"] = or_null(&at(3).replace("\\n", "\n"));
            }
            "Credit Card" => {
                become_type(&mut item, CARD);
                let (month, year) =
                    value(at(5)).split_once('/').unwrap_or_default();
                item["card"] = json!({
                    "number": or_null(value(at(4))),
                    "expMonth": or_null(month.trim()),
                    "expYear": or_null(year.trim()),
                    "code": or_null(by_label("Security Code")),
                    "cardholderName": or_null(by_label("Name on Card")),
                    "brand": or_null(value(at(9))),
                });
                let mut notes: Vec<String> = row[2..]
                    .iter()
                    .filter(|c| !c.trim().is_empty() && label(c).is_none())
                    .cloned()
                    .collect();
                for cell in [at(8), at(10), at(11)] {
                    if let Some(label) = label(cell) {
                        notes.push(format!("{label}: {}", value(cell)));
                    }
                }
                item["notes"] = notes.join("\n").into();
            }
            _ if !rest.is_empty() => {
                to_note(&mut item);
                for cell in rest.iter().filter(|c| !c.trim().is_empty()) {
                    add_note(&mut item, &format!("{cell}\n"));
                }
                if !ty.trim().is_empty() {
                    let name =
                        if name.trim().is_empty() { "--" } else { name };
                    item["name"] = format!("{ty}: {name}").into();
                }
            }
            _ => {}
        }
        import.push(item);
    }
    Ok(())
}

// each type of item is in a file of its own, known by its columns
fn myki(import: &mut Import, text: &str) -> anyhow::Result<()> {
    for row in csv_with_header(text)? {
        let mut item = new_login();
        item["name"] = or_null(row.text("nickname"));
        item["notes"] = or_null(row.text("additionalInfo").trim_end());
        let has = |name| row.get(name).is_some();
        let mut known = vec!["nickname", "additionalInfo"];
        if has("url") {
            set_uris(&mut item, [row.text("url")]);
            let columns = [
                ("username", "username"),
                ("password", "password"),
                ("totp", "twofaSecret"),
            ];
            copy(&mut item, "login", &row, &columns);
            known.push("url");
            known.extend(columns.map(|(_, column)| column));
        } else if has("authToken") {
            copy(&mut item, "login", &row, &[("totp", "authToken")]);
            known.push("authToken");
        } else if has("cardNumber") {
            become_type(&mut item, CARD);
            let columns = [
                ("cardholderName", "cardName"),
                ("expMonth", "exp_month"),
                ("expYear", "exp_year"),
                ("code", "cvv"),
            ];
            copy(&mut item, "card", &row, &columns);
            set_card_number(&mut item, row.text("cardNumber"));
            known.push("cardNumber");
            known.extend(columns.map(|(_, column)| column));
        } else if has("firstName") {
            become_type(&mut item, IDENTITY);
            let columns = [
                ("title", "title"),
                ("firstName", "firstName"),
                ("middleName", "middleName"),
                ("lastName", "lastName"),
                ("email", "email"),
                ("address1", "firstAddressLine"),
                ("address2", "secondAddressLine"),
                ("city", "city"),
                ("country", "country"),
                ("postalCode", "zipCode"),
            ];
            copy(&mut item, "identity", &row, &columns);
            // stays a field as well
            copy(&mut item, "identity", &row, &[("phone", "number")]);
            known.extend(columns.map(|(_, column)| column));
        } else if has("idType") {
            become_type(&mut item, IDENTITY);
            set_full_name(&mut item, row.text("idName"));
            let number = match row.text("idType") {
                "Passport" => "passportNumber",
                "Social Security" => "ssn",
                _ => "licenseNumber",
            };
            let columns = [("country", "idCountry"), (number, "idNumber")];
            copy(&mut item, "identity", &row, &columns);
            known.extend(["idName", "idNumber", "idCountry"]);
        } else if has("content") {
            to_note(&mut item);
            item["notes"] = or_null(row.text("content").trim_end());
            known.push("content");
        } else {
            continue;
        }
        copy_others(&mut item, &row, &known);
        import.push(item);
    }
    Ok(())
}

fn netwrix(import: &mut Import, text: &str) -> anyhow::Result<()> {
    const FOLDER: &[&str] = &["Organisationseinheit", "Organisational unit"];
    const NOTES: &[&str] = &["Informationen", "Kommentare"];
    const TOTP: &str = "One-Time Passwort";
    const SITES: &[&str] = &[
        "Internetseite",
        "Internetadresse",
        "Webseite",
        "Webseite1",
        "Website",
        "Webmail",
        "Web page",
        "URL",
    ];

    let mut rows = csv_rows_by(text, b';')?;
    // some exports have each whole line in quotes
    if matches!(rows[0].as_slice(), [only] if only.contains(';')) {
        let unquoted: Vec<String> =
            rows.iter().filter_map(|row| row.first().cloned()).collect();
        rows = csv_rows_by(&unquoted.join("\n"), b';')?;
    }
    let mut known = vec!["Beschreibung", "Benutzername", "Passwort", TOTP];
    known.extend([FOLDER, NOTES, SITES].into_iter().flatten());
    for row in with_header(rows)? {
        import.next_in_folder(row.first(FOLDER));
        let mut item = new_login();
        item["name"] = or_null(row.text("Beschreibung"));
        item["notes"] = or_null(row.first(NOTES).trim_end());
        let columns = [
            ("username", "Benutzername"),
            ("password", "Passwort"),
            ("totp", TOTP),
        ];
        copy(&mut item, "login", &row, &columns);
        set_uris(&mut item, SITES.iter().map(|site| row.text(site)));
        copy_others(&mut item, &row, &known);
        import.push(item);
    }
    Ok(())
}

fn nordpass(import: &mut Import, text: &str) -> anyhow::Result<()> {
    fn parsed(json: &str) -> anyhow::Result<Value> {
        if json.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(json).map_err(|_| wrong_format())
    }

    for row in csv_with_header(text)? {
        let ty = row.text("type");
        if !["password", "credit_card", "note", "identity"].contains(&ty) {
            continue;
        }
        import.next_in_folder(row.text("folder"));
        let mut item = new_login();
        item["name"] = or_null(row.text("name"));
        item["notes"] = or_null(row.text("note"));
        for field in array(&parsed(row.text("custom_fields"))?) {
            let kind = if field["type"] == "hidden" {
                HIDDEN
            } else {
                TEXT
            };
            let label = field["label"].as_str().unwrap_or_default();
            let value = field["value"].as_str().unwrap_or_default();
            add_field(&mut item, label, value, kind);
        }
        match ty {
            "password" => {
                let columns =
                    [("username", "username"), ("password", "password")];
                copy(&mut item, "login", &row, &columns);
                let more = parsed(row.text("additional_urls"))?;
                let more = array(&more).iter().filter_map(Value::as_str);
                let uris = std::iter::once(row.text("url")).chain(more);
                set_uris(&mut item, uris);
            }
            "credit_card" => {
                become_type(&mut item, CARD);
                let columns =
                    [("cardholderName", "cardholdername"), ("code", "cvc")];
                copy(&mut item, "card", &row, &columns);
                set_card_number(&mut item, row.text("cardnumber"));
                set_expiration(&mut item, row.text("expirydate"));
            }
            "identity" => {
                become_type(&mut item, IDENTITY);
                let columns = [
                    ("address1", "address1"),
                    ("address2", "address2"),
                    ("city", "city"),
                    ("state", "state"),
                    ("postalCode", "zipcode"),
                    ("email", "email"),
                    ("phone", "phone_number"),
                ];
                copy(&mut item, "identity", &row, &columns);
                set_full_name(&mut item, row.text("full_name"));
                item["identity"]["country"] =
                    or_null(&row.text("country").to_uppercase());
            }
            _ => to_note(&mut item),
        }
        import.push(item);
    }
    Ok(())
}

// name, tags, then columns named by the user
fn padlock(import: &mut Import, text: &str) -> anyhow::Result<()> {
    for row in csv_with_header(text)? {
        let [(_, name), (_, tags), fields @ ..] = row.cells.as_slice() else {
            continue;
        };
        if !row.extra.is_empty() {
            continue;
        }
        if !tags.trim().is_empty() {
            import.next_in_tags(tags.split(',').map(str::trim));
        }
        let mut item = new_login();
        item["name"] = or_null(name);
        for (label, value) in fields {
            add_by_label(&mut item, label.trim(), value);
        }
        import.push(item);
    }
    Ok(())
}

fn passpack(import: &mut Import, text: &str) -> anyhow::Result<()> {
    // {"<key>": ["{...}", ...]}, JSON in JSON
    fn nested(json: &str, key: &str) -> anyhow::Result<Vec<Value>> {
        if json.trim().is_empty() {
            return Ok(vec![]);
        }
        let json: Value =
            serde_json::from_str(json).map_err(|_| wrong_format())?;
        Ok(array(&json[key])
            .iter()
            .filter_map(|v| serde_json::from_str(v.as_str()?).ok())
            .collect())
    }

    for row in csv_with_header(text)? {
        let tags = nested(row.text("Tags"), "tags")?;
        let tags = tags.iter().filter_map(|tag| tag["tag"].as_str());
        import.next_in_tags(tags.filter(|tag| !tag.trim().is_empty()));
        let mut item = new_login();
        item["name"] = or_null(row.text("Entry Name"));
        let notes = row.first(&["Notes"]);
        let shared = row.first(&["Shared Notes"]);
        let mut notes = format!("{notes}\n\n{shared}\n");
        for extra in row.extra.iter().filter(|e| !e.trim().is_empty()) {
            notes.extend(["\n", extra]);
        }
        item["notes"] = notes.into();
        let columns = [("username", "User ID"), ("password", "Password")];
        copy(&mut item, "login", &row, &columns);
        set_uris(&mut item, [row.text("URL")]);
        for field in nested(row.text("Extra Fields"), "extraFields")? {
            let name = field["name"].as_str().unwrap_or_default();
            let value = field["data"].as_str().unwrap_or_default();
            add_field(&mut item, name, value, TEXT);
        }
        import.push(item);
    }
    Ok(())
}

fn passwordxp(import: &mut Import, text: &str) -> anyhow::Result<()> {
    const COLUMNS: &[(&str, &str)] = &[
        ("User name", "Username"),
        ("Titel", "Title"),
        ("Benutzername", "Username"),
        ("Konto", "Account"),
        ("Passwort", "Password"),
        ("Ge\u{e4}ndert am", "Modified"),
        ("Erstellt am", "Created"),
        ("L\u{e4}uft ab am", "Expire on"),
        ("Beschreibung", "Description"),
        ("Ge\u{e4}ndert von", "Modified by"),
        ("Gebruikersnaam", "Username"),
        ("Wachtwoord", "Password"),
        ("Gewijzigd", "Modified"),
        ("Gemaakt", "Created"),
        ("Verloopt op", "Expire on"),
        ("Beschrijving", "Description"),
        ("Gewijzigd door", "Modified by"),
    ];

    let mut rows = super::csv_rows(text)?;
    for name in &mut rows[0] {
        let english = COLUMNS.iter().find(|(foreign, _)| name == foreign);
        if let Some((_, english)) = english {
            *name = (*english).to_string();
        }
    }
    let rows = with_header(rows)?;
    if rows[0].text("Title").is_empty() {
        return Err(wrong_format());
    }
    let mut folder = "";
    for row in &rows {
        let title = row.text("Title");
        if title == ">>>" {
            continue;
        }
        let bracketed =
            title.strip_prefix('[').and_then(|t| t.strip_suffix(']'));
        if let Some(name) = bracketed {
            folder = name;
            continue;
        }
        import.next_in_folder(folder);
        let mut item = new_login();
        item["name"] = or_null(title);
        item["notes"] = or_null(row.text("Description"));
        let columns = [("username", "Username"), ("password", "Password")];
        copy(&mut item, "login", row, &columns);
        set_uris(&mut item, [row.text("URL")]);
        let known = ["Title", "Username", "URL", "Password", "Description"];
        copy_others(&mut item, row, &known);
        to_note_if_empty(&mut item);
        import.push(item);
    }
    Ok(())
}

fn remembear(import: &mut Import, text: &str) -> anyhow::Result<()> {
    for row in csv_with_header(text)? {
        if row.text("trash") == "true" {
            continue;
        }
        let mut item = new_login();
        item["name"] = or_null(row.text("name"));
        item["notes"] = or_null(row.text("notes"));
        if row.text("type") == "LoginItem" {
            let columns =
                [("username", "username"), ("password", "password")];
            copy(&mut item, "login", &row, &columns);
            set_uris(&mut item, [row.text("website")]);
        } else if row.text("type") == "CreditCardItem" {
            become_type(&mut item, CARD);
            let columns =
                [("cardholderName", "cardholder"), ("code", "verification")];
            copy(&mut item, "card", &row, &columns);
            set_card_number(&mut item, row.text("number"));
            let month = parse_int(row.text("expiryMonth"))
                .filter(|month| (1..=12).contains(month));
            let year = parse_int(row.text("expiryYear"));
            item["card"]["expMonth"] = month.map(|m| m.to_string()).into();
            item["card"]["expYear"] = year.map(|y| y.to_string()).into();
            add_field(&mut item, "PIN", row.text("pin"), TEXT);
            add_field(&mut item, "Zip Code", row.text("zipCode"), TEXT);
        }
        import.push(item);
    }
    Ok(())
}

fn roboform(import: &mut Import, text: &str) -> anyhow::Result<()> {
    let rows = csv_with_header(text)?;
    let count = rows.len();
    for (i, row) in rows.iter().enumerate() {
        import.next_in_folder(row.text("Folder"));
        let mut item = new_login();
        item["name"] = or_null(row.text("Name"));
        item["notes"] = or_null(row.text("Note"));
        item["login"]["username"] = or_null(row.text("Login"));
        item["login"]["password"] = or_null(row.first(&["Pwd", "Password"]));
        set_uris(&mut item, [row.first(&["Url", "URL"])]);
        let extra = row.extra.iter().map(String::as_str);
        let old = row.text("Rf_fields");
        let new = row.text("RfFieldsV2");
        if !old.trim().is_empty() {
            for field in std::iter::once(old).chain(extra) {
                add_roboform_field(&mut item, field);
            }
        } else if !new.trim().is_empty() {
            let (mut users, mut passwords) = (0, 0);
            for field in std::iter::once(new).chain(extra) {
                add_roboform_field_v2(
                    &mut item,
                    field,
                    &mut users,
                    &mut passwords,
                );
            }
        }
        to_note_if_empty(&mut item);
        // the last line can be a leftover
        if i + 1 == count
            && is_blank(&item["name"])
            && is_blank(&item["login"]["password"])
        {
            import.relations.retain(|(of, _)| *of < import.items.len());
            continue;
        }
        import.push(item);
    }
    Ok(())
}

fn add_roboform_field(item: &mut Value, field: &str) {
    let parts: Vec<&str> = field.split(':').collect();
    let (label, value) = match parts.as_slice() {
        [label, value, "rck", _] | [label, _, value, ..] => (*label, *value),
        _ => return,
    };
    let label = if label == "-no-name-" { "" } else { label };
    add_field(item, label, value, TEXT);
}

fn add_roboform_field_v2(
    item: &mut Value,
    field: &str,
    users: &mut u32,
    passwords: &mut u32,
) {
    let parts: Vec<&str> = field.split(',').collect();
    let [label, _, _, ty, value, ..] = parts.as_slice() else {
        return;
    };
    let mut label = (*label).to_string();
    match label.as_str() {
        "TOTP KEY$" => {
            item["login"]["totp"] = (*value).into();
            return;
        }
        "User ID$" if item["login"]["username"] == *value => return,
        "Password$" if item["login"]["password"] == *value => return,
        "User ID$" => {
            *users += 1;
            label = format!("Alternate User ID {users}");
        }
        "Password$" => {
            *passwords += 1;
            label = format!("Alternate Password {passwords}");
        }
        "-no-name-" => label.clear(),
        _ => {}
    }
    let kind = if *ty == "pwd" { HIDDEN } else { TEXT };
    add_field(item, &label, value, kind);
}

fn truekey(import: &mut Import, text: &str) -> anyhow::Result<()> {
    const SKIPPED: [&str; 11] = [
        "autologin",
        "document_content",
        "favorite",
        "hexcolor",
        "kind",
        "note",
        "protectedwithpassword",
        "subdomainonly",
        "title",
        "tk_export_version",
        "type",
    ];

    for row in csv_with_header(text)? {
        let mut item = new_login();
        let favorite = row.text("favorite").eq_ignore_ascii_case("true");
        item["favorite"] = favorite.into();
        let kind = row.text("kind");
        if kind == "login" {
            item["name"] = or_null(row.text("name"));
            item["notes"] = or_null(row.text("memo"));
            let columns = [("username", "login"), ("password", "password")];
            copy(&mut item, "login", &row, &columns);
            set_uris(&mut item, [row.text("url")]);
            import.push(item);
            continue;
        }
        item["name"] = or_null(row.text("title"));
        item["notes"] = or_null(row.text("note"));
        if kind == "cc" {
            become_type(&mut item, CARD);
            copy(
                &mut item,
                "card",
                &row,
                &[("cardholderName", "cardholder")],
            );
            set_card_number(&mut item, row.text("number"));
            let date = row.text("expiryDate").get(..10);
            let date = date.and_then(|d| d.parse::<jiff::civil::Date>().ok());
            if let Some(date) = date {
                item["card"]["expMonth"] = date.month().to_string().into();
                item["card"]["expYear"] = date.year().to_string().into();
            }
        } else {
            to_note(&mut item);
            if !item["notes"].is_null() {
                item["notes"] = or_null(row.text("document_content"));
            }
            for (name, value) in &row.cells {
                if !SKIPPED.contains(&name.to_lowercase().as_str()) {
                    add_field(&mut item, name, value, TEXT);
                }
            }
        }
        import.push(item);
    }
    Ok(())
}

fn zohovault(import: &mut Import, text: &str) -> anyhow::Result<()> {
    for row in csv_with_header(text)? {
        let name = row.first(&["Password Name", "Secret Name"]);
        if name.is_empty() {
            continue;
        }
        import.next_in_folder(row.text("Folder Name"));
        let mut item = new_login();
        item["name"] = name.into();
        item["favorite"] = (row.text("Favorite") == "1").into();
        item["notes"] = or_null(row.text("Notes"));
        item["login"]["totp"] = or_null(row.first(&["TOTP", "login_totp"]));
        set_uris(&mut item, [row.first(&["Password URL", "Secret URL"])]);
        for column in ["SecretData", "CustomData"] {
            for line in lines(row.text(column)) {
                let (label, value) = line.split_once(':').unwrap_or_default();
                if value.trim().is_empty() || label == "SecretType" {
                    continue;
                }
                let lower = label.to_lowercase();
                let is = |names: &[&str]| names.contains(&lower.as_str());
                if is(USERNAMES)
                    && fill(&mut item, "login", "username", value)
                    || is(PASSWORDS)
                        && fill(&mut item, "login", "password", value)
                    || label.trim().is_empty()
                {
                    continue;
                }
                add_field(&mut item, label, value, TEXT);
            }
        }
        to_note_if_empty(&mut item);
        import.push(item);
    }
    Ok(())
}

// a web page with the data as JSON in its first text area
fn clipperz(import: &mut Import, text: &str) -> anyhow::Result<()> {
    let json = text
        .split_once("<textarea")
        .and_then(|(_, rest)| rest.split_once('>'))
        .and_then(|(_, rest)| rest.split_once("</textarea>"))
        .map(|(json, _)| unescape(json))
        .filter(|json| !json.trim().is_empty())
        .ok_or_else(|| super::fail("Missing textarea."))?;
    let entries: Value =
        serde_json::from_str(&json).map_err(|_| wrong_format())?;
    for entry in array(&entries) {
        let mut item = new_login();
        let label = entry["label"].as_str().unwrap_or_default();
        // Clipperz puts its tags after U+E009
        let name = label.split(" \u{e009}").next().unwrap_or_default();
        item["name"] = or_null(name);
        let notes = entry["data"]["notes"].as_str().unwrap_or_default();
        item["notes"] = or_null(&notes.replace("\\n", "\n"));
        let fields = entry["currentVersion"]["fields"].as_object();
        // a field that is only by its type a password gives way to one that
        // is also called so
        let mut replaceable = None;
        for field in fields.into_iter().flatten().map(|(_, field)| field) {
            let label = field["label"].as_str().unwrap_or_default();
            let value = field["value"].as_str().unwrap_or_default();
            let ty = field["actionType"].as_str().unwrap_or_default();
            let lower = label.to_lowercase();
            let is = |names: &[&str]| names.contains(&lower.as_str());
            let done = match ty.to_lowercase().as_str() {
                "password" => {
                    if is(PASSWORDS) {
                        if let Some(old) = replaceable.take() {
                            let password = item["login"]["password"].take();
                            let password = password.as_str().unwrap_or("");
                            add_field(&mut item, old, password, HIDDEN);
                        }
                    }
                    let set = fill(&mut item, "login", "password", value);
                    if set && !is(PASSWORDS) {
                        replaceable = Some(label);
                    }
                    set
                }
                "email" | "username" | "user" | "name" => {
                    fill(&mut item, "login", "username", value)
                }
                "url" => {
                    array(&item["login"]["uris"]).is_empty() && {
                        set_uris(&mut item, [value]);
                        true
                    }
                }
                _ if is(PASSWORDS) => {
                    fill(&mut item, "login", "password", value)
                }
                _ if is(USERNAMES) => {
                    fill(&mut item, "login", "username", value)
                }
                _ => {
                    is(URIS) && array(&item["login"]["uris"]).is_empty() && {
                        set_uris(&mut item, [value]);
                        true
                    }
                }
            };
            if !done {
                let kind = if field["hidden"] == true {
                    HIDDEN
                } else {
                    TEXT
                };
                add_field(&mut item, label, value, kind);
            }
        }
        to_note_if_empty(&mut item);
        import.push(item);
    }
    Ok(())
}

fn unescape(html: &str) -> String {
    let mut text = String::new();
    let mut rest = html;
    while let Some((before, after)) = rest.split_once('&') {
        text.push_str(before);
        let entity = after.split_once(';').and_then(|(name, after)| {
            let c = match name {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                "nbsp" => '\u{a0}',
                _ => {
                    let code = name.strip_prefix('#')?;
                    let code = code.strip_prefix(['x', 'X']).map_or_else(
                        || code.parse(),
                        |hex| u32::from_str_radix(hex, 16),
                    );
                    char::from_u32(code.ok()?)?
                }
            };
            Some((c, after))
        });
        let (c, after) = entity.unwrap_or(('&', after));
        text.push(c);
        rest = after;
    }
    text + rest
}

#[cfg(test)]
mod test {
    use super::super::test::parse;
    use super::*;

    #[test]
    fn labels_say_where_values_go() {
        let import = parse(
            "padlockcsv",
            "name,tags,User,PIN,web,x\nA,\"t1, t2\",u,1,a.com,y",
        );
        assert_eq!(import.folders, ["t1"]);
        let login = &import.items[0]["login"];
        assert_eq!(login["username"], "u");
        assert_eq!(login["password"], "1");
        assert_eq!(login["uris"][0]["uri"], "http://a.com");
        assert_eq!(import.items[0]["fields"][0]["name"], "x");
        let import = parse(
            "zohovaultcsv",
            "Secret Name,SecretData\nA,\"SecretType:Web\nuser:u\nk\nz:1\"",
        );
        assert_eq!(import.items[0]["login"]["username"], "u");
        assert_eq!(import.items[0]["fields"][0]["value"], "1");
    }

    #[test]
    fn reads_kaspersky_sections() {
        let import = parse(
            "kasperskytxt",
            "Websites\n\nWebsite name: A\nWebsite URL: a.com\n\
             Login name: work\nLogin: u\nPassword: p:q\nComment: c\nd: e\n\
             \n---\n\nNotes\n\nName: N\nText: t\n\n---\n",
        );
        assert_eq!(import.items[0]["name"], "N");
        assert_eq!(import.items[1]["name"], "A: work");
        assert_eq!(import.items[1]["login"]["password"], "p:q");
        assert_eq!(import.items[1]["notes"], "c\nd: e\n");
    }

    #[test]
    fn reads_msecure_values() {
        let import = parse(
            "msecurecsv",
            "A|1,Login,F,x\\ny,Website|2|a.com,Username|7|u,Password|8|p|q\n\
             C|2,Credit Card,,hi,Card Number|9|4111,Expiration Date|11|1/2030\
             ,Security Code|9|123\nN|3,Note,,text",
        );
        assert_eq!(import.items[0]["login"]["password"], "p|q");
        assert_eq!(import.items[0]["notes"], "x\ny");
        assert_eq!(import.items[1]["card"]["code"], "123");
        assert_eq!(import.items[1]["card"]["expYear"], "2030");
        assert_eq!(import.items[2]["name"], "Note: N");
    }

    #[test]
    fn reads_items_of_several_types() {
        let import = parse(
            "nordpasscsv",
            "name,type,cardnumber,expirydate,full_name,country\n\
             A,credit_card,4111,01/30,,\nB,identity,,,Ann Lee,pl\nF,folder,,,,",
        );
        assert_eq!(import.items.len(), 2);
        assert_eq!(import.items[0]["card"]["brand"], "Visa");
        assert_eq!(import.items[0]["card"]["expMonth"], "1");
        assert_eq!(import.items[1]["identity"]["lastName"], "Lee");
        assert_eq!(import.items[1]["identity"]["country"], "PL");
        let import =
            parse("mykicsv", "nickname,idType,idNumber\nA,Passport,7");
        assert_eq!(import.items[0]["identity"]["passportNumber"], "7");
        let import = parse("truekeycsv", "kind,title,number\ncc,A,36");
        assert_eq!(import.items[0]["card"]["brand"], "Diners Club");
        let import = parse(
            "encryptrcsv",
            "Entry Type,Label,Expiry,Notes,Text\nCredit Card,A,02/29,n,t",
        );
        assert_eq!(import.items[0]["card"]["expYear"], "2029");
        assert_eq!(import.items[0]["notes"], "n\n\nt");
        let import = parse(
            "remembearcsv",
            "type,name,expiryMonth,pin,trash\n\
             CreditCardItem,A,13,1,\nLoginItem,B,,,true",
        );
        assert_eq!(import.items.len(), 1);
        assert_eq!(import.items[0]["card"]["expMonth"], Value::Null);
        let import = parse("delineacsv", "Secret Name,URL,Password\nA,,p");
        assert_eq!(import.items[0]["fields"][0]["type"], HIDDEN);
    }

    #[test]
    fn reads_free_form_fields() {
        let import = parse(
            "roboformcsv",
            "Name,Login,Pwd,Folder,RfFieldsV2\n\
             A,u,p,/F,\"User ID$,,,txt,u\",\"User ID$,,,txt,w\",\
             \"Password$,,,pwd,q\",\"TOTP KEY$,,,txt,t\"",
        );
        assert_eq!(import.folders, ["F"]);
        let item = &import.items[0];
        assert_eq!(item["login"]["totp"], "t");
        assert_eq!(item["fields"][0]["name"], "Alternate User ID 1");
        assert_eq!(item["fields"][1]["type"], HIDDEN);
        let import = parse(
            "passwordxpcsv",
            "Titel;Benutzername;Passwort;Konto\n>>>;;;\n[F];;;\nA;u;p;k",
        );
        assert_eq!(import.folders, ["F"]);
        assert_eq!(import.items[0]["fields"][0]["name"], "Account");
        let import = parse(
            "netwrixpasswordsecure",
            "\"Beschreibung;Passwort;Tag\"\n\"A;p;x\"",
        );
        assert_eq!(import.items[0]["login"]["password"], "p");
        assert_eq!(import.items[0]["fields"][0]["name"], "Tag");
        let import = parse(
            "passpackcsv",
            "Entry Name,Tags\nA,\"{\"\"tags\"\":[\"\"{\\\"\"tag\\\"\":\\\"\"T\\\"\"}\"\"]}\"",
        );
        assert_eq!(import.folders, ["T"]);
        let import = parse("buttercupcsv", "title,URL,more\nA,a.com,x");
        assert_eq!(import.items[0]["fields"][0]["name"], "more");
    }

    #[test]
    fn a_named_password_wins_in_clipperz() {
        let import = parse(
            "clipperzhtml",
            r#"<html><textarea>[{"label":"A &amp;b \ue009x","currentVersion":{"fields":{
            "1":{"label":"x","value":"1","actionType":"PASSWORD","hidden":true},
            "2":{"label":"Password","value":"2","actionType":"PASSWORD"},
            "3":{"label":"note","value":"&lt;3","actionType":"NONE"}}}}]
            </textarea></html>"#,
        );
        let item = &import.items[0];
        assert_eq!(item["name"], "A &b");
        assert_eq!(item["login"]["password"], "2");
        assert_eq!(item["fields"][0]["value"], "1");
        assert_eq!(item["fields"][1]["value"], "<3");
    }
}
