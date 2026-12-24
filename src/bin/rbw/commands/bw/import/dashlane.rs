use serde_json::Value;

use super::{
    add_field, add_note, become_type, copy, copy_others, csv_with_header,
    fill, new_login, or_null, plain, set_card_number, set_expiration,
    set_full_name, set_uris, to_note, to_note_if_empty, wrong_format,
    Formats, Import, Row, CARD, IDENTITY, TEXT,
};
use crate::commands::bw::vault::array;

pub const FORMATS: Formats = &[("dashlanecsv", csv), ("dashlanejson", json)];

// each type of item is in a file of its own, known by its first columns
fn csv(import: &mut Import, text: &str) -> anyhow::Result<()> {
    let rows = csv_with_header(text)?;
    let columns: Vec<&str> = rows[0]
        .cells
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    let first = [columns[0], columns.get(1).copied().unwrap_or_default()];
    // the data of one person becomes one item
    let names = rows.iter().filter(|row| row.text("type") == "name");
    if columns.contains(&"type")
        && columns.contains(&"title")
        && names.count() == 1
    {
        import.push(person(&rows));
        return Ok(());
    }
    for row in &rows {
        let mut item = new_login();
        match first {
            ["username", _] => {
                import.next_in_folder(row.text("category"));
                read_login(&mut item, row);
            }
            ["type", "account_name"] => read_payment(&mut item, row),
            ["type", "number"] => read_document(&mut item, row),
            ["type", "title"] => {
                to_note(&mut item);
                item["name"] = or_null(row.text("item_name"));
                if row.text("type") == "name" {
                    let parts = ["title", "first_name", "middle_name"];
                    let name = parts.map(|part| row.text(part)).join(" ");
                    let name = format!("{name} {}", row.text("last_name"));
                    item["name"] =
                        or_null(name.replacen("  ", " ", 1).trim());
                }
                copy_others(&mut item, row, &[]);
            }
            ["title", "note"] => {
                to_note(&mut item);
                item["name"] = or_null(row.text("title"));
                item["notes"] = or_null(row.text("note"));
                copy_others(&mut item, row, &["title", "note"]);
            }
            _ => {}
        }
        to_note_if_empty(&mut item);
        import.push(item);
    }
    Ok(())
}

fn read_login(item: &mut Value, row: &Row) {
    item["name"] = or_null(row.text("title"));
    item["notes"] = or_null(row.text("note"));
    let totp = if row.get("otpUrl").is_some() {
        "otpUrl"
    } else {
        "otpSecret"
    };
    let columns = [
        ("username", "username"),
        ("password", "password"),
        ("totp", totp),
    ];
    copy(item, "login", row, &columns);
    set_uris(item, [row.text("url")]);
    let known = [
        "title",
        "note",
        "username",
        "password",
        "url",
        "otpSecret",
        "category",
    ];
    copy_others(item, row, &known);
}

fn read_payment(item: &mut Value, row: &Row) {
    become_type(item, CARD);
    item["name"] = or_null(row.text("account_name"));
    match row.text("type") {
        "credit_card" | "payment_card" => {
            item["name"] = or_null(row.first(&["name", "account_name"]));
            let columns =
                [("cardholderName", "account_name"), ("code", "code")];
            copy(item, "card", row, &columns);
            set_card_number(item, row.text("cc_number"));
            let month = row.text("expiration_month");
            let year = row.text("expiration_year");
            set_expiration(item, &format!("{month}/{year}"));
            let known = [
                "account_name",
                "account_holder",
                "cc_number",
                "code",
                "expiration_month",
                "expiration_year",
                "name",
            ];
            copy_others(item, row, &known);
        }
        "bank" => {
            let columns = [
                ("cardholderName", "account_holder"),
                ("number", "account_number"),
            ];
            copy(item, "card", row, &columns);
            let known = ["account_name", "account_holder", "account_number"];
            copy_others(item, row, &known);
        }
        _ => copy_others(item, row, &[]),
    }
}

fn read_document(item: &mut Value, row: &Row) {
    become_type(item, IDENTITY);
    let ty = row.text("type");
    item["name"] = format!("{} {ty}", row.text("name")).into();
    let mut known = vec!["name", "number"];
    let key = match ty {
        "passport" => "passportNumber",
        "social_security" => "ssn",
        "card" | "license" | "tax_number" => "licenseNumber",
        _ => {
            item["name"] = Value::Null;
            copy_others(item, row, &known);
            return;
        }
    };
    item["identity"][key] = or_null(row.text("number"));
    if ty == "tax_number" {
        item["name"] = ty.into();
    } else {
        set_full_name(item, row.text("name"));
    }
    if ty == "license" {
        copy(item, "identity", row, &[("state", "state")]);
        known.push("state");
    }
    copy_others(item, row, &known);
}

fn person(rows: &[Row]) -> Value {
    const KNOWN: [&str; 14] = [
        "address",
        "city",
        "country",
        "email",
        "first_name",
        "item_name",
        "last_name",
        "login",
        "middle_name",
        "phone_number",
        "state",
        "title",
        "type",
        "zip",
    ];

    let mut item = new_login();
    become_type(&mut item, IDENTITY);
    for row in rows {
        let columns: &[(&str, &str)] = match row.text("type") {
            "name" => {
                let parts = ["first_name", "middle_name", "last_name"];
                let name = parts.map(|part| row.text(part));
                set_full_name(&mut item, &name.join(" "));
                let parts = [row.text("title"), name[0], name[1], name[2]];
                let parts: Vec<&str> =
                    parts.into_iter().filter(|p| !p.is_empty()).collect();
                item["name"] = parts.join(" ").into();
                &[("title", "title"), ("username", "login")]
            }
            "email" => &[("email", "email")],
            "number" => &[("phone", "phone_number")],
            "address" => &[
                ("address1", "address"),
                ("city", "city"),
                ("postalCode", "zip"),
                ("state", "state"),
                ("country", "country"),
            ],
            _ => &[],
        };
        copy(&mut item, "identity", row, columns);
        copy_others(&mut item, row, &KNOWN);
    }
    item
}

fn json(import: &mut Import, text: &str) -> anyhow::Result<()> {
    let data: Value =
        serde_json::from_str(text).map_err(|_| wrong_format())?;
    let data = data.as_object().ok_or_else(wrong_format)?;
    let list = |name| data.get(name).map(array).unwrap_or_default();
    for source in list("ADDRESS") {
        let get = |name: &str| source[name].as_str().unwrap_or_default();
        let mut item = new_login();
        become_type(&mut item, IDENTITY);
        item["name"] = or_null(get("addressName"));
        for (key, name) in [
            ("address1", "addressFull"),
            ("city", "city"),
            ("state", "state"),
            ("postalCode", "zipcode"),
        ] {
            item["identity"][key] = or_null(get(name));
        }
        let country = get("country").to_uppercase();
        item["identity"]["country"] = or_null(&country);
        import.push(item);
    }
    for source in list("AUTHENTIFIANT") {
        let get = |name: &str| source[name].as_str().unwrap_or_default();
        let mut item = new_login();
        item["name"] = or_null(get("title"));
        for name in ["login", "secondaryLogin"] {
            fill(&mut item, "login", "username", or_null(get(name)));
        }
        let email = get("email");
        if !email.trim().is_empty()
            && !fill(&mut item, "login", "username", email)
        {
            add_note(&mut item, &format!("Email: {email}\n"));
        }
        add_note(&mut item, get("note"));
        item["login"]["password"] = or_null(get("password"));
        set_uris(&mut item, [get("domain")]);
        to_note_if_empty(&mut item);
        import.push(item);
    }
    push_notes(import, list("BANKSTATEMENT"), Ok("BankAccountName"));
    push_notes(import, list("IDCARD"), Ok("Fullname"));
    for source in list("PAYMENTMEANS_CREDITCARD") {
        let get = |name: &str| source[name].as_str().unwrap_or_default();
        let mut item = new_login();
        become_type(&mut item, CARD);
        set_card_number(&mut item, get("cardNumber"));
        item["card"]["cardholderName"] = or_null(get("owner"));
        let brand = item["card"]["brand"].as_str().unwrap_or_default();
        let name = [get("bank"), brand];
        let name: Vec<&str> =
            name.into_iter().filter(|n| !n.trim().is_empty()).collect();
        item["name"] = or_null(&name.join(" - "));
        import.push(item);
    }
    for source in list("IDENTITY") {
        let get = |name: &str| source[name].as_str().unwrap_or_default();
        let mut item = new_login();
        become_type(&mut item, IDENTITY);
        item["name"] = or_null(get("fullName"));
        set_full_name(&mut item, get("fullName"));
        item["identity"]["username"] = or_null(get("pseudo"));
        import.push(item);
    }
    let known = [
        "ADDRESS",
        "AUTHENTIFIANT",
        "BANKSTATEMENT",
        "EMAIL",
        "IDCARD",
        "IDENTITY",
        "PAYMENTMEANS_CREDITCARD",
        "PAYMENTMEAN_PAYPAL",
    ];
    for (name, sources) in data {
        if !known.contains(&name.as_str()) {
            push_notes(import, array(sources), Err("Generic Note"));
        }
    }
    Ok(())
}

// named after one of its parts, or all the same
fn push_notes(
    import: &mut Import,
    sources: &[Value],
    name: Result<&str, &str>,
) {
    for source in sources.iter().filter_map(Value::as_object) {
        let mut item = new_login();
        to_note(&mut item);
        item["name"] = match name {
            Ok(part) => source.get(part).cloned().into(),
            Err(name) => name.into(),
        };
        for (key, value) in source {
            if name != Ok(key.as_str()) {
                add_field(&mut item, key, &plain(value), TEXT);
            }
        }
        import.push(item);
    }
}

#[cfg(test)]
mod test {
    use super::super::test::parse;

    #[test]
    fn knows_the_file_by_its_columns() {
        let import = parse(
            "dashlanecsv",
            "username,username2,title,password,note,url,category,otpSecret\n\
             u,v,A,p,n,a.com,F,s",
        );
        assert_eq!(import.folders, ["F"]);
        assert_eq!(import.items[0]["login"]["totp"], "s");
        assert_eq!(import.items[0]["fields"][0]["name"], "username2");
        let import = parse(
            "dashlanecsv",
            "type,account_name,cc_number,expiration_month,expiration_year\n\
             payment_card,Ann,4111,02,2030",
        );
        assert_eq!(import.items[0]["card"]["expMonth"], "2");
        assert_eq!(import.items[0]["fields"][0]["name"], "type");
        let import =
            parse("dashlanecsv", "type,number,name\npassport,7,Ann Lee");
        assert_eq!(import.items[0]["name"], "Ann Lee passport");
        assert_eq!(import.items[0]["identity"]["passportNumber"], "7");
        let import = parse(
            "dashlanecsv",
            "type,title,first_name,middle_name,last_name,email\n\
             name,MR,Ann,,Lee,\nemail,,,,,a@b.c",
        );
        assert_eq!(import.items.len(), 1);
        assert_eq!(import.items[0]["identity"]["email"], "a@b.c");
        assert_eq!(import.items[0]["name"], "MR Ann Lee");
    }

    #[test]
    fn reads_json() {
        let import = parse(
            "dashlanejson",
            r#"{"AUTHENTIFIANT":[{"title":"A","login":"u","email":"e",
            "note":"n"}],"PAYMENTMEANS_CREDITCARD":[{"bank":"B",
            "cardNumber":"4111"}],"SECURENOTE":[{"x":1}],"EMAIL":[{}]}"#,
        );
        assert_eq!(import.items.len(), 3);
        assert_eq!(import.items[0]["notes"], "Email: e\nn");
        assert_eq!(import.items[1]["name"], "B - Visa");
        assert_eq!(import.items[2]["name"], "Generic Note");
        assert_eq!(import.items[2]["fields"][0]["value"], "1");
    }
}
