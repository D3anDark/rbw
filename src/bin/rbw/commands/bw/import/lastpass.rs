use serde_json::Value;

use super::{
    add_field, become_type, copy, csv_with_header, fill, is_blank, lines,
    new_login, or_null, set_card_number, set_uris, to_note, Formats, Import,
    Row, CARD, IDENTITY, TEXT,
};

pub const FORMATS: Formats =
    &[("lastpasscsv", lastpass), ("passboltcsv", lastpass)];

// LastPass keeps other types of items in the text of a note
const NOTE_CARD: &[(&str, &str)] = &[
    ("Number", "number"),
    ("Name on Card", "cardholderName"),
    ("Security Code", "code"),
    ("Expiration Date", "expMonth"),
];
const NOTE_ADDRESS: &[(&str, &str)] = &[
    ("Title", "title"),
    ("First Name", "firstName"),
    ("Last Name", "lastName"),
    ("Middle Name", "middleName"),
    ("Company", "company"),
    ("Address 1", "address1"),
    ("Address 2", "address2"),
    ("Address 3", "address3"),
    ("City / Town", "city"),
    ("State", "state"),
    ("Zip / Postal Code", "postalCode"),
    ("Country", "country"),
    ("Email Address", "email"),
    ("Username", "username"),
];

fn lastpass(import: &mut Import, text: &str) -> anyhow::Result<()> {
    for row in csv_with_header(text)? {
        let group = row.text("grouping").replace('\\', "/");
        let group: String =
            group.chars().filter(|c| !c.is_control()).collect();
        if !group.trim().is_empty() && group != "(none)" {
            let folder = import.index_of(&group);
            import.relations.push((import.items.len(), folder));
        }
        if row.get("profilename").is_some()
            && row.get("profilelanguage").is_some()
        {
            push_profile(import, &row);
            continue;
        }
        let mut item = new_login();
        item["name"] = or_null(row.text("name"));
        item["favorite"] =
            (!import.for_organization && row.text("fav") == "1").into();
        if row.text("url") == "http://sn" {
            read_note(&mut item, row.text("extra"));
        } else {
            item["notes"] = or_null(row.text("extra"));
            let columns = [
                ("username", "username"),
                ("password", "password"),
                ("totp", "totp"),
            ];
            copy(&mut item, "login", &row, &columns);
            set_uris(&mut item, [row.text("url")]);
        }
        import.push(item);
    }
    Ok(())
}

// a form fill profile is a person, a card or both
fn push_profile(import: &mut Import, row: &Row) {
    const PERSONAL: [&str; 7] = [
        "title",
        "firstname",
        "lastname",
        "address1",
        "phone",
        "username",
        "email",
    ];

    let mut card = new_login();
    card["name"] = or_null(row.text("profilename"));
    let mut person = card.clone();
    become_type(&mut card, CARD);
    copy(
        &mut card,
        "card",
        row,
        &[("cardholderName", "ccname"), ("code", "cccsc")],
    );
    set_card_number(&mut card, row.text("ccnum"));
    if let Some((year, month)) = row.text("ccexp").split_once('-') {
        let month = month.split('-').next().unwrap_or_default();
        let month = match month.strip_prefix('0') {
            Some(digit) if digit.len() == 1 => digit,
            _ => month,
        };
        card["card"]["expYear"] = or_null(year);
        card["card"]["expMonth"] = or_null(month);
    }
    if row.first(&PERSONAL).is_empty() {
        card["notes"] = or_null(row.text("notes"));
        import.push(card);
        return;
    }
    if !row.text("ccnum").trim().is_empty() {
        import.push(card);
    }

    become_type(&mut person, IDENTITY);
    person["notes"] = or_null(row.text("notes"));
    let columns = [
        ("title", "title"),
        ("firstName", "firstname"),
        ("middleName", "middlename"),
        ("lastName", "lastname"),
        ("username", "username"),
        ("company", "company"),
        ("ssn", "ssn"),
        ("address1", "address1"),
        ("address2", "address2"),
        ("address3", "address3"),
        ("city", "city"),
        ("state", "state"),
        ("postalCode", "zip"),
        ("country", "country"),
        ("email", "email"),
        ("phone", "phone"),
    ];
    copy(&mut person, "identity", row, &columns);
    let mut title = row.text("title").chars();
    if let Some(first) = title.next() {
        let title: String =
            first.to_uppercase().chain(title.by_ref()).collect();
        person["identity"]["title"] = or_null(&title);
    }
    import.push(person);
}

fn read_note(item: &mut Value, text: &str) {
    let all = lines(text);
    let ty = all[0].strip_prefix("NoteType:").unwrap_or_default();
    let (section, labels) = match ty {
        "Credit Card" => ("card", NOTE_CARD),
        "Address" => ("identity", NOTE_ADDRESS),
        _ => {
            to_note(item);
            item["notes"] = or_null(text);
            return;
        }
    };
    become_type(item, if section == "card" { CARD } else { IDENTITY });
    for (i, line) in all.iter().enumerate().skip(1) {
        let (label, value) = line.split_once(':').unwrap_or_default();
        // the notes are last and may have lines that look like fields
        if label == "Notes" && !value.trim().is_empty() {
            let mut notes = vec![value];
            notes.extend(&all[i + 1..]);
            item["notes"] = notes.join("\n").into();
            break;
        }
        if label.trim().is_empty() || value.trim().is_empty() {
            continue;
        }
        match labels.iter().find(|(known, _)| *known == label) {
            Some((_, key)) => item[section][*key] = value.into(),
            None => add_field(item, label, value, TEXT),
        }
    }
    if section == "card" {
        // January,2030
        let date = item["card"]["expMonth"].take();
        let (month, year) = date
            .as_str()
            .and_then(|date| date.split_once(','))
            .unwrap_or_default();
        item["card"]["expMonth"] = month_number(month).into();
        fill(item, "card", "expYear", or_null(year));
    }
    if is_blank(&item["notes"]) {
        item["notes"] = Value::Null;
    }
}

fn month_number(name: &str) -> Option<String> {
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct",
        "nov", "dec",
    ];

    let name = name.trim().to_lowercase();
    let month = MONTHS.iter().position(|month| name.starts_with(month))? + 1;
    Some(month.to_string())
}

#[cfg(test)]
mod test {
    use super::super::test::parse;

    #[test]
    fn reads_logins_and_typed_notes() {
        let import = parse(
            "lastpasscsv",
            "url,username,password,extra,name,grouping,fav\n\
             https://a.com,u,p,x,A,F\\G,1\n\
             http://sn,,,\"NoteType:Credit Card\nName on Card:Ann\n\
             Number:4111\nExpiration Date:March,2030\nBank:B\nNotes:x\n\
             a:b\",C,(none),0\nhttp://sn,,,plain,N,,0",
        );
        assert_eq!(import.folders, ["F/G"]);
        assert_eq!(import.items[0]["favorite"], true);
        let card = &import.items[1];
        assert_eq!(card["card"]["expMonth"], "3");
        assert_eq!(card["card"]["expYear"], "2030");
        assert_eq!(card["notes"], "x\na:b");
        assert_eq!(card["fields"][0]["name"], "Bank");
        assert_eq!(import.items[2]["type"], 2);
    }

    #[test]
    fn a_profile_can_be_a_person_and_a_card() {
        let import = parse(
            "lastpasscsv",
            "profilename,profilelanguage,title,firstname,ccnum,ccexp,notes\n\
             P,en,mr,Ann,36,2030-04,n",
        );
        assert_eq!(import.items[0]["card"]["expMonth"], "4");
        assert_eq!(import.items[1]["identity"]["title"], "Mr");
        assert_eq!(import.items[1]["notes"], "n");
    }
}
