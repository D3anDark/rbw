// Files where a row is a login and a table says which column is what.

use serde_json::Value;

use super::{
    add_field, csv_rows, csv_with_header, name_from_url, new_login, or_null,
    set_uris, to_note_if_empty, Formats, Import, Row, TEXT,
};

// the columns to take each value from: the first that is not blank
#[derive(Clone, Copy)]
struct Columns {
    name: &'static [&'static str],
    notes: &'static [&'static str],
    username: &'static [&'static str],
    password: &'static [&'static str],
    uri: &'static [&'static str],
    totp: &'static [&'static str],
}

// what most browsers write
const BROWSER: Columns = Columns {
    name: &["name"],
    notes: &["note"],
    username: &["username"],
    password: &["password"],
    uri: &["url"],
    totp: &[],
};

const TITLED: Columns = Columns {
    name: &["Title"],
    notes: &["Notes"],
    username: &["Username"],
    password: &["Password"],
    uri: &["Url", "URL"],
    totp: &["OTPAuth", "TOTP"],
};

const UNNAMED: Columns = Columns {
    name: &[],
    ..BROWSER
};

pub const FORMATS: Formats = &[
    ("arccsv", |i, t| logins(i, t, &UNNAMED)),
    ("ascendocsv", ascendo),
    ("avastcsv", |i, t| {
        let username = &["login"];
        logins(
            i,
            t,
            &Columns {
                username,
                uri: &["web"],
                ..BROWSER
            },
        )
    }),
    ("aviracsv", |i, t| {
        let username = &["username", "secondary_username"];
        two_usernames(
            i,
            t,
            &Columns {
                username,
                uri: &["website"],
                ..BROWSER
            },
        )
    }),
    ("blackberrycsv", blackberry),
    ("blurcsv", |i, t| {
        let columns = Columns {
            name: &["label"],
            username: &["email", "username"],
            uri: &["domain"],
            ..BROWSER
        };
        two_usernames(i, t, &columns)
    }),
    ("bravecsv", chrome),
    ("chromecsv", chrome),
    ("codebookcsv", codebook),
    ("edgecsv", chrome),
    ("firefoxcsv", firefox),
    ("keepassxcsv", keepassx),
    ("logmeoncecsv", logmeonce),
    ("meldiumcsv", |i, t| {
        let columns = Columns {
            name: &["DisplayName"],
            username: &["UserName"],
            ..TITLED
        };
        logins(i, t, &columns)
    }),
    ("operacsv", chrome),
    ("passkeepcsv", passkeep),
    ("passwordagentcsv", password_agent),
    ("passwordwallettxt", password_wallet),
    ("safaricsv", |i, t| logins(i, t, &TITLED)),
    ("saferpasscsv", |i, t| {
        logins(
            i,
            t,
            &Columns {
                notes: &["notes"],
                ..UNNAMED
            },
        )
    }),
    ("securesafecsv", securesafe),
    ("splashidcsv", splashid),
    ("upmcsv", upm),
    ("vivaldicsv", chrome),
    ("yoticsv", |i, t| {
        let columns = Columns {
            name: &["Name"],
            username: &["User name"],
            ..TITLED
        };
        logins(i, t, &columns)
    }),
];

fn login(row: &Row, columns: &Columns) -> Value {
    let mut item = new_login();
    let uri = row.first(columns.uri);
    item["name"] = or_null(row.first(columns.name));
    if columns.name.is_empty() {
        item["name"] = name_from_url(uri).into();
    }
    item["notes"] = or_null(row.first(columns.notes));
    item["login"]["username"] = or_null(row.first(columns.username));
    item["login"]["password"] = or_null(row.first(columns.password));
    item["login"]["totp"] = or_null(row.first(columns.totp));
    set_uris(&mut item, [uri]);
    item
}

fn logins(
    import: &mut Import,
    text: &str,
    columns: &Columns,
) -> anyhow::Result<()> {
    for row in csv_with_header(text)? {
        import.push(login(&row, columns));
    }
    Ok(())
}

// a second user name goes to the notes
fn two_usernames(
    import: &mut Import,
    text: &str,
    columns: &Columns,
) -> anyhow::Result<()> {
    for row in csv_with_header(text)? {
        let mut item = login(&row, columns);
        if item["name"].is_null() || item["name"] == "null" {
            item["name"] = name_from_url(row.first(columns.uri)).into();
        }
        item["notes"] = Value::Null;
        if let [first, second] = columns.username {
            if !row.text(first).trim().is_empty() {
                item["notes"] = or_null(row.text(second));
            }
        }
        import.push(item);
    }
    Ok(())
}

fn chrome(import: &mut Import, text: &str) -> anyhow::Result<()> {
    for row in csv_with_header(text)? {
        let mut item = login(&row, &BROWSER);
        // android://<signature>@<package>/
        let app = row
            .text("url")
            .strip_prefix("android://")
            .and_then(|url| url.split_once('@'))
            .and_then(|(_, app)| app.split('/').next());
        if let Some(app) = app {
            set_uris(&mut item, [format!("androidapp://{app}").as_str()]);
            if row.text("name").is_empty() {
                item["name"] = app.into();
            }
        }
        import.push(item);
    }
    Ok(())
}

fn firefox(import: &mut Import, text: &str) -> anyhow::Result<()> {
    let columns = Columns {
        notes: &[],
        uri: &["url", "hostname"],
        ..UNNAMED
    };
    for row in csv_with_header(text)? {
        if row.text("url") != "chrome://FirefoxAccounts" {
            import.push(login(&row, &columns));
        }
    }
    Ok(())
}

fn blackberry(import: &mut Import, text: &str) -> anyhow::Result<()> {
    for row in csv_with_header(text)? {
        let kind = row.text("grouping");
        if kind == "list" {
            continue;
        }
        let mut item = login(
            &row,
            &Columns {
                notes: &["extra"],
                ..BROWSER
            },
        );
        if kind == "note" {
            item["login"] = serde_json::json!({});
        }
        item["favorite"] = (row.text("fav") == "1").into();
        to_note_if_empty(&mut item);
        import.push(item);
    }
    Ok(())
}

fn codebook(import: &mut Import, text: &str) -> anyhow::Result<()> {
    let columns = Columns {
        name: &["Entry"],
        notes: &["Note"],
        username: &["Username", "Email"],
        uri: &["Website"],
        ..TITLED
    };
    for row in csv_with_header(text)? {
        import.next_in_folder(row.text("Category"));
        let mut item = login(&row, &columns);
        item["favorite"] = (row.text("Favorite") == "True").into();
        if !row.text("Username").trim().is_empty() {
            add_field(&mut item, "Email", row.text("Email"), TEXT);
        }
        for name in ["Phone", "PIN", "Account", "Date"] {
            add_field(&mut item, name, row.text(name), TEXT);
        }
        to_note_if_empty(&mut item);
        import.push(item);
    }
    Ok(())
}

fn keepassx(import: &mut Import, text: &str) -> anyhow::Result<()> {
    for row in csv_with_header(text)? {
        if row.text("Title").trim().is_empty() {
            continue;
        }
        let group = row.text("Group");
        import.next_in_folder(group.strip_prefix("Root/").unwrap_or(group));
        import.push(login(&row, &TITLED));
    }
    Ok(())
}

fn logmeonce(import: &mut Import, text: &str) -> anyhow::Result<()> {
    for row in csv_with_header(text)? {
        if row.text("name").is_empty() {
            continue;
        }
        let group = row.text("group");
        // the official CLI makes no collections from these groups
        if !group.is_empty() && !import.for_organization {
            let folder = import.index_of(group);
            import.relations.push((import.items.len(), folder));
        }
        import.push(login(
            &row,
            &Columns {
                notes: &[],
                ..BROWSER
            },
        ));
    }
    Ok(())
}

fn passkeep(import: &mut Import, text: &str) -> anyhow::Result<()> {
    let columns = Columns {
        name: &["title", " title"],
        notes: &["description", " description"],
        username: &["username", " username"],
        password: &["password", " password"],
        uri: &["site", " site"],
        totp: &[],
    };
    for row in csv_with_header(text)? {
        import.next_in_folder(row.first(&["category", " category"]));
        let mut item = login(&row, &columns);
        let second = row.first(&["password2", " password2"]);
        add_field(&mut item, "Password 2", second, TEXT);
        import.push(item);
    }
    Ok(())
}

fn securesafe(import: &mut Import, text: &str) -> anyhow::Result<()> {
    for row in csv_with_header(text)? {
        let mut item = login(
            &row,
            &Columns {
                notes: &["Comment"],
                ..TITLED
            },
        );
        item["login"]["totp"] = Value::Null;
        let url = row
            .cells
            .iter()
            .find(|(name, _)| name.to_lowercase().contains("url"));
        set_uris(&mut item, url.map(|(_, url)| url.as_str()));
        import.push(item);
    }
    Ok(())
}

// the rest have no header: name, user name, password, URI, notes by position
fn by_position(row: &[String], positions: [usize; 5]) -> Value {
    let [name, username, password, uri, notes] =
        positions.map(|i| row.get(i).map_or("", String::as_str));
    let mut item = new_login();
    item["name"] = or_null(name);
    item["login"]["username"] = or_null(username);
    item["login"]["password"] = or_null(password);
    item["notes"] = or_null(notes);
    set_uris(&mut item, [uri]);
    item
}

fn upm(import: &mut Import, text: &str) -> anyhow::Result<()> {
    for row in csv_rows(text)? {
        if row.len() == 5 {
            import.push(by_position(&row, [0, 1, 2, 3, 4]));
        }
    }
    Ok(())
}

fn password_wallet(import: &mut Import, text: &str) -> anyhow::Result<()> {
    for row in csv_rows(text)? {
        import.next_in_folder(row.get(5).map_or("", String::as_str));
        let mut item = by_position(&row, [0, 2, 3, 1, 4]);
        if let Some(notes) = item["notes"].as_str() {
            item["notes"] = notes.replace('\u{ac}', "\n").into();
        }
        import.push(item);
    }
    Ok(())
}

fn password_agent(import: &mut Import, text: &str) -> anyhow::Result<()> {
    for row in csv_rows(text)? {
        let positions = match row.len() {
            5 => [0, 1, 2, 3, 4],
            10 if row[0] == "0" => [1, 2, 3, 4, 5],
            9.. => [0, 1, 2, 4, 3],
            _ => continue,
        };
        let folder = match row.len() {
            5 => "(None)",
            10 if row[0] == "0" => &row[9],
            _ => &row[8],
        };
        if folder != "(None)" {
            import.next_in_folder(&folder.replace('>', "/"));
        }
        let mut item = by_position(&row, positions);
        to_note_if_empty(&mut item);
        import.push(item);
    }
    Ok(())
}

fn splashid(import: &mut Import, text: &str) -> anyhow::Result<()> {
    for row in csv_rows(text)? {
        let [ty, name, values @ .., _, notes, folder] = row.as_slice() else {
            continue;
        };
        import.next_in_folder(folder);
        let is_login = ["Web Logins", "Servers", "Email Accounts"]
            .contains(&ty.as_str());
        let mut item = new_login();
        let mut values = values;
        if is_login {
            item = by_position(&row, [1, 2, 3, 4, row.len()]);
            values = values.get(3..).unwrap_or_default();
        }
        item["name"] = or_null(name);
        let mut notes = notes.clone();
        for value in values.iter().filter(|v| !v.trim().is_empty()) {
            notes.extend([value, "\n"]);
        }
        item["notes"] = or_null(&notes);
        to_note_if_empty(&mut item);
        import.push(item);
    }
    Ok(())
}

// name, then pairs of a label and a value, then notes
fn ascendo(import: &mut Import, text: &str) -> anyhow::Result<()> {
    for row in csv_rows(text)? {
        let [name, pairs @ .., notes] = row.as_slice() else {
            continue;
        };
        let mut item = new_login();
        item["name"] = or_null(name);
        item["notes"] = or_null(notes);
        if pairs.len() % 2 == 0 {
            for pair in pairs.chunks(2) {
                super::mixed::add_by_label(&mut item, &pair[0], &pair[1]);
            }
        }
        to_note_if_empty(&mut item);
        import.push(item);
    }
    Ok(())
}

#[cfg(test)]
mod test {
    use super::super::test::parse;

    #[test]
    fn takes_columns_from_the_table() {
        let import = parse(
            "safaricsv",
            "Title,URL,Username,Password,Notes,OTPAuth\nA,a.com,u,p,n,o",
        );
        let item = &import.items[0];
        assert_eq!(item["name"], "A");
        assert_eq!(item["notes"], "n");
        assert_eq!(item["login"]["totp"], "o");
        assert_eq!(item["login"]["uris"][0]["uri"], "http://a.com");
        let import = parse(
            "firefoxcsv",
            "url,username\nchrome://FirefoxAccounts,a\n\
                 https://www.b.com/x,u",
        );
        assert_eq!(import.items.len(), 1);
        assert_eq!(import.items[0]["name"], "b.com");
    }

    #[test]
    fn chrome_names_android_apps() {
        let import = parse(
            "chromecsv",
            "name,url,username,password\n,android://x@com.app/,u,p",
        );
        assert_eq!(import.items[0]["name"], "com.app");
        let uris = &import.items[0]["login"]["uris"];
        assert_eq!(uris[0]["uri"], "androidapp://com.app");
    }

    #[test]
    fn the_second_username_becomes_a_note() {
        let import = parse(
            "blurcsv",
            "label,domain,email,username,password\n\
             null,www.a.com,e,u,p\nB,b.com,,u,p",
        );
        assert_eq!(import.items[0]["name"], "a.com");
        assert_eq!(import.items[0]["notes"], "u");
        assert_eq!(import.items[1]["login"]["username"], "u");
        assert_eq!(import.items[1]["notes"], serde_json::Value::Null);
    }

    #[test]
    fn reads_rows_without_a_header() {
        let import = parse("splashidcsv", "Web Logins,A,u,p,a.com,x,1,n,F");
        assert_eq!(import.folders, ["F"]);
        assert_eq!(import.items[0]["notes"], "nx\n");
        let import = parse("ascendocsv", "A,User,u,Color,red,note");
        assert_eq!(import.items[0]["login"]["username"], "u");
        assert_eq!(import.items[0]["fields"][0]["value"], "red");
        let import = parse("passwordagentcsv", "A,u,p,n,a.com,,,,B>C");
        assert_eq!(import.folders, ["B/C", "B"]);
        assert_eq!(import.items[0]["notes"], "n");
        let import = parse("passwordwallettxt", "A,a.com,u,p,x\u{ac}y,F");
        assert_eq!(import.items[0]["notes"], "x\ny");
        // too short for the notes and the folder
        assert_eq!(parse("splashidcsv", "a,b,c,d,e").items.len(), 1);
    }
}
