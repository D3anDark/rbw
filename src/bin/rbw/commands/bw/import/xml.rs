use std::collections::HashMap;

use roxmltree::{Document, Node, ParsingOptions};
use serde_json::Value;

use super::{
    add_field, add_note, become_type, fail, fill, is_blank, new_login,
    or_null, push_field, set_card_number, set_expiration, set_full_name,
    set_uris, to_note, wrong_format, Formats, Import, BOOLEAN, CARD, HIDDEN,
    IDENTITY, PASSWORDS, TEXT,
};
use crate::commands::bw::vault::array;

pub const FORMATS: Formats = &[
    ("delineaxml", delinea),
    ("keepass2xml", keepass2),
    ("passworddepot17xml", password_depot),
    ("passworddragonxml", password_dragon),
    ("pwsafexml", password_safe),
    ("safeincloudxml", safe_in_cloud),
    ("stickypasswordxml", sticky_password),
];

fn parse(text: &str) -> anyhow::Result<Document<'_>> {
    if text.to_lowercase().contains("<!entity") {
        return Err(wrong_format());
    }
    let options = ParsingOptions {
        allow_dtd: true,
        ..Default::default()
    };
    Document::parse_with_options(text, options).map_err(|_| wrong_format())
}

fn missing(node: &str) -> anyhow::Error {
    fail(&format!("Missing `{node}` node."))
}

fn children<'a, 'i>(
    node: Node<'a, 'i>,
    name: &'static str,
) -> impl Iterator<Item = Node<'a, 'i>> {
    node.children()
        .filter(move |child| child.has_tag_name(name))
}

fn child<'a, 'i>(
    node: Node<'a, 'i>,
    name: &'static str,
) -> Option<Node<'a, 'i>> {
    children(node, name).next()
}

fn find<'a, 'i>(
    node: Node<'a, 'i>,
    name: &'static str,
) -> Option<Node<'a, 'i>> {
    node.descendants().find(|node| node.has_tag_name(name))
}

fn content(node: Node) -> String {
    node.descendants()
        .filter(Node::is_text)
        .filter_map(|node| node.text())
        .collect()
}

fn text(node: Node, name: &'static str) -> String {
    child(node, name).map(content).unwrap_or_default()
}

// Makes a folder for each group and gives the groups with the number of their
// folder. The first group is the vault itself.
fn folders<'a, 'i>(
    import: &mut Import,
    first: Node<'a, 'i>,
    tag: &'static str,
    name_of: impl Fn(Node<'a, 'i>) -> Option<String>,
) -> Vec<(Node<'a, 'i>, Option<usize>)> {
    let mut numbers = HashMap::from([(first.id(), None)]);
    let mut groups = vec![(first, None)];
    let inner = first.descendants().skip(1);
    for group in inner.filter(|node| node.has_tag_name(tag)) {
        // only groups in groups
        let parent = group.parent().and_then(|p| numbers.get(&p.id()));
        let Some(parent) = parent.copied() else {
            continue;
        };
        let number = match (name_of(group), parent) {
            (None, parent) => parent,
            (Some(name), parent) => {
                let path = parent.map(|parent: usize| {
                    format!("{}/{name}", import.folders[parent])
                });
                import.folders.push(path.unwrap_or(name));
                Some(import.folders.len() - 1)
            }
        };
        numbers.insert(group.id(), number);
        groups.push((group, number));
    }
    groups
}

fn keepass2(import: &mut Import, xml: &str) -> anyhow::Result<()> {
    let doc = parse(xml)?;
    let file = find(doc.root(), "KeePassFile")
        .ok_or_else(|| missing("KeePassFile"))?;
    let root =
        find(file, "Root").ok_or_else(|| missing("KeePassFile > Root"))?;
    let first = find(root, "Group")
        .ok_or_else(|| missing("KeePassFile > Root > Group"))?;
    let name =
        |group| child(group, "Name").map_or_else(|| "-".into(), content);
    for (group, folder) in
        folders(import, first, "Group", |group| Some(name(group)))
    {
        for entry in children(group, "Entry") {
            let mut item = new_login();
            for string in children(entry, "String") {
                let is_protected = child(string, "Value")
                    .and_then(|value| value.attribute("ProtectInMemory"))
                    == Some("True");
                add_keepass_string(
                    &mut item,
                    &text(string, "Key"),
                    &text(string, "Value"),
                    is_protected,
                );
            }
            if let Some(folder) = folder {
                import.relations.push((import.items.len(), folder));
            }
            import.push(item);
        }
    }
    Ok(())
}

fn add_keepass_string(
    item: &mut Value,
    key: &str,
    value: &str,
    is_protected: bool,
) {
    if value.trim().is_empty() {
        return;
    }
    let value = if key == "otp" {
        value.replacen("key=", "", 1)
    } else {
        value.to_string()
    };
    let value = value.as_str();
    let place = match key {
        "UserName" => &mut item["login"]["username"],
        "Password" => &mut item["login"]["password"],
        "otp" => &mut item["login"]["totp"],
        "Title" => &mut item["name"],
        "Notes" => {
            add_note(item, &format!("{value}\n"));
            return;
        }
        "URL" => {
            let mut uris = array(&item["login"]["uris"]).to_vec();
            set_uris(item, [value]);
            uris.extend_from_slice(array(&item["login"]["uris"]));
            item["login"]["uris"] = uris.into();
            return;
        }
        _ if is_protected => return push_field(item, key, value, HIDDEN),
        _ => return add_field(item, key, value, TEXT),
    };
    // when a file has a key twice, the last value counts
    let old = std::mem::replace(place, value.into());
    if let Some(old) = old.as_str() {
        let is_secret = is_protected || key == "Password" || key == "otp";
        let kind = if is_secret { HIDDEN } else { TEXT };
        push_field(item, key, old, kind);
    }
}

fn safe_in_cloud(import: &mut Import, xml: &str) -> anyhow::Result<()> {
    let doc =
        parse(xml.trim_start_matches(|c: char| {
            c.is_whitespace() || c == '\u{feff}'
        }))?;
    let database =
        find(doc.root(), "database").ok_or_else(|| missing("database"))?;
    for card in children(database, "card") {
        let is = |name| card.attribute(name) == Some("true");
        if is("template") || is("deleted") {
            continue;
        }
        let mut item = new_login();
        item["name"] = card.attribute("title").into();
        item["favorite"] = is("star").into();
        let fields: Vec<(Node, String)> = children(card, "field")
            .map(|field| (field, content(field)))
            .filter(|(_, value)| !value.trim().is_empty())
            .collect();
        let is_card = fields.iter().any(|(field, _)| {
            field.attribute("autofill") == Some("cc-number")
        });
        if card.attribute("type") == Some("note") {
            to_note(&mut item);
        } else if is_card {
            become_type(&mut item, CARD);
            for (field, value) in &fields {
                add_cloud_card_field(&mut item, *field, value);
            }
        } else {
            let mut uris = vec![];
            for (field, value) in &fields {
                match field_type(*field).as_str() {
                    "weblogin" | "website" => uris.push(value.as_str()),
                    _ => add_cloud_field(&mut item, *field, value),
                }
            }
            set_uris(&mut item, uris);
            take_password(&mut item);
        }
        for notes in children(card, "notes") {
            add_note(&mut item, &format!("{}\n", content(notes)));
        }
        import.push(item);
    }
    Ok(())
}

fn field_type(field: Node) -> String {
    field.attribute("type").unwrap_or_default().to_lowercase()
}

fn add_cloud_card_field(item: &mut Value, field: Node, value: &str) {
    match field.attribute("autofill").unwrap_or_default() {
        "cc-number" => set_card_number(item, value),
        "cc-name" => item["card"]["cardholderName"] = value.into(),
        "cc-csc" => item["card"]["code"] = value.into(),
        "cc-exp" if set_expiration(item, value) => {}
        _ => {
            let name = field.attribute("name").unwrap_or_default();
            match field_type(field).as_str() {
                "notes" => add_note(item, &format!("{value}\n")),
                "pin" => add_field(item, name, value, HIDDEN),
                _ => add_field(item, name, value, TEXT),
            }
        }
    }
}

fn add_cloud_field(item: &mut Value, field: Node, value: &str) {
    let name = field.attribute("name").unwrap_or_default();
    match field_type(field).as_str() {
        "login" if fill(item, "login", "username", value) => {}
        "password" | "secret" => add_field(item, name, value, HIDDEN),
        "one_time_password" => item["login"]["totp"] = value.into(),
        "notes" => add_note(item, &format!("{value}\n")),
        _ => add_field(item, name, value, TEXT),
    }
}

// The password is the hidden field that is called so. Without one it is the
// first, which then stays a field as well.
fn take_password(item: &mut Value) {
    let fields = array(&item["fields"]);
    let is_hidden = |field: &Value| field["type"] == HIDDEN;
    let named = fields.iter().position(|field| {
        let name = field["name"].as_str().unwrap_or_default();
        is_hidden(field) && PASSWORDS.contains(&name.to_lowercase().as_str())
    });
    let first = fields.iter().find(|field| is_hidden(field));
    let password = first.map(|field| field["value"].clone());
    item["login"]["password"] = named.map_or_else(
        || password.into(),
        |i| item["fields"].as_array_mut().unwrap().remove(i)["value"].take(),
    );
}

fn delinea(import: &mut Import, xml: &str) -> anyhow::Result<()> {
    let doc = parse(xml).map_err(|_| fail("Unable to parse XML file."))?;
    let file = find(doc.root(), "ImportFile")
        .ok_or_else(|| missing("ImportFile"))?;
    for folders in children(file, "Folders").take(1) {
        for folder in children(folders, "Folder") {
            import.folder(&text(folder, "FolderPath"));
        }
    }
    let secrets = child(file, "Secrets");
    for secret in secrets.into_iter().flat_map(|s| children(s, "Secret")) {
        let mut item = new_login();
        item["name"] = or_null(&text(secret, "SecretName"));
        let values: Vec<(String, String)> = child(secret, "SecretItems")
            .into_iter()
            .flat_map(|items| children(items, "SecretItem"))
            .map(|item| (text(item, "Slug"), text(item, "Value")))
            .filter(|(k, v)| !k.trim().is_empty() && !v.trim().is_empty())
            .collect();
        let is_login = values.iter().any(|(slug, _)| slug == "url");
        if !is_login {
            to_note(&mut item);
        }
        for (slug, value) in &values {
            match slug.as_str() {
                "notes" => item["notes"] = value.as_str().into(),
                "url" => set_uris(&mut item, [value.as_str()]),
                "username" | "password" if is_login => {
                    item["login"][slug] = value.as_str().into();
                }
                "password" => push_field(&mut item, slug, value, HIDDEN),
                _ => push_field(&mut item, slug, value, TEXT),
            }
        }
        import.next_in_folder(&text(secret, "FolderPath"));
        import.push(item);
    }
    Ok(())
}

fn sticky_password(import: &mut Import, xml: &str) -> anyhow::Result<()> {
    let doc = parse(xml)?;
    let database = child(doc.root(), "root")
        .and_then(|root| child(root, "Database"))
        .ok_or_else(wrong_format)?;
    let list = |list, name| {
        child(database, list)
            .into_iter()
            .flat_map(move |l| children(l, name))
    };
    let groups: HashMap<&str, Node> = list("Groups", "Group")
        .filter_map(|group| Some((group.attribute("ID")?, group)))
        .collect();
    for login in list("Logins", "Login") {
        let id = login.attribute("ID").unwrap_or_default();
        if id.trim().is_empty() {
            continue;
        }
        let account = list("Accounts", "Account").find(|account| {
            children(*account, "LoginLinks")
                .flat_map(|links| children(links, "Login"))
                .any(|link| link.attribute("SourceLoginID") == Some(id))
        });
        let of_account = |name| {
            account.and_then(|a| a.attribute(name)).unwrap_or_default()
        };
        let mut path: Vec<&str> = vec![];
        let mut group = groups.get(of_account("ParentID"));
        while let Some(parent) = group {
            // a group in itself has no end
            if path.len() > groups.len() {
                return Err(wrong_format());
            }
            path.insert(0, parent.attribute("Name").unwrap_or_default());
            group =
                parent.attribute("ParentID").and_then(|id| groups.get(id));
        }
        import.next_in_folder(&path.join("/"));
        let mut item = new_login();
        item["name"] = or_null(of_account("Name"));
        item["notes"] = or_null(&of_account("Comments").replace("/n", "\n"));
        let of_login = |name| login.attribute(name).unwrap_or_default();
        item["login"]["username"] = or_null(of_login("RealName"));
        fill(&mut item, "login", "username", or_null(of_login("Name")));
        item["login"]["password"] = or_null(of_login("Password"));
        set_uris(&mut item, [of_account("Link")]);
        import.push(item);
    }
    Ok(())
}

fn password_dragon(import: &mut Import, xml: &str) -> anyhow::Result<()> {
    let doc = parse(xml)?;
    let manager =
        find(doc.root(), "PasswordManager").ok_or_else(wrong_format)?;
    for record in children(manager, "record") {
        let category = text(record, "Category");
        if category != "Unfiled" {
            import.next_in_folder(&category);
        }
        let mut item = new_login();
        item["name"] = or_null(&text(record, "Account-Name"));
        item["notes"] = or_null(&text(record, "Notes"));
        item["login"]["username"] = or_null(&text(record, "User-Id"));
        item["login"]["password"] = or_null(&text(record, "Password"));
        set_uris(&mut item, [text(record, "URL").as_str()]);
        for node in record.children() {
            let name = node.tag_name().name();
            let number = name
                .strip_prefix("Attribute-")
                .and_then(|number| number.parse().ok());
            let value = content(node);
            if number.is_some_and(|n: u8| (1..=10).contains(&n))
                && value != "null"
            {
                add_field(&mut item, name, &value, TEXT);
            }
        }
        import.push(item);
    }
    Ok(())
}

fn password_safe(import: &mut Import, xml: &str) -> anyhow::Result<()> {
    let doc = parse(xml)?;
    let safe = find(doc.root(), "passwordsafe")
        .ok_or_else(|| missing("passwordsafe"))?;
    let delimiter = safe.attribute("delimiter").filter(|d| !d.is_empty());
    for entry in children(safe, "entry") {
        import.next_in_folder(&text(entry, "group").replace('.', "/"));
        let mut item = new_login();
        item["name"] = or_null(&text(entry, "title"));
        let mut notes = text(entry, "notes");
        if let Some(delimiter) = delimiter {
            notes = notes.replace(delimiter, "\n");
        }
        item["notes"] = or_null(&notes);
        item["login"]["username"] = or_null(&text(entry, "username"));
        item["login"]["password"] = or_null(&text(entry, "password"));
        set_uris(&mut item, [text(entry, "url").as_str()]);
        let email = text(entry, "email");
        if !email.trim().is_empty()
            && !fill(&mut item, "login", "username", email.as_str())
        {
            let line = if is_blank(&item["notes"]) { "" } else { "\n" };
            add_note(&mut item, &format!("{line}Email: {email}"));
        }
        import.push(item);
    }
    Ok(())
}

fn password_depot(import: &mut Import, xml: &str) -> anyhow::Result<()> {
    let doc = parse(xml)?;
    let file = find(doc.root(), "passwordfile")
        .ok_or_else(|| missing("passwordfile"))?;
    let header = child(file, "header").ok_or_else(wrong_format)?;
    let version = child(header, "version")
        .or_else(|| child(header, "dataformat"))
        .ok_or_else(wrong_format)?;
    if !content(version).starts_with("17") {
        return Err(fail(
            "Unsupported export version detected - (only 17.0 is supported)",
        ));
    }
    if text(header, "encrypted") == "True" {
        return Err(fail(
            "Encrypted Password Depot files are not supported.",
        ));
    }
    let passwords = find(file, "passwords")
        .ok_or_else(|| missing("passwordfile > passwords"))?;
    let favorites = rbw::base64::decode(text(file, "favorites").trim())
        .unwrap_or_default();
    let favorites = String::from_utf8_lossy(&favorites).to_string();
    let favorites: Vec<&str> = favorites.lines().collect();

    // the top group has no fingerprint, and its name is not a folder
    let name = |group: Node| {
        group
            .attribute("fingerprint")
            .filter(|print| !print.is_empty() && *print != "null")
            .map(|_| group.attribute("name").unwrap_or("-").to_string())
    };
    for (group, folder) in folders(import, passwords, "group", name) {
        for source in children(group, "item") {
            let item = depot_item(source, &favorites);
            if let Some(folder) = folder {
                import.relations.push((import.items.len(), folder));
            }
            import.push(item);
        }
    }
    Ok(())
}

fn depot_item(source: Node, favorites: &[&str]) -> Value {
    let mut item = new_login();
    let ty = text(source, "type");
    match ty.as_str() {
        "1" => become_type(&mut item, CARD),
        // software license, information, document
        "2" | "4" | "7" => to_note(&mut item),
        "3" => become_type(&mut item, IDENTITY),
        _ => {}
    }
    for node in source.children().filter(Node::is_element) {
        let name = node.tag_name().name();
        let value = content(node);
        match name {
            "hitems" | "type" => {}
            "description" => item["name"] = value.into(),
            "comment" => item["notes"] = value.into(),
            "username" | "password" if item["type"] == 1 => {
                item["login"][name] = value.into();
            }
            "url" if item["type"] == 1 => {
                set_uris(&mut item, [value.as_str()]);
            }
            "customfields" => {
                for field in children(node, "field") {
                    add_depot_field(&mut item, &ty, field);
                }
            }
            // numbers that confirm bank transfers
            "tans" if ty == "5" => {
                for tan in children(node, "tan") {
                    let number = child(tan, "number").map(content);
                    let number = number.unwrap_or_else(|| "0".to_string());
                    let parts = tan.children().filter(Node::is_element);
                    for part in parts.filter(|p| !p.has_tag_name("number")) {
                        let part_name = part.tag_name().name();
                        let name = format!("tan_{number}_{part_name}");
                        add_field(&mut item, &name, &content(part), TEXT);
                    }
                }
            }
            _ => {
                if name == "fingerprint"
                    && favorites.contains(&value.as_str())
                {
                    item["favorite"] = true.into();
                }
                add_field(&mut item, name, &value, TEXT);
            }
        }
    }
    item
}

fn add_depot_field(item: &mut Value, ty: &str, field: Node) {
    const CARD_PARTS: &[(&str, &str)] = &[
        ("IDS_CardHolder", "cardholderName"),
        ("IDS_CardCode", "code"),
    ];
    const PERSON_PARTS: &[(&str, &str)] = &[
        ("IDS_IdentityEmail", "email"),
        ("IDS_IdentityFirstName", "firstName"),
        ("IDS_IdentityLastName", "lastName"),
        ("IDS_IdentityCompany", "company"),
        ("IDS_IdentityAddress1", "address1"),
        ("IDS_IdentityAddress2", "address2"),
        ("IDS_IdentityCity", "city"),
        ("IDS_IdentityState", "state"),
        ("IDS_IdentityZIP", "postalCode"),
        ("IDS_IdentityCountry", "country"),
        ("IDS_IdentityPhone", "phone"),
    ];
    const DATE: &str = "3";

    // the parts are attributes in some versions and nodes in others
    let part = |name: &'static str| {
        if field.attributes().len() > 0 {
            field.attribute(name).map(str::to_string)
        } else {
            child(field, name).map(content)
        }
    };
    let Some(name) = part("name") else {
        return;
    };
    let mut value = part("value").unwrap_or_default();
    let kind = part("type").unwrap_or_default();
    if kind == DATE {
        // days since 1899-12-30 and the time as a fraction, as in
        // spreadsheets
        let days = value.trim().split('.').next().unwrap_or_default();
        let date = days.parse::<i64>().ok().and_then(|days| {
            let days = jiff::Span::new().try_days(days).ok()?;
            jiff::civil::date(1899, 12, 30).checked_add(days).ok()
        });
        if let Some(date) = date {
            value = date.strftime("%-m/%-d/%Y").to_string();
        }
    }
    let (section, parts) = match ty {
        "1" => ("card", CARD_PARTS),
        "3" => ("identity", PERSON_PARTS),
        _ => ("", [].as_slice()),
    };
    if let Some((_, key)) = parts.iter().find(|(part, _)| *part == name) {
        item[section][*key] = value.into();
        return;
    }
    match (ty, name.as_str()) {
        ("1", "IDS_CardNumber") => set_card_number(item, &value),
        ("1", "IDS_CardExpires") => {
            set_expiration(item, &value);
        }
        ("3", "IDS_IdentityName") => set_full_name(item, &value),
        ("4", "IDS_InformationText") => item["notes"] = value.into(),
        _ => {
            let is_hidden = part("visible").as_deref() == Some("0");
            let kind = match kind.as_str() {
                "1" => HIDDEN,
                "5" => BOOLEAN,
                _ if is_hidden => HIDDEN,
                _ => TEXT,
            };
            add_field(item, &name, &value, kind);
        }
    }
}

#[cfg(test)]
mod test {
    use super::super::test::parse;
    use super::super::*;

    #[test]
    fn keepass_groups_become_folders() {
        let import = parse(
            "keepass2xml",
            "<KeePassFile><Root><Group><Name>db</Name>
            <Entry><String><Key>Title</Key><Value>A</Value></String></Entry>
            <Group><Name>B</Name><Group><Name>C</Name><Entry>
            <String><Key>Password</Key><Value>p&amp;<![CDATA[<]]></Value>
            </String><String><Key>x</Key>
            <Value ProtectInMemory='True'>1</Value></String>
            <History><Entry/></History></Entry></Group></Group>
            </Group></Root></KeePassFile>",
        );
        assert_eq!(import.folders, ["B", "B/C"]);
        assert_eq!(import.relations, [(1, 1)]);
        assert_eq!(import.items.len(), 2);
        assert_eq!(import.items[1]["login"]["password"], "p&<");
        assert_eq!(import.items[1]["fields"][0]["type"], HIDDEN);
    }

    #[test]
    fn keepass_keeps_every_value_of_a_key() {
        let string = |key: &str, value: &str| {
            format!("<String><Key>{key}</Key><Value>{value}</Value></String>")
        };
        let strings = [
            string("Password", "old"),
            string("Password", "new"),
            string("URL", "https://a.com"),
            string("URL", "https://b.com"),
        ]
        .concat();
        let xml = format!(
            "<KeePassFile><Root><Group><Entry>{strings}</Entry></Group>
            </Root></KeePassFile>"
        );
        let item = &parse("keepass2xml", &xml).items[0];
        assert_eq!(item["login"]["password"], "new");
        assert_eq!(item["fields"][0]["value"], "old");
        assert_eq!(item["fields"][0]["type"], HIDDEN);
        assert_eq!(item["login"]["uris"][1]["uri"], "https://b.com");
    }

    #[test]
    fn refuses_entities() {
        let xml = "<!DOCTYPE a [<!ENTITY b 'c'>]><KeePassFile/>";
        assert!(super::keepass2(&mut Import::default(), xml).is_err());
    }

    #[test]
    fn safe_in_cloud_finds_the_password() {
        let import = parse(
            "safeincloudxml",
            "<database><card title='A' star='true'>
            <field name='PIN 2' type='secret'>1</field>
            <field name='Password' type='password'>p</field>
            <field name='Site' type='website'>a.com</field></card>
            <card title='C'><field autofill='cc-number'>4111</field>
            <field autofill='cc-exp'>02/30</field></card>
            <card title='T' template='true'/></database>",
        );
        assert_eq!(import.items.len(), 2);
        assert_eq!(import.items[0]["login"]["password"], "p");
        assert_eq!(import.items[0]["fields"][0]["value"], "1");
        assert_eq!(import.items[1]["card"]["expYear"], "2030");
    }

    #[test]
    fn password_depot_reads_items_by_type() {
        let import = parse(
            "passworddepot17xml",
            "<passwordfile><header><dataformat>17.0</dataformat></header>
            <passwords><group name='db'><group name='G' fingerprint='1'>
            <item><description>A</description><type>1</type><customfields>
            <field name='IDS_CardNumber' value='4111'/>
            <field name='D' value='45000' type='3'/></customfields>
            <fingerprint>F</fingerprint></item></group></group></passwords>
            <favorites>Rg==</favorites></passwordfile>",
        );
        assert_eq!(import.folders, ["G"]);
        let item = &import.items[0];
        assert_eq!(item["card"]["brand"], "Visa");
        assert_eq!(item["fields"][0]["value"], "3/15/2023");
        assert_eq!(item["favorite"], true);
    }

    #[test]
    fn reads_the_other_programs() {
        let import = parse(
            "stickypasswordxml",
            "<root><Database><Logins><Login ID='1' Name='u' Password='p'/>
            </Logins><Accounts><Account Name='A' Link='a.com' ParentID='3'>
            <LoginLinks><Login SourceLoginID='1'/></LoginLinks></Account>
            </Accounts><Groups><Group ID='2' Name='X'/>
            <Group ID='3' Name='Y' ParentID='2'/></Groups></Database></root>",
        );
        assert_eq!(import.folders, ["X/Y", "X"]);
        assert_eq!(import.items[0]["login"]["username"], "u");
        let import = parse(
            "pwsafexml",
            "<passwordsafe delimiter='|'><entry><group>a.b</group>
            <title>A</title><username>u</username><email>e</email>
            <notes>1|2</notes></entry></passwordsafe>",
        );
        assert_eq!(import.folders, ["a/b", "a"]);
        assert_eq!(import.items[0]["notes"], "1\n2\nEmail: e");
        let import = parse(
            "passworddragonxml",
            "<PasswordManager><record><Account-Name>A</Account-Name>
            <Attribute-1>x</Attribute-1><Attribute-2>null</Attribute-2>
            </record></PasswordManager>",
        );
        assert_eq!(import.items[0]["fields"].as_array().unwrap().len(), 1);
        let import = parse(
            "delineaxml",
            "<ImportFile><Folders><Folder><FolderPath>a\\b</FolderPath>
            </Folder></Folders><Secrets><Secret><SecretName>A</SecretName>
            <SecretItems><SecretItem><Slug>password</Slug><Value>p</Value>
            </SecretItem></SecretItems></Secret></Secrets></ImportFile>",
        );
        assert_eq!(import.folders, ["a/b", "a"]);
        assert_eq!(import.items[0]["fields"][0]["type"], HIDDEN);
    }
}
