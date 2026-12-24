use keepass::db::{DatabaseOpenError, EntryRef, GroupRef};
use keepass::error::{DatabaseKeyError, DatabaseVersionParseError};
use keepass::{Database, DatabaseKey};
use serde_json::{json, Value};

use super::{
    fail, new_login, push_field, wrong_format, wrong_password, Import,
    HIDDEN, TEXT,
};

pub fn read(
    import: &mut Import,
    file: &[u8],
    password: &str,
    key_file: Option<&[u8]>,
) -> anyhow::Result<()> {
    let mut key = DatabaseKey::new().with_password(password);
    if let Some(mut key_file) = key_file {
        key = key.with_keyfile(&mut key_file)?;
    }
    let database = Database::parse(file, key).map_err(|e| match e {
        DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey) => {
            wrong_password()
        }
        DatabaseOpenError::VersionParse(
            DatabaseVersionParseError::InvalidKDBXIdentifier,
        ) => fail(
            "This file is not a valid KeePass database (.kdbx). Please \
             select a .kdbx file and try again.",
        ),
        _ => wrong_format(),
    })?;
    let bin = database.recycle_bin().map(|group| group.id());
    let mut groups = vec![(database.root(), None)];
    while let Some((group, folder)) = groups.pop() {
        for entry in group.entries() {
            if let Some(folder) = folder {
                import.relations.push((import.items.len(), folder));
            }
            import.push(read_entry(&entry));
        }
        for inner in group.groups().filter(|g| Some(g.id()) != bin) {
            let folder = add_folder(import, &inner, folder);
            groups.push((
                database.group(inner.id()).ok_or_else(wrong_format)?,
                Some(folder),
            ));
        }
    }
    Ok(())
}

// two groups with one name stay two folders
fn add_folder(
    import: &mut Import,
    group: &GroupRef,
    parent: Option<usize>,
) -> usize {
    let name = group.name.trim();
    let name = if name.is_empty() { "-" } else { name };
    let path = match parent {
        Some(parent) => format!("{}/{name}", import.folders[parent]),
        None => name.to_string(),
    };
    import.folders.push(path);
    import.folders.len() - 1
}

fn read_entry(entry: &EntryRef) -> Value {
    let get = |name: &str| entry.get(name).filter(|v| !v.trim().is_empty());
    let mut item = new_login();
    item["name"] = get("Title").into();
    item["notes"] = get("Notes").into();
    item["login"]["username"] = get("UserName").into();
    item["login"]["password"] = get("Password").into();
    if let Some(url) = get("URL") {
        item["login"]["uris"] = json!([{ "uri": uri(url.trim()) }]);
    }
    item["login"]["totp"] = totp(&get).into();
    // the file keeps no order that the database would give
    let mut fields: Vec<_> = entry.fields.iter().collect();
    fields.sort_unstable_by_key(|(name, _)| *name);
    for (name, value) in fields {
        let is_known =
            ["Title", "Notes", "UserName", "Password", "URL", "otp"]
                .contains(&name.as_str())
                || name.starts_with("TimeOtp-");
        if !is_known && !value.get().trim().is_empty() {
            let kind = if value.is_protected() { HIDDEN } else { TEXT };
            push_field(&mut item, name, value.get(), kind);
        }
    }
    item
}

fn uri(url: &str) -> String {
    if url.contains("://") {
        return url.to_string();
    }
    let host = url.split(['/', ':']).next().unwrap_or_default();
    let is_ip = host.parse::<std::net::Ipv4Addr>().is_ok();
    format!("{}://{url}", if is_ip { "http" } else { "https" })
}

fn totp<'a>(get: &impl Fn(&str) -> Option<&'a str>) -> Option<String> {
    if let Some(otp) = get("otp") {
        return Some(otp.strip_prefix("key=").unwrap_or(otp).to_string());
    }
    let base32 = |bytes: &[u8]| {
        let alphabet = base32::Alphabet::Rfc4648 { padding: false };
        base32::encode(alphabet, bytes)
    };
    let secret = get("TimeOtp-Secret-Base32")
        .map(str::to_string)
        .or_else(|| get("TimeOtp-Secret").map(|s| base32(s.as_bytes())))
        .or_else(|| {
            let hex = get("TimeOtp-Secret-Hex")?.trim();
            let byte = |i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok();
            let bytes: Option<Vec<u8>> =
                (0..hex.len()).step_by(2).map(byte).collect();
            Some(base32(&bytes?))
        })
        .or_else(|| {
            let base64 = get("TimeOtp-Secret-Base64")?;
            Some(base32(&rbw::base64::decode(base64.trim()).ok()?))
        })?;
    let algorithm = match get("TimeOtp-Algorithm") {
        Some("HMAC-SHA-256") => "SHA256",
        Some("HMAC-SHA-512") => "SHA512",
        _ => "SHA1",
    };
    let digits = get("TimeOtp-Length").unwrap_or("6");
    let period = get("TimeOtp-Period").unwrap_or("30");
    if (algorithm, digits, period) == ("SHA1", "6", "30") {
        return Some(secret);
    }
    Some(format!(
        "otpauth://totp/Imported?secret={secret}&algorithm={algorithm}\
         &digits={digits}&period={period}"
    ))
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn reads_a_database() {
        // made with the keepass crate, password "p": the entry "A" in the
        // root, "B" in the group "G", "C" in the recycle bin
        let file = include_bytes!("test.kdbx");
        let mut import = Import::default();
        read(&mut import, file, "p", None).unwrap();
        assert_eq!(import.folders, ["G"]);
        assert_eq!(import.relations, [(1, 0)]);
        assert_eq!(import.items.len(), 2);
        let item = &import.items[0];
        assert_eq!(item["name"], "A");
        assert_eq!(item["login"]["uris"][0]["uri"], "https://a.com");
        assert_eq!(item["fields"][0]["name"], "1");
        assert_eq!(item["fields"][1]["type"], HIDDEN);

        let message = |file, password| {
            read(&mut Import::default(), file, password, None)
                .unwrap_err()
                .to_string()
        };
        assert!(message(file, "x").contains("Invalid file password"));
        assert!(message(b"not a KeePass file", "p").contains("not a valid"));
        assert!(message(&file[..300], "p").contains("not formatted"));
    }

    #[test]
    fn makes_totp_from_keepass_settings() {
        let of = |fields: &'static [(&str, &str)]| {
            totp(&|name: &str| {
                fields.iter().find(|(n, _)| *n == name).map(|(_, v)| *v)
            })
        };
        assert_eq!(of(&[]), None);
        assert_eq!(of(&[("otp", "key=AB&size=6")]).unwrap(), "AB&size=6");
        assert_eq!(
            of(&[("TimeOtp-Secret-Hex", "3132333435363738")]).unwrap(),
            "GEZDGNBVGY3TQ"
        );
        assert_eq!(
            of(&[
                ("TimeOtp-Secret-Base32", "AB"),
                ("TimeOtp-Algorithm", "HMAC-SHA-256"),
                ("TimeOtp-Length", "8"),
                ("TimeOtp-Period", "60"),
            ])
            .unwrap(),
            "otpauth://totp/Imported?secret=AB&algorithm=SHA256&digits=8\
             &period=60"
        );
        assert_eq!(uri("10.0.0.1:80"), "http://10.0.0.1:80");
        assert_eq!(uri("localhost"), "https://localhost");
    }
}
