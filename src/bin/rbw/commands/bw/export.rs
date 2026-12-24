use std::io::Write as _;

use anyhow::Context as _;
use serde_json::{json, Map, Value};

use super::args::Line;
use super::store::{encrypt_bytes, kdf_from, Kdf};
use super::vault::{array, is_guid, show, Vault};
use super::{fail, iso, prompt, save_file, Response};

pub fn run(line: &Line, vault: &mut Vault) -> anyhow::Result<Response> {
    let organization = line.value("organizationid");
    if organization.is_none() && vault.may_not_export()? {
        return Err(fail(
            "One or more organization policies prevents you from exporting \
             your personal vault.",
        ));
    }
    let has_password = line.flag("password");
    let format = match line.value("format").unwrap_or("csv") {
        "json" if has_password => "encrypted_json",
        format => format,
    };
    if !["csv", "json", "encrypted_json", "zip"].contains(&format) {
        return Err(fail(&format!(
            "'{format}' is not a supported export format. Supported formats: \
             csv, json, encrypted_json, zip."
        )));
    }
    if let Some(org) = organization.filter(|org| !is_guid(org)) {
        return Err(fail(&format!("`{org}` is not a GUID.")));
    }
    let password = match line.value("password") {
        Some(password) if !password.is_empty() => Some(password.to_string()),
        Some(_) if format == "encrypted_json" => {
            Some(prompt("Export file password:", true)?)
        }
        _ => None,
    };
    if password.is_some() && format == "csv" {
        return Err(fail(
            "Error: CSV does not support password protected export",
        ));
    }

    let (content, format) = if let Some(password) = password {
        let json = export_json(vault, organization)?;
        (protect(vault, &pretty(&json), &password)?, "encrypted_json")
    } else {
        let content = match format {
            "csv" => export_csv(vault, organization)?.into_bytes(),
            "json" => pretty(&export_json(vault, organization)?).into_bytes(),
            "encrypted_json" => {
                pretty(&export_encrypted(vault, organization)?).into_bytes()
            }
            _ if organization.is_some() => {
                return Err(fail(
                    "Error: Zip export not supported for organization",
                ))
            }
            _ => export_zip(vault)?,
        };
        (content, format)
    };
    let org = if organization.is_some() { "org_" } else { "" };
    let (encrypted, extension) = match format {
        "encrypted_json" => ("encrypted_", "json"),
        format => ("", format),
    };
    let date = jiff::ZonedDateTime::now().strftime("%Y%m%d%H%M%S");
    save_file(
        line,
        content,
        format!("bitwarden_{encrypted}{org}export_{date}.{extension}"),
    )
}

fn pretty(json: &Value) -> String {
    format!("{json:#}")
}

// The items to export: the user's own, or those of an organization as its
// server has them, since an admin may not have them all in the own vault.
struct Exported {
    // folders or collections, encrypted
    parents: Vec<Value>,
    items: Vec<Value>,
}

fn exported(
    vault: &mut Vault,
    organization: Option<&str>,
) -> anyhow::Result<Exported> {
    let (mut items, parents) = if let Some(org) = organization {
        let path = format!("/organizations/{org}/export");
        let export = vault.store.request("GET", &path, None)?;
        (
            array(&export["ciphers"]).to_vec(),
            array(&export["collections"]).to_vec(),
        )
    } else {
        let sync = &vault.store.account()?.sync;
        let mut items = array(&sync["ciphers"]).to_vec();
        items.retain(|item| item["organizationId"].is_null());
        (items, array(&sync["folders"]).to_vec())
    };
    items.retain(|item| item["deletedDate"].is_null());
    Ok(Exported { parents, items })
}

fn decrypted(
    vault: &mut Vault,
    organization: Option<&str>,
) -> anyhow::Result<Exported> {
    let mut exported = exported(vault, organization)?;
    for parent in &mut exported.parents {
        parent["name"] = vault.decrypt_name(parent)?.into();
    }
    super::vault::sort_by_name(&mut exported.parents);
    let mut items: Vec<Value> = exported
        .items
        .iter()
        .filter_map(|item| vault.decrypt_item(item).ok())
        .collect();
    super::vault::sort_items(&mut items);
    exported.items = items;
    Ok(exported)
}

fn export_json(
    vault: &mut Vault,
    organization: Option<&str>,
) -> anyhow::Result<Value> {
    let Exported { parents, items } = decrypted(vault, organization)?;
    let items = items.iter().map(|item| exported_item(item, organization));
    let mut json = json!({ "encrypted": false });
    put_parents(&mut json, &parents, organization);
    json["items"] = items.collect();
    Ok(json)
}

fn put_parents(
    json: &mut Value,
    parents: &[Value],
    organization: Option<&str>,
) {
    if organization.is_none() {
        json["folders"] = parents
            .iter()
            .map(|f| json!({ "name": f["name"], "id": f["id"] }))
            .collect();
        return;
    }
    json["collections"] = parents
        .iter()
        .map(|c| {
            json!({
                "id": c["id"],
                "organizationId": c["organizationId"],
                "name": c["name"],
                "externalId": c["externalId"],
            })
        })
        .collect();
}

fn exported_item(item: &Value, organization: Option<&str>) -> Value {
    let mut shown = show(item);
    let Some(fields) = shown.as_object_mut() else {
        return shown;
    };
    fields.shift_remove("object");
    fields.shift_remove("attachments");
    if organization.is_none() {
        fields.insert("collectionIds".into(), Value::Null);
    }
    if let Some(login) =
        fields.get_mut("login").and_then(Value::as_object_mut)
    {
        login.shift_remove("passwordRevisionDate");
    }
    let history = fields.get_mut("passwordHistory");
    for old in history.and_then(Value::as_array_mut).into_iter().flatten() {
        *old = json!({
            "password": old["password"],
            "lastUsedDate": old["lastUsedDate"],
        });
    }
    shown
}

fn export_encrypted(
    vault: &mut Vault,
    organization: Option<&str>,
) -> anyhow::Result<Value> {
    let Exported { parents, items } = exported(vault, organization)?;
    let validation = uuid::Uuid::new_v4().to_string();
    let owner = json!({ "organizationId": organization });
    let mut json = json!({
        "encrypted": true,
        "encKeyValidation_DO_NOT_EDIT":
            vault.encrypt_for(&owner, &validation)?,
    });
    put_parents(&mut json, &parents, organization);
    json["items"] = items
        .iter()
        .map(|item| encrypted_item(item, organization))
        .collect();
    Ok(json)
}

// An encrypted item has the shape of a decrypted one, and more: the owner
// and folder also when there is none, its key and the checksums of the URIs.
fn encrypted_item(item: &Value, organization: Option<&str>) -> Value {
    let plain = exported_item(item, organization);
    let mut encrypted = Map::new();
    for key in ["type", "favorite", "reprompt", "id", "collectionIds"] {
        encrypted.insert(key.into(), plain[key].clone());
    }
    for key in ["organizationId", "folderId"] {
        encrypted.insert(key.into(), item[key].clone());
    }
    for key in ["name", "notes", "key"] {
        if !item[key].is_null() {
            encrypted.insert(key.into(), item[key].clone());
        }
    }
    for (key, value) in plain.as_object().into_iter().flatten() {
        let is_absent = ["fields", "passwordHistory"].contains(&key.as_str())
            && item[key].is_null();
        if !encrypted.contains_key(key) && !is_absent {
            encrypted.insert(key.clone(), value.clone());
        }
    }
    if let Some(login) =
        encrypted.get_mut("login").and_then(Value::as_object_mut)
    {
        let uris = array(&item["login"]["uris"])
            .iter()
            .map(|uri| {
                super::vault::pick(uri, &["uri", "uriChecksum", "match"])
            })
            .collect();
        login.insert("uris".into(), uris);
        for key in ["uris", "fido2Credentials"] {
            if item["login"][key].is_null() {
                login.shift_remove(key);
            }
        }
    }
    encrypted.into()
}

fn export_csv(
    vault: &mut Vault,
    organization: Option<&str>,
) -> anyhow::Result<String> {
    const COLUMNS: &str = "type,name,notes,fields,reprompt,archivedDate,\
         login_uri,login_username,login_password,login_totp";

    let Exported { parents, items } = decrypted(vault, organization)?;
    let mut lines = vec![if organization.is_some() {
        format!("collections,{COLUMNS}")
    } else {
        format!("folder,favorite,{COLUMNS}")
    }];
    let string = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let name_of = |id: &Value| {
        parents
            .iter()
            .find(|p| p["id"] == *id)
            .map(|p| string(&p["name"]))
    };
    let join = |values: &Value, f: &dyn Fn(&Value) -> String, by: &str| {
        array(values).iter().map(f).collect::<Vec<_>>().join(by)
    };
    for item in items {
        // the format has no columns for the other types
        let ty = match item["type"].as_u64() {
            Some(1) => "login",
            Some(2) => "note",
            _ => continue,
        };
        let mut cells = if organization.is_some() {
            let names: Vec<String> = array(&item["collectionIds"])
                .iter()
                .filter_map(name_of)
                .collect();
            vec![names.join(",")]
        } else {
            let favorite = if item["favorite"] == true { "1" } else { "" };
            vec![
                name_of(&item["folderId"]).unwrap_or_default(),
                favorite.to_string(),
            ]
        };
        let field = |f: &Value| {
            format!("{}: {}", string(&f["name"]), string(&f["value"]))
        };
        let login = &item["login"];
        cells.extend([
            ty.to_string(),
            string(&item["name"]),
            string(&item["notes"]),
            join(&item["fields"], &field, "\n"),
            item["reprompt"].as_u64().unwrap_or_default().to_string(),
            string(&iso(&item["archivedDate"])),
            join(&login["uris"], &|u| string(&u["uri"]), ","),
            string(&login["username"]),
            string(&login["password"]),
            string(&login["totp"]),
        ]);
        let cells: Vec<String> = cells.iter().map(|c| csv_cell(c)).collect();
        lines.push(cells.join(","));
    }
    Ok(lines.join("\r\n"))
}

fn csv_cell(cell: &str) -> String {
    let quoted = cell.contains(['"', ',', '\n', '\r'])
        || cell.starts_with(' ')
        || cell.ends_with(' ');
    if quoted {
        format!("\"{}\"", cell.replace('"', "\"\""))
    } else {
        cell.to_string()
    }
}

fn export_zip(vault: &mut Vault) -> anyhow::Result<Vec<u8>> {
    let json = pretty(&export_json(vault, None)?);
    let items = decrypted(vault, None)?.items;
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(vec![]));
    // JSZip, which the official CLI uses, does not compress either
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Stored);
    zip.start_file("data.json", options)?;
    zip.write_all(json.as_bytes())?;
    zip.add_directory("attachments/", options)?;

    let mut folders = Names::default();
    for item in &items {
        let attachments = array(&item["attachments"]);
        if attachments.is_empty() {
            continue;
        }
        let name = item["name"].as_str().unwrap_or_default();
        let folder = folders.unique(&without_special(name, ""), "");
        zip.add_directory(format!("attachments/{folder}/"), options)?;
        let mut files = Names::default();
        for attachment in attachments {
            let name = attachment["fileName"].as_str().unwrap_or_default();
            let content = match vault.attachment_content(item, attachment) {
                Ok(content) => content,
                Err(e) => {
                    eprintln!("Failed to export attachment {name}: {e:#}");
                    continue;
                }
            };
            let (stem, suffix) = match name.rsplit_once('.') {
                Some((stem, suffix)) => {
                    (stem.replace('.', ""), format!(".{suffix}"))
                }
                None => (name.to_string(), String::new()),
            };
            let suffix = without_special(&suffix, "");
            let name = files.unique(&without_special(&stem, "."), &suffix);
            zip.start_file(format!("attachments/{folder}/{name}"), options)?;
            zip.write_all(&content)?;
        }
    }
    Ok(zip.finish()?.into_inner())
}

fn without_special(name: &str, more: &str) -> String {
    let mut clean = String::new();
    for c in name.chars() {
        let c = if "/\\><:\"|?*".contains(c) || more.contains(c) {
            '_'
        } else {
            c
        };
        if c != '_' || !clean.ends_with('_') {
            clean.push(c);
        }
    }
    // unpacked, ".." would leave the directory
    if [".", ".."].contains(&clean.as_str()) {
        "_".to_string()
    } else {
        clean
    }
}

#[derive(Default)]
struct Names(std::collections::HashMap<String, usize>);

impl Names {
    fn unique(&mut self, stem: &str, suffix: &str) -> String {
        let name = format!("{stem}{suffix}");
        let count = self.0.entry(name.clone()).or_default();
        *count += 1;
        if *count == 1 {
            name
        } else {
            format!("{stem}_{}{suffix}", *count - 1)
        }
    }
}

// encrypted with a password, derived as the master password of the account is
fn protect(
    vault: &Vault,
    text: &str,
    password: &str,
) -> anyhow::Result<Vec<u8>> {
    let mut salt = [0; 16];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut salt);
    let salt = rbw::base64::encode(salt);
    let account = vault.store.account()?;
    let unlock = &account.sync["userDecryption"]["masterPasswordUnlock"];
    let kdf: Kdf = if unlock["kdf"].is_object() {
        kdf_from(&unlock["kdf"], "kdfType", "")
    } else {
        kdf_from(&account.kdf, "kdf", "kdf")
    }
    .context("failed to read the account's key derivation settings")?;
    let key = kdf.export_key(&salt, password)?;
    let validation = uuid::Uuid::new_v4().to_string();
    let kdf_type = match kdf.ty {
        rbw::api::KdfType::Pbkdf2 => 0,
        rbw::api::KdfType::Argon2id => 1,
    };
    let mut json = json!({
        "encrypted": true,
        "passwordProtected": true,
        "salt": salt,
        "kdfType": kdf_type,
        "kdfIterations": kdf.iterations,
        "encKeyValidation_DO_NOT_EDIT":
            encrypt_bytes(validation.as_bytes(), &key)?,
        "data": encrypt_bytes(text.as_bytes(), &key)?,
    });
    if kdf.ty == rbw::api::KdfType::Argon2id {
        json["kdfMemory"] = kdf.memory.into();
        json["kdfParallelism"] = kdf.parallelism.into();
    }
    Ok(pretty(&json).into_bytes())
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn names_in_the_zip_are_safe_and_unique() {
        assert_eq!(without_special("a/:b?*", ""), "a_b_");
        assert_eq!(without_special("..", ""), "_");
        assert_eq!(without_special("a.b", "."), "a_b");
        let mut names = Names::default();
        assert_eq!(names.unique("a", ".txt"), "a.txt");
        assert_eq!(names.unique("a", ".txt"), "a_1.txt");
        assert_eq!(names.unique("a", ".txt"), "a_2.txt");
    }

    #[test]
    fn an_encrypted_item_keeps_what_the_server_sent() {
        let item = json!({
            "id": "1", "type": 1, "name": "2.n", "key": "2.k",
            "fields": null, "organizationId": null, "passwordHistory": [],
            "login": {
                "username": "2.u",
                "uris": [{ "uri": "2.a", "uriChecksum": "2.c", "match": null }],
                "fido2Credentials": null,
            },
        });
        assert_eq!(
            encrypted_item(&item, None).to_string(),
            json!({
                "type": 1, "favorite": false, "reprompt": 0, "id": "1",
                "collectionIds": null, "organizationId": null,
                "folderId": null, "name": "2.n", "key": "2.k",
                "login": {
                    "uris": [{ "uri": "2.a", "uriChecksum": "2.c" }],
                    "username": "2.u",
                },
                "passwordHistory": [],
            })
            .to_string()
        );
    }
}
