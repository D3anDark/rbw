use anyhow::Context as _;
use serde_json::{json, Map, Value};

use super::store::{decrypt_bytes, encrypt_bytes, keys, text, Store};
use super::{fail, iso, not_found, now, several_found};

// the section of an item that holds its data, by item type
const SECTIONS: [&str; 9] = [
    "",
    "login",
    "secureNote",
    "card",
    "identity",
    "sshKey",
    "bankAccount",
    "driversLicense",
    "passport",
];

const LOGIN: usize = 1;

const CARD: [&str; 6] = [
    "cardholderName",
    "brand",
    "number",
    "expMonth",
    "expYear",
    "code",
];
const IDENTITY: [&str; 18] = [
    "title",
    "firstName",
    "middleName",
    "lastName",
    "address1",
    "address2",
    "address3",
    "city",
    "state",
    "postalCode",
    "country",
    "company",
    "email",
    "phone",
    "ssn",
    "username",
    "passportNumber",
    "licenseNumber",
];
const SSH_KEY: [&str; 3] = ["privateKey", "publicKey", "keyFingerprint"];
const PASSKEY: [&str; 13] = [
    "credentialId",
    "keyType",
    "keyAlgorithm",
    "keyCurve",
    "keyValue",
    "rpId",
    "userHandle",
    "userName",
    "counter",
    "rpName",
    "userDisplayName",
    "discoverable",
    "creationDate",
];

const HIDDEN: u64 = 1;
const HISTORY_LENGTH: usize = 5;

pub struct Vault {
    pub store: Store,
    pub user_key: rbw::locked::Keys,
    org_keys: std::collections::HashMap<String, rbw::locked::Keys>,
}

impl Vault {
    pub fn new(
        store: Store,
        user_key: rbw::locked::Keys,
    ) -> anyhow::Result<Self> {
        let profile = &store.account()?.sync["profile"];
        let encrypted: std::collections::HashMap<String, String> =
            array(&profile["organizations"])
                .iter()
                .filter_map(|org| {
                    let id = org["id"].as_str()?;
                    Some((id.to_string(), org["key"].as_str()?.to_string()))
                })
                .collect();
        let org_keys = if encrypted.is_empty() {
            std::collections::HashMap::new()
        } else {
            rbw::actions::unlock_with_key(
                user_key.clone(),
                &text(profile, "privateKey")?,
                &encrypted,
            )?
            .1
        };
        Ok(Self {
            store,
            user_key,
            org_keys,
        })
    }

    fn sync(&self) -> anyhow::Result<&Value> {
        Ok(&self.store.account()?.sync)
    }

    pub fn owner_key(
        &self,
        owned: &Value,
    ) -> anyhow::Result<&rbw::locked::Keys> {
        let Some(org) = owned["organizationId"].as_str() else {
            return Ok(&self.user_key);
        };
        self.org_keys.get(org).ok_or_else(|| {
            fail("Error: No encryption key for this organization.")
        })
    }

    // text that belongs to an organization, or else to the user
    pub fn encrypt_for(
        &self,
        owned: &Value,
        text: &str,
    ) -> anyhow::Result<String> {
        encrypt_bytes(text.as_bytes(), self.owner_key(owned)?)
    }

    // an export that is not protected by a password opens only with the key
    // it was made with
    pub fn check_export_key(
        &self,
        validation: &Value,
        organization: Option<&str>,
    ) -> anyhow::Result<()> {
        let owner = json!({ "organizationId": organization });
        let key = self.owner_key(&owner)?;
        validation
            .as_str()
            .and_then(|validation| decrypt_bytes(validation, key).ok())
            .map(|_| ())
            .ok_or_else(|| {
                fail(
                    "Error decrypting the exported file. Your encryption key \
                     does not match the encryption key used export the data.",
                )
            })
    }

    pub fn require_import_access(&self, id: &str) -> anyhow::Result<()> {
        const OWNER_OR_ADMIN: [u64; 2] = [0, 1];

        let org = array(&self.sync()?["profile"]["organizations"])
            .iter()
            .find(|org| org["id"] == *id)
            .ok_or_else(|| {
                fail(&format!(
                    "You do not belong to an organization with the ID of {id}. \
                     Check the organization ID and sync your vault."
                ))
            })?;
        if org["type"]
            .as_u64()
            .is_some_and(|ty| OWNER_OR_ADMIN.contains(&ty))
            || org["permissions"]["accessImportExport"] == true
        {
            return Ok(());
        }
        Err(fail(
            "You are not authorized to import into the provided organization.",
        ))
    }

    fn item_key(&self, item: &Value) -> anyhow::Result<rbw::locked::Keys> {
        let owner = self.owner_key(item)?;
        match item["key"].as_str() {
            Some(key) => keys(&decrypt_bytes(key, owner)?)
                .context("unsupported item key"),
            None => Ok(owner.clone()),
        }
    }

    pub fn decrypt_name(&self, owned: &Value) -> anyhow::Result<String> {
        decrypt(&text(owned, "name")?, self.owner_key(owned)?)
    }

    fn encrypted_item(&self, id: &str) -> anyhow::Result<&Value> {
        array(&self.sync()?["ciphers"])
            .iter()
            .find(|item| item["id"] == *id)
            .ok_or_else(not_found)
    }

    pub fn decrypt_item(&self, item: &Value) -> anyhow::Result<Value> {
        let key = self.item_key(item)?;
        let mut plain = item.clone();
        for name in SECTIONS[1..].iter().chain(&[
            "name",
            "notes",
            "fields",
            "passwordHistory",
        ]) {
            if !item[name].is_null() {
                plain[name] =
                    walk(&item[name], &|s| Ok(decrypt(s, &key)?.into()))?;
            }
        }
        for attachment in
            plain["attachments"].as_array_mut().into_iter().flatten()
        {
            let name = decrypt(&text(attachment, "fileName")?, &key)?;
            attachment["fileName"] = name.into();
        }
        Ok(plain)
    }

    // decrypted, in the order of the official CLI. An item that does not
    // decrypt is left out, as there.
    pub fn items(&self) -> anyhow::Result<Vec<Value>> {
        let mut items: Vec<Value> = array(&self.sync()?["ciphers"])
            .iter()
            .filter_map(|item| self.decrypt_item(item).ok())
            .collect();
        sort_items(&mut items);
        Ok(items)
    }

    pub fn has_premium(&self) -> anyhow::Result<bool> {
        let profile = &self.sync()?["profile"];
        Ok(profile["premium"] == true
            || profile["premiumFromOrganization"] == true)
    }

    pub fn require_premium(&self, item: &Value) -> anyhow::Result<()> {
        if item["organizationId"].is_null() && !self.has_premium()? {
            return Err(fail(
                "Premium status is required to use this feature.",
            ));
        }
        Ok(())
    }

    pub fn list_items(&self, filter: &Filter) -> anyhow::Result<Vec<Value>> {
        let url = filter.url.map(str::trim).filter(|url| !url.is_empty());
        Ok(self
            .items()?
            .iter()
            .filter(|item| {
                item["deletedDate"].is_string() == filter.trash
                    && item["archivedDate"].is_string() == filter.archived
                    && url.is_none_or(|url| {
                        array(&item["login"]["uris"])
                            .iter()
                            .any(|uri| matches(uri, url))
                    })
                    && filter.matches_ids(item)
                    && filter.search.is_none_or(|s| found_by(item, s))
            })
            .map(show)
            .collect())
    }

    // by id, or the only match of a search among the items that pass keep
    pub fn find_item(
        &self,
        term: &str,
        keep: impl Fn(&Value) -> bool,
    ) -> anyhow::Result<Value> {
        let term = term.to_lowercase();
        if is_guid(&term) {
            let item = self.decrypt_item(self.encrypted_item(&term)?)?;
            return Some(item).filter(keep).ok_or_else(not_found);
        }
        if term.trim().is_empty() {
            return Err(not_found());
        }
        only(
            self.items()?
                .into_iter()
                .filter(|item| {
                    item["deletedDate"].is_null()
                        && item["archivedDate"].is_null()
                        && found_by(item, &term)
                        && keep(item)
                })
                .collect(),
        )
    }

    pub fn list_folders(
        &self,
        search: Option<&str>,
    ) -> anyhow::Result<Vec<Value>> {
        let mut folders = self.named("folders", search)?;
        let search = search.unwrap_or_default().trim().to_lowercase();
        if "no folder".contains(&search) {
            folders.push(json!({ "id": "", "name": "No Folder" }));
        }
        Ok(folders.iter().map(show_folder).collect())
    }

    pub fn list_collections(
        &self,
        search: Option<&str>,
        org: Option<&str>,
    ) -> anyhow::Result<Vec<Value>> {
        Ok(self
            .named("collections", search)?
            .iter()
            .filter(|c| org.is_none_or(|org| c["organizationId"] == *org))
            .map(show_collection)
            .collect())
    }

    pub fn list_organizations(
        &self,
        search: Option<&str>,
    ) -> anyhow::Result<Vec<Value>> {
        let search = search.unwrap_or_default().trim().to_lowercase();
        Ok(array(&self.sync()?["profile"]["organizations"])
            .iter()
            .filter(|org| {
                org["name"]
                    .as_str()
                    .is_some_and(|name| name.to_lowercase().contains(&search))
            })
            .map(|org| {
                json!({
                    "object": "organization",
                    "id": org["id"],
                    "name": org["name"],
                    "status": org["status"],
                    "type": org["type"],
                    "enabled": org["enabled"],
                })
            })
            .collect())
    }

    pub fn list_org_collections(
        &mut self,
        org: &str,
        search: Option<&str>,
    ) -> anyhow::Result<Vec<Value>> {
        self.require_organization(org)?;
        let path = format!("/organizations/{org}/collections");
        let search = search.unwrap_or_default().trim().to_lowercase();
        let found = self.store.request("GET", &path, None)?;
        let mut collections = vec![];
        for collection in array(&found["data"]) {
            let mut collection = collection.clone();
            let name = self.decrypt_name(&collection)?;
            if name.to_lowercase().contains(&search) {
                collection["name"] = name.into();
                let mut shown = show_collection(&collection);
                shown["externalId"] = collection["externalId"].clone();
                collections.push(shown);
            }
        }
        sort_by_name(&mut collections);
        Ok(collections)
    }

    pub fn list_org_members(
        &mut self,
        org: &str,
    ) -> anyhow::Result<Vec<Value>> {
        self.require_organization(org)?;
        let path = format!("/organizations/{org}/users");
        let found = self.store.request("GET", &path, None)?;
        Ok(array(&found["data"])
            .iter()
            .map(|member| {
                json!({
                    "object": "org-member",
                    "id": member["id"],
                    "email": member["email"],
                    "name": member["name"],
                    "status": member["status"],
                    "type": member["type"],
                    "twoFactorEnabled": member["twoFactorEnabled"],
                })
            })
            .collect())
    }

    fn require_organization(&self, org: &str) -> anyhow::Result<()> {
        if !is_guid(org) {
            return Err(fail(&format!("`{org}` is not a GUID.")));
        }
        self.organization(org).map(|_| ())
    }

    pub fn organization(&self, id: &str) -> anyhow::Result<&Value> {
        array(&self.sync()?["profile"]["organizations"])
            .iter()
            .find(|org| org["id"] == *id)
            .ok_or_else(|| fail("Organization not found."))
    }

    // the decrypted folders or collections
    fn named(
        &self,
        kind: &str,
        search: Option<&str>,
    ) -> anyhow::Result<Vec<Value>> {
        let search = search.unwrap_or_default().trim().to_lowercase();
        let mut found = vec![];
        for named in array(&self.sync()?[kind]) {
            let name = self.decrypt_name(named)?;
            if name.to_lowercase().contains(&search) {
                let mut named = named.clone();
                named["name"] = name.into();
                found.push(named);
            }
        }
        sort_by_name(&mut found);
        Ok(found)
    }

    pub fn find_named(
        &self,
        kind: &str,
        term: &str,
    ) -> anyhow::Result<Value> {
        let term = term.to_lowercase();
        let all = match kind {
            "folder" => self.list_folders(None)?,
            "collection" => {
                let mut all = self.list_collections(None, None)?;
                for collection in &mut all {
                    // the official CLI shows a missing one only by id
                    if is_guid(&term) && collection["externalId"].is_null() {
                        collection["externalId"] = Value::Null;
                    }
                }
                all
            }
            _ => self.list_organizations(None)?,
        };
        if !is_guid(&term) && term.trim().is_empty() {
            return Err(not_found());
        }
        only(
            all.into_iter()
                .filter(|named| {
                    if is_guid(&term) {
                        return named["id"] == *term;
                    }
                    named["name"]
                        .as_str()
                        .is_some_and(|n| n.to_lowercase().contains(&term))
                })
                .collect(),
        )
    }

    pub fn save_folder(
        &mut self,
        id: Option<&str>,
        request: &Value,
    ) -> anyhow::Result<Value> {
        if let Some(id) = id {
            self.require_folder(id)?;
        }
        let name = request["name"]
            .as_str()
            .ok_or_else(|| fail("Error: Folder name is required"))?;
        let encrypted = encrypt_bytes(name.as_bytes(), &self.user_key)?;
        let body = json!({ "name": encrypted });
        let folder = match id {
            Some(id) => self.store.request(
                "PUT",
                &format!("/folders/{id}"),
                Some(&body),
            ),
            None => self.store.request("POST", "/folders", Some(&body)),
        }?;
        self.remember("folders", &folder)?;
        Ok(show_folder(&json!({ "id": folder["id"], "name": name })))
    }

    pub fn delete_folder(&mut self, id: &str) -> anyhow::Result<()> {
        self.require_folder(id)?;
        self.store
            .request("DELETE", &format!("/folders/{id}"), None)?;
        self.forget("folders", id)?;
        // the server has moved the items out of the folder
        self.store.update_account(|account| {
            for item in
                account.sync["ciphers"].as_array_mut().into_iter().flatten()
            {
                if item["folderId"] == *id {
                    item["folderId"] = Value::Null;
                }
            }
        })
    }

    fn require_folder(&self, id: &str) -> anyhow::Result<()> {
        array(&self.sync()?["folders"])
            .iter()
            .find(|folder| folder["id"] == *id)
            .map(|_| ())
            .ok_or_else(not_found)
    }

    pub fn create_item(&mut self, request: &Value) -> anyhow::Result<Value> {
        let item = merge(request, &Value::Null);
        // the newer types are behind a server flag that no release has on
        if !matches!(item["type"].as_u64(), Some(1..=5)) {
            return Err(fail(&format!(
                "Item type {} is not available.",
                item["type"]
            )));
        }
        let body = self.encrypt_item(&item, &Value::Null)?;
        let collections = array(&request["collectionIds"]);
        let saved = if collections.is_empty() {
            self.store.request("POST", "/ciphers", Some(&body))?
        } else {
            self.store.request(
                "POST",
                "/ciphers/create",
                Some(
                    &json!({ "cipher": body, "collectionIds": collections }),
                ),
            )?
        };
        self.remember_item(&saved)
    }

    pub fn edit_item(
        &mut self,
        id: &str,
        request: &Value,
    ) -> anyhow::Result<Value> {
        let encrypted = self.encrypted_item(id)?.clone();
        if encrypted["edit"] == false {
            return Err(fail("You do not have permission to edit this item"));
        }
        if encrypted["deletedDate"].is_string() {
            return Err(fail(
                "You may not edit a deleted item. Use the restore command \
                 first.",
            ));
        }
        let current = self.decrypt_item(&encrypted)?;
        let mut item = merge(request, &current);
        if encrypted["viewPassword"] == false {
            keep_hidden(&mut item, &current);
        }
        add_history(&mut item, &current);
        let body = self.encrypt_item(&item, &encrypted)?;
        let saved = self.store.request(
            "PUT",
            &format!("/ciphers/{id}"),
            Some(&body),
        )?;
        self.remember_item(&saved)
    }

    pub fn encrypt_item(
        &self,
        item: &Value,
        previous: &Value,
    ) -> anyhow::Result<Value> {
        let key = self.item_key(&json!({
            "organizationId": item["organizationId"],
            "key": previous["key"],
        }))?;
        let mut body = json!({
            "type": item["type"],
            "organizationId": item["organizationId"],
            "folderId": item["folderId"],
            "favorite": item["favorite"],
            "reprompt": item["reprompt"],
            "key": previous["key"],
            "encryptedFor": self.store.account()?.id,
        });
        if previous["revisionDate"].is_string() {
            body["lastKnownRevisionDate"] = previous["revisionDate"].clone();
        }
        for name in SECTIONS[1..].iter().chain(&[
            "notes",
            "fields",
            "passwordHistory",
        ]) {
            body[name] = walk(&item[name], &|s| {
                // the official apps show no part of an SSH key if one is null
                if s.is_empty() && *name != "sshKey" {
                    return Ok(Value::Null);
                }
                Ok(encrypt_bytes(s.as_bytes(), &key)?.into())
            })?;
        }
        let name = item["name"].as_str().unwrap_or_default();
        body["name"] = encrypt_bytes(name.as_bytes(), &key)?.into();
        Ok(body)
    }

    pub fn delete_item(
        &mut self,
        id: &str,
        permanent: bool,
    ) -> anyhow::Result<()> {
        if self.encrypted_item(id)?["permissions"]["delete"] == false {
            return Err(fail(
                "You do not have permission to delete this item.",
            ));
        }
        if permanent {
            self.store
                .request("DELETE", &format!("/ciphers/{id}"), None)?;
            return self.forget("ciphers", id);
        }
        self.store
            .request("PUT", &format!("/ciphers/{id}/delete"), None)?;
        self.reload_item(id).map(|_| ())
    }

    pub fn restore_item(&mut self, id: &str) -> anyhow::Result<()> {
        let item = self.encrypted_item(id)?;
        let path = if item["deletedDate"].is_string() {
            format!("/ciphers/{id}/restore")
        } else if item["archivedDate"].is_string() {
            format!("/ciphers/{id}/unarchive")
        } else {
            return Err(fail("Cipher is not in trash."));
        };
        self.store.request("PUT", &path, None)?;
        self.reload_item(id).map(|_| ())
    }

    pub fn archive_item(&mut self, id: &str) -> anyhow::Result<()> {
        let item = self.encrypted_item(id)?;
        if !self.has_premium()? {
            return Err(fail(
                "Premium status is required to use this feature.",
            ));
        }
        if item["archivedDate"].is_string() {
            return Err(fail("Item is already archived."));
        }
        if item["deletedDate"].is_string() {
            return Err(fail(
                "Item is in the trash, the item must be restored before \
                 archiving.",
            ));
        }
        self.store
            .request("PUT", &format!("/ciphers/{id}/archive"), None)?;
        self.reload_item(id).map(|_| ())
    }

    pub fn share_item(
        &mut self,
        id: &str,
        org: &str,
        collections: &Value,
    ) -> anyhow::Result<Value> {
        if array(collections).is_empty() {
            return Err(fail(
                "You must provide at least one collection id for this item.",
            ));
        }
        let encrypted = self.encrypted_item(id)?;
        if encrypted["organizationId"].is_string() {
            return Err(fail(
                "This item already belongs to an organization.",
            ));
        }
        if !self.org_keys.contains_key(org) {
            return Err(fail("Organization not found."));
        }
        let mine = self.list_collections(None, Some(org))?;
        if array(collections)
            .iter()
            .any(|id| !mine.iter().any(|c| c["id"] == *id))
        {
            return Err(fail(
                "You do not have permission to add items to this collection.",
            ));
        }
        let mut item = self.decrypt_item(encrypted)?;
        item["organizationId"] = org.into();
        let previous = json!({ "revisionDate": encrypted["revisionDate"] });
        let mut body = self.encrypt_item(&item, &previous)?;
        body["attachments2"] = self.shared_attachments(encrypted, &item)?;
        self.store.request(
            "PUT",
            &format!("/ciphers/{id}/share"),
            Some(&json!({ "cipher": body, "collectionIds": collections })),
        )?;
        self.reload_item(id)
    }

    // the names and keys of the attachments, for the item's new owner
    fn shared_attachments(
        &self,
        encrypted: &Value,
        item: &Value,
    ) -> anyhow::Result<Value> {
        let old_key = self.item_key(encrypted)?;
        let new_key = self.owner_key(item)?;
        let mut shared = Map::new();
        for attachment in array(&item["attachments"]) {
            // before 2018 files were encrypted with the user key itself
            let key = attachment["key"].as_str().ok_or_else(|| {
                fail(
                    "This item has an attachment from before 2018. Add the \
                     file again before you move the item.",
                )
            })?;
            let name = text(attachment, "fileName")?;
            shared.insert(
                text(attachment, "id")?,
                json!({
                    "fileName": encrypt_bytes(name.as_bytes(), new_key)?,
                    "key": encrypt_bytes(
                        &decrypt_bytes(key, &old_key)?,
                        new_key,
                    )?,
                    "lastKnownRevisionDate": encrypted["revisionDate"],
                }),
            );
        }
        Ok(shared.into())
    }

    pub fn edit_item_collections(
        &mut self,
        id: &str,
        collections: &Value,
    ) -> anyhow::Result<Value> {
        let item = self.encrypted_item(id)?;
        if item["organizationId"].is_null() {
            return Err(fail(
                "Item does not belong to an organization. Consider moving it \
                 first.",
            ));
        }
        if item["viewPassword"] == false {
            return Err(fail("You do not have permission to edit this item"));
        }
        self.store.request(
            "PUT",
            &format!("/ciphers/{id}/collections_v2"),
            Some(&json!({ "collectionIds": collections })),
        )?;
        self.reload_item(id)
    }

    pub fn create_attachment(
        &mut self,
        id: &str,
        name: &str,
        file: &[u8],
    ) -> anyhow::Result<Value> {
        let item = self.encrypted_item(id)?;
        self.require_premium(item)?;
        let item_key = self.item_key(item)?;
        let file_key = random_keys()?;
        let encrypted = encrypt_file(file, &file_key)?;
        let file_name = encrypt_bytes(name.as_bytes(), &item_key)?;
        let target = self.store.request(
            "POST",
            &format!("/ciphers/{id}/attachment/v2"),
            Some(&json!({
                "key": encrypt_bytes(file_key.as_bytes(), &item_key)?,
                "fileName": file_name,
                "fileSize": encrypted.len(),
                "adminRequest": false,
            })),
        )?;
        if let Err(e) = self.store.upload(&target, &file_name, encrypted) {
            let attachment = text(&target, "attachmentId")?;
            // the upload error is the one to show
            let _ = self.store.request(
                "DELETE",
                &format!("/ciphers/{id}/attachment/{attachment}"),
                None,
            );
            return Err(e);
        }
        self.reload_item(id)
    }

    // the name and the content of an attachment
    pub fn attachment(
        &mut self,
        item_term: &str,
        term: &str,
    ) -> anyhow::Result<(String, Vec<u8>)> {
        let term = term.to_lowercase();
        let item = self.find_item(item_term, |_| true)?;
        let attachments = array(&item["attachments"]);
        if attachments.is_empty() {
            return Err(fail("No attachments available for this item."));
        }
        let name = |a: &Value| {
            a["fileName"].as_str().unwrap_or_default().to_lowercase()
        };
        let exact: Vec<&Value> =
            attachments.iter().filter(|a| name(a) == term).collect();
        let found = if exact.len() == 1 {
            exact
        } else {
            attachments
                .iter()
                .filter(|a| a["id"] == *term || name(a).contains(&term))
                .collect()
        };
        let attachment = match found.as_slice() {
            [] => {
                return Err(fail(&format!(
                    "Attachment `{term}` was not found."
                )))
            }
            [one] => *one,
            several => {
                return Err(several_found(
                    several.iter().map(|a| a["id"].clone()).collect(),
                ))
            }
        };
        self.require_premium(&item)?;
        let file = self.attachment_content(&item, attachment)?;
        Ok((text(attachment, "fileName")?, file))
    }

    pub fn attachment_content(
        &mut self,
        item: &Value,
        attachment: &Value,
    ) -> anyhow::Result<Vec<u8>> {
        let path = format!(
            "/ciphers/{}/attachment/{}",
            text(item, "id")?,
            text(attachment, "id")?
        );
        let url = text(&self.store.request("GET", &path, None)?, "url")?;
        let item_key = self.item_key(item)?;
        let file_key = match attachment["key"].as_str() {
            Some(key) => keys(&decrypt_bytes(key, &item_key)?)
                .context("unsupported attachment key")?,
            None => item_key,
        };
        decrypt_file(&self.store.download(&url)?, &file_key)
    }

    pub fn delete_attachment(
        &mut self,
        item_id: &str,
        id: &str,
    ) -> anyhow::Result<()> {
        let item = self.encrypted_item(item_id)?;
        let attachments = array(&item["attachments"]);
        if attachments.is_empty() {
            return Err(fail("No attachments available for this item."));
        }
        if !attachments.iter().any(|a| a["id"] == *id) {
            return Err(fail(&format!("Attachment `{id}` was not found.")));
        }
        self.require_premium(item)?;
        self.store.request(
            "DELETE",
            &format!("/ciphers/{item_id}/attachment/{id}"),
            None,
        )?;
        self.reload_item(item_id).map(|_| ())
    }

    pub fn fingerprint(&mut self, id: &str) -> anyhow::Result<String> {
        use pkcs8::{DecodePrivateKey as _, EncodePublicKey as _};

        let account = self.store.account()?;
        let (user, public_key) = if id == "me" {
            let private = decrypt_bytes(
                &text(&account.sync["profile"], "privateKey")?,
                &self.user_key,
            )?;
            let private = rsa::RsaPrivateKey::from_pkcs8_der(&private)?;
            let public = private.to_public_key().to_public_key_der()?;
            (account.id.clone(), public.into_vec())
        } else if is_guid(id) {
            let path = format!("/users/{id}/public-key");
            let user = self
                .store
                .request("GET", &path, None)
                .map_err(|_| not_found())?;
            let public = rbw::base64::decode(text(&user, "publicKey")?)?;
            (id.to_string(), public)
        } else {
            return Err(not_found());
        };
        fingerprint(&user, &public_key)
    }

    // an organization can forbid its members, except its owners and admins,
    // to export their own vault
    pub fn may_not_export(&self) -> anyhow::Result<bool> {
        const DISABLE_PERSONAL_EXPORT: u64 = 10;
        const OWNER_OR_ADMIN: [u64; 2] = [0, 1];

        let sync = self.sync()?;
        let organizations = array(&sync["profile"]["organizations"]);
        Ok(array(&sync["policies"]).iter().any(|policy| {
            policy["type"] == json!(DISABLE_PERSONAL_EXPORT)
                && policy["enabled"] == true
                && organizations.iter().any(|org| {
                    org["id"] == policy["organizationId"]
                        && !org["type"]
                            .as_u64()
                            .is_some_and(|ty| OWNER_OR_ADMIN.contains(&ty))
                })
        }))
    }

    fn reload_item(&mut self, id: &str) -> anyhow::Result<Value> {
        let path = format!("/ciphers/{id}/details");
        let item = self.store.request("GET", &path, None)?;
        self.remember_item(&item)
    }

    fn remember_item(&mut self, item: &Value) -> anyhow::Result<Value> {
        self.remember("ciphers", item)?;
        Ok(show(&self.decrypt_item(item)?))
    }

    // puts what the server has just answered in the stored sync
    pub fn remember(
        &mut self,
        kind: &str,
        saved: &Value,
    ) -> anyhow::Result<()> {
        self.store.update_account(|account| {
            let Some(all) = account.sync[kind].as_array_mut() else {
                return;
            };
            match all.iter_mut().find(|one| one["id"] == saved["id"]) {
                Some(one) => {
                    // some answers leave out what only the sync has
                    if let (Some(one), Some(saved)) =
                        (one.as_object_mut(), saved.as_object())
                    {
                        one.extend(saved.clone());
                    }
                }
                None => all.push(saved.clone()),
            }
        })
    }

    pub fn forget(&mut self, kind: &str, id: &str) -> anyhow::Result<()> {
        self.store.update_account(|account| {
            if let Some(all) = account.sync[kind].as_array_mut() {
                all.retain(|one| one["id"] != *id);
            }
        })
    }
}

#[derive(Default)]
pub struct Filter<'a> {
    pub search: Option<&'a str>,
    pub url: Option<&'a str>,
    pub folder: Option<&'a str>,
    pub collection: Option<&'a str>,
    pub organization: Option<&'a str>,
    pub trash: bool,
    pub archived: bool,
}

impl Filter<'_> {
    // several filters find what any of them finds
    fn matches_ids(&self, item: &Value) -> bool {
        let matches = |wanted: &str, ids: &[&str]| match wanted {
            "notnull" => !ids.is_empty(),
            "null" => ids.is_empty(),
            id => ids.contains(&id),
        };
        let one = |key: &str| -> Vec<&str> {
            item[key].as_str().into_iter().collect()
        };
        let collections: Vec<&str> = array(&item["collectionIds"])
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let mut filters = [
            (self.folder, one("folderId")),
            (self.organization, one("organizationId")),
            (self.collection, collections),
        ]
        .into_iter()
        .filter_map(|(wanted, ids)| Some((wanted?, ids)))
        .peekable();
        filters.peek().is_none()
            || filters.any(|(wanted, ids)| matches(wanted, &ids))
    }
}

pub fn array(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

pub fn is_guid(s: &str) -> bool {
    s.len() == 36 && uuid::Uuid::parse_str(s).is_ok()
}

fn only(mut found: Vec<Value>) -> anyhow::Result<Value> {
    match found.len() {
        0 => Err(not_found()),
        1 => Ok(found.remove(0)),
        _ => Err(several_found(
            found.iter().map(|one| one["id"].clone()).collect(),
        )),
    }
}

pub fn decrypt(
    encrypted: &str,
    keys: &rbw::locked::Keys,
) -> anyhow::Result<String> {
    Ok(String::from_utf8(decrypt_bytes(encrypted, keys)?)?)
}

pub fn random_keys() -> anyhow::Result<rbw::locked::Keys> {
    let mut bytes = [0; 64];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut bytes);
    keys(&bytes).context("invalid key")
}

// a file on the server: the encryption type, the IV, the MAC and the text
pub fn encrypt_file(
    file: &[u8],
    keys: &rbw::locked::Keys,
) -> anyhow::Result<Vec<u8>> {
    match rbw::cipherstring::CipherString::encrypt_symmetric(keys, file)? {
        rbw::cipherstring::CipherString::Symmetric {
            iv,
            ciphertext,
            mac: Some(mac),
        } => Ok([vec![2], iv, mac, ciphertext].concat()),
        _ => anyhow::bail!("failed to encrypt the file"),
    }
}

pub fn decrypt_file(
    file: &[u8],
    keys: &rbw::locked::Keys,
) -> anyhow::Result<Vec<u8>> {
    if file.len() < 49 || file[0] != 2 {
        return Err(fail("An error occurred while saving the attachment."));
    }
    rbw::cipherstring::CipherString::Symmetric {
        iv: file[1..17].to_vec(),
        mac: Some(file[17..49].to_vec()),
        ciphertext: file[49..].to_vec(),
    }
    .decrypt_symmetric(keys, None)
    .map_err(|_| fail("An error occurred while saving the attachment."))
}

// Encrypted and decrypted items have the same shape, so both ways are one
// walk over the strings. Dates and numbers are not encrypted.
fn walk(
    value: &Value,
    f: &impl Fn(&str) -> anyhow::Result<Value>,
) -> anyhow::Result<Value> {
    Ok(match value {
        Value::String(s) => f(s)?,
        Value::Array(all) => {
            all.iter().map(|v| walk(v, f)).collect::<Result<_, _>>()?
        }
        Value::Object(all) => {
            let mut walked = Map::new();
            for (key, v) in all {
                let v = if key.ends_with("Date") {
                    v.clone()
                } else {
                    walk(v, f)?
                };
                walked.insert(key.clone(), v);
            }
            walked.into()
        }
        other => other.clone(),
    })
}

pub fn sort_items(items: &mut [Value]) {
    items.sort_by_cached_key(|item| {
        (
            sort_key(item["name"].as_str().unwrap_or_default()),
            sort_key(item["login"]["username"].as_str().unwrap_or_default()),
        )
    });
}

pub fn sort_by_name(all: &mut [Value]) {
    all.sort_by_cached_key(|one| {
        sort_key(one["name"].as_str().unwrap_or_default())
    });
}

// localeCompare: letters first by their base, then by accent, then by case,
// and lower case before upper case
fn sort_key(s: &str) -> (String, String, Vec<bool>) {
    let lower = s.to_lowercase();
    (
        without_accents(&lower).replace('ł', "l"),
        lower,
        s.chars().map(char::is_uppercase).collect(),
    )
}

fn without_accents(s: &str) -> String {
    icu_normalizer::DecomposingNormalizerBorrowed::new_nfd()
        .normalize(s)
        .chars()
        .filter(|c| !('\u{300}'..='\u{36f}').contains(c))
        .collect()
}

// bw's basic search: every word of the query occurs in the name, the
// subtitle, a URI's host name or the notes, or is the start of the id
fn found_by(item: &Value, query: &str) -> bool {
    let fold = |s: &str| without_accents(&s.to_lowercase());
    let mut targets = vec![];
    targets.extend(item["name"].as_str().map(fold));
    targets.extend(subtitle(item).map(|s| fold(&s)));
    targets.extend(item["notes"].as_str().map(fold));
    for uri in array(&item["login"]["uris"]) {
        if uri["match"] != json!(rbw::api::UriMatchType::RegularExpression) {
            let host = uri["uri"].as_str().and_then(host_name);
            targets.extend(host.map(|host| fold(&host)));
        }
    }
    fold(query.trim()).split_whitespace().all(|term| {
        targets.iter().any(|target| target.contains(term))
            || (term.len() >= 8
                && item["id"].as_str().is_some_and(|id| id.starts_with(term)))
    })
}

pub fn host_name(uri: &str) -> Option<String> {
    parse_uri(uri)?.host_str().map(str::to_string)
}

fn parse_uri(uri: &str) -> Option<url::Url> {
    url::Url::parse(uri)
        .ok()
        .filter(|u| u.host_str().is_some())
        .or_else(|| url::Url::parse(&format!("http://{uri}")).ok())
}

fn subtitle(item: &Value) -> Option<String> {
    let string =
        |v: &Value| v.as_str().filter(|s| !s.is_empty()).map(str::to_string);
    match item["type"].as_u64()? {
        1 => string(&item["login"]["username"]).or_else(|| {
            string(&item["login"]["fido2Credentials"][0]["userName"])
        }),
        3 => {
            let brand = string(&item["card"]["brand"]);
            let number: Vec<char> = item["card"]["number"]
                .as_str()
                .unwrap_or_default()
                .chars()
                .collect();
            if number.len() < 4 {
                return brand;
            }
            let amex =
                number.len() >= 5 && matches!(number[..2], ['3', '4' | '7']);
            let shown = number.len() - if amex { 5 } else { 4 };
            let end: String = number[shown..].iter().collect();
            Some(brand.map_or_else(
                || format!("*{end}"),
                |brand| format!("{brand}, *{end}"),
            ))
        }
        4 => {
            let names: Vec<String> = ["firstName", "lastName"]
                .iter()
                .filter_map(|key| string(&item["identity"][key]))
                .collect();
            (!names.is_empty()).then(|| names.join(" "))
        }
        5 => string(&item["sshKey"]["keyFingerprint"]),
        _ => None,
    }
}

fn matches(uri: &Value, url: &str) -> bool {
    use rbw::api::UriMatchType;

    let ty: Option<UriMatchType> =
        serde_json::from_value(uri["match"].clone()).unwrap_or_default();
    let Some(uri) = uri["uri"].as_str().filter(|uri| !uri.is_empty()) else {
        return false;
    };
    match ty.unwrap_or(UriMatchType::Domain) {
        UriMatchType::Domain => domain(uri).is_some_and(|domain| {
            self::domain(url).as_ref() == Some(&domain)
                && !(domain == "google.com"
                    && host_name(url).as_deref() == Some("script.google.com"))
        }),
        UriMatchType::Host => {
            let host = host_and_port(url);
            host.is_some() && host == host_and_port(uri)
        }
        UriMatchType::StartsWith => url.starts_with(uri),
        UriMatchType::Exact => url == uri,
        UriMatchType::RegularExpression => regex::RegexBuilder::new(uri)
            .case_insensitive(true)
            .build()
            .is_ok_and(|regex| regex.is_match(url)),
        UriMatchType::Never => false,
    }
}

// the part of the host name that someone registered: bbc.co.uk
fn domain(uri: &str) -> Option<String> {
    let host = host_name(uri)?;
    let is_ip =
        host.starts_with('[') || host.parse::<std::net::Ipv4Addr>().is_ok();
    if host == "localhost" || is_ip {
        return Some(host);
    }
    psl::domain_str(&host).map(str::to_string)
}

fn host_and_port(uri: &str) -> Option<String> {
    let url = parse_uri(uri)?;
    let host = &url[url::Position::BeforeHost..url::Position::AfterPort];
    (!host.is_empty()).then(|| host.to_string())
}

// the listed keys that have a value, in that order
pub fn pick(from: &Value, keys: &[&str]) -> Value {
    let mut picked = Map::new();
    put_all(&mut picked, from, keys);
    picked.into()
}

fn put_all(to: &mut Map<String, Value>, from: &Value, keys: &[&str]) {
    for key in keys {
        if !from[key].is_null() {
            to.insert((*key).to_string(), from[key].clone());
        }
    }
}

fn show_folder(folder: &Value) -> Value {
    json!({ "name": folder["name"], "object": "folder", "id": folder["id"] })
}

fn show_collection(collection: &Value) -> Value {
    let mut shown = json!({
        "object": "collection",
        "id": collection["id"],
        "organizationId": collection["organizationId"],
        "name": collection["name"],
    });
    if collection["externalId"].is_string() {
        shown["externalId"] = collection["externalId"].clone();
    }
    shown
}

// a decrypted item as the official CLI prints it, with the keys in its order
pub fn show(item: &Value) -> Value {
    let view_password = item["viewPassword"] != false;
    let mut shown = Map::new();
    shown.insert("type".into(), item["type"].clone());
    shown.insert("favorite".into(), (item["favorite"] == true).into());
    shown.insert("reprompt".into(), item["reprompt"].as_u64().into());
    if item["reprompt"].is_null() {
        shown.insert("reprompt".into(), 0.into());
    }
    shown.insert("id".into(), item["id"].clone());
    shown
        .insert("collectionIds".into(), array(&item["collectionIds"]).into());
    shown.insert("object".into(), "item".into());
    put_all(
        &mut shown,
        item,
        &["organizationId", "folderId", "name", "notes"],
    );
    let fields: Vec<Value> = array(&item["fields"])
        .iter()
        .map(|field| {
            let mut shown =
                pick(field, &["type", "name", "value", "linkedId"]);
            if !view_password && field["type"] == json!(HIDDEN) {
                shown["value"] = Value::Null;
            }
            shown
        })
        .collect();
    shown.insert("fields".into(), fields.into());
    let section = section_of(item);
    let data = &item[section];
    let data = match section {
        "login" => show_login(data, view_password),
        "secureNote" => json!({ "type": 0 }),
        "card" => pick(data, &CARD),
        "identity" => pick(data, &IDENTITY),
        "sshKey" => pick(data, &SSH_KEY),
        _ => data.clone(),
    };
    shown.insert(section.into(), data);
    if view_password {
        let history: Vec<Value> = array(&item["passwordHistory"])
            .iter()
            .map(|old| {
                json!({
                    "lastUsedDate": iso(&old["lastUsedDate"]),
                    "password": old["password"],
                })
            })
            .collect();
        shown.insert("passwordHistory".into(), history.into());
    }
    for key in [
        "creationDate",
        "revisionDate",
        "deletedDate",
        "archivedDate",
    ] {
        if item[key].is_string() {
            shown.insert(key.into(), iso(&item[key]));
        }
    }
    let attachments: Vec<Value> = array(&item["attachments"])
        .iter()
        .map(|a| pick(a, &["id", "fileName", "size", "sizeName", "url"]))
        .collect();
    shown.insert("attachments".into(), attachments.into());
    shown.into()
}

fn show_login(login: &Value, view_password: bool) -> Value {
    let uris: Vec<Value> = array(&login["uris"])
        .iter()
        .filter(|uri| uri["uri"].as_str().is_some_and(|u| !u.is_empty()))
        .map(|uri| pick(uri, &["uri", "match"]))
        .collect();
    let passkeys: Vec<Value> = array(&login["fido2Credentials"])
        .iter()
        .map(|passkey| {
            let mut shown = pick(passkey, &PASSKEY);
            shown["creationDate"] = iso(&passkey["creationDate"]);
            shown
        })
        .collect();
    let mut shown = Map::new();
    shown.insert("uris".into(), uris.into());
    shown.insert("fido2Credentials".into(), passkeys.into());
    put_all(
        &mut shown,
        login,
        &["username", "password", "totp", "httpAuthenticationEnabled"],
    );
    if !view_password {
        shown.insert("password".into(), Value::Null);
        shown.insert("totp".into(), Value::Null);
    }
    shown.insert(
        "passwordRevisionDate".into(),
        iso(&login["passwordRevisionDate"]),
    );
    shown.into()
}

fn section_of(item: &Value) -> &'static str {
    item["type"]
        .as_u64()
        .and_then(|ty| usize::try_from(ty).ok())
        .and_then(|ty| SECTIONS.get(ty))
        .filter(|section| !section.is_empty())
        .unwrap_or(&SECTIONS[LOGIN])
}

// What a request changes in an item. As in the official CLI, a missing name,
// folder or note clears it, while missing fields or login data stay.
// Unlike there, a request without a type keeps the type and so the login.
pub fn merge(request: &Value, current: &Value) -> Value {
    let or = |value: &Value, default: Value| {
        if value.is_null() {
            default
        } else {
            value.clone()
        }
    };
    let mut item = current.clone();
    if item.is_null() {
        item = json!({});
    }
    item["type"] = or(&request["type"], or(&current["type"], json!(LOGIN)));
    item["organizationId"] = or(
        &current["organizationId"],
        request["organizationId"].clone(),
    );
    item["folderId"] = request["folderId"].clone();
    item["name"] = or(&request["name"], "".into());
    item["notes"] = request["notes"].clone();
    item["favorite"] = (request["favorite"] == true).into();
    item["reprompt"] = or(&request["reprompt"], 0.into());
    if request["fields"].is_array() {
        item["fields"] = array(&request["fields"])
            .iter()
            .map(|f| pick(f, &["type", "name", "value", "linkedId"]))
            .collect();
    }
    if current.is_null() {
        item["passwordHistory"] = array(&request["passwordHistory"])
            .iter()
            .map(|old| pick(old, &["lastUsedDate", "password"]))
            .collect();
    }

    let section = section_of(&item);
    for other in &SECTIONS[1..] {
        if *other != section {
            item[*other] = Value::Null;
        }
    }
    let data = &request[section];
    if !data.is_null() {
        item[section] = match section {
            "login" => requested_login(data, &current["login"]),
            "secureNote" => json!({ "type": 0 }),
            "card" => pick(data, &CARD),
            "identity" => pick(data, &IDENTITY),
            "sshKey" => pick(data, &SSH_KEY),
            _ => data.clone(),
        };
    } else if item[section].is_null() {
        item[section] = json!({});
    }
    if section == "secureNote" {
        item[section] = json!({ "type": 0 });
    }
    item
}

fn requested_login(login: &Value, current: &Value) -> Value {
    use sha2::Digest as _;

    let mut requested = pick(
        login,
        &["username", "password", "totp", "httpAuthenticationEnabled"],
    );
    requested["uris"] = array(&login["uris"])
        .iter()
        .filter(|uri| uri["uri"].as_str().is_some_and(|u| !u.is_empty()))
        .map(|uri| {
            let mut requested = pick(uri, &["uri", "match"]);
            // clients ignore a URI whose checksum is missing or wrong
            let text = uri["uri"].as_str().unwrap_or_default();
            requested["uriChecksum"] =
                rbw::base64::encode(sha2::Sha256::digest(text)).into();
            requested
        })
        .collect();
    requested["fido2Credentials"] = array(&login["fido2Credentials"])
        .iter()
        .map(|passkey| pick(passkey, &PASSKEY))
        .collect();
    if array(&requested["fido2Credentials"]).is_empty() {
        requested["fido2Credentials"] = Value::Null;
    }
    for key in ["autofillOnPageLoad", "passwordRevisionDate"] {
        requested[key] = current[key].clone();
    }
    requested
}

// A user who may not see the passwords gets null for them. The edited item
// comes back with these nulls, which must not erase the real values.
fn keep_hidden(item: &mut Value, current: &Value) {
    if section_of(item) == "login" {
        for key in ["password", "totp"] {
            if item["login"][key].is_null() {
                item["login"][key] = current["login"][key].clone();
            }
        }
    }
    let mut hidden: Vec<&Value> = array(&current["fields"])
        .iter()
        .filter(|f| f["type"] == json!(HIDDEN))
        .collect();
    for field in item["fields"].as_array_mut().into_iter().flatten() {
        if field["type"] == json!(HIDDEN) && field["value"].is_null() {
            let same = hidden.iter().position(|f| f["name"] == field["name"]);
            if let Some(i) = same {
                field["value"] = hidden.remove(i)["value"].clone();
            }
        }
    }
}

fn add_history(item: &mut Value, current: &Value) {
    let mut history = array(&current["passwordHistory"]).to_vec();
    let mut add = |password: String| {
        history.insert(
            0,
            json!({ "lastUsedDate": now(), "password": password }),
        );
    };
    let old = current["login"]["password"].as_str().unwrap_or_default();
    if section_of(item) == "login"
        && !old.is_empty()
        && item["login"]["password"] != *old
    {
        add(old.to_string());
        item["login"]["passwordRevisionDate"] = now().into();
    }
    let is_hidden = |f: &&Value| {
        f["type"] == json!(HIDDEN)
            && f["name"].as_str().is_some_and(|name| !name.is_empty())
    };
    for old in array(&current["fields"]).iter().filter(is_hidden) {
        let value = old["value"].as_str().unwrap_or_default();
        let new = array(&item["fields"])
            .iter()
            .filter(is_hidden)
            .find(|f| f["name"] == old["name"]);
        if !value.is_empty() && new.is_none_or(|f| f["value"] != *value) {
            let name = old["name"].as_str().unwrap_or_default();
            add(format!("{name}: {value}"));
        }
    }
    history.truncate(HISTORY_LENGTH);
    item["passwordHistory"] = history.into();
}

// five words that identify a public key, from 64 bits of its hash
fn fingerprint(user: &str, public_key: &[u8]) -> anyhow::Result<String> {
    use sha2::Digest as _;

    let mut number = [0; 32];
    hkdf::Hkdf::<sha2::Sha256>::from_prk(&sha2::Sha256::digest(public_key))
        .ok()
        .and_then(|hkdf| hkdf.expand(user.as_bytes(), &mut number).ok())
        .context("failed to compute the fingerprint")?;
    let words = rbw::wordlist::EFF_LONG;
    let mut phrase = vec![];
    for _ in 0..5 {
        // number, word = number / words.len(), number % words.len()
        let mut word = 0;
        for byte in &mut number {
            let digit = word * 256 + usize::from(*byte);
            *byte = u8::try_from(digit / words.len())?;
            word = digit % words.len();
        }
        phrase.push(words[word]);
    }
    Ok(phrase.join("-"))
}

#[cfg(test)]
mod test {
    use super::*;

    fn login(name: &str, password: &str) -> Value {
        merge(
            &json!({
                "type": 1,
                "name": name,
                "notes": "line1\nline2",
                "fields": [{ "type": 1, "name": "pin", "value": "1234" }],
                "login": {
                    "username": "Dean",
                    "password": password,
                    "uris": [
                        { "uri": "https://www.github.com/login?x=1" },
                        { "uri": "", "match": null },
                    ],
                },
            }),
            &Value::Null,
        )
    }

    #[test]
    fn searches_like_bw() {
        let mut item = login("GitHub Żółty", "pw");
        item["id"] = "5bbbfa21-c09e-4df1-a8c8-5f010584bbbb".into();
        for (query, found) in [
            ("dean", true),
            ("hub DEAN", true),
            ("hub gmail", false),
            ("www.github", true),
            ("login", false),
            ("line2", true),
            ("żoł", true),
            ("zolty", false),
            ("5bbbfa21", true),
            ("5bbbfa2", false),
            ("https", false),
        ] {
            assert_eq!(found_by(&item, query), found, "{query}");
        }
        let card = json!({
            "type": 3,
            "card": { "brand": "Amex", "number": "371449635398431" },
        });
        assert_eq!(subtitle(&card).as_deref(), Some("Amex, *98431"));
    }

    #[test]
    fn matches_urls_like_bw() {
        let matches = |uri: &str, ty: Option<u8>, url: &str| {
            matches(&json!({ "uri": uri, "match": ty }), url)
        };
        let site = "https://a.bbc.co.uk/x";
        assert!(matches(site, None, "https://bbc.co.uk"));
        assert!(matches(site, None, "b.bbc.co.uk"));
        assert!(!matches(site, None, "https://itv.co.uk"));
        assert!(!matches("co.uk", None, "https://bbc.co.uk"));
        assert!(matches("http://127.0.0.1:1", None, "127.0.0.1:2"));
        assert!(!matches("google.com", None, "https://script.google.com"));

        assert!(matches(site, Some(1), "a.bbc.co.uk"));
        assert!(!matches(site, Some(1), "https://a.bbc.co.uk:8443"));
        assert!(matches("https://a", Some(2), "https://a/b"));
        assert!(!matches("https://a", Some(3), "https://a/"));
        assert!(matches("^HTTPS://a", Some(4), "https://a/"));
        assert!(!matches("https://a.com", Some(5), "https://a.com"));
    }

    // an item as printed by bw 2026.11.2
    #[test]
    fn shows_items_like_bw() {
        let mut item = login("min", "p");
        item["id"] = "e25f4ac8-c194-4d99-a305-6554f9e0dee1".into();
        item["creationDate"] = "2026-12-24T18:18:42.991456Z".into();
        item["revisionDate"] = "2026-12-24T18:18:42.991456Z".into();
        assert_eq!(
            show(&item).to_string(),
            concat!(
                r#"{"type":1,"favorite":false,"reprompt":0,"#,
                r#""id":"e25f4ac8-c194-4d99-a305-6554f9e0dee1","#,
                r#""collectionIds":[],"object":"item","name":"min","#,
                r#""notes":"line1\nline2","#,
                r#""fields":[{"type":1,"name":"pin","value":"1234"}],"#,
                r#""login":{"#,
                r#""uris":[{"uri":"https://www.github.com/login?x=1"}],"#,
                r#""fido2Credentials":[],"username":"Dean","password":"p","#,
                r#""passwordRevisionDate":null},"passwordHistory":[],"#,
                r#""creationDate":"2026-12-24T18:18:42.991Z","#,
                r#""revisionDate":"2026-12-24T18:18:42.991Z","#,
                r#""attachments":[]}"#
            )
        );
    }

    #[test]
    fn hides_what_the_user_may_not_see() {
        let mut item = login("shared", "secret");
        item["viewPassword"] = false.into();
        let shown = show(&item);
        assert!(!shown.to_string().contains("secret"));
        assert!(!shown.to_string().contains("1234"));

        // and editing what was shown keeps the real values
        let mut edited = merge(&shown, &item);
        keep_hidden(&mut edited, &item);
        assert_eq!(edited["login"]["password"], "secret");
        assert_eq!(edited["fields"][0]["value"], "1234");
    }

    #[test]
    fn an_edit_records_the_replaced_secrets() {
        let current = login("a", "old");
        let mut request = current.clone();
        request["login"]["password"] = "new".into();
        request["fields"][0]["value"] = "5678".into();
        let mut item = merge(&request, &current);
        for _ in 0..3 {
            add_history(&mut item, &current);
        }
        let old: Vec<&Value> = array(&item["passwordHistory"])
            .iter()
            .map(|h| &h["password"])
            .collect();
        assert_eq!(old, ["pin: 1234", "old"]);
        assert!(item["login"]["passwordRevisionDate"].is_string());

        // no type in the request: the login stays
        let kept = merge(&json!({ "name": "b" }), &current);
        assert_eq!(kept["login"]["password"], "old");
    }

    #[test]
    fn encryption_keeps_the_shape() {
        let key = random_keys().unwrap();
        let item = login("a", "pw");
        let encrypted = walk(&item["login"], &|s| {
            Ok(encrypt_bytes(s.as_bytes(), &key)?.into())
        })
        .unwrap();
        assert!(!encrypted.to_string().contains("Dean"));
        let back =
            walk(&encrypted, &|s| Ok(decrypt(s, &key)?.into())).unwrap();
        assert_eq!(back, item["login"]);

        let file = encrypt_file(b"content", &key).unwrap();
        assert_eq!(decrypt_file(&file, &key).unwrap(), b"content");
        assert!(decrypt_file(&file[..60], &key).is_err());
    }

    #[test]
    fn filters_find_what_any_of_them_finds() {
        let item = json!({ "folderId": "f", "collectionIds": [] });
        let filter = |folder, organization| Filter {
            folder,
            organization,
            ..Filter::default()
        };
        assert!(filter(None, None).matches_ids(&item));
        assert!(filter(Some("f"), None).matches_ids(&item));
        assert!(!filter(Some("null"), None).matches_ids(&item));
        assert!(filter(Some("null"), Some("null")).matches_ids(&item));
    }

    #[test]
    fn sorts_like_a_dictionary() {
        let mut names = [
            "zebra", "Łódź", "lody", "Żaba", "apple", "Apple", "", "mama",
        ];
        names.sort_by_cached_key(|name| sort_key(name));
        assert_eq!(
            names,
            [
                "", "apple", "Apple", "lody", "Łódź", "mama", "Żaba", "zebra"
            ]
        );
    }
}
