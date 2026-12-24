// What the owners and admins of an organization do: its collections and the
// members that wait to be confirmed.

use anyhow::Context as _;
use serde_json::{json, Value};

use super::args::Line;
use super::fail;
use super::store::text;
use super::vault::{array, is_guid, Vault};

fn require_guid(id: &str) -> anyhow::Result<()> {
    if is_guid(id) {
        return Ok(());
    }
    Err(fail(&format!("`{id}` is not a GUID.")))
}

fn organization<'a>(
    line: &'a Line,
    missing: &str,
) -> anyhow::Result<&'a str> {
    line.value("organizationid")
        .filter(|id| !id.is_empty())
        .ok_or_else(|| fail(missing))
}

pub fn get_collection(
    line: &Line,
    vault: &mut Vault,
    id: &str,
) -> anyhow::Result<Value> {
    let org = organization(line, "`organizationid` option is required.")?;
    require_guid(id)?;
    require_guid(org)?;
    // before the request, as an unknown organization has no key
    vault.owner_key(&json!({ "organizationId": org }))?;
    let path = format!("/organizations/{org}/collections/{id}/details");
    let mut found = vault.store.request("GET", &path, None)?;
    found["name"] = vault.decrypt_name(&found)?.into();
    let external_id = Some(found["externalId"].clone());
    Ok(show(&found, &found, external_id))
}

// changes the collection with the id, or makes one
pub fn save_collection(
    line: &Line,
    vault: &mut Vault,
    id: Option<&str>,
    request: &Value,
) -> anyhow::Result<Value> {
    if let Some(id) = id {
        require_guid(id)?;
    }
    let is_set = |id: &&str| !id.trim().is_empty();
    let option = line.value("organizationid").filter(is_set);
    let requested = request["organizationId"].as_str().filter(is_set);
    let org = option.or(requested).ok_or_else(|| {
        fail(
            "An organization id is required, either via the \
             `--organizationid` option (or `organizationId` query parameter \
             when using `bw serve`), or the request's `organizationId` \
             property.",
        )
    })?;
    require_guid(org)?;
    if requested.is_some_and(|requested| requested != org) {
        return Err(fail(
            "The `--organizationid` option (or `organizationId` query \
             parameter) does not match the request's `organizationId` \
             property.",
        ));
    }
    let name = request["name"]
        .as_str()
        .filter(is_set)
        .ok_or_else(|| fail("Collection name is required."))?;

    let users = if id.is_none() && request["users"].is_null() {
        // someone must be able to manage the new collection
        let member = vault.organization(org)?["organizationUserId"].clone();
        json!([{
            "id": member,
            "readOnly": false,
            "hidePasswords": false,
            "manage": true,
        }])
    } else {
        access(&request["users"])
    };
    let mut body = json!({
        "name": vault.encrypt_for(&json!({ "organizationId": org }), name)?,
        "groups": access(&request["groups"]),
        "users": users,
    });
    if !request["externalId"].is_null() {
        body["externalId"] = request["externalId"].clone();
    }
    let path = format!("/organizations/{org}/collections");
    let saved = match id {
        None => vault.store.request("POST", &path, Some(&body)),
        Some(id) => {
            let path = format!("{path}/{id}");
            vault.store.request("PUT", &path, Some(&body))
        }
    }?;
    let shown = json!({
        "id": saved["id"],
        "organizationId": org,
        "name": name,
    });
    Ok(show(&shown, &saved, request.get("externalId").cloned()))
}

pub fn delete_collection(
    line: &Line,
    vault: &mut Vault,
    id: &str,
) -> anyhow::Result<()> {
    let org = organization(line, "`organizationid` options is required.")?;
    require_guid(id)?;
    require_guid(org)?;
    let path = format!("/organizations/{org}/collections/{id}");
    vault.store.request("DELETE", &path, None).map(|_| ())
}

fn show(
    collection: &Value,
    saved: &Value,
    external_id: Option<Value>,
) -> Value {
    let mut shown = json!({
        "object": "org-collection",
        "id": collection["id"],
        "organizationId": collection["organizationId"],
        "name": collection["name"],
    });
    if let Some(external_id) = external_id {
        shown["externalId"] = external_id;
    }
    shown["groups"] = access(&saved["groups"]);
    shown["users"] = access(&saved["users"]);
    shown
}

fn access(list: &Value) -> Value {
    array(list)
        .iter()
        .map(|who| {
            json!({
                "id": who["id"],
                "readOnly": who["readOnly"],
                "hidePasswords": who["hidePasswords"] == true,
                "manage": who["manage"],
            })
        })
        .collect()
}

// Gives the member the key of the organization, encrypted with the member's
// public key.
pub fn confirm_member(
    line: &Line,
    vault: &mut Vault,
    id: &str,
) -> anyhow::Result<()> {
    use pkcs8::DecodePublicKey as _;

    let org =
        organization(line, "--organizationid <organizationid> required.")?;
    require_guid(id)?;
    require_guid(org)?;
    let owner = json!({ "organizationId": org });
    let org_key = vault.owner_key(&owner)?.clone();
    let path = format!("/organizations/{org}/users/{id}");
    let member = vault.store.request("GET", &path, None)?;
    match member["status"].as_i64() {
        Some(1) => {}
        Some(0) => {
            return Err(fail(
                "Error: User must accept the invitation before they can be \
                 confirmed.",
            ))
        }
        Some(2) => return Err(fail("Error: User is already confirmed.")),
        Some(-1) => {
            return Err(fail(
                "Error: User is revoked and cannot be confirmed.",
            ))
        }
        _ => {
            return Err(fail(
                "Error: User is not in a valid state to be confirmed.",
            ))
        }
    }
    let user = text(&member, "userId")?;
    let public_key = vault.store.request(
        "GET",
        &format!("/users/{user}/public-key"),
        None,
    )?;
    let public_key = rbw::base64::decode(text(&public_key, "publicKey")?)?;
    let encrypted = rsa::RsaPublicKey::from_public_key_der(&public_key)
        .context("the member has no valid public key")?
        .encrypt(
            &mut rsa::rand_core::OsRng,
            rsa::Oaep::new::<sha1::Sha1>(),
            org_key.as_bytes(),
        )?;
    let body = json!({
        "key": format!("4.{}", rbw::base64::encode(encrypted)),
        "defaultUserCollectionName": vault.encrypt_for(&owner, "My items")?,
    });
    vault
        .store
        .request("POST", &format!("{path}/confirm"), Some(&body))
        .map(|_| ())
}
