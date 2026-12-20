//! Output is assembled in erasable memory; credentials never enter a JSON Value.
use crate::github_api::{App, CreatedApp, Installation};
use serde_json::{Value, json};
use std::io::Write;
use zeroize::Zeroizing;

pub fn install_url(slug: &str) -> String {
    format!("https://github.com/apps/{slug}/installations/new")
}
pub fn write_json(out: &mut impl Write, value: &Value) -> std::io::Result<()> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    out.write_all(&bytes)?;
    out.flush()
}
pub fn created_bytes(org: &str, created: &CreatedApp, pkcs8: &str) -> Zeroizing<Vec<u8>> {
    let app = &created.app;
    let public = json!({"version":1,"organization":org,"app":{
        "id":app.id,"slug":app.slug,"name":created.name,"nodeId":created.node_id,
        "clientId":app.client_id,"htmlUrl":created.html_url,"ownerId":app.owner_id,
        "ownerLogin":app.owner_login,"permissions":created.permissions,"events":created.events,
        "createdAt":created.created_at},"installUrl":install_url(&app.slug)});
    let mut bytes = Zeroizing::new(serde_json::to_vec(&public).expect("JSON value"));
    bytes.pop();
    bytes.extend_from_slice(b",\"credentials\":{");
    for (index, (name, value)) in [
        ("clientSecret", Some(created.client_secret.as_str())),
        (
            "webhookSecret",
            created.webhook_secret.as_ref().map(|v| v.as_str()),
        ),
        ("privateKeyPem", Some(created.private_key_pem.as_str())),
        ("privateKeyPkcs8Pem", Some(pkcs8)),
    ]
    .into_iter()
    .enumerate()
    {
        if index != 0 {
            bytes.push(b',');
        }
        serde_json::to_writer(&mut *bytes, name).expect("memory writer");
        bytes.push(b':');
        serde_json::to_writer(&mut *bytes, &value).expect("memory writer");
    }
    bytes.extend_from_slice(b"}}\n");
    bytes
}
pub fn status_value(org: &str, app: &App, installation: Option<&Installation>) -> Value {
    json!({"version":1,"organization":org,"app":{"id":app.id,"slug":app.slug,
        "clientId":app.client_id,"ownerLogin":app.owner_login},
        "installation":installation.map(|i| json!({"id":i.id,"accountId":i.account_id,
            "accountLogin":i.account_login,"repositorySelection":i.repository_selection,
            "permissions":i.permissions,"events":i.events,"suspendedAt":i.suspended_at,
            "createdAt":i.created_at,"updatedAt":i.updated_at}))})
}
