use webauthn_rs::prelude::{Webauthn, WebauthnBuilder};

use super::{Error, Origin};

#[cfg(test)]
pub const ORIGIN: &str = "https://testapp.example.com";

#[cfg(test)]
pub fn auth_only() -> Result<Webauthn, Error> {
    for_origin("Test app", &Origin::parse(ORIGIN)?)
}

pub fn for_origin(name: &str, origin: &Origin) -> Result<Webauthn, Error> {
    Ok(WebauthnBuilder::new(origin.host(), origin.url())?
        .rp_name(name)
        .build()?)
}

use axum::http::StatusCode;
use rusqlite::TransactionBehavior;
use uuid::Uuid;
use webauthn_rs::prelude::{DiscoverableKey, PublicKeyCredential};

use super::{
    db,
    login::{denied, internal},
    login_store, Auth,
};

pub(super) fn authenticate(
    state: &Auth,
    id: Uuid,
    browser: Uuid,
    project: &str,
    query: &str,
    credential: &PublicKeyCredential,
) -> Result<String, StatusCode> {
    let mut conn = db::open(&state.db).map_err(internal)?;
    let ceremony = login_store::consume(&conn, id, browser, project, query)
        .map_err(internal)?
        .ok_or_else(|| denied("challenge expired, already used, or does not match request"))?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(internal)?;
    let (user_id, credential_id) = state
        .webauthn
        .identify_discoverable_authentication(credential)
        .map_err(|_| denied("missing or invalid WebAuthn user handle"))?;
    let (user, mut key) = login_store::find_key(&tx, user_id, credential_id)
        .map_err(internal)?
        .ok_or_else(|| denied("passkey not registered in this instance"))?;
    let result = state
        .webauthn
        .finish_discoverable_authentication(credential, ceremony, &[DiscoverableKey::from(&key)])
        .map_err(|_| denied("WebAuthn assertion verification failed"))?;
    if key.update_credential(&result) == Some(true) {
        login_store::update(&tx, &user, &key).map_err(internal)?;
    }
    tx.commit().map_err(internal)?;
    Ok(user)
}
