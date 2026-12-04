use std::sync::Arc;

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Html,
    Json,
};
use rusqlite::{params, TransactionBehavior};
use uuid::Uuid;
use webauthn_rs::prelude::*;
use webauthn_rs_proto::ResidentKeyRequirement;

use super::{db, Auth, Error};

pub async fn page(State(state): State<Arc<Auth>>) -> (HeaderMap, Html<String>) {
    let mut headers = HeaderMap::new();
    headers.insert("cache-control", "no-store".parse().unwrap());
    headers.insert("referrer-policy", "no-referrer".parse().unwrap());
    headers.insert(
        "content-security-policy",
        "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
            .parse()
            .unwrap(),
    );
    (headers, Html(state.pages.register.clone()))
}

type ApiError = (StatusCode, &'static str);
type ApiResult<T> = Result<T, ApiError>;
const FORBIDDEN: ApiError = (
    StatusCode::FORBIDDEN,
    "invalid or expired registration token",
);

fn internal(error: impl std::fmt::Display) -> ApiError {
    eprintln!("Passkey registration: {error}");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "registration unavailable",
    )
}

fn token(headers: &HeaderMap) -> ApiResult<Vec<u8>> {
    let mut values = headers.get_all("x-registration-token").iter();
    let token = values
        .next()
        .and_then(|value| value.to_str().ok())
        .ok_or(FORBIDDEN)?;
    if values.next().is_some()
        || token.len() != 64
        || !token.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(FORBIDDEN);
    }
    Ok(db::digest(token))
}

pub async fn start(
    State(state): State<Arc<Auth>>,
    headers: HeaderMap,
) -> ApiResult<Json<CreationChallengeResponse>> {
    let digest = token(&headers)?;
    tokio::task::spawn_blocking(move || {
        let mut conn = db::open(&state.db).map_err(internal)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(internal)?;
        let invite = db::invite(&tx, &digest)
            .map_err(internal)?
            .ok_or(FORBIDDEN)?;
        let id = Uuid::parse_str(&invite.user_id).map_err(internal)?;
        // A new invite can replace a non-discoverable credential on the same device.
        let (mut options, ceremony) = state
            .webauthn
            .start_passkey_registration(id, &invite.user, &invite.user, None)
            .map_err(internal)?;
        let selection = options
            .public_key
            .authenticator_selection
            .as_mut()
            .ok_or_else(|| internal("missing authenticator selection"))?;
        selection.resident_key = Some(ResidentKeyRequirement::Required);
        selection.require_resident_key = true;
        let encoded = serde_json::to_string(&ceremony).map_err(internal)?;
        tx.execute(
            "UPDATE invites SET ceremony = ?1 WHERE digest = ?2",
            params![encoded, digest],
        )
        .map_err(internal)?;
        tx.commit().map_err(internal)?;
        Ok(Json(options))
    })
    .await
    .map_err(internal)?
}

pub async fn finish(
    State(state): State<Arc<Auth>>,
    headers: HeaderMap,
    Json(credential): Json<RegisterPublicKeyCredential>,
) -> ApiResult<StatusCode> {
    let digest = token(&headers)?;
    tokio::task::spawn_blocking(move || {
        let mut conn = db::open(&state.db).map_err(internal)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(internal)?;
        let invite = db::invite(&tx, &digest)
            .map_err(internal)?
            .ok_or(FORBIDDEN)?;
        let encoded = invite
            .ceremony
            .ok_or((StatusCode::CONFLICT, "registration has not started"))?;
        let ceremony: PasskeyRegistration = serde_json::from_str(&encoded).map_err(internal)?;
        let passkey = state
            .webauthn
            .finish_passkey_registration(&credential, &ceremony)
            .map_err(|_| (StatusCode::BAD_REQUEST, "passkey verification failed"))?;
        save(&tx, &invite.user, &passkey, &digest).map_err(internal)?;
        tx.commit().map_err(internal)?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
    .map_err(internal)?
}

fn save(
    tx: &rusqlite::Transaction<'_>,
    user: &str,
    passkey: &Passkey,
    digest: &[u8],
) -> Result<(), Error> {
    tx.execute(
        "INSERT INTO passkeys (credential_id, username, passkey, registered_at) VALUES (?1, ?2, ?3, unixepoch())",
        params![
            passkey.cred_id().as_slice(),
            user,
            serde_json::to_string(passkey)?
        ],
    )?;
    tx.execute("DELETE FROM invites WHERE digest = ?1", [digest])?;
    Ok(())
}
