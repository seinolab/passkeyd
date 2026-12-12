use std::path::Path;

use axum::http::{header, HeaderMap, HeaderValue, StatusCode};

use crate::auth::{db, login::internal};

pub(super) const COOKIE: &str = "__Host-passkeyd_session";
type Result<T> = std::result::Result<T, StatusCode>;

pub(super) async fn create(
    db: &Path,
    user: &str,
    seconds: u32,
    credential_id: Vec<u8>,
) -> Result<String> {
    let path = db.to_owned();
    let user = user.to_owned();
    tokio::task::spawn_blocking(move || {
        let mut db = db::open(&path).map_err(internal)?;
        let tx = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(internal)?;
        if !db::passkeys::exists(&tx, &user, &credential_id).map_err(internal)? {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let token = db::sessions::insert(&tx, &user, seconds, &credential_id).map_err(internal)?;
        tx.commit().map_err(internal)?;
        Ok(token)
    })
    .await
    .map_err(internal)?
}

pub(super) async fn lookup(db: &Path, token: Option<String>) -> Result<Option<String>> {
    let Some(token) = token else { return Ok(None) };
    let path = db.to_owned();
    tokio::task::spawn_blocking(move || {
        let db = db::open(&path).map_err(internal)?;
        db::sessions::find(&db, &token).map_err(internal)
    })
    .await
    .map_err(internal)?
}

pub(super) async fn revoke(db: &Path, token: Option<String>) -> Result<()> {
    let Some(token) = token else { return Ok(()) };
    let path = db.to_owned();
    tokio::task::spawn_blocking(move || {
        let db = db::open(&path).map_err(internal)?;
        db::sessions::delete(&db, &token).map_err(internal)
    })
    .await
    .map_err(internal)?
}

pub(super) fn cookie(name: &str, token: &str, seconds: u32) -> HeaderValue {
    let age = if token.is_empty() { 0 } else { seconds };
    format!("{name}={token}; Max-Age={age}; Path=/; Secure; HttpOnly; SameSite=Strict")
        .parse()
        .expect("session token is ASCII")
}

pub(super) fn extract(headers: &mut HeaderMap, cookie_name: &str) -> Option<String> {
    let mut tokens = Vec::new();
    let mut kept = Vec::new();
    for value in headers.get_all(header::COOKIE) {
        for cookie in value.to_str().ok()?.split(';').map(str::trim) {
            let Some((name, value)) = cookie.split_once('=') else {
                continue;
            };
            if name == cookie_name {
                tokens.push(value);
            } else if !crate::auth::login_session::is_challenge_cookie(name) {
                kept.push(cookie);
            }
        }
    }
    let token = match tokens.as_slice() {
        [token] if token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit()) => {
            Some(token.to_string())
        }
        _ => None,
    };
    let kept = kept.join("; ");
    headers.remove(header::COOKIE);
    if !kept.is_empty() {
        headers.insert(header::COOKIE, kept.parse().ok()?);
    }
    token
}
