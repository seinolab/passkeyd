use std::path::Path;

use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use rusqlite::{params, OptionalExtension};
use uuid::Uuid;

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
        let enrolled: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM passkeys WHERE username = ?1 AND credential_id = ?2)",
                params![user, credential_id],
                |row| row.get(0),
            )
            .map_err(internal)?;
        if !enrolled {
            return Err(StatusCode::UNAUTHORIZED);
        }
        tx.execute("DELETE FROM sessions WHERE expires <= unixepoch()", [])
            .map_err(internal)?;
        let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        tx.execute(
            "INSERT INTO sessions (digest, username, expires, credential_id)
             VALUES (?1, ?2, unixepoch() + ?3, ?4)",
            params![db::digest(&token), user, seconds, credential_id],
        )
        .map_err(internal)?;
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
        db.query_row(
            "SELECT username FROM sessions WHERE digest = ?1 AND expires > unixepoch()",
            [db::digest(&token)],
            |row| row.get(0),
        )
        .optional()
        .map_err(internal)
    })
    .await
    .map_err(internal)?
}

pub(super) async fn revoke(db: &Path, token: Option<String>) -> Result<()> {
    let Some(token) = token else { return Ok(()) };
    let path = db.to_owned();
    tokio::task::spawn_blocking(move || {
        db::open(&path)
            .map_err(internal)?
            .execute(
                "DELETE FROM sessions WHERE digest = ?1",
                [db::digest(&token)],
            )
            .map_err(internal)?;
        Ok(())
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
