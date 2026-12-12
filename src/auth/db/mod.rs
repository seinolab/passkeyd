pub(in crate::auth) mod discoverable_challenges;
pub(in crate::auth) mod invites;
pub(crate) mod passkeys;
pub(crate) mod sessions;
mod users;

use std::{os::unix::fs::PermissionsExt, path::Path, time::Duration};

use rusqlite::{Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use super::{Error, Origin, Service};
use crate::config::Config;

pub fn open(path: &Path) -> Result<Connection, Error> {
    if !path.is_absolute() {
        return Err("registration DB path must be absolute".into());
    }
    let dir = std::fs::metadata(path.parent().ok_or("missing DB directory")?)?;
    if !dir.is_dir() || dir.permissions().mode() & 0o077 != 0 {
        return Err("registration DB directory must be private (mode 0700)".into());
    }
    let db = Connection::open(path)?;
    db.busy_timeout(Duration::from_secs(5))?;
    db.execute_batch(users::SCHEMA)?;
    db.execute_batch(invites::SCHEMA)?;
    db.execute_batch(discoverable_challenges::SCHEMA)?;
    db.execute_batch(passkeys::SCHEMA)?;
    Ok(db)
}

pub(super) fn open_existing(config: &Config) -> Result<Connection, Error> {
    if !config.auth_db.is_file() {
        return Err(format!(
            "authentication database not found: {}",
            config.auth_db.display()
        )
        .into());
    }
    prepare(
        &config.auth_db,
        config.target.service(),
        &config.name,
        &config.origin,
    )
}

pub fn prepare(
    path: &Path,
    service: Service,
    service_name: &str,
    origin: &Origin,
) -> Result<Connection, Error> {
    let mut db = open(path)?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS passkey_scope (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1), origin TEXT NOT NULL
    )",
    )?;
    let configured: Option<String> = tx
        .query_row(
            "SELECT origin FROM passkey_scope WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(configured) = configured {
        if configured.as_str() != origin.as_str() {
            return Err(format!("passkey database belongs to {configured}").into());
        }
    } else {
        tx.execute(
            "INSERT INTO passkey_scope VALUES (1, ?1)",
            [origin.as_str()],
        )?;
    }
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS passkey_service (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1), name TEXT NOT NULL
    )",
    )?;
    let configured_service: Option<String> = tx
        .query_row(
            "SELECT name FROM passkey_service WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let scope = format!("{}:{service_name}", service.mode());
    match configured_service.as_deref() {
        Some(stored) if stored == scope => {}
        Some(stored) if !stored.contains(':') && stored == service_name => {
            tx.execute(
                "UPDATE passkey_service SET name = ?1 WHERE singleton = 1",
                [&scope],
            )?;
        }
        Some(stored) => return Err(format!("passkey database belongs to {stored}").into()),
        None => {
            tx.execute("INSERT INTO passkey_service VALUES (1, ?1)", [&scope])?;
        }
    }
    passkeys::prepare(&tx)?;
    if service != Service::AuthOnly {
        sessions::prepare(&tx)?;
    }
    tx.commit()?;
    Ok(db)
}

#[cfg(test)]
pub fn issue(path: &Path, user: &str) -> Result<String, Error> {
    issue_for(
        path,
        user,
        Service::AuthOnly,
        "Test app",
        &Origin::parse(super::webauthn::ORIGIN)?,
        crate::config::REGISTER_TTL,
    )
}

pub fn issue_for(
    path: &Path,
    user: &str,
    service: Service,
    service_name: &str,
    origin: &Origin,
    register_ttl: u32,
) -> Result<String, Error> {
    if user.is_empty() || user.trim() != user || user.chars().any(char::is_control) {
        return Err("invalid username".into());
    }
    let mut db = prepare(path, service, service_name, origin)?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    invites::delete_expired(&tx)?;
    users::ensure(&tx, user)?;
    let token = invites::insert(&tx, user, register_ttl)?;
    tx.commit()?;
    Ok(token)
}

pub fn digest(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}
