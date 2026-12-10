use std::{os::unix::fs::PermissionsExt, path::Path, time::Duration};

use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use uuid::Uuid;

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
    db.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            user_id TEXT NOT NULL UNIQUE
        );
        CREATE TABLE IF NOT EXISTS invites (
            digest BLOB PRIMARY KEY,
            username TEXT NOT NULL,
            expires INTEGER NOT NULL,
            ceremony TEXT
        );
        CREATE TABLE IF NOT EXISTS discoverable_challenges (
            id TEXT PRIMARY KEY,
            project TEXT NOT NULL,
            query TEXT NOT NULL,
            browser BLOB NOT NULL,
            expires INTEGER NOT NULL,
            ceremony TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS passkeys (
            credential_id BLOB PRIMARY KEY,
            username TEXT NOT NULL,
            passkey TEXT NOT NULL,
            registered_at INTEGER
        );
    ",
    )?;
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
    let has_registered_at: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('passkeys') WHERE name = 'registered_at')",
        [],
        |row| row.get(0),
    )?;
    if !has_registered_at {
        tx.execute("ALTER TABLE passkeys ADD COLUMN registered_at INTEGER", [])?;
    }
    if service != Service::AuthOnly {
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS sessions (
            digest BLOB PRIMARY KEY, username TEXT NOT NULL, expires INTEGER NOT NULL,
            credential_id BLOB
        )",
        )?;
        let has_credential_id: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('sessions') WHERE name = 'credential_id')",
            [], |row| row.get(0),
        )?;
        if !has_credential_id {
            tx.execute("ALTER TABLE sessions ADD COLUMN credential_id BLOB", [])?;
        }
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
    tx.execute("DELETE FROM invites WHERE expires <= unixepoch()", [])?;
    tx.execute(
        "INSERT OR IGNORE INTO users VALUES (?1, ?2)",
        params![user, Uuid::new_v4().to_string()],
    )?;
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    tx.execute(
        "INSERT INTO invites VALUES (?1, ?2, unixepoch() + ?3, NULL)",
        params![digest(&token), user, register_ttl],
    )?;
    tx.commit()?;
    Ok(token)
}

pub fn digest(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

pub struct Invite {
    pub user: String,
    pub user_id: String,
    pub ceremony: Option<String>,
}

pub fn invite(db: &Connection, digest: &[u8]) -> Result<Option<Invite>, Error> {
    Ok(db
        .query_row(
            "SELECT i.username, u.user_id, i.ceremony FROM invites i
         JOIN users u USING (username) WHERE i.digest = ?1 AND i.expires > unixepoch()",
            [digest],
            |row| {
                Ok(Invite {
                    user: row.get(0)?,
                    user_id: row.get(1)?,
                    ceremony: row.get(2)?,
                })
            },
        )
        .optional()?)
}
