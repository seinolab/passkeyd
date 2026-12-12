use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;
use webauthn_rs::prelude::Passkey;

use super::Error;

pub(super) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS passkeys (
        credential_id BLOB PRIMARY KEY,
        username TEXT NOT NULL,
        passkey TEXT NOT NULL,
        registered_at INTEGER
    );";

pub fn update(db: &Connection, username: &str, key: &Passkey) -> Result<(), Error> {
    db.execute(
        "UPDATE passkeys SET passkey = ?1 WHERE username = ?2 AND credential_id = ?3",
        params![
            serde_json::to_string(key)?,
            username,
            key.cred_id().as_slice()
        ],
    )?;
    Ok(())
}

pub fn find_key(
    db: &Connection,
    user_id: Uuid,
    credential_id: &[u8],
) -> Result<Option<(String, Passkey)>, Error> {
    let row = db
        .query_row(
            "SELECT p.username, p.passkey FROM passkeys p
         JOIN users u ON p.username = u.username
         WHERE u.user_id = ?1 AND p.credential_id = ?2",
            params![user_id.to_string(), credential_id],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()?;
    row.map(|(user, key)| Ok((user, serde_json::from_str(&key)?)))
        .transpose()
}

pub(super) fn prepare(tx: &Connection) -> rusqlite::Result<()> {
    let has_registered_at: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('passkeys') WHERE name = 'registered_at')",
        [],
        |row| row.get(0),
    )?;
    if !has_registered_at {
        tx.execute("ALTER TABLE passkeys ADD COLUMN registered_at INTEGER", [])?;
    }
    Ok(())
}

pub fn insert(db: &Connection, user: &str, passkey: &Passkey) -> Result<(), Error> {
    db.execute(
        "INSERT INTO passkeys (credential_id, username, passkey, registered_at) VALUES (?1, ?2, ?3, unixepoch())",
        params![
            passkey.cred_id().as_slice(),
            user,
            serde_json::to_string(passkey)?
        ],
    )?;
    Ok(())
}

pub fn list(
    db: &Connection,
    user: Option<&str>,
) -> rusqlite::Result<Vec<(String, String, Option<String>)>> {
    let mut stmt = db.prepare(
        "SELECT username, hex(credential_id), strftime('%Y-%m-%dT%H:%M:%SZ', registered_at, 'unixepoch')
         FROM passkeys WHERE ?1 IS NULL OR username = ?1
         ORDER BY username, registered_at DESC, credential_id",
    )?;
    let keys = stmt.query_map([user], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
        ))
    })?;
    keys.collect()
}

pub fn delete(db: &Connection, user: &str, id: &str) -> rusqlite::Result<usize> {
    db.execute(
        "DELETE FROM passkeys WHERE username = ?1 AND credential_id = unhex(?2)",
        params![user, id],
    )
}

pub fn exists(db: &Connection, user: &str, credential_id: &[u8]) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM passkeys WHERE username = ?1 AND credential_id = ?2)",
        params![user, credential_id],
        |row| row.get(0),
    )
}
