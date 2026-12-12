use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;

pub(super) fn prepare(tx: &Connection) -> rusqlite::Result<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS sessions (
            digest BLOB PRIMARY KEY, username TEXT NOT NULL, expires INTEGER NOT NULL,
            credential_id BLOB
        )",
    )?;
    let has_credential_id: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('sessions') WHERE name = 'credential_id')",
        [],
        |row| row.get(0),
    )?;
    if !has_credential_id {
        tx.execute("ALTER TABLE sessions ADD COLUMN credential_id BLOB", [])?;
    }
    Ok(())
}

pub fn delete_for_passkey(db: &Connection, user: &str, id: &str) -> rusqlite::Result<usize> {
    db.execute(
        "DELETE FROM sessions
             WHERE username = ?1 AND (credential_id = unhex(?2) OR credential_id IS NULL)",
        params![user, id],
    )
}

pub fn insert(
    db: &Connection,
    user: &str,
    seconds: u32,
    credential_id: &[u8],
) -> rusqlite::Result<String> {
    db.execute("DELETE FROM sessions WHERE expires <= unixepoch()", [])?;
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    db.execute(
        "INSERT INTO sessions (digest, username, expires, credential_id)
             VALUES (?1, ?2, unixepoch() + ?3, ?4)",
        params![super::digest(&token), user, seconds, credential_id],
    )?;
    Ok(token)
}

pub fn find(db: &Connection, token: &str) -> rusqlite::Result<Option<String>> {
    db.query_row(
        "SELECT username FROM sessions WHERE digest = ?1 AND expires > unixepoch()",
        [super::digest(token)],
        |row| row.get(0),
    )
    .optional()
}

pub fn delete(db: &Connection, token: &str) -> rusqlite::Result<()> {
    db.execute(
        "DELETE FROM sessions WHERE digest = ?1",
        [super::digest(token)],
    )?;
    Ok(())
}
