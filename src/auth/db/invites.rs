use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;

use super::{digest, Error};

pub(super) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS invites (
        digest BLOB PRIMARY KEY,
        username TEXT NOT NULL,
        expires INTEGER NOT NULL,
        ceremony TEXT
    );";

pub struct Invite {
    pub user: String,
    pub user_id: String,
    pub ceremony: Option<String>,
}

pub fn find(db: &Connection, digest: &[u8]) -> Result<Option<Invite>, Error> {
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

pub(super) fn delete_expired(db: &Connection) -> rusqlite::Result<()> {
    db.execute("DELETE FROM invites WHERE expires <= unixepoch()", [])?;
    Ok(())
}

pub(super) fn insert(db: &Connection, user: &str, ttl: u32) -> rusqlite::Result<String> {
    let token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    db.execute(
        "INSERT INTO invites VALUES (?1, ?2, unixepoch() + ?3, NULL)",
        params![digest(&token), user, ttl],
    )?;
    Ok(token)
}

pub fn save_ceremony(db: &Connection, digest: &[u8], ceremony: &str) -> rusqlite::Result<()> {
    db.execute(
        "UPDATE invites SET ceremony = ?1 WHERE digest = ?2",
        params![ceremony, digest],
    )?;
    Ok(())
}

pub fn delete(db: &Connection, digest: &[u8]) -> rusqlite::Result<()> {
    db.execute("DELETE FROM invites WHERE digest = ?1", [digest])?;
    Ok(())
}
