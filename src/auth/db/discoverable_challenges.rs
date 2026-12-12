use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;
use webauthn_rs::prelude::DiscoverableAuthentication;

use super::digest;
use crate::auth::{Error, LOGIN_CHALLENGE_TTL_SECONDS};

pub(super) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS discoverable_challenges (
        id TEXT PRIMARY KEY,
        project TEXT NOT NULL,
        query TEXT NOT NULL,
        browser BLOB NOT NULL,
        expires INTEGER NOT NULL,
        ceremony TEXT NOT NULL
    );";

pub fn save(
    db: &Connection,
    project: &str,
    query: &str,
    browser: Uuid,
    ceremony: &DiscoverableAuthentication,
) -> Result<Uuid, Error> {
    let id = Uuid::new_v4();
    db.execute(
        "DELETE FROM discoverable_challenges WHERE expires <= unixepoch()",
        [],
    )?;
    db.execute(
        "INSERT INTO discoverable_challenges VALUES (?1, ?2, ?3, ?4, unixepoch() + ?5, ?6)",
        params![
            id.to_string(),
            project,
            query,
            digest(&browser.to_string()),
            LOGIN_CHALLENGE_TTL_SECONDS,
            serde_json::to_string(ceremony)?
        ],
    )?;
    Ok(id)
}

pub fn consume(
    db: &Connection,
    id: Uuid,
    browser: Uuid,
    project: &str,
    query: &str,
) -> Result<Option<DiscoverableAuthentication>, Error> {
    let challenge = db
        .query_row(
            "DELETE FROM discoverable_challenges
         WHERE id = ?1 AND project = ?2 AND query = ?3 AND browser = ?4 AND expires > unixepoch()
         RETURNING ceremony",
            params![id.to_string(), project, query, digest(&browser.to_string())],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    challenge
        .map(|state| Ok(serde_json::from_str(&state)?))
        .transpose()
}
