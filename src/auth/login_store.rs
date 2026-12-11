use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;
use webauthn_rs::prelude::{DiscoverableAuthentication, Passkey};

use super::Error;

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
            super::db::digest(&browser.to_string()),
            super::LOGIN_CHALLENGE_TTL_SECONDS,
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
            params![
                id.to_string(),
                project,
                query,
                super::db::digest(&browser.to_string())
            ],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    challenge
        .map(|state| Ok(serde_json::from_str(&state)?))
        .transpose()
}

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
