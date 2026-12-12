use rusqlite::{params, Connection};
use uuid::Uuid;

pub(super) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY,
        user_id TEXT NOT NULL UNIQUE
    );";

pub(super) fn ensure(db: &Connection, user: &str) -> rusqlite::Result<()> {
    db.execute(
        "INSERT OR IGNORE INTO users VALUES (?1, ?2)",
        params![user, Uuid::new_v4().to_string()],
    )?;
    Ok(())
}
