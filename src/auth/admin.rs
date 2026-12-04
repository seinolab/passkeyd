use rusqlite::{params, Connection, TransactionBehavior};

use super::{db, Error, Service};
use crate::config::Config;

fn open(config: &Config) -> Result<Connection, Error> {
    if !config.auth_db.is_file() {
        return Err(format!(
            "authentication database not found: {}",
            config.auth_db.display()
        )
        .into());
    }
    db::prepare(
        &config.auth_db,
        config.target.service(),
        &config.name,
        &config.origin,
    )
}

pub fn list(config: &Config, user: Option<&str>) -> Result<(), Error> {
    let connection = open(config)?;
    let mut stmt = connection.prepare(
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
    if user.is_none() {
        print!("USERNAME\t");
    }
    println!("CREDENTIAL_ID\tREGISTERED_AT_UTC");
    for key in keys {
        let (username, id, registered_at) = key?;
        if user.is_none() {
            print!("{username}\t");
        }
        println!("{id}\t{}", registered_at.as_deref().unwrap_or("-"));
    }
    Ok(())
}

pub fn revoke_passkey(config: &Config, user: &str, id: &str) -> Result<usize, Error> {
    if id.is_empty() || id.len() % 2 != 0 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("use a hexadecimal credential ID from list".into());
    }
    let mut connection = open(config)?;
    let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let deleted = tx.execute(
        "DELETE FROM passkeys WHERE username = ?1 AND credential_id = unhex(?2)",
        params![user, id],
    )?;
    if deleted == 0 {
        return Err("no matching passkey for this user".into());
    }
    let sessions = if config.target.service() == Service::AuthOnly {
        0
    } else {
        tx.execute(
            "DELETE FROM sessions
             WHERE username = ?1 AND (credential_id = unhex(?2) OR credential_id IS NULL)",
            params![user, id],
        )?
    };
    tx.commit()?;
    Ok(sessions)
}
