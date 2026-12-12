use rusqlite::TransactionBehavior;

use super::{db, Error, Service};
use crate::config::Config;

pub fn list(config: &Config, user: Option<&str>) -> Result<(), Error> {
    let connection = db::open_existing(config)?;
    let keys = db::passkeys::list(&connection, user)?;
    if user.is_none() {
        print!("USERNAME\t");
    }
    println!("CREDENTIAL_ID\tREGISTERED_AT_UTC");
    for (username, id, registered_at) in keys {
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
    let mut connection = db::open_existing(config)?;
    let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let deleted = db::passkeys::delete(&tx, user, id)?;
    if deleted == 0 {
        return Err("no matching passkey for this user".into());
    }
    let sessions = if config.target.service() == Service::AuthOnly {
        0
    } else {
        db::sessions::delete_for_passkey(&tx, user, id)?
    };
    tx.commit()?;
    Ok(sessions)
}
