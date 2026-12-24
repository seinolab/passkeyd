mod auth;
mod auth_only;
mod config;
mod http_socket;
mod with_session;

use std::{path::Path, time::Duration};

type Error = Box<dyn std::error::Error + Send + Sync>;

#[tokio::main]
async fn main() -> Result<(), Error> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [command, path, user] if command == "issue" => {
            let config = config::Config::load(Path::new(path))?;
            let user = user.to_str().ok_or("username must be UTF-8")?;
            println!("{}", auth::issue(&config, user)?);
        }
        [command, path] if command == "list" => {
            let config = config::Config::load(Path::new(path))?;
            auth::admin::list(&config, None)?;
        }
        [command, path, user] if command == "list" => {
            let config = config::Config::load(Path::new(path))?;
            let user = user.to_str().ok_or("username must be UTF-8")?;
            auth::admin::list(&config, Some(user))?;
        }
        [command, path, user, id] if command == "revoke" => {
            let config = config::Config::load(Path::new(path))?;
            let user = user.to_str().ok_or("username must be UTF-8")?;
            let id = id.to_str().ok_or("credential ID must be hexadecimal")?;
            let sessions = auth::admin::revoke_passkey(&config, user, id)?;
            println!("Passkey revoked. Sessions ended: {sessions}");
        }
        [flag, path] if flag == "--socket-activation" => {
            let config = config::Config::load(Path::new(path))?;
            let idle_timeout = Duration::from_secs(u64::from(config.idle_timeout));
            let (socket, app) = auth::configured_routes(config)?;
            let listener = http_socket::from_stdin(&socket)?;
            http_socket::serve_activated(listener, app, idle_timeout).await?;
        }
        [path] if !["issue", "list", "revoke"].iter().any(|command| path == *command) => {
            let config = config::Config::load(Path::new(path))?;
            let (socket, app) = auth::configured_routes(config)?;
            let listener = http_socket::bind(&socket)?;
            let result = axum::serve(listener, app).await;
            std::fs::remove_file(socket)?;
            result?;
        }
        _ => return Err("Usage: passkeyd [--socket-activation] CONFIG | passkeyd issue CONFIG USER | passkeyd list CONFIG [USER] | passkeyd revoke CONFIG USER CREDENTIAL_ID".into()),
    }
    Ok(())
}
