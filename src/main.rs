mod auth;
mod auth_only;
mod config;
mod http_socket;
mod with_session;

use std::path::Path;

type Error = Box<dyn std::error::Error + Send + Sync>;

#[tokio::main]
async fn main() -> Result<(), Error> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [command, path, user] if command == "issue-registration" => {
            let config = config::Config::load(Path::new(path))?;
            let user = user.to_str().ok_or("username must be UTF-8")?;
            println!("{}", auth::issue(&config, user)?);
        }
        [path] if path != "issue-registration" => {
            let config = config::Config::load(Path::new(path))?;
            let (socket, app) = auth::configured_routes(config)?;
            let listener = http_socket::bind(&socket)?;
            let result = axum::serve(listener, app).await;
            std::fs::remove_file(socket)?;
            result?;
        }
        _ => return Err("Usage: passkeyd CONFIG | passkeyd issue-registration CONFIG USER".into()),
    }
    Ok(())
}
