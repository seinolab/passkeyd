use std::{
    fs,
    path::{Path, PathBuf},
};

use serde::Deserialize;

use crate::{
    auth::{Origin, Target},
    auth_only::SocketTemplate,
    with_session::Upstream,
    Error,
};

pub struct Config {
    pub name: String,
    pub auth_sock: PathBuf,
    pub auth_db: PathBuf,
    pub target: Target,
    pub htdocs: PathBuf,
    pub origin: Origin,
    pub register_ttl: u32,
    pub session_ttl: u32,
    pub idle_timeout: u32,
}

pub const REGISTER_TTL: u32 = 600;
pub const SESSION_TTL: u32 = 28_800;
pub const IDLE_TIMEOUT: u32 = 300;

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Mode {
    AuthOnly,
    WithSession,
    StaticFiles,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    name: String,
    #[serde(rename = "type")]
    mode: Mode,
    auth_sock: PathBuf,
    auth_db: PathBuf,
    app_sock: Option<String>,
    app_root: Option<PathBuf>,
    htdocs: PathBuf,
    origin: String,
    #[serde(default = "register_ttl")]
    register_ttl: u32,
    #[serde(default = "session_ttl")]
    session_ttl: u32,
    #[serde(default = "idle_timeout")]
    idle_timeout: u32,
}

const fn register_ttl() -> u32 {
    REGISTER_TTL
}

const fn session_ttl() -> u32 {
    SESSION_TTL
}

const fn idle_timeout() -> u32 {
    IDLE_TIMEOUT
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, Error> {
        Self::parse(&fs::read_to_string(path)?)
            .map_err(|error| format!("config {}: {error}", path.display()).into())
    }

    fn parse(text: &str) -> Result<Self, Error> {
        let file: File = toml::from_str(text)?;
        if file.name.trim().is_empty()
            || file.name.trim() != file.name
            || file.name.chars().any(char::is_control)
        {
            return Err(
                "name must be nonempty and free of leading, trailing, or control characters".into(),
            );
        }
        for (name, path) in [
            ("auth_sock", &file.auth_sock),
            ("auth_db", &file.auth_db),
            ("htdocs", &file.htdocs),
        ] {
            if !path.is_absolute() {
                return Err(format!("{name} must be an absolute path").into());
            }
        }
        if file.auth_sock == file.auth_db {
            return Err("auth_sock and auth_db must use different paths".into());
        }
        if file.register_ttl == 0 || file.session_ttl == 0 {
            return Err("register_ttl and session_ttl must be positive seconds".into());
        }
        if file.idle_timeout == 0 {
            return Err("idle_timeout must be positive seconds".into());
        }
        let target = match file.mode {
            Mode::AuthOnly => {
                reject_app_root(&file)?;
                let socket = file
                    .app_sock
                    .as_deref()
                    .ok_or("auth-only requires app_sock")?;
                Target::AuthOnly(SocketTemplate::parse(socket)?)
            }
            Mode::WithSession => {
                reject_app_root(&file)?;
                let socket = file
                    .app_sock
                    .as_deref()
                    .ok_or("with-session requires app_sock")?;
                if socket.contains(['{', '}']) {
                    return Err("with-session app_sock must be a fixed Unix socket path".into());
                }
                let path = PathBuf::from(socket);
                if path == file.auth_sock || path == file.auth_db {
                    return Err("app_sock must differ from auth_sock and auth_db".into());
                }
                Target::WithSession(Upstream::new(path)?)
            }
            Mode::StaticFiles => {
                if file.app_sock.is_some() {
                    return Err("static-files uses app_root instead of app_sock".into());
                }
                let root = file
                    .app_root
                    .as_deref()
                    .ok_or("static-files requires app_root")?;
                Target::StaticFiles(crate::with_session::static_files::open(
                    root,
                    &file.htdocs,
                    &file.auth_db,
                )?)
            }
        };
        Ok(Self {
            name: file.name,
            auth_sock: file.auth_sock,
            auth_db: file.auth_db,
            target,
            htdocs: file.htdocs,
            origin: Origin::parse(&file.origin)?,
            register_ttl: file.register_ttl,
            session_ttl: file.session_ttl,
            idle_timeout: file.idle_timeout,
        })
    }
}

fn reject_app_root(file: &File) -> Result<(), Error> {
    if file.app_root.is_some() {
        return Err("app_root is only used with static-files".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
