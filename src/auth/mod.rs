pub(crate) mod admin;
pub(crate) mod db;
pub(crate) mod login;
pub(crate) mod login_session;
mod login_store;
mod origin;
mod pages;
pub use origin::Origin;
mod register;
mod webauthn;

use crate::{auth_only::SocketTemplate, config::Config, with_session};
use axum::{
    routing::{get, post},
    Router,
};
use pages::Pages;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use tower_http::services::ServeDir;

const LOGIN_CHALLENGE_TTL_SECONDS: u32 = 120;

type Error = Box<dyn std::error::Error + Send + Sync>;

pub(crate) struct Auth {
    pub(crate) db: PathBuf,
    webauthn: webauthn_rs::Webauthn,
    pub(crate) target: Target,
    pub(crate) origin: Origin,
    pages: Pages,
    pub(crate) session_ttl: u32,
}

pub enum Target {
    AuthOnly(SocketTemplate),
    WithSession(with_session::Upstream),
    StaticFiles(ServeDir),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Service {
    AuthOnly,
    WithSession,
    StaticFiles,
}

impl Service {
    fn mode(self) -> &'static str {
        match self {
            Self::AuthOnly => "auth-only",
            Self::WithSession => "with-session",
            Self::StaticFiles => "static-files",
        }
    }
}

impl Target {
    fn service(&self) -> Service {
        match self {
            Self::AuthOnly(_) => Service::AuthOnly,
            Self::WithSession(_) => Service::WithSession,
            Self::StaticFiles(_) => Service::StaticFiles,
        }
    }
}

pub fn issue(config: &Config, user: &str) -> Result<String, Error> {
    db::issue_for(
        &config.auth_db,
        user,
        config.target.service(),
        &config.name,
        &config.origin,
        config.register_ttl,
    )
}

pub fn configured_routes(config: Config) -> Result<(PathBuf, Router), Error> {
    let router = build_routes(
        config.auth_db,
        config.target,
        config.origin,
        &config.htdocs,
        config.session_ttl,
        &config.name,
    )?;
    Ok((config.auth_sock, router))
}

#[cfg(test)]
pub fn routes(db: PathBuf, target: Target, origin: Origin) -> Result<Router, Error> {
    let name = if matches!(&target, Target::WithSession(_)) {
        "Test session app"
    } else {
        "Test app"
    };
    build_routes(
        db,
        target,
        origin,
        Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/htdocs")),
        crate::config::SESSION_TTL,
        name,
    )
}

fn build_routes(
    db: PathBuf,
    target: Target,
    origin: Origin,
    htdocs: &Path,
    session_ttl: u32,
    name: &str,
) -> Result<Router, Error> {
    let service = target.service();
    let pages = Pages::load(htdocs, name)?;
    db::prepare(&db, service, name, &origin)?;
    let state = Arc::new(Auth {
        db,
        webauthn: webauthn::for_origin(name, &origin)?,
        target,
        origin,
        pages,
        session_ttl,
    });
    let app = Router::new()
        .nest_service(
            "/auth/assets",
            ServeDir::new(htdocs.join("assets")).append_index_html_on_directories(false),
        )
        .route("/auth/register", get(register::page))
        .route(
            "/auth/register/",
            get(|| async { axum::response::Redirect::permanent("/auth/register") }),
        )
        .route("/auth/register/start", post(register::start))
        .route("/auth/register/finish", post(register::finish));
    let app = match &state.target {
        Target::AuthOnly(_) => app
            .route("/{project}/login", get(login::page).post(login::finish))
            .route("/{project}/login/start", post(login::start)),
        Target::WithSession(_) | Target::StaticFiles(_) => with_session::routes(app),
    };
    Ok(app.with_state(state))
}

#[cfg(test)]
impl Target {
    fn auth_only() -> Self {
        Self::AuthOnly(SocketTemplate::parse("/run/testapp/{project}/app.sock").unwrap())
    }
}

#[cfg(test)]
mod tests;
