use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};

use axum::{
    body::{to_bytes, Body},
    http::{header, Request},
};
use tower::ServiceExt;
use uuid::Uuid;

use super::*;
use crate::auth::{self, db};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("testapp-session-{}", Uuid::new_v4()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    fn db(&self) -> PathBuf {
        self.0.join("testapp.sqlite")
    }

    fn router(&self) -> axum::Router {
        let upstream = Upstream::new(self.0.join("absent.sock")).unwrap();
        auth::routes(
            self.db(),
            Target::WithSession(upstream),
            auth::Origin::parse(ORIGIN).unwrap(),
        )
        .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn protects_upstream_and_revokes_session_on_logout() {
    let fixture = Fixture::new();
    let app = fixture.router();
    let page = || {
        Request::get("/_status?format=xml")
            .header("sec-fetch-mode", "navigate")
            .body(Body::empty())
            .unwrap()
    };
    let response = app.clone().oneshot(page()).await.unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        response.headers()[header::LOCATION],
        "/auth/login?next=%2F_status%3Fformat%3Dxml"
    );

    let token = create_session(&fixture.db(), crate::config::SESSION_TTL)
        .await
        .unwrap();
    let cookie = format!("{}={token}", session::COOKIE);
    let call = || {
        Request::get("/_status")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap()
    };
    // A valid session reaches the backend connection attempt.
    assert_eq!(
        app.clone().oneshot(call()).await.unwrap().status(),
        StatusCode::BAD_GATEWAY
    );

    let post = |path, origin| {
        Request::post(path)
            .header(header::ORIGIN, origin)
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(
        app.clone()
            .oneshot(post("/action", "https://other-testapp.example.com"))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    let response = app
        .clone()
        .oneshot(post("/auth/logout", ORIGIN))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .contains("Max-Age=0"));
    assert_eq!(
        app.oneshot(call()).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn requests_without_navigation_mode_do_not_redirect() {
    let fixture = Fixture::new();
    let app = fixture.router();
    let token = create_session(&fixture.db(), crate::config::SESSION_TTL)
        .await
        .unwrap();

    for mode in [None, Some("no-cors"), Some("cors"), Some("same-origin")] {
        let mut request = Request::get("/protected-resource").header(header::ACCEPT, "text/html");
        if let Some(mode) = mode {
            request = request.header("sec-fetch-mode", mode);
        }
        let request = request.body(Body::empty()).unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(!response.headers().contains_key(header::LOCATION));
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    }

    let request = Request::get("/favicon.ico")
        .header(header::COOKIE, format!("{}={token}", session::COOKIE))
        .body(Body::empty())
        .unwrap();
    // The fixture has no backend listener, so a forwarding attempt returns 502.
    assert_eq!(
        app.oneshot(request).await.unwrap().status(),
        StatusCode::BAD_GATEWAY
    );
}

#[tokio::test]
async fn keeps_session_registration_and_database_separate() {
    let fixture = Fixture::new();
    let app = fixture.router();
    let token = db::issue_for(
        &fixture.db(),
        "alice",
        auth::Service::WithSession,
        "Test session app",
        &auth::Origin::parse(ORIGIN).unwrap(),
        crate::config::REGISTER_TTL,
    )
    .unwrap();
    assert!(db::issue_for(
        &fixture.db(),
        "alice",
        auth::Service::AuthOnly,
        "Test session app",
        &auth::Origin::parse("https://testapp.example.com").unwrap(),
        crate::config::REGISTER_TTL,
    )
    .is_err());
    assert!(db::issue_for(
        &fixture.db(),
        "alice",
        auth::Service::AuthOnly,
        "Test session app",
        &auth::Origin::parse(ORIGIN).unwrap(),
        crate::config::REGISTER_TTL,
    )
    .is_err());

    let response = app
        .oneshot(
            Request::post("/auth/register/start")
                .header("x-registration-token", token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 8192).await.unwrap();
    let options: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        options["publicKey"]["rp"]["id"],
        auth::Origin::parse(ORIGIN).unwrap().host()
    );
}

#[tokio::test]
async fn expires_sessions_and_blocks_external_return_targets() {
    let fixture = Fixture::new();
    let _ = fixture.router();
    let token = create_session(&fixture.db(), crate::config::SESSION_TTL)
        .await
        .unwrap();
    assert_eq!(
        session::lookup(&fixture.db(), Some(token.clone()))
            .await
            .unwrap()
            .as_deref(),
        Some("alice")
    );
    db::open(&fixture.db())
        .unwrap()
        .execute("UPDATE sessions SET expires = 0", [])
        .unwrap();
    assert!(session::lookup(&fixture.db(), Some(token))
        .await
        .unwrap()
        .is_none());
    for query in [
        "next=%2F%2Fevil.example",
        "next=https%3A%2F%2Fevil.example",
        "next=%2F%5Cevil.example",
    ] {
        let uri = format!("{LOGIN}?{query}").parse().unwrap();
        assert_eq!(return_path(&uri), "/");
    }
}

#[tokio::test]
async fn static_files_require_a_session_and_support_logout() {
    use crate::config::Config;
    let fixture = Fixture::new();
    let root = fixture.0.join("testapp-files");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("index.html"), "testapp index").unwrap();
    fs::write(root.join("testproj.txt"), "protected").unwrap();
    let pages = fixture.0.join("ui");
    fs::create_dir(&pages).unwrap();
    fs::write(pages.join("login.html"), "<h1>Sign in</h1>").unwrap();
    fs::write(pages.join("register.html"), "<h1>Register</h1>").unwrap();
    let config = fixture.0.join("testapp.toml");
    let db = fixture.db();
    fs::write(&config, format!(
        "type = \"static-files\"\nname = \"Test files\"\nauth_sock = {:?}\nauth_db = {:?}\napp_root = {:?}\nhtdocs = {:?}\norigin = \"https://files.testapp.example.com\"\n",
        fixture.0.join("auth.sock"), db, root, pages,
    )).unwrap();
    let (_, app) = auth::configured_routes(Config::load(&config).unwrap()).unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::get("/testproj.txt")
                .header("sec-fetch-mode", "navigate")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        response.headers()[header::LOCATION],
        "/auth/login?next=%2Ftestproj.txt"
    );
    let login = app
        .clone()
        .oneshot(Request::get("/auth/login").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::OK);
    let token = create_session(&db, 60).await.unwrap();
    let cookie = format!("__Host-passkeyd_files={token}");
    for (path, expected) in [("/", "testapp index"), ("/testproj.txt", "protected")] {
        let response = app
            .clone()
            .oneshot(
                Request::get(path)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            to_bytes(response.into_body(), 1024).await.unwrap(),
            expected
        );
    }
    let response = app
        .clone()
        .oneshot(
            Request::post("/auth/logout")
                .header(header::COOKIE, &cookie)
                .header(header::ORIGIN, "https://files.testapp.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .starts_with("__Host-passkeyd_files=; Max-Age=0"));
    assert!(session::lookup(&db, Some(token)).await.unwrap().is_none());
}

async fn create_session(path: &std::path::Path, ttl: u32) -> Result<String, StatusCode> {
    let id = vec![1_u8];
    db::open(path).unwrap().execute(
        "INSERT OR IGNORE INTO passkeys (credential_id, username, passkey) VALUES (?1, 'alice', 'fixture')",
        [&id],
    ).unwrap();
    session::create(path, "alice", ttl, id).await
}
