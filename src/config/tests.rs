use super::*;

const AUTH_ONLY_CONFIG: &str = r#"
type = "auth-only"
name = "Test & App"
auth_sock = "/run/testapp/auth.sock"
auth_db = "/var/lib/testapp/auth.sqlite"
app_sock = "/run/testapp/{project}/app.sock"
htdocs = "/srv/testapp/htdocs"
origin = "https://testapp.example.com"
register_ttl = 600
session_ttl = 28800
"#;

#[test]
fn validates_socket_template_and_defaults() {
    let text = AUTH_ONLY_CONFIG
        .replace("register_ttl = 600\n", "")
        .replace("session_ttl = 28800\n", "");
    let config = Config::parse(&text).unwrap();
    assert_eq!(config.register_ttl, 600);
    assert_eq!(config.session_ttl, 28_800);
    assert_eq!(config.idle_timeout, 300);
    assert_eq!(
        Config::parse(&format!("{text}\nidle_timeout = 60"))
            .unwrap()
            .idle_timeout,
        60
    );
    assert!(Config::parse(&format!("{text}\nidle_timeout = 0")).is_err());
    let Target::AuthOnly(socket) = config.target else {
        panic!("expected auth-only")
    };
    assert_eq!(
        socket.resolve("testproj").unwrap(),
        Path::new("/run/testapp/testproj/app.sock")
    );
    for project in ["..", "a/b", "", "a%2fb"] {
        assert!(socket.resolve(project).is_none());
    }
    for bad in [
        "/run/testapp/project-{project}/app.sock",
        "/run/testapp/$1/app.sock",
        "/run/{project}/{project}/app.sock",
        "/run/testapp/{project}/../app.sock",
    ] {
        assert!(Config::parse(&text.replace("/run/testapp/{project}/app.sock", bad)).is_err());
    }
    let with_session = AUTH_ONLY_CONFIG
        .replace("auth-only", "with-session")
        .replace("/run/testapp/{project}/app.sock", "/run/testapp/app.sock");
    assert!(matches!(
        Config::parse(&with_session).unwrap().target,
        Target::WithSession(_)
    ));
    assert!(
        Config::parse(&with_session.replace("session_ttl = 28800", "session_ttl = 0")).is_err()
    );
}

#[tokio::test]
async fn loads_html_and_assets_and_applies_registration_ttl() {
    use axum::{
        body::{to_bytes, Body},
        http::{header, Request, StatusCode},
    };
    use std::os::unix::fs::DirBuilderExt;
    use tower::ServiceExt;

    let dir = std::env::temp_dir().join(format!("passkeyd-config-{}", uuid::Uuid::new_v4()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    fs::create_dir(dir.join("assets")).unwrap();
    fs::write(dir.join("login.html"), "<h1>{{service}} custom</h1>").unwrap();
    fs::write(dir.join("register.html"), "<h1>Registration</h1>").unwrap();
    fs::write(
        dir.join("error.html"),
        r#"<h1>Custom sign-in error</h1><p>{{message}}</p><a href="{{retry_url}}">Retry</a>"#,
    )
    .unwrap();
    fs::write(dir.join("assets/icon.png"), b"image").unwrap();
    let file = AUTH_ONLY_CONFIG
        .replace(
            "/var/lib/testapp/auth.sqlite",
            dir.join("auth.sqlite").to_str().unwrap(),
        )
        .replace("/srv/testapp/htdocs", dir.to_str().unwrap())
        .replace("register_ttl = 600", "register_ttl = 75");
    fs::write(dir.join("testapp.toml"), file).unwrap();
    let config = Config::load(&dir.join("testapp.toml")).unwrap();
    crate::auth::issue(&config, "alice").unwrap();
    let db = rusqlite::Connection::open(&config.auth_db).unwrap();
    let remaining: i64 = db
        .query_row("SELECT expires - unixepoch() FROM invites", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert!((73..=75).contains(&remaining));
    drop(db);

    let (_, app) = crate::auth::configured_routes(config).unwrap();
    for (path, mime, expected) in [
        (
            "/testproj/login",
            "text/html; charset=utf-8",
            "<h1>Test &amp; App custom</h1>",
        ),
        (
            "/auth/register",
            "text/html; charset=utf-8",
            "<h1>Registration</h1>",
        ),
        ("/auth/assets/icon.png", "image/png", "image"),
    ] {
        let response = app
            .clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], mime);
        assert_eq!(
            to_bytes(response.into_body(), 1024).await.unwrap(),
            expected
        );
    }
    let failure = app
        .clone()
        .oneshot(
            Request::post("/testproj/login?next=%2Fdocs&foo=bar")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(failure.status().is_client_error());
    let html = to_bytes(failure.into_body(), 1024).await.unwrap();
    let html = std::str::from_utf8(&html).unwrap();
    assert!(html.contains("Custom sign-in error"));
    assert!(html.contains(r#"href="/testproj/login?next=%2Fdocs&amp;foo=bar""#));

    let response = app
        .oneshot(
            Request::get("/auth/assets/%2e%2e/auth.sqlite")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    fs::remove_dir_all(dir).unwrap();
}
