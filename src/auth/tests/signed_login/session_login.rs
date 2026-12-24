use super::*;
use crate::{auth, with_session};
use axum::{
    body::{to_bytes, Body},
    http::{header, Request},
};
use tower::ServiceExt;

#[tokio::test]
async fn signed_login_issues_session_and_returns_to_requested_page() {
    let dir = std::env::temp_dir().join(format!("testapp-session-signed-{}", Uuid::new_v4()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    const ORIGIN: &str = "https://testapp.example.com:9443";
    let origin = || Origin::parse(ORIGIN).unwrap();
    let upstream = || with_session::Upstream::new(dir.join("missing.sock")).unwrap();
    let auth = Auth {
        db: dir.join("testapp.sqlite"),
        webauthn: webauthn::for_origin("Test session app", &origin()).unwrap(),
        target: Target::WithSession(upstream()),
        origin: origin(),
        pages: auth::Pages::for_test("Test session app"),
        session_ttl: crate::config::SESSION_TTL,
    };
    let (_, app) = auth::configured_routes(crate::config::Config {
        idle_timeout: crate::config::IDLE_TIMEOUT,
        name: "Test session app".into(),
        auth_sock: dir.join("auth.sock"),
        auth_db: auth.db.clone(),
        target: Target::WithSession(upstream()),
        htdocs: std::path::PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/htdocs")),
        origin: origin(),
        register_ttl: 600,
        session_ttl: 123,
    })
    .unwrap();
    let conn = db::open(&auth.db).unwrap();
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let private = EcKey::generate(&group).unwrap();
    let user_id = Uuid::new_v4();
    let key = register_key(&auth, user_id, &private);
    conn.execute(
        "INSERT INTO users VALUES (?1, ?2)",
        params!["alice", user_id.to_string()],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO passkeys (credential_id, username, passkey) VALUES (?1, ?2, ?3)",
        params![ID, "alice", serde_json::to_string(&key).unwrap()],
    )
    .unwrap();
    drop(conn);

    let start = app
        .clone()
        .oneshot(
            Request::post("/auth/login/start?next=%2F_status")
                .header(header::ORIGIN, ORIGIN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(start.status(), StatusCode::OK);
    let challenge_cookie = start.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let bytes = to_bytes(start.into_body(), 8192).await.unwrap();
    let challenge: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        challenge["options"]["publicKey"]["rpId"],
        "testapp.example.com"
    );
    let assertion = signed_assertion(ORIGIN, &challenge["options"], user_id, &private).to_string();
    let body = form_urlencoded::Serializer::new(String::new())
        .append_pair("id", challenge["id"].as_str().unwrap())
        .append_pair("assertion", &assertion)
        .finish();
    let finish = || {
        Request::post("/auth/login?next=%2F_status")
            .header(header::ORIGIN, ORIGIN)
            .header(header::COOKIE, &challenge_cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body.clone()))
            .unwrap()
    };
    let response = app.clone().oneshot(finish()).await.unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()["x-passkeyd-user"], "alice");
    assert_eq!(response.headers()[header::LOCATION], "/_status");
    let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(cookie.starts_with("__Host-passkeyd_session="));
    assert!(cookie.contains("Secure; HttpOnly; SameSite=Strict"));
    assert!(cookie.contains("Max-Age=123"));
    let failed = app.oneshot(finish()).await.unwrap();
    assert_eq!(failed.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(failed.headers()[header::CACHE_CONTROL], "no-store");
    assert!(!failed.headers().contains_key("x-passkeyd-user"));
    let html = to_bytes(failed.into_body(), 8192).await.unwrap();
    let html = std::str::from_utf8(&html).unwrap();
    assert!(html.contains("Sign-in failed"));
    assert!(html.contains(r#"href="/auth/login?next=%2F_status""#));
    fs::remove_dir_all(dir).unwrap();
}
