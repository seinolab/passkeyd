use std::{fs, os::unix::fs::DirBuilderExt, sync::Arc};

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
};
use uuid::Uuid;

use super::{db, register, webauthn, Auth, Origin, Target};

#[tokio::test]
async fn only_live_invite_can_start_registration() {
    let dir = std::env::temp_dir().join(format!("testapp-register-{}", Uuid::new_v4()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let path = dir.join("testapp.sqlite");
    let state = Arc::new(Auth {
        db: path.clone(),
        webauthn: webauthn::auth_only().unwrap(),
        target: Target::auth_only(),
        pages: super::Pages::for_test("Test app"),
        session_ttl: crate::config::SESSION_TTL,
        origin: Origin::parse(webauthn::ORIGIN).unwrap(),
    });
    let token = db::issue(&path, "alice").unwrap();
    let mut headers = HeaderMap::new();
    assert_eq!(
        register::start(State(state.clone()), headers.clone())
            .await
            .unwrap_err()
            .0,
        StatusCode::FORBIDDEN,
    );

    headers.insert("x-registration-token", token.parse().unwrap());
    let options = register::start(State(state.clone()), headers.clone())
        .await
        .unwrap();
    let options = serde_json::to_value(options.0).unwrap();
    assert_eq!(
        options["publicKey"]["rp"]["id"],
        Origin::parse(webauthn::ORIGIN).unwrap().host()
    );
    assert_eq!(options["publicKey"]["user"]["name"], "alice");

    assert_eq!(
        options["publicKey"]["authenticatorSelection"]["residentKey"],
        "required"
    );

    let conn = db::open(&path).unwrap();
    let digest = db::digest(&token);
    assert!(db::invites::find(&conn, &digest)
        .unwrap()
        .unwrap()
        .ceremony
        .is_some());
    conn.execute("UPDATE invites SET expires = 0", []).unwrap();
    assert_eq!(
        register::start(State(state), headers).await.unwrap_err().0,
        StatusCode::FORBIDDEN,
    );
    drop(conn);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn login_challenge_is_bound_to_browser_project_and_query_and_used_once() {
    use super::db::discoverable_challenges;

    let dir = std::env::temp_dir().join(format!("testapp-login-{}", Uuid::new_v4()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let path = dir.join("testapp.sqlite");
    let _app = super::routes(
        path.clone(),
        Target::auth_only(),
        Origin::parse(webauthn::ORIGIN).unwrap(),
    )
    .unwrap();
    let conn = db::open(&path).unwrap();
    let (_, state) = webauthn::auth_only()
        .unwrap()
        .start_discoverable_authentication()
        .unwrap();
    let browser = Uuid::new_v4();
    let id = discoverable_challenges::save(&conn, "testproj", "x=1", browser, &state).unwrap();
    let consume = |browser, project, query| {
        discoverable_challenges::consume(&conn, id, browser, project, query).unwrap()
    };

    assert!(consume(Uuid::new_v4(), "testproj", "x=1").is_none());
    assert!(consume(browser, "testproj2", "x=1").is_none());
    assert!(consume(browser, "testproj", "x=2").is_none());
    assert!(consume(browser, "testproj", "x=1").is_some());
    assert!(consume(browser, "testproj", "x=1").is_none());

    let expired = discoverable_challenges::save(&conn, "testproj", "", browser, &state).unwrap();
    conn.execute("UPDATE discoverable_challenges SET expires = 0", [])
        .unwrap();
    assert!(
        discoverable_challenges::consume(&conn, expired, browser, "testproj", "")
            .unwrap()
            .is_none()
    );
    drop(conn);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn browser_cookie_is_not_forwarded_to_upstream() {
    use super::login_session;
    use axum::http::{header, HeaderValue};

    let id = Uuid::new_v4();
    let browser = Uuid::new_v4();
    let set = login_session::set_cookie(id, browser);
    let set = set.to_str().unwrap();
    assert!(set.contains("Secure; HttpOnly; SameSite=Strict"));
    let mut headers = HeaderMap::new();
    let cookie = set.split(';').next().unwrap();
    headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&format!("testapp_session=existing; {cookie}")).unwrap(),
    );
    assert_eq!(login_session::take_cookie(&mut headers, id), Some(browser));
    assert_eq!(headers[header::COOKIE], "testapp_session=existing");
}

mod signed_login;

#[tokio::test]
async fn passkey_routes_show_login_and_reject_cross_origin_start() {
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    let dir = std::env::temp_dir().join(format!("testapp-routes-{}", Uuid::new_v4()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let app = super::routes(
        dir.join("testapp.sqlite"),
        Target::auth_only(),
        Origin::parse(webauthn::ORIGIN).unwrap(),
    )
    .unwrap();
    let page = app
        .clone()
        .oneshot(
            Request::get("/testproj/login")
                .header("x-authenticated-user", "alice")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let html = axum::body::to_bytes(page.into_body(), 8192).await.unwrap();
    let page = std::str::from_utf8(&html).unwrap();
    assert!(page.contains("Sign in with a passkey"));
    assert!(!page.contains("username"));

    for (origin, status) in [
        ("https://other.example.com", StatusCode::FORBIDDEN),
        (webauthn::ORIGIN, StatusCode::OK),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::post("/testproj/login/start")
                    .header("origin", origin)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), status);
        if status == StatusCode::OK {
            let body = axum::body::to_bytes(response.into_body(), 8192)
                .await
                .unwrap();
            let challenge: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                challenge["options"]["publicKey"]["allowCredentials"],
                serde_json::json!([])
            );
        }
    }
    fs::remove_dir_all(dir).unwrap();
}
