use super::*;

#[test]
fn preserves_redirect_and_each_cookie() {
    let response = login_response(
        concat!(
            "Status: 302 Found\r\n",
            "Location: https://testapp.example.com/testproj\r\n",
            "Set-Cookie: testapp_auth=mock; HttpOnly; Path=/testproj\r\n",
            "Set-Cookie: testapp_session=mock; Path=/testproj\r\n",
            "Cache-Control: no-cache\r\n",
            "X-Passkeyd-User: untrusted\r\n",
            "Content-Length: 0\r\n\r\n",
        )
        .as_bytes(),
        HeaderValue::from_static("alice"),
    )
    .unwrap();
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(response.headers()["x-passkeyd-user"], "alice");
    assert_eq!(
        response.headers()[header::LOCATION],
        "https://testapp.example.com/testproj"
    );
    let cookies: Vec<_> = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .collect();
    assert_eq!(
        cookies,
        [
            "testapp_auth=mock; HttpOnly; Path=/testproj",
            "testapp_session=mock; Path=/testproj"
        ]
    );
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-cache");
}

#[test]
fn rejects_malformed_response() {
    for bytes in [b"Status: no\r\n\r\n".as_slice(), b"Status: 302 Found\r\n"] {
        assert_eq!(cgi_response(bytes).unwrap_err(), StatusCode::BAD_GATEWAY);
    }
}

#[test]
fn drops_audit_header_on_upstream_error() {
    let response = login_response(
        b"Status: 403 Forbidden\r\nX-Passkeyd-User: untrusted\r\n\r\n",
        HeaderValue::from_static("alice"),
    )
    .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(!response.headers().contains_key("x-passkeyd-user"));
}
