use super::*;

#[test]
fn preserves_redirect_and_each_cookie() {
    let response = cgi_response(
        concat!(
            "Status: 302 Found\r\n",
            "Location: https://testapp.example.com/testproj\r\n",
            "Set-Cookie: testapp_auth=mock; HttpOnly; Path=/testproj\r\n",
            "Set-Cookie: testapp_session=mock; Path=/testproj\r\n",
            "Cache-Control: no-cache\r\n",
            "Content-Length: 0\r\n\r\n",
        )
        .as_bytes(),
    )
    .unwrap();
    assert_eq!(response.status(), StatusCode::FOUND);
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
