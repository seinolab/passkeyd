use axum::http::{header, HeaderMap, HeaderValue};
use uuid::Uuid;

use super::LOGIN_CHALLENGE_TTL_SECONDS;

const PREFIX: &str = "__Host-passkeyd-login-";

pub(crate) fn is_challenge_cookie(name: &str) -> bool {
    name.starts_with(PREFIX)
}

fn name(id: Uuid) -> String {
    format!("{PREFIX}{}", id.simple())
}

pub fn set_cookie(id: Uuid, browser: Uuid) -> HeaderValue {
    format!(
        "{}={}; Max-Age={LOGIN_CHALLENGE_TTL_SECONDS}; Path=/; Secure; HttpOnly; SameSite=Strict",
        name(id),
        browser,
    )
    .parse()
    .expect("UUID cookie is ASCII")
}

pub fn take_cookie(headers: &mut HeaderMap, id: Uuid) -> Option<Uuid> {
    let expected = name(id);
    let mut browser = None;
    let mut other = Vec::new();
    for value in headers.get_all(header::COOKIE) {
        for cookie in value.to_str().ok()?.split(';').map(str::trim) {
            let Some((key, value)) = cookie.split_once('=') else {
                continue;
            };
            if key == expected {
                if browser.is_some() {
                    return None;
                }
                browser = Some(Uuid::parse_str(value).ok()?);
            } else if !is_challenge_cookie(key) {
                other.push(cookie);
            }
        }
    }
    let preserved = other.join("; ");
    headers.remove(header::COOKIE);
    if !preserved.is_empty() {
        headers.insert(header::COOKIE, preserved.parse().ok()?);
    }
    browser
}
