mod proxy;
mod session;
pub(crate) mod static_files;

use std::sync::Arc;

use axum::{
    extract::{Query, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri},
    response::{Html, IntoResponse, Redirect, Response},
    routing::get,
    Router,
};
use serde::Deserialize;

use crate::auth::{login, Auth, Target};

pub use proxy::Upstream;

#[cfg(test)]
pub const ORIGIN: &str = "https://session.testapp.example.com";
const LOGIN: &str = "/auth/login";

fn cookie_name(target: &Target) -> &'static str {
    match target {
        Target::StaticFiles(_) => "__Host-passkeyd_files",
        _ => session::COOKIE,
    }
}

pub(crate) fn routes(app: Router<Arc<Auth>>) -> Router<Arc<Auth>> {
    app.route(LOGIN, get(login::page).post(login::finish))
        .route("/auth/login/start", axum::routing::post(login::start))
        .route("/auth/logout", get(logout_page).post(logout))
        .fallback(forward)
}

pub(super) async fn forward(
    State(auth): State<Arc<Auth>>,
    mut request: Request,
) -> Result<Response, StatusCode> {
    let safe = matches!(*request.method(), Method::GET | Method::HEAD);
    if !safe && matches!(&auth.target, Target::StaticFiles(_)) {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if !safe {
        login::check_origin(request.headers(), auth.origin.as_str())?;
    }
    let token = session::extract(request.headers_mut(), cookie_name(&auth.target));
    let user = session::lookup(&auth.db, token).await?;
    let Some(user) = user else {
        if !safe
            || !request
                .headers()
                .get("sec-fetch-mode")
                .is_some_and(|mode| mode == "navigate")
        {
            return Ok(no_store(StatusCode::UNAUTHORIZED));
        }
        let target = request
            .uri()
            .path_and_query()
            .map_or("/", |value| value.as_str());
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("next", target)
            .finish();
        return Ok(no_store(Redirect::to(&format!("{LOGIN}?{query}"))));
    };
    match &auth.target {
        Target::WithSession(upstream) => upstream
            .forward(request, &user, &auth.origin)
            .await
            .map(no_store),
        Target::StaticFiles(files) => Ok(no_store(static_files::serve(files, request).await)),
        Target::AuthOnly(_) => Err(StatusCode::NOT_FOUND),
    }
}

pub(super) async fn issue_session(
    auth: &Auth,
    user: &str,
    uri: &Uri,
    credential_id: Vec<u8>,
) -> Result<Response, StatusCode> {
    let audit_user = HeaderValue::from_bytes(user.as_bytes()).map_err(login::internal)?;
    let token = session::create(&auth.db, user, auth.session_ttl, credential_id).await?;
    let mut response = no_store(Redirect::to(&return_path(uri)));
    response.headers_mut().insert("x-passkeyd-user", audit_user);
    response.headers_mut().append(
        header::SET_COOKIE,
        session::cookie(cookie_name(&auth.target), &token, auth.session_ttl),
    );
    Ok(response)
}

pub(super) async fn logout_page() -> Response {
    no_store((
        [
            (
                header::CONTENT_SECURITY_POLICY,
                "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            ),
            (header::REFERRER_POLICY, "same-origin"),
        ],
        Html(concat!(
            "<!doctype html><html lang=en><meta charset=utf-8><title>Log out</title>",
            "<h1>Log out</h1><form method=post><button>Log out</button></form></html>"
        )),
    ))
}

pub(super) async fn logout(
    State(auth): State<Arc<Auth>>,
    mut headers: HeaderMap,
) -> Result<Response, StatusCode> {
    login::check_origin(&headers, auth.origin.as_str())?;
    session::revoke(
        &auth.db,
        session::extract(&mut headers, cookie_name(&auth.target)),
    )
    .await?;
    let mut response = no_store(Redirect::to(LOGIN));
    response.headers_mut().append(
        header::SET_COOKIE,
        session::cookie(cookie_name(&auth.target), "", 0),
    );
    Ok(response)
}

#[derive(Deserialize)]
struct ReturnTo {
    next: String,
}

fn return_path(uri: &Uri) -> String {
    Query::<ReturnTo>::try_from_uri(uri)
        .ok()
        .map(|Query(query)| query.next)
        .filter(|path| {
            path.starts_with('/')
                && !path.starts_with("//")
                && !path.starts_with("/auth/")
                && !path.contains('\\')
                && !path.contains('#')
                && path.parse::<axum::http::uri::PathAndQuery>().is_ok()
        })
        .unwrap_or_else(|| "/".into())
}

fn no_store(response: impl IntoResponse) -> Response {
    let mut response = response.into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
}

#[cfg(test)]
mod tests;
