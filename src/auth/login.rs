use std::sync::Arc;

use axum::{
    extract::{rejection::FormRejection, Path, State},
    http::{header, HeaderMap, Method, StatusCode, Uri},
    response::{Html, IntoResponse, Response},
    Form, Json,
};
use rusqlite::TransactionBehavior;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;
use webauthn_rs::prelude::PublicKeyCredential;

use super::{
    db::{self, discoverable_challenges},
    login_session,
    pages::escape_html,
    webauthn, Auth, Target,
};
use crate::{auth_only, with_session};

pub(super) const DENIED: StatusCode = StatusCode::UNAUTHORIZED;

pub async fn page(
    State(state): State<Arc<Auth>>,
    method: Method,
    path: Option<Path<String>>,
) -> Result<impl axum::response::IntoResponse, StatusCode> {
    if method != Method::GET {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    login_scope(&state.target, path)?;
    Ok((
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "same-origin"),
            (
                header::CONTENT_SECURITY_POLICY,
                "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            ),
        ],
        Html(state.pages.login.clone()),
    ))
}

pub async fn start(
    State(state): State<Arc<Auth>>,
    path: Option<Path<String>>,
    uri: Uri,
    headers: HeaderMap,
) -> Result<impl axum::response::IntoResponse, StatusCode> {
    check_origin(&headers, state.origin.as_str())?;
    let project = login_scope(&state.target, path)?;
    let query = uri.query().unwrap_or_default().to_owned();
    let browser = Uuid::new_v4();
    let (id, options) =
        tokio::task::spawn_blocking(move || -> Result<(Uuid, Value), StatusCode> {
            let mut conn = db::open(&state.db).map_err(internal)?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(internal)?;
            let (mut options, ceremony) = state
                .webauthn
                .start_discoverable_authentication()
                .map_err(internal)?;
            // A button invokes the browser's modal chooser.
            options.mediation = None;
            options.public_key.timeout = Some(super::LOGIN_CHALLENGE_TTL_SECONDS * 1_000);
            let id = discoverable_challenges::save(&tx, &project, &query, browser, &ceremony)
                .map_err(internal)?;
            tx.commit().map_err(internal)?;
            Ok((id, json!({ "id": id, "options": options })))
        })
        .await
        .map_err(internal)??;
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    headers.insert(header::SET_COOKIE, login_session::set_cookie(id, browser));
    Ok((headers, Json(options)))
}

#[derive(Deserialize)]
pub struct Finish {
    id: Uuid,
    assertion: String,
}

pub async fn finish(
    State(state): State<Arc<Auth>>,
    path: Option<Path<String>>,
    uri: Uri,
    headers: HeaderMap,
    form: Result<Form<Finish>, FormRejection>,
) -> Response {
    let result = match form {
        Ok(Form(input)) => complete_sign_in(state.clone(), path, uri.clone(), headers, input).await,
        Err(error) => Err(error.status()),
    };
    result.unwrap_or_else(|status| sign_in_failed(status, &uri, &state.pages.error))
}

async fn complete_sign_in(
    state: Arc<Auth>,
    path: Option<Path<String>>,
    uri: Uri,
    mut headers: HeaderMap,
    input: Finish,
) -> Result<Response, StatusCode> {
    check_origin(&headers, state.origin.as_str())?;
    let project = login_scope(&state.target, path)?;
    let credential: PublicKeyCredential =
        serde_json::from_str(&input.assertion).map_err(|_| StatusCode::BAD_REQUEST)?;
    let browser = login_session::take_cookie(&mut headers, input.id)
        .ok_or_else(|| denied("missing or invalid browser challenge cookie"))?;
    headers.remove(header::REFERER);
    let scope = (project.clone(), uri.query().unwrap_or_default().to_owned());
    let credential_id = credential.get_credential_id().to_vec();
    let auth = state.clone();
    let username = tokio::task::spawn_blocking(move || {
        webauthn::authenticate(&auth, input.id, browser, &scope.0, &scope.1, &credential)
    })
    .await
    .map_err(internal)??;
    match &state.target {
        Target::AuthOnly(template) => {
            auth_only::relay::relay(project, &username, uri, &headers, &state.origin, template)
                .await
        }
        Target::WithSession(_) | Target::StaticFiles(_) => {
            with_session::issue_session(&state, &username, &uri, credential_id).await
        }
    }
}

fn sign_in_failed(status: StatusCode, uri: &Uri, template: &str) -> Response {
    let message = if status.is_server_error() {
        "The sign-in service could not complete your request. Please try again in a moment."
    } else {
        "Sign-in could not be completed. Try again and select a passkey registered for this site."
    };
    let path = uri
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/");
    let path = if path.starts_with('/') && !path.starts_with("//") && !path.contains('\\') {
        escape_html(path)
    } else {
        "/".into()
    };
    let html = template
        .replace("{{message}}", message)
        .replace("{{retry_url}}", &path);
    (
        status,
        [
            (header::CACHE_CONTROL, "no-store"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'",
            ),
        ],
        Html(html),
    )
        .into_response()
}

pub(crate) fn check_origin(headers: &HeaderMap, expected: &str) -> Result<(), StatusCode> {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    if origins.next().is_some_and(|origin| origin == expected) && origins.next().is_none() {
        Ok(())
    } else {
        Err(StatusCode::FORBIDDEN)
    }
}

fn login_scope(target: &Target, path: Option<Path<String>>) -> Result<String, StatusCode> {
    match (target, path) {
        (Target::AuthOnly(_), Some(Path(project))) if crate::auth_only::valid_project(&project) => {
            Ok(project)
        }
        (Target::WithSession(_), None) => Ok("with-session".into()),
        (Target::StaticFiles(_), None) => Ok("static-files".into()),
        _ => Err(StatusCode::NOT_FOUND),
    }
}

pub(crate) fn internal(error: impl std::fmt::Display) -> StatusCode {
    eprintln!("Passkey login: {error}");
    StatusCode::INTERNAL_SERVER_ERROR
}

pub(super) fn denied(reason: &str) -> StatusCode {
    eprintln!("Passkey login rejected: {reason}");
    DENIED
}
