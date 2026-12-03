use crate::auth_only::{exchange, login_params, SocketTemplate};
use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode, Uri};
use axum::response::Response;

use crate::auth::{login, Origin};

pub async fn relay(
    project: String,
    user: &str,
    uri: Uri,
    headers: &HeaderMap,
    origin: &Origin,
    socket_template: &SocketTemplate,
) -> Result<Response, StatusCode> {
    let mut overrides = vec![
        format!("HTTP_HOST={}", origin.authority()),
        format!("SERVER_NAME={}", origin.host()),
        format!("SERVER_PORT={}", origin.port()),
    ];
    for (name, variable) in [
        (header::COOKIE, "HTTP_COOKIE"),
        (header::USER_AGENT, "HTTP_USER_AGENT"),
        (header::REFERER, "HTTP_REFERER"),
    ] {
        let values = headers
            .get_all(name)
            .iter()
            .map(|value| value.to_str().map_err(|_| StatusCode::BAD_REQUEST))
            .collect::<Result<Vec<_>, _>>()?;
        if !values.is_empty() {
            overrides.push(format!("{variable}={}", values.join("; ")));
        }
    }
    let params = login_params(&project, user, uri.query().unwrap_or_default(), overrides)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let socket = socket_template
        .resolve(&project)
        .ok_or(StatusCode::BAD_REQUEST)?;
    let audit_user = HeaderValue::from_bytes(user.as_bytes()).map_err(login::internal)?;
    tokio::task::spawn_blocking(move || {
        let (stdout, _stderr, status) = exchange(&socket, &params).map_err(|error| {
            eprintln!("FastCGI request failed: {error}");
            StatusCode::BAD_GATEWAY
        })?;
        if status.protocol != 0 || status.application != 0 {
            return Err(StatusCode::BAD_GATEWAY);
        }
        login_response(&stdout, audit_user)
    })
    .await
    .map_err(|_| StatusCode::BAD_GATEWAY)?
}

fn login_response(bytes: &[u8], audit_user: HeaderValue) -> Result<Response, StatusCode> {
    let mut response = cgi_response(bytes)?;
    let status = response.status();
    let headers = response.headers_mut();
    headers.remove("x-passkeyd-user");
    if status.is_success()
        || (status.is_redirection()
            && status != StatusCode::NOT_MODIFIED
            && headers.contains_key(header::LOCATION))
    {
        headers.insert("x-passkeyd-user", audit_user);
    }
    Ok(response)
}

fn cgi_response(bytes: &[u8]) -> Result<Response, StatusCode> {
    let invalid = StatusCode::BAD_GATEWAY;
    let (end, delimiter) = bytes
        .iter()
        .enumerate()
        .find_map(|(index, _)| {
            let rest = &bytes[index..];
            if rest.starts_with(b"\r\n\r\n") {
                Some((index, 4))
            } else if rest.starts_with(b"\n\n") {
                Some((index, 2))
            } else {
                None
            }
        })
        .ok_or(invalid)?;

    let mut status = None;
    let mut headers = HeaderMap::new();
    for line in bytes[..end].split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let separator = line.iter().position(|byte| *byte == b':').ok_or(invalid)?;
        let name = HeaderName::from_bytes(&line[..separator]).map_err(|_| invalid)?;
        let raw_value = line[separator + 1..].trim_ascii();
        let value = HeaderValue::from_bytes(raw_value).map_err(|_| invalid)?;
        match name.as_str() {
            "status" => {
                if status.is_some() {
                    return Err(invalid);
                }
                let code = raw_value
                    .split(|byte| *byte == b' ')
                    .next()
                    .ok_or(invalid)?;
                let code = StatusCode::from_bytes(code).map_err(|_| invalid)?;
                if !(200..=599).contains(&code.as_u16()) {
                    return Err(invalid);
                }
                status = Some(code);
            }
            "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "trailer"
            | "upgrade" | "te" | "content-length" => {}
            _ => {
                headers.append(name, value);
            }
        }
    }
    let status = status.unwrap_or_else(|| {
        if headers.contains_key(header::LOCATION) {
            StatusCode::FOUND
        } else {
            StatusCode::OK
        }
    });
    let body = if matches!(status.as_u16(), 204 | 205 | 304) {
        Body::empty()
    } else {
        Body::from(bytes[end + delimiter..].to_vec())
    };
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    Ok(response)
}

#[cfg(test)]
mod tests;
