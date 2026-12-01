use std::{path::PathBuf, time::Duration};

use axum::{
    body::Body,
    extract::Request,
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode, Uri, Version},
    response::Response,
};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio::{net::UnixStream, time::timeout};

use crate::{auth::Origin, Error};

pub struct Upstream {
    path: PathBuf,
}

impl Upstream {
    pub fn new(path: PathBuf) -> Result<Self, Error> {
        if !path.is_absolute() {
            return Err("Upstream socket path must be absolute".into());
        }
        Ok(Self { path })
    }

    pub async fn forward(
        &self,
        mut request: Request,
        user: &str,
        origin: &Origin,
    ) -> Result<Response, StatusCode> {
        let uri = request
            .uri()
            .path_and_query()
            .cloned()
            .ok_or(StatusCode::BAD_REQUEST)?;
        if !uri.as_str().starts_with('/') {
            return Err(StatusCode::BAD_REQUEST);
        }
        *request.uri_mut() = Uri::from(uri);
        *request.version_mut() = Version::HTTP_11;
        Self::prepare_headers(request.headers_mut(), user, origin)?;

        let (mut parts, body) = timeout(Duration::from_secs(15), async {
            let stream = UnixStream::connect(&self.path).await?;
            self.exchange(stream, request)
                .await
                .map_err(std::io::Error::other)
        })
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|error| {
            eprintln!("Upstream request failed: {error}");
            StatusCode::BAD_GATEWAY
        })?
        .into_parts();

        if parts.status == StatusCode::UNAUTHORIZED {
            eprintln!("Upstream returned 401; check the HTTP authentication settings on the upstream socket");
            return Err(StatusCode::BAD_GATEWAY);
        }
        if parts.status == StatusCode::SWITCHING_PROTOCOLS {
            return Err(StatusCode::BAD_GATEWAY);
        }
        strip_hop_headers(&mut parts.headers);
        parts.headers.remove(header::WWW_AUTHENTICATE);
        Ok(Response::from_parts(parts, Body::new(body)))
    }

    async fn exchange(
        &self,
        stream: UnixStream,
        request: Request,
    ) -> Result<hyper::Response<hyper::body::Incoming>, hyper::Error> {
        let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        sender.send_request(request).await
    }

    fn prepare_headers(
        headers: &mut HeaderMap,
        user: &str,
        origin: &Origin,
    ) -> Result<(), StatusCode> {
        strip_hop_headers(headers);
        for name in [
            "x-authenticated-user",
            "remote-user",
            "forwarded",
            "x-forwarded-host",
            "x-forwarded-proto",
            "x-forwarded-port",
            "x-forwarded-for",
            "x-real-ip",
        ] {
            headers.remove(name);
        }
        headers.insert(
            header::HOST,
            HeaderValue::from_str(origin.authority()).map_err(|_| StatusCode::BAD_REQUEST)?,
        );
        headers.remove(header::AUTHORIZATION);
        let user = HeaderValue::from_bytes(user.as_bytes()).map_err(|_| StatusCode::BAD_REQUEST)?;
        headers.insert("remote-user", user);
        Ok(())
    }
}

fn strip_hop_headers(headers: &mut HeaderMap) {
    let named = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect::<Vec<_>>();
    for name in named {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

#[cfg(test)]
mod tests;
