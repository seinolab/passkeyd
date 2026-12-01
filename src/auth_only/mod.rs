mod fastcgi;
pub(crate) mod relay;
mod socket;
pub use socket::SocketTemplate;

use std::collections::BTreeMap;
use std::error::Error;
use std::io;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

type Params = BTreeMap<String, String>;
pub use fastcgi::EndStatus;

pub fn exchange(socket: &Path, params: &Params) -> io::Result<(Vec<u8>, Vec<u8>, EndStatus)> {
    let mut stream = UnixStream::connect(socket).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("connect {}: {error}", socket.display()),
        )
    })?;
    let timeout = Some(Duration::from_secs(10));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    fastcgi::request(&mut stream, params)
}

pub fn valid_project(project: &str) -> bool {
    !project.is_empty()
        && !matches!(project, "." | "..")
        && project
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

pub fn login_params(
    project: &str,
    user: &str,
    query: &str,
    overrides: Vec<String>,
) -> Result<Params, Box<dyn Error + Send + Sync>> {
    if !valid_project(project) {
        return Err(
            "PROJECT must be a single ASCII path segment using letters, digits, ., _ or -".into(),
        );
    }
    if user.is_empty() || user.chars().any(char::is_control) {
        return Err("REMOTE_USER must be nonempty and free of control characters".into());
    }
    if query.starts_with('?') || query.contains('#') || query.chars().any(char::is_control) {
        return Err("QUERY must be a raw query string without a leading ? or fragment".into());
    }
    let script = format!("/{project}");
    let path = format!("{script}/login");
    let uri = if query.is_empty() {
        path.clone()
    } else {
        format!("{path}?{query}")
    };
    let fixed = [
        ("SCRIPT_NAME", script.as_str()),
        ("PATH_INFO", "/login"),
        ("REMOTE_USER", user),
        ("REQUEST_METHOD", "GET"),
        ("DOCUMENT_URI", path.as_str()),
        ("REQUEST_URI", uri.as_str()),
        ("QUERY_STRING", query),
        ("CONTENT_LENGTH", ""),
    ];
    let mut params = Params::new();
    for (name, value) in fixed.into_iter().chain([
        ("CONTENT_TYPE", ""),
        ("DOCUMENT_ROOT", ""),
        ("SERVER_PROTOCOL", "HTTP/1.1"),
        ("REQUEST_SCHEME", "https"),
        ("HTTPS", "on"),
        ("GATEWAY_INTERFACE", "CGI/1.1"),
        (
            "SERVER_SOFTWARE",
            concat!("passkeyd/", env!("CARGO_PKG_VERSION")),
        ),
        ("REMOTE_ADDR", "127.0.0.1"),
        ("REMOTE_PORT", ""),
        ("SERVER_ADDR", "127.0.0.1"),
        ("SERVER_PORT", "443"),
        ("SERVER_NAME", "fastcgi-app.example.com"),
        ("HTTP_HOST", "fasctcgi-app.example.com"),
        ("REDIRECT_STATUS", "200"),
    ]) {
        params.insert(name.into(), value.into());
    }
    for assignment in overrides {
        let (name, value) = assignment
            .split_once('=')
            .ok_or("--param requires NAME=VALUE")?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
            || value.chars().any(char::is_control)
        {
            return Err(format!("invalid CGI parameter name or value: {name}").into());
        }
        if fixed.iter().any(|&(key, _)| key == name) {
            return Err(format!("{name} is derived from the login request").into());
        }
        params.insert(name.into(), value.into());
    }
    Ok(params)
}

#[cfg(test)]
mod tests;
