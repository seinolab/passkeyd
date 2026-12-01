use std::{
    fs,
    path::{Path, PathBuf},
};

use axum::{body::Body, extract::Request, response::Response};
use tower::ServiceExt;
use tower_http::services::ServeDir;

use crate::Error;

pub fn open(root: &Path, htdocs: &Path, db: &Path) -> Result<ServeDir, Error> {
    if !root.is_absolute() {
        return Err("app_root must be an absolute path".into());
    }
    let root = resolve("app_root", root)?;
    if !root.is_dir() {
        return Err("app_root must be a directory".into());
    }
    let htdocs = resolve("htdocs", htdocs)?;
    let db_parent = resolve("auth_db parent", db.parent().ok_or("missing DB directory")?)?;
    if root.starts_with(&htdocs) || htdocs.starts_with(&root) || db_parent.starts_with(&root) {
        return Err("app_root must be separate from htdocs and the authentication DB".into());
    }
    Ok(ServeDir::new(root))
}

fn resolve(name: &str, path: &Path) -> Result<PathBuf, Error> {
    fs::canonicalize(path).map_err(|error| format!("{name} {}: {error}", path.display()).into())
}

pub async fn serve(files: &ServeDir, request: Request) -> Response {
    let (parts, _) = request.into_parts();
    let request = Request::from_parts(parts, Body::empty());
    match files.clone().oneshot(request).await {
        Ok(response) => response.map(Body::new),
        Err(never) => match never {},
    }
}
