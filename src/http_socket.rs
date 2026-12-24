use std::fs::{self, Permissions};
use std::io;
use std::os::fd::AsFd;
use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    extract::Request,
    middleware::{self, Next},
    Router,
};
use tokio::{net::UnixListener, time::Instant};

pub fn from_stdin(path: &Path) -> io::Result<UnixListener> {
    let fd = io::stdin().as_fd().try_clone_to_owned()?;
    let listener = std::os::unix::net::UnixListener::from(fd);
    if listener.local_addr()?.as_pathname() != Some(path) {
        return Err(io::Error::other(format!(
            "activation socket must match auth_sock: {}",
            path.display()
        )));
    }
    listener.set_nonblocking(true)?;
    UnixListener::from_std(listener)
}

pub async fn serve_activated(
    listener: UnixListener,
    app: Router,
    idle_timeout: Duration,
) -> io::Result<()> {
    let last_request = Arc::new(Mutex::new(Instant::now()));
    let activity = Arc::clone(&last_request);
    let app = app.layer(middleware::from_fn(move |request: Request, next: Next| {
        *activity.lock().unwrap() = Instant::now();
        next.run(request)
    }));
    axum::serve(listener, app)
        .with_graceful_shutdown(wait_until_idle(last_request, idle_timeout))
        .await
}

async fn wait_until_idle(last_request: Arc<Mutex<Instant>>, timeout: Duration) {
    loop {
        let deadline = *last_request.lock().unwrap() + timeout;
        tokio::time::sleep_until(deadline).await;
        if last_request.lock().unwrap().elapsed() >= timeout {
            return;
        }
    }
}

pub fn bind(path: &Path) -> io::Result<UnixListener> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("missing HTTP socket directory"))?;
    let directory = fs::metadata(parent)?;
    if !directory.is_dir() {
        return Err(io::Error::other("HTTP socket parent must be a directory"));
    }
    let mode = socket_mode(directory.mode())?;
    let listener = UnixListener::bind(path)?;
    if let Err(error) = set_permissions(path, directory.gid(), mode) {
        drop(listener);
        let _ = fs::remove_file(path);
        return Err(error);
    }
    Ok(listener)
}

fn socket_mode(directory_mode: u32) -> io::Result<u32> {
    match directory_mode & 0o777 {
        0o700 => Ok(0o600),
        0o750 => Ok(0o660),
        _ => Err(io::Error::other(
            "HTTP socket directory must have mode 0700 (private) or 0750 (group access)",
        )),
    }
}

fn set_permissions(path: &Path, group: u32, mode: u32) -> io::Result<()> {
    if mode == 0o660 && fs::symlink_metadata(path)?.gid() != group {
        chown(path, None, Some(group))?;
    }
    fs::set_permissions(path, Permissions::from_mode(mode))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_owner_only_or_group_traversal() {
        assert_eq!(socket_mode(0o700).unwrap(), 0o600);
        assert_eq!(socket_mode(0o750).unwrap(), 0o660);
        assert_eq!(socket_mode(0o2750).unwrap(), 0o660);
        for mode in [0o755, 0o770, 0o777] {
            assert!(socket_mode(mode).is_err(), "{mode:o}");
        }
    }

    #[test]
    fn updates_path_to_explicit_socket_mode() {
        let directory =
            std::env::temp_dir().join(format!("passkeyd-mode-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&directory).unwrap();
        let path = directory.join("mode-check");
        let file = fs::File::create_new(&path).unwrap();
        let group = file.metadata().unwrap().gid();
        for mode in [0o600, 0o660] {
            set_permissions(&path, group, mode).unwrap();
            let metadata = file.metadata().unwrap();
            assert_eq!(metadata.mode() & 0o777, mode);
            assert_eq!(metadata.gid(), group);
        }
        fs::remove_dir_all(directory).unwrap();
    }
}
