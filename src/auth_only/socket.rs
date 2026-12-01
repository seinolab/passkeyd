use std::path::{Path, PathBuf};

use super::valid_project;
use crate::Error;

pub struct SocketTemplate {
    base: PathBuf,
    tail: PathBuf,
}

impl SocketTemplate {
    pub fn parse(pattern: &str) -> Result<Self, Error> {
        let invalid = "auth-only app_sock must be absolute and contain one {project} path segment";
        let (base, tail) = pattern.split_once("{project}").ok_or(invalid)?;
        if !Path::new(base).is_absolute()
            || !base.ends_with('/')
            || !tail.starts_with('/')
            || base.contains(['{', '}'])
            || tail.contains(['{', '}'])
            || pattern.split('/').any(|part| matches!(part, "." | ".."))
        {
            return Err(invalid.into());
        }
        let tail = tail.trim_start_matches('/');
        if tail.is_empty() || tail.ends_with('/') {
            return Err(invalid.into());
        }
        Ok(Self {
            base: PathBuf::from(base),
            tail: PathBuf::from(tail),
        })
    }

    pub fn resolve(&self, project: &str) -> Option<PathBuf> {
        valid_project(project).then(|| self.base.join(project).join(&self.tail))
    }
}
