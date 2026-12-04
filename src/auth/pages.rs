use std::{fs, path::Path};

use super::Error;

pub struct Pages {
    pub login: String,
    pub register: String,
    pub error: String,
}

impl Pages {
    pub fn load(htdocs: &Path, name: &str) -> Result<Self, Error> {
        let escaped_name = escape_html(name);
        let read = |name| -> Result<String, Error> {
            let path = htdocs.join(name);
            let text = fs::read_to_string(&path)
                .map_err(|error| format!("read {}: {error}", path.display()))?;
            Ok(text.replace("{{service}}", &escaped_name))
        };
        let path = htdocs.join("error.html");
        let error = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                include_str!("../../htdocs/error.html").to_owned()
            }
            Err(error) => return Err(format!("read {}: {error}", path.display()).into()),
        };
        Ok(Self {
            login: read("login.html")?,
            register: read("register.html")?,
            error: error.replace("{{service}}", &escaped_name),
        })
    }

    #[cfg(test)]
    pub fn for_test(name: &str) -> Self {
        Self::load(
            Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/htdocs")),
            name,
        )
        .unwrap()
    }
}

pub(super) fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
