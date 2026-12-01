use std::{fs, path::Path};

use super::Error;

pub struct Pages {
    pub login: String,
    pub register: String,
}

impl Pages {
    pub fn load(htdocs: &Path, name: &str) -> Result<Self, Error> {
        let escaped_name = name
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&#39;");
        let read = |name| -> Result<String, Error> {
            let path = htdocs.join(name);
            let text = fs::read_to_string(&path)
                .map_err(|error| format!("read {}: {error}", path.display()))?;
            Ok(text.replace("{{service}}", &escaped_name))
        };
        Ok(Self {
            login: read("login.html")?,
            register: read("register.html")?,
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
