use webauthn_rs::prelude::Url;

use super::Error;

pub struct Origin {
    url: Url,
    value: String,
}

impl Origin {
    pub fn parse(input: &str) -> Result<Self, Error> {
        let invalid = "origin must be an HTTPS origin with a domain and optional port";
        let authority = input.strip_prefix("https://").ok_or(invalid)?;
        let authority = authority.strip_suffix('/').unwrap_or(authority);
        if authority.is_empty()
            || authority.contains(['/', '\\', '?', '#', '@'])
            || authority
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(invalid.into());
        }
        let url = Url::parse(input)?;
        if url.domain().is_none() {
            return Err(invalid.into());
        }
        let value = url.origin().ascii_serialization();
        Ok(Self { url, value })
    }

    pub fn as_str(&self) -> &str {
        &self.value
    }

    pub fn url(&self) -> &Url {
        &self.url
    }

    pub fn host(&self) -> &str {
        self.url.domain().expect("validated HTTPS domain")
    }

    pub fn authority(&self) -> &str {
        self.value
            .strip_prefix("https://")
            .expect("validated HTTPS scheme")
    }

    pub fn port(&self) -> u16 {
        self.url.port().unwrap_or(443)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_https_and_preserves_nondefault_port() {
        let origin = Origin::parse("https://Testapp.example.com:9443/").unwrap();
        assert_eq!(origin.as_str(), "https://testapp.example.com:9443");
        assert_eq!(origin.host(), "testapp.example.com");
        assert_eq!(origin.authority(), "testapp.example.com:9443");
        assert_eq!(origin.port(), 9443);
        assert_eq!(
            Origin::parse("https://testapp.example.com:443")
                .unwrap()
                .port(),
            443
        );
        for value in [
            "http://testapp.example.com",
            "https://127.0.0.1",
            "https://testapp.example.com/login",
            "https://testapp.example.com?",
            "https://user@testapp.example.com",
        ] {
            assert!(Origin::parse(value).is_err(), "{value}");
        }
    }
}
