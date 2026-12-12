use std::time::Duration;

use reqwest::Client;
use url::Url;

use crate::error::{LpError, Result};

pub const DEFAULT_BASE_URL: &str = "https://lastpass.com";
pub const USER_AGENT: &str = concat!("LastPass-CLI/1.6.1 LPVault/", env!("CARGO_PKG_VERSION"));

/// Async HTTPS client for LastPass API endpoints.
///
/// Uses `rustls` with native OS root certificates (compatible with GlobalSign R46/E46)
/// and enforces strict `*.lastpass.com` / `*.lastpass.eu` host allowlisting on dynamic server redirects.
#[derive(Clone, Debug)]
pub struct LastPassClient {
    http: Client,
    base_url: Url,
    allow_custom_hosts_for_tests: bool,
}

impl LastPassClient {
    /// Create a production client talking to `https://lastpass.com`.
    pub fn new() -> Result<Self> {
        Self::with_base_url(DEFAULT_BASE_URL, false)
    }

    /// Create a client pinned to a custom base URL (e.g. a local `wiremock` test server).
    pub fn with_base_url(base_url: &str, allow_custom_hosts_for_tests: bool) -> Result<Self> {
        let parsed = Url::parse(base_url)
            .map_err(|e| LpError::Auth(format!("invalid LastPass base URL '{base_url}': {e}")))?;

        let http = Client::builder()
            .user_agent(USER_AGENT)
            .cookie_store(true)
            .min_tls_version(reqwest::tls::Version::TLS_1_2)
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(95)) // Accommodates out-of-band push approval wait
            .build()?;

        Ok(Self {
            http,
            base_url: parsed,
            allow_custom_hosts_for_tests,
        })
    }

    pub fn http(&self) -> &Client {
        &self.http
    }

    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    /// Resolve a relative endpoint path (e.g. `"login.php"`) against either a redirected
    /// LastPass server host or the client's configured `base_url`.
    pub fn endpoint_url(&self, server_override: Option<&str>, path: &str) -> Result<Url> {
        let base = match server_override {
            Some(host) if !host.trim().is_empty() => {
                let host = host.trim();
                if !self.allow_custom_hosts_for_tests && !is_allowed_lastpass_host(host) {
                    return Err(LpError::InvalidRedirectHost(host.to_string()));
                }
                let scheme = self.base_url.scheme();
                let url_str = if host.starts_with("http://") || host.starts_with("https://") {
                    host.to_string()
                } else {
                    format!("{scheme}://{host}")
                };
                Url::parse(&url_str)
                    .map_err(|_| LpError::InvalidRedirectHost(host.to_string()))?
            }
            _ => self.base_url.clone(),
        };

        base.join(path)
            .map_err(|e| LpError::Auth(format!("failed to construct URL for '{path}': {e}")))
    }
}

/// Strict SSRF / credential-exfiltration guard: only allow `lastpass.com` / `lastpass.eu`
/// or their subdomains with safe ASCII hostname characters.
pub fn is_allowed_lastpass_host(host: &str) -> bool {
    let host = host.trim().to_ascii_lowercase();
    if host.is_empty() || host.contains('/') || host.contains('@') || host.contains(':') {
        return false;
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return false;
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    host == "lastpass.com"
        || host.ends_with(".lastpass.com")
        || host == "lastpass.eu"
        || host.ends_with(".lastpass.eu")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_valid_lastpass_hosts() {
        assert!(is_allowed_lastpass_host("lastpass.com"));
        assert!(is_allowed_lastpass_host("lastpass.eu"));
        assert!(is_allowed_lastpass_host("eu.lastpass.com"));
        assert!(is_allowed_lastpass_host("vault-01.us.lastpass.com"));
    }

    #[test]
    fn rejects_malicious_redirect_hosts() {
        assert!(!is_allowed_lastpass_host("evil-lastpass.com"));
        assert!(!is_allowed_lastpass_host("lastpass.com.evil.org"));
        assert!(!is_allowed_lastpass_host("lastpass.com@evil.org"));
        assert!(!is_allowed_lastpass_host("127.0.0.1"));
        assert!(!is_allowed_lastpass_host("localhost:8080"));
        assert!(!is_allowed_lastpass_host(""));
    }
}
