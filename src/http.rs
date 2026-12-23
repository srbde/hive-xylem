//! Shared HTTP hardening: node URL validation, a response size cap and a redirect-free client.

use crate::errors::XylemError;
use std::net::IpAddr;
use std::time::Duration;

/// Default cap on a single JSON-RPC response body (32 MiB, enough for a 200-block batch).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

/// Build the `reqwest` client used for all node traffic.
///
/// Redirects are never followed: a node that answers a signed-transaction POST with a redirect
/// would otherwise forward it to a host the caller never configured.
pub(crate) fn build_http_client(
    timeout: Duration,
    connect_timeout: Option<Duration>,
    user_agent: Option<&str>,
) -> Result<reqwest::Client, XylemError> {
    let mut b = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none());
    if let Some(c) = connect_timeout {
        b = b.connect_timeout(c);
    }
    if let Some(ua) = user_agent {
        b = b.user_agent(ua);
    }
    b.build().map_err(|e| XylemError::HttpError(e.to_string()))
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

/// Check node URLs: `https` always; plain `http` only for loopback hosts unless `allow_insecure`;
/// any other scheme, or an unparseable URL, is rejected.
pub fn validate_node_urls(nodes: &[String], allow_insecure: bool) -> Result<(), XylemError> {
    for n in nodes {
        let url = reqwest::Url::parse(n.trim())
            .map_err(|e| XylemError::ConfigError(format!("unparseable node URL `{n}`: {e}")))?;
        let host = url.host_str().unwrap_or("");
        match url.scheme() {
            "https" => {}
            "http" if allow_insecure || is_loopback_host(host) => {}
            "http" => {
                return Err(XylemError::ConfigError(format!(
                "refusing plain-http node `{host}`: use https, a localhost node, or allow_insecure"
            )))
            }
            other => {
                return Err(XylemError::ConfigError(format!(
                    "unsupported node URL scheme `{other}` for host `{host}`"
                )))
            }
        }
    }
    Ok(())
}

/// Why [`read_body_capped`] returned no body.
#[derive(Debug)]
pub(crate) enum BodyError {
    TooLarge(usize),
    Read(reqwest::Error),
}

impl From<BodyError> for XylemError {
    fn from(e: BodyError) -> Self {
        match e {
            BodyError::TooLarge(max) => {
                XylemError::HttpError(format!("response body exceeded {max} byte cap"))
            }
            BodyError::Read(e) => XylemError::HttpError(e.to_string()),
        }
    }
}

/// Read a response body, giving up as soon as it is known to exceed `max_bytes`.
pub(crate) async fn read_body_capped(
    resp: &mut reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, BodyError> {
    if resp
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(BodyError::TooLarge(max_bytes));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(BodyError::Read)? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(BodyError::TooLarge(max_bytes));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn https_always_ok_http_only_loopback_unless_allowed() {
        assert!(validate_node_urls(&v(&["https://api.hive.blog"]), false).is_ok());
        assert!(
            validate_node_urls(&v(&["http://127.0.0.1:8091", "http://localhost"]), false).is_ok()
        );
        assert!(validate_node_urls(&v(&["http://[::1]:8091"]), false).is_ok());
        assert!(validate_node_urls(&v(&["http://api.hive.blog"]), false).is_err());
        assert!(validate_node_urls(&v(&["http://api.hive.blog"]), true).is_ok());
        assert!(validate_node_urls(&v(&["ftp://api.hive.blog"]), true).is_err());
        assert!(validate_node_urls(&v(&["not a url"]), true).is_err());
    }
}
