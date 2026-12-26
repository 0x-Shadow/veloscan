//! Central scope policy: the ONE place that decides what may be touched.
//!
//! Every network operation (builtin HTTP, TCP probes, external adapters,
//! step runner) must pass through here. Scope entries come from the
//! operator-supplied target URLs — nothing else is in scope, ever.
//! Redirects are disabled at the HTTP layer so a target cannot bounce a
//! check outside its own origin.

use url::Url;

#[derive(Debug, Clone)]
pub struct ScopeEntry {
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, Default)]
pub struct ScopePolicy {
    entries: Vec<ScopeEntry>,
}

impl ScopePolicy {
    pub fn from_urls(urls: &[Url]) -> Self {
        let entries = urls
            .iter()
            .filter_map(|u| {
                let host = u.host_str()?.to_lowercase();
                let port = u.port_or_known_default().unwrap_or(80);
                Some(ScopeEntry {
                    scheme: u.scheme().to_lowercase(),
                    host,
                    port,
                })
            })
            .collect();
        Self { entries }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Exact-origin check for HTTP-style operations.
    pub fn allows_url(&self, url: &Url) -> bool {
        let Some(host) = url.host_str() else {
            return false;
        };
        let host = host.to_lowercase();
        let port = url.port_or_known_default().unwrap_or(80);
        self.entries
            .iter()
            .any(|e| e.host == host && e.scheme == url.scheme().to_lowercase() && e.port == port)
    }

    /// Host-level check for TCP discovery on an in-scope host.
    pub fn allows_host(&self, host: &str) -> bool {
        let host = host.to_lowercase();
        self.entries.iter().any(|e| e.host == host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_listed_origins_are_allowed() {
        let urls = vec![Url::parse("http://127.0.0.1:8000/").unwrap()];
        let scope = ScopePolicy::from_urls(&urls);
        assert!(scope.allows_url(&Url::parse("http://127.0.0.1:8000/x").unwrap()));
        assert!(!scope.allows_url(&Url::parse("http://127.0.0.1:9000/").unwrap()));
        assert!(!scope.allows_url(&Url::parse("http://example.com/").unwrap()));
        assert!(scope.allows_host("127.0.0.1"));
        assert!(!scope.allows_host("example.com"));
    }
}
