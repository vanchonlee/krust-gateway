//! Misdirected requests (HTTP 421) on HTTPS ports.
//!
//! Listeners that share an HTTPS port are told apart by hostname. The TLS
//! SNI selects one of them, and so does the request's Host. A client that
//! reuses a connection for another host (HTTP/2 connection coalescing, or a
//! Host that does not match the SNI) would otherwise be served by a listener
//! its handshake was not for, with that listener's certificate and routes.

use std::collections::HashMap;

use gw_model::v1alpha1::Listener;

/// The listener hostnames of every HTTPS port, "*" for a listener without
/// one.
#[derive(Debug, Default)]
pub(crate) struct ListenerHosts {
    by_port: HashMap<u16, Vec<String>>,
}

impl ListenerHosts {
    pub(crate) fn new(listeners: &[Listener]) -> Self {
        let mut by_port = HashMap::new();
        for l in listeners {
            let Ok(port) = u16::try_from(l.port) else { continue };
            if !l.hostnames.is_empty() {
                by_port.insert(port, l.hostnames.iter().map(|h| h.to_ascii_lowercase()).collect());
            }
        }
        Self { by_port }
    }

    /// Whether a request with this Host, on a connection whose handshake
    /// sent this SNI, is for another listener than the handshake. Without an
    /// SNI or a Host nothing is compared.
    pub(crate) fn misdirected(&self, port: u16, sni: Option<&str>, host: Option<&str>) -> bool {
        let (Some(hosts), Some(sni), Some(host)) = (self.by_port.get(&port), sni, host) else {
            return false;
        };
        let sni = sni.trim_end_matches('.').to_ascii_lowercase();
        listener_for(hosts, &sni) != listener_for(hosts, host)
    }
}

/// The listener a name selects: the one with that exact hostname, else the
/// one with the longest matching wildcard ("*.example.com" matches any name
/// ending in ".example.com"), else the one without a hostname.
fn listener_for<'a>(hosts: &'a [String], name: &str) -> Option<&'a str> {
    if let Some(h) = hosts.iter().find(|h| *h == name) {
        return Some(h);
    }
    let wildcard = hosts
        .iter()
        .filter(|h| h.strip_prefix('*').is_some_and(|suffix| suffix.starts_with('.') && name.ends_with(suffix)))
        .max_by_key(|h| h.len());
    wildcard.or_else(|| hosts.iter().find(|h| *h == "*")).map(String::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hosts(names: &[&str]) -> ListenerHosts {
        let l = Listener { port: 443, hostnames: names.iter().map(|s| s.to_string()).collect(), ..Default::default() };
        ListenerHosts::new(&[l])
    }

    #[test]
    fn host_must_select_the_listener_of_the_sni() {
        // The listeners of the upstream conformance test.
        let h = hosts(&["*", "second-example.org", "*.wildcard.org", "fourth-example.wildcard.org"]);
        let cases = [
            ("example.org", "example.org", false),
            ("example.org", "second-example.org", true),
            ("example.org", "unknown-example.org", false),
            ("second-example.org", "second-example.org", false),
            ("second-example.org", "example.org", true),
            ("second-example.org", "unknown-example.org", true),
            ("third-example.wildcard.org", "third-example.wildcard.org", false),
            ("third-example.wildcard.org", "fith-example.wildcard.org", false),
            ("third-example.wildcard.org", "fourth-example.wildcard.org", true),
            ("third-example.wildcard.org", "second-example.org", true),
            ("fourth-example.wildcard.org", "fourth-example.wildcard.org", false),
            ("fourth-example.wildcard.org", "fith-example.wildcard.org", true),
            ("unknown-example.org", "example.org", false),
            ("Second-Example.org.", "second-example.org", false),
        ];
        for (sni, host, want) in cases {
            assert_eq!(h.misdirected(443, Some(sni), Some(host)), want, "sni {sni}, host {host}");
        }
    }

    #[test]
    fn nothing_to_compare() {
        let h = hosts(&["a.example.com", "b.example.com"]);
        assert!(!h.misdirected(443, None, Some("b.example.com")));
        assert!(!h.misdirected(443, Some("a.example.com"), None));
        assert!(!h.misdirected(8443, Some("a.example.com"), Some("b.example.com")));
        // Neither selects a listener: routing answers 404.
        assert!(!h.misdirected(443, Some("x.example.com"), Some("y.example.com")));
        assert!(h.misdirected(443, Some("x.example.com"), Some("a.example.com")));
    }
}
