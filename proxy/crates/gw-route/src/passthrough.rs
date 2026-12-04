//! TLS passthrough routing: which backend a TLS connection goes to, from the
//! listener port and the SNI of its ClientHello.
//!
//! Tables are chosen like HTTP route tables: the exact hostname, then the
//! longest wildcard covering the name (any depth), then "*". A table without
//! a usable backend closes the connection.

use std::collections::HashMap;

use gw_match::BuildError;
use gw_model::v1alpha1::{TlsMode, TlsRouteTable};

/// The passthrough tables of every TLS port.
#[derive(Debug, Default)]
pub(crate) struct Tables {
    ports: HashMap<u16, Hosts>,
}

#[derive(Debug, Default)]
struct Hosts {
    exact: HashMap<String, Choices>,
    /// Suffixes such as ".example.com", longest first.
    wildcards: Vec<(String, Choices)>,
    any: Option<Choices>,
}

/// Weighted backends of one table. A `None` backend did not resolve: its
/// share of connections is closed.
#[derive(Debug, Default)]
struct Choices {
    choices: Vec<(Option<String>, u64)>,
    total: u64,
}

impl Tables {
    pub(crate) fn new(tables: impl IntoIterator<Item = TlsRouteTable>) -> Result<Self, BuildError> {
        let mut ports: HashMap<u16, Hosts> = HashMap::new();
        for t in tables {
            let fail = |reason: String| BuildError { table: t.name.clone(), reason };
            let port = u16::try_from(t.port).map_err(|_| fail(format!("port {} is out of range", t.port)))?;
            if t.mode() != TlsMode::Passthrough {
                return Err(fail(format!("TLS mode {:?} is not supported", t.mode())));
            }
            let mut c = Choices::default();
            for b in &t.backends {
                if b.weight == 0 {
                    continue;
                }
                let name = (!b.backend_name.is_empty()).then(|| b.backend_name.clone());
                c.choices.push((name, u64::from(b.weight)));
                c.total += u64::from(b.weight);
            }
            let host = t.hostname.to_ascii_lowercase();
            let hosts = ports.entry(port).or_default();
            let duplicate = if host == "*" {
                hosts.any.replace(c).is_some()
            } else if let Some(suffix) = host.strip_prefix('*') {
                if !suffix.starts_with('.') || suffix.len() < 2 || suffix.contains('*') {
                    return Err(fail(format!("hostname {host:?} is not a valid wildcard")));
                }
                let dup = hosts.wildcards.iter().any(|(s, _)| s == suffix);
                hosts.wildcards.push((suffix.to_string(), c));
                dup
            } else if host.is_empty() || host.contains('*') {
                return Err(fail(format!("hostname {host:?} is not valid")));
            } else {
                hosts.exact.insert(host.clone(), c).is_some()
            };
            if duplicate {
                return Err(fail("two tables for the same port and hostname".into()));
            }
        }
        for hosts in ports.values_mut() {
            hosts.wildcards.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        }
        Ok(Tables { ports })
    }

    /// The Backend name for a connection, or `None` to close it.
    pub(crate) fn backend(&self, port: u16, sni: Option<&str>, random: u64) -> Option<&str> {
        let hosts = self.ports.get(&port)?;
        let table = match sni {
            Some(name) => hosts
                .exact
                .get(name)
                .or_else(|| {
                    hosts
                        .wildcards
                        .iter()
                        .find(|(suffix, _)| name.len() > suffix.len() && name.ends_with(suffix.as_str()))
                        .map(|(_, c)| c)
                })
                .or(hosts.any.as_ref()),
            None => hosts.any.as_ref(),
        }?;
        if table.total == 0 {
            return None;
        }
        let mut point = random % table.total;
        for (name, weight) in &table.choices {
            if point < *weight {
                return name.as_deref();
            }
            point -= weight;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gw_model::v1alpha1::WeightedBackend;

    fn table(host: &str, backends: &[(&str, u32)]) -> TlsRouteTable {
        TlsRouteTable {
            name: format!("443/{host}"),
            port: 443,
            hostname: host.into(),
            mode: TlsMode::Passthrough as i32,
            backends: backends
                .iter()
                .map(|(n, w)| WeightedBackend { backend_name: n.to_string(), weight: *w, ..Default::default() })
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn picks_exact_then_longest_wildcard_then_any() {
        let t = Tables::new([
            table("*", &[]),
            table("*.com", &[("com", 1)]),
            table("*.example.com", &[("wild", 1)]),
            table("abc.example.com", &[("exact", 1)]),
        ])
        .unwrap();
        let pick = |sni| t.backend(443, sni, 0);
        assert_eq!(pick(Some("abc.example.com")), Some("exact"));
        assert_eq!(pick(Some("x.y.example.com")), Some("wild"));
        assert_eq!(pick(Some("other.com")), Some("com"));
        assert_eq!(pick(Some("example.org")), None, "the * table has no backend");
        assert_eq!(pick(None), None);
        assert_eq!(t.backend(8443, Some("abc.example.com"), 0), None, "no tables on that port");
    }

    #[test]
    fn weights_and_unresolved_backends() {
        let t = Tables::new([table("*", &[("a", 1), ("", 1), ("zero", 0)])]).unwrap();
        assert_eq!(t.backend(443, None, 0), Some("a"));
        assert_eq!(t.backend(443, None, 1), None, "the unresolved half is closed");
    }

    #[test]
    fn refuses_terminate_and_duplicates() {
        let mut terminate = table("*", &[]);
        terminate.mode = TlsMode::Terminate as i32;
        assert!(Tables::new([terminate]).is_err());
        assert!(Tables::new([table("a.example", &[]), table("A.example", &[])]).is_err());
    }
}
