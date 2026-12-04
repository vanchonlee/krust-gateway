//! Routing of connections and datagrams: which backend they go to.
//!
//! TLS ports route by the SNI of the ClientHello. Tables are chosen like HTTP
//! route tables: the exact hostname, then the longest wildcard covering the
//! name (any depth), then "*". Each table says whether its connections are
//! passed through or terminated, so one port can mix both. TCP and UDP ports
//! have one table each. A table without a usable backend closes the
//! connection (or drops the datagram).

use std::collections::HashMap;

use gw_match::BuildError;
use gw_model::v1alpha1::{L4RouteTable, Protocol, TlsMode, TlsRouteTable, WeightedBackend};

/// The tables of every TLS port.
#[derive(Debug, Default)]
pub(crate) struct TlsTables {
    ports: HashMap<u16, Hosts>,
}

#[derive(Debug, Default)]
struct Hosts {
    exact: HashMap<String, TlsTable>,
    /// Suffixes such as ".example.com", longest first.
    wildcards: Vec<(String, TlsTable)>,
    any: Option<TlsTable>,
}

#[derive(Debug)]
struct TlsTable {
    mode: TlsMode,
    choices: Choices,
}

/// Weighted backends of one table. A `None` backend did not resolve: its
/// share of connections is closed.
#[derive(Debug, Default)]
struct Choices {
    choices: Vec<(Option<String>, u64)>,
    total: u64,
}

impl Choices {
    fn new(backends: &[WeightedBackend]) -> Self {
        let mut c = Choices::default();
        for b in backends.iter().filter(|b| b.weight > 0) {
            let name = (!b.backend_name.is_empty()).then(|| b.backend_name.clone());
            c.choices.push((name, u64::from(b.weight)));
            c.total += u64::from(b.weight);
        }
        c
    }

    /// The Backend name chosen by `random`, or `None` to close.
    fn pick(&self, random: u64) -> Option<&str> {
        if self.total == 0 {
            return None;
        }
        let mut point = random % self.total;
        for (name, weight) in &self.choices {
            if point < *weight {
                return name.as_deref();
            }
            point -= weight;
        }
        None
    }
}

fn port_of(name: &str, port: u32) -> Result<u16, BuildError> {
    u16::try_from(port).map_err(|_| BuildError { table: name.to_string(), reason: format!("port {port} is out of range") })
}

impl TlsTables {
    pub(crate) fn new(tables: impl IntoIterator<Item = TlsRouteTable>) -> Result<Self, BuildError> {
        let mut ports: HashMap<u16, Hosts> = HashMap::new();
        for t in tables {
            let fail = |reason: String| BuildError { table: t.name.clone(), reason };
            let port = port_of(&t.name, t.port)?;
            let mode = t.mode();
            if mode == TlsMode::Unspecified {
                return Err(fail("no TLS mode".into()));
            }
            let table = TlsTable { mode, choices: Choices::new(&t.backends) };
            let host = t.hostname.to_ascii_lowercase();
            let hosts = ports.entry(port).or_default();
            let duplicate = if host == "*" {
                hosts.any.replace(table).is_some()
            } else if let Some(suffix) = host.strip_prefix('*') {
                if !suffix.starts_with('.') || suffix.len() < 2 || suffix.contains('*') {
                    return Err(fail(format!("hostname {host:?} is not a valid wildcard")));
                }
                let dup = hosts.wildcards.iter().any(|(s, _)| s == suffix);
                hosts.wildcards.push((suffix.to_string(), table));
                dup
            } else if host.is_empty() || host.contains('*') {
                return Err(fail(format!("hostname {host:?} is not valid")));
            } else {
                hosts.exact.insert(host.clone(), table).is_some()
            };
            if duplicate {
                return Err(fail("two tables for the same port and hostname".into()));
            }
        }
        for hosts in ports.values_mut() {
            hosts.wildcards.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        }
        Ok(TlsTables { ports })
    }

    /// The mode and Backend name for a connection, or `None` to close it.
    pub(crate) fn route(&self, port: u16, sni: Option<&str>, random: u64) -> Option<(TlsMode, &str)> {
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
                        .map(|(_, t)| t)
                })
                .or(hosts.any.as_ref()),
            None => hosts.any.as_ref(),
        }?;
        Some((table.mode, table.choices.pick(random)?))
    }
}

/// The tables of every TCP and UDP port.
#[derive(Debug, Default)]
pub(crate) struct L4Tables {
    tables: HashMap<(u16, Protocol), Choices>,
}

impl L4Tables {
    pub(crate) fn new(tables: impl IntoIterator<Item = L4RouteTable>) -> Result<Self, BuildError> {
        let mut out = HashMap::new();
        for t in tables {
            let fail = |reason: String| BuildError { table: t.name.clone(), reason };
            let port = port_of(&t.name, t.port)?;
            let protocol = t.protocol();
            if !matches!(protocol, Protocol::Tcp | Protocol::Udp) {
                return Err(fail(format!("protocol {protocol:?} is not TCP or UDP")));
            }
            if out.insert((port, protocol), Choices::new(&t.backends)).is_some() {
                return Err(fail("two tables for the same port and protocol".into()));
            }
        }
        Ok(L4Tables { tables: out })
    }

    /// The Backend name for a connection or datagram, or `None` to close or
    /// drop it.
    pub(crate) fn backend(&self, port: u16, protocol: Protocol, random: u64) -> Option<&str> {
        self.tables.get(&(port, protocol))?.pick(random)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn backends(list: &[(&str, u32)]) -> Vec<WeightedBackend> {
        list.iter().map(|(n, w)| WeightedBackend { backend_name: n.to_string(), weight: *w, ..Default::default() }).collect()
    }

    fn table(host: &str, list: &[(&str, u32)]) -> TlsRouteTable {
        TlsRouteTable {
            name: format!("443/{host}"),
            port: 443,
            hostname: host.into(),
            mode: TlsMode::Passthrough as i32,
            backends: backends(list),
            ..Default::default()
        }
    }

    fn backend<'a>(t: &'a TlsTables, sni: Option<&str>) -> Option<&'a str> {
        t.route(443, sni, 0).map(|(_, b)| b)
    }

    #[test]
    fn picks_exact_then_longest_wildcard_then_any() {
        let t = TlsTables::new([
            table("*", &[]),
            table("*.com", &[("com", 1)]),
            table("*.example.com", &[("wild", 1)]),
            table("abc.example.com", &[("exact", 1)]),
        ])
        .unwrap();
        assert_eq!(backend(&t, Some("abc.example.com")), Some("exact"));
        assert_eq!(backend(&t, Some("x.y.example.com")), Some("wild"));
        assert_eq!(backend(&t, Some("other.com")), Some("com"));
        assert_eq!(backend(&t, Some("example.org")), None, "the * table has no backend");
        assert_eq!(backend(&t, None), None);
        assert_eq!(t.route(8443, Some("abc.example.com"), 0), None, "no tables on that port");
    }

    #[test]
    fn weights_and_unresolved_backends() {
        let t = TlsTables::new([table("*", &[("a", 1), ("", 1), ("zero", 0)])]).unwrap();
        assert_eq!(backend(&t, None), Some("a"));
        assert_eq!(t.route(443, None, 1), None, "the unresolved half is closed");
    }

    #[test]
    fn modes_mix_on_one_port() {
        let mut terminate = table("tls.example.com", &[("plain", 1)]);
        terminate.mode = TlsMode::Terminate as i32;
        let t = TlsTables::new([terminate, table("*", &[("tls", 1)])]).unwrap();
        assert_eq!(t.route(443, Some("tls.example.com"), 0), Some((TlsMode::Terminate, "plain")));
        assert_eq!(t.route(443, Some("abc.example.com"), 0), Some((TlsMode::Passthrough, "tls")));
    }

    #[test]
    fn refuses_bad_tls_tables() {
        let mut no_mode = table("*", &[]);
        no_mode.mode = TlsMode::Unspecified as i32;
        assert!(TlsTables::new([no_mode]).is_err());
        assert!(TlsTables::new([table("a.example", &[]), table("A.example", &[])]).is_err());
        assert!(TlsTables::new([table("*example.com", &[])]).is_err());
    }

    fn l4(port: u32, protocol: Protocol, list: &[(&str, u32)]) -> L4RouteTable {
        L4RouteTable { name: port.to_string(), port, protocol: protocol as i32, backends: backends(list), ..Default::default() }
    }

    #[test]
    fn l4_tables_by_port_and_protocol() {
        let t = L4Tables::new([l4(53, Protocol::Udp, &[("a", 70), ("b", 30), ("c", 0)]), l4(5432, Protocol::Tcp, &[])]).unwrap();
        assert_eq!(t.backend(53, Protocol::Udp, 0), Some("a"));
        assert_eq!(t.backend(53, Protocol::Udp, 69), Some("a"));
        assert_eq!(t.backend(53, Protocol::Udp, 70), Some("b"));
        assert_eq!(t.backend(53, Protocol::Udp, 199), Some("b"));
        assert_eq!(t.backend(53, Protocol::Tcp, 0), None, "no TCP table on 53");
        assert_eq!(t.backend(5432, Protocol::Tcp, 0), None, "no backends");
        assert!(L4Tables::new([l4(53, Protocol::Http, &[])]).is_err());
        assert!(L4Tables::new([l4(53, Protocol::Udp, &[]), l4(53, Protocol::Udp, &[])]).is_err());
        assert!(L4Tables::new([l4(70000, Protocol::Tcp, &[])]).is_err());
    }
}
