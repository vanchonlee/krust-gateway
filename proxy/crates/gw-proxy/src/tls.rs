//! Downstream TLS for HTTPS listeners and TLS listeners in terminate mode.
//! Certificates arrive over xDS and are chosen per handshake from the
//! client's SNI, so a certificate change needs no restart. Client
//! certificates (Gateway `spec.tls.frontend`) are asked for and checked per
//! handshake too, against the port's CA bundle.

use std::collections::HashMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use gw_model::v1alpha1::{Cert, ClientValidationMode, Listener};
use log::warn;
use pingora::listeners::TlsAccept;
use pingora::protocols::tls::TlsRef;
use pingora::tls::error::ErrorStack;
use pingora::tls::ext;
use pingora::tls::pkey::{PKey, Private};
use pingora::tls::ssl::{AlpnError, NameType, SslAcceptor, SslMethod, SslVerifyMode, select_next_proto};
use pingora::tls::x509::X509;
use pingora::tls::x509::store::X509StoreBuilder;

/// A parsed certificate chain and its key.
pub struct Loaded {
    pub name: String,
    dns_names: Vec<String>,
    chain: Vec<X509>,
    key: PKey<Private>,
}

/// The certificates of every port that terminates TLS, in the listener's
/// order, and the client certificate validation of the ports that have one.
#[derive(Default)]
pub struct CertStore {
    by_port: HashMap<u16, Vec<Arc<Loaded>>>,
    clients: HashMap<u16, ClientCas>,
}

/// How a port checks client certificates.
pub struct ClientCas {
    cas: Vec<X509>,
    /// AllowInsecureFallback: ask for a certificate but accept the handshake
    /// without one, or with one that does not verify.
    insecure_fallback: bool,
}

impl CertStore {
    /// Parses the certificates and assigns them to listener ports. A
    /// certificate that does not parse fails the update, so it is refused and
    /// the previous store stays in use. A name no Cert provides is skipped:
    /// xDS delivers each type on its own, so a Listener can arrive before the
    /// Certs it names.
    pub fn new(listeners: &[Listener], certs: Vec<Cert>) -> Result<Self, String> {
        let mut loaded = HashMap::new();
        for c in certs {
            let chain = X509::stack_from_pem(&c.cert_chain_pem).map_err(|e| format!("cert {}: {e}", c.name))?;
            if chain.is_empty() {
                return Err(format!("cert {}: no certificate in the chain", c.name));
            }
            let key = PKey::private_key_from_pem(&c.private_key_pem).map_err(|e| format!("cert {}: key: {e}", c.name))?;
            let dns_names = c.dns_names.iter().map(|n| n.to_ascii_lowercase()).collect();
            loaded.insert(c.name.clone(), Arc::new(Loaded { name: c.name, dns_names, chain, key }));
        }
        let mut by_port = HashMap::new();
        let mut clients = HashMap::new();
        for l in listeners {
            let port = u16::try_from(l.port).map_err(|_| format!("listener {}: port {} out of range", l.name, l.port))?;
            let mut certs = Vec::with_capacity(l.cert_names.len());
            for n in &l.cert_names {
                match loaded.get(n) {
                    Some(c) => certs.push(c.clone()),
                    None => warn!("listener {}: the controller sent no cert {n}", l.name),
                }
            }
            if !certs.is_empty() {
                by_port.insert(port, certs);
            }
            if let Some(v) = &l.client_validation {
                // The controller does not serve a listener whose CA
                // references are all invalid, so an empty bundle is a bug:
                // refusing it keeps the previous, working store.
                let cas = X509::stack_from_pem(&v.ca_bundle_pem).map_err(|e| format!("listener {}: client CA: {e}", l.name))?;
                if cas.is_empty() {
                    return Err(format!("listener {}: client validation without a CA certificate", l.name));
                }
                let insecure_fallback = v.mode() == ClientValidationMode::AllowInsecureFallback;
                clients.insert(port, ClientCas { cas, insecure_fallback });
            }
        }
        Ok(Self { by_port, clients })
    }

    /// The certificate for a handshake on `port`.
    pub fn select(&self, port: u16, sni: Option<&str>) -> Option<&Arc<Loaded>> {
        choose(self.by_port.get(&port)?, |c| &c.dns_names, sni)
    }
}

/// Picks the certificate whose DNS names match the SNI exactly, then one with
/// a matching wildcard, then the first one.
fn choose<'a, T>(certs: &'a [T], names: impl Fn(&T) -> &[String], sni: Option<&str>) -> Option<&'a T> {
    if let Some(sni) = sni {
        let sni = sni.trim_end_matches('.').to_ascii_lowercase();
        if let Some(c) = certs.iter().find(|c| names(c).contains(&sni)) {
            return Some(c);
        }
        if let Some(c) = certs.iter().find(|c| names(c).iter().any(|n| wildcard_matches(n, &sni))) {
            return Some(c);
        }
    }
    certs.first()
}

/// "*.example.com" matches exactly one label in front of "example.com".
fn wildcard_matches(pattern: &str, host: &str) -> bool {
    let Some(suffix) = pattern.strip_prefix("*.") else { return false };
    matches!(host.split_once('.'), Some((label, rest)) if !label.is_empty() && rest == suffix)
}

/// The TLS settings of an HTTPS port, as Pingora's own listener has them
/// (`TlsSettings::with_callbacks` and `enable_h2`): Mozilla's intermediate
/// profile, and HTTP/2 if the client offers it, else HTTP/1.1. The
/// certificate comes from [`SniCerts`] during the handshake.
pub fn https_acceptor() -> SslAcceptor {
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).expect("TLS acceptor");
    builder.set_alpn_select_callback(|_, offered| {
        // A client that offers neither goes on without ALPN, and gets HTTP/1.1.
        select_next_proto(b"\x02h2\x08http/1.1", offered).ok_or(AlpnError::NOACK)
    });
    builder.build()
}

/// Supplies the certificate during the handshake of one HTTPS or TLS port.
pub struct SniCerts {
    pub port: u16,
    pub store: Arc<ArcSwap<CertStore>>,
}

/// The SNI of a downstream handshake, kept in the connection's TLS digest
/// for the 421 check (see `Config::misdirected`).
pub struct Sni(pub String);

#[async_trait]
impl TlsAccept for SniCerts {
    async fn handshake_complete_callback(&self, ssl: &TlsRef) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        Some(Arc::new(Sni(ssl.servername(NameType::HOST_NAME)?.to_owned())))
    }

    async fn certificate_callback(&self, ssl: &mut TlsRef) {
        let store = self.store.load();
        let sni = ssl.servername(NameType::HOST_NAME).map(str::to_owned);
        let Some(cert) = store.select(self.port, sni.as_deref()) else {
            // The handshake fails without a certificate.
            warn!("port {}: no certificate for SNI {sni:?}", self.port);
            return;
        };
        if let Err(e) = use_cert(ssl, cert) {
            warn!("port {}: using cert {}: {e}", self.port, cert.name);
        }
        if let Some(v) = store.clients.get(&self.port)
            && let Err(e) = verify_clients(ssl, v)
        {
            // Without the CA store every client certificate would fail, so
            // refuse the handshake rather than serve with the wrong check.
            warn!("port {}: client certificate validation: {e}", self.port);
            ssl.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
        }
    }
}

/// Asks the client for a certificate and checks it against the port's CAs.
fn verify_clients(ssl: &mut TlsRef, v: &ClientCas) -> Result<(), ErrorStack> {
    let mut store = X509StoreBuilder::new()?;
    for ca in &v.cas {
        store.add_cert(ca.clone())?;
    }
    ssl.set_verify_cert_store(store.build())?;
    if v.insecure_fallback {
        ssl.set_verify_callback(SslVerifyMode::PEER, |_, _| true);
    } else {
        ssl.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
    }
    Ok(())
}

fn use_cert(ssl: &mut TlsRef, c: &Loaded) -> Result<(), ErrorStack> {
    ext::ssl_use_certificate(ssl, &c.chain[0])?;
    for intermediate in &c.chain[1..] {
        ext::ssl_add_chain_cert(ssl, intermediate)?;
    }
    ext::ssl_use_private_key(ssl, &c.key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(ns: &[&str]) -> Vec<String> {
        ns.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn exact_then_wildcard_then_first() {
        let certs = vec![names(&["default.example"]), names(&["*.example.com"]), names(&["a.example.com"])];
        let pick = |sni| choose(&certs, |c| c, sni).map(|c| c[0].as_str());
        assert_eq!(pick(Some("a.example.com")), Some("a.example.com"));
        assert_eq!(pick(Some("A.Example.com.")), Some("a.example.com"));
        assert_eq!(pick(Some("b.example.com")), Some("*.example.com"));
        assert_eq!(pick(Some("x.b.example.com")), Some("default.example"));
        assert_eq!(pick(Some("example.com")), Some("default.example"));
        assert_eq!(pick(None), Some("default.example"));
        assert_eq!(choose(&Vec::<Vec<String>>::new(), |c| c, Some("a")), None);
    }

    const CHAIN: &[u8] = include_bytes!("../testdata/cert.pem");
    const KEY: &[u8] = include_bytes!("../testdata/key.pem");

    fn cert(name: &str, chain: &[u8]) -> Cert {
        Cert {
            name: name.into(),
            cert_chain_pem: chain.to_vec(),
            private_key_pem: KEY.to_vec(),
            dns_names: vec!["example.org".into()],
        }
    }

    fn listener(port: u32, certs: &[&str]) -> Listener {
        Listener { name: port.to_string(), port, cert_names: names(certs), ..Default::default() }
    }

    #[test]
    fn store_assigns_certs_to_ports() {
        let store = CertStore::new(&[listener(443, &["ns/a"]), listener(80, &[])], vec![cert("ns/a", CHAIN)]).unwrap();
        assert_eq!(store.select(443, Some("example.org")).map(|c| c.name.as_str()), Some("ns/a"));
        assert!(store.select(80, None).is_none());
    }

    #[test]
    fn store_reads_client_validation() {
        use gw_model::v1alpha1::ClientValidation;
        let mut l = listener(443, &["ns/a"]);
        l.client_validation = Some(ClientValidation {
            ca_bundle_pem: CHAIN.to_vec(),
            mode: ClientValidationMode::AllowInsecureFallback.into(),
        });
        let store = CertStore::new(&[l.clone(), listener(8443, &["ns/a"])], vec![cert("ns/a", CHAIN)]).unwrap();
        assert!(store.clients[&443].insecure_fallback);
        assert_eq!(store.clients[&443].cas.len(), 1);
        assert!(!store.clients.contains_key(&8443));

        l.client_validation.as_mut().unwrap().ca_bundle_pem = Vec::new();
        assert!(CertStore::new(&[l], vec![cert("ns/a", CHAIN)]).is_err());
    }

    #[test]
    fn store_refuses_bad_certs_and_waits_for_missing_ones() {
        assert!(CertStore::new(&[], vec![cert("ns/bad", b"Hello world\n")]).is_err());
        let store = CertStore::new(&[listener(443, &["ns/missing", "ns/a"])], vec![cert("ns/a", CHAIN)]).unwrap();
        assert_eq!(store.select(443, None).map(|c| c.name.as_str()), Some("ns/a"));
        assert!(CertStore::new(&[listener(443, &["ns/missing"])], vec![]).unwrap().select(443, None).is_none());
    }
}
