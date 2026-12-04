//! TLS to backends, from BackendTLSPolicy (`Backend.tls`).
//!
//! - SNI is the policy hostname.
//! - The certificate chain is verified against the policy's CA bundle, or
//!   the system roots.
//! - Without subjectAltNames, the certificate must match the hostname
//!   (BoringSSL checks it). With them, it must match one of them instead,
//!   hostname or URI; BoringSSL only checks the chain, and the SAN check runs
//!   when the handshake completes (see [`san_verdict`]).
//! - A policy whose CA does not resolve makes requests answer 500; nothing
//!   is sent to the backend.
//! - The Gateway's backend client certificate (`spec.tls.backend`), when it
//!   has one, is presented to the backend.

use std::any::Any;
use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
use std::sync::Arc;

use gw_model::v1alpha1::subject_alt_name::Kind as SanKind;
use gw_model::v1alpha1::{Backend, BackendTls, Cert};
use log::warn;
use pingora::protocols::tls::{HandshakeCompleteHook, SslDigest};
use pingora::upstreams::peer::HttpPeer;
use pingora::protocols::tls::TlsRef;
use pingora::tls::pkey::PKey;
use pingora::tls::x509::X509;
use pingora::utils::tls::CertKey;

/// How to reach one backend.
pub enum UpstreamTls {
    /// TLS with these settings.
    Tls(Arc<TlsSettings>),
    /// The policy cannot be applied: answer 500.
    Unusable,
}

pub struct TlsSettings {
    pub sni: String,
    /// None means the system roots.
    pub ca: Option<Arc<Box<[X509]>>>,
    /// Set when the policy lists subjectAltNames.
    pub san_hook: Option<HandshakeCompleteHook>,
    /// The client certificate presented to the backend.
    pub client_cert: Option<Arc<CertKey>>,
    /// Keeps the connection pools of different policies apart: Pingora's
    /// pool key covers the SNI but not the CA or the SANs.
    pub group_key: u64,
}

impl TlsSettings {
    /// A peer that reaches `addr` over TLS with these settings.
    pub fn peer(&self, addr: SocketAddr) -> HttpPeer {
        let mut peer = HttpPeer::new(addr, true, self.sni.clone());
        let o = &mut peer.options;
        o.verify_cert = true;
        // With subjectAltNames the hostname is for SNI only; the hook checks
        // the SANs instead.
        o.verify_hostname = self.san_hook.is_none();
        o.ca = self.ca.clone();
        o.upstream_tls_handshake_complete_hook = self.san_hook.clone();
        peer.client_cert_key = self.client_cert.clone();
        peer.group_key = self.group_key;
        peer
    }

    /// Whether a connection made with [`TlsSettings::peer`] may be used: its
    /// certificate carries one of the policy's subjectAltNames, if it lists
    /// any.
    pub fn accepts(&self, digest: Option<&SslDigest>) -> bool {
        self.san_hook.is_none() || digest.and_then(|d| d.extension.get::<SanVerdict>()) == Some(&SanVerdict(true))
    }
}

/// The TLS settings of every backend that has a BackendTLSPolicy.
#[derive(Default)]
pub struct UpstreamTlsStore {
    by_backend: HashMap<String, UpstreamTls>,
}

impl UpstreamTlsStore {
    pub fn new(backends: &[Backend], certs: &[Cert]) -> Self {
        let mut client_certs: HashMap<&str, Option<Arc<CertKey>>> = HashMap::new();
        let mut by_backend = HashMap::new();
        for b in backends {
            if let Some(tls) = &b.tls {
                let client = (!tls.client_cert_name.is_empty())
                    .then(|| client_certs.entry(&tls.client_cert_name).or_insert_with(|| client_cert(&tls.client_cert_name, certs)).clone())
                    .flatten();
                by_backend.insert(b.name.clone(), settings(&b.name, tls, client));
            }
        }
        Self { by_backend }
    }

    /// None: plaintext.
    pub fn get(&self, backend: &str) -> Option<&UpstreamTls> {
        self.by_backend.get(backend)
    }
}

/// Parses a client certificate. One that is missing or does not parse is
/// left out: the backend then sees no certificate and may refuse the
/// handshake, which the controller has already ruled out by checking it.
fn client_cert(name: &str, certs: &[Cert]) -> Option<Arc<CertKey>> {
    let Some(c) = certs.iter().find(|c| c.name == name) else {
        warn!("backend client certificate {name}: the controller sent no such cert");
        return None;
    };
    let parsed = X509::stack_from_pem(&c.cert_chain_pem)
        .and_then(|chain| Ok((chain, PKey::private_key_from_pem(&c.private_key_pem)?)));
    match parsed {
        Ok((chain, key)) if !chain.is_empty() => Some(Arc::new(CertKey::new(chain, key))),
        Ok(_) => {
            warn!("backend client certificate {name}: no certificate in the chain");
            None
        }
        Err(e) => {
            warn!("backend client certificate {name}: {e}");
            None
        }
    }
}

fn settings(backend: &str, tls: &BackendTls, client_cert: Option<Arc<CertKey>>) -> UpstreamTls {
    let ca = if !tls.ca_bundle_pem.is_empty() {
        match X509::stack_from_pem(&tls.ca_bundle_pem) {
            Ok(certs) if !certs.is_empty() => Some(Arc::new(certs.into_boxed_slice())),
            Ok(_) => {
                warn!("backend {backend}: CA bundle has no certificate");
                return UpstreamTls::Unusable;
            }
            Err(e) => {
                warn!("backend {backend}: CA bundle: {e}");
                return UpstreamTls::Unusable;
            }
        }
    } else if tls.system_roots {
        None
    } else {
        return UpstreamTls::Unusable;
    };
    if tls.sni.is_empty() {
        warn!("backend {backend}: BackendTLSPolicy without a hostname");
        return UpstreamTls::Unusable;
    }
    let sans: Vec<San> = tls
        .subject_alt_names
        .iter()
        .filter_map(|s| match &s.kind {
            Some(SanKind::Hostname(h)) => Some(San::Dns(h.to_ascii_lowercase())),
            Some(SanKind::Uri(u)) => Some(San::Uri(u.clone())),
            None => None,
        })
        .collect();
    let san_hook: Option<HandshakeCompleteHook> = if sans.is_empty() {
        None
    } else {
        let sans = Arc::new(sans);
        Some(Arc::new(move |ssl: &TlsRef| -> Option<Arc<dyn Any + Send + Sync>> {
            Some(Arc::new(SanVerdict(peer_matches(ssl, &sans))))
        }))
    };
    let mut h = DefaultHasher::new();
    (backend, &tls.sni, &tls.ca_bundle_pem, tls.system_roots, &tls.client_cert_name).hash(&mut h);
    for s in &tls.subject_alt_names {
        format!("{:?}", s.kind).hash(&mut h);
    }
    UpstreamTls::Tls(Arc::new(TlsSettings { sni: tls.sni.clone(), ca, san_hook, client_cert, group_key: h.finish() }))
}

/// One name the backend certificate may carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum San {
    Dns(String),
    Uri(String),
}

/// Whether the backend certificate matched the policy's subjectAltNames;
/// stored in the connection's TLS digest by the handshake hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SanVerdict(pub bool);

fn peer_matches(ssl: &TlsRef, wanted: &[San]) -> bool {
    let Some(cert) = ssl.peer_certificate() else { return false };
    let Some(names) = cert.subject_alt_names() else { return false };
    let mut dns = Vec::new();
    let mut uris = Vec::new();
    for n in &names {
        if let Some(d) = n.dnsname() {
            dns.push(d.to_ascii_lowercase());
        }
        if let Some(u) = n.uri() {
            uris.push(u.to_string());
        }
    }
    san_matches(wanted, &dns, &uris)
}

/// True when a certificate with these DNS and URI SANs carries one of the
/// wanted names. A certificate wildcard covers exactly one label.
pub fn san_matches(wanted: &[San], dns: &[String], uris: &[String]) -> bool {
    wanted.iter().any(|w| match w {
        San::Dns(name) => dns.iter().any(|d| dns_matches(d, name)),
        San::Uri(uri) => uris.iter().any(|u| u == uri),
    })
}

fn dns_matches(cert_name: &str, host: &str) -> bool {
    if cert_name == host {
        return true;
    }
    let Some(suffix) = cert_name.strip_prefix("*.") else { return false };
    matches!(host.split_once('.'), Some((label, rest)) if !label.is_empty() && rest == suffix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use gw_model::v1alpha1::SubjectAltName;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn sans_match_hostnames_wildcards_and_uris() {
        let dns = s(&["abc.example.com", "*.wild.example.com"]);
        let uris = s(&["spiffe://abc.example.com/test-identity"]);
        let ok = |w: &[San]| san_matches(w, &dns, &uris);
        assert!(ok(&[San::Dns("abc.example.com".into())]));
        assert!(!ok(&[San::Dns("dce.example.com".into())]));
        assert!(ok(&[San::Dns("x.wild.example.com".into())]));
        assert!(!ok(&[San::Dns("y.x.wild.example.com".into())]), "a wildcard covers one label");
        assert!(ok(&[San::Uri("spiffe://abc.example.com/test-identity".into())]));
        assert!(!ok(&[San::Uri("spiffe://def.example.com/test-identity".into())]));
        assert!(ok(&[San::Uri("spiffe://def.example.com/x".into()), San::Dns("abc.example.com".into())]), "any one is enough");
    }

    const CA: &[u8] = include_bytes!("../testdata/cert.pem");
    const KEY: &[u8] = include_bytes!("../testdata/key.pem");

    fn backend(tls: BackendTls) -> Backend {
        Backend { name: "ns/svc:443".into(), tls: Some(tls), ..Default::default() }
    }

    #[test]
    fn settings_from_policies() {
        let store = UpstreamTlsStore::new(&[
            backend(BackendTls { sni: "a.example".into(), ca_bundle_pem: CA.to_vec(), ..Default::default() }),
            Backend { name: "ns/plain:80".into(), ..Default::default() },
        ], &[]);
        let Some(UpstreamTls::Tls(t)) = store.get("ns/svc:443") else { panic!("not TLS") };
        assert_eq!(t.sni, "a.example");
        assert_eq!(t.ca.as_ref().map(|c| c.len()), Some(1));
        assert!(t.san_hook.is_none());
        assert!(store.get("ns/plain:80").is_none());

        let with_sans = BackendTls {
            sni: "a.example".into(),
            system_roots: true,
            subject_alt_names: vec![SubjectAltName { kind: Some(SanKind::Uri("spiffe://x".into())) }],
            ..Default::default()
        };
        let store = UpstreamTlsStore::new(&[backend(with_sans)], &[]);
        let Some(UpstreamTls::Tls(t)) = store.get("ns/svc:443") else { panic!("not TLS") };
        assert!(t.ca.is_none() && t.san_hook.is_some());
    }

    #[test]
    fn client_certificate_is_presented() {
        let cert = Cert { name: "ns/client".into(), cert_chain_pem: CA.to_vec(), private_key_pem: KEY.to_vec(), ..Default::default() };
        let tls = |name: &str| BackendTls { sni: "a.example".into(), system_roots: true, client_cert_name: name.into(), ..Default::default() };
        let store = UpstreamTlsStore::new(&[backend(tls("ns/client"))], std::slice::from_ref(&cert));
        let Some(UpstreamTls::Tls(t)) = store.get("ns/svc:443") else { panic!("not TLS") };
        assert!(t.client_cert.is_some());
        assert!(t.peer("127.0.0.1:443".parse().unwrap()).client_cert_key.is_some());

        // A name the controller sent no Cert for: no certificate, not a crash.
        let store = UpstreamTlsStore::new(&[backend(tls("ns/missing"))], &[cert]);
        let Some(UpstreamTls::Tls(t)) = store.get("ns/svc:443") else { panic!("not TLS") };
        assert!(t.client_cert.is_none());
    }

    #[test]
    fn unresolved_or_broken_ca_is_unusable() {
        for tls in [
            BackendTls { sni: "a".into(), ..Default::default() },
            BackendTls { sni: "a".into(), ca_bundle_pem: b"junk".to_vec(), ..Default::default() },
            BackendTls { sni: "".into(), system_roots: true, ..Default::default() },
        ] {
            let store = UpstreamTlsStore::new(&[backend(tls)], &[]);
            assert!(matches!(store.get("ns/svc:443"), Some(UpstreamTls::Unusable)));
        }
    }
}
