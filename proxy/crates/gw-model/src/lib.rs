//! Rust types for the resources in `api/gw/v1alpha1`, generated at build time
//! from the same `.proto` file the Go controller uses.

#[allow(clippy::all, clippy::pedantic)]
pub mod v1alpha1 {
    include!(concat!(env!("OUT_DIR"), "/gw.v1alpha1.rs"));
}

pub use prost::Name;

use v1alpha1::{Backend, Cert, EndpointSet, HttpRouteTable, L4RouteTable, Listener, TlsRouteTable};

/// Type URLs of every resource the proxy subscribes to, one delta xDS
/// subscription each.
pub fn type_urls() -> [String; 7] {
    [
        Listener::type_url(),
        HttpRouteTable::type_url(),
        TlsRouteTable::type_url(),
        L4RouteTable::type_url(),
        Backend::type_url(),
        EndpointSet::type_url(),
        Cert::type_url(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;
    use v1alpha1::{ClientValidation, ClientValidationMode, Protocol};

    /// Must match the type URLs in controller/internal/xds/cache.go.
    #[test]
    fn type_urls_match_the_controller() {
        assert_eq!(
            type_urls(),
            [
                "type.googleapis.com/gw.v1alpha1.Listener",
                "type.googleapis.com/gw.v1alpha1.HttpRouteTable",
                "type.googleapis.com/gw.v1alpha1.TlsRouteTable",
                "type.googleapis.com/gw.v1alpha1.L4RouteTable",
                "type.googleapis.com/gw.v1alpha1.Backend",
                "type.googleapis.com/gw.v1alpha1.EndpointSet",
                "type.googleapis.com/gw.v1alpha1.Cert",
            ]
        );
    }

    #[test]
    fn listener_round_trips() {
        let l = Listener {
            name: "443".into(),
            port: 443,
            protocol: Protocol::Https.into(),
            cert_names: vec!["web/edge".into()],
            client_validation: Some(ClientValidation {
                ca_bundle_pem: b"-----BEGIN CERTIFICATE-----".to_vec(),
                mode: ClientValidationMode::AllowValidOnly.into(),
            }),
            hostnames: vec!["*".into(), "api.example.com".into()],
        };
        assert_eq!(Listener::decode(l.encode_to_vec().as_slice()).unwrap(), l);
    }
}
