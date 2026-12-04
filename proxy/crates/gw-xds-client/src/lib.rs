//! Delta xDS client for the proxy.
//!
//! One ADS stream to the controller with one wildcard delta subscription per
//! gw.v1alpha1 type. Every response is applied to the held [`Resources`] and
//! handed to the caller; the caller's verdict becomes an ACK or a NACK. A
//! NACKed response is rolled back, so the proxy keeps serving the last good
//! set. On reconnect the versions already held are sent
//! (`initial_resource_versions`), so the controller sends only what differs.
//!
//! In a cluster the stream is authenticated both ways: the controller's
//! certificate must chain to the CA the proxy is given (`ca_pem`), and the
//! proxy sends a ServiceAccount token (`token_file`) as a bearer token, read
//! again on every connection since the kubelet rotates it.
//!
//! The controller answers the first request of every type, even with nothing
//! to send. On each stream the caller sees nothing until all of those
//! answers are in, so it never gets a listener without its certificate or a
//! route without its backend because one type arrived before another.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::time::Duration;

pub use envoy_types::pb::envoy::service::discovery::v3::aggregated_discovery_service_client::AggregatedDiscoveryServiceClient;
use envoy_types::pb::envoy::config::core::v3::Node;
use envoy_types::pb::envoy::service::discovery::v3::{DeltaDiscoveryRequest, DeltaDiscoveryResponse};
use envoy_types::pb::google::rpc::Status;
use log::{info, warn};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::metadata::AsciiMetadataValue;
use tonic::transport::{Certificate, ClientTlsConfig};

/// gRPC status code INVALID_ARGUMENT, sent with a NACK.
const INVALID_ARGUMENT: i32 = 3;

/// The first request of a wildcard subscription to one resource type.
///
/// `node_id` is "<namespace>/<gateway>". `held` maps resource names to the
/// versions this proxy already has; it is empty on first start.
pub fn subscribe(node_id: &str, type_url: String, held: HashMap<String, String>) -> DeltaDiscoveryRequest {
    DeltaDiscoveryRequest {
        node: Some(Node { id: node_id.to_string(), ..Default::default() }),
        type_url,
        initial_resource_versions: held,
        ..Default::default()
    }
}

/// Every resource received, by type URL and name, still serialized.
#[derive(Debug, Default, Clone)]
pub struct Resources {
    by_type: HashMap<String, BTreeMap<String, Held>>,
}

#[derive(Debug, Clone)]
struct Held {
    version: String,
    bytes: Vec<u8>,
}

impl Resources {
    /// Every held resource of type `T`, in name order.
    pub fn all<T: prost::Message + prost::Name + Default>(&self) -> Result<Vec<T>, String> {
        let url = T::type_url();
        self.by_type
            .get(&url)
            .into_iter()
            .flatten()
            .map(|(name, h)| T::decode(h.bytes.as_slice()).map_err(|e| format!("{url} {name}: {e}")))
            .collect()
    }

    fn versions(&self, type_url: &str) -> HashMap<String, String> {
        self.by_type
            .get(type_url)
            .map(|m| m.iter().map(|(n, h)| (n.clone(), h.version.clone())).collect())
            .unwrap_or_default()
    }

    /// Applies one response. Fails, changing nothing, if a resource is not
    /// of the response's type.
    fn update(&mut self, resp: &DeltaDiscoveryResponse) -> Result<(), String> {
        let mut held = self.by_type.get(&resp.type_url).cloned().unwrap_or_default();
        for r in &resp.resources {
            let Some(any) = &r.resource else {
                return Err(format!("resource {} has no body", r.name));
            };
            if any.type_url != resp.type_url {
                return Err(format!("resource {} is a {}, not a {}", r.name, any.type_url, resp.type_url));
            }
            held.insert(r.name.clone(), Held { version: r.version.clone(), bytes: any.value.clone() });
        }
        for name in &resp.removed_resources {
            held.remove(name);
        }
        self.by_type.insert(resp.type_url.clone(), held);
        Ok(())
    }
}

/// A delta xDS client for one Gateway.
#[derive(Debug, Clone)]
pub struct Client {
    /// The controller's xDS address, e.g. "http://gw-controller:18000".
    pub endpoint: String,
    /// "<namespace>/<gateway>".
    pub node_id: String,
    /// File holding the bearer token sent to the controller, read again on
    /// every connection. None sends no token.
    pub token_file: Option<PathBuf>,
    /// PEM CA certificates the controller's certificate must chain to; the
    /// only ones trusted. Required for an https endpoint, unused otherwise.
    pub ca_pem: Option<Vec<u8>>,
}

impl Client {
    /// Checks the settings that would make every connection fail.
    pub fn check(&self) -> Result<(), String> {
        self.tls().map(|_| ())
    }

    /// TLS settings for an https endpoint, None for plaintext.
    fn tls(&self) -> Result<Option<ClientTlsConfig>, String> {
        if !self.endpoint.starts_with("https://") {
            return Ok(None);
        }
        let ca = self.ca_pem.as_ref().filter(|c| !c.is_empty()).ok_or_else(|| {
            format!("xDS endpoint {} is https but no CA certificate was given to check it with", self.endpoint)
        })?;
        Ok(Some(ClientTlsConfig::new().ca_certificate(Certificate::from_pem(ca))))
    }

    /// The authorization header to send, None without a token file.
    fn authorization(&self) -> Result<Option<AsciiMetadataValue>, String> {
        let Some(path) = &self.token_file else { return Ok(None) };
        let token = std::fs::read_to_string(path).map_err(|e| format!("xDS token {}: {e}", path.display()))?;
        let token = token.trim();
        if token.is_empty() {
            return Err(format!("xDS token {} is empty", path.display()));
        }
        let mut value =
            AsciiMetadataValue::try_from(format!("Bearer {token}")).map_err(|e| format!("xDS token {}: {e}", path.display()))?;
        // Kept out of HPACK tables and debug output.
        value.set_sensitive(true);
        Ok(Some(value))
    }

    /// Streams forever, reconnecting with jittered backoff. `apply` sees the
    /// held resources after every response and returns an error to NACK it.
    pub async fn run(&self, mut apply: impl FnMut(&Resources) -> Result<(), String>) {
        let mut res = Resources::default();
        let mut backoff = Duration::from_millis(250);
        loop {
            match self.stream(&mut res, &mut apply).await {
                Ok(true) => backoff = Duration::from_millis(250),
                Ok(false) => {}
                Err(e) => warn!("xDS stream to {}: {e}", self.endpoint),
            }
            let jitter = Duration::from_millis(fastrand::u64(..=backoff.as_millis() as u64 / 2));
            tokio::time::sleep(backoff + jitter).await;
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }

    /// One stream, until it ends. Returns whether any response arrived, so
    /// backoff resets only after a stream that worked.
    async fn stream(
        &self,
        res: &mut Resources,
        apply: &mut impl FnMut(&Resources) -> Result<(), String>,
    ) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
        // HTTP/2 pings detect a controller that went away without closing
        // the connection (a deleted pod, a dropped node), so the stream is
        // replaced within seconds instead of hanging until TCP gives up.
        let mut endpoint = tonic::transport::Endpoint::from_shared(self.endpoint.clone())?
            .connect_timeout(Duration::from_secs(5))
            .http2_keep_alive_interval(Duration::from_secs(10))
            .keep_alive_timeout(Duration::from_secs(5))
            .keep_alive_while_idle(true);
        if let Some(tls) = self.tls()? {
            endpoint = endpoint.tls_config(tls)?;
        }
        let authorization = self.authorization()?;
        let channel = endpoint.connect().await?;
        let mut client = AggregatedDiscoveryServiceClient::with_interceptor(channel, move |mut req: tonic::Request<()>| {
            if let Some(v) = &authorization {
                req.metadata_mut().insert("authorization", v.clone());
            }
            Ok(req)
        });
        let (tx, rx) = mpsc::channel(16);
        for t in gw_model::type_urls() {
            let held = res.versions(&t);
            tx.send(subscribe(&self.node_id, t, held)).await?;
        }
        let mut responses = client.delta_aggregated_resources(ReceiverStream::new(rx)).await?.into_inner();
        info!("xDS stream to {} open as {}", self.endpoint, self.node_id);

        let mut got_any = false;
        let mut sync = FirstSet::new(res);
        while let Some(resp) = responses.message().await? {
            got_any = true;
            for reply in sync.on_response(res, &resp, apply) {
                tx.send(reply).await?;
            }
        }
        Ok(got_any)
    }
}

/// Decides, for one stream, when responses reach the caller and what is
/// answered to the controller.
struct FirstSet {
    /// Types whose first response on this stream has not come yet.
    waiting: HashSet<String>,
    /// Answers to the responses held back until `waiting` is empty.
    held_back: Vec<DeltaDiscoveryRequest>,
    /// The resources as of the last apply that succeeded.
    applied: Resources,
}

impl FirstSet {
    fn new(res: &Resources) -> Self {
        Self { waiting: gw_model::type_urls().into_iter().collect(), held_back: Vec::new(), applied: res.clone() }
    }

    /// Takes one response and returns the answers to send now: none while
    /// first responses are still missing, then one per response held back.
    fn on_response(
        &mut self,
        res: &mut Resources,
        resp: &DeltaDiscoveryResponse,
        apply: &mut impl FnMut(&Resources) -> Result<(), String>,
    ) -> Vec<DeltaDiscoveryRequest> {
        let mut reply = DeltaDiscoveryRequest {
            type_url: resp.type_url.clone(),
            response_nonce: resp.nonce.clone(),
            ..Default::default()
        };
        let before = res.clone();
        if let Err(e) = res.update(resp) {
            // Only this response is at fault; what is held back stays.
            warn!("NACK {} nonce {}: {e}", resp.type_url, resp.nonce);
            *res = before;
            reply.error_detail = Some(Status { code: INVALID_ARGUMENT, message: e, details: vec![] });
            return vec![reply];
        }
        self.held_back.push(reply);
        self.waiting.remove(&resp.type_url);
        if !self.waiting.is_empty() {
            return Vec::new();
        }
        let mut replies = std::mem::take(&mut self.held_back);
        match apply(res) {
            Ok(()) => self.applied = res.clone(),
            Err(e) => {
                // The caller refused the set as a whole, so every response
                // in it is refused.
                for r in &mut replies {
                    warn!("NACK {} nonce {}: {e}", r.type_url, r.response_nonce);
                    r.error_detail = Some(Status { code: INVALID_ARGUMENT, message: e.clone(), details: vec![] });
                }
                *res = self.applied.clone();
            }
        }
        replies
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use envoy_types::pb::envoy::service::discovery::v3::Resource;
    use envoy_types::pb::google::protobuf::Any;
    use gw_model::Name;
    use gw_model::v1alpha1::Backend;
    use prost::Message;

    fn resource(name: &str, type_url: &str) -> Resource {
        let b = Backend { name: name.into(), ..Default::default() };
        Resource {
            name: name.into(),
            version: "v1".into(),
            resource: Some(Any { type_url: type_url.into(), value: b.encode_to_vec() }),
            ..Default::default()
        }
    }

    #[test]
    fn subscribes_to_every_type_as_its_gateway() {
        for t in gw_model::type_urls() {
            let r = subscribe("web/edge", t, HashMap::new());
            assert_eq!(r.node.as_ref().unwrap().id, "web/edge");
            assert!(r.resource_names_subscribe.is_empty(), "wildcard subscription");
        }
    }

    #[test]
    fn updates_and_removes_by_name() {
        let t = Backend::type_url();
        let mut res = Resources::default();
        res.update(&DeltaDiscoveryResponse {
            type_url: t.clone(),
            resources: vec![resource("b", &t), resource("a", &t)],
            ..Default::default()
        })
        .unwrap();
        res.update(&DeltaDiscoveryResponse { type_url: t.clone(), removed_resources: vec!["b".into()], ..Default::default() })
            .unwrap();
        let names: Vec<String> = res.all::<Backend>().unwrap().into_iter().map(|b| b.name).collect();
        assert_eq!(names, ["a"]);
        assert_eq!(res.versions(&t), HashMap::from([("a".to_string(), "v1".to_string())]));
    }

    fn response(type_url: &str, names: &[&str], nonce: &str) -> DeltaDiscoveryResponse {
        DeltaDiscoveryResponse {
            type_url: type_url.into(),
            resources: names.iter().map(|n| resource(n, type_url)).collect(),
            nonce: nonce.into(),
            ..Default::default()
        }
    }

    #[test]
    fn applies_nothing_until_every_type_has_answered() {
        let types = gw_model::type_urls();
        let mut res = Resources::default();
        let mut sync = FirstSet::new(&res);
        let mut applies = 0;
        let mut apply = |_: &Resources| {
            applies += 1;
            Ok(())
        };
        let (last, first) = types.split_last().unwrap();
        for (i, t) in first.iter().enumerate() {
            let replies = sync.on_response(&mut res, &response(t, &["a"], &i.to_string()), &mut apply);
            assert!(replies.is_empty(), "{t} must wait for the other types");
        }
        // The last type has nothing to send; its empty answer completes the set.
        let replies = sync.on_response(&mut res, &response(last, &[], "last"), &mut apply);
        assert_eq!(replies.len(), types.len(), "one ACK per response held back");
        assert!(replies.iter().all(|r| r.error_detail.is_none()));
        assert_eq!(replies.last().unwrap().response_nonce, "last");
        // From here on every response is applied and answered by itself.
        let replies = sync.on_response(&mut res, &response(&types[0], &["b"], "n"), &mut apply);
        assert_eq!(replies.len(), 1);
        assert_eq!(applies, 2);
    }

    #[test]
    fn refuses_the_whole_first_set_when_the_caller_does() {
        let types = gw_model::type_urls();
        let mut res = Resources::default();
        let mut sync = FirstSet::new(&res);
        let mut apply = |_: &Resources| Err("bad".to_string());
        let mut replies = Vec::new();
        for t in &types {
            replies = sync.on_response(&mut res, &response(t, &["a"], ""), &mut apply);
        }
        assert_eq!(replies.len(), types.len());
        assert!(replies.iter().all(|r| r.error_detail.is_some()));
        assert!(res.versions(&types[0]).is_empty(), "rolled back");
    }

    #[test]
    fn a_malformed_response_is_refused_alone() {
        let types = gw_model::type_urls();
        let mut res = Resources::default();
        let mut sync = FirstSet::new(&res);
        let mut apply = |_: &Resources| Ok(());
        assert!(sync.on_response(&mut res, &response(&types[0], &["a"], ""), &mut apply).is_empty());
        let mut bad = response(&types[1], &[], "");
        bad.resources = vec![resource("x", &types[0])];
        let replies = sync.on_response(&mut res, &bad, &mut apply);
        assert_eq!(replies.len(), 1);
        assert!(replies[0].error_detail.is_some());
        assert_eq!(res.versions(&types[0]).len(), 1, "the response held back is kept");
    }

    fn client(endpoint: &str, ca: Option<&[u8]>, token_file: Option<PathBuf>) -> Client {
        Client { endpoint: endpoint.into(), node_id: "web/edge".into(), token_file, ca_pem: ca.map(<[u8]>::to_vec) }
    }

    #[test]
    fn https_needs_a_ca_and_http_ignores_it() {
        assert!(client("https://xds:18000", None, None).check().is_err());
        assert!(client("https://xds:18000", Some(b""), None).check().is_err());
        assert!(client("https://xds:18000", Some(b"pem"), None).tls().unwrap().is_some());
        assert!(client("http://xds:18000", Some(b"pem"), None).tls().unwrap().is_none());
        assert!(client("http://xds:18000", None, None).check().is_ok());
    }

    #[test]
    fn sends_the_token_file_as_a_sensitive_bearer_header() {
        assert!(client("http://x", None, None).authorization().unwrap().is_none());
        let dir = std::env::temp_dir();
        let path = dir.join(format!("gw-xds-client-unit-{}", std::process::id()));
        std::fs::write(&path, "abc.def\n").unwrap();
        let v = client("http://x", None, Some(path.clone())).authorization().unwrap().unwrap();
        assert_eq!(v.to_str().unwrap(), "Bearer abc.def");
        assert!(v.is_sensitive());
        std::fs::write(&path, " \n").unwrap();
        assert!(client("http://x", None, Some(path.clone())).authorization().is_err(), "empty token");
        std::fs::remove_file(&path).unwrap();
        assert!(client("http://x", None, Some(path)).authorization().is_err(), "missing file");
    }

    #[test]
    fn rejects_a_resource_of_another_type() {
        let mut res = Resources::default();
        let err = res.update(&DeltaDiscoveryResponse {
            type_url: Backend::type_url(),
            resources: vec![resource("a", "type.googleapis.com/gw.v1alpha1.Cert")],
            ..Default::default()
        });
        assert!(err.is_err());
        assert!(res.all::<Backend>().unwrap().is_empty());
    }
}
