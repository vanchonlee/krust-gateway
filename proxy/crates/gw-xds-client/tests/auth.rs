//! The client against a real TLS gRPC server that checks the bearer token,
//! as the controller does in a cluster.

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::Duration;

use envoy_types::pb::envoy::service::discovery::v3::aggregated_discovery_service_server::{
    AggregatedDiscoveryService, AggregatedDiscoveryServiceServer,
};
use envoy_types::pb::envoy::service::discovery::v3::{
    DeltaDiscoveryRequest, DeltaDiscoveryResponse, DiscoveryRequest, DiscoveryResponse,
};
use gw_xds_client::Client;
use tokio::sync::mpsc;
use tokio_stream::Stream;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::transport::{Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status, Streaming};

type Responses<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

/// Accepts streams whose token is `token`, and answers the first request of
/// every type with an empty response, which completes the client's first set.
struct Ads {
    token: &'static str,
}

#[async_trait::async_trait]
impl AggregatedDiscoveryService for Ads {
    type StreamAggregatedResourcesStream = Responses<DiscoveryResponse>;
    type DeltaAggregatedResourcesStream = Responses<DeltaDiscoveryResponse>;

    async fn stream_aggregated_resources(
        &self,
        _: Request<Streaming<DiscoveryRequest>>,
    ) -> Result<Response<Self::StreamAggregatedResourcesStream>, Status> {
        Err(Status::unimplemented("delta only"))
    }

    async fn delta_aggregated_resources(
        &self,
        req: Request<Streaming<DeltaDiscoveryRequest>>,
    ) -> Result<Response<Self::DeltaAggregatedResourcesStream>, Status> {
        let auth = req.metadata().get("authorization").and_then(|v| v.to_str().ok()).map(str::to_string);
        if auth != Some(format!("Bearer {}", self.token)) {
            return Err(Status::unauthenticated(format!("got {auth:?}")));
        }
        let mut inbound = req.into_inner();
        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            while let Ok(Some(r)) = inbound.message().await {
                if r.response_nonce.is_empty() {
                    let resp = DeltaDiscoveryResponse { type_url: r.type_url, nonce: "1".into(), ..Default::default() };
                    if tx.send(Ok(resp)).await.is_err() {
                        return;
                    }
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

fn testdata(name: &str) -> Vec<u8> {
    std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata").join(name)).unwrap()
}

/// Starts the server and returns its https address.
async fn serve(token: &'static str) -> String {
    let lis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = lis.local_addr().unwrap().port();
    let tls = ServerTlsConfig::new().identity(Identity::from_pem(testdata("server.pem"), testdata("server.key")));
    let server = Server::builder().tls_config(tls).unwrap().add_service(AggregatedDiscoveryServiceServer::new(Ads { token }));
    tokio::spawn(server.serve_with_incoming(TcpListenerStream::new(lis)));
    format!("https://localhost:{port}")
}

fn token_file(name: &str, token: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("gw-xds-client-test-{}-{name}", std::process::id()));
    std::fs::write(&path, format!("{token}\n")).unwrap();
    path
}

/// Runs the client and says whether it applied a configuration within `wait`.
async fn applies(client: Client, wait: Duration) -> bool {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        client
            .run(move |_| {
                let _ = tx.send(());
                Ok(())
            })
            .await
    });
    let got = tokio::time::timeout(wait, rx.recv()).await.is_ok();
    task.abort();
    got
}

#[tokio::test]
async fn connects_over_tls_with_the_token() {
    let endpoint = serve("good").await;
    let client = Client {
        endpoint,
        node_id: "web/edge".into(),
        token_file: Some(token_file("good", "good")),
        ca_pem: Some(testdata("ca.pem")),
    };
    assert!(applies(client, Duration::from_secs(10)).await, "no configuration over TLS with the right token");
}

#[tokio::test]
async fn refused_with_another_token() {
    let endpoint = serve("good").await;
    let client = Client {
        endpoint,
        node_id: "web/edge".into(),
        token_file: Some(token_file("bad", "bad")),
        ca_pem: Some(testdata("ca.pem")),
    };
    assert!(!applies(client, Duration::from_secs(2)).await, "applied a configuration the server refused");
}

#[tokio::test]
async fn does_not_trust_a_server_outside_its_ca() {
    let endpoint = serve("good").await;
    let client = Client {
        endpoint,
        node_id: "web/edge".into(),
        token_file: Some(token_file("other-ca", "good")),
        ca_pem: Some(testdata("other-ca.pem")),
    };
    assert!(!applies(client, Duration::from_secs(2)).await, "trusted a certificate from another CA");
}

/// The kubelet rotates the token; each new connection reads the file again.
#[tokio::test]
async fn reads_the_token_again_on_reconnect() {
    let endpoint = serve("rotated").await;
    let path = token_file("rotate", "expired");
    let client = Client {
        endpoint,
        node_id: "web/edge".into(),
        token_file: Some(path.clone()),
        ca_pem: Some(testdata("ca.pem")),
    };
    let (tx, mut rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        client
            .run(move |_| {
                let _ = tx.send(());
                Ok(())
            })
            .await
    });
    assert!(tokio::time::timeout(Duration::from_millis(500), rx.recv()).await.is_err(), "the old token was accepted");
    std::fs::write(&path, "rotated").unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(10), rx.recv()).await.is_ok(), "the new token was not picked up");
    task.abort();
}
