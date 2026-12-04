//! TLS and TCP listener ports: pick a backend endpoint, then copy bytes both
//! ways until either side closes.
//!
//! - TLS ports read the ClientHello's SNI, which chooses a TLSRoute table.
//!   In passthrough mode the ClientHello and everything after it go to the
//!   backend untouched: the backend completes the handshake with the client.
//!   In terminate mode the proxy completes it, with the listener certificate
//!   matching the SNI (see `tls`), and forwards plain bytes. One port can mix
//!   both, per SNI.
//! - TCP ports send every connection to the port's TCPRoute.
//!
//! Where the proxy opens the backend connection itself (terminate, TCP), a
//! BackendTLSPolicy on the backend makes it TLS (see `upstream_tls`).

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use crate::Snapshot;
use crate::limit;
use crate::metrics::{METRICS, labels};
use crate::tls::{CertStore, SniCerts};
use crate::upstream_tls::UpstreamTls;
use gw_model::v1alpha1::{Protocol, TlsMode};
use gw_route::Upstream;
use gw_route::sni::{self, Hello};
use log::debug;
use pingora::apps::ServerApp;
use pingora::connectors::TransportConnector;
use pingora::protocols::tls::server::handshake_with_callback;
use pingora::protocols::{Stream, l4};
use pingora::server::ShutdownWatch;
use pingora::tls::ssl::{SslAcceptor, SslMethod};
use pingora::upstreams::peer::HttpPeer;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

/// How long a client has to send its ClientHello, and to complete a
/// terminated handshake.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// How long connecting to one backend endpoint may take, TLS included.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Endpoints tried before giving up on a connection.
const CONNECT_TRIES: usize = 3;

/// Opens backend connections; never pools them.
static CONNECTOR: LazyLock<TransportConnector> = LazyLock::new(|| TransportConnector::new(None));

/// A TLS listener port.
pub struct TlsPort {
    port: u16,
    config: Arc<ArcSwap<Snapshot>>,
    certs: SniCerts,
    acceptor: SslAcceptor,
}

impl TlsPort {
    pub fn new(port: u16, config: Arc<ArcSwap<Snapshot>>, certs: Arc<ArcSwap<CertStore>>) -> Self {
        // The certificate is chosen during each handshake, as on HTTPS ports.
        let acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).expect("TLS acceptor").build();
        Self { port, config, certs: SniCerts { port, store: certs }, acceptor }
    }

    /// Serves one connection. `mode` labels the metric once it is known.
    async fn serve(&self, mut down: Stream, mode: &mut &'static str) -> Result<(), Failed> {
        let (hello, sni) = timeout(HELLO_TIMEOUT, read_hello(&mut down))
            .await
            .map_err(|_| "no ClientHello in time".to_string())
            .and_then(|r| r)
            .map_err(failed("bad_hello"))?;
        // The snapshot at connection start decides; later updates apply to
        // new connections.
        let config = self.config.load_full();
        let (tls_mode, upstream) = config
            .routes
            .tls_route(self.port, sni.as_deref(), fastrand::u64(..))
            .ok_or_else(|| format!("no route for SNI {sni:?}"))
            .map_err(failed("no_route"))?;
        if tls_mode == TlsMode::Passthrough {
            *mode = "passthrough";
            let mut up = connect(&upstream, None).await?;
            up.write_all(&hello).await.map_err(|e| e.to_string()).map_err(failed("io_error"))?;
            return splice(down, up).await;
        }
        *mode = "terminate";
        // Hand the ClientHello back to the connection, so the handshake
        // reads it again.
        let mut l4 = down
            .into_any()
            .downcast::<l4::stream::Stream>()
            .map_err(|_| "not a TCP connection".to_string())
            .map_err(failed("bad_hello"))?;
        l4.rewind(&hello);
        let down = timeout(HELLO_TIMEOUT, handshake_with_callback(&self.acceptor, *l4, &self.certs))
            .await
            .map_err(|_| "TLS handshake timed out".to_string())
            .and_then(|r| r.map_err(|e| e.to_string()))
            .map_err(failed("handshake_failed"))?;
        let up = connect(&upstream, config.upstream_tls.get(&upstream.backend.name)).await?;
        splice(down, up).await
    }
}

#[async_trait]
impl ServerApp for TlsPort {
    async fn process_new(self: &Arc<Self>, session: Stream, _shutdown: &ShutdownWatch) -> Option<Stream> {
        let mut mode = "tls";
        let outcome = admitted(self.port, "tls", self.serve(session, &mut mode)).await;
        count(self.port, mode, outcome);
        None
    }
}

/// A TCP listener port.
pub struct TcpPort {
    pub port: u16,
    pub config: Arc<ArcSwap<Snapshot>>,
}

impl TcpPort {
    async fn serve(&self, down: Stream) -> Result<(), Failed> {
        let config = self.config.load_full();
        let upstream = config
            .routes
            .l4_route(self.port, Protocol::Tcp, fastrand::u64(..))
            .ok_or_else(|| "no route".to_string())
            .map_err(failed("no_route"))?;
        let up = connect(&upstream, config.upstream_tls.get(&upstream.backend.name)).await?;
        splice(down, up).await
    }
}

#[async_trait]
impl ServerApp for TcpPort {
    async fn process_new(self: &Arc<Self>, session: Stream, _shutdown: &ShutdownWatch) -> Option<Stream> {
        let outcome = admitted(self.port, "tcp", self.serve(session)).await;
        count(self.port, "tcp", outcome);
        None
    }
}

/// Runs `serve` under the in-flight limit and returns the outcome for the
/// metric; refused connections are closed at once.
async fn admitted(port: u16, kind: &str, serve: impl Future<Output = Result<(), Failed>>) -> &'static str {
    let Some(_admitted) = limit::try_admit() else {
        METRICS.rejected.with(&labels(&[("port", &port.to_string()), ("kind", kind)])).inc();
        return "overloaded";
    };
    match serve.await {
        Ok(()) => "closed",
        Err(e) => {
            debug!("port {port}: connection closed: {e}");
            e.outcome
        }
    }
}

pub fn count(port: u16, mode: &str, outcome: &str) {
    METRICS.connections.with(&labels(&[("port", &port.to_string()), ("mode", mode), ("outcome", outcome)])).inc();
}

/// Why a connection ended early. `outcome` labels the metric.
pub struct Failed {
    pub outcome: &'static str,
    why: String,
}

impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

pub fn failed(outcome: &'static str) -> impl FnOnce(String) -> Failed {
    move |why| Failed { outcome, why }
}

/// Connects to an endpoint of the backend, trying up to [`CONNECT_TRIES`].
/// With `tls`, the connection is TLS as the BackendTLSPolicy says.
async fn connect(upstream: &Upstream, tls: Option<&UpstreamTls>) -> Result<Stream, Failed> {
    let name = &upstream.backend.name;
    let tls = match tls {
        None => None,
        Some(UpstreamTls::Tls(t)) => Some(t),
        Some(UpstreamTls::Unusable) => {
            return Err(Failed { outcome: "backend_tls", why: format!("backend {name}: BackendTLSPolicy has no usable CA") });
        }
    };
    for _ in 0..CONNECT_TRIES {
        let Some(addr) = upstream.pick() else { break };
        let mut peer = match tls {
            Some(t) => t.peer(addr),
            None => HttpPeer::new(addr, false, String::new()),
        };
        peer.options.connection_timeout = Some(CONNECT_TIMEOUT);
        peer.options.total_connection_timeout = Some(CONNECT_TIMEOUT);
        match CONNECTOR.new_stream(&peer).await {
            Ok(s) if tls.is_none_or(|t| t.accepts(s.get_ssl_digest().as_deref())) => return Ok(s),
            Ok(_) => {
                return Err(Failed {
                    outcome: "backend_tls",
                    why: format!("{addr}: certificate matches none of the BackendTLSPolicy subjectAltNames"),
                });
            }
            Err(e) => debug!("connect {addr} ({name}): {e}"),
        }
    }
    Err(Failed { outcome: "unreachable", why: format!("backend {name}: no endpoint reachable") })
}

/// Copies bytes both ways until both directions are closed.
async fn splice(mut down: impl AsyncRead + AsyncWrite + Unpin, mut up: impl AsyncRead + AsyncWrite + Unpin) -> Result<(), Failed> {
    tokio::io::copy_bidirectional(&mut down, &mut up).await.map_err(|e| e.to_string()).map_err(failed("io_error"))?;
    Ok(())
}

/// Reads until a complete ClientHello is buffered. Returns the bytes read,
/// to forward or replay unchanged, and the SNI.
async fn read_hello(down: &mut Stream) -> Result<(Vec<u8>, Option<String>), String> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        match sni::parse(&buf) {
            Hello::Complete(name) => return Ok((buf, name)),
            Hello::Invalid => return Err("not a TLS ClientHello".into()),
            Hello::Incomplete => {}
        }
        // Record headers add a little to the message itself.
        if buf.len() > 2 * sni::MAX_HELLO {
            return Err("ClientHello too large".into());
        }
        let n = down.read(&mut chunk).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("closed before the ClientHello".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}
