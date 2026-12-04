//! TLS passthrough listeners: read the ClientHello's SNI, pick a backend
//! endpoint from the TLSRoute tables, then copy bytes both ways. TLS is
//! never terminated: the backend completes the handshake with the client.

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use crate::Snapshot;
use crate::limit;
use crate::metrics::{METRICS, labels};
use gw_route::sni::{self, Hello};
use log::debug;
use pingora::apps::ServerApp;
use pingora::protocols::Stream;
use pingora::server::ShutdownWatch;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// How long a client has to send its ClientHello.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// How long connecting to one backend endpoint may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Endpoints tried before giving up on a connection.
const CONNECT_TRIES: usize = 3;

pub struct Passthrough {
    pub port: u16,
    pub config: Arc<ArcSwap<Snapshot>>,
}

#[async_trait]
impl ServerApp for Passthrough {
    async fn process_new(self: &Arc<Self>, session: Stream, _shutdown: &ShutdownWatch) -> Option<Stream> {
        let port = self.port.to_string();
        let Some(_admitted) = limit::try_admit() else {
            METRICS.rejected.with(&labels(&[("port", &port), ("kind", "tls")])).inc();
            return None;
        };
        let outcome = match self.splice(session).await {
            Ok(()) => "closed",
            Err(e) => {
                debug!("port {}: connection closed: {e}", self.port);
                e.outcome
            }
        };
        METRICS.passthrough.with(&labels(&[("port", &port), ("outcome", outcome)])).inc();
        None
    }
}

/// Why a connection ended early. `outcome` labels the metric.
struct Failed {
    outcome: &'static str,
    why: String,
}

impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

fn failed(outcome: &'static str) -> impl FnOnce(String) -> Failed {
    move |why| Failed { outcome, why }
}

impl Passthrough {
    async fn splice(&self, mut down: Stream) -> Result<(), Failed> {
        let (hello, sni) = timeout(HELLO_TIMEOUT, read_hello(&mut down))
            .await
            .map_err(|_| "no ClientHello in time".to_string())
            .and_then(|r| r)
            .map_err(failed("bad_hello"))?;
        // The snapshot at connection start decides; later updates apply to
        // new connections.
        let config = self.config.load_full();
        let upstream = config
            .routes
            .passthrough(self.port, sni.as_deref(), fastrand::u64(..))
            .ok_or_else(|| format!("no route for SNI {sni:?}"))
            .map_err(failed("no_route"))?;
        let mut up = None;
        for _ in 0..CONNECT_TRIES {
            let Some(addr) = upstream.pick() else { break };
            match timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
                Ok(Ok(s)) => {
                    up = Some(s);
                    break;
                }
                Ok(Err(e)) => debug!("port {}: connect {addr}: {e}", self.port),
                Err(_) => debug!("port {}: connect {addr}: timed out", self.port),
            }
        }
        let mut up = up
            .ok_or_else(|| format!("backend {}: no endpoint reachable", upstream.backend.name))
            .map_err(failed("unreachable"))?;
        let _ = up.set_nodelay(true);
        up.write_all(&hello).await.map_err(|e| e.to_string()).map_err(failed("io_error"))?;
        tokio::io::copy_bidirectional(&mut down, &mut up).await.map_err(|e| e.to_string()).map_err(failed("io_error"))?;
        Ok(())
    }
}

/// Reads until a complete ClientHello is buffered. Returns the bytes read,
/// to forward unchanged, and the SNI.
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
