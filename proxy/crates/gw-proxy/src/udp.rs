//! UDP listener ports, on plain tokio: Pingora has no UDP.
//!
//! Each client address is a session. Its first datagram picks a backend of
//! the port's UDPRoute (by weight) and an endpoint of it (round robin), and a
//! socket connected to that endpoint carries the session's datagrams both
//! ways. A session ends after [`IDLE_TIMEOUT`] without a datagram in either
//! direction, or when the endpoint refuses one; the client's next datagram
//! then picks again. Configuration updates apply to new sessions. Sessions
//! count against the in-flight limit.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use crate::Snapshot;
use crate::limit;
use crate::metrics::{METRICS, labels};
use crate::stream::{Failed, count, failed};
use gw_model::v1alpha1::Protocol;
use log::{debug, error};
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout};

/// How long a session lives without a datagram either way.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Largest datagram relayed.
const MAX_DATAGRAM: usize = 65535;

pub struct UdpPort {
    pub port: u16,
    pub config: Arc<ArcSwap<Snapshot>>,
}

type Sessions = Arc<Mutex<HashMap<SocketAddr, Arc<Session>>>>;

/// One client's datagrams to one backend endpoint.
struct Session {
    up: UdpSocket,
    start: Instant,
    /// Milliseconds from `start` to the last datagram either way.
    last: AtomicU64,
    _admitted: limit::Admitted,
}

impl Session {
    fn touch(&self) {
        self.last.store(self.start.elapsed().as_millis() as u64, Relaxed);
    }

    fn idle(&self) -> Duration {
        self.start.elapsed().saturating_sub(Duration::from_millis(self.last.load(Relaxed)))
    }
}

#[async_trait]
impl BackgroundService for UdpPort {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let down = match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, self.port)).await {
            Ok(s) => Arc::new(s),
            Err(e) => {
                // As when a TCP port cannot be bound: the pod restarts.
                error!("port {}/udp: bind: {e}", self.port);
                std::process::exit(1);
            }
        };
        let sessions: Sessions = Arc::default();
        let mut buf = vec![0u8; MAX_DATAGRAM];
        loop {
            let (n, client) = tokio::select! {
                r = down.recv_from(&mut buf) => match r {
                    Ok(r) => r,
                    Err(e) => {
                        debug!("port {}/udp: receive: {e}", self.port);
                        continue;
                    }
                },
                _ = shutdown.changed() => return,
            };
            let existing = sessions.lock().expect("sessions lock").get(&client).cloned();
            let session = match existing {
                Some(s) => s,
                None => match self.open(client, &down, &sessions).await {
                    Ok(s) => s,
                    Err(e) => {
                        debug!("port {}/udp: datagram from {client} dropped: {e}", self.port);
                        count(self.port, "udp", e.outcome);
                        continue;
                    }
                },
            };
            session.touch();
            if let Err(e) = session.up.send(&buf[..n]).await {
                debug!("port {}/udp: send for {client}: {e}", self.port);
            }
        }
    }
}

impl UdpPort {
    /// Starts a session for a client: picks the endpoint, connects a socket
    /// to it, and relays its replies until the session ends.
    async fn open(&self, client: SocketAddr, down: &Arc<UdpSocket>, sessions: &Sessions) -> Result<Arc<Session>, Failed> {
        let Some(admitted) = limit::try_admit() else {
            METRICS.rejected.with(&labels(&[("port", &self.port.to_string()), ("kind", "udp")])).inc();
            return Err(failed("overloaded")("in-flight limit reached".into()));
        };
        let config = self.config.load_full();
        let upstream = config
            .routes
            .l4_route(self.port, Protocol::Udp, fastrand::u64(..))
            .ok_or_else(|| "no route".to_string())
            .map_err(failed("no_route"))?;
        let addr = upstream
            .pick()
            .ok_or_else(|| format!("backend {} has no ready endpoint", upstream.backend.name))
            .map_err(failed("unreachable"))?;
        let local: SocketAddr = if addr.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
        let up = UdpSocket::bind(local).await.map_err(|e| e.to_string()).map_err(failed("io_error"))?;
        up.connect(addr).await.map_err(|e| e.to_string()).map_err(failed("io_error"))?;
        let session = Arc::new(Session { up, start: Instant::now(), last: AtomicU64::new(0), _admitted: admitted });
        sessions.lock().expect("sessions lock").insert(client, session.clone());

        let (port, s, down, sessions) = (self.port, session.clone(), down.clone(), sessions.clone());
        tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_DATAGRAM];
            let outcome = loop {
                match timeout(IDLE_TIMEOUT, s.up.recv(&mut buf)).await {
                    Ok(Ok(n)) => {
                        s.touch();
                        if let Err(e) = down.send_to(&buf[..n], client).await {
                            debug!("port {port}/udp: send to {client}: {e}");
                        }
                    }
                    // Typically the endpoint refused a datagram (ICMP).
                    Ok(Err(e)) => {
                        debug!("port {port}/udp: session {client} -> {addr}: {e}");
                        break "io_error";
                    }
                    Err(_) if s.idle() >= IDLE_TIMEOUT => break "closed",
                    Err(_) => {}
                }
            };
            let mut map = sessions.lock().expect("sessions lock");
            if map.get(&client).is_some_and(|cur| Arc::ptr_eq(cur, &s)) {
                map.remove(&client);
            }
            drop(map);
            count(port, "udp", outcome);
        });
        Ok(session)
    }
}
