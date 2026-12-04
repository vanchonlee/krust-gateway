//! Shutting down without dropping requests.
//!
//! When Kubernetes stops a proxy pod it sends SIGTERM and, at the same time,
//! takes the pod out of the Service's endpoints. kube-proxy, load balancers
//! and other nodes learn that a little later, and until then still send new
//! connections here. Pingora closes its listeners as soon as it is told to
//! stop, so those would be refused.
//!
//! So on SIGTERM the proxy keeps serving, new connections included, for a
//! drain delay, and only then starts Pingora's graceful shutdown: listeners
//! close, idle and finished keep-alive connections close, and requests in
//! flight get the grace period to finish (see [`configure`]).

use std::time::Duration;

use async_trait::async_trait;
use log::info;
use pingora::server::configuration::ServerConf;
use pingora::server::{ShutdownSignal, ShutdownSignalWatch};
use tokio::signal::unix::{SignalKind, signal};

/// How long the proxy keeps accepting connections after SIGTERM, by default.
pub const DEFAULT_DRAIN: Duration = Duration::from_secs(5);
/// How long requests in flight get once the listeners are closed, by
/// default. Pingora waits this long in any case before it stops.
pub const DEFAULT_GRACE: Duration = Duration::from_secs(15);

/// Sets how long Pingora waits for requests in flight after it stops
/// accepting, and then for its runtimes to stop.
pub fn configure(conf: &mut ServerConf, grace: Duration) {
    conf.grace_period_seconds = Some(grace.as_secs());
    conf.graceful_shutdown_timeout_seconds = Some(5);
}

/// The proxy's shutdown signals: SIGTERM drains, then shuts down
/// gracefully; SIGINT, also during the drain, stops at once; SIGQUIT is
/// Pingora's graceful upgrade, as by default.
pub struct Draining {
    pub drain: Duration,
}

#[async_trait]
impl ShutdownSignalWatch for Draining {
    async fn recv(&self) -> ShutdownSignal {
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        let mut int = signal(SignalKind::interrupt()).expect("SIGINT handler");
        let mut quit = signal(SignalKind::quit()).expect("SIGQUIT handler");
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => return ShutdownSignal::FastShutdown,
            _ = quit.recv() => return ShutdownSignal::GracefulUpgrade,
        }
        info!("SIGTERM: still serving for {}s while this pod leaves the endpoints", self.drain.as_secs());
        tokio::select! {
            _ = tokio::time::sleep(self.drain) => ShutdownSignal::GracefulTerminate,
            _ = int.recv() => ShutdownSignal::FastShutdown,
        }
    }
}

/// Parses a number of seconds from the environment.
pub fn seconds(value: Option<String>, name: &str, default: Duration) -> Duration {
    value.map_or(default, |v| {
        Duration::from_secs(v.parse().unwrap_or_else(|_| panic!("{name} must be a number of seconds")))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seconds_from_the_environment() {
        assert_eq!(seconds(None, "X", DEFAULT_DRAIN), DEFAULT_DRAIN);
        assert_eq!(seconds(Some("0".into()), "X", DEFAULT_DRAIN), Duration::ZERO);
        assert_eq!(seconds(Some("30".into()), "X", DEFAULT_DRAIN), Duration::from_secs(30));
    }

    #[test]
    fn grace_goes_to_pingora() {
        let mut conf = ServerConf::default();
        configure(&mut conf, Duration::from_secs(20));
        assert_eq!(conf.grace_period_seconds, Some(20));
        assert_eq!(conf.graceful_shutdown_timeout_seconds, Some(5));
    }
}
