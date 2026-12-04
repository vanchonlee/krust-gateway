//! Request mirrors: a copy of a forwarded request sent to each mirror
//! backend gw-route picked, fire and forget.
//!
//! The copy has the method, URI and headers the primary backend gets, after
//! the rule's edits, and the request body as the primary attempt reads it.
//! It never delays or fails the client's request: it runs in a task of its
//! own, its response is read and discarded, and when it cannot keep up with
//! the body, or the body never ends, it is abandoned instead of sent
//! truncated. Each copy takes a place under the in-flight limit and is
//! skipped when there is none, since it costs memory like a request.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use bytes::Bytes;
use gw_model::v1alpha1::AppProtocol;
use gw_route::Upstream;
use log::debug;
use pingora::connectors::http::Connector;
use pingora::http::RequestHeader;
use pingora::prelude::*;
use pingora::upstreams::peer::Peer;
use tokio::sync::mpsc;

use crate::metrics::{METRICS, labels};
use crate::{Snapshot, limit};

/// Longest a copy may take, body and response included.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Body chunks waiting for a copy's connection; past that the copy is
/// abandoned rather than buffering for a slow mirror backend.
const QUEUED_CHUNKS: usize = 64;

/// Shared by every copy so connections to mirror backends are pooled.
static CONNECTOR: LazyLock<Connector> = LazyLock::new(|| Connector::new(None));

/// One body chunk, and whether it is the last.
type Chunk = (Bytes, bool);

/// Copies the request body to the mirrors that are still sending.
pub struct Tee {
    senders: Vec<mpsc::Sender<Chunk>>,
    /// Body bytes the current attempt has read, and those already copied.
    read: usize,
    copied: usize,
}

/// Starts one copy per mirror backend. `has_body` is whether the request
/// has a body; the returned [`Tee`] then has to be fed with it.
pub fn start(snapshot: &Snapshot, mirrors: Vec<Arc<Upstream>>, req: &RequestHeader, has_body: bool) -> Tee {
    let mut tee = Tee { senders: Vec::new(), read: 0, copied: 0 };
    for up in mirrors {
        let backend = up.backend.name.clone();
        let count = |result: &str| METRICS.mirrors.with(&labels(&[("backend", &backend), ("result", result)])).inc();
        let Some(admitted) = limit::try_admit() else {
            count("overloaded");
            continue;
        };
        let Some(addr) = up.pick() else {
            count("no_endpoint");
            continue;
        };
        let peer = match crate::new_peer(snapshot, &up.backend, addr) {
            Ok(p) => p,
            Err(e) => {
                debug!("mirror to {backend}: {e}");
                count("error");
                continue;
            }
        };
        let h2 = matches!(up.backend.app_protocol(), AppProtocol::H2c | AppProtocol::H2);
        let header = match copy_header(req, has_body, h2) {
            Ok(h) => h,
            Err(e) => {
                debug!("mirror to {backend}: {e}");
                count("error");
                continue;
            }
        };
        let body = has_body.then(|| {
            let (tx, rx) = mpsc::channel(QUEUED_CHUNKS);
            tee.senders.push(tx);
            rx
        });
        tokio::spawn(async move {
            let _admitted = admitted;
            let result = match tokio::time::timeout(TIMEOUT, send(peer, header, body)).await {
                Ok(Ok(())) => "sent",
                Ok(Err(e)) => {
                    debug!("mirror to {backend}: {e}");
                    "error"
                }
                Err(_) => {
                    debug!("mirror to {backend}: timed out");
                    "error"
                }
            };
            METRICS.mirrors.with(&labels(&[("backend", &backend), ("result", result)])).inc();
        });
    }
    tee
}

impl Tee {
    /// A new attempt reads the body again from its start (Pingora's retry
    /// buffer); only what was not copied yet is.
    pub fn restart(&mut self) {
        self.read = 0;
    }

    /// Copies a chunk the current attempt read.
    pub fn chunk(&mut self, data: Option<&Bytes>, end: bool) {
        if self.senders.is_empty() {
            return;
        }
        let data = data.cloned().unwrap_or_default();
        let start = self.read;
        self.read += data.len();
        if self.read < self.copied || (self.read == self.copied && !end) {
            return;
        }
        // A replay reads from the start: start <= copied <= read.
        let new = data.slice(self.copied - start..);
        self.copied = self.read;
        // A copy whose queue is full falls behind: dropping its sender
        // abandons it.
        self.senders.retain(|tx| tx.try_send((new.clone(), end)).is_ok());
        if end {
            self.senders.clear();
        }
    }
}

/// The header of a copy: the edited request header in origin form, with a
/// Host, without hop-by-hop headers, framed for the mirror backend.
fn copy_header(req: &RequestHeader, has_body: bool, h2: bool) -> Result<RequestHeader> {
    let mut h = req.clone();
    if h.headers.get(http::header::HOST).is_none()
        && let Some(a) = req.uri.authority()
    {
        h.insert_header(http::header::HOST, a.as_str())?;
    }
    for name in ["connection", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"] {
        h.remove_header(name);
    }
    if h2 {
        h.set_version(http::Version::HTTP_2);
    } else {
        h.set_version(http::Version::HTTP_11);
        if has_body && h.headers.get(http::header::CONTENT_LENGTH).is_none() {
            h.insert_header(http::header::TRANSFER_ENCODING, "chunked")?;
        }
    }
    Ok(h)
}

/// Sends one copy and reads its response to the end, so the connection can
/// be pooled.
async fn send(peer: HttpPeer, header: RequestHeader, body: Option<mpsc::Receiver<Chunk>>) -> Result<()> {
    let (mut s, _reused) = CONNECTOR.get_http_session(&peer).await?;
    crate::check_san(&peer, s.digest())?;
    s.write_request_header(Box::new(header)).await?;
    if let Some(mut rx) = body {
        loop {
            let Some((data, end)) = rx.recv().await else {
                s.shutdown().await;
                return Error::e_explain(ErrorType::ReadError, "request body not copied in full");
            };
            if !data.is_empty() {
                s.write_request_body(data, false).await?;
            }
            if end {
                break;
            }
        }
    }
    s.finish_request_body().await?;
    s.read_response_header().await?;
    while s.read_response_body().await?.is_some() {}
    CONNECTOR.release_http_session(s, &peer, peer.idle_timeout()).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tee() -> (Tee, mpsc::Receiver<Chunk>) {
        let (tx, rx) = mpsc::channel(QUEUED_CHUNKS);
        (Tee { senders: vec![tx], read: 0, copied: 0 }, rx)
    }

    fn drain(rx: &mut mpsc::Receiver<Chunk>) -> Vec<(String, bool)> {
        let mut out = Vec::new();
        while let Ok((b, end)) = rx.try_recv() {
            out.push((String::from_utf8(b.to_vec()).unwrap(), end));
        }
        out
    }

    #[test]
    fn copies_the_body_once_across_retries() {
        let (mut t, mut rx) = tee();
        t.chunk(Some(&Bytes::from("ab")), false);
        // A retry replays the buffered body, then reads on.
        t.restart();
        t.chunk(Some(&Bytes::from("abc")), false);
        t.chunk(Some(&Bytes::from("d")), false);
        t.chunk(None, true);
        assert_eq!(drain(&mut rx), [("ab".into(), false), ("c".into(), false), ("d".into(), false), ("".into(), true)]);
        // Ended: nothing more is copied.
        t.restart();
        t.chunk(Some(&Bytes::from("abcd")), true);
        assert!(drain(&mut rx).is_empty());
    }

    #[test]
    fn a_full_queue_abandons_the_copy() {
        let (mut t, mut rx) = tee();
        for _ in 0..=QUEUED_CHUNKS {
            t.chunk(Some(&Bytes::from("x")), false);
        }
        assert!(t.senders.is_empty());
        assert_eq!(drain(&mut rx).len(), QUEUED_CHUNKS);
        assert!(rx.try_recv().is_err(), "closed without an end: the copy gives up");
    }

    #[test]
    fn header_of_a_copy() {
        let mut req = RequestHeader::build("POST", b"/a?b=1", None).unwrap();
        req.insert_header("host", "example.com").unwrap();
        req.insert_header("connection", "keep-alive").unwrap();
        req.insert_header("x-a", "1").unwrap();
        let h = copy_header(&req, true, false).unwrap();
        assert_eq!(h.uri, "/a?b=1");
        assert_eq!(h.headers["host"], "example.com");
        assert_eq!(h.headers["x-a"], "1");
        assert_eq!(h.headers["transfer-encoding"], "chunked");
        assert!(h.headers.get("connection").is_none());

        req.insert_header("content-length", "3").unwrap();
        let h = copy_header(&req, true, true).unwrap();
        assert_eq!(h.version, http::Version::HTTP_2);
        assert!(h.headers.get("transfer-encoding").is_none());
    }
}
