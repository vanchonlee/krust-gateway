//! Access log: one JSON object per HTTP request on stdout, apart from the
//! proxy's own log on stderr, so a log pipeline can parse every stdout line.
//! `GW_ACCESS_LOG=off` turns it off.
//!
//! The path is logged without its query string, which may carry secrets.
//!
//! A request only appends its line to a queue; a thread of its own writes
//! the queue to stdout, a batch at a time. Stdout is a pipe to the container
//! runtime, and writing to it blocks whenever the runtime falls behind
//! (under load, or while it rotates the log); done on the request path, that
//! held up every request on the thread, and the others behind its lock.

use std::fmt::Write as _;
use std::io::Write as _;
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::metrics::METRICS;

/// How long the writer lets lines gather before it writes them in one call.
const GATHER: Duration = Duration::from_millis(10);
/// Lines beyond this many waiting bytes are dropped, and counted in
/// `gw_access_log_dropped_total`: nobody is reading stdout, and the proxy
/// must not keep ever more memory for it.
const MAX_PENDING: usize = 4 << 20;

/// Lines waiting to be written.
struct Queue {
    pending: Mutex<Vec<u8>>,
    /// Signalled when `pending` goes from empty to not.
    filled: Condvar,
}

static QUEUE: Queue = Queue::new();

impl Queue {
    const fn new() -> Self {
        Self { pending: Mutex::new(Vec::new()), filled: Condvar::new() }
    }

    /// Appends a line; false when too much is waiting and it was dropped.
    fn push(&self, line: &[u8]) -> bool {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if pending.len() + line.len() > MAX_PENDING {
            return false;
        }
        let was_empty = pending.is_empty();
        pending.extend_from_slice(line);
        drop(pending);
        // Once per batch, not per line: waking a thread costs more than
        // the write it saves.
        if was_empty {
            self.filled.notify_one();
        }
        true
    }

    /// Blocks until a line is waiting.
    fn wait(&self) {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        while pending.is_empty() {
            pending = self.filled.wait(pending).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Moves everything waiting into `batch`, which must be empty.
    fn take(&self, batch: &mut Vec<u8>) {
        std::mem::swap(&mut *self.pending.lock().unwrap_or_else(PoisonError::into_inner), batch);
    }
}

/// Writes everything waiting to stdout. `batch` is the buffer to use, and
/// comes back empty.
fn write_pending(batch: &mut Vec<u8>) {
    // Taken before the lines are, so that `flush` waits for a batch the
    // writer thread has taken and not yet written.
    let mut out = std::io::stdout().lock();
    QUEUE.take(batch);
    let _ = out.write_all(batch);
    let _ = out.flush();
    batch.clear();
}

/// Starts the thread that writes the log. Without it lines only queue up.
pub fn start() {
    std::thread::Builder::new()
        .name("access-log".into())
        .spawn(|| {
            let mut batch = Vec::new();
            loop {
                QUEUE.wait();
                std::thread::sleep(GATHER);
                write_pending(&mut batch);
                // Keep the buffer for the next batch, unless a burst made it huge.
                if batch.capacity() > 1 << 20 {
                    batch = Vec::new();
                }
            }
        })
        .expect("access log thread");
}

/// Writes what is still waiting, for the end of the process.
pub fn flush() {
    write_pending(&mut Vec::new());
}

/// What is logged of one request.
pub struct Entry<'a> {
    pub port: u16,
    pub client: Option<String>,
    pub method: &'a str,
    pub authority: &'a str,
    pub path: &'a str,
    pub proto: &'a str,
    /// The request's X-Request-Id as the backend got it.
    pub request_id: &'a str,
    pub status: u16,
    pub duration: Duration,
    pub bytes_sent: usize,
    pub route: &'a str,
    pub backend: &'a str,
    pub upstream: Option<String>,
    pub attempts: u32,
    pub error: Option<String>,
    /// What the WAF made of the request, if its rule has a WAF profile: the
    /// result and the IDs of the rules that matched.
    pub waf: Option<(&'a str, &'a [String])>,
}

impl Entry<'_> {
    pub fn to_json(&self, now: SystemTime) -> String {
        let mut s = String::with_capacity(320);
        s.push('{');
        field(&mut s, "time", &rfc3339(now));
        let _ = write!(s, ",\"port\":{}", self.port);
        field(&mut s, "client", self.client.as_deref().unwrap_or(""));
        field(&mut s, "method", self.method);
        field(&mut s, "authority", self.authority);
        field(&mut s, "path", self.path);
        field(&mut s, "proto", self.proto);
        field(&mut s, "request_id", self.request_id);
        let _ = write!(s, ",\"status\":{}", self.status);
        let _ = write!(s, ",\"duration_ms\":{:.3}", self.duration.as_secs_f64() * 1000.0);
        let _ = write!(s, ",\"bytes_sent\":{}", self.bytes_sent);
        field(&mut s, "route", self.route);
        field(&mut s, "backend", self.backend);
        field(&mut s, "upstream", self.upstream.as_deref().unwrap_or(""));
        let _ = write!(s, ",\"attempts\":{}", self.attempts);
        if let Some(e) = &self.error {
            field(&mut s, "error", e);
        }
        if let Some((result, rules)) = self.waf {
            field(&mut s, "waf", result);
            s.push_str(",\"waf_rules\":[");
            for (i, id) in rules.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                string(&mut s, id);
            }
            s.push(']');
        }
        s.push('}');
        s
    }

    pub fn write(&self) {
        let mut line = self.to_json(SystemTime::now());
        line.push('\n');
        if !QUEUE.push(line.as_bytes()) {
            METRICS.access_log_dropped.inc();
        }
    }
}

/// Appends `,"key":"value"` (no comma first when `s` is just "{").
fn field(s: &mut String, key: &str, value: &str) {
    if s.len() > 1 {
        s.push(',');
    }
    string(s, key);
    s.push(':');
    string(s, value);
}

/// Appends `value` as a JSON string.
fn string(s: &mut String, value: &str) {
    s.push('"');
    for c in value.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            '\t' => s.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(s, "\\u{:04x}", c as u32);
            }
            c => s.push(c),
        }
    }
    s.push('"');
}

/// UTC time as "2006-01-02T15:04:05.000Z".
fn rfc3339(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs();
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        d.subsec_millis()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_utc_times() {
        assert_eq!(rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        let t = UNIX_EPOCH + Duration::from_millis(1_709_164_800_123); // leap day 2024
        assert_eq!(rfc3339(t), "2024-02-29T00:00:00.123Z");
        let t = UNIX_EPOCH + Duration::from_secs(1_798_761_599); // last second of 2026
        assert_eq!(rfc3339(t), "2026-12-31T23:59:59.000Z");
    }

    #[test]
    fn queues_lines_in_order_and_signals_once_per_batch() {
        let q = Queue::new();
        assert!(q.push(b"a\n"));
        assert!(q.push(b"b\n"));
        q.wait(); // returns at once: lines are waiting
        let mut batch = Vec::new();
        q.take(&mut batch);
        assert_eq!(batch, b"a\nb\n");
        batch.clear();
        q.take(&mut batch);
        assert!(batch.is_empty());
    }

    #[test]
    fn drops_lines_when_too_much_is_waiting() {
        let q = Queue::new();
        let line = vec![b'x'; 1 << 20];
        for _ in 0..4 {
            assert!(q.push(&line));
        }
        assert!(!q.push(b"one more\n"));
        let mut batch = Vec::new();
        q.take(&mut batch);
        assert_eq!(batch.len(), 4 << 20);
        assert!(q.push(b"room again\n"));
    }

    #[test]
    fn a_waiting_writer_wakes_for_the_first_line() {
        let q = std::sync::Arc::new(Queue::new());
        let writer = {
            let q = q.clone();
            std::thread::spawn(move || {
                q.wait();
                let mut batch = Vec::new();
                q.take(&mut batch);
                batch
            })
        };
        std::thread::sleep(Duration::from_millis(20));
        assert!(q.push(b"line\n"));
        assert_eq!(writer.join().unwrap(), b"line\n");
    }

    #[test]
    fn writes_escaped_json() {
        let e = Entry {
            port: 443,
            client: Some("10.0.0.1:5000".into()),
            method: "GET",
            authority: "a.example",
            path: "/x\"y",
            proto: "HTTP/1.1",
            request_id: "0f1e",
            status: 200,
            duration: Duration::from_micros(1500),
            bytes_sent: 10,
            route: "ns/r",
            backend: "ns/svc:80",
            upstream: None,
            attempts: 1,
            error: Some("line\nbreak".into()),
            waf: None,
        };
        assert_eq!(
            e.to_json(UNIX_EPOCH),
            r#"{"time":"1970-01-01T00:00:00.000Z","port":443,"client":"10.0.0.1:5000","method":"GET","authority":"a.example","path":"/x\"y","proto":"HTTP/1.1","request_id":"0f1e","status":200,"duration_ms":1.500,"bytes_sent":10,"route":"ns/r","backend":"ns/svc:80","upstream":"","attempts":1,"error":"line\nbreak"}"#
        );
    }

    #[test]
    fn writes_what_the_waf_made_of_the_request() {
        let rules = ["942100".to_string(), "949110".to_string()];
        let mut e = Entry {
            port: 80,
            client: None,
            method: "GET",
            authority: "a.example",
            path: "/",
            proto: "HTTP/1.1",
            request_id: "",
            status: 403,
            duration: Duration::ZERO,
            bytes_sent: 0,
            route: "ns/r",
            backend: "",
            upstream: None,
            attempts: 0,
            error: None,
            waf: Some(("denied", &rules)),
        };
        assert!(e.to_json(UNIX_EPOCH).ends_with(r#""attempts":0,"waf":"denied","waf_rules":["942100","949110"]}"#));
        e.waf = Some(("allowed", &[]));
        assert!(e.to_json(UNIX_EPOCH).ends_with(r#""waf":"allowed","waf_rules":[]}"#));
    }
}
