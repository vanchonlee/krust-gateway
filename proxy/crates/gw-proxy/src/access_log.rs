//! Access log: one JSON object per HTTP request on stdout, apart from the
//! proxy's own log on stderr, so a log pipeline can parse every stdout line.
//! `GW_ACCESS_LOG=off` turns it off.
//!
//! The path is logged without its query string, which may carry secrets.

use std::fmt::Write as _;
use std::io::Write as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// What is logged of one request.
pub struct Entry<'a> {
    pub port: u16,
    pub client: Option<String>,
    pub method: &'a str,
    pub authority: &'a str,
    pub path: &'a str,
    pub proto: &'a str,
    pub status: u16,
    pub duration: Duration,
    pub bytes_sent: usize,
    pub route: &'a str,
    pub backend: &'a str,
    pub upstream: Option<String>,
    pub attempts: u32,
    pub error: Option<String>,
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
        s.push('}');
        s
    }

    pub fn write(&self) {
        let mut line = self.to_json(SystemTime::now());
        line.push('\n');
        // One write per line, so lines from different threads never interleave.
        let _ = std::io::stdout().lock().write_all(line.as_bytes());
    }
}

/// Appends `,"key":"value"` (no comma first when `s` is just "{").
fn field(s: &mut String, key: &str, value: &str) {
    if s.len() > 1 {
        s.push(',');
    }
    s.push('"');
    s.push_str(key);
    s.push_str("\":\"");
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
    fn writes_escaped_json() {
        let e = Entry {
            port: 443,
            client: Some("10.0.0.1:5000".into()),
            method: "GET",
            authority: "a.example",
            path: "/x\"y",
            proto: "HTTP/1.1",
            status: 200,
            duration: Duration::from_micros(1500),
            bytes_sent: 10,
            route: "ns/r",
            backend: "ns/svc:80",
            upstream: None,
            attempts: 1,
            error: Some("line\nbreak".into()),
        };
        assert_eq!(
            e.to_json(UNIX_EPOCH),
            r#"{"time":"1970-01-01T00:00:00.000Z","port":443,"client":"10.0.0.1:5000","method":"GET","authority":"a.example","path":"/x\"y","proto":"HTTP/1.1","status":200,"duration_ms":1.500,"bytes_sent":10,"route":"ns/r","backend":"ns/svc:80","upstream":"","attempts":1,"error":"line\nbreak"}"#
        );
    }
}
