//! Timeouts and retries of one request, as set by its HTTPRoute rule.
//!
//! Gateway API semantics:
//! - `timeouts.request` bounds the whole request, retries included.
//! - `timeouts.backendRequest` bounds each attempt to a backend.
//! - A zero duration disables a timeout; an absent one sets no limit.
//! - `retry.attempts` counts retries after the first attempt. Retries happen
//!   on the listed status codes and on connection errors. A timed-out
//!   attempt is retried only when 504 is listed, since that is what the
//!   gateway would answer.
//!
//! This holds the decisions only; the proxy applies them.

use std::time::{Duration, Instant};

use gw_model::v1alpha1::HttpRule;

/// What went wrong with an attempt that produced no usable response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// The connection failed, was refused, or broke before a response.
    Connection,
    /// The attempt ran out of time.
    Timeout,
}

/// Per-request state: deadlines and the retries left.
#[derive(Debug)]
pub struct Attempts {
    deadline: Option<Instant>,
    backend: Option<Duration>,
    retries_left: u32,
    codes: Vec<u16>,
    backoff: Option<Duration>,
    tries: u32,
}

/// The request's deadline has passed: the gateway answers 504.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expired;

impl Attempts {
    /// Starts the clock for a request routed by `rule`.
    pub fn new(rule: &HttpRule, start: Instant) -> Self {
        let t = rule.timeouts.as_ref();
        let request = t.and_then(|t| positive(t.request.as_ref()));
        let backend = t.and_then(|t| positive(t.backend_request.as_ref()));
        let (retries_left, codes, backoff) = match &rule.retry {
            Some(r) => (
                r.retries,
                r.codes.iter().filter_map(|c| u16::try_from(*c).ok()).collect(),
                positive(r.backoff.as_ref()),
            ),
            None => (0, Vec::new(), None),
        };
        Self { deadline: request.map(|d| start + d), backend, retries_left, codes, backoff, tries: 0 }
    }

    /// Starts an attempt. Returns how long to wait first (the backoff, for
    /// a retry) and the attempt's time limit, or [`Expired`] when the
    /// request has no time left.
    pub fn begin(&mut self, now: Instant) -> Result<(Duration, Option<Duration>), Expired> {
        let wait = match (self.tries, self.backoff) {
            (0, _) | (_, None) => Duration::ZERO,
            (_, Some(b)) => b,
        };
        let start = now + wait;
        let remaining = match self.deadline {
            Some(d) if d <= start => return Err(Expired),
            Some(d) => Some(d - start),
            None => None,
        };
        self.tries += 1;
        let limit = match (self.backend, remaining) {
            (Some(b), Some(r)) => Some(b.min(r)),
            (b, r) => b.or(r),
        };
        Ok((wait, limit))
    }

    /// Number of attempts begun so far.
    pub fn tries(&self) -> u32 {
        self.tries
    }

    /// Whether a response with `status` should be retried. Uses up a retry
    /// when it says yes.
    pub fn retry_status(&mut self, status: u16, now: Instant) -> bool {
        self.codes.contains(&status) && self.take(now)
    }

    /// Whether an attempt that failed with `f` should be retried. Uses up a
    /// retry when it says yes.
    pub fn retry_failure(&mut self, f: Failure, now: Instant) -> bool {
        match f {
            Failure::Connection => self.take(now),
            Failure::Timeout => self.codes.contains(&504) && self.take(now),
        }
    }

    /// Whether the request is past its deadline.
    pub fn expired(&self, now: Instant) -> bool {
        self.deadline.is_some_and(|d| now >= d)
    }

    fn take(&mut self, now: Instant) -> bool {
        if self.retries_left == 0 || self.expired(now) {
            return false;
        }
        self.retries_left -= 1;
        true
    }
}

/// A duration above zero; zero and negative mean "no limit".
fn positive(d: Option<&prost_types::Duration>) -> Option<Duration> {
    let d = d?;
    if d.seconds < 0 || (d.seconds == 0 && d.nanos <= 0) {
        return None;
    }
    Some(Duration::new(d.seconds as u64, d.nanos.max(0) as u32))
}

#[cfg(test)]
mod tests {
    use super::*;
    use gw_model::v1alpha1::{Retry, Timeouts};

    fn dur(ms: u64) -> Option<prost_types::Duration> {
        Some(prost_types::Duration { seconds: (ms / 1000) as i64, nanos: ((ms % 1000) * 1_000_000) as i32 })
    }

    fn rule(request: Option<u64>, backend: Option<u64>, retry: Option<(u32, &[u32])>) -> HttpRule {
        HttpRule {
            timeouts: Some(Timeouts { request: request.and_then(dur), backend_request: backend.and_then(dur) }),
            retry: retry.map(|(retries, codes)| Retry { retries, codes: codes.to_vec(), backoff: None }),
            ..Default::default()
        }
    }

    const MS: fn(u64) -> Duration = Duration::from_millis;

    #[test]
    fn attempt_limit_is_the_smaller_of_backend_and_remaining_request_time() {
        let t0 = Instant::now();
        let mut a = Attempts::new(&rule(Some(500), Some(300), None), t0);
        assert_eq!(a.begin(t0), Ok((Duration::ZERO, Some(MS(300)))));
        assert_eq!(a.begin(t0 + MS(400)), Ok((Duration::ZERO, Some(MS(100)))));
        assert_eq!(a.begin(t0 + MS(500)), Err(Expired));
        assert_eq!(a.tries(), 2);
    }

    #[test]
    fn zero_disables_and_absent_sets_no_limit() {
        let t0 = Instant::now();
        assert_eq!(Attempts::new(&rule(Some(0), None, None), t0).begin(t0 + MS(10_000)), Ok((Duration::ZERO, None)));
        assert_eq!(Attempts::new(&HttpRule::default(), t0).begin(t0), Ok((Duration::ZERO, None)));
    }

    #[test]
    fn retries_listed_codes_up_to_attempts() {
        let t0 = Instant::now();
        let mut a = Attempts::new(&rule(None, None, Some((2, &[500]))), t0);
        assert!(!a.retry_status(503, t0), "503 is not listed");
        assert!(a.retry_status(500, t0));
        assert!(a.retry_status(500, t0));
        assert!(!a.retry_status(500, t0), "only two retries");
    }

    #[test]
    fn connection_errors_retry_without_codes_timeouts_need_504() {
        let t0 = Instant::now();
        let mut a = Attempts::new(&rule(None, None, Some((5, &[]))), t0);
        assert!(a.retry_failure(Failure::Connection, t0));
        assert!(!a.retry_failure(Failure::Timeout, t0));
        let mut b = Attempts::new(&rule(None, None, Some((5, &[504]))), t0);
        assert!(b.retry_failure(Failure::Timeout, t0));
        let mut none = Attempts::new(&HttpRule::default(), t0);
        assert!(!none.retry_failure(Failure::Connection, t0));
    }

    #[test]
    fn no_retry_after_the_deadline() {
        let t0 = Instant::now();
        let mut a = Attempts::new(&rule(Some(500), None, Some((5, &[500]))), t0);
        assert!(a.retry_status(500, t0 + MS(100)));
        assert!(!a.retry_status(500, t0 + MS(500)));
        assert!(a.expired(t0 + MS(500)));
    }

    #[test]
    fn backoff_delays_retries_and_counts_against_the_deadline() {
        let t0 = Instant::now();
        let mut r = rule(Some(500), None, Some((3, &[500])));
        r.retry.as_mut().unwrap().backoff = dur(200);
        let mut a = Attempts::new(&r, t0);
        assert_eq!(a.begin(t0), Ok((Duration::ZERO, Some(MS(500)))));
        assert_eq!(a.begin(t0 + MS(100)), Ok((MS(200), Some(MS(200)))));
        assert_eq!(a.begin(t0 + MS(300)), Err(Expired));
    }
}
