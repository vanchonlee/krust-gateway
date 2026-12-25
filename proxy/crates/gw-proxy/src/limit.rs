//! The in-flight limit: how many HTTP requests, TLS and TCP connections and
//! UDP sessions the process works on at once, across every port.
//!
//! Each one costs memory for as long as it lasts: buffers in the proxy and
//! socket buffers in the kernel, which count against the container's memory
//! limit too. Without a limit, more load than the CPU can serve piles up
//! requests until the container is killed for memory. With it, the excess
//! gets 503 at once (a connection is closed, a datagram dropped), clients can retry
//! elsewhere, and the requests already admitted finish at normal latency.
//!
//! `GW_MAX_IN_FLIGHT` sets the limit; 0 means none. The default is the
//! container's memory limit divided by [`BYTES_PER_REQUEST`], or no limit
//! when the container has none. The memory the WAF's compiled profiles take
//! is set aside first (see [`set_waf_profiles`]), so that a proxy with WAF
//! policies is not killed for memory at a limit sized without them.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Memory allowed per request for the default limit. Measured: about 270 KiB
/// per request in flight with 125 KB responses on GKE, kernel socket memory
/// included (1213 MiB at ~4500). Twice that leaves room for the process
/// itself and for spikes.
pub const BYTES_PER_REQUEST: u64 = 512 * 1024;

/// Memory set aside for the WAF: this much, which leaves room for the one
/// profile that is in memory twice while rules change, and for every
/// profile that is compiled. Measured with the Core Rule Set 4.25.3 on kind
/// (docs/design/waf.md).
pub const WAF_BYTES: u64 = 40 << 20;
pub const WAF_BYTES_PER_PROFILE: u64 = 20 << 20;

static IN_FLIGHT: AtomicU64 = AtomicU64::new(0);
static MAX: AtomicU64 = AtomicU64::new(0);
/// The memory limit the default limit follows; 0 when `GW_MAX_IN_FLIGHT`
/// set the limit, or the container has no memory limit.
static MEMORY: AtomicU64 = AtomicU64::new(0);

/// Sets the limit; 0 means none.
pub fn set_max(max: u64) {
    MAX.store(max, Relaxed);
}

/// In flight now, and the limit.
pub fn state() -> (u64, u64) {
    (IN_FLIGHT.load(Relaxed), MAX.load(Relaxed))
}

/// Holds one place under the limit until dropped.
pub struct Admitted(());

impl Drop for Admitted {
    fn drop(&mut self) {
        IN_FLIGHT.fetch_sub(1, Relaxed);
    }
}

/// Takes a place, or None at the limit.
pub fn try_admit() -> Option<Admitted> {
    let max = MAX.load(Relaxed);
    let n = IN_FLIGHT.fetch_add(1, Relaxed) + 1;
    if max > 0 && n > max {
        IN_FLIGHT.fetch_sub(1, Relaxed);
        return None;
    }
    Some(Admitted(()))
}

/// The default limit for a container memory limit, None without one.
pub fn default_max(memory_limit: Option<u64>) -> u64 {
    memory_limit.map_or(0, |m| (m / BYTES_PER_REQUEST).max(1))
}

/// Sets the default limit, which follows the container's memory limit.
pub fn follow_memory(memory_limit: Option<u64>) {
    MEMORY.store(memory_limit.unwrap_or(0), Relaxed);
    set_max(default_max(memory_limit));
}

/// Sets aside memory for this many compiled WAF profiles, when the limit
/// follows the memory limit; does nothing when `GW_MAX_IN_FLIGHT` set it.
pub fn set_waf_profiles(profiles: usize) {
    let memory = MEMORY.load(Relaxed);
    if memory > 0 {
        set_max(max_with_waf(memory, profiles));
    }
}

fn max_with_waf(memory: u64, profiles: usize) -> u64 {
    default_max(Some(memory.saturating_sub(waf_bytes(profiles))))
}

fn waf_bytes(profiles: usize) -> u64 {
    if profiles == 0 { 0 } else { WAF_BYTES + WAF_BYTES_PER_PROFILE * profiles as u64 }
}

/// Whether the container's memory limit has room for this many compiled WAF
/// profiles, some of them of rules that are only being tried out: these may
/// not leave requests less than half of it. Whatever `GW_MAX_IN_FLIGHT` says.
#[cfg(feature = "waf")]
pub fn trial_fits(profiles: usize) -> bool {
    static LIMIT: std::sync::LazyLock<Option<u64>> = std::sync::LazyLock::new(memory_limit);
    fits(*LIMIT, profiles)
}

#[cfg(feature = "waf")]
fn fits(memory: Option<u64>, profiles: usize) -> bool {
    memory.is_none_or(|m| waf_bytes(profiles) <= m / 2)
}

/// The container's memory limit, from cgroup v2 or v1. None when unlimited
/// or not in a cgroup.
pub fn memory_limit() -> Option<u64> {
    let read = |p: &str| std::fs::read_to_string(p).ok();
    let v = read("/sys/fs/cgroup/memory.max").or_else(|| read("/sys/fs/cgroup/memory/memory.limit_in_bytes"))?;
    // "max" in v2; v1 reports a huge number instead.
    v.trim().parse::<u64>().ok().filter(|&b| b < 1 << 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_follows_the_memory_limit() {
        assert_eq!(default_max(Some(2 << 30)), 4096);
        assert_eq!(default_max(Some(512 << 20)), 1024);
        assert_eq!(default_max(Some(1)), 1);
        assert_eq!(default_max(None), 0);
    }

    #[test]
    fn waf_profiles_take_their_memory_from_the_default() {
        assert_eq!(max_with_waf(512 << 20, 0), 1024);
        // 40 MiB and 20 MiB a profile: 60 MiB with one, 200 MiB with eight.
        assert_eq!(max_with_waf(512 << 20, 1), 904);
        assert_eq!(max_with_waf(512 << 20, 8), 624);
        assert_eq!(max_with_waf(64 << 20, 8), 1);
    }

    #[cfg(feature = "waf")]
    #[test]
    fn rules_are_tried_out_in_half_the_memory() {
        // One profile's in 256 MiB; none of eight's there, all in 1 GiB.
        assert!(fits(Some(256 << 20), 2));
        assert!(!fits(Some(256 << 20), 9));
        assert!(fits(Some(1 << 30), 16));
        assert!(fits(None, 16));
    }

    #[test]
    fn admits_up_to_the_limit_and_frees_on_drop() {
        set_max(2);
        let a = try_admit().expect("first");
        let b = try_admit().expect("second");
        assert!(try_admit().is_none(), "third is over the limit");
        drop(a);
        let c = try_admit().expect("a place was freed");
        assert_eq!(state(), (2, 2));
        drop((b, c));
        set_max(0);
        let many: Vec<_> = (0..100).map(|_| try_admit().expect("no limit")).collect();
        assert_eq!(state().0, 100);
        drop(many);
    }
}
