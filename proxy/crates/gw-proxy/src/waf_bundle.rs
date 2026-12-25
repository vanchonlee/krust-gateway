//! WAF rules updated while the proxy runs: signed bundles, fetched over
//! HTTP(S), checked, tried out next to the rules in force and then put in
//! force, without a restart. How they are made: `gw-waf-bundle`
//! (controller/cmd/gw-waf-bundle); the design: docs/design/waf-bundles.md.
//!
//! - `GW_WAF_BUNDLE_URL`: where the newest bundle is. Unset: the image's
//!   rules, and nothing is fetched.
//! - `GW_WAF_BUNDLE_KEYS`: comma-separated Ed25519 public keys (Base64 of
//!   their 32 bytes); a bundle signed with any of them is taken. Required.
//! - `GW_WAF_BUNDLE_DIR`: a directory the proxy may write to, for the rules
//!   in use and the last bundle in force, which a restarted container starts
//!   with; default [`DIR`].
//! - `GW_WAF_BUNDLE_POLL_SECONDS`: how often to look for a new one; default
//!   300.
//! - `GW_WAF_TRIAL_SECONDS`: how long after it was signed a bundle is only
//!   tried out: its rules run on a copy of the requests, and what they would
//!   have changed is logged and counted. Default 3600; 0 puts it in force at
//!   once, as does a bundle marked urgent.
//!
//! A bundle is refused, and the rules in force stay, unless one of the keys
//! signed it, it is newer than the rules in use, its Core Rule Set is not
//! older than the image's, every WAF profile in use compiles with it, and
//! [`waf::check`] passes.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{Sender, channel};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::prelude::{BASE64_STANDARD, Engine as _};
use log::{info, warn};
use serde::Deserialize;

use crate::metrics::{METRICS, labels};
use crate::waf::{self, Crs, Extracted};

pub const DIR: &str = "/var/cache/krust-gateway/waf";
/// The last bundle put in force, in the bundle directory.
const CACHED: &str = "active.bundle";

/// The first line of a bundle, which is signed too: a signature made for
/// another purpose, or another version of this format, is not one for this.
const MAGIC: &[u8] = b"krust-waf-bundle v1\n";
/// Most bytes of a bundle, and of the rules in it. The Core Rule Set takes
/// 0.3 MiB and 1.1 MiB.
const MAX_BUNDLE: u64 = 8 << 20;
const MAX_RULES: u64 = 32 << 20;
const MAX_SIGNATURES: usize = 4;

/// How far ahead of this machine's clock a bundle's may be. One from
/// further ahead would keep every later bundle out as older.
const CLOCK_SKEW: u64 = 300;
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the proxy's start waits for the first bundle, so that a new pod
/// does not serve with the image's rules first.
const START_WAIT: Duration = Duration::from_secs(5);

pub struct Settings {
    url: String,
    keys: Vec<Vec<u8>>,
    dir: PathBuf,
    poll: Duration,
    trial: u64,
}

impl Settings {
    /// None without `GW_WAF_BUNDLE_URL`. Panics on a setting that cannot
    /// be meant, as the proxy's other settings do.
    pub fn from_env() -> Option<Settings> {
        let env = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
        let seconds = |name: &str, default: u64| {
            env(name).map_or(default, |v| v.parse().unwrap_or_else(|_| panic!("{name} must be a number of seconds")))
        };
        let url = env("GW_WAF_BUNDLE_URL")?;
        let keys = env("GW_WAF_BUNDLE_KEYS").expect("GW_WAF_BUNDLE_URL needs GW_WAF_BUNDLE_KEYS");
        Some(Settings {
            url,
            keys: keys.split(',').map(|k| key(k).expect("GW_WAF_BUNDLE_KEYS")).collect(),
            dir: env("GW_WAF_BUNDLE_DIR").unwrap_or_else(|| DIR.into()).into(),
            poll: Duration::from_secs(seconds("GW_WAF_BUNDLE_POLL_SECONDS", 300).max(1)),
            trial: seconds("GW_WAF_TRIAL_SECONDS", 3600),
        })
    }
}

fn key(s: &str) -> Result<Vec<u8>, String> {
    let key = BASE64_STANDARD.decode(s.trim()).map_err(|e| format!("{s}: {e}"))?;
    if key.len() == 32 { Ok(key) } else { Err(format!("{s}: {} bytes, not the 32 of an Ed25519 public key", key.len())) }
}

/// What is signed.
#[derive(Deserialize)]
struct Bundle {
    /// The publisher's name for it.
    version: String,
    /// When it was signed, in seconds since the epoch. The order of bundles:
    /// one is never replaced by an older one.
    created: u64,
    /// Put in force at once, without a trial.
    #[serde(default)]
    urgent: bool,
    /// The rules as build/fetch-crs.sh lays them out, by path.
    files: BTreeMap<String, String>,
}

/// Reads a bundle that one of the keys signed: [`MAGIC`], one line
/// `sig <Base64>` for each signature, an empty line, and the payload, JSON
/// compressed with gzip. Nothing of the payload is looked at before its
/// signature is verified.
fn open(bytes: &[u8], keys: &[Vec<u8>]) -> Result<Bundle, String> {
    let mut rest = bytes.strip_prefix(MAGIC).ok_or("not a rule bundle of version 1")?;
    let mut signatures = Vec::new();
    loop {
        let end = rest.iter().position(|&b| b == b'\n').ok_or("the bundle's header has no end")?;
        let line = &rest[..end];
        rest = &rest[end + 1..];
        if line.is_empty() {
            break;
        }
        let sig = line.strip_prefix(b"sig ").ok_or("an unknown line in the bundle's header")?;
        signatures.push(BASE64_STANDARD.decode(sig).map_err(|e| format!("signature: {e}"))?);
        if signatures.len() > MAX_SIGNATURES {
            return Err(format!("more than {MAX_SIGNATURES} signatures"));
        }
    }
    let signed = [MAGIC, rest].concat();
    let verified = keys.iter().any(|k| {
        let key = ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, k);
        signatures.iter().any(|s| key.verify(&signed, s).is_ok())
    });
    if !verified {
        return Err("no signature by a key of GW_WAF_BUNDLE_KEYS".into());
    }
    let mut json = Vec::new();
    flate2::read::GzDecoder::new(rest).take(MAX_RULES + 1).read_to_end(&mut json).map_err(|e| format!("payload: {e}"))?;
    if json.len() as u64 > MAX_RULES {
        return Err(format!("more than {MAX_RULES} bytes of rules"));
    }
    let bundle: Bundle = serde_json::from_slice(&json).map_err(|e| format!("payload: {e}"))?;
    let plain = |s: &str| {
        (1..=128).contains(&s.len()) && !s.starts_with('.') && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
    };
    if !plain(&bundle.version) {
        return Err(format!("version {:?}", bundle.version));
    }
    if let Some(path) = bundle.files.keys().find(|p| !plain(p.strip_prefix("rules/").unwrap_or(p))) {
        return Err(format!("file name {path:?}"));
    }
    Ok(bundle)
}

/// "4.25.3" as numbers, to compare; empty, older than any, when it is not
/// a version.
fn numbers(version: &str) -> Vec<u32> {
    version.trim().split('.').map(str::parse).collect::<Result<_, _>>().unwrap_or_default()
}

/// What became of a bundle.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Unchanged,
    Trying,
    Enforced,
}

struct Trial {
    crs: Arc<Crs>,
    bytes: Vec<u8>,
    version: String,
    created: u64,
    /// When it is put in force, in seconds since the epoch.
    until: u64,
}

struct Updater {
    settings: Settings,
    /// The image's Core Rule Set version.
    image: String,
    /// When the bundle in force was signed; 0 for the image's rules.
    created: u64,
    trial: Option<Trial>,
    /// Makes every directory of rules a new one.
    extracted: u64,
}

impl Updater {
    fn new(settings: Settings, image: String) -> Updater {
        Updater { settings, image, created: 0, trial: None, extracted: 0 }
    }

    /// Empties the directory of what an earlier process left, except the
    /// last bundle in force, and puts that in force.
    fn restore(&mut self) -> Result<Option<Outcome>, String> {
        let dir = &self.settings.dir;
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?.flatten() {
            if entry.file_name().to_string_lossy().starts_with("rules-") {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
        let Ok(bytes) = std::fs::read(dir.join(CACHED)) else { return Ok(None) };
        let bundle = open(&bytes, &self.settings.keys)?;
        let (version, created) = (bundle.version.clone(), bundle.created);
        let crs = self.extract(bundle)?;
        waf::enforce(crs)?;
        info!("waf: rules {version} in force, as before the restart");
        self.created = created;
        Ok(Some(Outcome::Enforced))
    }

    /// Takes a bundle that was fetched at `now`. On an error the rules in
    /// force, and those being tried out, stay.
    fn offer(&mut self, bytes: Vec<u8>, now: u64) -> Result<Outcome, String> {
        let bundle = open(&bytes, &self.settings.keys)?;
        let (version, created) = (bundle.version.clone(), bundle.created);
        let current = self.trial.as_ref().map_or(self.created, |t| t.created);
        if created == current {
            return Ok(Outcome::Unchanged);
        }
        if created < current {
            return Err(format!("{version}: signed before the rules in use ({created}, {current})"));
        }
        if created > now + CLOCK_SKEW {
            return Err(format!("{version}: signed in the future ({created}; it is {now})"));
        }
        let until = if bundle.urgent { now } else { created.saturating_add(self.settings.trial) };
        let urgent = if bundle.urgent { ", urgent" } else { "" };
        let crs = self.extract(bundle).map_err(|e| format!("{version}: {e}"))?;
        waf::check(&crs).map_err(|e| format!("{version}: {e}"))?;
        if until <= now {
            waf::enforce(crs).map_err(|e| format!("{version}: {e}"))?;
            info!("waf: rules {version} in force{urgent}");
            self.trial = None;
            self.enforced(created, &bytes);
            return Ok(Outcome::Enforced);
        }
        waf::try_out(crs.clone()).map_err(|e| format!("{version}: {e}"))?;
        info!("waf: trying out rules {version}; in force in {}s", until - now);
        self.trial = Some(Trial { crs, bytes, version, created, until });
        Ok(Outcome::Trying)
    }

    /// Puts the rules being tried out in force if it is time.
    fn end_trial(&mut self, now: u64) -> Result<Option<Outcome>, String> {
        let Some(t) = self.trial.take_if(|t| t.until <= now) else { return Ok(None) };
        if let Err(e) = waf::enforce(t.crs) {
            // For a profile that came during the trial.
            waf::drop_trial();
            return Err(format!("{}: {e}", t.version));
        }
        info!("waf: rules {} in force after their trial", t.version);
        self.enforced(t.created, &t.bytes);
        Ok(Some(Outcome::Enforced))
    }

    fn enforced(&mut self, created: u64, bytes: &[u8]) {
        self.created = created;
        // Written whole or not at all.
        let tmp = self.settings.dir.join("active.tmp");
        if let Err(e) = std::fs::write(&tmp, bytes).and_then(|()| std::fs::rename(&tmp, self.settings.dir.join(CACHED))) {
            warn!("waf: the rules in force are not kept for a restart: {e}");
        }
    }

    /// Writes a bundle's rules to a directory of their own, for the engine
    /// to read, unless their Core Rule Set is older than the image's: an
    /// upgraded proxy is not to go back to rules it was upgraded from.
    fn extract(&mut self, bundle: Bundle) -> Result<Arc<Crs>, String> {
        let crs = bundle.files.get("VERSION").ok_or("no VERSION of the Core Rule Set")?.trim();
        if numbers(crs) < numbers(&self.image) {
            return Err(format!("its Core Rule Set, {crs:?}, is older than the image's, {}", self.image));
        }
        self.extracted += 1;
        let dir = Extracted(self.settings.dir.join(format!("rules-{}", self.extracted)));
        let write = |path: &Path, text: &str| std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()));
        std::fs::create_dir_all(dir.0.join("rules")).map_err(|e| format!("{}: {e}", dir.0.display()))?;
        for (path, text) in &bundle.files {
            write(&dir.0.join(path), text)?;
        }
        Ok(Arc::new(Crs::from_bundle(dir, bundle.version, bundle.created)?))
    }
}

/// Fetches bundles, and remembers which it has.
struct Fetcher {
    agent: ureq::Agent,
    url: String,
    /// The ETag of the last bundle that was taken.
    etag: Option<String>,
}

struct Fetched {
    bytes: Vec<u8>,
    etag: Option<String>,
}

impl Fetcher {
    fn new(url: &str) -> Fetcher {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = ureq::tls::TlsConfig::builder()
            .root_certs(ureq::tls::RootCerts::from(system_roots()))
            .unversioned_rustls_crypto_provider(provider)
            .build();
        // Follows redirects (GitHub answers release downloads with one) and
        // goes through HTTPS_PROXY where that is set.
        let agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .timeout_global(Some(FETCH_TIMEOUT))
            .http_status_as_error(false)
            .user_agent(concat!("krust-gateway/", env!("CARGO_PKG_VERSION")))
            .build()
            .new_agent();
        Fetcher { agent, url: url.into(), etag: None }
    }

    /// The bundle; None when it is the last one still.
    fn fetch(&self) -> Result<Option<Fetched>, String> {
        let mut req = self.agent.get(&self.url);
        if let Some(etag) = &self.etag {
            req = req.header("if-none-match", etag);
        }
        let mut resp = req.call().map_err(|e| e.to_string())?;
        match resp.status().as_u16() {
            200 => {}
            304 => return Ok(None),
            status => return Err(format!("status {status}")),
        }
        let etag = resp.headers().get("etag").and_then(|v| v.to_str().ok()).map(String::from);
        let bytes = resp.body_mut().with_config().limit(MAX_BUNDLE).read_to_vec().map_err(|e| e.to_string())?;
        Ok(Some(Fetched { bytes, etag }))
    }
}

/// The system's CA certificates, from `SSL_CERT_FILE` or where the image
/// has them.
fn system_roots() -> Vec<ureq::tls::Certificate<'static>> {
    let path = std::env::var("SSL_CERT_FILE").unwrap_or_else(|_| "/etc/ssl/certs/ca-certificates.crt".into());
    let pem = std::fs::read(&path).unwrap_or_else(|e| {
        warn!("waf: {path}: {e}: no https bundle can be fetched");
        Vec::new()
    });
    ureq::tls::parse_pem(&pem)
        .filter_map(|item| match item {
            Ok(ureq::tls::PemItem::Certificate(c)) => Some(c),
            _ => None,
        })
        .collect()
}

/// Looks once for a new bundle, and takes it.
fn poll(fetcher: &mut Fetcher, updater: &mut Updater) {
    let result = match fetcher.fetch() {
        Ok(None) => "unchanged",
        Ok(Some(Fetched { bytes, etag })) => match updater.offer(bytes, now()) {
            Ok(outcome) => {
                fetcher.etag = etag;
                if outcome == Outcome::Unchanged { "unchanged" } else { "updated" }
            }
            // Fetched again next time: what stood in its way may be gone.
            Err(e) => refused(fetcher, &e),
        },
        Err(e) => {
            warn!("waf: fetch the rule bundle: {e}");
            "error"
        }
    };
    METRICS.waf_bundle_fetches.with(&labels(&[("result", result)])).inc();
}

fn refused(fetcher: &mut Fetcher, e: &str) -> &'static str {
    warn!("waf: rule bundle refused, the rules in force stay: {e}");
    fetcher.etag = None;
    "refused"
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Starts the thread that keeps the rules up to date. Returns once rules
/// are in force that an earlier process or the first fetch left, or after
/// [`START_WAIT`]: a server of bundles that does not answer holds a new pod
/// up no longer, and the image's rules serve until one does.
pub fn start(settings: Settings) {
    let (ready_tx, ready_rx) = channel();
    std::thread::Builder::new().name("waf-bundle".into()).spawn(move || run(settings, ready_tx)).expect("thread for WAF rules");
    if ready_rx.recv_timeout(START_WAIT).is_err() {
        warn!("waf: no rule bundle yet: starting with the image's rules");
    }
}

fn run(settings: Settings, ready: Sender<()>) {
    info!("waf: looking for new rules every {}s, trial {}s", settings.poll.as_secs(), settings.trial);
    let image = waf::crs_version(&waf::image_dir()).unwrap_or_default();
    let mut fetcher = Fetcher::new(&settings.url);
    let every = settings.poll;
    let mut updater = Updater::new(settings, image);
    match updater.restore() {
        Ok(Some(_)) => {
            let _ = ready.send(());
        }
        Ok(None) => {}
        Err(e) => warn!("waf: rules of before the restart not used: {e}"),
    }
    loop {
        poll(&mut fetcher, &mut updater);
        // Nobody waits after the first time.
        let _ = ready.send(());
        // Proxies started together do not ask together.
        let next = Instant::now() + every.mul_f64(0.9 + 0.2 * fastrand::f64());
        loop {
            if let Err(e) = updater.end_trial(now()) {
                METRICS.waf_bundle_fetches.with(&labels(&[("result", refused(&mut fetcher, &e))])).inc();
            }
            let left = next.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            let trial = updater.trial.as_ref().map(|t| Duration::from_secs(t.until.saturating_sub(now()).max(1)));
            std::thread::sleep(trial.map_or(left, |t| t.min(left)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair as _};
    use std::io::Write as _;

    /// Enough for [`waf::check`]: denies a UNION SELECT.
    const RULES: &str = "SecRule ARGS \"@rx (?i)union\\s+select\" \"id:942100,phase:2,deny,t:urlDecodeUni,tag:'attack-sqli'\"\n";

    fn pair(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    fn public(seed: u8) -> Vec<u8> {
        pair(seed).public_key().as_ref().to_vec()
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), Default::default());
        gz.write_all(data).unwrap();
        gz.finish().unwrap()
    }

    fn sign(seeds: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        for &s in seeds {
            let sig = pair(s).sign(&[MAGIC, payload].concat());
            out.extend(format!("sig {}\n", BASE64_STANDARD.encode(sig)).bytes());
        }
        out.push(b'\n');
        out.extend(payload);
        out
    }

    fn json(crs: &str, created: u64, urgent: bool, rules: &str) -> serde_json::Value {
        serde_json::json!({
            "version": format!("{crs}-{created}"), "created": created, "urgent": urgent,
            "files": {"VERSION": crs, "crs-setup.conf": "", "rules/REQUEST-942.conf": rules},
        })
    }

    fn bundle(crs: &str, created: u64, urgent: bool, rules: &str) -> Vec<u8> {
        sign(&[1], &gzip(json(crs, created, urgent, rules).to_string().as_bytes()))
    }

    fn updater(name: &str) -> Updater {
        let dir = std::env::temp_dir().join(format!("gw-waf-bundle-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        reopen(dir)
    }

    fn reopen(dir: PathBuf) -> Updater {
        let settings = Settings { url: String::new(), keys: vec![public(1)], dir, poll: Duration::from_secs(1), trial: 100 };
        let mut u = Updater::new(settings, "4.25.0".into());
        u.restore().unwrap();
        u
    }

    #[test]
    fn opens_only_what_a_key_signed() {
        let good = bundle("4.25.3", 5, false, RULES);
        let b = open(&good, &[public(1)]).unwrap();
        assert_eq!((b.version.as_str(), b.created, b.urgent), ("4.25.3-5", 5, false));
        // Two keys, while one takes over from the other.
        assert!(open(&good, &[public(2), public(1)]).is_ok());
        let payload = gzip(json("4.25.3", 5, false, RULES).to_string().as_bytes());
        assert!(open(&sign(&[1, 2], &payload), &[public(2)]).is_ok());

        assert!(open(&good, &[public(2)]).is_err(), "another key");
        assert!(open(&good, &[]).is_err(), "no key");
        assert!(open(&sign(&[], &payload), &[public(1)]).is_err(), "no signature");
        assert!(open(&sign(&[1; 5], &payload), &[public(1)]).is_err(), "too many signatures");
        for i in [0, MAGIC.len() + 6, good.len() - 1] {
            let mut bad = good.clone();
            bad[i] ^= 1;
            assert!(open(&bad, &[public(1)]).is_err(), "byte {i} changed");
        }
        for n in [0, 10, MAGIC.len(), MAGIC.len() + 20, good.len() - 1] {
            assert!(open(&good[..n], &[public(1)]).is_err(), "cut to {n}");
        }
    }

    #[test]
    fn a_signed_bundle_writes_nowhere_else() {
        for name in ["../x", "/etc/x", "rules/../x", "rules/a/b", "rules/", ".hidden", "rules/..", "a b"] {
            let payload = serde_json::json!({"version": "1", "created": 1, "files": {name: ""}}).to_string();
            let e = open(&sign(&[1], &gzip(payload.as_bytes())), &[public(1)]).err().unwrap_or_default();
            assert!(e.contains("file name"), "{name}: {e}");
        }
        let bomb = gzip(&vec![b' '; MAX_RULES as usize + 1]);
        assert!(open(&sign(&[1], &bomb), &[public(1)]).err().unwrap().contains("bytes of rules"));
    }

    #[test]
    fn compares_versions_as_numbers() {
        assert!(numbers("4.25.10") > numbers("4.25.9\n"));
        assert!(numbers("4.25.0") < numbers("4.30.0"));
        assert!(numbers("") < numbers("0.1") && numbers("x.1") < numbers("0.1"));
    }

    #[test]
    fn tries_a_bundle_out_then_enforces_it() {
        let _rules = waf::TEST_RULES.lock().unwrap_or_else(|e| e.into_inner());
        let mut u = updater("trial");
        assert_eq!(u.offer(bundle("4.25.0", 1000, false, RULES), 1010), Ok(Outcome::Trying));
        assert_eq!(u.offer(bundle("4.25.0", 1000, false, RULES), 1020), Ok(Outcome::Unchanged));
        assert_eq!(u.end_trial(1099), Ok(None));
        assert_eq!(u.created, 0);
        assert_eq!(u.end_trial(1100), Ok(Some(Outcome::Enforced)));
        assert_eq!(u.created, 1000);
        assert_eq!(u.offer(bundle("4.25.0", 1000, false, RULES), 1110), Ok(Outcome::Unchanged));

        // Signed longer ago than the trial takes, as a new pod finds it.
        assert_eq!(u.offer(bundle("4.25.0", 1200, false, RULES), 1300), Ok(Outcome::Enforced));
        // An urgent one ends the trial of another.
        assert_eq!(u.offer(bundle("4.25.1", 1400, false, RULES), 1400), Ok(Outcome::Trying));
        assert_eq!(u.offer(bundle("4.25.0", 1401, true, RULES), 1401), Ok(Outcome::Enforced));
        assert_eq!(u.end_trial(9999), Ok(None));

        // What was in force is after a restart; the rest is cleaned up.
        assert_eq!(u.offer(bundle("4.25.1", 1500, false, RULES), 1500), Ok(Outcome::Trying));
        let dir = u.settings.dir.clone();
        std::fs::create_dir_all(dir.join("rules-99")).unwrap();
        std::mem::forget(u);
        let u = reopen(dir.clone());
        assert_eq!(u.created, 1401);
        assert!(!dir.join("rules-99").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn refuses_a_bundle_and_keeps_the_rules() {
        let _rules = waf::TEST_RULES.lock().unwrap_or_else(|e| e.into_inner());
        let mut u = updater("refuse");
        assert_eq!(u.offer(bundle("4.25.0", 1000, true, RULES), 1000), Ok(Outcome::Enforced));
        let mut refused = |b: Vec<u8>, why: &str| {
            let e = u.offer(b, 2000).unwrap_err();
            assert!(e.contains(why), "{why}: {e}");
            assert_eq!(u.created, 1000);
        };
        refused(bundle("4.25.0", 999, true, RULES), "signed before");
        refused(bundle("4.25.0", 2301, true, RULES), "in the future");
        refused(bundle("4.24.9", 1500, true, RULES), "older than the image's");
        refused(bundle("4.25.0", 1500, true, &format!("{RULES}SecRule ARGS \"@rx (\" \"id:1,phase:1,deny\"\n")), "rule 1: ");
        refused(bundle("4.25.0", 1500, true, &format!("{RULES}SecRule ARGS\n")), "4.25.0-1500: parse error");
        refused(bundle("4.25.0", 1500, true, ""), "no Core Rule Set rules");
        refused(bundle("4.25.0", 1500, true, &format!("{RULES}SecAction \"id:2,phase:1,deny\"\n")), "deny a plain request");
        refused(bundle("4.25.0", 1500, true, &RULES.replace("union", "x")), "SQL injection through");
        // Only the rules in force are left on disk, and their bundle.
        assert_eq!(std::fs::read_dir(&u.settings.dir).unwrap().count(), 2);
        let _ = std::fs::remove_dir_all(&u.settings.dir);
    }

    #[test]
    fn reads_keys() {
        assert_eq!(key(&BASE64_STANDARD.encode(public(1))).unwrap(), public(1));
        assert!(key("AAAA").is_err() && key("not Base64").is_err());
    }
}
