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
//! What is inspected: the request line, the headers and, when the request
//! says its length and it is at most [`BODY_LIMIT`], the body. A longer
//! body, or one of unknown length, goes to the backend uninspected (its
//! headers and arguments are still inspected), as AWS WAF, Cloud Armor and
//! the other cloud WAFs do past their limits. The body is read before the
//! request is forwarded, so the backend gets nothing of a request the rules
//! deny. Responses are not inspected.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use gw_model::v1alpha1::{HttpRouteTable, WafExclusion, WafProfile, WafTechnology};
use log::{error, info};
use pingora::prelude::*;
use zentinel_modsec::{ModSecurity, Transaction};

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

/// One compiled profile.
pub struct Waf {
    engine: ModSecurity,
    /// Matches are logged, and the request goes on.
    pub detection_only: bool,
}

/// What the rules decided.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    /// Answer with this status, or close the connection when `drop` is set.
    Deny { status: u16, drop: bool, rules: Vec<String> },
}

/// The profiles of a configuration, by name.
#[derive(Default)]
pub struct Profiles(HashMap<String, Arc<Waf>>);

impl Profiles {
    /// Compiles the profiles the tables name that `previous` does not have.
    /// One that does not compile is left out, and logged.
    pub fn build(tables: &[HttpRouteTable], previous: &Profiles) -> Profiles {
        let mut out = HashMap::new();
        for p in tables.iter().flat_map(|t| &t.rules).filter_map(|r| r.waf.as_ref()) {
            if out.contains_key(&p.name) {
                continue;
            }
            let waf = match previous.0.get(&p.name) {
                Some(w) => Some(w.clone()),
                None => crs().and_then(|crs| Waf::compile(p, crs)).inspect_err(|e| error!("waf profile {}: {e}", p.name)).ok(),
            };
            if let Some(w) = waf {
                out.insert(p.name.clone(), w);
            }
        }
        Profiles(out)
    }

    pub fn get(&self, name: &str) -> Option<&Arc<Waf>> {
        self.0.get(name)
    }
}

/// The Core Rule Set on disk.
struct Crs {
    dir: PathBuf,
    /// The technologies of each rule that has some.
    technologies: BTreeMap<u32, Vec<WafTechnology>>,
}

/// The Core Rule Set, read once.
fn crs() -> Result<&'static Crs, String> {
    static CRS: OnceLock<Result<Crs, String>> = OnceLock::new();
    CRS.get_or_init(|| {
        let dir = PathBuf::from(std::env::var("GW_WAF_CRS_DIR").unwrap_or_else(|_| CRS_DIR.into()));
        let crs = Crs::read(&dir)?;
        info!("waf: Core Rule Set in {}, {} rules for some technology", dir.display(), crs.technologies.len());
        Ok(crs)
    })
    .as_ref()
    .map_err(Clone::clone)
}

impl Crs {
    fn read(dir: &Path) -> Result<Crs, String> {
        let rules = dir.join("rules");
        let mut technologies = BTreeMap::new();
        let entries = std::fs::read_dir(&rules).map_err(|e| format!("{}: {e}", rules.display()))?;
        for entry in entries {
            let path = entry.map_err(|e| format!("{}: {e}", rules.display()))?.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            if name.starts_with("REQUEST-") && name.ends_with(".conf") {
                let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                technologies.extend(rule_technologies(&text));
            }
        }
        if technologies.is_empty() {
            return Err(format!("{}: no Core Rule Set rules", rules.display()));
        }
        Ok(Crs { dir: dir.to_path_buf(), technologies })
    }
}

/// The technologies of each rule of a rules file that has some tag of
/// [`TECHNOLOGY_TAGS`].
fn rule_technologies(text: &str) -> Vec<(u32, Vec<WafTechnology>)> {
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
        let mut techs = Vec::new();
        let mut rest = d.as_str();
        while let Some(i) = rest.find("tag:'") {
            rest = &rest[i + 5..];
            let tag = &rest[..rest.find('\'').unwrap_or(rest.len())];
            for (tech, tags) in TECHNOLOGY_TAGS {
                if tags.contains(&tag) && !techs.contains(tech) {
                    techs.push(*tech);
                }
            }
        }
        if !techs.is_empty() {
            out.push((id, techs));
        }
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
        Ok(Arc::new(Waf { engine, detection_only: p.detection_only }))
    }

    #[cfg(test)]
    fn from_rules(rules: &str) -> Self {
        Waf { engine: ModSecurity::from_string(rules).expect("rules"), detection_only: false }
    }

    /// Runs the rules on the request, reading its body when [`BODY_LIMIT`]
    /// allows. A body that was read is forwarded from Pingora's buffer.
    pub async fn inspect(&self, session: &mut Session, port: u16) -> Result<Verdict> {
        let client = session.client_addr().and_then(|a| a.as_inet()).copied();
        let mut tx = self.head(session.req_header(), client, port);
        if let Some(v) = verdict(&tx) {
            return Ok(v);
        }
        let length = session
            .req_header()
            .headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok());
        if !session.as_mut().is_body_empty() && length.is_some_and(|l| l <= BODY_LIMIT) {
            session.as_mut().enable_retry_buffering();
            while let Some(chunk) = session.read_request_body().await? {
                tx.append_request_body(&chunk).or_err(ErrorType::InternalError, "waf body")?;
            }
        }
        Ok(body(tx))
    }

    /// Phase 1: the request line and headers.
    fn head(&self, req: &RequestHeader, client: Option<SocketAddr>, port: u16) -> Transaction {
        let mut tx = self.engine.new_transaction();
        if let Some(c) = client {
            tx.set_client_addr(&c.ip().to_string(), c.port());
        }
        tx.set_server_addr("0.0.0.0", port);
        let target = req.uri.path_and_query().map_or("/", |p| p.as_str());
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

/// Phase 2: the body, if it was appended, and the arguments.
fn body(mut tx: Transaction) -> Verdict {
    let _ = tx.process_request_body();
    verdict(&tx).unwrap_or(Verdict::Pass)
}

fn verdict(tx: &Transaction) -> Option<Verdict> {
    let i = tx.intervention()?;
    let status = if (400..600).contains(&i.status) { i.status } else { 403 };
    Some(Verdict::Deny { status, drop: i.drop_connection, rules: i.rule_ids.clone() })
}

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
    let _ = writeln!(d, "SecRuleEngine On\nSecRequestBodyAccess On\nInclude {dir}/crs-setup.conf");
    let _ = writeln!(
        d,
        "SecAction \"id:900000,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',setvar:tx.blocking_paranoia_level={paranoia}\""
    );
    let _ = writeln!(d, "Include {dir}/rules/REQUEST-*.conf");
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

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut tx = waf.head(req, None, 80);
        if let Some(v) = verdict(&tx) {
            return v;
        }
        tx.append_request_body(data).unwrap();
        body(tx)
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
        Crs { dir: "/crs".into(), technologies: rule_technologies(text).into_iter().collect() }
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
}
