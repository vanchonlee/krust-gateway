//! Route lookup for the proxy.
//!
//! A [`Router`] is built from the `HttpRouteTable`s the proxy received and
//! answers one question: which rule does this request match?
//!
//! The controller does the hard part. It sends each table's rules already
//! sorted by Gateway API precedence, and already merged with the rules of less
//! specific hostnames (see `HttpRouteTable` in the proto). Here we only pick
//! one table by hostname and return its first matching rule.
//!
//! Everything that can fail (bad regex, bad header name) fails in
//! [`Router::new`], so a bad resource is rejected (NACK) before it serves
//! traffic, and lookups cannot fail. Lookups still allocate (the lowercased
//! host, joined header values); the design's no-allocation goal is open.

use std::collections::HashMap;
use std::fmt;

use gw_model::v1alpha1::{HttpMatch, HttpRouteTable, HttpRule, PathMatchType, StringMatchType};
use http::header::{HOST, HeaderName};
use http::request::Parts;
use http::{HeaderMap, Method};
use regex::Regex;

pub mod path;

/// Every route table of one proxy, indexed for lookup. Each rule carries a
/// `T` built from it once, when the router is built.
#[derive(Debug)]
pub struct Router<T = ()> {
    ports: HashMap<u16, Hosts<T>>,
}

impl<T> Default for Router<T> {
    fn default() -> Self {
        Router { ports: HashMap::new() }
    }
}

/// The rule a request matched.
#[derive(Debug)]
pub struct Match<'a, T = ()> {
    /// Name of the `HttpRouteTable` that was used.
    pub table: &'a str,
    /// Position of the rule in that table.
    pub index: usize,
    pub rule: &'a HttpRule,
    pub data: &'a T,
}

impl<T> Clone for Match<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Match<'_, T> {}

/// Why a set of tables could not be built into a [`Router`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildError {
    pub table: String,
    pub reason: String,
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "route table {}: {}", self.table, self.reason)
    }
}

impl std::error::Error for BuildError {}

#[derive(Debug)]
struct Hosts<T> {
    exact: HashMap<String, Table<T>>,
    /// Wildcard tables keyed by their suffix (".example.com"), longest first.
    wildcards: Vec<(String, Table<T>)>,
    any: Option<Table<T>>,
}

impl<T> Default for Hosts<T> {
    fn default() -> Self {
        Hosts { exact: HashMap::new(), wildcards: Vec::new(), any: None }
    }
}

#[derive(Debug)]
struct Table<T> {
    name: String,
    rules: Vec<Rule<T>>,
}

#[derive(Debug)]
struct Rule<T> {
    source: HttpRule,
    data: T,
    path: PathMatcher,
    method: Option<Method>,
    headers: Vec<(HeaderName, ValueMatcher)>,
    query: Vec<(String, ValueMatcher)>,
}

#[derive(Debug)]
enum PathMatcher {
    Any,
    Exact(String),
    /// Prefix without its trailing slash; "" matches every path.
    Prefix(String),
    Regex(Regex),
}

#[derive(Debug)]
enum ValueMatcher {
    Exact(String),
    Regex(Regex),
}

impl Router {
    /// Builds a router with no per-rule data, rejecting the whole set if any
    /// table is invalid.
    pub fn new(tables: impl IntoIterator<Item = HttpRouteTable>) -> Result<Self, BuildError> {
        Router::with_data(tables, |_| Ok(()))
    }
}

impl<T> Router<T> {
    /// Builds a router, calling `data` once per rule. An error from `data`
    /// rejects the whole set, like any other invalid table.
    pub fn with_data(
        tables: impl IntoIterator<Item = HttpRouteTable>,
        mut data: impl FnMut(&HttpRule) -> Result<T, String>,
    ) -> Result<Self, BuildError> {
        let mut ports: HashMap<u16, Hosts<T>> = HashMap::new();
        for t in tables {
            let fail = |reason: String| BuildError { table: t.name.clone(), reason };
            let port = u16::try_from(t.port).map_err(|_| fail(format!("port {} is out of range", t.port)))?;
            let rules = t
                .rules
                .iter()
                .map(|r| Rule::new(r, data(r)?))
                .collect::<Result<Vec<_>, _>>()
                .map_err(fail)?;
            let hostname = t.hostname.to_ascii_lowercase();
            let table = Table { name: t.name.clone(), rules };
            let hosts = ports.entry(port).or_default();

            let duplicate = if hostname == "*" {
                hosts.any.replace(table).is_some()
            } else if let Some(suffix) = hostname.strip_prefix('*') {
                if !suffix.starts_with('.') || suffix.contains('*') {
                    return Err(fail(format!("hostname {hostname:?} is not a valid wildcard")));
                }
                let dup = hosts.wildcards.iter().any(|(s, _)| s == suffix);
                hosts.wildcards.push((suffix.to_string(), table));
                dup
            } else if hostname.is_empty() || hostname.contains('*') {
                return Err(fail(format!("hostname {hostname:?} is not valid")));
            } else {
                hosts.exact.insert(hostname.clone(), table).is_some()
            };
            if duplicate {
                return Err(BuildError {
                    table: format!("{port}/{hostname}"),
                    reason: "two tables for the same port and hostname".into(),
                });
            }
        }
        for hosts in ports.values_mut() {
            hosts.wildcards.sort_by_key(|w| std::cmp::Reverse(w.0.len()));
        }
        Ok(Router { ports })
    }

    /// Returns the rule a request matches, or `None` for a 404.
    ///
    /// `port` is the listener the request arrived on. The host is taken from
    /// the URI (HTTP/2 `:authority`) or else the `Host` header.
    pub fn lookup<'a>(&'a self, port: u16, req: &Parts) -> Option<Match<'a, T>> {
        let host = host_of(req)?;
        let table = self.ports.get(&port)?.table_for(&host)?;
        let query = req.uri.query();
        table
            .rules
            .iter()
            .enumerate()
            .find(|(_, r)| r.matches(req.uri.path(), &req.method, &req.headers, query))
            .map(|(index, r)| Match { table: &table.name, index, rule: &r.source, data: &r.data })
    }
}

impl<T> Hosts<T> {
    fn table_for(&self, host: &str) -> Option<&Table<T>> {
        if let Some(t) = self.exact.get(host) {
            return Some(t);
        }
        // "*.example.com" covers every subdomain at any depth, but not
        // "example.com" itself.
        self.wildcards
            .iter()
            .find(|(suffix, _)| host.len() > suffix.len() && host.ends_with(suffix.as_str()))
            .map(|(_, t)| t)
            .or(self.any.as_ref())
    }
}

impl<T> Rule<T> {
    fn new(r: &HttpRule, data: T) -> Result<Self, String> {
        let m = r.r#match.clone().unwrap_or_default();
        Ok(Rule {
            path: PathMatcher::new(&m)?,
            method: if m.method.is_empty() {
                None
            } else {
                Some(Method::from_bytes(m.method.as_bytes()).map_err(|_| format!("bad method {:?}", m.method))?)
            },
            headers: m
                .headers
                .iter()
                .map(|h| {
                    let name = HeaderName::from_bytes(h.name.as_bytes()).map_err(|_| format!("bad header name {:?}", h.name))?;
                    Ok((name, ValueMatcher::new(h.r#type(), &h.value)?))
                })
                .collect::<Result<_, String>>()?,
            query: m
                .query_params
                .iter()
                .map(|q| Ok((q.name.clone(), ValueMatcher::new(q.r#type(), &q.value)?)))
                .collect::<Result<_, String>>()?,
            source: r.clone(),
            data,
        })
    }

    fn matches(&self, path: &str, method: &Method, headers: &HeaderMap, query: Option<&str>) -> bool {
        self.path.matches(path)
            && self.method.as_ref().is_none_or(|m| m == method)
            && self.headers.iter().all(|(name, v)| header_value(headers, name).is_some_and(|got| v.matches(&got)))
            && self.query.iter().all(|(name, v)| query_value(query, name).is_some_and(|got| v.matches(&got)))
    }
}

impl PathMatcher {
    fn new(m: &HttpMatch) -> Result<Self, String> {
        let Some(p) = &m.path else { return Ok(PathMatcher::Any) };
        Ok(match p.r#type() {
            PathMatchType::Exact => PathMatcher::Exact(p.value.clone()),
            PathMatchType::Prefix => PathMatcher::Prefix(p.value.trim_end_matches('/').to_string()),
            PathMatchType::Regex => PathMatcher::Regex(full_match(&p.value)?),
            PathMatchType::Unspecified => return Err("path match without a type".into()),
        })
    }

    fn matches(&self, path: &str) -> bool {
        match self {
            PathMatcher::Any => true,
            PathMatcher::Exact(p) => path == p,
            // Element-wise: "/foo" matches "/foo" and "/foo/bar", not "/foobar".
            PathMatcher::Prefix(p) => {
                path.strip_prefix(p.as_str()).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            }
            PathMatcher::Regex(re) => re.is_match(path),
        }
    }
}

impl ValueMatcher {
    fn new(kind: StringMatchType, value: &str) -> Result<Self, String> {
        match kind {
            StringMatchType::Exact => Ok(ValueMatcher::Exact(value.to_string())),
            StringMatchType::Regex => Ok(ValueMatcher::Regex(full_match(value)?)),
            StringMatchType::Unspecified => Err("value match without a type".into()),
        }
    }

    fn matches(&self, got: &str) -> bool {
        match self {
            ValueMatcher::Exact(v) => got == v,
            ValueMatcher::Regex(re) => re.is_match(got),
        }
    }
}

/// Regexes must match the whole value, as in Envoy-based implementations.
fn full_match(pattern: &str) -> Result<Regex, String> {
    Regex::new(&format!("^(?:{pattern})$")).map_err(|e| format!("bad regex {pattern:?}: {e}"))
}

/// The request host, lowercased, without port or trailing dot: the name
/// route tables are chosen by.
pub fn host_of(req: &Parts) -> Option<String> {
    let raw = match req.uri.host() {
        Some(h) => h,
        None => req.headers.get(HOST)?.to_str().ok()?,
    };
    let host = if let Some(rest) = raw.strip_prefix('[') {
        // IPv6 literal: "[::1]:8080" → "[::1]"
        &raw[..rest.find(']')? + 2]
    } else {
        raw.rsplit_once(':').map_or(raw, |(h, _)| h)
    };
    Some(host.trim_end_matches('.').to_ascii_lowercase())
}

/// A repeated header is matched as its values joined by ",", as RFC 9110
/// allows a recipient to combine them.
fn header_value(headers: &HeaderMap, name: &HeaderName) -> Option<String> {
    let mut values = headers.get_all(name).iter().filter_map(|v| v.to_str().ok());
    let first = values.next()?;
    Some(values.fold(first.to_string(), |acc, v| acc + "," + v))
}

/// The first value of a query parameter, percent-decoded.
fn query_value(query: Option<&str>, name: &str) -> Option<String> {
    form_urlencoded::parse(query?.as_bytes())
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

#[cfg(test)]
mod tests;
