//! The path routing sees, and the backend gets.
//!
//! Routes match on the path as it is written, and a backend may read the
//! same path differently: decode `%2F` into a slash, `%61` into `a`, take
//! `\` or `..;` for a separator or a dot segment, merge `//`. Then
//! `/public/..%2Fadmin` matches a route for `/public` and reaches the
//! backend's `/admin`. So the path is normalized before routing, the way
//! Envoy Gateway does by default (Envoy's `normalize_path`,
//! `merge_slashes` and `path_with_escaped_slashes_action:
//! UNESCAPE_AND_REDIRECT`), and the backend gets the normalized path.

/// What becomes of `%2F` and `%5C` (escaped `/` and `\`) in a path: the
/// actions of Envoy's `path_with_escaped_slashes_action`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscapedSlashes {
    /// Left as they are: a segment `..%2Fadmin` is no dot segment.
    Keep,
    /// The request is refused (400).
    Reject,
    /// Decoded, and the client redirected (307) to the normalized path, so
    /// that every party sees the same path. The default.
    Redirect,
    /// Decoded, and the request goes on with the normalized path.
    Forward,
}

impl EscapedSlashes {
    /// From the word in GW_ESCAPED_SLASHES.
    pub fn parse(word: &str) -> Option<Self> {
        match word {
            "keep" => Some(Self::Keep),
            "reject" => Some(Self::Reject),
            "redirect" => Some(Self::Redirect),
            "forward" => Some(Self::Forward),
            _ => None,
        }
    }
}

/// How paths are normalized. The default is Envoy Gateway's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    pub escaped_slashes: EscapedSlashes,
    /// Whether `//` becomes `/`.
    pub merge_slashes: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options { escaped_slashes: EscapedSlashes::Redirect, merge_slashes: true }
    }
}

/// What to do with a request, given its path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Normalized {
    /// The path is normal already.
    Unchanged,
    /// Go on with this path instead.
    Changed(String),
    /// Send the client to this path (307).
    Redirect(String),
    /// Refuse the request (400).
    Reject,
}

/// Normalizes the path of a request (without its query). Paths that do not
/// start with `/`, such as `*` and the empty path of CONNECT, are left
/// alone.
///
/// In Envoy's order: escaped slashes first, then the path is normalized
/// (RFC 3986 section 6.2.2: escaped unreserved characters decoded, dot
/// segments removed; `\` is a `/`, and a `..;` or `.;` segment, with its
/// parameters, a dot segment), then slashes are merged.
pub fn normalize(path: &str, o: Options) -> Normalized {
    if !path.starts_with('/') || normal(path, o) {
        return Normalized::Unchanged;
    }
    let mut unescaped = None;
    if o.escaped_slashes != EscapedSlashes::Keep && has_escaped_slash(path) {
        if o.escaped_slashes == EscapedSlashes::Reject {
            return Normalized::Reject;
        }
        unescaped = Some(unescape_slashes(path));
    }
    let mut out = canonical(unescaped.as_deref().unwrap_or(path));
    if o.merge_slashes {
        out = merge_slashes(&out);
    }
    if unescaped.is_some() && o.escaped_slashes == EscapedSlashes::Redirect {
        Normalized::Redirect(out)
    } else if out == path {
        Normalized::Unchanged
    } else {
        Normalized::Changed(out)
    }
}

/// Whether normalizing would leave the path as it is, told without
/// allocating: nothing escaped, no `\`, no dot segment and, if they are
/// merged, no `//`. Most paths are like that.
fn normal(path: &str, o: Options) -> bool {
    let to_decode = path.bytes().any(|b| b == b'%' || b == b'\\');
    let to_merge = o.merge_slashes && path.contains("//");
    !to_decode && !to_merge && !path[1..].split('/').any(|s| dots(s).is_some())
}

fn escaped_slash(b: &[u8]) -> bool {
    matches!(b, [b'%', b'2', b'f' | b'F', ..] | [b'%', b'5', b'c' | b'C', ..])
}

fn has_escaped_slash(path: &str) -> bool {
    let b = path.as_bytes();
    (0..b.len()).any(|i| escaped_slash(&b[i..]))
}

fn unescape_slashes(path: &str) -> String {
    let b = path.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if escaped_slash(&b[i..]) {
            out.push(if b[i + 1] == b'2' { b'/' } else { b'\\' });
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    // Only ASCII was replaced, by ASCII.
    String::from_utf8(out).expect("still UTF-8")
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// RFC 3986 unreserved characters: their escaped and plain forms are the
/// same character, so they are written plain.
fn unreserved(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~')
}

/// The path with escaped unreserved characters decoded, `\` turned into
/// `/`, and dot segments removed. Other escapes stay as they are, so that
/// nothing is decoded twice.
fn canonical(path: &str) -> String {
    let b = path.as_bytes();
    let mut decoded = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let value = match (b.get(i + 1).copied().and_then(hex), b.get(i + 2).copied().and_then(hex)) {
                    (Some(h), Some(l)) => Some(h << 4 | l),
                    _ => None,
                };
                match value {
                    Some(c) if unreserved(c) => {
                        decoded.push(c);
                        i += 3;
                    }
                    _ => {
                        decoded.push(b'%');
                        i += 1;
                    }
                }
            }
            b'\\' => {
                decoded.push(b'/');
                i += 1;
            }
            c => {
                decoded.push(c);
                i += 1;
            }
        }
    }
    // Escapes of non-ASCII bytes stay escaped, and plain bytes are copied,
    // so the result is as much UTF-8 as the path was.
    let decoded = String::from_utf8(decoded).expect("still UTF-8");
    remove_dot_segments(&decoded)
}

/// 1 for a `.` segment, 2 for `..`; a `;` and what follows it (parameters,
/// which some servers drop) do not count.
fn dots(segment: &str) -> Option<usize> {
    match segment.split_once(';').map_or(segment, |(s, _)| s) {
        "." => Some(1),
        ".." => Some(2),
        _ => None,
    }
}

/// RFC 3986 section 5.2.4, for a path that starts with `/`.
fn remove_dot_segments(path: &str) -> String {
    let segments = path[1..].split('/');
    if !segments.clone().any(|s| dots(s).is_some()) {
        return path.to_string();
    }
    let mut out = Vec::new();
    let mut directory = false;
    for s in segments {
        // A dot segment at the end names a directory: "/a/b/.." is "/a/".
        directory = match dots(s) {
            Some(1) => true,
            Some(_) => {
                out.pop();
                true
            }
            None => {
                out.push(s);
                false
            }
        };
    }
    if directory {
        out.push("");
    }
    format!("/{}", out.join("/"))
}

/// `//` and longer runs of slashes become one.
fn merge_slashes(path: &str) -> String {
    if !path.contains("//") {
        return path.to_string();
    }
    let mut out = String::with_capacity(path.len());
    for c in path.chars() {
        if !(c == '/' && out.ends_with('/')) {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(path: &str) -> Normalized {
        normalize(path, Options::default())
    }

    fn changed(p: &str) -> Normalized {
        Normalized::Changed(p.into())
    }

    fn redirect(p: &str) -> Normalized {
        Normalized::Redirect(p.into())
    }

    #[test]
    fn leaves_normal_paths_alone() {
        for path in ["/", "/a/b", "/a/b/", "/a/...", "/a/.b", "/a/b..", "/a/%20b", "/a/%25", "*", ""] {
            assert_eq!(n(path), Normalized::Unchanged, "{path}");
        }
        // Three dots are a name, escaped or not.
        assert_eq!(n("/a/%2e%2e%2e"), changed("/a/..."));
    }

    #[test]
    fn removes_dot_segments() {
        for (path, want) in [
            ("/a/b/../c", "/a/c"),
            ("/a/./b", "/a/b"),
            ("/public/../admin", "/admin"),
            ("/v1/../../etc/passwd", "/etc/passwd"),
            ("/..", "/"),
            ("/a/..", "/"),
            ("/a/b/..", "/a/"),
            ("/a/b/.", "/a/b/"),
            ("/a//../b", "/a/b"),
            ("/a/%2e%2E/b", "/b"),
            ("/a/.%2e/b", "/b"),
            ("/a/%2e/b", "/a/b"),
        ] {
            assert_eq!(n(path), changed(want), "{path}");
        }
    }

    #[test]
    fn decodes_unreserved_characters_and_nothing_else() {
        assert_eq!(n("/%61dmin"), changed("/admin"));
        assert_eq!(n("/a%2Db%5F%7e%30"), changed("/a-b_~0"));
        // Reserved and other characters stay escaped, and an escaped % is
        // not decoded again.
        assert_eq!(n("/a%3Fb%23c%20d%25"), Normalized::Unchanged);
        assert_eq!(n("/a/%252e%252e/b"), Normalized::Unchanged);
        assert_eq!(n("/a%"), Normalized::Unchanged);
        assert_eq!(n("/a%2"), Normalized::Unchanged);
        assert_eq!(n("/a%zz"), Normalized::Unchanged);
    }

    #[test]
    fn takes_a_backslash_and_dot_parameters_as_servers_do() {
        assert_eq!(n("/public/..\\admin"), changed("/admin"));
        assert_eq!(n("/public/..;/admin"), changed("/admin"));
        assert_eq!(n("/public/..;jsessionid=x/admin"), changed("/admin"));
        assert_eq!(n("/public/.;x/admin"), changed("/public/admin"));
        assert_eq!(n("/public/a;x/admin"), Normalized::Unchanged);
    }

    #[test]
    fn merges_slashes() {
        assert_eq!(n("//admin"), changed("/admin"));
        assert_eq!(n("/a///b//"), changed("/a/b/"));
        let keep = Options { merge_slashes: false, ..Options::default() };
        assert_eq!(normalize("/a//b", keep), Normalized::Unchanged);
    }

    #[test]
    fn redirects_escaped_slashes_to_the_normalized_path() {
        assert_eq!(n("/public/..%2Fadmin"), redirect("/admin"));
        assert_eq!(n("/public/..%2fadmin"), redirect("/admin"));
        assert_eq!(n("/public/..%5Cadmin"), redirect("/admin"));
        assert_eq!(n("/public%2F..%2Fadmin"), redirect("/admin"));
        // Even when that leaves the path as it reads.
        assert_eq!(n("/files/a%2Fb"), redirect("/files/a/b"));
    }

    #[test]
    fn escaped_slashes_can_be_refused_forwarded_or_kept() {
        let with = |escaped_slashes| Options { escaped_slashes, ..Options::default() };
        assert_eq!(normalize("/public/..%2Fadmin", with(EscapedSlashes::Reject)), Normalized::Reject);
        assert_eq!(normalize("/public/..%2Fadmin", with(EscapedSlashes::Forward)), changed("/admin"));
        assert_eq!(normalize("/files/a%2Fb", with(EscapedSlashes::Keep)), Normalized::Unchanged);
        assert_eq!(normalize("/files/a%2Fb/../c", with(EscapedSlashes::Keep)), changed("/files/c"));
        // Nothing to say about a path without them.
        assert_eq!(normalize("/a/b", with(EscapedSlashes::Reject)), Normalized::Unchanged);
    }

    #[test]
    fn parses_the_setting() {
        assert_eq!(EscapedSlashes::parse("redirect"), Some(EscapedSlashes::Redirect));
        assert_eq!(EscapedSlashes::parse("reject"), Some(EscapedSlashes::Reject));
        assert_eq!(EscapedSlashes::parse("forward"), Some(EscapedSlashes::Forward));
        assert_eq!(EscapedSlashes::parse("keep"), Some(EscapedSlashes::Keep));
        assert_eq!(EscapedSlashes::parse("yes"), None);
    }
}
