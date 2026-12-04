package compile

import "strings"

// Hostnames here are Gateway API hostnames: an exact name, a wildcard such as
// "*.example.com" that matches any subdomain at any depth but not
// "example.com" itself, or "*" for any host. Listeners and routes without a
// hostname use "*".

func isWildcard(h string) bool { return strings.HasPrefix(h, "*") }

// covers reports whether every host matched by pattern b is also matched by
// pattern a.
func covers(a, b string) bool {
	switch {
	case a == "*" || a == b:
		return true
	case !isWildcard(a):
		return false
	case b == "*":
		return false
	}
	// a is "*.s": b must be a host or wildcard under ".s".
	suffix := a[1:]
	if isWildcard(b) {
		b = b[1:]
		return strings.HasSuffix(b, suffix) && len(b) > len(suffix)
	}
	return strings.HasSuffix(b, suffix)
}

// intersect returns the hostname matched by both patterns, or "" when they
// have none in common. Two Gateway API hostnames always intersect in one
// pattern: the more specific of the two, when one covers the other.
func intersect(a, b string) string {
	switch {
	case covers(a, b):
		return b
	case covers(b, a):
		return a
	}
	return ""
}

// hostnameRank orders route hostnames for precedence: more characters in a
// matching non-wildcard hostname first, then more characters in a matching
// hostname. "*" ranks last.
type hostnameRank struct {
	exact int
	any   int
}

func rankOf(h string) hostnameRank {
	if h == "*" {
		return hostnameRank{}
	}
	if isWildcard(h) {
		return hostnameRank{any: len(h)}
	}
	return hostnameRank{exact: len(h), any: len(h)}
}

// compare returns a negative number when r takes precedence over o.
func (r hostnameRank) compare(o hostnameRank) int {
	if r.exact != o.exact {
		return o.exact - r.exact
	}
	return o.any - r.any
}

// moreSpecific reports whether table hostname a is chosen over b when both
// match a host: exact first, then the longest wildcard, then "*". It is the
// order the proxy uses to pick a table.
func moreSpecific(a, b string) bool {
	return rankOf(a).compare(rankOf(b)) < 0
}
