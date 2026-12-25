# Design: web application firewall

Status: experimental, released in v0.7.0. What is not done yet is marked so,
here and under [Steps](#steps).

## Goal

Inspect HTTP requests with the OWASP Core Rule Set (CRS) in the proxy, and let
each team say, next to its HTTPRoute, what its backend is, so that a route
runs only the rules that concern it.

Not goals, for now: inspecting responses (it would buffer them, which breaks
streaming, gRPC streams and large downloads), rules written by route owners
(see [Who writes what](#who-writes-what)), and detection outside the request
path (log analysis, IP reputation).

## What the experiment measured

The proxy built with `--features waf` (`proxy/crates/gw-proxy/src/waf.rs`),
`zentinel-modsec` 0.19.0, CRS 4.25.0, one proxy thread at 2,000 requests a
second on a 4-core, 8-thread machine (`test/waf/bench.sh`):

| Request | No rules | All of CRS | CRS without 933, 941, 942, 943, 944 |
|---|---|---|---|
| `GET /products?category=books` | 175 µs | 293 µs | 305 µs |
| Form `POST` | 178 µs | 264 µs | 239 µs |
| JSON `POST` | 199 µs | 285 µs | 252 µs |
| SQL injection in the query | 167 µs | 342 µs (403) | 270 µs (passes) |

CPU time of the proxy per request, one run each; differences under about
10 µs are noise. No clean request was denied, every attack request was.

Compiling the rules, measured in a separate program with the same engine:
all of CRS (698 rules) takes 100 to 180 ms and 14 to 42 MiB (the first copy
costs most); the reduced set (340 rules) 70 ms and 4 to 18 MiB.

Cookies cost far more than that. The same `GET` with a `Cookie` header of
the kind browsers collect (analytics, consent, session tokens; made up, not
recorded), the engine and rules of v0.7.0, 200 requests a second, on a
4-vCPU virtual machine (Xeon at 2.1 GHz), median of three runs
(`ONLY='^cookie' test/waf/bench.sh`):

| Cookies | No policy | `scope: RCE` | All of CRS |
|---|---|---|---|
| none | 0.11 ms | 0.17 ms | 0.25 ms |
| 1 KiB | 0.11 ms | 0.50 ms | 0.92 ms |
| 4 KiB | 0.11 ms | 1.14 ms | 2.04 ms |
| 10 KiB | 0.13 ms | 2.27 ms | 4.07 ms |

What follows from it:

- The rule set costs 86 to 118 µs per clean request without cookies, about
  40% of what a core can serve.
- With 10 KiB of cookies it costs about 3.9 ms: a core serves some 250 such
  requests a second instead of about 7,800. `scope: RCE` costs a little over half as much.
- Leaving out the rule files a backend does not need saves about a third of
  that for requests with a body, and nothing measurable for a short GET.
  Choosing rules by route is worth it for false positives and ownership
  more than for speed.
- Each distinct set of rules a proxy holds costs about 15 MiB. Their number
  needs a limit.

## API

Two resources, following the Gateway API split between the platform and the
application teams.

### Turning the WAF on: GatewayParameters

The rules a proxy can run, and how much of a request it reads, are part of
the proxy's infrastructure: they change its memory and need it restarted.
They go in the existing `GatewayParameters`, referenced from
`GatewayClass.spec.parametersRef` or `Gateway.spec.infrastructure.parametersRef`
as today ([GEP-1867](https://gateway-api.sigs.k8s.io/geps/gep-1867/): "It is
generally recommended that GatewayClass provides defaults that can be
overridden by a Gateway").

```yaml
apiVersion: gateway.krust.io/v1alpha1
kind: GatewayParameters
metadata: {namespace: infra, name: edge}
spec:
  waf:
    ruleSet: CoreRuleSet   # the CRS version shipped in the proxy image
    bodyLimit: 64Ki
```

Without `waf`, the proxy loads no engine and no route pays for one. A
`WAFPolicy` that applies to such a Gateway is not accepted (see Status).

### Choosing rules: WAFPolicy

An implementation-specific policy as [GEP-713](https://gateway-api.sigs.k8s.io/geps/gep-713/)
describes it, in `gateway.krust.io/v1alpha1`:

```yaml
# Platform: the default for every route of the Gateway.
apiVersion: gateway.krust.io/v1alpha1
kind: WAFPolicy
metadata: {namespace: infra, name: edge}
spec:
  targetRefs:
  - {group: gateway.networking.k8s.io, kind: Gateway, name: edge}
  mode: Enforce
  paranoiaLevel: 1
---
# Application team: what its backend is.
apiVersion: gateway.krust.io/v1alpha1
kind: WAFPolicy
metadata: {namespace: shop, name: api}
spec:
  targetRefs:
  - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: api}
  mode: Enforce
  paranoiaLevel: 1
  technologies: [SQL, NodeJS]
  exclusions:
  - ruleIDs: [942100]
    target: ARGS:search
```

Fields of the spec proper:

| Field | Meaning |
|---|---|
| `mode` | `Enforce` (deny what the rules deny), `DetectionOnly` (log only) or `Disabled` (not `Off`, which YAML reads as `false`). |
| `paranoiaLevel` | CRS paranoia level, 1 to 4 (default 1). |
| `technologies` | What the backend runs, from the list in [Technologies](#technologies). Rules for a technology not listed are left out; all other rules run. Unset: every rule runs. |
| `scope` | `All` (default) or `RCE`: only the rules against remote code execution (932, 933, 934, 944), 920420 (content type) and 930100/930110 (path traversal), with text/plain bodies allowed uninspected and 932270 not looking at Akamai's `_abck` cookie. See [Against ModSecurity on real traffic](#against-modsecurity-on-real-traffic-to-fix). |
| `bodyLimitAction` | `Reject` (default, 413) or `Pass` (forward uninspected): what Enforce does with a body that says it is over 64 KiB. |
| `exclusions` | Rules left out, by ID or tag, for the whole request or one target (`ARGS:name`, `REQUEST_HEADERS:name`, `REQUEST_COOKIES:name`): the CRS way to handle a known false positive, without writing rules. |

Following GEP-713:

- **`targetRefs`** (required) of `LocalPolicyTargetReferenceWithSectionName`:
  a `Gateway` (a listener with `sectionName`), an `HTTPRoute` or a
  `GRPCRoute` (a named rule with `sectionName`), in the policy's namespace.
  GEP-713 discourages targets in other namespaces and asks for an explicit
  `namespace` field if a policy allows them; this one does not.
- **Merge**: the policy targets more than one kind, so by default it MUST
  use **Atomic defaults**: the more specific policy wins whole ("the
  effective policy is set to equal to the spec proper of the policy attached
  to the `HTTPRoute`"). A route's policy that sets only `technologies`
  therefore also takes `mode` and `paranoiaLevel` from its own defaults, not
  from the Gateway's. **Patch defaults** (the route's fields over the
  Gateway's, RFC 7386) is useful for exactly that and can come later as
  `mergeType: PatchDefaults`, the field Envoy Gateway uses for the same
  choice; GEP-713 marks it Experimental.
- **Conflicts**: two policies of this kind on the same target: the older
  one wins, the other gets `Accepted=False`, reason `Conflicted`.
- **Status**: `status.ancestors`, the upstream `PolicyAncestorStatus`, one
  entry per Gateway, with `Accepted` (reasons `Accepted`, `Conflicted`,
  `Invalid`, `TargetNotFound`). A policy whose Gateway has no `waf` in its
  parameters is `Accepted=False`, reason `Invalid`, saying so.

### Technologies

Peers offer the same choice with coarser or finer lists: AWS WAF as rule
groups to add (SQL database, Linux, POSIX, Windows, PHP, WordPress), Azure
WAF and Cloud Armor as CRS rule groups to turn off (SQLi, PHP, Java,
NodeJS...), F5 WAF as `server-technologies` that add signature sets. The
list here follows what CRS can tell apart: its request rules carry
`language-*`, `platform-*` and `attack-*` tags, and only these select a
useful number of them (CRS 4.25.0):

| Technology | CRS rules (tag) | Files |
|---|---|---|
| `SQL` | 60 (`attack-sqli`) | 942 |
| `PHP` | 22 (`language-php`) | 933, 934 |
| `Java` | 14 (`language-java`) | 944 |
| `NodeJS` | 9 (`platform-nodejs`, `language-javascript`) | 934, 941 |
| `Unix` | 36 (`platform-unix`, `language-shell`) | 932 |
| `Windows` | 9 (`platform-windows`, `language-powershell`) | 920, 932 |

About 150 of the 507 request rules; the others (protocol, XSS, file
inclusion, generic attacks, scoring) are `-multi` and run on every route.
Ruby, Perl, ASP.NET, IIS, Tomcat and Apache have one to three rules each and
are not worth an entry. `SQL` covers the NoSQL rules too, since CRS keeps
them in the same file and tag.

`Unix` and `Windows` are the backend's operating system, as AWS WAF's
Linux, POSIX and Windows groups are: the command injection rules concern
any backend that may run a command, not only one written in a shell.

### Who writes what

- Raw ModSecurity directives are not part of `WAFPolicy`. A rule can carry
  `ctl:` actions that turn the engine off or change other rules for the
  whole request, so whoever may write a route's policy could weaken more
  than the route. That is the same line as in `SECURITY.md`: who may create
  a route is trusted with less than who runs the Gateway.
- `exclusions` take rule IDs (numbers), tags and target names checked
  against a fixed pattern, both in the CRD (CEL) and in the proxy, so that
  nothing a user writes ends up as directive syntax.
- A route owner can set `mode: Disabled` for their route. The GEP-713 answer for
  a platform that must prevent that is the **Atomic overrides** strategy (a
  Gateway policy that wins over the routes' policies), Experimental there;
  until it is implemented, `SECURITY.md` says that a route's owner can turn
  the WAF off for that route.

## From controller to proxy

`api/gw/v1alpha1/resources.proto` gets:

```proto
message HttpRule {
  ...
  WafProfile waf = 8;           // absent: no inspection
}
message WafProfile {
  string name = 1;              // a hash of the rest: equal profiles are one
  bool detection_only = 2;
  uint32 paranoia_level = 3;
  repeated WafTechnology without = 4;  // technologies not listed
  repeated WafExclusion exclusions = 5;
}
```

The controller computes the effective policy of each route rule (Gateway,
listener, route, route rule, by the merge strategy), sends each distinct one
once, and names it in the rules it applies to. Structured fields rather than
directives: the proxy builds the directives from fixed templates.

The proxy compiles a profile when it first sees it, on its xDS thread,
and keeps it while some rule names it. A new configuration takes effect
once its profiles are compiled (100 to 200 ms each), so no request is
routed by a rule whose profile is not ready. A rule whose profile did not
compile, or a proxy built without the `waf` feature, answers 503: a request
is never forwarded with fewer rules than its policy asks for. More than 8
profiles on one Gateway (about 120 MiB) are refused: the controller reports
the policies beyond it `Accepted=False` (`Invalid`), oldest first kept.

The technologies become `SecRuleRemoveById` for each rule none of whose
technology tags is listed, computed from the tags in the CRS files the
proxy ships: six CRS rules are tagged both Unix and Windows, so removing by
tag would drop them when either is left out. Exclusions become
`SecRuleRemoveById`/`ByTag` or, with a target, `SecRuleUpdateTargetById`/
`ByTag` with `!target`; the proxy checks tags and targets against the CRD's
patterns again before it writes them. `DetectionOnly` runs the engine in
blocking mode and the proxy forwards what it would deny, logging the rule
IDs (`waf would deny`).

## In the proxy

- Rules run after routing, before the request is forwarded, as in the
  experiment: a request the proxy answers itself (redirect, 404) is not
  inspected, nor one the HTTP parser rejects with 400 (a raw space, `<`,
  `>` or `"` in the request target, which RFC 9112 and RFC 3986 do not
  allow, or no HTTP version): such a request reaches no backend either.
- The rules see the request target as the client sent it, before the path
  is normalized for routing (merged slashes, decoded unreserved
  characters, dot segments), as ModSecurity sees it in front of a server.
- The body is read before forwarding, up to `bodyLimit`, and forwarded
  from the buffer; the backend gets nothing of a request that is denied.
  Pingora can forward a read body up to 64 KiB; a larger limit needs a
  buffer of our own.
- A body of unknown length (chunked, or HTTP/2 without
  `content-length`) is read and inspected like any other; one over the
  limit is answered 413, as Pingora cannot forward a body it has partly
  read. Until December 2026 such a body was forwarded uninspected: the
  cross-check against recent RCE payloads found that sending any body
  chunked passed every body rule. DetectionOnly still forwards it unread,
  and so does a gRPC request (a stream need not end before the backend
  answers; CRS does not parse protobuf).
- A body that says it is over the limit: in Enforce it is answered 413
  unless the WAFPolicy sets `bodyLimitAction: Pass`, which forwards it
  uninspected; DetectionOnly forwards it. Rejecting by default departs from
  the cloud WAFs below because our limit, 64 KiB, is far under
  ModSecurity's 12.5 MB: routes that take uploads set `Pass`. What the
  WAFs in front of an application do by default: AWS WAF inspects the
  first 8 or 16 KB and continues (`OversizeHandling: CONTINUE`), Cloud
  Armor the first 8 to 64 KB, Azure WAF the first 128 KB (the inspection
  limit, set apart from size enforcement), Cloudflare 128 KB on Enterprise
  with the origin getting the whole body. ModSecurity's and Coraza's
  recommended configurations deny instead (`SecRequestBodyLimitAction
  Reject`), but at 12.5 MB, which ordinary requests do not reach; Coraza's
  recommended file warns that inspecting only part is a way around the
  rules.
- Inspecting the first part of a longer body means holding its first chunks
  in the body filter and forwarding them once the rules have run, rather
  than Pingora's 64 KiB retry buffer, which the experiment uses and which
  only works for a body that fits in it whole.
- Responses are not inspected.
- Metrics: requests by route and result (allowed, denied, too_large, detected,
  unavailable), matches by rule ID, bodies forwarded uninspected by
  reason, and the time spent in the rules; the matched rule IDs in the
  access log ([docs/metrics.md](../metrics.md#web-application-firewall)).
  These follow what WAFs report: AWS WAF counts `AllowedRequests`,
  `BlockedRequests` and `CountedRequests` (a rule in count mode, our
  DetectionOnly) by web ACL and `Rule`; Cloud Armor counts requests
  allowed, denied and previewed (its DetectionOnly); Coraza's Envoy filter
  counts `waf_filter_tx_total` and `waf_filter_tx_interruptions` by
  `rule_id` and `phase`. The rule label has no route: rule IDs times routes
  would be too many series, and the access log has both.

## A gateway with and without the WAF

Turning the WAF on for some routes must change nothing for the others, and
a proxy built with it (the image is) must behave as one without it until a
WAFPolicy applies. What keeps it so, and what checks it:

- **Routes without a policy** carry no WAF profile: the proxy does not
  look at the rules, read the body or touch the rule set for them, and the
  rule set is read only when a first profile is compiled. `make e2e-waf`
  runs the whole of `test/local` (`make e2e-local`) with the waf build and
  no policy, and CI's conformance run uses the image, built with it.
  Measured with `test/waf/bench.sh`: no difference in CPU per request on a
  route without a policy.
- **A profile that does not compile**, for any reason, a panic in the
  engine included, is left out: its rules are answered 503 (fail closed),
  and every other route is served. A panic is caught where the engine is
  called, so it does not stop the thread that applies configuration.
  `test/waf/e2e.sh` checks it with the rule set missing, and with a proxy
  built without the feature.
- **A panic while inspecting a request** costs that request only: 500 in
  Enforce, forwarded in DetectionOnly (which promises not to block), and
  counted as `result="error"`. The engine's regular expressions are Rust's
  `regex`, in linear time, so no input makes one run away; what it reads
  is bounded by the header limit and the 64 KiB body limit.
- **Memory.** A release proxy with the Core Rule Set 4.25.3 took about 45
  MiB with one profile and 135 MiB with 8, the most a Gateway may have, and
  up to 85 and 225 MiB after its rules had changed a few times. When the
  in-flight limit follows the container's memory limit, 40 MiB and 20 MiB a
  profile are set aside first, so that WAF profiles do not get the proxy
  killed for memory. Rules that are tried out count too.
- **CPU** is shared: requests to routes with the WAF take more of it
  (about 100 µs each with the Core Rule Set, and up to 4 ms with 10 KiB of
  cookies), and a flood of them slows the
  proxy for every route, as any expensive route would. Size proxies for
  it, or put the WAF's routes on a Gateway of their own.
- **The controller** has no failure path from WAFPolicies into routing: a
  policy only adds a profile to route rules, or a status. Without the
  WAFPolicy CRD, the controller does not watch it.

## Engine

`zentinel-modsec`, pinned to one version, behind a small trait of our own,
so that it can be replaced. It is young (13 minor versions in three weeks)
and passes 97.7% of the CRS regression tests (5,063 of 5,184); both are
reasons to pin, to check every upgrade with `test/waf/bench.sh` and its
regression tests, and to send fixes upstream rather than fork. The proxy
image carries the CRS version it was tested with.

`test/waf/crs-regression.sh` runs the CRS regression tests through the
proxy as the CRS project's CI runs them against ModSecurity (paranoia
level 4, DetectionOnly, each test checked by the rule IDs logged), request
rules only. With CRS 4.25.3, 5,086 of 5,171 pass (98.4%), in about a
minute with a debug build. The 85 that fail are listed with their reason in
`test/waf/crs-known-failures.txt`, and the script fails on any other:

| Failing tests | Why |
|---|---|
| 46 | The engine, the same way as ModSecurity v3: CRS's own overrides for ModSecurity v3 (two, for Coraza) list them. |
| 29 | Answered 400 by the HTTP parser before the rules run (above). |
| 3 | Answered by the proxy before the rules run: an escaped slash or backslash redirected (307), no `Host` (404). |
| 2 | A body over 64 KiB, not inspected. |
| 1 | The proxy inspects XML attributes, which the LTS line leaves off (below). |
| 1 | The engine sets `REQBODY_PROCESSOR` only after phase 1. The rule, 920400, needs `tx.max_file_size`, which the proxy does not set. |
| 1 | The test expects a 400 for raw spaces in the request line, which the parser accepts escaped. |
| 2 | A backslash in a multipart part's name: denied by 200003 (below) before the rules the tests expect. |

**Each value read once** (December 2026): the engine ran every pattern rule
on every value by itself, each with its own transformations. It now
transforms a value once per distinct step in a phase, reads what comes out
once for the literals the patterns cannot match without, and runs only the
rules whose literals occur. CPU per request through the proxy, CRS 4.25.3 at
PL1, on a 2.3 GHz core of a cloud VM (`test/waf/bench.sh` with a local backend
and fortio, median of three rounds):

| Request | All, before | All, after | RCE, before | RCE, after |
|---|---|---|---|---|
| 10 KiB of cookies | 3.54 ms | 0.94 ms | 1.94 ms | 0.66 ms |
| 4 KiB of cookies | 1.73 ms | 0.57 ms | 0.96 ms | 0.38 ms |
| `GET`, no cookies | 0.148 ms | 0.146 ms | 0.106 ms | 0.102 ms |
| Small form | 0.161 ms | 0.169 ms | 0.118 ms | 0.114 ms |

Status, matched rules and log lines were the same on all 87,244 requests of
the openappsec sample at PL1, and on smaller samples at PL2 to PL4 and with
`scope: RCE`. In the engine alone, 4,000 arguments of one letter take 6.9 ms
(4.4 ms before), the only shape found that got much slower, and a profile
compiles in 85 ms (50 ms before).

**CRS 4.25.3** (from 4.25.0, December 2026): the newest patch release of the
4.25 LTS line. 4.25.1 to 4.25.3 close ways around the rules; of those tried
on the engine, 4.25.0 let these through and 4.25.3 denies them: `curl` and
`wget` commands in the path, an upload named `shell.php/`, and, with all of
CRS, `CHARSET=utf-7`. A payload in an XML attribute is denied as well, but
only because the proxy sets `tx.crs_xml_attr_inspect`: the LTS line leaves
that off so as not to change what a patch release denies. On the openappsec
data sets at PL1 with all of CRS, the same 68,808 of 73,924 malicious
requests are denied, and 3,676 of 13,320 legitimate ones (3,677 before). With
`scope: RCE`, 597 legitimate ones (627 before) and 254 fewer malicious ones:
all of those are XSS payloads (246 in a `<command>` tag, 8 in a script or a
style sheet) that 932235 took for shell commands.

`.github/workflows/crs-update.yaml` looks every day for a newer patch
release of the pinned line, checks its signature and opens a pull request;
`build/update-crs.sh VERSION` does the same change by hand, also to another
line.

**0.20.0** (from 0.19.0, December 2026): our three fixes apply unchanged,
upstream has none of them yet. The engine's own corpus test (5,063) and the
83 known failures through the proxy are the same, and so is the CPU per
request: old and new builds in turns, median of three runs, all of CRS,
10 KiB of cookies: 3.64 and 3.62 ms; `scope: RCE`: 1.90 and 1.93 ms.
One behaviour changed: an XML body is no longer copied into `ARGS`
(`SecParseXmlIntoArgs Off`, v3's default), so attributes are seen only by
the rules that name `XML://@*`, which in CRS 4.25.0 are those of 944. Of 35
XML bodies sent as `text/xml` and `application/soap+xml`, those with command
injection, SQL injection or path traversal in an attribute went from 403 to
200. ModSecurity v3.0.19 with the same rules gives the same verdict as the
new engine on all but two: XML that does not parse, or that has a DTD with
an external entity, which it answers 400 and we forward, before and after.
The cause was rule 200002, which the proxy loads since (below). On the
openappsec data sets below, all 73,924 malicious requests, 13,840 legitimate
ones (20 from each of the 692 sites) and 208 more with an XML body, the old
and the new engine answered every request the same, with all of CRS and with
`scope: RCE`, at PL1.

**`t:utf8toUnicode` as in ModSecurity v3.0.19.** Our fix copied v3.0.17,
which leaves the first byte of an overlong sequence behind its decoded
character; that breaks up `etc/passwd`, and v3.0.19 fixed it as a way around
the rules. So does our branch now, the same as v3.0.19 on 625 byte strings.
It blocks 1,416 more of the malicious requests at PL1 with all of CRS (path
traversal: 82.3%, was 77.3%) and 760 more with `scope: RCE`, and no more of
the legitimate ones; on the malicious set every verdict is v3.0.19's.

**A body the engine cannot read is denied.** Until December 2026 the proxy
forwarded a body whose parser had stopped: a form without its final
boundary, JSON with a comment or anything after it, XML with a DTD. The
rules had seen part of it, or nothing, and many backends read the whole, so
any payload passed in such a body. The proxy now loads the rules for it
from ModSecurity's `modsecurity.conf-recommended`, under their IDs:

| Rule | Denies (400; 200004: 403) |
|---|---|
| 200002 | A body that does not parse as its `Content-Type` says, or past what the parser reads: 4,096 values or 64 levels in JSON or XML, a DTD's internal subset, a version of XML other than 1.0, an encoding that is no superset of ASCII (UTF-16 too, which ModSecurity reads). |
| 200003 | A `multipart/form-data` body that parses, but that backends read in more than one way. |
| 200004 | One with a line that may be another boundary. |
| 200016 | A `filename=` inside a part's quoted name. |

They run in every profile, `scope: RCE` included. An `exclusions` entry with
the ID leaves one out for a route whose clients need it, such as one that
takes saved web pages (`.mht` files, 200003) or forms from JavaMail, whose
boundary (`----=_Part_...`) is often sent without the quotes it needs
(200003). 200005, for a `filename` and `filename*` that differ, is not
loaded: .NET's `HttpClient` sends such a pair for any name that is not
ASCII, and the rules inspect both. Nor is 200007 (1,000 arguments): the
engine reads every field of a form.

**The advisories of ModSecurity v3.0.19.** That release fixes 53, in 50
entries of its change log. Each was read, and tried where the proxy can
reach it (95 requests, against v3.0.17 and v3.0.19). 27 of the 50 applied
and are fixed, on branch `krust/v3.0.19` of our fork; the proxy now denies
every one of the 95 that v3.0.19 denies, except a raw `#` in the request
target, which does not reach the backend: the proxy cuts it off.

| Advisories (GHSA-) | What they are | Here |
|---|---|---|
| 6vc5-6jv2-23c5, 2c7f-4p3h-5444, qgrh-jpmm-4gjv, 3f8r-632r-7f7r, 9mcv-6mfg-5rh7, 28fm-c3cp-5cjf, 7q3j-r64m-8gqp, 2292-qq94-gv8r, mm72-hhwm-8428, m5gx-rm2g-vhx4, 5xf6-vj93-f8mr, qgf7-g997-9888, fh6q-524m-g494, f2wv-xwh6-49f2 | Multipart parts that a backend reads otherwise than the rules: `filename*`, unquoted values and boundaries, a boundary inside a line, a multipart body in a part | Fixed (engine, and rules 200002 to 200004) |
| rhcj-369w-cjx7, 96jg-6hw7-88gr | A small body that takes much memory and time: a long name copied for thousands of header lines or JSON values. One request of 58 KB took 240 MiB and 28 s of a core here | Fixed: answered 400 at once, with no more memory |
| 4mh4-w2xj-wwww, g946-5f24-9jg5, 2x73-pmqm-jpgv, 9rc3-6x6f-c8qw, x7fw-2fmw-2rgh, 82g5-vc3j-xfr5 | XML with a DTD, in another version or encoding | Fixed (engine, and rule 200002) |
| 9cv2-877h-9hmm | JSON with an unterminated string after it | Fixed (rule 200002) |
| wwwj-74pc-mqg6, 6g2j-2436-v8x8, v36c-6mp3-f3p9, xxww-r6jm-qh9p, r2fc-q8vq-3p5r, rc8j-45h6-f49q, 47mw-9m43-92jv | Transformations that lose part of the value (Base64, SQL comments, HTML entities, CSS, hexadecimal literals, UTF-8) | Fixed; the 24 text transformations of ours give v3.0.19's output on 1,440 values |
| rgrg-m6jp-jjcg, h297-22wh-624q, wmv5-gp2j-p998, jc9j-wm7g-6mf3, g6w5-g5v7-94m5, p9mv-4x95-hm55 | `multiMatch`, `skipAfter`, whitespace in `Content-Type`, a cookie without a name, absolute-form request targets | Not affected: the engine or the proxy already does it right |
| vf75-9r8x-6pq3, 44gg-v9jw-j7ch, hjm5-7qww-m57w, 4678-fgqf-c58f, g2cc-j69w-g935, 925v-h679-9fj7, vfrh-2w66-6rp2, 6xv7-6fhc-jqxq, 8xhq-p394-q6fp, 2939-fr28-hww6, 2qcj-gv95-j6mv, 3qj7-7m5f-hp4v, rhq8-q449-6r57, gp35-rwgg-2p8w, 7fm7-grqq-f9x2, 3whg-22vv-595h, 44j9-r678-m47c | Lua, `@inspectFile`, `@verify*`, audit log files, `SecArgumentsLimit`, `SecParseXmlIntoArgs`, rules and configuration that neither the Core Rule Set nor the proxy uses, responses | Do not apply: the proxy uses none of it |

On the data sets, at PL1, 9 more of the 14,048 legitimate requests are
denied with all of CRS (3,993 to 4,002) and 12 more with `scope: RCE` (825
to 837), every one of the 9 by v3.0.19 too: Base64 or protobuf sent as
JSON or as a form, and JSON cut short. None of the malicious requests
changed. Four of the Core Rule Set's regression tests through the proxy
that failed now pass (922130: a part header with a control character went
unseen), and two that expect 920120 and 920121 are denied by 200003 first.
The engine's own corpus test passes the same 5,063.

### Against ModSecurity on real traffic (to fix)

The proxy and ModSecurity v3 (`owasp/modsecurity-crs` nginx image, with
this repository's CRS 4.25.0 rules mounted in place of its own), both
blocking, at paranoia levels 1 and 2, on the openappsec WAF comparison
data sets (`downloads.openappsec.io/waf-comparison-project`):

- Legitimate, 4,000 requests sampled from 16 E-Commerce sites: the same
  verdict on every request at both levels. False positives (39% at PL1,
  72% at PL2 on this sample) are the Core Rule Set's, not the engine's:
  browser cookies (Akamai `_abck` with 932270, consent and analytics
  cookies with 942200/942340/942370 at PL2) and `text/plain` beacons
  (920420).
- Malicious, all 73,924 requests (the data set has no `Host`; one must be
  added, as the openappsec runner's HTTP client does): blocked at PL1 89.1%
  by the proxy, 91.0% by ModSecurity; at PL2 92.5% and 94.1%. XSS,
  command injection, SQLi, log4shell, shellshock and XXE: the same. Path
  traversal: 72.3% against 77.3% at PL1, 80.7% against 84.9% at PL2.

To fix:

1. **Overlong and invalid UTF-8: fixed.** Every traversal request
   ModSecurity blocked and the proxy passed (1,407 at PL1) encoded `.`,
   `/` or `\` as overlong or invalid UTF-8 (`..%c0%af`, `%e0%80%af`,
   `%c0.`) or full-width (`%uff0e`). Two causes, both fixed:
   - Ours: the proxy did not load ModSecurity's `unicode.mapping`, so
     `t:urlDecodeUni` did not map `%uff0e` to `.`. `build/fetch-crs.sh`
     now ships it and the proxy loads it with `SecUnicodeMapFile ... 20127`.
   - The engine's: `t:utf8toUnicode` wrote the stand-in of an invalid byte
     as `%uf7c0` instead of decoding the bytes as v3 does, and
     `@detectSQLi`/`@detectXSS` gave libinjection the stand-ins' UTF-8
     (`1%A0and%A01%3D1%A0--` passed once the first was fixed). Patched on
     branch `krust/v3.0.19` of zentinel-modsec (from v0.20.0), used
     through `[patch.crates-io]` in `proxy/Cargo.toml`, to send upstream.
     Upstream's own CRS corpus test passes unchanged (5,063).
   After both, the proxy and ModSecurity give the same verdict on all
   73,924 malicious and 4,000 legitimate requests at PL1 and PL2 (91.0%
   and 94.1% of the malicious blocked by both), and the CRS regression
   tests fail the same 83. Still to do: the patch upstream, a published
   fork for the image build (a path dependency does not build in
   `build/proxy.Dockerfile`), and these payloads in our tests.
2. **The body behind 920420: fixed.** The engine parsed a body of any
   other content type (`text/plain` beacons, binary) as a form, so the
   ARGS rules saw what ModSecurity never shows them; hidden while 920420
   denies such requests, it showed with an RCE-only profile (36 of 4,000
   legitimate requests denied by the proxy, passed by ModSecurity). Fixed
   on the same zentinel-modsec branch: only form, multipart, JSON and XML
   bodies are parsed into ARGS, as in v3.
   An RCE-only profile, for a first release: exclude the tags
   `attack-protocol`, `attack-multipart-header`, `attack-deprecated-header`,
   `attack-lfi`, `attack-rfi`, `attack-xss`, `attack-sqli`,
   `attack-fixation`, `attack-reputation-scanner`, `attack-generic`, which
   keeps every rule of 932, 933, 934 and 944 (93). At PL1, with
   `{ruleIDs: [932270], target: REQUEST_COOKIES:_abck}`: command injection
   96.1% blocked, log4shell 100%, shellshock 95.8%; 2.5% of the 4,000
   legitimate requests denied (16.8% without the `_abck` exclusion: 573 of
   671 denials were 932270 on Akamai's cookie). Same verdicts as
   ModSecurity on every request. This is `scope: RCE`, with 920420 and
   930100/930110 kept (item 5).
3. **Default exclusions for the most common false positives.** Two are in,
   for `scope: All` ([below](#scoring-a-change-of-the-rules)): Akamai's
   `_abck` cookie and text/plain. Still to do: a way to turn them off, and
   the consent and analytics cookies at PL2.
4. **Inspection time: reduced.** Real requests carry about 10 KB of
   cookies, which took 4.1 ms of CPU per request at PL1
   ([above](#what-the-experiment-measured)) and take 0.94 ms since the
   engine reads each value once.
5. **A chunked body was not inspected: fixed.** Payloads for well-known
   RCEs (Log4Shell, Spring4Shell, Spring Cloud Function, Text4Shell,
   Confluence and Struts OGNL, PHP-CGI CVE-2024-4577, PHPUnit
   `eval-stdin.php`, ThinkPHP, PHP webshell upload, Java serialized
   objects, a NemesIIS-like path) were sent through the proxy and
   ModSecurity, one curl request each. Verdicts matched, except for a webshell upload that curl sent
   chunked: the proxy forwarded every body without `Content-Length`
   uninspected. Now inspected (above). Still missed by the full profile at
   PL1, by both engines: ThinkPHP `invokefunction` (PL2 catches it), a
   base64 Java serialized object (`rO0AB…`) in an argument, and VB.NET
   code in the path (NemesIIS, CVE-2026-142748); the NemesIIS path with
   `/.../` segments is caught only by 930100/930110, which the RCE-only
   profile leaves out, as it does 920420, which catches the PHPUnit and
   Java serialized bodies. `scope: RCE` keeps them: 920420 with
   `text/plain` allowed, so a PHPUnit payload sent as that passes (browser beacons are 638 of the 671 legitimate
   requests 920420 denies), and 930100/930110, which denied none.
   Measured with them, at PL1: 3.3% of the 4,000 legitimate requests
   denied (2.5% without them), the same as ModSecurity request for
   request; command injection 96.1%, Log4Shell 100%, and 61.7% of the
   traversal requests as a side effect. On 350 traversal requests the
   proxy denies (930110) and ModSecurity, with the same rules, does not:
   `.%00./` and `..%c0/` payloads in an argument, which the full profile
   denies on both through other rules. Likely v3 cutting the value at the
   NUL; not yet confirmed.

### Scoring a change of the rules

A rule made narrower denies fewer legitimate requests, and may let attacks
pass. `test/waf/score.py` (`make waf-score`, and the waf-score workflow on a
pull request that changes the rules) runs the proxy's own code at PL1 on
recorded requests of both kinds and compares what is denied with
`test/waf/score.json`. Any difference fails until it is recorded, so a pull
request shows what it changes, and names the Nuclei templates and GoTestWAF
cases that newly pass (`test/waf/score-missed.txt`).

| Set | Requests | Denied before | Now |
|---|---|---|---|
| Legitimate (openappsec; 666 recordings, 20 requests of each) | 13,320 | 27.6% | 15.0% |
| Legitimate texts (GoTestWAF) | 141 | 9.2% | 9.2% |
| openappsec's attacks, all in one parameter | 73,924 | 93.1% | 93.1% |
| CVE templates of nuclei-templates (one of the template's requests denied) | 3,246 | 2,344 | 2,338 |
| GoTestWAF's attacks | 679 | 335 | 335 |
| openappsec payloads in a text/plain form | 1,769 | 100% | 93.9%, as in an ordinary form |
| The same in text/plain JSON | 1,769 | 100% | 90.7% (93.9% in ordinary JSON) |
| The same added to an `_abck` cookie | 1,769 | 100% | 100% |

"Now" is with two exceptions for `scope: All` (`FALSE_POSITIVE_RULES` in
`waf.rs`), the two causes of most denials:

- 932270 does not look at `_abck` when its whole value has the format Akamai
  gives it.
- 920420 allows text/plain, and the body is read as a form, so that the
  other rules see it. The six CVE templates that newly pass send text/plain
  that no other rule finds anything in, such as a URL or Base64.

`scope: RCE` is unchanged: 4.5% of the legitimate requests denied, and
attacks in a text/plain body not seen. Reading it there too would deny 6.4%.

Limits: the legitimate requests are people browsing public sites, not API
calls or uploads. Half the sites (`legitimate/held-out`) are for scoring
only, to tell rules that work on new sites from rules fitted to these; the
script does not show what is denied there. These two exceptions were found
before that split was made, so their score on it is not such a test.
GoTestWAF's cases and the templates come from their files, without running
the tools; more than half of the GoTestWAF attacks that pass are payloads in
Base64, which the rules do not decode.

## Steps

1. `GatewayParameters.spec.waf`, `WAFPolicy` with `targetRefs` and `mode`,
   Atomic defaults, status; the proxy compiles one profile per mode.
   Done.
2. `paranoiaLevel`, `technologies`, `exclusions`; profile limit; metrics
   and the access log (done).
3. Inspecting the first part of a longer body and a `bodyLimit` over
   64 KiB (a buffer of our own); `bodyLimitAction` (Reject, Pass) is done.
4. `mergeType: PatchDefaults`; Atomic overrides for the platform.
5. Rules updated without a new image or a restart: signed bundles
   ([waf-bundles.md](waf-bundles.md)). Done.

## Not now: a policy on a Service

Saying "this backend uses SQL" once on its Service, rather than on each
route to it, has precedents: GKE attaches Cloud Armor to a Service
(`GCPBackendPolicy`), and Gateway API's own `BackendTLSPolicy` and NGINX
Gateway Fabric's `UpstreamSettingsPolicy` target a Service. In the GEP-713
hierarchy (`GatewayClass` > `Gateway` > `HTTPRoute` > `Backend`) the
Service is the most specific level, so under Atomic defaults its policy
would win over the route's and the Gateway's: whoever owns a Service could
turn the WAF off for every route to it, in every Gateway. And a backend is
not what a request reaches the WAF through: two routes to one Service can
take different input. Routes first; a Service target can come later, for
`technologies` only, if it is asked for.
