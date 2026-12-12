# Design: web application firewall

Status: proposal, on the `waf-experiment` branch. Nothing here is released.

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

What follows from it:

- The rule set costs 86 to 118 µs per clean request, about 40% of what a
  core can serve.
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
- A body over the limit, or of unknown length: its first `bodyLimit`
  bytes are inspected and the rest is forwarded uninspected, unless
  `GatewayParameters.spec.waf.oversizedBody` is `Deny` (413). This is the
  default of the WAFs in front of an application: AWS WAF inspects the
  first 8 or 16 KB and continues (`OversizeHandling: CONTINUE`), Cloud
  Armor the first 8 to 64 KB, Azure WAF the first 128 KB (the inspection
  limit, set apart from size enforcement), Cloudflare 128 KB on Enterprise
  with the origin getting the whole body. ModSecurity's and Coraza's
  recommended configurations deny instead (`SecRequestBodyLimitAction
  Reject`), but at 12.5 MB, which ordinary requests do not reach; Coraza's
  recommended file warns that inspecting only part is a way around the
  rules. Since a long
  enough body passes uninspected by default, `oversizedBody: Deny` exists
  for routes that never take large bodies.
- Inspecting the first part of a longer body means holding its first chunks
  in the body filter and forwarding them once the rules have run, rather
  than Pingora's 64 KiB retry buffer, which the experiment uses and which
  only works for a body that fits in it whole.
- Responses are not inspected.
- Metrics: requests by route and result (allowed, denied, detected,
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
- **Memory.** A release proxy took 24 MiB more with one profile than with
  none, and about 4 MiB for each further one (53 MiB with 8, the most a
  Gateway may have). When the in-flight limit follows the container's
  memory limit, twice that is set aside first (40 MiB and 8 MiB a
  profile), so that WAF profiles do not get the proxy killed for memory at
  full load.
- **CPU** is shared: requests to routes with the WAF take more of it
  (about 100 µs each with the Core Rule Set), and a flood of them slows the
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
rules only. With CRS 4.25.0, 4,533 of 4,616 pass (98.2%), in under two
minutes with a debug build. The 83 that fail are listed with their reason in
`test/waf/crs-known-failures.txt`, and the script fails on any other:

| Failing tests | Why |
|---|---|
| 46 | The engine, the same way as ModSecurity v3: CRS's own overrides for ModSecurity v3 (two, for Coraza) list them. |
| 29 | Answered 400 by the HTTP parser before the rules run (above). |
| 2 | Answered by the proxy before the rules run: an escaped slash redirected (307), no `Host` (404). |
| 1 | A body over 64 KiB, not inspected. |
| 1 | The test expects a 400 for raw spaces in the request line, which the parser accepts escaped. |
| 4 | 922130 (a special character in a multipart part header) not matched; not yet understood. |

## Steps

1. `GatewayParameters.spec.waf`, `WAFPolicy` with `targetRefs` and `mode`,
   Atomic defaults, status; the proxy compiles one profile per mode.
   Done on branch `waf-experiment`.
2. `paranoiaLevel`, `technologies`, `exclusions`; profile limit; metrics
   and the access log (done).
3. Inspecting the first part of a longer body, `bodyLimit` over 64 KiB,
   `oversizedBody`.
4. `mergeType: PatchDefaults`; Atomic overrides for the platform.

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
