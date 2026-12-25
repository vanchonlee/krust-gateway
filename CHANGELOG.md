# Changelog

All notable changes are listed here. The project follows
[Semantic Versioning](https://semver.org/); before 1.0, minor versions may
break the contract or flags.

## Unreleased

Changes:

- **The WAF denies about half as many legitimate requests** with the whole
  rule set at paranoia level 1: 15.0% of the 13,320 in the measurements, was
  27.6%. Akamai's `_abck` cookie no longer looks like a command, as long as
  it has that cookie's format, and `text/plain` bodies, which browsers'
  beacons send, are read as forms instead of refused. Payloads in such a
  body are found as in an ordinary form (93.9%), a little less when it is
  JSON (90.7%). 6 of 3,246 known exploits that were denied only for being
  text/plain now pass: if no client of yours sends it, keep it out in the
  application. `scope: RCE` is unchanged
  ([measurements](docs/design/waf.md#scoring-a-change-of-the-rules)).

## v0.8.0 (2026-12-25)

Upgrading: apply `charts/krust-gateway/crds` before using
`spec.waf.bundle`; Helm does not upgrade CRDs.

Security:

- **The WAF's Core Rule Set is 4.25.3** (was 4.25.0), the newest release of
  its 4.25 LTS line, which closes ways around the rules: among them
  commands in the path, uploads named `shell.php/` and a `CHARSET=utf-7`
  written in capitals. The WAF also inspects XML attributes now, which
  that line leaves off by default. Of 13,320 legitimate requests in the
  measurements it denies as many as before (3,676, was 3,677).

Added (experimental):

- **WAF rules updated without a restart.** With
  `GatewayParameters.spec.waf.bundle` the proxies fetch signed rule bundles
  over HTTP(S) and put them in force while they run: a newer Core Rule Set,
  or a rule of your own against a new CVE. New rules are first tried out
  for an hour next to the old ones, with the differences logged and
  counted; an urgent bundle skips that. A bundle that is not signed by one
  of your keys, is older than the rules in use or whose rules do not work
  is refused. A workflow signs and publishes the project's own bundles, and
  `gw-waf-bundle` makes the keys and the bundles for others
  ([configuration](docs/configuration.md#rules-updated-without-a-restart)).
  Rules change one WAFPolicy after another, so that a proxy with a memory
  limit is not killed for it; where the limit has no room for two sets of
  rules, some policies get new ones without the trial.

Changes:

- **The WAF takes less CPU on long requests**: with 10 KiB of cookies,
  0.94 ms per request with the whole rule set (was 3.54 ms on the same
  machine) and 0.66 ms with `scope: RCE` (was 1.94 ms). Short requests take
  as long as before. What is denied does not change. Thousands of tiny
  arguments in one request can take half as long again.
- **More memory is set aside for the WAF** when the in-flight limit follows
  the container's memory limit: 40 MiB and 20 MiB for each different
  WAFPolicy (was 8 MiB), which is what they take. With 8 policies and a
  limit of 256 MiB a proxy answers 503 above 112 requests at once, was 304.
- A daily workflow opens a pull request when the Core Rule Set's 4.25 line
  has a new release.

## v0.7.0 (2026-12-24)

Upgrading: Helm does not upgrade CRDs. Apply `charts/krust-gateway/crds`
before using `spec.waf` or a WAFPolicy: an older GatewayParameters CRD
drops the field without a word, and there is no WAFPolicy CRD before this
version. Nothing is inspected until a Gateway's GatewayParameters turn the
WAF on.

Security:

- **A `Host` that is not a name could be routed by one hostname and served
  as another.** Routing took the name up to the last colon and compared
  its end with a wildcard hostname, whatever else the value held. A
  backend may read the same value another way: an application that
  parses `http://` and the `Host` field as a URL reads
  `api.example.com/.example.com` as `api.example.com`, and with a URL
  parser that decodes escapes in the host, as curl's does,
  `%61pi.example.com` too. Such a request was routed by the rules of
  `*.example.com`, or of a route without a hostname, past the rules for
  `api.example.com`, where both reach the same backend. A `Host`, or an
  HTTP/2 `:authority`, is now answered 400 unless it is a name of
  letters, digits, `-`, `.` and `_` or an IP address in brackets, with at
  most a port of digits, which is all a hostname of a listener or a route
  can be; RFC 9112 has a request with an invalid `Host` answered 400.
  Envoy refuses a `Host` with a space, `/`, `?`, `#` or `\` as well. Two
  `Host` fields, userinfo, and a `Host` that differs from the
  `:authority` or the URL of the request were refused already, by
  Pingora; `make e2e-local` now checks that they stay so.

Added (experimental):

- **`WAFPolicy.spec.scope: RCE`**: only the rules against remote code
  execution (command, PHP, Java and generic code injection, Log4Shell),
  with the content type and path traversal rules that stop the same
  exploits. On the openappsec data at paranoia level 1 it blocks 96% of
  command injections and all Log4Shell payloads, and denies about 3% of
  clean e-commerce requests, against 39% for every rule. It does not look
  for SQL injection or XSS.
- **`WAFPolicy.spec.bodyLimitAction`** (`Reject`, `Pass`): what Enforce
  does with a body over 64 KiB. By default it is answered 413; `Pass`
  forwards one that says its length uninspected. A chunked body is
  inspected up to 64 KiB, and a longer one is always answered 413 (Pingora
  cannot forward a body it has partly read). DetectionOnly forwards both
  unread. A gRPC body is inspected only when it says its length and fits.
- **A web application firewall**: the OWASP Core Rule Set 4.25.0, run in
  the proxy by zentinel-modsec 0.20.0 with fixes of ours, before the
  request is forwarded.
  `GatewayParameters.spec.waf` turns it on for a Gateway; a `WAFPolicy`
  (`gateway.krust.io`) on a Gateway, one of its listeners, an HTTPRoute or
  GRPCRoute, or one of their rules chooses the mode (`Enforce`,
  `DetectionOnly`, `Disabled`), the paranoia level, the technologies of the
  backend (rules for the others are left out) and exclusions. The most
  specific policy applies whole (GEP-713 Atomic defaults); status is in
  `status.ancestors`. The request line, headers and a body of at most
  64 KiB are inspected (see `bodyLimitAction` for a longer one). At most 8
  different settings per Gateway. The proxy image is built with the `waf`
  feature and ships the rule set; a proxy without it answers 503 to rules
  with a policy. See [docs/design/waf.md](docs/design/waf.md).
  Metrics (`gw_waf_*`: requests allowed, denied, detected or unavailable
  by route, matches by rule, bodies not inspected, time in the rules) and
  the access log's `waf` and `waf_rules` show what it does; see
  [docs/metrics.md](docs/metrics.md#web-application-firewall).
- **What the WAF does not see**: in an XML body the rules match the text of
  the elements, and only the Java rules (944) the attributes, so a command
  or SQL injection in an attribute (`<item a=";cat /etc/passwd">`) is
  forwarded, as ModSecurity v3 with the same rules forwards it. On a public
  set of 73,924 malicious requests the verdicts at paranoia level 1 are
  those of ModSecurity v3.0.19. The security fixes of that release were
  reviewed: 27 of its 50 entries applied to this engine and are fixed; the
  list is in the [WAF design](docs/design/waf.md#engine).
- **A body the WAF cannot read is denied**, as a backend may read an attack
  in it: JSON or XML that does not parse, has more than 4,096 values or is
  more than 64 levels deep, XML with a DTD, and a `multipart/form-data`
  body that is cut short or that backends read in more than one way. The
  rules are those ModSecurity recommends for it (200002, 200003, 200004,
  200016), in every scope; an exclusion leaves one out for a route whose
  clients send such bodies.
- **What the WAF costs**: with the whole rule set, 0.25 ms of a 2.1 GHz
  core per request without cookies and 4.1 ms with 10 KiB of them, as
  browsers may send (2.3 ms with `scope: RCE`), against 0.11 and 0.13 ms
  without a policy. Measure with your traffic before relying on it; see
  [docs/configuration.md](docs/configuration.md#waf-experimental).
- The WAF stays apart from the rest of the gateway: a panic in its engine
  while compiling a profile leaves that profile out (503 for its rules)
  instead of stopping configuration updates, and one while inspecting a
  request answers that request 500 (forwarded in DetectionOnly); the
  default in-flight limit sets aside the memory of compiled profiles. See
  [docs/design/waf.md](docs/design/waf.md#a-gateway-with-and-without-the-waf).
- The `route` label of `gw_http_requests_total` and the access log's
  `route` now name the route of a request the proxy answered after
  routing it (a WAF denial), not only of one it forwarded.

## v0.6.1 (2026-12-11)

Security:

- **A request line whose target is not a path could reach a path its
  route did not allow.** For a target such as `x:/admin`, which is
  neither a path nor an `http` or `https` URL, Pingora gives routing the
  path `/` but sends the target on as it came, and Go's net/http, among
  others, serves it as `/admin`. With a rule for `/` in front of such a
  backend, a client got past a rule that keeps `/admin` away (a redirect,
  another backend, a filter), and the access log showed `/`. HTTP/2
  requests and HTTP/2 backends were not affected. Such a request is now
  answered 400: RFC 9112 allows a path, `*` for OPTIONS and, sent to a
  proxy, an absolute URL. An `http` or `https` URL now reaches the
  backend as its path and query (origin-form), as Envoy sends it, rather
  than as it came.
- **The controller is built with Go 1.27.5** (was 1.27.4), which fixes six
  advisories in the standard library reached from its code, in `net/http`,
  `encoding/json` and `mime/multipart` (GO-2026-7037, GO-2026-7038,
  GO-2026-7039, GO-2026-7049, GO-2026-7051, GO-2026-7052).
  `golang.org/x/net` is 0.64.0, which fixes GO-2026-7051 in its copy of
  the IDNA code.

## v0.6.0 (2026-12-09)

Upgrading: Helm does not upgrade CRDs. Apply `charts/krust-gateway/crds`
before setting `path` in a GatewayParameters; an older CRD drops the
field without a word.

Security:

- **A request could reach a path on the backend that its route did not
  allow.** The proxy resolved `.` and `..` path segments before routing
  but left `%2F` and `%5C` (an escaped `/` and `\`) as they were. A
  request for `/public/..%2Fadmin` was therefore routed by an HTTPRoute
  for the prefix `/public`, while a backend that decodes the escape
  before it resolves dot segments, as nginx does, served `/admin`; `%5C`
  did the same with backends that read `\` as a separator. Such a request
  is now answered 307 with the normalized path as its `Location`
  (`/admin`), so that it is routed by that path like any other request,
  and a gRPC request, whose client does not follow redirects, is answered
  400. This is Envoy Gateway's default, `UnescapeAndRedirect`; a
  GatewayParameters' `path.escapedSlashesAction` chooses another (below).
- **The rest of the path is normalized as Envoy Gateway does, before
  routing**: escaped unreserved characters are decoded (`/%61dmin` is
  `/admin`), a `\` is a `/`, `..;x` and `.;x` are dot segments, as some
  Java servers take them, and repeated slashes are merged. Other escapes
  reach the backend as they came, decoded nowhere. A redirect never sends
  a client to another host: a normalized path that starts with `//` is
  answered 400.

Added:

- **`path` in GatewayParameters**, with Envoy Gateway's names and values
  (ClientTrafficPolicy `spec.path`): `escapedSlashesAction` is
  `UnescapeAndRedirect` (the default), `RejectRequest` (400),
  `UnescapeAndForward` (route the decoded path) or `KeepUnchanged` (as
  before, for backends that need `%2F` kept as data), and
  `disableMergeSlashes: true` keeps repeated slashes. The controller passes
  them to the proxy as `GW_ESCAPED_SLASHES` and `GW_MERGE_SLASHES`.

## v0.5.0 (2026-12-07)

Where the proxy had no limit, or Pingora's, the defaults below are the ones
Envoy and Envoy Gateway ship, unless noted.

Security:

- **A request on which nothing moves is given up after five minutes**
  (`GW_STREAM_IDLE_SECONDS`, Envoy's stream idle timeout; 0 for no limit).
  Pingora gives up the body of an HTTP/1.1 request after a minute without
  a byte, but waits for one over HTTP/2 without a limit: a client that
  sent the header of an upload and then nothing, or that went away
  without closing its connection, kept its stream, a backend connection
  and a place under the in-flight limit until the proxy restarted, unless
  the route had a timeout. Now the request is answered 504 when nothing
  has moved between proxy and backend for that long, in either direction.
  Where that cannot be told, because the backend answered without reading
  all of the request or speaks HTTP/2 itself (gRPC), the proxy closes the
  client's connection instead once nothing has moved on any request that
  still takes bytes from the client, with the other streams on it, and
  counts it in `gw_http_connections_closed_total{reason="stalled"}`.
- **A request with an underscore in the name of a header is answered
  400**, as Envoy Gateway does; nginx drops such headers. To an
  application that gets its headers as variables (CGI, WSGI, PHP, Rack)
  `X_Forwarded_For` is the same name as `X-Forwarded-For`, so a client
  could pass for another address, or undo a header a route sets, with a
  header the proxy did not take for either. `GW_HEADERS_WITH_UNDERSCORES`
  set to `drop` removes the headers and serves the request, and `allow`
  is how it was.
- **A proxy without a memory limit allows 50,000 connections**, where it
  had no limit at all; proxy pods have no memory limit unless the chart's
  `proxy.memory` or a GatewayParameters sets one. The number is the one
  Envoy's guide for proxies at the edge sets and Envoy Gateway ships.
  With a memory limit the limit follows it as before, and
  `GW_MAX_CONNECTIONS` sets another.

Changed:

- **An HTTP/1.1 backend that says nothing for five minutes is given up**
  (504), by the same `GW_STREAM_IDLE_SECONDS`: one that takes longer to
  begin its answer, or pauses for longer within it, while nothing comes
  from the client either. Before, a route without `timeouts` waited for
  as long as the backend kept the connection. A response that is rightly
  silent for longer (long polling, server-sent events without keep-alive
  messages) needs a higher value. Requests to HTTP/2 backends (gRPC) have
  no such limit yet: Pingora's would also end a call whose client is
  still sending.
- **The proxy serves 1 to 5% fewer requests a second** than 0.4.1 in the
  [benchmark](docs/benchmark.md), and uses less memory. The limit on a
  silent backend is a timer for every request: 5 µs of CPU, measured on
  its own. `GW_STREAM_IDLE_SECONDS=0` takes it away with the limit.
- **Connecting to a backend may take 10 seconds**, its TLS handshake
  included (`GW_CONNECT_SECONDS`). Before, the proxy waited for as long as
  the system kept trying: two minutes for an address nothing answers at.
- **A WebSocket may be silent for five minutes, not one.** Before,
  Pingora's minute for a request body applied to upgraded connections: a
  WebSocket on which neither side said anything for 60 s was closed.

Fixed:

- **Memory that a peak of connections took is given back.** After 8,000
  connections had come and gone the proxy stayed at 396 MiB for as long as
  it had nothing to do: the allocator returns freed memory only while it
  serves later requests for memory. A thread now asks it to every ten
  seconds, and the same proxy is at 41 MiB half a minute later.

## v0.4.1 (2026-12-07)

Security:

- **The proxy limits what a client connection may cost.** Pingora, which
  the proxy is built on, serves Cloudflare behind their own edge; what a
  proxy that faces clients directly has to enforce, it leaves to the
  application. Until now a connection could stay for good, there could be
  any number of them, and each could hold a megabyte: 20,000 quiet
  connections took 1.2 GiB, and 1,500 that each sent 900 KiB of a header
  without end stalled a proxy with 1 GiB.
  - A new connection has 60 s for its TLS handshake and the header of its
    first request together (`GW_HEADER_SECONDS`), however slowly it sends
    them. Before, every byte of a header gave it another 60 s.
  - A connection without a request in progress is closed after an hour
    (`GW_IDLE_SECONDS`). That was so for HTTP/2 only; **the notes of 0.4.0
    were wrong to say that HTTP/1.1 connections closed after 60 s between
    requests: they stayed until the client closed them.**
  - A response the client does not read is given up after 60 s without
    progress (`GW_SEND_SECONDS`), for HTTP/2 a stream the client gives no
    window. Before, such a request kept its backend connection and its
    place under the in-flight limit for as long as the client liked.
  - **The header of an HTTP/1.1 request may be 64 KiB long**
    (`GW_HEADER_BYTES`), as that of an HTTP/2 request already could; a
    longer one is answered 431, and a connection whose header has no end
    is closed. Before, the limit was Pingora's 1 MiB, in memory for every
    connection that sent as much. A deployment that needs longer headers
    has to raise it.
  - Connections to HTTP and HTTPS ports are limited to one per 384 KiB of
    the container's memory limit (`GW_MAX_CONNECTIONS`; 2,730 with 1 GiB).
    At the limit a new connection takes the place of one that has no
    request in progress, so quiet connections keep nobody out; only when
    every connection is busy, or has only just come, is the new one
    refused. A connection counts from the moment it is accepted: the proxy
    does the TLS handshake itself now, where Pingora's listener did it
    before the application saw the connection.
  `gw_http_connections_closed_total` counts the connections closed for
  these reasons, and `gw_overload_rejected_total{kind="connection"}` the
  refused ones.
- `test/local/hostile.py` plays the clients these limits are for, and the
  HTTP/2 ones Pingora already handles (streams reset in a row, a header
  that never ends, more streams than allowed), as part of `make e2e-local`.

Fixed:

- **The proxy's memory grew with every wave of connections**, with
  nothing left allocated: 4,000 connections at a time, opened and closed
  sixteen times, took it from 390 MiB to 1.3 GiB. The allocator
  (mimalloc) gave a page that one thread freed back to the thread that
  had allocated it, and the proxy frees on other threads than it
  allocates on all the time; the pages piled up with threads that were
  not the ones to allocate next. They now stay where every thread finds
  them (`page_reclaim_on_free` off), and the same test stays at 400 MiB.
  Every earlier release is affected: a build with glibc's allocator,
  which releases before 0.2.2 used, grew the same way. The memory a peak
  of connections took is still not given back to the system afterwards;
  it is reused.

Changed:

- `gw_http_connections_total` and `gw_http_connections_open` count a
  connection to an HTTPS port when it is accepted, not when its TLS
  handshake is done. A handshake that fails is in
  `gw_http_connections_closed_total{reason="handshake"}`.
- No run of the [benchmark](docs/benchmark.md) is slower than with 0.4.0.

## v0.4.0 (2026-12-06)

Security:

- **The controller is built with Go 1.27.4** (was 1.27.0), which fixes 15
  advisories in the standard library, among them certificate validation
  (CVE-2026-111943) and HTTP/2 denial of service. `golang.org/x/net` is
  0.62.0 (CVE-2026-78661, CVE-2026-97045).
- **Both images are on distroless Debian 13.** The proxy image was Debian
  12 slim: a scan found 1 critical and 22 high advisories in packages the
  proxy never used. It now holds the binary, the C and C++ runtime and the
  system roots, has no known high or critical advisory, and is 41 MB
  instead of 89. It has no shell: use an ephemeral debug container to look
  into a proxy pod.
- **Proxy pods meet the "restricted" Pod Security Standard**: read-only
  root filesystem and the runtime's default seccomp profile, on top of
  non-root, no privilege escalation and no capabilities.
- **`.` and `..` path segments are resolved before a request is routed**,
  also written as `%2e`, and the backend gets the resolved path. Before,
  `/public/../admin` matched a rule for `/public` and reached the backend
  as written, where it usually means `/admin`.
- **A client can no longer remove a header a route sets.** Naming a header
  in `Connection` removed it after the route's filters had run, so
  `Connection: x-user` took away an `x-user` the route had set. The
  client's own headers named there are now removed before routing.
- **A connection to an HTTP port that sends nothing is closed after 60 s.**
  It used to stay open for good, and a request shorter than 24 bytes, such
  as `GET / HTTP/1.0` without headers, was never answered: Pingora waits
  that long for the HTTP/2 preface. The proxy now tells HTTP/2 from
  HTTP/1 itself.
- **An HTTP/2 connection without a request in progress is closed after an
  hour**, so the connection of a client that vanished does not stay
  forever. (These notes said here that HTTP/1.1 connections already
  closed after 60 s between requests. They did not; 0.4.1 closes them
  after an hour.)
  `GW_H2_IDLE_SECONDS` on the proxy changes the hour; 0 means no limit.
- A `vulnerabilities` workflow scans the Go and Rust dependencies on every
  change to them, and the latest release's images every week.

Changed:

- **Backends are told who the client is.** The proxy adds the address the
  connection came from to the end of `X-Forwarded-For`, keeping what the
  request already carried in front of it, and sets `X-Forwarded-Proto` to
  the listener's protocol whatever the client sent. Before, both headers
  went to the backend exactly as the client wrote them. Only the last
  address in `X-Forwarded-For` is the proxy's own observation. A route's
  RequestHeaderModifier still has the last word on both.
- **Throughput on small requests is about 8% lower than 0.3.0**: 17,500
  instead of 19,000 requests/s on 2 CPUs in the benchmark's keep-alive
  run, whose requests have two headers. That is what `X-Forwarded-For`,
  `X-Forwarded-Proto` and `X-Request-Id` cost, about 9 µs of CPU for a
  request; latency below saturation and the runs with 1 MiB bodies are
  unchanged.

Added:

- **Every request has an `X-Request-Id`.** A request that comes without
  one gets a random UUID; one that has it keeps it. The backend receives
  the header and the access log has it as `request_id`, so a line there
  can be matched with the backend's own log of the request.
- **Metrics for client connections.** `gw_http_connections_total` and
  `gw_http_connections_open` count the connections to HTTP and HTTPS ports;
  `gw_http_connection_requests` is a histogram of the requests (HTTP/2:
  streams) each connection served, and `gw_http2_connection_peak_streams`
  of the most streams an HTTP/2 connection had open at once. Both are
  recorded when a connection closes.
- **Metrics for backend connections.** `gw_upstream_connections_total`
  counts the connections taken for an attempt, opened or reused, and
  `gw_upstream_connect_failures_total` the attempts that got none.
- `gw_http_requests_by_protocol_total` (HTTP/1.1 or HTTP/2) and
  `gw_http_retries_total`.
- [docs/metrics.md](docs/metrics.md) lists every metric with its labels,
  and a few queries to start from.

## v0.3.0 (2026-12-06)

Changed:

- **The project is now called Krust Gateway** (was pingora-gateway).
  Pingora is a trademark of Cloudflare, and a project that is not theirs
  should not carry it in its name. Nothing else changes in this release,
  but every name does, so installing it is a new installation, not an
  upgrade:

  | | before | now |
  |---|---|---|
  | Repository | `vanchonlee/pingora-gateway` | `vanchonlee/krust-gateway` |
  | Images | `pingora-gateway-controller`, `pingora-gateway-proxy` | `krust-gateway-controller`, `krust-gateway-proxy` |
  | Chart | `charts/pingora-gateway` | `charts/krust-gateway` |
  | Namespace | `pingora-gateway-system` | `krust-gateway-system` |
  | GatewayClass | `pingora` | `krust` |
  | `spec.controllerName` | `github.com/vanchonlee/pingora-gateway` | `gateway.krust.io/gateway-controller` |
  | A Gateway's proxy | `pingora-<gateway>` | `krust-<gateway>` |
  | Go module | `github.com/vanchonlee/pingora-gateway/...` | `github.com/vanchonlee/krust-gateway/...` |

  To move a cluster over: install this release next to the old one, change
  `gatewayClassName` of each Gateway to `krust` (its proxy and Service are
  created anew, so its address changes), then uninstall the old release.
  The `gateway.krust.io` API group and the releases, images and charts up
  to v0.2.3 stay as they are.

## v0.2.3 (2026-12-06)

Changed:

- The proxy writes the access log from a thread of its own, every 10 ms,
  instead of from each request. A request used to wait whenever the
  container runtime was late reading the proxy's stdout: in the gRPC
  benchmark that stalled all requests for up to 390 ms a few times a
  minute (p99.9 of 142 ms, now 20 ms). It also saves a system call per
  request: 4 to 12% more requests per second with small bodies. If stdout
  is not read at all, the proxy keeps serving, holds at most 4 MiB of
  lines and counts the lines it drops in the new metric
  `gw_access_log_dropped_total`. A proxy that is killed, rather than shut
  down, can lose its last 10 ms of lines.
- `test/bench` also measures HTTP/2, gRPC, 1 MiB requests and responses,
  1,000 routes, and memory over a 10 minute run.
  [docs/benchmark.md](docs/benchmark.md) has the results.

Fixed:

- An HTTPRoute and a GRPCRoute with the same namespace and name, attached
  to the same listener: only one of the two was served, which one could
  change between updates, and both reported Accepted. Both are served now.

## v0.2.2 (2026-12-05)

Changed:

- The proxy uses mimalloc instead of glibc's allocator and is built with
  link-time optimization. On the benchmark below it forwards 17% more
  requests per second with 15% less CPU per request than v0.2.1. It uses
  about 20 MiB more memory.

Added:

- `test/bench`: a benchmark of the data plane on kind (throughput, latency,
  CPU per request, memory, route propagation), also runnable against Envoy
  Gateway. Method and results are in
  [docs/benchmark.md](docs/benchmark.md).

## v0.2.1 (2026-12-05)

Fixed:

- A new Gateway was reported Programmed as soon as one proxy pod was
  ready, possibly before kube-proxy had programmed its Service; a client
  connecting at once could have its first packets dropped and hang. The
  controller now connects to the Service's cluster IP first
  (`-check-reachable`, on by default). This made the conformance test
  TCPRouteWeightedRouting fail now and then.
- The release's conformance job could not load the published multi-platform
  images into kind. It now runs as its own workflow, which can also redo the
  report of an existing release.

## v0.2.0 (2026-12-05)

Gateway API v1.7.0 conformance on kind, profiles `GATEWAY-HTTP`,
`GATEWAY-GRPC`, `GATEWAY-TLS`, `GATEWAY-TCP` and `GATEWAY-UDP`: 147 tests
pass, 0 fail, none skipped in those profiles (the 23 skipped are Mesh).

Breaking:

- The metric `gw_tls_passthrough_connections_total` is now
  `gw_stream_connections_total`, with modes `passthrough`, `terminate`,
  `tcp` and `udp`. Update dashboards and alerts.

Added:

- ListenerSet: listeners merged into their Gateway when its
  allowedListeners selects them, with conflicts, route attachment and status
  per ListenerSet.
- TLS listeners in mode Terminate: the proxy terminates TLS with the
  listener's certificate for the SNI and forwards plain TCP, or TLS when the
  backend has a BackendTLSPolicy. Terminate and Passthrough listeners can
  share a port.
- TCPRoute and UDPRoute on TCP and UDP listeners. Proxy Services and
  container ports of UDP listeners use protocol UDP.
- Frontend client certificate validation (`spec.tls.frontend`), per port or
  default, with the AllowInsecureFallback mode.
- Client certificate for backends (`spec.tls.backend.clientCertificateRef`),
  presented on every TLS connection to a backend; ResolvedRefs on the
  Gateway.
- HTTPRoute request mirrors (several per rule, by percentage), CORS, and
  WebSocket backends.
- Gateway addresses: an IPAddress value becomes an externalIP of the proxy
  Service (AddressNotUsable if another Service holds it); an empty value
  reports the cluster IP; other types are UnsupportedAddress.
- `spec.infrastructure` labels and annotations on the proxy ServiceAccount,
  Deployment, pods and Service. A parametersRef to anything but a
  GatewayParameters (below) is refused (InvalidParameters).
- 421 Misdirected Request when, on an HTTPS port, the request's Host
  selects another listener than the TLS SNI.
- The proxy readiness probe checks the metrics port, open on every Gateway.

Availability, per-Gateway settings and CI:

- Proxies of each Gateway run 2 replicas by default (`-proxy-replicas`,
  chart value `proxy.replicas`), with a PodDisruptionBudget (one pod at a
  time), rollouts that start a new pod before stopping an old one, and
  topology spread over nodes and zones. The controller needs RBAC for
  `policy/poddisruptionbudgets` (in the chart).
- The proxy shuts down without refusing connections: after SIGTERM it keeps
  accepting for `GW_DRAIN_SECONDS` (5), then gives requests in flight
  `GW_GRACE_SECONDS` (15); it used to close its listeners at once and wait
  up to 300 s. Proxy pods get terminationGracePeriodSeconds 30.
- Controller leader election (`-leader-elect`, on by default; Lease
  `-leader-election-id` in the controller's namespace). Every replica
  compiles and serves xDS, so proxies may use any; only the leader writes
  proxy objects and status, and a new leader writes what changed while it
  followed. The chart runs 2 replicas with a PodDisruptionBudget (value
  `replicas`) and grants the Lease and events in the release namespace.
- GatewayParameters (`gateway.krust.io/v1alpha1`, CRD in the chart): proxy
  replicas, resources, node selector, tolerations, affinity, priority class
  and Service (type, annotations, externalTrafficPolicy,
  loadBalancerClass), referenced from a GatewayClass or a Gateway. Node
  ports, once given, are kept. An invalid reference is InvalidParameters;
  such a Gateway keeps being served. `install.yaml` now includes the CRD.
- Conformance in CI: on every push to main, and in the release workflow
  against the published images, whose report is attached to the GitHub
  Release. `test/conformance/run.sh` writes the suite's report, fails when
  a test fails, and takes `CONTROLLER_IMAGE`, `PROXY_IMAGE` and
  `CONFORMANCE_VERSION`.

Not done yet: the proxy side of the ExternalAuth filter (rules with it
answer 500) and of session persistence, GatewayListenerFilters, address
routability and ClusterTrustBundle.

## v0.1.1 (2026-12-04)

Installable without building anything.

- Releases publish the controller and proxy images for linux/amd64 and
  linux/arm64 to GHCR, the Helm chart `oci://ghcr.io/vanchonlee/charts/pingora-gateway`,
  and `install.yaml` on the GitHub Release.
- The controller and its resources are named `pingora-gateway-controller`,
  in `pingora-gateway-system` by default (was `gw-controller` in
  `gw-system`), so `-xds-address` defaults to
  `https://pingora-gateway-controller.pingora-gateway-system:18000`.
- `-proxy-image` defaults to the proxy image of the same release;
  `-proxy-image-pull-secrets` sets imagePullSecrets on proxy pods;
  `-version` prints the version.
- `deploy/kind/controller.yaml` is replaced by the chart, which
  `test/conformance/run.sh` now installs.

## v0.1.0 (2026-12-04)

First public release.

- Go controller: compiles Gateways of its GatewayClasses (HTTPRoute,
  GRPCRoute, TLSRoute passthrough, BackendTLSPolicy, ReferenceGrant) into the
  `gw.v1alpha1` contract, serves it over delta xDS, runs one proxy
  ServiceAccount, Deployment and Service per Gateway, and writes status.
  Works with older Gateway API CRDs (v1beta1 ReferenceGrant, missing optional
  kinds) and can be limited to some namespaces.
- Rust proxy on Pingora: HTTP, HTTPS (certificate by SNI) and TLS passthrough
  listeners; matching, weights, header and URL edits, redirects, timeouts,
  retries; TLS to backends; Prometheus metrics, JSON access log, in-flight
  limit.
- xDS security: TLS from a controller-managed CA, and each proxy
  authenticated with its Gateway's ServiceAccount token, checked with
  TokenReview and bound to its node ID.
- Gateway API v1.7.0 conformance on kind (`GATEWAY-HTTP`, `GATEWAY-GRPC`,
  `GATEWAY-TLS`, claimed extended features): 95 tests pass, 0 fail, 75
  skipped for features not claimed yet.
