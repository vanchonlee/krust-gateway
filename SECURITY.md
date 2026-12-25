# Security policy

## Reporting a vulnerability

Please do not open a public issue for security problems. Report them
privately through GitHub's
[private vulnerability reporting](https://github.com/vanchonlee/krust-gateway/security/advisories/new)
for this repository, or by email to security@krust.io.

Include what you found, how to reproduce it, and the version or commit. You
should get an answer within a week.

## Supported versions

The project is pre-1.0: fixes go to the latest release only.

## What is in place

- Listeners: TLS 1.2 and 1.3 only, with forward-secret AEAD suites
  (BoringSSL, Mozilla's intermediate profile). Client certificates are
  checked against the Gateway's CA bundle when it has frontend validation
  (and let through unverified only in its `AllowInsecureFallback` mode).
- Backends: with a BackendTLSPolicy the certificate chain and the name are
  always verified; there is no option to skip that.
- Requests: the path is normalized before routing, as Envoy Gateway does
  by default, and the backend gets the normalized path: `.` and `..`
  segments are resolved, escaped unreserved characters decoded and
  repeated slashes merged, and a path with an escaped slash or backslash
  (`%2F`, `%5C`) is answered with a redirect (307) to the normalized
  path, or 400 for gRPC, so that a route and its backend never read one
  path two ways (a GatewayParameters' `path` can relax this for backends
  that need `%2F` kept); a request target is answered 400 unless it is a
  path, an `http` or `https` URL, or `*` for OPTIONS, and a URL reaches
  the backend as its path; a `Host` that is not a name or an address, with
  at most a port, is answered 400, and so is a request with two of them
  or with one that differs from its `:authority` or its URL, so that a
  route and its backend never read two names either; requests with
  conflicting `Content-Length` or malformed
  `Transfer-Encoding` are refused; headers a client names in `Connection`
  are removed before a route's filters run; the client's address is added
  to `X-Forwarded-For` and `X-Forwarded-Proto` is set, so a client cannot
  pass for another address or for HTTPS; a request with an underscore in
  the name of a header, which many applications cannot tell from a
  hyphen, is answered 400. An `X-Request-Id` that comes with a request is
  kept as it is: treat it as a label for finding the request in logs,
  never as proof of anything.
- Connections: a client has 60 s for its TLS handshake and the header of
  its first request, however slowly it sends them; a request header may
  be 64 KiB long; a connection without a request in progress is closed
  after an hour; a response the client does not read is given up after
  60 s without progress; a request on which nothing moves in either
  direction is given up after five minutes, and the body of an HTTP/1.1
  request that stops arriving after one. The number of connections,
  counted from the moment they are accepted, is limited by the container's
  memory, and at the limit a quiet connection goes for each new one.
  HTTP/2 connections that reset streams in a row, send a header without
  end or open more than 100 streams at once are stopped.
  `test/local/hostile.py` checks each of these against a running proxy.
- Pods: controller and proxies run as non-root with a read-only root
  filesystem, no capabilities and the default seccomp profile, in
  distroless images.
- Dependencies and the latest release's images are scanned for known
  vulnerabilities every week (`.github/workflows/vulnerabilities.yaml`).

## Scope notes

- The WAF (experimental) inspects a request body of at most 64 KiB, with
  or without `Content-Length`. In Enforce a longer one is answered 413,
  unless the WAFPolicy sets `bodyLimitAction: Pass`, which forwards a body
  that says it is longer uninspected, as cloud WAFs do past their limits.
  DetectionOnly forwards bodies over 64 KiB, and chunked ones, unread. And whoever may
  write a WAFPolicy in a route's namespace can set `mode: Disabled` for
  that route: under GEP-713 Atomic defaults the most specific policy wins.
  Limit who may write WAFPolicies with RBAC.
- WAF rule bundles (`GatewayParameters.spec.waf.bundle`) are taken on their
  signature. Whoever holds the private key can turn the WAF's rules off or
  make them deny everything; whoever controls the URL alone can only hold
  new bundles back, or give a new pod an older signed one.

- The proxy's metrics port (9091) needs no authentication and shows route
  and backend names. Limit who can reach it with a NetworkPolicy if that
  matters in your cluster.
- Of the headers that say where a request came from, the proxy writes
  `X-Forwarded-For` and `X-Forwarded-Proto` and leaves the others alone:
  `Forwarded`, `X-Forwarded-Host`, `X-Forwarded-Port`, `X-Real-IP` and
  the like reach the backend as the client sent them. A backend that
  reads one of those takes the client's word; have it read the first two
  only, or remove the others with a RequestHeaderModifier on the route.
- A request body sent very slowly is not cut off, only one that stops: a
  client that sends a byte in time keeps its request, and the backend's,
  going, and so its place under the in-flight limit. A `timeouts.request`
  on the HTTPRoute bounds the whole request. There is no limit per client
  address.
- A request to an HTTP/2 backend (gRPC) that the backend never answers
  has no limit of the proxy's own once the client has sent all of it:
  give such routes a `timeouts.request`. The five minutes for a silent
  backend apply to HTTP/1.1 backends.
- The limits on connections and on requests in flight are sized by the
  proxy's memory limit. Without one the proxy allows 50,000 connections,
  as Envoy Gateway does, and has no limit on requests in flight;
  `GW_MAX_CONNECTIONS` and `GW_MAX_IN_FLIGHT` set others.
- TCPRoute connections have no idle timeout: a TCP client may stay silent
  for as long as it likes, as with a plain TCP load balancer. They count
  towards the proxy's in-flight limit.
- The xDS channel between controller and proxies carries listener private
  keys. In a cluster it is protected by TLS and per-Gateway ServiceAccount
  tokens (see [xDS security](docs/architecture.md#xds-security)). `-xds-insecure` and
  `-static` mode turn that off by design and are not meant for shared
  clusters.
- The controller reads Secrets of type `kubernetes.io/tls` and creates
  ServiceAccounts, Deployments and Services; the RBAC it needs is in
  `charts/krust-gateway/templates/rbac.yaml`.
