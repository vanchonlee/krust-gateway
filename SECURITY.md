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
- Requests: `.` and `..` path segments are resolved before routing;
  requests with conflicting `Content-Length` or malformed
  `Transfer-Encoding` are refused; headers a client names in `Connection`
  are removed before a route's filters run; the client's address is added
  to `X-Forwarded-For` and `X-Forwarded-Proto` is set, so a client cannot
  pass for another address or for HTTPS. An `X-Request-Id` that comes
  with a request is kept as it is: treat it as a label for finding the
  request in logs, never as proof of anything.
- Connections: a client has 60 s for its TLS handshake and the header of
  its first request, however slowly it sends them; a request header may
  be 64 KiB long; a connection without a request in progress is closed
  after an hour; a response the client does not read is given up after
  60 s without progress. The number of connections, counted from the
  moment they are accepted, is limited by the container's memory, and at
  the limit a quiet connection goes for each new one. HTTP/2 connections
  that reset streams in a row, send a header without end or open more
  than 100 streams at once are stopped. `test/local/hostile.py` checks
  each of these against a running proxy.
- Pods: controller and proxies run as non-root with a read-only root
  filesystem, no capabilities and the default seccomp profile, in
  distroless images.
- Dependencies and the latest release's images are scanned for known
  vulnerabilities every week (`.github/workflows/vulnerabilities.yaml`).

## Scope notes

- The proxy's metrics port (9091) needs no authentication and shows route
  and backend names. Limit who can reach it with a NetworkPolicy if that
  matters in your cluster.
- A request body sent very slowly is not cut off: every read may take
  60 s, and a client that sends a byte in time keeps its request, and the
  backend's, going. A `timeouts.request` on the HTTPRoute bounds the whole
  request.
- The limits on connections are sized for a proxy that has a memory
  limit: without one there is no limit on connections or on requests in
  flight unless `GW_MAX_CONNECTIONS` and `GW_MAX_IN_FLIGHT` set them.
  Memory that a peak of connections took is reused but not given back to
  the system.
- TCPRoute connections have no idle timeout: a TCP client may stay silent
  for as long as it likes, as with a plain TCP load balancer. They count
  towards the proxy's in-flight limit.
- The xDS channel between controller and proxies carries listener private
  keys. In a cluster it is protected by TLS and per-Gateway ServiceAccount
  tokens (see [xDS security](README.md#xds-security)). `-xds-insecure` and
  `-static` mode turn that off by design and are not meant for shared
  clusters.
- The controller reads Secrets of type `kubernetes.io/tls` and creates
  ServiceAccounts, Deployments and Services; the RBAC it needs is in
  `charts/krust-gateway/templates/rbac.yaml`.
