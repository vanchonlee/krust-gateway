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
  request in logs, never as proof of anything. Connections that send no
  request are closed after 60 s, idle HTTP/2 connections after an hour.
- Pods: controller and proxies run as non-root with a read-only root
  filesystem, no capabilities and the default seccomp profile, in
  distroless images.
- Dependencies and the latest release's images are scanned for known
  vulnerabilities every week (`.github/workflows/vulnerabilities.yaml`).

## Scope notes

- The proxy's metrics port (9091) needs no authentication and shows route
  and backend names. Limit who can reach it with a NetworkPolicy if that
  matters in your cluster.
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
