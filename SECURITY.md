# Security policy

## Reporting a vulnerability

Please do not open a public issue for security problems. Report them
privately through GitHub's
[private vulnerability reporting](https://github.com/vanchonlee/pingora-gateway/security/advisories/new)
for this repository, or by email to security@krust.io.

Include what you found, how to reproduce it, and the version or commit. You
should get an answer within a week.

## Supported versions

The project is pre-1.0: fixes go to the latest release only.

## Scope notes

- The xDS channel between controller and proxies carries listener private
  keys. In a cluster it is protected by TLS and per-Gateway ServiceAccount
  tokens (see [xDS security](README.md#xds-security)). `-xds-insecure` and
  `-static` mode turn that off by design and are not meant for shared
  clusters.
- The controller reads Secrets of type `kubernetes.io/tls` and creates
  ServiceAccounts, Deployments and Services; the RBAC it needs is in
  `charts/pingora-gateway/templates/rbac.yaml`.
