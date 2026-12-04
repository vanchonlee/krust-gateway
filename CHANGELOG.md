# Changelog

All notable changes are listed here. The project follows
[Semantic Versioning](https://semver.org/); before 1.0, minor versions may
break the contract or flags.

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
