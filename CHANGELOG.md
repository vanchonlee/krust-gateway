# Changelog

All notable changes are listed here. The project follows
[Semantic Versioning](https://semver.org/); before 1.0, minor versions may
break the contract or flags.

## Unreleased

- TLS listeners in mode Terminate: the proxy terminates TLS with the
  listener's certificate for the SNI and forwards plain TCP, or TLS when the
  backend has a BackendTLSPolicy. Terminate and Passthrough listeners can
  share a port.
- TCPRoute and UDPRoute on TCP and UDP listeners. Proxy Services and
  container ports of UDP listeners use protocol UDP.
- The proxy readiness probe checks the metrics port, open on every Gateway.
- The metric `gw_tls_passthrough_connections_total` is now
  `gw_stream_connections_total`, with modes `passthrough`, `terminate`,
  `tcp` and `udp`.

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
