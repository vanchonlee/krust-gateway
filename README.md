<h1 align="center">
  <img src="docs/img/logo.svg" alt="" width="96"><br>
  Krust Gateway
</h1>

<p align="center">
  <b>A <a href="https://gateway-api.sigs.k8s.io/">Kubernetes Gateway API</a> implementation with a Rust data plane built on <a href="https://github.com/cloudflare/pingora">Pingora</a>.</b>
</p>

<p align="center">
  <a href="https://github.com/vanchonlee/krust-gateway/releases/latest"><img src="https://img.shields.io/github/v/release/vanchonlee/krust-gateway?label=release" alt="Latest release"></a>
  <a href="https://github.com/vanchonlee/krust-gateway/actions/workflows/ci.yaml"><img src="https://github.com/vanchonlee/krust-gateway/actions/workflows/ci.yaml/badge.svg" alt="CI"></a>
  <a href="docs/conformance.md"><img src="https://img.shields.io/badge/Gateway%20API-v1.7.0%20conformant-326CE5?logo=kubernetes&logoColor=white" alt="Gateway API v1.7.0 conformant"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-blue" alt="License: Apache 2.0"></a>
  <br>
  <img src="https://img.shields.io/badge/data%20plane-Rust-000000?logo=rust" alt="Rust data plane">
  <img src="https://img.shields.io/badge/control%20plane-Go-00ADD8?logo=go&logoColor=white" alt="Go control plane">
  <a href="https://github.com/vanchonlee/krust-gateway/stargazers"><img src="https://img.shields.io/github/stars/vanchonlee/krust-gateway?style=flat" alt="Stars"></a>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="docs/features.md">Features</a> ·
  <a href="docs/configuration.md">Configuration</a> ·
  <a href="docs/conformance.md">Conformance</a> ·
  <a href="docs/benchmark.md">Benchmark</a> ·
  <a href="docs/metrics.md">Metrics</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

The controller (Go) watches Gateways and their routes, compiles them into a
small protobuf contract (`gw.v1alpha1`) and serves it over delta xDS. One
proxy Deployment per Gateway (Rust, Pingora) applies it, without restarts.

```
                    ┌──────────────────────┐  delta xDS over TLS ┌─────────────────────────┐
 Gateway, *Route,   │  controller (Go)     │ ──────────────────▶ │  proxy (Rust, Pingora)  │ ◀── clients
 Service, Secret ──▶│  compile, status,    │   gw.v1alpha1       │  one Deployment per     │
 (watch)            │  provision proxies   │                     │  Gateway, 2+ replicas   │ ──▶ backends
                    └──────────────────────┘                     └─────────────────────────┘
```

## Highlights

- **Conformant.** Passes the upstream Gateway API v1.7.0 suite for the
  HTTP, gRPC, TLS, TCP and UDP profiles, with no test skipped
  ([conformance](docs/conformance.md)).
- **Every route type.** HTTPRoute, GRPCRoute, TLSRoute, TCPRoute, UDPRoute,
  BackendTLSPolicy, ListenerSet and ReferenceGrant.
- **Highly available.** Two proxies per Gateway across nodes and zones,
  drained on shutdown; controller replicas with leader election.
- **Secured control plane.** xDS over TLS; each proxy proves its identity
  and only gets its own Gateway's config.
- **Fast.** About 17,500 requests/s on 2 CPUs, 0.6 ms added at the median
  ([benchmark](docs/benchmark.md), with Envoy Gateway on the same setup).
- **WAF (experimental).** The OWASP Core Rule Set in the proxy, per route
  rule, with a `WAFPolicy` ([configuration](docs/configuration.md#waf-experimental)).
  Its rules can be updated from signed bundles without a restart.

**Status: early (v0.7.0).** Not yet run in production. The xDS contract,
the `gateway.krust.io` API and the flags may still change.

> [!NOTE]
> Open source under the Apache License 2.0, from the maker of
> [Krust](https://krust.io). Up to v0.2.3 it was called pingora-gateway. Not
> affiliated with or endorsed by Cloudflare; it uses Pingora as a library.

## Install

Needs the Gateway API CRDs (v1.7.0):

```sh
kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml
helm install krust-gateway oci://ghcr.io/vanchonlee/charts/krust-gateway \
  --version 0.7.0 --namespace krust-gateway-system --create-namespace
```

Without Helm: `kubectl apply -f https://github.com/vanchonlee/krust-gateway/releases/download/v0.7.0/install.yaml`.
The chart creates the GatewayClass `krust`. Try a Gateway and a route:

```sh
kubectl apply -f https://raw.githubusercontent.com/vanchonlee/krust-gateway/v0.7.0/deploy/kind/smoke.yaml
kubectl -n smoke wait gateway/edge --for=condition=Programmed
kubectl -n smoke port-forward svc/krust-edge 8080:80 &
curl -s localhost:8080/ | grep -i x-gateway
```

Each Gateway gets a Deployment, a PodDisruptionBudget and a Service named
`krust-<gateway>`. Chart values: `helm show values oci://ghcr.io/vanchonlee/charts/krust-gateway`.

## Documentation

| | |
| --- | --- |
| [Features](docs/features.md) | What works, and what does not yet. |
| [Configuration](docs/configuration.md) | Controller flags, `GatewayParameters`, path normalization, WAF. |
| [Architecture](docs/architecture.md) | Code layout and xDS security. |
| [Conformance](docs/conformance.md) | Every Gateway API feature and where it is implemented. |
| [Benchmark](docs/benchmark.md), [Metrics](docs/metrics.md) | Data plane numbers; every Prometheus metric. |
| [WAF design](docs/design/waf.md) | Design, measurements, and what other WAFs do. |

## Build

Needs Go (the version in `controller/go.mod`), Rust 1.88+, and clang + cmake
for BoringSSL.

```sh
make gen lint test build
make e2e-local            # controller + proxy + echo backend, checked with curl
test/conformance/run.sh   # Gateway API conformance on a local kind cluster
```

## Contributing

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).
Report security problems privately as described in [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE).
