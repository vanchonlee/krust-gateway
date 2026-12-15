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
  <a href="#what-works">What works</a> ·
  <a href="#configuration">Configuration</a> ·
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
  `GATEWAY-HTTP`, `GATEWAY-GRPC`, `GATEWAY-TLS`, `GATEWAY-TCP` and
  `GATEWAY-UDP` profiles, core and every extended feature it claims, with no
  test skipped ([docs/conformance.md](docs/conformance.md)).
- **Every route type.** HTTPRoute, GRPCRoute, TLSRoute, TCPRoute, UDPRoute,
  plus BackendTLSPolicy, ListenerSet and ReferenceGrant.
- **Highly available.** Two proxies per Gateway by default, spread across
  nodes and zones with a PodDisruptionBudget; on SIGTERM a proxy keeps
  serving while it leaves the endpoints, then drains. Two controller
  replicas with leader election; followers keep serving xDS.
- **Per-Gateway settings.** `GatewayParameters` (`gateway.krust.io`) sets
  replicas, resources, scheduling, the Service type and how request paths
  are normalized, per GatewayClass or per Gateway.
- **Secured control plane.** xDS runs over TLS and each proxy proves its
  identity with a projected ServiceAccount token, so it only ever gets its
  own Gateway's config ([xDS security](#xds-security)).
- **Measured.** With 2 CPUs a proxy forwards about 17,500 HTTP requests/s
  on a small test machine, at 114 µs of CPU per request, and adds about
  0.6 ms at the median. [docs/benchmark.md](docs/benchmark.md) has the
  method, a comparison with Envoy Gateway on the same setup, and the limits
  of both.

**Status: early (v0.6.1).** Conformance runs on kind in CI; it has also run
on a small k3s cluster, but not yet in production. The xDS contract
(`gw.v1alpha1`), the `gateway.krust.io` API and the flags may still change.

> [!NOTE]
> Krust Gateway is open source under the Apache License 2.0, from the maker
> of [Krust](https://krust.io), and runs on its own. Up to v0.2.3 it was
> called pingora-gateway. It is not affiliated with or endorsed by
> Cloudflare; it uses Pingora as a library.

## Install

Each [release](https://github.com/vanchonlee/krust-gateway/releases)
publishes images for linux/amd64 and linux/arm64 to GHCR, a Helm chart, and
an `install.yaml` rendered from it. The controller runs in
`krust-gateway-system`; the chart also creates the GatewayClass `krust`.

1. The Gateway API CRDs, if the cluster does not have them (v1.7.0 is the
   version the controller is built and tested against):

   ```sh
   kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml
   ```

2. The controller, with Helm:

   ```sh
   helm install krust-gateway oci://ghcr.io/vanchonlee/charts/krust-gateway \
     --version 0.6.1 --namespace krust-gateway-system --create-namespace
   ```

   or without Helm:

   ```sh
   kubectl apply -f https://github.com/vanchonlee/krust-gateway/releases/download/v0.6.1/install.yaml
   ```

3. A Gateway and a route:

   ```sh
   kubectl apply -f https://raw.githubusercontent.com/vanchonlee/krust-gateway/v0.6.1/deploy/kind/smoke.yaml
   kubectl -n smoke wait gateway/edge --for=condition=Programmed
   kubectl -n smoke port-forward svc/krust-edge 8080:80 &
   curl -s localhost:8080/ | grep -i x-gateway
   ```

Each Gateway gets a Deployment, a PodDisruptionBudget and a Service named
`krust-<gateway>` in its namespace. Chart values (controller and proxy
replicas, proxy resources and placement, watched namespaces, pull secrets)
are listed in
[charts/krust-gateway/values.yaml](charts/krust-gateway/values.yaml):
`helm show values oci://ghcr.io/vanchonlee/charts/krust-gateway`.

### From source on kind

Needs Docker, [kind](https://kind.sigs.k8s.io/), kubectl, Helm, Go and Rust
(see [Build](#build)). `test/conformance/run.sh` builds both images, loads
them into the kind cluster `krust-gw`, installs the chart from
`charts/krust-gateway` with those images, runs the conformance suite and
writes its report to `.kind/conformance-report.yaml`; `CONTROLLER_IMAGE`
and `PROXY_IMAGE` make it use given images instead. It only ever uses
`.kind/kubeconfig`, never your default kubeconfig. Once it has run,
`deploy/kind/smoke.yaml` works there as in step 3.

## What works

| Area | State |
| --- | --- |
| Gateway | HTTP, HTTPS (TLS terminated by the proxy, certificate chosen by SNI), TLS (passthrough and terminate, mixed on one port), TCP and UDP listeners; client certificate validation (frontend mTLS) and a client certificate for backends; static addresses, infrastructure labels and annotations, 421 for misdirected HTTPS requests; listener isolation, hostname intersection, allowedRoutes, ReferenceGrant, status. |
| ListenerSet | Listeners merged into their Gateway under allowedListeners, conflicts resolved by precedence, routes attached by ListenerSet parentRef, status. |
| HTTPRoute | Path, header, query, method and port matching; weights; header modifiers; redirects; URL rewrites; request mirrors (also by percentage); request and backend timeouts; retries on status codes and connection errors; CORS; WebSocket and h2c backends. |
| GRPCRoute | Method matching, header modifiers, named rules; h2c on plain ports. |
| TLSRoute | By SNI: passthrough, or terminated by the proxy and forwarded as plain TCP (or re-encrypted with a BackendTLSPolicy). |
| TCPRoute, UDPRoute | Weighted backends; the oldest route on a listener carries its traffic. UDP sessions per client address, ended after 60 s idle. |
| BackendTLSPolicy | CA bundles or system roots, hostname or subjectAltName checks, conflicts, status. |
| Proxy | Prometheus metrics ([the list](docs/metrics.md)), JSON access log, an `X-Request-Id` on every request (in the access log as `request_id`), in-flight limit sized from the container's memory, and limits on client connections: how many, how long without a request, how slow, how large a header ([what is in place](SECURITY.md#what-is-in-place)). |
| Availability | 2 proxies per Gateway by default, rolled out surge-first, spread over nodes and zones, with a PodDisruptionBudget; a stopping proxy drains instead of refusing connections. Controller replicas with leader election, all serving xDS. |
| Per-Gateway settings | `GatewayParameters` (`gateway.krust.io`): proxy replicas, resources, placement, Service type and path normalization; see [Configuration](#per-gateway-gatewayparameters). |
| WAF (experimental) | OWASP Core Rule Set in the proxy, chosen per Gateway, listener, route or route rule by a `WAFPolicy`; see [WAF](#waf-experimental). |
| Not yet | ExternalAuth (rules using it answer 500), session persistence, GatewayListenerFilters, address routability, ClusterTrustBundle. |

Per-feature detail and where each piece lives: [docs/conformance.md](docs/conformance.md).

## Layout

| Path | Language | What |
| --- | --- | --- |
| `api/gw/v1alpha1` | protobuf | Resources sent over xDS. The only contract between the two sides. |
| `docs/conformance.md` | | Every Gateway API conformance feature and where it is implemented. |
| `docs/benchmark.md` | | Data plane benchmark: method, results, and what was tuned. |
| `docs/metrics.md` | | Every Prometheus metric of the proxy, with its labels. |
| `controller/internal/compile` | Go | Gateway API → resources. Deterministic, no API server calls. |
| `controller/internal/xds` | Go | Delta xDS server on go-control-plane, one `LinearCache` per Gateway and type. |
| `controller/internal/xdsauth` | Go | xDS security: CA and server certificate, ServiceAccount token check bound to the node ID. |
| `controller/internal/controller` | Go | Watches the cluster, provisions proxies, writes status. |
| `controller/api/v1alpha1` | Go | The `gateway.krust.io` API (GatewayParameters, WAFPolicy); its CRDs are generated into the chart. |
| `controller/cmd/gw-controller` | Go | Controller binary. |
| `controller/gen` | Go | Generated from `api/`. Committed; `make check-gen` keeps it in sync. |
| `proxy/crates/gw-model` | Rust | Types generated from `api/` at build time (protox, no protoc needed). |
| `proxy/crates/gw-match` | Rust | Route lookup. No Pingora, no I/O. |
| `proxy/crates/gw-route` | Rust | What to do with a matched request: respond, or forward where and with which edits. No Pingora, no I/O. |
| `proxy/crates/gw-xds-client` | Rust | Delta xDS client. |
| `proxy/crates/gw-proxy` | Rust | Proxy binary on Pingora. |
| `tools` | Go | Pins `buf` and `controller-gen`, kept apart so their dependencies never move the controller's. |
| `test/local` | | Controller, proxy and an echo backend on one machine, checked with curl. |
| `test/conformance` | Go | Upstream conformance suite as a Job in kind. Own module. |
| `test/bench` | | Data plane benchmark on kind, also runnable against Envoy Gateway. |
| `charts/krust-gateway` | Helm | The controller chart and the `gateway.krust.io` CRDs; releases also render it to `install.yaml`. |
| `build`, `deploy/kind` | | Dockerfiles; a smoke-test Gateway. |
| `site` | HTML | The homepage, [gateway.krust.io](https://gateway.krust.io). |
| `.github/workflows` | | CI (conformance on main), and the release: images, chart, `install.yaml` and the conformance report. |

## Build

Needs Go (the version in `controller/go.mod`; `GOTOOLCHAIN=auto` fetches it),
Rust 1.88+, and clang + cmake for BoringSSL.

```sh
make gen        # regenerate controller/gen from api/, and the CRDs from controller/api
make lint       # buf lint, go vet, clippy -D warnings
make test
make build
make e2e-local  # controller -static + proxy + echo backend, checked with curl
make images     # images for this machine's platform (PLATFORM=linux/amd64 for x86 nodes)
test/conformance/run.sh   # Gateway API conformance on a local kind cluster
```

## Configuration

Controller flags (`gw-controller -h` lists them all; the chart sets them from its values):

| Flag | Default | What |
| --- | --- | --- |
| `-controller-name` | `github.com/vanchonlee/krust-gateway` | `spec.controllerName` of the GatewayClasses it owns. |
| `-proxy-image` | the proxy image of the same release | Image of the proxy Deployments. |
| `-proxy-image-pull-secrets` | none | imagePullSecrets of proxy pods. |
| `-xds-address` | `https://krust-gateway-controller.krust-gateway-system:18000` | How proxies reach the controller. |
| `-gateway-namespaces`, `-backend-namespaces` | all | Limit what is watched, so RBAC can be Roles. |
| `-proxy-replicas` | 2 | Proxy pods per Gateway. |
| `-check-reachable` | true | Report a new Gateway Programmed only once the controller can connect to its proxy Service's cluster IP, so clients that use the address at once are not dropped while kube-proxy catches up; given up 30 s after the proxy is available. |
| `-leader-elect`, `-leader-election-id` | true, `krust-gateway-controller` | With several controller replicas, the holder of this Lease writes proxies and status; all serve xDS. |
| `-proxy-cpu`, `-proxy-memory`, `-proxy-node-selector` | none | Proxy pod resources and placement. |
| `-xds-insecure` | false | Plaintext xDS without token checks; see below. |

Each Gateway's proxies keep serving through rollouts, node drains and the
loss of a pod: a rollout starts a new pod before stopping an old one, a
PodDisruptionBudget lets one go at a time, pods are spread over nodes and
zones where possible, and a stopping proxy keeps accepting for 5 s after
SIGTERM while it leaves the endpoints, then gives requests in flight 15 s.

### Per Gateway: GatewayParameters

The flags above apply to every Gateway. A `GatewayParameters`
(`gateway.krust.io/v1alpha1`, CRD in the chart) changes them for the
Gateways of a GatewayClass (`spec.parametersRef`, with its namespace) or for
one Gateway (`spec.infrastructure.parametersRef`, same namespace). A
Gateway's parameters override its class's field by field.

```yaml
apiVersion: gateway.krust.io/v1alpha1
kind: GatewayParameters
metadata: {name: public-edge, namespace: web}
spec:
  replicas: 3
  resources:
    requests: {cpu: 500m, memory: 256Mi}
    limits: {memory: 1Gi}
  nodeSelector: {pool: edge}
  tolerations: [{key: edge, operator: Exists}]
  priorityClassName: system-cluster-critical
  service:
    type: LoadBalancer            # ClusterIP (default), NodePort, LoadBalancer
    externalTrafficPolicy: Local  # keeps client addresses
    annotations: {service.beta.kubernetes.io/aws-load-balancer-type: nlb}
  path:
    escapedSlashesAction: UnescapeAndRedirect  # the default; see below
    disableMergeSlashes: false
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: public, namespace: web}
spec:
  gatewayClassName: krust
  infrastructure:
    parametersRef: {group: gateway.krust.io, kind: GatewayParameters, name: public-edge}
  listeners: [{name: http, port: 80, protocol: HTTP}]
```

A reference to anything else, or to a GatewayParameters that does not
exist, sets Accepted False (InvalidParameters) on the Gateway, or on the
GatewayClass, whose Gateways are then not handled. A Gateway with invalid
parameters keeps being served with its proxies' last settings, so a typo
does not take its traffic down. Helm installs the CRD with the chart but
does not upgrade it: apply `charts/krust-gateway/crds` after an upgrade.

`path` is how the proxies normalize a request's path before routing it,
with Envoy Gateway's names and defaults. `.` and `..` segments are always
resolved and escaped unreserved characters (`%61`) decoded; repeated
slashes are merged unless `disableMergeSlashes` is true. A path with an
escaped slash or backslash (`%2F`, `%5C`) is answered 307 with the
normalized path (`UnescapeAndRedirect`), so that a route for `/public`
cannot hand `/public/..%2Fadmin` to a backend that reads it as `/admin`;
gRPC requests are answered 400 instead. `RejectRequest` answers 400 to
all, `UnescapeAndForward` routes the decoded path, and `KeepUnchanged`
leaves the escapes alone, for backends that need `%2F` kept as data, at
the cost of that protection.

### WAF (experimental)

`spec.waf: {ruleSet: CoreRuleSet}` in a Gateway's GatewayParameters lets `WAFPolicy` objects apply
to it. A WAFPolicy targets the Gateway, a listener (`sectionName`), an
HTTPRoute or GRPCRoute, or a named rule, in its own namespace; for each
route rule the most specific policy applies whole, and of two for the same
target the older one:

```yaml
apiVersion: gateway.krust.io/v1alpha1
kind: WAFPolicy
metadata: {namespace: shop, name: api}
spec:
  targetRefs:
  - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: shop, sectionName: api}
  mode: Enforce          # or DetectionOnly, Disabled
  paranoiaLevel: 1
  scope: All             # or RCE: only the rules against remote code execution
  technologies: [SQL, Java, Unix]   # leave out the rules for the others
  exclusions:
  - {tags: [attack-sqli], target: "ARGS:q"}
```

The request line, headers and a body of at most 64 KiB, chunked or not,
are inspected. In Enforce a longer body is answered 413; `bodyLimitAction:
Pass` forwards one that says its length uninspected instead. Design,
measurements and what other WAFs do: [docs/design/waf.md](docs/design/waf.md).

The proxy is configured by the controller through `GW_*` environment
variables, documented at the top of `proxy/crates/gw-proxy/src/main.rs`.

## xDS security

xDS carries listener private keys, so in a cluster it is authenticated both
ways (`controller/internal/xdsauth`):

- **TLS.** On first start the controller creates a CA in the Secret
  `gw-xds-ca` of its own namespace (`-xds-ca-secret`, `-namespace` or
  `$POD_NAMESPACE`); replicas share it. It issues itself a server certificate
  for the host of `-xds-address` (renewed in memory), and hands proxies the CA
  certificate (`GW_XDS_CA`), the only one they trust for xDS.
- **Proxy identity.** Each Gateway's proxies run as their own ServiceAccount
  (`krust-<gateway>`, no API token mounted) and present a projected token
  for the audience `gw-xds` (`-xds-audience`), re-read on every connection.
  The controller checks it with TokenReview, and every request on the stream
  may only name that Gateway's node ID; anything else is refused before the
  xDS server reads it.

The controller needs RBAC to create TokenReviews, ServiceAccounts in Gateway
namespaces, and the CA Secret in its own namespace; the chart has it.
`-xds-insecure` turns all of this off (plaintext, no token check, an
`http://` address), as does `-static` mode, which has no cluster to check
tokens against and is meant for one machine (`make e2e-local`).

## Contributing

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).
Report security problems privately as described in [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE).
