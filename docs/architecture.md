# Architecture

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
| `controller/cmd/gw-waf-bundle` | Go | Makes and signs WAF rule bundles ([design](design/waf-bundles.md)). |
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
