# Features

| Area | State |
| --- | --- |
| Gateway | HTTP, HTTPS (TLS terminated by the proxy, certificate chosen by SNI), TLS (passthrough and terminate, mixed on one port), TCP and UDP listeners; client certificate validation (frontend mTLS) and a client certificate for backends; static addresses, infrastructure labels and annotations, 421 for misdirected HTTPS requests; listener isolation, hostname intersection, allowedRoutes, ReferenceGrant, status. |
| ListenerSet | Listeners merged into their Gateway under allowedListeners, conflicts resolved by precedence, routes attached by ListenerSet parentRef, status. |
| HTTPRoute | Path, header, query, method and port matching; weights; header modifiers; redirects; URL rewrites; request mirrors (also by percentage); request and backend timeouts; retries on status codes and connection errors; CORS; WebSocket and h2c backends. |
| GRPCRoute | Method matching, header modifiers, named rules; h2c on plain ports. |
| TLSRoute | By SNI: passthrough, or terminated by the proxy and forwarded as plain TCP (or re-encrypted with a BackendTLSPolicy). |
| TCPRoute, UDPRoute | Weighted backends; the oldest route on a listener carries its traffic. UDP sessions per client address, ended after 60 s idle. |
| BackendTLSPolicy | CA bundles or system roots, hostname or subjectAltName checks, conflicts, status. |
| Proxy | Prometheus metrics ([the list](metrics.md)), JSON access log, an `X-Request-Id` on every request (in the access log as `request_id`), in-flight limit sized from the container's memory, and limits on client connections: how many, how long without a request, how slow, how large a header ([what is in place](../SECURITY.md#what-is-in-place)). |
| Availability | 2 proxies per Gateway by default, rolled out surge-first, spread over nodes and zones, with a PodDisruptionBudget; a stopping proxy drains instead of refusing connections. Controller replicas with leader election, all serving xDS. |
| Per-Gateway settings | `GatewayParameters` (`gateway.krust.io`): proxy replicas, resources, placement, Service type and path normalization; see [Configuration](configuration.md#per-gateway-gatewayparameters). |
| WAF (experimental) | OWASP Core Rule Set in the proxy, chosen per Gateway, listener, route or route rule by a `WAFPolicy`; see [WAF](configuration.md#waf-experimental). |
| Not yet | ExternalAuth (rules using it answer 500), session persistence, GatewayListenerFilters, address routability, ClusterTrustBundle. |

Per-feature detail and where each piece lives: [conformance.md](conformance.md).
