# Gateway API conformance

Target: Gateway API **v1.7.0**, Gateway conformance profiles (`GATEWAY-HTTP`,
`GATEWAY-GRPC`, `GATEWAY-TLS`, `GATEWAY-TCP`, `GATEWAY-UDP`), standard and experimental channels. Mesh
features are out of scope: this is a north-south gateway.

Each feature lands in up to three places:

- **Controller**: resolved in Go and never sent to the proxy (ReferenceGrant,
  ListenerSet merging, hostname intersection, addresses, status).
- **Contract**: a field in `api/gw/v1alpha1/resources.proto`.
- **Proxy**: request-time behaviour in Rust.

A feature counts as done only when its upstream conformance tests pass.

Legend: ✅ written and tested · partial · ⬜ not started · — not needed

## Conformance run

`test/conformance/run.sh` runs the official v1.7.0 suite on a local kind
cluster, profiles `GATEWAY-HTTP`, `GATEWAY-GRPC`, `GATEWAY-TLS`, `GATEWAY-TCP`
and `GATEWAY-UDP`, with the
extended features listed in the script. Latest run (2026-12-04): **147
tests pass, 0 fail, 23 skipped**.

Passing: every core test of the five profiles, including HTTPS listeners
(TLS terminated by the proxy, certificate chosen by SNI), TLS passthrough
and terminate by SNI, mixed modes on one port, TCPRoute and UDPRoute
(attachment, weights, ReferenceGrant, invalid backends), invalid
certificateRefs, listener isolation, hostname intersection, ReferenceGrant
and status; and the claimed extended features, among them ListenerSet,
frontend client certificate validation (with insecure fallback), request
mirrors (multiple, by percentage), CORS, WebSocket and h2c backends, request
and backend timeouts, retries, GRPCRoute named rules and header modifiers,
BackendTLSPolicy, a client certificate for backends, static and empty
addresses, infrastructure labels and annotations (and refused
parametersRefs), and 421 for misdirected requests on HTTPS listeners.

The run writes the suite's report to `.kind/conformance-report.yaml`:
every profile's core and extended results are `success`, none skipped. CI
runs the suite on every push to main (artifact `conformance`), and the
release workflow runs it against the published images and attaches the
report to the GitHub Release as `standard-<tag>-default-report.yaml`, the
name upstream `conformance/reports` expects. `CONTROLLER_IMAGE` and
`PROXY_IMAGE` make `run.sh` use given images instead of building them.

Skipped: only Mesh (23 tests, not a goal). The suite gets
`-usable-address` and `-unusable-address` for GatewayStaticAddresses (see
`test/conformance/job.yaml`).

## Gateway

| Feature | Controller | Contract | Proxy | Notes |
| --- | --- | --- | --- | --- |
| Gateway | ✅ | ✅ `Listener`, `Cert` | ✅ | Listener merge, conflicts (conflicted listeners are not accepted), allowedRoutes, attachedRoutes (also on listeners with unresolved refs), certificateRefs checked (Secret exists, PEM parses, key matches), status. HTTPS terminated by the proxy, certificate chosen by SNI. Proxy Deployment and Service per Gateway. |
| GatewayPort8080 | ✅ | ✅ `Listener.port` | ✅ | One Pingora service per served port. |
| GatewayHTTPListenerIsolation | ✅ | ✅ table rule | — | Each table takes rules only from the most specific listener covering it; a listener with no routes still gets an empty table. |
| GatewayRouteHostnameIntersectionPrecedence | ✅ | ✅ `HttpRouteTable.hostname` | ✅ lookup | Tables carry the intersected hostname; precedence ranks the hostname as written on the route. |
| GatewayStaticAddresses | ✅ | — | — | An IPAddress with a value becomes one of the proxy Service's externalIPs, and is the Gateway's status address once its proxies are ready. Another address type, or a value that is not an IP, is UnsupportedAddress (not Accepted); an IP another Service holds (cluster IP, external IP, load balancer address) is AddressNotUsable (not Programmed) and left out. |
| GatewayAddressEmpty | ✅ | — | — | An IPAddress without a value asks for any address: the Service's cluster IP. |
| GatewayAddressRoutability, …Cluster | ⬜ | — | — | |
| GatewayInfrastructure | ✅ | — | — | `spec.infrastructure` labels and annotations on the proxy ServiceAccount, Deployment, pods and Service; the controller's own labels win, selectors keep only them. `parametersRef` to a `GatewayParameters` (gateway.krust.io) sets the proxies' replicas, resources, placement, Service and path normalization, on a GatewayClass or a Gateway; any other kind, or one that does not exist, is InvalidParameters (the Gateway keeps being served with its proxies' last settings). |
| GatewayHTTPSListenerDetectMisdirectedRequests | ✅ | ✅ `Listener.hostnames` | ✅ | On a port with HTTPS listeners both the TLS SNI and the request's Host select a listener: exact hostname, else the longest matching wildcard, else the one without a hostname. If they select different listeners the proxy answers 421, so a coalesced HTTP/2 connection or a Host unlike the SNI never gets another listener's routes. |
| ListenerSet | ✅ | — | — | Merged into `Listener`s by the controller when the Gateway's allowedListeners selects it. Precedence: the Gateway's listeners, then ListenerSets oldest first, then by namespace/name; a listener that conflicts with one of higher precedence is left out alone (Accepted and Programmed False with the conflict reason). Routes attach through a ListenerSet parentRef only to its listeners (sectionName, port), a Gateway parentRef only to the Gateway's; allowedRoutes `Same` and certificateRef ReferenceGrants are those of the ListenerSet's namespace and kind. ListenerSet status and the Gateway's attachedListenerSets. |
| GatewayListenerFilters | ⬜ | ✅ `HttpRouteTable.listener_filters` | ⬜ | |
| GatewayFrontendClientCertificateValidation | ✅ | ✅ `Listener.client_validation` | ✅ | `spec.tls.frontend`, per port or default, on HTTPS listeners (the Gateway's and its ListenerSets'). CA bundles from core ConfigMaps (`ca.crt`), another namespace with a ReferenceGrant; invalid references set ResolvedRefs False (InvalidCACertificateRef, InvalidCACertificateKind, RefNotPermitted), and with none valid the listener is not accepted (NoValidCACertificate). The proxy asks for and verifies the client certificate in the handshake. |
| …InsecureFallback | ✅ | ✅ `ClientValidationMode` | ✅ | A certificate is asked for but the handshake succeeds without a valid one; the Gateway gets InsecureFrontendValidationMode True. |
| ClusterTrustBundle | ⬜ | — | — | Controller reads it into `ca_bundle_pem`. |
| ReferenceGrant | ✅ | — | — | Gateway and ListenerSet listener certificateRefs and HTTPRoute backendRefs, mirror and ExternalAuth refs. |

## HTTPRoute

| Feature | Controller | Contract | Proxy | Notes |
| --- | --- | --- | --- | --- |
| HTTPRoute (core matching, weights, header filter, redirect) | ✅ | ✅ | ✅ | Proxy: matching, weighted backends, round-robin endpoints (ready, else serving+terminating), 404/500/503, header filters, redirect. HTTP and HTTPS listeners. |
| HTTPRouteDestinationPortMatching | ✅ | ✅ `HttpRouteTable.port` | ✅ lookup | |
| HTTPRouteParentRefPort | ✅ | — | — | Attachment only. |
| HTTPRouteQueryParamMatching | ✅ | ✅ | ✅ | |
| HTTPRouteMethodMatching | ✅ | ✅ | ✅ | |
| HTTPRouteResponseHeaderModification | ✅ | ✅ | ✅ | |
| HTTPRouteBackendRequestHeaderModification | ✅ | ✅ `WeightedBackend.filters` | ✅ | |
| HTTPRouteBackendURLRewrite | ✅ | ✅ `WeightedBackend.filters` | ✅ | |
| HTTPRouteHostRewrite, HTTPRoutePathRewrite | ✅ | ✅ `UrlRewrite` | ✅ | |
| HTTPRoutePortRedirect, SchemeRedirect, PathRedirect | ✅ | ✅ `RequestRedirect` | ✅ | |
| HTTPRoute303/307/308RedirectStatusCode | ✅ | ✅ `status_code` | ✅ | |
| HTTPRouteRequestMirror, MultipleMirrors, PercentageMirror | ✅ | ✅ `RequestMirror` | ✅ | On rules and backendRefs, each sampled on its own. The copy has the edited method, URI, headers and body; it runs in its own task, never delays the client, and its response is discarded. A copy that falls behind the body, or exceeds the in-flight limit, is dropped. |
| HTTPRouteRequestTimeout, BackendTimeout | ✅ | ✅ `Timeouts` | ✅ | Request timeout covers every attempt; backendRequest bounds each one. A timeout answers 504. |
| HTTPRouteRetryCodes, RetryConnectionError | ✅ | ✅ `Retry` | ✅ | Retries on the listed codes and on connection errors; a timed-out attempt only when 504 is listed. Pingora retry buffer is 64 KB; larger bodies cannot be retried. |
| HTTPRouteBackendProtocolH2C | ✅ | ✅ `APP_PROTOCOL_H2C` | ✅ | Peer set to HTTP/2 prior knowledge. |
| HTTPRouteBackendProtocolWebSocket | ✅ | ✅ `APP_PROTOCOL_WEBSOCKET` | ✅ | Pingora passes HTTP/1.1 upgrades through: after the backend's 101 both directions are spliced until either side closes. |
| HTTPRouteNamedRouteRule | ✅ | ✅ `RouteRef.rule_name` | — | Status and metrics only. |
| HTTPRouteCORS | ✅ | ✅ `CorsPolicy` | ✅ | Rule filters (gw-route `cors`). Preflights are answered by the proxy (200; no CORS headers when the origin is not allowed); allowed origins, and wildcard methods and headers, are echoed rather than answered with `*`, which is valid with or without credentials. Actual requests from an allowed origin get the headers on the response. |
| ExternalAuth filter (no conformance test in v1.7.0) | ✅ | ✅ `ExternalAuth` | ⬜ | gRPC uses Envoy's ext_authz API. Until written, rules with it answer 500 (fail closed). |
| Session persistence (no conformance test in v1.7.0) | ✅ | ✅ `SessionPersistence` | ⬜ | |

## GRPCRoute

| Feature | Controller | Contract | Proxy | Notes |
| --- | --- | --- | --- | --- |
| GRPCRoute | ✅ | ✅ shares `HttpRouteTable` | ✅ | Method match compiles to a path match on `/<service>/<method>`. HTTP rules come before gRPC rules on the same hostname. Backends are spoken to with HTTP/2 prior knowledge; plain listener ports accept h2c. |
| GRPCRouteNamedRouteRule | ✅ | ✅ `RouteRef.rule_name` | — | |
| GRPCRouteRequestHeaderModifier | ✅ | ✅ | ✅ | Same filter as HTTPRoute. |

## TLS, TCP and UDP

| Feature | Controller | Contract | Proxy | Notes |
| --- | --- | --- | --- | --- |
| TLSRoute (passthrough) | ✅ | ✅ `TlsRouteTable` | ✅ | One table per port and SNI hostname, chosen like HTTP tables; the most specific route hostname wins, then the oldest route. The proxy reads the ClientHello SNI, then splices bytes to a backend endpoint; no table or no resolved backend closes the connection. |
| TLSRouteModeTerminate | ✅ | ✅ `TLS_MODE_TERMINATE`, `Listener.cert_names` | ✅ | Listener certificates checked as for HTTPS. The proxy replays the ClientHello into a handshake with the certificate chosen by SNI, then forwards plain TCP; a backend with a BackendTLSPolicy is reached over TLS (BackendTLSPolicyTLSRouteTerminate). |
| TLSRouteModeMixed | ✅ | ✅ mode per table | ✅ | Terminate and Passthrough listeners share a port; each table takes the mode of the listener owning its hostname. |
| TCPRoute | ✅ | ✅ `L4RouteTable` | ✅ | One table per listener; every attached route is Accepted and counted, only the oldest carries traffic. Weighted backends, then round-robin endpoints, per connection (Pingora `ServerApp`); a BackendTLSPolicy makes the backend connection TLS. |
| UDPRoute | ✅ | ✅ `L4RouteTable` | ✅ | Pingora has no UDP: plain tokio in the same binary. A session per client address picks a backend and endpoint with its first datagram and ends after 60 s idle. Proxy Services and container ports use protocol UDP. |

## BackendTLSPolicy

| Feature | Controller | Contract | Proxy | Notes |
| --- | --- | --- | --- | --- |
| BackendTLSPolicy | ✅ | ✅ `BackendTls` | ✅ | Service or Service port targets; the oldest policy wins a target, the others are Conflicted; a port policy beats a whole-Service one. CA from ConfigMaps (`ca.crt`) or `wellKnownCACertificates: System`; SNI and certificate name = `hostname`. Any invalid CA reference: ResolvedRefs False, and requests to that backend answer 500 without reaching it. Policy status per Gateway ancestor, other controllers' ancestors kept. |
| BackendTLSPolicySANValidation | ✅ | ✅ `subject_alt_names` | ✅ | Hostname and URI SANs; when set they replace the hostname check, a certificate wildcard covers one label. Checked when the handshake completes; a mismatch answers 502. |
| GatewayBackendClientCertificate | ✅ | ✅ `BackendTls.client_cert_name` | ✅ | `spec.tls.backend.clientCertificateRef`: a kubernetes.io/tls Secret, another namespace with a ReferenceGrant. The proxy presents it on every TLS connection to a backend. A missing, wrong-kind or unparseable Secret is ResolvedRefs False InvalidClientCertificateRef, a refused cross-namespace one RefNotPermitted; the Gateway stays Accepted and backends are reached without a client certificate. |
