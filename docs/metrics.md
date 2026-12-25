# Metrics

Both parts of Krust Gateway serve Prometheus metrics in the text format.

| Part | Where | What |
| --- | --- | --- |
| Proxy | `/metrics` on port 9091 of every proxy pod (`GW_METRICS_PORT`) | The traffic: everything on this page. |
| Controller | `/metrics` on port 8080 (`-metrics-listen`, chart value `metrics.port`), also a port of the controller's Service | What controller-runtime provides: reconciles, errors and work queues per controller. |

Proxy pods carry the `prometheus.io/scrape`, `prometheus.io/port` and
`prometheus.io/path` annotations, so a Prometheus that discovers pods by
annotation scrapes them without more configuration. A Gateway listener on
port 9091 takes the port from the metrics; the proxy logs a warning then.

## Labels

| Label | Value |
| --- | --- |
| `port` | The listener port. |
| `route` | `namespace/name` of the HTTPRoute or GRPCRoute the request matched; empty when the proxy answered before routing (no match, a redirect, a refused request). A request the WAF denied has its route. |
| `backend` | The backend as the controller names it, `namespace/service:port`; empty when the request was not forwarded. |
| `code` | The status code sent to the client; `0` when the client went away before a response. |
| `protocol` | What the client spoke: `HTTP/1.1` or `HTTP/2`. |

A series appears the first time its labels are seen and stays until the pod
restarts, also when its route is deleted. All label values come from the
configuration (WAF rule IDs from the rule set) or are from a fixed set;
none is taken from a request.

## HTTP and gRPC requests

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `gw_http_requests_total` | counter | `port`, `route`, `backend`, `code` | Requests answered. |
| `gw_http_request_duration_seconds` | histogram | `port`, `route` | Time from the request header to the end of the response. |
| `gw_http_response_body_bytes_total` | counter | `port`, `route` | Response body bytes sent to clients. |
| `gw_http_requests_by_protocol_total` | counter | `port`, `protocol` | Requests by the protocol the client spoke. |
| `gw_http_retries_total` | counter | `port`, `route` | Attempts after a request's first, made under the route's retry policy. |
| `gw_mirror_requests_total` | counter | `backend`, `result` | Request copies for mirror backends: `sent` (the response was read), `error`, or not sent because the proxy was `overloaded` or the backend had `no_endpoint`. |

A gRPC call is an HTTP/2 request: it is counted here with the HTTP status
code, which is 200 for most failed calls too. The gRPC status is not
recorded.

## Client connections

For HTTP and HTTPS ports. A connection counts from the moment it is
accepted, on an HTTPS port before its TLS handshake.

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `gw_http_connections_total` | counter | `port` | Connections accepted. |
| `gw_http_connections_open` | gauge | `port` | Connections open now. |
| `gw_http_connections_closed_total` | counter | `port`, `reason` | Connections the proxy closed, and why: `no_request` (no request header in time after connecting, the TLS handshake included), `idle` (HTTP/1.1, no request in progress for too long), `header` (a request header that grew past the limit without an end), `stalled` (a request still took bytes from the client, an HTTP/2 request body or a WebSocket, and nothing moved for too long), `evicted` (to make room for a new connection at the connection limit) or `handshake` (the TLS handshake failed: scanners, clients that do not trust the certificate, clients that left). |
| `gw_http_connection_requests` | histogram | `port`, `protocol` | Requests served on a connection; for HTTP/2, its streams. `protocol` is `none` for a connection that closed without a request. |
| `gw_http2_connection_peak_streams` | histogram | `port` | The most streams an HTTP/2 connection had open at once. |

The two histograms record a connection when it closes, so one that stays
open for hours shows up only at the end. Their buckets go from 1 to 100,000.
A request counts on its connection when its header has been read, whatever
the answer is.

## Backend connections

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `gw_upstream_connections_total` | counter | `backend`, `reused` | Connections taken for an attempt: opened for it (`reused="false"`) or taken from the pool (`"true"`). With an HTTP/2 backend, a stream on a connection already open counts as reused. |
| `gw_upstream_connect_failures_total` | counter | `backend` | Attempts that failed before a connection was ready: refused, timed out, TLS handshake failed, or the certificate did not pass the BackendTLSPolicy. Such an attempt is not in `gw_upstream_connections_total`. |

## TLS, TCP and UDP listeners

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `gw_stream_connections_total` | counter | `port`, `mode`, `outcome` | Connections to TLS and TCP ports, and UDP sessions, counted when they end. |

`mode` is `passthrough` or `terminate` on a TLS port (`tls` when the
connection ended before its SNI was known), `tcp` or `udp`. `outcome` is
`closed` for a connection that was served, or why it was not: `bad_hello`,
`handshake_failed`, `no_route`, `unreachable` (no endpoint of the backend
could be reached), `backend_tls`, `io_error` or `overloaded`.

## Load and limits

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `gw_in_flight` | gauge | | HTTP requests, TLS and TCP connections and UDP sessions in progress. |
| `gw_in_flight_limit` | gauge | | The limit on them; 0 means none. The default follows the container's memory limit, less the memory set aside for compiled WAF profiles, so it changes when they do. |
| `gw_overload_rejected_total` | counter | `port`, `kind` | Refused at a limit: HTTP requests (answered 503), connections (closed) and UDP sessions (dropped) at the in-flight limit, with `kind` `http`, `tls`, `tcp` or `udp`; and with `kind` `connection`, connections to HTTP and HTTPS ports at the connection limit when every open one was busy. |
| `gw_access_log_dropped_total` | counter | | Access log lines dropped because stdout was not read fast enough. |

## Configuration

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `gw_config_updates_total` | counter | `result` | Updates from the controller: `applied`, or `refused` (the proxy keeps the configuration it has). |
| `gw_config_last_applied_timestamp_seconds` | gauge | | When the last update was applied. |

## Web application firewall

For route rules with a WAFPolicy that is not `Disabled`
([docs/design/waf.md](design/waf.md)).

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `gw_waf_requests_total` | counter | `port`, `route`, `result` | Requests inspected: `allowed`, `denied`, `too_large` (Enforce: a body over 64 KiB, answered 413), `detected` (DetectionOnly: the rules would have denied it, and it was forwarded), `unavailable` (the profile could not be compiled, or the proxy is built without the WAF: answered 503) or `error` (the rules engine failed on the request: answered 500, forwarded in DetectionOnly). |
| `gw_waf_rule_matches_total` | counter | `rule`, `result` | Requests each rule matched, by the request's result. With the Core Rule Set a denied request matches the rules that scored it and 949110, the one that compared the score with the threshold. Rules can match an allowed request too, below the threshold. |
| `gw_waf_bodies_not_inspected_total` | counter | `port`, `route`, `reason` | Request bodies forwarded without the rules reading them: `too_large` (says it is over 64 KiB, with `bodyLimitAction: Pass`, in DetectionOnly, or gRPC) or `unknown_length` (no `Content-Length`, as a chunked HTTP/1.1 body, in DetectionOnly or gRPC). Headers and the query string were still inspected. |
| `gw_waf_inspection_duration_seconds` | histogram | `port`, `route` | Time spent running the rules on a request, not counting the wait for its body. Buckets from 50 µs to 1 s. |
| `gw_waf_rule_set_created_timestamp_seconds` | gauge | `state`, `source`, `version` | The rules in force (`state="active"`) and being tried out (`trial`): when their bundle was signed; 0 for the image's (`source="image"`). No `active` series until a route needs rules. |
| `gw_waf_bundle_fetches_total` | counter | `result` | Looks for a new rule bundle: `updated`, `unchanged`, `refused` (the signature, the age or the rules; the log says which, and the rules in force stay) or `error` (not fetched). |
| `gw_waf_trial_requests_total` | counter | `result` | Requests that rules being tried out were run on, by their verdict against that of the rules in force: `same`, `newly_denied`, `no_longer_denied` or `error`. A sample when there is much traffic. |

The access log line of such a request has `"waf"`, the result, and
`"waf_rules"`, the IDs of the rules that matched:

```json
{"path":"/search","status":403,"route":"web/app","waf":"denied","waf_rules":["942100","949110"]}
```

(other fields left out). The rule label has no route, so that series stay
few; the access log has both.

## Queries to start from

```promql
# Requests per second and the share answered 5xx, per route
sum by (route) (rate(gw_http_requests_total[5m]))
sum by (route) (rate(gw_http_requests_total{code=~"5.."}[5m]))
  / sum by (route) (rate(gw_http_requests_total[5m]))

# 99th percentile of the request time, per route
histogram_quantile(0.99, sum by (route, le) (rate(gw_http_request_duration_seconds_bucket[5m])))

# Share of attempts that had to open a backend connection
sum by (backend) (rate(gw_upstream_connections_total{reused="false"}[5m]))
  / sum by (backend) (rate(gw_upstream_connections_total[5m]))

# Requests per client connection, for connections closed in the last hour
sum by (port, protocol) (increase(gw_http_connection_requests_sum[1h]))
  / sum by (port, protocol) (increase(gw_http_connection_requests_count[1h]))

# Share of WAF-inspected requests denied, and would-be denials in DetectionOnly, per route
sum by (route, result) (rate(gw_waf_requests_total{result=~"denied|detected"}[5m]))
  / sum by (route) (rate(gw_waf_requests_total[5m]))

# Rules behind denials, most first: candidates for an exclusion if they are false positives
topk(10, sum by (rule) (increase(gw_waf_rule_matches_total{result=~"denied|detected",rule!="949110"}[1h])))

# Bodies the WAF did not read
sum by (route, reason) (rate(gw_waf_bodies_not_inspected_total[5m]))

# Share of requests that rules being tried out would newly deny
sum(rate(gw_waf_trial_requests_total{result="newly_denied"}[10m]))
  / sum(rate(gw_waf_trial_requests_total[10m]))

# Rule bundles are not getting through
sum by (result) (increase(gw_waf_bundle_fetches_total{result=~"refused|error"}[30m])) > 0

# How close the proxy is to refusing requests
gw_in_flight / (gw_in_flight_limit > 0)

# A proxy that no longer takes configuration
time() - gw_config_last_applied_timestamp_seconds
```

The last one grows on a quiet cluster too: the controller sends an update
only when something changes. Alert on `gw_config_updates_total{result="refused"}`
instead, and use the age to see which proxies have the newest change.
