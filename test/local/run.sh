#!/usr/bin/env bash
# Runs the controller (static mode), the proxy and an echo backend locally,
# then checks a few requests end to end. Needs `make build` first. PROXY:
# the proxy to run (default proxy/target/debug/gw-proxy).
set -euo pipefail
cd "$(dirname "$0")/../.."

pids=()
tmp=$(mktemp -d)
cleanup() { kill -9 "${pids[@]}" 2>/dev/null || true; rm -rf "$tmp"; }
trap cleanup EXIT

# A self-signed certificate for the HTTPS and TLS listeners.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj /CN=api.example.com -addext subjectAltName=DNS:api.example.com,DNS:plain.example.com,DNS:reencrypt.example.com \
  -keyout "$tmp/key.pem" -out "$tmp/cert.pem" 2>/dev/null
{
  printf 'apiVersion: v1\nkind: Secret\nmetadata: {namespace: web, name: api-cert}\ntype: kubernetes.io/tls\nstringData:\n'
  printf '  tls.crt: |\n'; sed 's/^/    /' "$tmp/cert.pem"
  printf '  tls.key: |\n'; sed 's/^/    /' "$tmp/key.pem"
  # The same certificate is the backend's (openssl s_server) and its CA.
  printf -- '---\napiVersion: v1\nkind: ConfigMap\nmetadata: {namespace: web, name: backend-ca}\ndata:\n'
  printf '  ca.crt: |\n'; sed 's/^/    /' "$tmp/cert.pem"
} > "$tmp/secret.yaml"

python3 test/local/echo.py 9001 & pids+=($!)
openssl s_server -quiet -www -accept 9443 -cert "$tmp/cert.pem" -key "$tmp/key.pem" >/dev/null 2>&1 & pids+=($!)
bin/gw-controller -xds-listen 127.0.0.1:18000 -static "test/local/edge.yaml,$tmp/secret.yaml" 2>/tmp/gw-controller.log & pids+=($!)
GW_NODE_ID=web/edge GW_XDS_ADDRESS=http://127.0.0.1:18000 GW_LISTEN_PORTS=8080,8443/https,8444/tls,8445/https,8446/tcp,8447/udp RUST_LOG=info \
  GW_DRAIN_SECONDS=2 GW_GRACE_SECONDS=1 GW_H2_IDLE_SECONDS=2 \
  GW_HEADER_SECONDS=3 GW_HEADER_BYTES=16384 GW_IDLE_SECONDS=4 GW_SEND_SECONDS=3 GW_STREAM_IDLE_SECONDS=4 GW_MAX_CONNECTIONS=40 "${PROXY:-proxy/target/debug/gw-proxy}" >"$tmp/access.log" 2>/tmp/gw-proxy.log & pids+=($!)
proxy_pid=$!

# Ready once a request goes through to the echo backend.
for _ in $(seq 50); do
  [[ $(curl -s -o /dev/null -w '%{http_code}' -H 'host: api.example.com' localhost:8080/v1) == 200 ]] && break
  sleep 0.2
done
sleep 1

fail=0
check() { # description, expected, actual
  if [[ "$3" == *"$2"* ]]; then echo "ok    $1"; else echo "FAIL  $1: want '$2', got:"; echo "$3" | sed 's/^/      /'; fail=1; fi
}
check "rewrite prefix /v1 -> /internal" "GET /internal/users?id=7" \
  "$(curl -s -H 'host: api.example.com' 'localhost:8080/v1/users?id=7')"
check "request header set" "x-gateway: krust" \
  "$(curl -s -H 'host: api.example.com' localhost:8080/v1)"
check "request header removed" "absent" \
  "$(curl -s -H 'host: api.example.com' -H 'x-secret: 1' localhost:8080/v1 | grep -qi x-secret && echo present || echo absent)"
check "response header added" "x-served-by: edge" \
  "$(curl -s -D - -o /dev/null -H 'host: api.example.com' localhost:8080/v1)"
check "redirect 301 to https" "301 https://api.example.com/old/a?b=1" \
  "$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -H 'host: api.example.com' 'localhost:8080/old/a?b=1')"
check "wildcard falls through to unresolved backend: 500" "500" \
  "$(curl -s -o /dev/null -w '%{http_code}' -H 'host: other.example.com' localhost:8080/)"
check "exact host falls through to wildcard rules" "500" \
  "$(curl -s -o /dev/null -w '%{http_code}' -H 'host: api.example.com' localhost:8080/nothing-here)"
check "unknown host: 404" "404" \
  "$(curl -s -o /dev/null -w '%{http_code}' -H 'host: example.net' localhost:8080/)"
check "dot segments resolved before routing: /old/../v1 is /v1" "GET /internal/users?id=7" \
  "$(curl -s --path-as-is -H 'host: api.example.com' 'localhost:8080/old/../v1/users?id=7')"
check "encoded dot segments too" "GET /internal/users" \
  "$(curl -s --path-as-is -H 'host: api.example.com' 'localhost:8080/old/%2e%2E/v1/users')"
check "repeated slashes merged before routing" "GET /internal/users?id=7" \
  "$(curl -s --path-as-is -H 'host: api.example.com' 'localhost:8080//v1//users?id=7')"
check "escaped unreserved characters decoded before routing, other escapes kept" "GET /internal/a%20b" \
  "$(curl -s --path-as-is -H 'host: api.example.com' 'localhost:8080/%76%31/a%20b')"
check "an escaped slash: 307 to the normalized path, backend not reached" "307 location: /v1/users?id=7 absent" \
  "$(curl -s -D - --path-as-is -H 'host: api.example.com' 'localhost:8080/old/..%2Fv1/users?id=7' | tr -d '\r' | tr 'A-Z' 'a-z' \
     | awk '/^http\//{c=$2} /^location:/{l=$0} /x-served-by/{s=1} END{print c, l, (s ? "present" : "absent")}')"
check "an escaped backslash too" "307 location: /v1/users" \
  "$(curl -s -D - -o /dev/null --path-as-is -H 'host: api.example.com' 'localhost:8080/old/..%5cv1/users' | tr -d '\r' | tr 'A-Z' 'a-z' \
     | awk '/^http\//{c=$2} /^location:/{l=$0} END{print c, l}')"
check "a request target that is not a path: 400" "400" \
  "$(curl -s -o /dev/null -w '%{http_code}' --request-target 'x:/v1' -H 'host: api.example.com' localhost:8080/)"
check "an absolute URL reaches the backend as its path" "GET /slow?delay=0" \
  "$(curl -s --request-target 'http://api.example.com/slow?delay=0' -H 'host: api.example.com' localhost:8080/)"
# The status of the answer to an HTTP/1.1 request written out as it is.
raw() { exec 3<>/dev/tcp/127.0.0.1/8080; printf '%b' "$1" >&3; timeout 5 head -1 <&3 | awk '{printf "%s", $2}'; exec 3<&-; }
check "a Host with a port, capitals and a trailing dot is the same name" "GET /internal/users" \
  "$(curl -s -H 'host: API.Example.com.:8080' localhost:8080/v1/users)"
check "a Host that is not a name and a port: 400, whichever rules it would have reached" "400 400 400 400 400 400 400 400" \
  "$(for h in 'api.example.com/.example.com' 'api.example.com?.example.com' 'api.example.com#.example.com' '%61pi.example.com' \
       'api.example.com,x.example.com' 'api.example.com x.example.com' 'api.example.com:80:x.example.com' 'x.example.com:api.example.com'; do
       raw "GET /v1 HTTP/1.1\r\nHost: $h\r\n\r\n"; printf ' '; done)"
check "two Host headers: 400" "400" \
  "$(raw 'GET /v1 HTTP/1.1\r\nHost: api.example.com\r\nHost: other.example.com\r\n\r\n')"
check "an absolute URL for another host than Host names: 400" "400" \
  "$(raw 'GET http://other.example.com/v1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n')"
check "HTTP/2: a host header that differs from :authority: 400; one without :authority is held to the same" "400 400 200" \
  "$(python3 - <<'EOF'
import socket
def frame(kind, flags, stream, payload=b""):
    return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + payload
def status(*headers):
    # Header fields as literals without indexing; one GET on stream 1.
    fields = [(b":method", b"GET"), (b":scheme", b"http"), (b":path", b"/v1"), *headers]
    block = b"".join(bytes([0, len(n)]) + n + bytes([len(v)]) + v for n, v in fields)
    s = socket.create_connection(("127.0.0.1", 8080))
    s.settimeout(5)
    s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0) + frame(1, 5, 1, block))
    buf = b""
    while True:
        while len(buf) < 9 or len(buf) < 9 + int.from_bytes(buf[:3], "big"):
            more = s.recv(65536)
            if not more:
                return "closed"
            buf += more
        n = int.from_bytes(buf[:3], "big")
        kind, stream, payload, buf = buf[3], buf[8], buf[9:9 + n], buf[9 + n:]
        if kind == 1 and stream == 1:
            # The status as an entry of the static table.
            return {0x88: "200", 0x8c: "400", 0x8d: "404", 0x8e: "500"}.get(payload[0], payload[:1].hex())
        if kind in (3, 7):
            return "reset"
print(status((b":authority", b"api.example.com"), (b"host", b"other.example.com")),
      status((b"host", b"api.example.com/.example.com")),
      status((b"host", b"api.example.com")))
EOF
)"
check "an escaped slash in a gRPC request: 400, gRPC clients do not follow redirects" "400" \
  "$(curl -s -o /dev/null -w '%{http_code}' --path-as-is --http2-prior-knowledge -H 'host: api.example.com' \
     -H 'content-type: application/grpc' -X POST 'localhost:8080/old/..%2Fv1/users')"
check "a header the route sets survives the client naming it in Connection" "x-gateway: krust" \
  "$(curl -s -H 'host: api.example.com' -H 'connection: close, x-gateway' -H 'x-gateway: client' localhost:8080/v1)"
check "x-forwarded-for: the client's address, after what the request carried" "x-forwarded-for: 203.0.113.9, 127.0.0.1" \
  "$(curl -s -H 'host: api.example.com' -H 'X-Forwarded-For: 203.0.113.9' localhost:8080/v1 | tr 'A-Z' 'a-z')"
check "x-forwarded-proto: the listener's protocol, not the client's claim" "x-forwarded-proto: http" \
  "$(curl -s -H 'host: api.example.com' -H 'X-Forwarded-Proto: https' localhost:8080/v1 | tr 'A-Z' 'a-z' | grep x-forwarded-proto)"
check "x-forwarded-proto: https on an HTTPS listener" "x-forwarded-proto: https" \
  "$(curl -s --cacert "$tmp/cert.pem" --resolve api.example.com:8443:127.0.0.1 https://api.example.com:8443/v1/users | tr 'A-Z' 'a-z')"
check "x-request-id: given to a request that has none" "id: 8-4-4-4-12" \
  "$(curl -s -H 'host: api.example.com' localhost:8080/v1 | tr 'A-Z' 'a-z' | sed -n -E 's/^x-request-id: [0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\r?$/id: 8-4-4-4-12/p')"
check "x-request-id: the one the request came with is kept" "x-request-id: from-the-client" \
  "$(curl -s -H 'host: api.example.com' -H 'X-Request-Id: from-the-client' localhost:8080/v1 | tr 'A-Z' 'a-z' | grep x-request-id)"
check "a header with an underscore in its name: 400" "400 400" \
  "$(curl -s -o /dev/null -w '%{http_code} ' -H 'host: api.example.com' -H 'x_forwarded_for: 10.0.0.1' localhost:8080/v1; \
     curl -s -o /dev/null -w '%{http_code}' --http2-prior-knowledge -H 'host: api.example.com' -H 'x_forwarded_for: 10.0.0.1' localhost:8080/v1)"
check "a request shorter than the HTTP/2 preface is answered" "404" \
  "$(exec 3<>/dev/tcp/127.0.0.1/8080; printf 'GET / HTTP/1.0\r\n\r\n' >&3; timeout 5 head -1 <&3)"
code() { curl -s -o /dev/null -w '%{http_code}' -H 'host: api.example.com' "localhost:8080$1"; }
check "request timeout not reached: 200" "200" "$(code '/slow?delay=0')"
check "request timeout: 504" "504" "$(code '/slow?delay=1000')"
check "a backend that says nothing for GW_STREAM_IDLE_SECONDS: 504" "504 after 4s" \
  "$(curl -s -o /dev/null -w '%{http_code} %{time_total}' -m 10 -H 'host: api.example.com' 'localhost:8080/v1?delay=7000' | awk '{printf "%s after %.0fs", $1, $2}')"
check "retry: 500 twice, then 200" "200" "$(code "/flaky?fail=2&key=a$RANDOM")"
check "retry: attempts used up, backend 500 passed on" "500" "$(code "/flaky?fail=3&key=b$RANDOM")"
check "retry: unlisted 503 not retried" "503" "$(code "/flaky?fail=1&status=503&key=c$RANDOM")"
check "h2c (HTTP/2 prior knowledge) on the plain port" "2 200" \
  "$(curl -s -o /dev/null -w '%{http_version} %{http_code}' --http2-prior-knowledge -H 'host: api.example.com' localhost:8080/v1)"
check "an HTTP/2 connection without a request is closed after GW_H2_IDLE_SECONDS" "closed after 2s" \
  "$(python3 - <<'EOF'
import socket, time
s = socket.create_connection(("127.0.0.1", 8080))
s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + bytes([0, 0, 0, 4, 0, 0, 0, 0, 0]))  # preface, empty SETTINGS
s.settimeout(8)
start = time.time()
try:
    while s.recv(4096):
        pass
    print(f"closed after {time.time() - start:.0f}s")
except OSError as e:
    print(f"not closed: {e}")
EOF
)"
check "websocket: upgraded, text and binary messages echoed" "echoed" \
  "$(python3 test/local/ws_check.py 127.0.0.1:8080 api.example.com /ws 2>&1)"
hdr() { curl -s -D - -o /dev/null -H 'host: api.example.com' "$@" | tr -d '\r' | tr 'A-Z' 'a-z'; }
pre=$(hdr -X OPTIONS -H 'origin: https://a.www.bar.com' -H 'access-control-request-method: PUT' localhost:8080/cors)
check "cors preflight: answered by the gateway" "http/1.1 200" "$pre"
check "cors preflight: origin echoed" "access-control-allow-origin: https://a.www.bar.com" "$pre"
check "cors preflight: methods listed" "access-control-allow-methods: get, put" "$pre"
check "cors preflight: max age" "access-control-max-age: 3600" "$pre"
check "cors preflight: backend not reached" "absent" "$(echo "$pre" | grep -q x-served-by && echo present || echo absent)"
act=$(hdr -H 'origin: https://www.foo.com' localhost:8080/cors)
check "cors actual request: origin and credentials" "access-control-allow-credentials: true" "$act"
check "cors actual request: expose headers" "access-control-expose-headers: x-header-3" "$act"
check "cors: origin not allowed gets no CORS headers" "absent" \
  "$(hdr -H 'origin: https://foobar.com' localhost:8080/cors | grep -q access-control && echo present || echo absent)"
check "https: certificate for the SNI, then routing" "GET /internal/users" \
  "$(curl -s --cacert "$tmp/cert.pem" --resolve api.example.com:8443:127.0.0.1 https://api.example.com:8443/v1/users)"
check "https: Host for another listener than the SNI: 421" "421" \
  "$(curl -s -o /dev/null -w '%{http_code}' --cacert "$tmp/cert.pem" --resolve api.example.com:8443:127.0.0.1 -H 'Host: other.example.com' https://api.example.com:8443/v1)"
check "client certificate: signed by the listener's CA, request served" "GET /internal/users" \
  "$(curl -s --cacert "$tmp/cert.pem" --cert "$tmp/cert.pem" --key "$tmp/key.pem" --resolve api.example.com:8445:127.0.0.1 https://api.example.com:8445/v1/users)"
check "client certificate: none, handshake refused" "000" \
  "$(curl -s -o /dev/null -w '%{http_code}' --cacert "$tmp/cert.pem" --resolve api.example.com:8445:127.0.0.1 https://api.example.com:8445/v1)"
check "tls passthrough: the backend's own TLS answers" "s_server" \
  "$(curl -s --cacert "$tmp/cert.pem" --resolve api.example.com:8444:127.0.0.1 https://api.example.com:8444/)"
check "tls passthrough: SNI without a route is closed" "000" \
  "$(curl -s -o /dev/null -w '%{http_code}' -k --resolve other.example.com:8444:127.0.0.1 https://other.example.com:8444/)"
check "tls terminate: certificate for the SNI, then plain TCP to the backend" "GET /plain" \
  "$(curl -s --cacert "$tmp/cert.pem" --resolve plain.example.com:8444:127.0.0.1 https://plain.example.com:8444/plain)"
check "tls terminate: re-encrypted as the backend's BackendTLSPolicy says" "s_server" \
  "$(curl -s --cacert "$tmp/cert.pem" --resolve reencrypt.example.com:8444:127.0.0.1 https://reencrypt.example.com:8444/)"
check "tcp: bytes go to the TCPRoute backend" "GET /over-tcp" \
  "$(curl -s localhost:8446/over-tcp)"
check "udp: datagrams go to the UDPRoute backend and back" "echo: ping" \
  "$(python3 -c 'import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2); s.sendto(b"ping", ("127.0.0.1", 8447)); print(s.recv(100).decode())')"
check "backend tls: verified against the policy CA, SNI = hostname" "s_server" \
  "$(curl -s -H 'host: api.example.com' localhost:8080/btls/ok)"
check "backend tls: certificate not for the hostname: 502" "502" "$(code /btls/wrong-name)"
check "backend tls: subjectAltNames match instead of the hostname" "200" "$(code /btls/san)"
check "backend tls: subjectAltNames not on the certificate: 502, even though the hostname is" "502" "$(code /btls/san-mismatch)"
check "backend tls: unresolved CA ConfigMap: 500, nothing sent" "500" "$(code /btls/bad-ca)"

# Metrics of what the checks above did.
metrics=$(curl -s localhost:9091/metrics)
metric() { grep -E "^$1" <<<"$metrics" | head -1; }
value() { grep -F "$1 " <<<"$metrics" | awk '{print $2}' | grep . || echo 0; }

# Client connections: three requests on one HTTP/1.1 connection, then four
# overlapping streams on one HTTP/2 connection, seen as the change in the
# port's series. A connection is recorded when it closes. The HTTP/1.1
# requests are ones the proxy answers itself: the echo backend speaks
# HTTP/1.0, which does not keep the client's connection open.
h1='gw_http_connection_requests_sum{port="8080",protocol="HTTP/1.1"}'
h2='gw_http_connection_requests_sum{port="8080",protocol="HTTP/2"}'
peak='gw_http2_connection_peak_streams_bucket{port="8080",le="1"}'
before="$(value 'gw_http_connections_total{port="8080"}') $(value "$h1") $(value "$h2") $(value "$peak")"
u=http://localhost:8080
curl -s -o /dev/null -H 'host: api.example.com' $u/old/a $u/old/a $u/old/a
curl -s -o /dev/null --http2-prior-knowledge --parallel -H 'host: api.example.com' \
  "$u/slow?delay=200" "$u/slow?delay=200" "$u/slow?delay=200" "$u/slow?delay=200"
sleep 0.3
metrics=$(curl -s localhost:9091/metrics)
after="$(value 'gw_http_connections_total{port="8080"}') $(value "$h1") $(value "$h2") $(value "$peak")"
check "metrics: two client connections, with 3 and 4 requests; the HTTP/2 one had streams open together" "2 3 4 0" \
  "$(paste -d' ' <(tr ' ' '\n' <<<"$after") <(tr ' ' '\n' <<<"$before") | awk '{printf "%s%d", (NR>1 ? " " : ""), $1-$2}')"
check "metrics: no client connection left open" '} 0' "$(metric 'gw_http_connections_open\{port="8080"')"
check "metrics: client connections counted on the HTTPS port" 'gw_http_connections_total{port="8443"} ' \
  "$(metric 'gw_http_connections_total\{port="8443"')"
check "metrics: requests by protocol, HTTP/1.1" 'protocol="HTTP/1.1"} ' "$(metric 'gw_http_requests_by_protocol_total\{port="8080",protocol="HTTP/1.1"')"
check "metrics: requests by protocol, HTTP/2" 'protocol="HTTP/2"} ' "$(metric 'gw_http_requests_by_protocol_total\{port="8080",protocol="HTTP/2"')"
check "metrics: retries counted (2 + 2 in the retry checks)" '} 4' "$(metric 'gw_http_retries_total\{port="8080",route="web/api"')"
check "metrics: backend connections opened" 'reused="false"} ' "$(metric 'gw_upstream_connections_total\{backend="web/echo:80",reused="false"')"
check "metrics: failed backend connection (certificate for another name)" '} 1' \
  "$(metric 'gw_upstream_connect_failures_total\{backend="web/btls-wrong-name:443"')"
check "metrics: failed backend connection (subjectAltNames not on the certificate)" '} 1' \
  "$(metric 'gw_upstream_connect_failures_total\{backend="web/btls-san-mismatch:443"')"

# Clients that misbehave, see hostile.py; the limits are the ones the proxy
# was started with above.
python3 test/local/hostile.py 8080 8443 9091 3 4 3 40 16384 4 || fail=1

# Last: shutting down. After SIGTERM the proxy still takes new connections
# for GW_DRAIN_SECONDS, then closes its listeners and exits.
kill -TERM "$proxy_pid"
sleep 0.5
check "shutdown: new requests served during the drain after SIGTERM" "200" "$(code /v1/users)"
for _ in $(seq 40); do kill -0 "$proxy_pid" 2>/dev/null || break; sleep 0.5; done
check "shutdown: listeners closed and the proxy exited after drain and grace" "exited 000" \
  "$(kill -0 "$proxy_pid" 2>/dev/null && echo running || echo exited) $(code /v1/users)"
# The access log is the proxy's stdout: one JSON object per request, the
# last one for the request served during the drain.
check "access log: written up to the last request, with its id" "last: GET /v1/users 200 from-the-client 36" \
  "$(python3 -c 'import json, sys
lines = [json.loads(line) for line in open(sys.argv[1])]
ids = [line.get("request_id", "") for line in lines]
print(len(lines), "lines, last:", lines[-1]["method"], lines[-1]["path"], lines[-1]["status"],
      "from-the-client" if "from-the-client" in ids else "id-not-logged", len(ids[-1]))' "$tmp/access.log" 2>&1)"
exit $fail
