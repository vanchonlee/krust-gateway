#!/usr/bin/env bash
# What the WAF costs the proxy, on this machine, and how proxy builds
# compare.
#
#   test/waf/bench.sh [NAME=PROXY ...]
#
# Each NAME=PROXY is a proxy built with `cargo build --release --features
# waf`; by default current=proxy/target/waf/release/gw-proxy. Needs `make
# build crs` (the controller and the Core Rule Set), and Docker for nginx,
# the backend, and fortio, the load generator (host network), each on its
# own CPUs.
#
# Three routes to the same backend: shop, with a WAFPolicy (the Core Rule
# Set at paranoia level 1, Enforce), rce, with one of scope RCE, and plain,
# without one. Each kind of request is sent to each at a fixed rate; the
# proxy's CPU time per request (its access log thread included) and
# fortio's latency are reported. The
# access log goes to a file and the metrics are served, as in a deployment.
# Builds take turns, ROUNDS times, so that the machine drifting does not
# favour one; the table has the median of the rounds and their range.
# Then, per build: panics in the proxy's log, requests the WAF failed on
# (gw_waf_requests_total, result error or unavailable; "n/a" for a build
# without those metrics), and responses other than expected.
#
# RATE, DURATION, CONNS: requests a second, length and connections of each
#   run (default 2000, 15s, 16). ROUNDS: default 5.
# COOKIE_RATE: requests a second of the cookie cases (default 200): one may
#   take milliseconds of the proxy's only CPU.
# ONLY: a regular expression, the names of the cases to run (default all):
#   ONLY='^cookie' for what cookies cost.
# ACCESS_LOG: on (default) or off.
# PROXY_CPU, BACKEND_CPUS, LOAD_CPUS: CPUs of each (default 2; 4,5; 6,7).
set -euo pipefail
cd "$(dirname "$0")/../.."

RATE=${RATE:-2000}
DURATION=${DURATION:-15s}
CONNS=${CONNS:-16}
ROUNDS=${ROUNDS:-5}
COOKIE_RATE=${COOKIE_RATE:-200}
ONLY=${ONLY:-.}
ACCESS_LOG=${ACCESS_LOG:-on}
PROXY_CPU=${PROXY_CPU:-2}
BACKEND_CPUS=${BACKEND_CPUS:-4,5}
LOAD_CPUS=${LOAD_CPUS:-6,7}
PORT=18080
XDS=127.0.0.1:18900
METRICS=19093
BACKEND=19001
builds=("$@")
[[ ${#builds[@]} -gt 0 ]] || builds=(current=proxy/target/waf/release/gw-proxy)
for b in "${builds[@]}"; do
  [[ -x ${b#*=} ]] || { echo "${b#*=}: no proxy there" >&2; exit 1; }
done

tmp=$(mktemp -d)
pids=()
containers=()
cleanup() {
  kill "${pids[@]}" 2>/dev/null || true
  wait 2>/dev/null || true
  docker rm -f "${containers[@]}" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT
log() { echo "== $*" >&2; }

cat >"$tmp/bench.yaml" <<EOF
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {namespace: web, name: bench}
spec:
  gatewayClassName: krust
  listeners:
  - {name: http, port: $PORT, protocol: HTTP}
---
apiVersion: v1
kind: Service
metadata: {namespace: web, name: shop}
spec:
  ports: [{name: http, port: 80, targetPort: $BACKEND}]
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata:
  namespace: web
  name: shop-1
  labels: {kubernetes.io/service-name: shop}
addressType: IPv4
ports: [{name: http, port: $BACKEND}]
endpoints:
- addresses: [127.0.0.1]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {namespace: web, name: shop}
spec:
  parentRefs: [{name: bench}]
  hostnames: [shop.example]
  rules:
  - backendRefs: [{name: shop, port: 80}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {namespace: web, name: plain}
spec:
  parentRefs: [{name: bench}]
  hostnames: [plain.example]
  rules:
  - backendRefs: [{name: shop, port: 80}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {namespace: web, name: rce}
spec:
  parentRefs: [{name: bench}]
  hostnames: [rce.example]
  rules:
  - backendRefs: [{name: shop, port: 80}]
---
apiVersion: gateway.krust.io/v1alpha1
kind: WAFPolicy
metadata: {namespace: web, name: shop}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: HTTPRoute, name: shop}]
---
apiVersion: gateway.krust.io/v1alpha1
kind: WAFPolicy
metadata: {namespace: web, name: rce}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: HTTPRoute, name: rce}]
  scope: RCE
EOF

cat >"$tmp/nginx.conf" <<EOF
worker_processes 2;
events {}
http {
  access_log off;
  large_client_header_buffers 4 32k;
  server { listen $BACKEND; location / { return 200 "ok\n"; } }
}
EOF

log "backend and controller"
containers+=(waf-bench-nginx)
docker run -d --rm --name waf-bench-nginx --network host --cpuset-cpus "$BACKEND_CPUS" \
  -v "$tmp/nginx.conf:/etc/nginx/nginx.conf:ro" nginx:alpine >/dev/null
bin/gw-controller -xds-listen "$XDS" -static "$tmp/bench.yaml" 2>"$tmp/controller.log" &
pids+=($!)

proxy=
start_proxy() { # binary
  local access=/dev/null
  [[ $ACCESS_LOG == on ]] && access=$tmp/access.log
  env GW_NODE_ID=web/bench GW_XDS_ADDRESS="http://$XDS" GW_LISTEN_PORTS=$PORT GW_THREADS=1 \
    GW_ACCESS_LOG="$ACCESS_LOG" GW_METRICS_PORT=$METRICS GW_WAF_CRS_DIR="$PWD/build/crs" RUST_LOG=warn \
    taskset -c "$PROXY_CPU" "$1" >"$access" 2>"$tmp/proxy.log" &
  proxy=$!
  pids+=("$proxy")
  for _ in $(seq 100); do
    [[ $(curl -s -o /dev/null -w '%{http_code}' -H 'Host: shop.example' "localhost:$PORT/") == 200 ]] && return
    sleep 0.2
  done
  cat "$tmp/proxy.log" >&2
  exit 1
}
stop_proxy() { # build
  local metrics failed=n/a
  metrics=$(curl -s "localhost:$METRICS/metrics")
  if grep -q '^gw_waf_requests_total{' <<<"$metrics"; then
    failed=$({ grep -E '^gw_waf_requests_total\{.*result="(error|unavailable)"\}' <<<"$metrics" || true; } | awk '{s += $2} END {print s + 0}')
  fi
  echo "$1 $(grep -c 'panicked' "$tmp/proxy.log" || true) $failed" >>"$tmp/health.txt"
  kill "$proxy"
  wait "$proxy" 2>/dev/null || true
  rm -f "$tmp/access.log"
}

# A Cookie header of about that many bytes, the same on every run: what
# analytics, consent, session and bot manager scripts leave in a browser,
# as many as it takes. Made up, not recorded.
cookies() { # bytes
  python3 -I - "$1" <<'PY'
import base64, random, sys, urllib.parse
size, rnd = int(sys.argv[1]), random.Random(7)
token = lambda n: base64.urlsafe_b64encode(rnd.randbytes(n)).decode().rstrip("=")
number = lambda n: "".join(rnd.choices("0123456789", k=n))
kinds = [
    lambda i: f"_ga_{token(6)}=GS2.1.s{number(10)}$o{i}$g1$t{number(10)}$j60$l0$h0",
    lambda i: f"_fbp_{i}=fb.1.{number(13)}.{number(18)}",
    lambda i: f"session_{i}=eyJhbGciOiJIUzI1NiJ9.{token(180)}.{token(32)}",
    lambda i: f"consent_{i}=" + urllib.parse.quote(
        f"isGpcEnabled=0&datestamp=Wed Dec 16 2026&version=202611.1.0&hosts=&groups=C0001:1,C0002:1,C0003:0&consentId={token(16)}"),
    lambda i: f"prefs_{i}=" + urllib.parse.quote('{"currency":"EUR","lang":"en","seen":[' + ",".join(number(6) for _ in range(12)) + "]}"),
    lambda i: f"visitor_{i}={token(90)}",
]
out, i = "", 0
while len(out) < size:
    out += ("; " if out else "") + kinds[i % len(kinds)](i)
    i += 1
print(out[:size].rstrip("%;= "))
PY
}

# name, status from shop, fortio arguments. cookieN is get with N KiB of
# cookies; cookie0, at the same rate, is what to compare them with.
CASES=(
  "get|200|http://127.0.0.1:$PORT/products?category=books"
  "form|200|-content-type application/x-www-form-urlencoded -payload item=notebook&qty=2 http://127.0.0.1:$PORT/checkout"
  "json|200|-content-type application/json -payload {\"items\":[{\"sku\":\"notebook\",\"qty\":2}]} http://127.0.0.1:$PORT/api/cart"
  "attack|403|http://127.0.0.1:$PORT/products?id=1%27%20UNION%20SELECT%20password%20FROM%20users--"
)
for k in 0 1 4 10; do
  CASES+=("cookie$k|200|http://127.0.0.1:$PORT/products?category=books")
done
HEADERS=(-H "User-Agent: Mozilla/5.0" -H "Accept: */*")

# Nanoseconds: at the cookie cases' rate clock ticks are too coarse.
cpu_ns() { cat "/proc/$proxy/task/"*/schedstat | awk '{s += $1} END {printf "%.0f", s}'; }

run() { # build, round, route, case, status from shop, fortio arguments
  local build=$1 round=$2 route=$3 name=$4 want=$5 args=$6
  read -ra a <<<"$args"
  local url=${a[-1]}
  unset 'a[-1]'
  local headers=("${HEADERS[@]}" -H "Host: $route.example")
  local rate=$RATE
  if [[ $name == cookie* ]]; then
    rate=$COOKIE_RATE
    [[ $name == cookie0 ]] || headers+=(-H "Cookie: $(cookies $((${name#cookie} * 1024)))")
  fi
  local curl_args=("${headers[@]}")
  if [[ ${#a[@]} -gt 0 ]]; then curl_args+=(-H "Content-Type: ${a[1]}" --data-raw "${a[3]}"); fi
  # Scope RCE does not look for SQL injection.
  [[ $route == shop ]] || want=200
  local got
  got=$(curl -s -o /dev/null -w '%{http_code}' "${curl_args[@]}" "$url")
  [[ $got == "$want" ]] || { log "$build $route $name: got $got, want $want"; exit 1; }
  local out=$tmp/$build-$round-$route-$name.json before after
  before=$(cpu_ns)
  docker run --rm --network host --cpuset-cpus "$LOAD_CPUS" fortio/fortio:1.77.0 load -quiet -allow-initial-errors \
    -qps "$rate" -t "$DURATION" -c "$CONNS" -json - "${headers[@]}" "${a[@]}" "$url" >"$out"
  after=$(cpu_ns)
  echo "$build $route $name $((after - before)) $out" >>"$tmp/runs.txt"
}

for round in $(seq "$ROUNDS"); do
  for b in "${builds[@]}"; do
    log "round $round: ${b%%=*}"
    start_proxy "${b#*=}"
    for route in plain shop rce; do
      for c in "${CASES[@]}"; do
        IFS='|' read -r name want args <<<"$c"
        [[ $name =~ $ONLY ]] || continue
        run "${b%%=*}" "$round" "$route" "$name" "$want" "$args"
      done
    done
    stop_proxy "${b%%=*}"
  done
done

python3 -I - "$tmp/runs.txt" "$tmp/health.txt" <<'EOF'
import json, statistics, sys
runs, health = sys.argv[1:]
rows = {}
for line in open(runs):
    build, route, name, ns, out = line.split()
    r = json.load(open(out))
    n = sum(r["RetCodes"].values())
    p = {x["Percentile"]: x["Value"] for x in r["DurationHistogram"]["Percentiles"]}
    rows.setdefault((route, name, build), []).append(
        (int(ns) / 1e3 / n, p[50] * 1e3, p[99] * 1e3, r["ActualQPS"], r["RetCodes"]))
print(f"{'route':<6} {'request':<7} {'build':<10} {'req/s':>6} {'CPU µs/req':>11} {'range':>13} {'p50 ms':>7} {'p99 ms':>7}  statuses")
for (route, name, build), rs in sorted(rows.items(), key=lambda kv: (kv[0][0], kv[0][1])):
    cpu = [x[0] for x in rs]
    med = lambda i: statistics.median(x[i] for x in rs)
    codes = sorted({c for x in rs for c in x[4]})
    print(f"{route:<6} {name:<7} {build:<10} {med(3):>6.0f} {statistics.median(cpu):>11.1f} "
          f"{min(cpu):>6.1f}-{max(cpu):<6.1f} {med(1):>7.3f} {med(2):>7.3f}  {codes}")
unexpected = {}
for (route, name, build), rs in rows.items():
    want = "403" if (route, name) == ("shop", "attack") else "200"
    unexpected[build] = unexpected.get(build, 0) + sum(n for x in rs for c, n in x[4].items() if c != want)
panics, failed = {}, {}
for line in open(health):
    build, p, f = line.split()
    panics[build] = panics.get(build, 0) + int(p)
    failed[build] = "n/a" if f == "n/a" else int(failed.get(build, 0) or 0) + int(f)
print()
print(f"{'build':<10} {'panics':>6} {'WAF failed':>10} {'unexpected responses':>21}")
for build in panics:
    print(f"{build:<10} {panics[build]:>6} {failed[build]:>10} {unexpected.get(build, 0):>21}")
EOF
