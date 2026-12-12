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
# Two routes to the same backend: shop, with a WAFPolicy (the Core Rule Set
# at paranoia level 1, Enforce), and plain, without one. Each kind of
# request is sent to each at a fixed rate; the proxy's CPU time per request
# (its access log thread included) and fortio's latency are reported. The
# access log goes to a file and the metrics are served, as in a deployment.
# Builds take turns, ROUNDS times, so that the machine drifting does not
# favour one; the table has the median of the rounds and their range.
# Then, per build: panics in the proxy's log, requests the WAF failed on
# (gw_waf_requests_total, result error or unavailable; "n/a" for a build
# without those metrics), and responses other than expected.
#
# RATE, DURATION, CONNS: requests a second, length and connections of each
#   run (default 2000, 15s, 16). ROUNDS: default 5.
# ACCESS_LOG: on (default) or off.
# PROXY_CPU, BACKEND_CPUS, LOAD_CPUS: CPUs of each (default 2; 4,5; 6,7).
set -euo pipefail
cd "$(dirname "$0")/../.."

RATE=${RATE:-2000}
DURATION=${DURATION:-15s}
CONNS=${CONNS:-16}
ROUNDS=${ROUNDS:-5}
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
apiVersion: gateway.krust.io/v1alpha1
kind: WAFPolicy
metadata: {namespace: web, name: shop}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: HTTPRoute, name: shop}]
EOF

cat >"$tmp/nginx.conf" <<EOF
worker_processes 2;
events {}
http {
  access_log off;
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

# name, status from shop, fortio arguments
CASES=(
  "get|200|http://127.0.0.1:$PORT/products?category=books"
  "form|200|-content-type application/x-www-form-urlencoded -payload item=notebook&qty=2 http://127.0.0.1:$PORT/checkout"
  "json|200|-content-type application/json -payload {\"items\":[{\"sku\":\"notebook\",\"qty\":2}]} http://127.0.0.1:$PORT/api/cart"
  "attack|403|http://127.0.0.1:$PORT/products?id=1%27%20UNION%20SELECT%20password%20FROM%20users--"
)
HEADERS=(-H "User-Agent: Mozilla/5.0" -H "Accept: */*")

cpu_ticks() { awk '{print $14 + $15}' "/proc/$proxy/stat"; }

run() { # build, round, route, case, status from shop, fortio arguments
  local build=$1 round=$2 route=$3 name=$4 want=$5 args=$6
  read -ra a <<<"$args"
  local url=${a[-1]}
  unset 'a[-1]'
  local headers=("${HEADERS[@]}" -H "Host: $route.example")
  local curl_args=("${headers[@]}")
  if [[ ${#a[@]} -gt 0 ]]; then curl_args+=(-H "Content-Type: ${a[1]}" --data-raw "${a[3]}"); fi
  [[ $route == plain ]] && want=200
  local got
  got=$(curl -s -o /dev/null -w '%{http_code}' "${curl_args[@]}" "$url")
  [[ $got == "$want" ]] || { log "$build $route $name: got $got, want $want"; exit 1; }
  local out=$tmp/$build-$round-$route-$name.json before after
  before=$(cpu_ticks)
  docker run --rm --network host --cpuset-cpus "$LOAD_CPUS" fortio/fortio:1.77.0 load -quiet -allow-initial-errors \
    -qps "$RATE" -t "$DURATION" -c "$CONNS" -json - "${headers[@]}" "${a[@]}" "$url" >"$out"
  after=$(cpu_ticks)
  echo "$build $route $name $((after - before)) $out" >>"$tmp/runs.txt"
}

for round in $(seq "$ROUNDS"); do
  for b in "${builds[@]}"; do
    log "round $round: ${b%%=*}"
    start_proxy "${b#*=}"
    for route in plain shop; do
      for c in "${CASES[@]}"; do
        IFS='|' read -r name want args <<<"$c"
        run "${b%%=*}" "$round" "$route" "$name" "$want" "$args"
      done
    done
    stop_proxy "${b%%=*}"
  done
done

python3 -I - "$tmp/runs.txt" "$(getconf CLK_TCK)" "$tmp/health.txt" <<'EOF'
import json, statistics, sys
runs, hz, health = sys.argv[1], int(sys.argv[2]), sys.argv[3]
rows = {}
for line in open(runs):
    build, route, name, ticks, out = line.split()
    r = json.load(open(out))
    n = sum(r["RetCodes"].values())
    p = {x["Percentile"]: x["Value"] for x in r["DurationHistogram"]["Percentiles"]}
    rows.setdefault((route, name, build), []).append(
        (int(ticks) / hz * 1e6 / n, p[50] * 1e3, p[99] * 1e3, r["ActualQPS"], r["RetCodes"]))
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
