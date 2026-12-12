#!/usr/bin/env bash
# Experimental: what the waf feature costs the proxy, on this machine.
#
#   CRS_DIR=<OWASP CRS checkout> test/waf/bench.sh
#
# Runs the controller (static mode) and the proxy built with
# `cargo build --release --features waf`, nginx as the backend and fortio as
# the load generator (both in Docker, host network), each on its own CPUs.
# Each kind of request is sent at a fixed rate, first with no rules, then
# with the Core Rule Set; the proxy's CPU time per request and fortio's
# latency are reported for both.
#
# RATE, DURATION, CONNS: requests a second, length and connections of each
#   run (default 2000, 20s, 16).
# PROXY_CPU, BACKEND_CPUS, LOAD_CPUS: CPUs of each (default 2; 4,5; 6,7).
# RULES: a rules file to load instead of the whole Core Rule Set;
#   ATTACK_STATUS: what it answers the SQL injection request (default 403).
set -euo pipefail
cd "$(dirname "$0")/../.."

CRS_DIR=${CRS_DIR:?set CRS_DIR to an OWASP CRS checkout}
RATE=${RATE:-2000}
DURATION=${DURATION:-20s}
CONNS=${CONNS:-16}
PROXY_CPU=${PROXY_CPU:-2}
BACKEND_CPUS=${BACKEND_CPUS:-4,5}
LOAD_CPUS=${LOAD_CPUS:-6,7}
PROXY=proxy/target/release/gw-proxy
PORT=18080
XDS=127.0.0.1:18900
BACKEND=19001

tmp=$(mktemp -d)
pids=()
containers=()
cleanup() {
  kill -9 "${pids[@]}" 2>/dev/null || true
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
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {namespace: web, name: shop}
spec:
  parentRefs: [{name: bench}]
  rules:
  - backendRefs: [{name: shop, port: 80}]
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
EOF

cat >"$tmp/nginx.conf" <<EOF
worker_processes 2;
events {}
http {
  access_log off;
  server { listen $BACKEND; location / { return 200 "ok\n"; } }
}
EOF

if [[ -z ${RULES:-} ]]; then
  RULES=$tmp/crs.conf
  cat >"$RULES" <<EOF
SecRuleEngine On
SecRequestBodyAccess On
Include $CRS_DIR/crs-setup.conf.example
Include $CRS_DIR/rules/*.conf
EOF
fi

log "backend and controller"
containers+=(waf-bench-nginx)
docker run -d --rm --name waf-bench-nginx --network host --cpuset-cpus "$BACKEND_CPUS" \
  -v "$tmp/nginx.conf:/etc/nginx/nginx.conf:ro" nginx:alpine >/dev/null
bin/gw-controller -xds-listen "$XDS" -static "$tmp/bench.yaml" 2>"$tmp/controller.log" &
pids+=($!)

proxy=
start_proxy() { # $1: rules file, or empty for none
  [[ -n $proxy ]] && { kill -9 "$proxy"; wait "$proxy" 2>/dev/null || true; }
  env GW_NODE_ID=web/bench GW_XDS_ADDRESS="http://$XDS" GW_LISTEN_PORTS=$PORT GW_THREADS=1 \
    GW_ACCESS_LOG=off GW_METRICS_PORT=0 RUST_LOG=warn ${1:+GW_WAF_RULES=$1} \
    taskset -c "$PROXY_CPU" "$PROXY" 2>"$tmp/proxy.log" &
  proxy=$!
  pids+=("$proxy")
  for _ in $(seq 100); do
    [[ $(curl -s -o /dev/null -w '%{http_code}' "localhost:$PORT/") == 200 ]] && return
    sleep 0.2
  done
  cat "$tmp/proxy.log" >&2
  exit 1
}

# name, expected status with the rules, fortio arguments
CASES=(
  "get|200|http://127.0.0.1:$PORT/products?category=books"
  "form|200|-content-type application/x-www-form-urlencoded -payload item=notebook&qty=2 http://127.0.0.1:$PORT/checkout"
  "json|200|-content-type application/json -payload {\"items\":[{\"sku\":\"notebook\",\"qty\":2}]} http://127.0.0.1:$PORT/api/cart"
  "attack|${ATTACK_STATUS:-403}|http://127.0.0.1:$PORT/products?id=1%27%20UNION%20SELECT%20password%20FROM%20users--"
)
HEADERS=(-H "User-Agent: Mozilla/5.0" -H "Accept: */*")

cpu_ticks() { awk '{print $14 + $15}' "/proc/$proxy/stat"; }

run() { # name, status expected with the rules, fortio arguments, rules (none|crs)
  local name=$1 want=$2 args=$3 label=$4
  read -ra a <<<"$args"
  local url=${a[-1]}
  unset 'a[-1]'
  local curl_args=("${HEADERS[@]}")
  if [[ ${#a[@]} -gt 0 ]]; then curl_args+=(-H "Content-Type: ${a[1]}" --data-raw "${a[3]}"); fi
  local got
  got=$(curl -s -o /dev/null -w '%{http_code}' "${curl_args[@]}" "$url")
  [[ $label == none ]] && want=200
  if [[ $got != "$want" ]]; then
    log "$name with $label: got $got, want $want"
    exit 1
  fi
  local before after
  before=$(cpu_ticks)
  docker run --rm --network host --cpuset-cpus "$LOAD_CPUS" fortio/fortio:1.77.0 load -quiet -allow-initial-errors \
    -qps "$RATE" -t "$DURATION" -c "$CONNS" -json - "${HEADERS[@]}" "${a[@]}" "$url" >"$tmp/$name-$label.json"
  after=$(cpu_ticks)
  echo "$name $label $((after - before))" >>"$tmp/cpu.txt"
}

for label in none crs; do
  log "proxy with rules: $label"
  if [[ $label == none ]]; then start_proxy ""; else start_proxy "$RULES"; fi
  for c in "${CASES[@]}"; do
    IFS='|' read -r name want args <<<"$c"
    log "$name"
    run "$name" "$want" "$args" "$label"
  done
done

python3 - "$tmp" "$(getconf CLK_TCK)" <<'EOF'
import json, sys
tmp, hz = sys.argv[1], int(sys.argv[2])
cpu = {}
for line in open(f"{tmp}/cpu.txt"):
    name, label, ticks = line.split()
    cpu[(name, label)] = int(ticks)
print(f"{'request':<8} {'rules':<6} {'req/s':>7} {'CPU µs/req':>11} {'p50 ms':>7} {'p99 ms':>7}  statuses")
for (name, label), ticks in cpu.items():
    r = json.load(open(f"{tmp}/{name}-{label}.json"))
    n = sum(r["RetCodes"].values())
    p = {x["Percentile"]: x["Value"] for x in r["DurationHistogram"]["Percentiles"]}
    us = ticks / hz * 1e6 / n
    print(f"{name:<8} {label:<6} {r['ActualQPS']:>7.0f} {us:>11.1f} {p[50]*1e3:>7.3f} {p[99]*1e3:>7.3f}  {r['RetCodes']}")
EOF
