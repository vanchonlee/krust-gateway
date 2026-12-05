#!/usr/bin/env bash
# Measures one Gateway API implementation's data plane on a fresh kind
# cluster, and how fast route changes reach it:
#
#   test/bench/run.sh pingora          # pingora-gateway, from its release
#   test/bench/run.sh envoy-gateway    # Envoy Gateway, for comparison
#
# Each run creates the kind cluster gw-bench, installs the implementation
# with its defaults except one proxy replica with 2 CPUs and 1Gi, measures
# for about 35 minutes, and deletes the cluster. The backend (nginx; fortio
# for gRPC) and the load generator (fortio) get 2 CPUs each too, and each
# of the three has its CPUs to itself (see the kind configuration below),
# so the machine needs 8. Results go to .bench/<implementation>.json;
# test/bench/report.py turns them into a table. docs/benchmark.md says what
# is measured and what to make of it.
#
# PINGORA_VERSION, EG_VERSION: versions installed (default below).
# PROXY_IMAGE: a local pingora-gateway proxy image to measure instead of
#   the release's, e.g. one built from this checkout; LABEL names the
#   results file then (default: the image tag).
# DURATION, RUNS, CONNS, RATE: length of each load run, how many times each
#   is repeated (the median is reported), connections, and the request rate
#   of the fixed-rate run (below what either reaches at most).
# SOAK: length of the long fixed-rate run that watches the proxy's memory
#   (default 10m; 0 skips it). ROUTES: how many HTTPRoutes the many-routes
#   runs add (default 1000; 0 skips them).
# kubectl, helm and kind only use .bench/kubeconfig.
set -euo pipefail
cd "$(dirname "$0")/../.."

IMPL=${1:?usage: test/bench/run.sh pingora|envoy-gateway}
PINGORA_VERSION=${PINGORA_VERSION:-0.2.2}
EG_VERSION=${EG_VERSION:-v1.10.0}
GWAPI_VERSION=${GWAPI_VERSION:-v1.7.0}
DURATION=${DURATION:-15s}
RUNS=${RUNS:-5}
CONNS=${CONNS:-64}
RATE=${RATE:-5000}
SOAK=${SOAK:-10m}
ROUTES=${ROUTES:-1000}
CLUSTER=gw-bench
NODE=$CLUSTER-control-plane
OUT=.bench
mkdir -p "$OUT"
export KUBECONFIG="$PWD/$OUT/kubeconfig"
if [[ -n ${PROXY_IMAGE:-} ]]; then LABEL=${LABEL:-${PROXY_IMAGE##*:}}; fi
RESULT="$OUT/$IMPL${LABEL:+-$LABEL}.json"

log() { echo "== $*" >&2; }
# Downloads right after the cluster's network comes up fail now and then.
retry() {
  for _ in 1 2 3 4 5; do
    "$@" && return
    sleep 5
  done
  "$@"
}
# Downloads a chart and prints its file.
chart() {
  rm -rf "$OUT/chart" && mkdir -p "$OUT/chart"
  retry helm pull "$1" --version "$2" -d "$OUT/chart" >/dev/null
  echo "$OUT"/chart/*.tgz
}

kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
FORTIO_LOG="$OUT/fortio-$IMPL.log"
rm -f "$FORTIO_LOG"
# KEEP=1 keeps the cluster, e.g. to look at a failed run.
[[ -n ${KEEP:-} ]] || trap 'kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true' EXIT
# The kubelet's static CPU manager gives each container of a Guaranteed pod
# that asks for whole CPUs CPUs of its own, a whole core at a time, and
# keeps every other pod of the cluster off them. The proxy, the backend and
# the load generator are such pods, so they do not compete with each other
# or with the cluster's control plane. It needs some CPU reserved.
if (($(nproc --all) < 8)); then
  echo "needs 8 CPUs: 2 each for the proxy, the backend and the load generator, and the rest for the cluster" >&2
  exit 1
fi
kind create cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" --wait 120s --config - >/dev/null <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
- role: control-plane
  kubeadmConfigPatches:
  - |
    kind: KubeletConfiguration
    cpuManagerPolicy: static
    kubeReserved: {cpu: 500m}
EOF

log "installing $IMPL"
case $IMPL in
pingora)
  retry kubectl apply --server-side -f "https://github.com/kubernetes-sigs/gateway-api/releases/download/$GWAPI_VERSION/standard-install.yaml" >/dev/null
  images=()
  if [[ -n ${PROXY_IMAGE:-} ]]; then
    kind load docker-image --name "$CLUSTER" "$PROXY_IMAGE" >/dev/null
    images=(--set "proxy.image.repository=${PROXY_IMAGE%:*}" --set "proxy.image.tag=${PROXY_IMAGE##*:}")
  fi
  helm install pingora-gateway "$(chart oci://ghcr.io/vanchonlee/charts/pingora-gateway "$PINGORA_VERSION")" \
    --namespace pingora-gateway-system --create-namespace --wait --timeout 5m "${images[@]}" >/dev/null
  CLASS=pingora
  INFRA='{parametersRef: {group: gateway.krust.io, kind: GatewayParameters, name: bench}}'
  PARAMS='apiVersion: gateway.krust.io/v1alpha1
kind: GatewayParameters
metadata: {namespace: bench, name: bench}
spec:
  replicas: 1
  resources: {requests: {cpu: "2", memory: 1Gi}, limits: {cpu: "2", memory: 1Gi}}'
  PROXY_CONTAINER=proxy
  ;;
envoy-gateway)
  # Envoy Gateway's chart brings the Gateway API CRDs it is built for.
  helm install eg "$(chart oci://docker.io/envoyproxy/gateway-helm "$EG_VERSION")" \
    --namespace envoy-gateway-system --create-namespace --wait --timeout 5m >/dev/null
  kubectl apply -f - >/dev/null <<'EOF'
apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata: {name: eg}
spec: {controllerName: gateway.envoyproxy.io/gatewayclass-controller}
EOF
  CLASS=eg
  INFRA='{parametersRef: {group: gateway.envoyproxy.io, kind: EnvoyProxy, name: bench}}'
  # Envoy's worker threads default to the node's CPUs, not the limit.
  PARAMS='apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyProxy
metadata: {namespace: bench, name: bench}
spec:
  concurrency: 2
  provider:
    type: Kubernetes
    kubernetes:
      envoyService: {type: ClusterIP}
      envoyDeployment:
        replicas: 1
        container:
          resources: {requests: {cpu: "2", memory: 1Gi}, limits: {cpu: "2", memory: 1Gi}}
        # A pod is Guaranteed only when every container is.
        patch:
          type: StrategicMerge
          value:
            spec:
              template:
                spec:
                  containers:
                  - name: shutdown-manager
                    resources: {requests: {cpu: 100m, memory: 64Mi}, limits: {cpu: 100m, memory: 64Mi}}'
  PROXY_CONTAINER=envoy
  ;;
*) echo "unknown implementation $IMPL" >&2; exit 2 ;;
esac

log "workload"
kubectl apply -f - >/dev/null <<<'apiVersion: v1
kind: Namespace
metadata: {name: bench}'
key=$(mktemp -d)
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=bench.example -keyout "$key/tls.key" -out "$key/tls.crt" 2>/dev/null
kubectl -n bench create secret tls bench-tls --cert "$key/tls.crt" --key "$key/tls.key" >/dev/null
rm -rf "$key"
kubectl apply -f - >/dev/null <<<"$PARAMS"
sed -e "s|GATEWAY_CLASS|$CLASS|" -e "s|INFRASTRUCTURE|$INFRA|" test/bench/bench.yaml | kubectl apply -f - >/dev/null
kubectl -n bench wait gateway/bench --for=condition=Programmed --timeout=5m >/dev/null
for d in backend client probe; do kubectl -n bench rollout status "deploy/$d" --timeout=5m >/dev/null; done
GW=$(kubectl -n bench get gateway bench -o jsonpath='{.status.addresses[0].value}')
BACKEND=$(kubectl -n bench get svc backend -o jsonpath='{.spec.clusterIP}')
CLIENT=$(kubectl -n bench get pod -l app=client -o jsonpath='{.items[0].metadata.name}')
PROBE=$(kubectl -n bench get pod -l app=probe -o jsonpath='{.items[0].metadata.name}')
# The CPUs a container may run on.
cpus_of() {
  local id dir
  id=$(docker exec "$NODE" crictl ps --name "^$1\$" -q | head -1)
  dir=$(docker exec "$NODE" sh -c "find /sys/fs/cgroup -type d -name '*$id*' | head -1")
  docker exec "$NODE" cat "$dir/cpuset.cpus.effective"
}
PROXY_CPUS=$(cpus_of "$PROXY_CONTAINER") BACKEND_CPUS=$(cpus_of nginx) CLIENT_CPUS=$(cpus_of fortio)
log "gateway $GW, backend $BACKEND; CPUs: proxy $PROXY_CPUS, backend $BACKEND_CPUS, client $CLIENT_CPUS"
for c in "$PROXY_CPUS" "$BACKEND_CPUS" "$CLIENT_CPUS"; do
  if [[ ! $c =~ ^[0-9]+[-,][0-9]+$ ]]; then
    echo "a container did not get 2 CPUs of its own: $c" >&2
    exit 1
  fi
done
# The static CPU manager only keeps other pods off those CPUs. The node's
# own services (containerd and its shims, the kubelet) are not pods, so
# move them to the CPUs the manager left to everything else. What runs on
# the machine outside the kind node is not this script's to move; see
# docs/benchmark.md.
SHARED_CPUS=$(docker exec "$NODE" cat /var/lib/kubelet/cpu_manager_state |
  python3 -c 'import json, sys; print(json.load(sys.stdin)["defaultCpuSet"])')
docker exec "$NODE" sh -c "for g in system.slice init.scope kubelet.slice/kubelet.service; do echo $SHARED_CPUS > /sys/fs/cgroup/\$g/cpuset.cpus; done"
log "node services on CPUs $SHARED_CPUS"
for _ in $(seq 60); do
  code=$(kubectl -n bench exec "$PROBE" -- curl -s -o /dev/null -w '%{http_code}' "http://$GW/" || true)
  [[ $code == 200 ]] && break
  sleep 2
done
[[ $code == 200 ]] || { echo "the gateway does not answer 200 ($code)" >&2; exit 1; }

# fortio load in the client pod; prints its JSON result.
load() {
  kubectl -n bench exec "$CLIENT" -- fortio load -quiet -json - -p 50,90,99,99.9 \
    -c "$CONNS" -t "$DURATION" "$@" 2>>"$FORTIO_LOG" || {
    echo "fortio load $* failed:" >&2
    tail -5 "$FORTIO_LOG" >&2
    return 1
  }
}

# CPU time the proxy container has used so far, in microseconds.
proxy_cpu() {
  local id dir
  id=$(docker exec "$NODE" crictl ps --name "^$PROXY_CONTAINER\$" -q | head -1)
  dir=$(docker exec "$NODE" sh -c "find /sys/fs/cgroup -type d -name '*$id*' | head -1")
  docker exec "$NODE" awk '/^usage_usec/ { print $2 }' "$dir/cpu.stat"
}

# Runs one kind of load RUNS times and keeps the median of each number:
# the machine's other work now and then holds everything up for some
# milliseconds, which lands in some runs' tail latencies and not others.
results=()
run() {
  local name=$1 cpu0 cpu1 runs=(); shift
  log "$name"
  for _ in $(seq "$RUNS"); do
    cpu0=$(proxy_cpu)
    load "$@" >"$OUT/load.json"
    cpu1=$(proxy_cpu)
    runs+=("$(python3 - "$OUT/load.json" $((cpu1 - cpu0)) <<'EOF'
import json, sys
r = json.load(open(sys.argv[1]))
h = r["DurationHistogram"]
p = {x["Percentile"]: x["Value"] * 1000 for x in h["Percentiles"]}
print(json.dumps({
    "qps": r["ActualQPS"], "requests": h["Count"],
    # A gRPC run counts SERVING where an HTTP run counts 200.
    "errors": h["Count"] - r["RetCodes"].get("200", r["RetCodes"].get("SERVING", 0)),
    "p50_ms": p[50], "p90_ms": p[90], "p99_ms": p[99], "p999_ms": p[99.9],
    "proxy_cpu_us": int(sys.argv[2]) / h["Count"],
}))
EOF
    )")
  done
  results+=("$(python3 - "$name" "${runs[@]}" <<'EOF'
import json, statistics, sys
runs = [json.loads(r) for r in sys.argv[2:]]
out = {"name": sys.argv[1], "runs": len(runs), "errors": sum(r["errors"] for r in runs),
       "qps_min": round(min(r["qps"] for r in runs), 1), "qps_max": round(max(r["qps"] for r in runs), 1)}
for k in ["qps", "p50_ms", "p90_ms", "p99_ms", "p999_ms", "proxy_cpu_us"]:
    out[k] = round(statistics.median(r[k] for r in runs), 3)
print(json.dumps(out))
EOF
  )")
}

load -qps 0 -t 10s "http://$GW/" >/dev/null   # warm up
run direct-max -qps 0 "http://$BACKEND:8080/"
run http-max -qps 0 "http://$GW/"
# -uniform spreads the connections' requests over time; without it they
# all fire at once on each tick, and the run measures how long a burst of
# CONNS requests takes to drain rather than a steady rate.
run http-rate -qps "$RATE" -uniform "http://$GW/"
run https-max -qps 0 -k "https://$GW/"
run http-new-connections -qps 0 -keepalive=false "http://$GW/"
run direct-new-connections -qps 0 -keepalive=false "http://$BACKEND:8080/"

# The proxy's memory, in MiB.
proxy_mem() {
  docker exec "$NODE" crictl stats -o json --label "io.kubernetes.container.name=$PROXY_CONTAINER" |
    python3 -c 'import json,sys; s=json.load(sys.stdin)["stats"]; print(sum(int(x["memory"]["workingSetBytes"]["value"]) for x in s) // 2**20)'
}
mem=$(proxy_mem)

# How long a new HTTPRoute takes to serve: from just before it is applied
# until the probe, polling every 50ms, first gets a 200 for its path (a 404
# until then). Prints the milliseconds of 10 routes.
# The probe shares the host's kernel, so /proc/uptime is one clock.
propagation() {
  local props=() i path probe t0 t1
  for i in $(seq 10); do
    path="/r$i"
    kubectl -n bench exec "$PROBE" -- sh -c "
      while [ \"\$(curl -s -o /dev/null -w '%{http_code}' http://$GW$path)\" != 200 ]; do sleep 0.05; done
      cut -d' ' -f1 /proc/uptime" >"$OUT/probe.out" &
    probe=$!
    sleep 1
    t0=$(cut -d' ' -f1 /proc/uptime)
    kubectl apply -f - >/dev/null <<EOF
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {namespace: bench, name: r$i}
spec:
  parentRefs: [{name: bench}]
  rules: [{matches: [{path: {type: PathPrefix, value: $path}}], backendRefs: [{name: backend, port: 8080}]}]
EOF
    if ! timeout 60 tail --pid=$probe -f /dev/null; then kill $probe 2>/dev/null || true; fi
    wait $probe || true
    t1=$(cat "$OUT/probe.out")
    props+=("$(python3 -c "print(round(($t1 - $t0) * 1000))")")
    kubectl -n bench delete httproute "r$i" >/dev/null
  done
  echo "${props[*]}"
}
log "route propagation"
props=$(propagation)

# HTTP/2 from the client: to the HTTPS listener, and h2c straight to the
# backend. fortio uses Go's HTTP client for it, which is slower than its
# own, so compare these two with each other, not with the runs above.
run h2-max -qps 0 -k -h2 "https://$GW/"
run direct-h2-max -qps 0 -h2 "http://$BACKEND:8080/"

# 1 MiB bodies on 16 connections: responses, then requests.
down=(-c 16 -qps 0 -httpbufferkb 1100)
up=(-c 16 -qps 0 -maxpayloadsizekb 1100 -payload-size 1048576)
run download-1m "${down[@]}" "http://$GW/1m"
run direct-download-1m "${down[@]}" "http://$BACKEND:8080/1m"
run upload-1m "${up[@]}" "http://$GW/upload"
run direct-upload-1m "${up[@]}" "http://$BACKEND:8080/upload"

# One long run at the fixed rate, sampling the proxy's memory every 30s: a
# leak per request shows as memory that keeps growing.
soak=null
if [[ $SOAK != 0 ]]; then
  log "soak $SOAK"
  mem0=$(proxy_mem)
  (while sleep 30; do proxy_mem; done) >"$OUT/soak-mem" &
  sampler=$!
  load -qps "$RATE" -uniform -t "$SOAK" "http://$GW/" >"$OUT/load.json"
  kill $sampler 2>/dev/null || true
  wait $sampler 2>/dev/null || true
  soak=$(python3 - "$OUT/load.json" "$SOAK" "$mem0" "$OUT/soak-mem" <<'EOF'
import json, sys
r = json.load(open(sys.argv[1]))
h = r["DurationHistogram"]
p = {x["Percentile"]: x["Value"] * 1000 for x in h["Percentiles"]}
mem = [int(sys.argv[3])] + [int(x) for x in open(sys.argv[4]).read().split()]
print(json.dumps({
    "duration": sys.argv[2], "qps": round(r["ActualQPS"], 1), "requests": h["Count"],
    "errors": h["Count"] - r["RetCodes"].get("200", 0),
    "p50_ms": round(p[50], 3), "p99_ms": round(p[99], 3), "p999_ms": round(p[99.9], 3),
    "memory_mib": {"before": mem[0], "after": mem[-1], "max": max(mem), "samples": mem},
}))
EOF
  )
fi

# gRPC (fortio's ping) through the listener on 8081, with the gRPC backend
# in nginx's place and on its CPUs.
swap() {
  kubectl -n bench scale "deploy/$1" --replicas=0 >/dev/null
  kubectl -n bench wait --for=delete pod -l "app=$1" --timeout=2m >/dev/null
  kubectl -n bench scale "deploy/$2" --replicas=1 >/dev/null
  kubectl -n bench rollout status "deploy/$2" --timeout=5m >/dev/null
}
log "gRPC backend"
swap backend grpc-backend
GRPC=$(kubectl -n bench get svc grpc-backend -o jsonpath='{.spec.clusterIP}')
GRPC_CPUS=$(cpus_of fortio-server)
if [[ ! $GRPC_CPUS =~ ^[0-9]+[-,][0-9]+$ ]]; then
  echo "the gRPC backend did not get 2 CPUs of its own: $GRPC_CPUS" >&2
  exit 1
fi
for target in "$GRPC:8079" "$GW:8081"; do
  for _ in $(seq 30); do
    kubectl -n bench exec "$CLIENT" -- fortio grpcping -n 1 "$target" >/dev/null 2>&1 && break
    sleep 2
  done
done
run grpc-max -grpc -ping -qps 0 "$GW:8081"
run direct-grpc-max -grpc -ping -qps 0 "$GRPC:8079"
swap grpc-backend backend
for _ in $(seq 30); do
  code=$(kubectl -n bench exec "$PROBE" -- curl -s -o /dev/null -w '%{http_code}' "http://$GW/" || true)
  [[ $code == 200 ]] && break
  sleep 2
done

# Many routes: ROUTES HTTPRoutes, each with a hostname of its own, on top
# of the one above. How long after kubectl has applied the last one it
# serves, what a route in the middle does under load, the proxy's memory,
# and how fast one more route serves now.
many=null
if [[ $ROUTES != 0 ]]; then
  log "$ROUTES routes"
  python3 - "$ROUTES" >"$OUT/routes.yaml" <<'EOF'
import sys
for i in range(1, int(sys.argv[1]) + 1):
    print(f"""apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {{namespace: bench, name: many-{i}}}
spec:
  parentRefs: [{{name: bench, sectionName: http}}]
  hostnames: [h{i}.bench.example]
  rules: [{{matches: [{{path: {{type: PathPrefix, value: /m}}}}], backendRefs: [{{name: backend, port: 8080}}]}}]
---""")
EOF
  kubectl -n bench exec "$PROBE" -- sh -c "
    while [ \"\$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: h$ROUTES.bench.example' http://$GW/m)\" != 200 ]; do sleep 0.05; done
    cut -d' ' -f1 /proc/uptime" >"$OUT/probe.out" &
  probe=$!
  kubectl apply -f "$OUT/routes.yaml" >/dev/null
  t0=$(cut -d' ' -f1 /proc/uptime)
  if ! timeout 300 tail --pid=$probe -f /dev/null; then kill $probe 2>/dev/null || true; fi
  wait $probe || true
  t1=$(cat "$OUT/probe.out")
  run http-max-many-routes -qps 0 -H "Host: h$((ROUTES / 2)).bench.example" "http://$GW/m"
  mem_many=$(proxy_mem)
  log "route propagation with $ROUTES routes"
  props_many=$(propagation)
  many=$(python3 - "$ROUTES" "$t0" "$t1" "$mem_many" "$props_many" <<'EOF'
import json, sys
routes, t0, t1, mem, props = sys.argv[1:]
props = sorted(int(p) for p in props.split())
print(json.dumps({
    "routes": int(routes), "serving_after_apply_ms": max(0, round((float(t1) - float(t0)) * 1000)),
    "proxy_memory_mib": int(mem),
    "route_propagation_ms": {"median": props[len(props) // 2], "max": props[-1], "all": props},
}))
EOF
  )
fi

version=$PINGORA_VERSION${LABEL:+ ($LABEL)}
[[ $IMPL == envoy-gateway ]] && version=$EG_VERSION
python3 - "$IMPL" "$version" "$mem" "$props" "proxy $PROXY_CPUS, backend $BACKEND_CPUS, client $CLIENT_CPUS" "$soak" "$many" "${results[@]}" >"$RESULT" <<'EOF'
import json, sys
impl, version, mem, props, cpus, soak, many, *runs = sys.argv[1:]
props = sorted(int(p) for p in props.split())
if props[0] < 0:
    sys.exit(f"a route served before it was applied: {props}")
print(json.dumps({
    "implementation": impl, "version": version, "cpus": cpus,
    "proxy_memory_mib": int(mem),
    "route_propagation_ms": {"median": props[len(props) // 2], "max": props[-1], "all": props},
    "soak": json.loads(soak), "many_routes": json.loads(many),
    "runs": [json.loads(r) for r in runs],
}, indent=2))
EOF
log "results in $RESULT"
cat "$RESULT"
