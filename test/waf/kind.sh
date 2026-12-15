#!/usr/bin/env bash
# Runs the WAF on a kind cluster: installs the chart with the given images,
# applies test/waf/kind.yaml, and checks requests and WAFPolicy status.
# The cluster is deleted at the end unless KEEP=1. Only .kind/waf-kubeconfig
# is used, never your default kubeconfig.
#
#   CONTROLLER_IMAGE=krust-gateway-controller:waf PROXY_IMAGE=krust-gateway-proxy:waf test/waf/kind.sh
set -euo pipefail
cd "$(dirname "$0")/../.."

CLUSTER=krust-waf
: "${CONTROLLER_IMAGE:?}" "${PROXY_IMAGE:?}"
mkdir -p .kind
export KUBECONFIG="$PWD/.kind/waf-kubeconfig"
tmp=$(mktemp -d)
pf=
cleanup() {
  [[ -n $pf ]] && kill "$pf" 2>/dev/null
  rm -rf "$tmp"
  [[ ${KEEP:-} == 1 ]] || kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
}
trap cleanup EXIT

kind get clusters 2>/dev/null | grep -qx "$CLUSTER" || kind create cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" --wait 120s
GWAPI=$(go -C controller list -m -f '{{.Dir}}' sigs.k8s.io/gateway-api)
kubectl apply --server-side -f "$GWAPI/config/crd/standard" >/dev/null
kubectl apply --server-side -f charts/krust-gateway/crds >/dev/null
kind load docker-image --name "$CLUSTER" "$CONTROLLER_IMAGE" "$PROXY_IMAGE" >/dev/null
helm upgrade --install krust-gateway charts/krust-gateway --kube-context "kind-$CLUSTER" \
  --namespace krust-gateway-system --create-namespace \
  --set image.repository="${CONTROLLER_IMAGE%:*}",image.tag="${CONTROLLER_IMAGE##*:}",image.pullPolicy=Never \
  --set proxy.image.repository="${PROXY_IMAGE%:*}",proxy.image.tag="${PROXY_IMAGE##*:}" >/dev/null
kubectl -n krust-gateway-system rollout status deploy/krust-gateway-controller --timeout=180s >/dev/null

fail=0
check() { # description, expected, actual
  if [[ "$3" == "$2" ]]; then echo "ok    $1"; else echo "FAIL  $1: want '$2', got '$3'"; fail=1; fi
}

# The API server refuses what the CRD does not allow.
refused() { # a WAFPolicy spec in YAML flow style
  printf 'apiVersion: gateway.krust.io/v1alpha1\nkind: WAFPolicy\nmetadata: {namespace: default, name: bad}\nspec: %s\n' "$1" \
    | kubectl apply --dry-run=server -f - >/dev/null 2>&1 && echo accepted || echo refused
}
gw='targetRefs: [{group: gateway.networking.k8s.io, kind: Gateway, name: edge}]'
check "CRD: a valid policy" accepted "$(refused "{$gw, mode: Disabled, paranoiaLevel: 2, technologies: [SQL]}")"
check "CRD: mode Off unquoted (YAML false)" refused "$(refused "{$gw, mode: Off}")"
check "CRD: a Service target" refused \
  "$(refused '{targetRefs: [{group: "", kind: Service, name: echo}]}')"
check "CRD: paranoia level 5" refused "$(refused "{$gw, paranoiaLevel: 5}")"
check "CRD: an unknown technology" refused "$(refused "{$gw, technologies: [Cobol]}")"
check "CRD: an exclusion target outside the list" refused \
  "$(refused "{$gw, exclusions: [{ruleIDs: [942100], target: 'TX:x'}]}")"
check "CRD: a target that would break out of the directive" refused \
  "$(refused "{$gw, exclusions: [{ruleIDs: [942100], target: 'ARGS:q\" x'}]}")"
check "CRD: an exclusion with no rule and no tag" refused "$(refused "{$gw, exclusions: [{target: 'ARGS:q'}]}")"

kubectl apply -f test/waf/kind.yaml >/dev/null
kubectl -n waf rollout status deploy/echo --timeout=180s >/dev/null
for _ in $(seq 60); do
  proxy=$(kubectl -n waf get deploy -l app.kubernetes.io/name=gw-proxy -o name 2>/dev/null | head -1)
  [[ -n $proxy ]] && break
  sleep 2
done
kubectl -n waf rollout status "$proxy" --timeout=180s >/dev/null
# A newer policy for the legacy route, which already has one.
sleep 2
kubectl apply -f - >/dev/null <<'EOF'
apiVersion: gateway.krust.io/v1alpha1
kind: WAFPolicy
metadata: {namespace: waf, name: legacy-too}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: HTTPRoute, name: legacy}]
EOF

kubectl -n waf port-forward "$proxy" 18080:80 >/dev/null 2>&1 & pf=$!
code() { # host, then curl arguments
  local host=$1; shift
  curl -s -o /dev/null -w '%{http_code}' -H "host: $host" -H 'user-agent: e2e' -H 'accept: */*' "$@"
}
for _ in $(seq 60); do
  [[ $(code waf.example.com localhost:18080/) == 200 ]] && break
  sleep 1
done

sqli='q=1%20UNION%20SELECT%20password%20FROM%20users--'
check "clean request passes" 200 "$(code waf.example.com 'localhost:18080/?q=books')"
check "Gateway policy denies SQL injection" 403 "$(code waf.example.com "localhost:18080/?$sqli")"
check "rule policy (SQL, Java, Unix) denies SQL injection" 403 "$(code waf.example.com "localhost:18080/api?$sqli")"
check "rule policy denies it in a form body" 403 "$(code waf.example.com -d "${sqli//%20/+}" localhost:18080/api)"
check "rule policy passes a clean form body" 200 "$(code waf.example.com -d 'q=books' localhost:18080/api)"
check "exclusion: SQL rules skip ARGS:q" 200 "$(code waf.example.com "localhost:18080/search?$sqli")"
check "exclusion: other arguments still checked" 403 "$(code waf.example.com "localhost:18080/search?${sqli/q=/r=}")"
check "DetectionOnly passes" 200 "$(code waf.example.com "localhost:18080/watch?$sqli")"
check "Disabled on a route passes" 200 "$(code legacy.example.com "localhost:18080/?$sqli")"
check "a body over 64 KiB is forwarded" 200 \
  "$(head -c 70000 /dev/zero | tr '\0' a | sed 's/^/q=/' | code waf.example.com --data-binary @- localhost:18080/api)"

reason() { # policy: the Accepted condition's status and reason for our controller
  kubectl -n waf get wafpolicy "$1" -o jsonpath='{range .status.ancestors[*].conditions[?(@.type=="Accepted")]}{.status} {.reason}{end}'
}
sleep 2
for p in edge api search watch legacy; do
  check "status: $p accepted" "True Accepted" "$(reason "$p")"
done
check "status: legacy-too conflicted" "False Conflicted" "$(reason legacy-too)"
check "status: typo target not found" "False TargetNotFound" "$(reason typo)"
check "proxy logged what DetectionOnly would deny" 1 \
  "$(kubectl -n waf logs "$proxy" | grep -c 'waf would deny GET /watch' || true)"
check "proxy compiled four profiles" 4 \
  "$(kubectl -n waf logs "$proxy" | grep -c 'waf profile .* rules, paranoia level' || true)"

# Without spec.waf, the policies are Invalid and nothing is inspected.
kubectl -n waf patch gatewayparameters waf --type=json -p '[{"op":"remove","path":"/spec/waf"}]' >/dev/null
for _ in $(seq 30); do
  [[ $(reason edge) == "False Invalid" ]] && break
  sleep 1
done
check "status without spec.waf: Invalid" "False Invalid" "$(reason edge)"
check "without spec.waf nothing is inspected" 200 "$(code waf.example.com "localhost:18080/api?$sqli")"

if [[ $fail != 0 ]]; then
  echo "--- controller"; kubectl -n krust-gateway-system logs deploy/krust-gateway-controller --tail=30
  echo "--- proxy"; kubectl -n waf logs "$proxy" --tail=30
fi
exit $fail
