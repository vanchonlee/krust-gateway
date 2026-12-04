#!/usr/bin/env bash
# Runs the Gateway API conformance suite on a local kind cluster:
# creates or reuses the cluster, installs the Gateway API CRDs, builds and
# loads the images, deploys the controller, and runs the suite as a Job.
# The log goes to .kind/conformance.log, the summary to stdout.
#
# kubectl and kind only ever use .kind/kubeconfig, never the default
# kubeconfig or any other cluster.
set -euo pipefail
cd "$(dirname "$0")/../.."

CLUSTER=pingora-gw
mkdir -p .kind
export KUBECONFIG="$PWD/.kind/kubeconfig"

# Extended features the implementation claims. Core features of the
# GATEWAY-HTTP profile are always tested.
FEATURES=$(paste -sd, - <<'LIST'
GatewayPort8080
GatewayHTTPListenerIsolation
GatewayRouteHostnameIntersectionPrecedence
HTTPRouteQueryParamMatching
HTTPRouteMethodMatching
HTTPRouteResponseHeaderModification
HTTPRouteBackendRequestHeaderModification
HTTPRouteBackendURLRewrite
HTTPRouteHostRewrite
HTTPRoutePathRewrite
HTTPRoutePortRedirect
HTTPRouteSchemeRedirect
HTTPRoutePathRedirect
HTTPRoute303RedirectStatusCode
HTTPRoute307RedirectStatusCode
HTTPRoute308RedirectStatusCode
HTTPRouteDestinationPortMatching
HTTPRouteParentRefPort
HTTPRouteNamedRouteRule
HTTPRouteRequestTimeout
HTTPRouteBackendTimeout
HTTPRouteRetryCodes
HTTPRouteRetryConnectionError
GRPCRouteNamedRouteRule
GRPCRouteRequestHeaderModifier
BackendTLSPolicy
BackendTLSPolicySANValidation
LIST
)

if ! kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
  kind create cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" --wait 120s
fi
kubectl config use-context "kind-$CLUSTER" >/dev/null

GWAPI=$(go -C controller list -m -f '{{.Dir}}' sigs.k8s.io/gateway-api)
kubectl apply --server-side -f "$GWAPI/config/crd/standard" >/dev/null

echo "building images"
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go -C controller build -o "$PWD/bin/linux/gw-controller" ./cmd/gw-controller
(cd test/conformance && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go test -c -o "$OLDPWD/bin/linux/conformance.test" .)
docker build -q -f build/controller.Dockerfile -t pingora-gw-controller:dev . >/dev/null
(cd proxy && cargo vendor --locked --versioned-dirs vendor >/dev/null 2>&1)
docker build -q -f build/proxy.Dockerfile -t pingora-gw-proxy:dev . >/dev/null
docker build -q -f build/conformance.Dockerfile -t gw-conformance:dev . >/dev/null
kind load docker-image --name "$CLUSTER" pingora-gw-controller:dev pingora-gw-proxy:dev gw-conformance:dev >/dev/null

kubectl apply -f deploy/kind/controller.yaml >/dev/null
kubectl -n gw-system rollout restart deploy/gw-controller >/dev/null
kubectl -n gw-system rollout status deploy/gw-controller --timeout=120s
# Proxies kept from an earlier run (base Gateways) still run the old image.
for d in $(kubectl get deploy -A -l app.kubernetes.io/name=gw-proxy -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{" "}{end}'); do
  kubectl -n "${d%%/*}" rollout restart "deploy/${d#*/}" >/dev/null
  kubectl -n "${d%%/*}" rollout status "deploy/${d#*/}" --timeout=120s >/dev/null
done

kubectl -n gw-conformance delete job conformance --ignore-not-found >/dev/null 2>&1 || true
sed "s/FEATURES/$FEATURES/" test/conformance/job.yaml | kubectl apply -f - >/dev/null
# The Job's pod appears a moment after the Job; logs work once it runs.
for _ in $(seq 90); do
  kubectl -n gw-conformance logs job/conformance --tail=1 >/dev/null 2>&1 && break
  sleep 2
done
echo "suite running; log in .kind/conformance.log"
kubectl -n gw-conformance logs -f job/conformance > .kind/conformance.log 2>&1 || true

echo
grep -E '^\s*--- (PASS|FAIL|SKIP)' .kind/conformance.log | sed -E 's/ \([0-9.]+s\)//' | sort | uniq -c | sort -rn | head -200 || true
echo
printf 'pass %s  fail %s  skip %s\n' \
  "$(grep -cE '^\s*--- PASS' .kind/conformance.log || true)" \
  "$(grep -cE '^\s*--- FAIL' .kind/conformance.log || true)" \
  "$(grep -cE '^\s*--- SKIP' .kind/conformance.log || true)"
