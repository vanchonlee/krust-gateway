#!/usr/bin/env bash
# Runs the Gateway API conformance suite on a local kind cluster:
# creates or reuses the cluster, installs the Gateway API CRDs, builds and
# loads the images, installs the Helm chart, and runs the suite as a Job.
# The log goes to .kind/conformance.log, the summary to stdout.
#
# CARGO_BUILD_JOBS, when set, limits the proxy image build's parallel jobs.
#
# kubectl, helm and kind only ever use .kind/kubeconfig, never the default
# kubeconfig or any other cluster.
set -euo pipefail
cd "$(dirname "$0")/../.."

CLUSTER=pingora-gw
mkdir -p .kind
export KUBECONFIG="$PWD/.kind/kubeconfig"

# Extended features the implementation claims. Core features of the
# profiles in job.yaml are always tested.
FEATURES=$(paste -sd, - <<'LIST'
GatewayPort8080
GatewayHTTPListenerIsolation
GatewayRouteHostnameIntersectionPrecedence
ListenerSet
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
HTTPRouteCORS
GatewayFrontendClientCertificateValidation
GatewayFrontendClientCertificateValidationInsecureFallback
HTTPRouteBackendProtocolH2C
HTTPRouteBackendProtocolWebSocket
HTTPRouteRequestMirror
HTTPRouteRequestMultipleMirrors
HTTPRouteRequestPercentageMirror
GRPCRouteNamedRouteRule
GRPCRouteRequestHeaderModifier
BackendTLSPolicy
BackendTLSPolicySANValidation
TLSRouteModeTerminate
TLSRouteModeMixed
TCPRoute
UDPRoute
GatewayInfrastructure
GatewayStaticAddresses
GatewayAddressEmpty
GatewayBackendClientCertificate
GatewayHTTPSListenerDetectMisdirectedRequests
LIST
)

if ! kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
  kind create cluster --name "$CLUSTER" --kubeconfig "$KUBECONFIG" --wait 120s
fi
kubectl config use-context "kind-$CLUSTER" >/dev/null

GWAPI=$(go -C controller list -m -f '{{.Dir}}' sigs.k8s.io/gateway-api)
kubectl apply --server-side -f "$GWAPI/config/crd/standard" >/dev/null

echo "building images"
ARCH=$(go env GOARCH)
CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go -C controller build -o "$PWD/bin/linux/$ARCH/gw-controller" ./cmd/gw-controller
(cd test/conformance && CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go test -c -o "$OLDPWD/bin/linux/conformance.test" .)
docker build -q -f build/controller.Dockerfile -t pingora-gateway-controller:dev . >/dev/null
(cd proxy && cargo vendor --locked --versioned-dirs vendor >/dev/null 2>&1)
docker build -q ${CARGO_BUILD_JOBS:+--build-arg CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS} -f build/proxy.Dockerfile -t pingora-gateway-proxy:dev . >/dev/null
docker build -q -f build/conformance.Dockerfile -t gw-conformance:dev . >/dev/null
kind load docker-image --name "$CLUSTER" pingora-gateway-controller:dev pingora-gateway-proxy:dev gw-conformance:dev >/dev/null

# The released chart, with the images loaded above instead of GHCR's.
helm upgrade --install pingora-gateway charts/pingora-gateway --kube-context "kind-$CLUSTER" \
  --namespace pingora-gateway-system --create-namespace \
  --set image.repository=pingora-gateway-controller,image.tag=dev,image.pullPolicy=Never \
  --set proxy.image.repository=pingora-gateway-proxy,proxy.image.tag=dev >/dev/null
# Same tag, new image: restart to pick it up.
kubectl -n pingora-gateway-system rollout restart deploy/pingora-gateway-controller >/dev/null
kubectl -n pingora-gateway-system rollout status deploy/pingora-gateway-controller --timeout=120s
# Proxies kept from an earlier run (base Gateways) still run the old image.
for d in $(kubectl get deploy -A -l app.kubernetes.io/name=gw-proxy -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{" "}{end}'); do
  kubectl -n "${d%%/*}" rollout restart "deploy/${d#*/}" >/dev/null
  kubectl -n "${d%%/*}" rollout status "deploy/${d#*/}" --timeout=120s >/dev/null
done

kubectl -n gw-conformance delete job conformance --ignore-not-found >/dev/null 2>&1 || true
sed "s/FEATURES/$FEATURES/" test/conformance/job.yaml | kubectl apply -f - >/dev/null
# The Job's pod appears a moment after the Job; logs work once its container
# has started. `kubectl logs` can succeed earlier, while the image is still
# being set up, and then return at once, so wait for the phase instead.
for _ in $(seq 150); do
  case "$(kubectl -n gw-conformance get pod -l job-name=conformance -o jsonpath='{.items[0].status.phase}' 2>/dev/null)" in
    Running|Succeeded|Failed) break ;;
  esac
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
