#!/usr/bin/env bash
# Runs the Gateway API conformance suite on a local kind cluster:
# creates or reuses the cluster, installs the Gateway API CRDs, builds and
# loads the images, installs the Helm chart, and runs the suite as a Job.
# The log goes to .kind/conformance.log, the summary to stdout.
#
# CARGO_BUILD_JOBS, when set, limits the proxy image build's parallel jobs.
# CONTROLLER_IMAGE and PROXY_IMAGE, when set, are used instead of building
# the images: local images, or pulled (e.g. a release's on GHCR).
# CONFORMANCE_VERSION is the implementation version in the report; default
# `git describe`.
#
# The report the suite writes goes to .kind/conformance-report.yaml. The
# script fails when a test fails or none passes.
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
(cd test/conformance && CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go test -c -o "$OLDPWD/bin/linux/conformance.test" .)
docker build -q -f build/conformance.Dockerfile -t gw-conformance:dev . >/dev/null
if [[ -z "${CONTROLLER_IMAGE:-}" ]]; then
  CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go -C controller build -o "$PWD/bin/linux/$ARCH/gw-controller" ./cmd/gw-controller
  docker build -q -f build/controller.Dockerfile -t pingora-gateway-controller:dev . >/dev/null
  CONTROLLER_IMAGE=pingora-gateway-controller:dev
fi
if [[ -z "${PROXY_IMAGE:-}" ]]; then
  (cd proxy && cargo vendor --locked --versioned-dirs vendor >/dev/null 2>&1)
  docker build -q ${CARGO_BUILD_JOBS:+--build-arg CARGO_BUILD_JOBS=$CARGO_BUILD_JOBS} -f build/proxy.Dockerfile -t pingora-gateway-proxy:dev . >/dev/null
  PROXY_IMAGE=pingora-gateway-proxy:dev
fi
# A pulled image is a multi-platform index of which Docker has only this
# platform, and kind imports all platforms of what it is given, so it would
# fail on the missing ones. Load a copy for this platform only instead: the
# same layers under a local name.
local_copy() {
  local image=$1 name=$2
  if docker image inspect "$image" >/dev/null 2>&1 && [[ $image != */* ]]; then
    echo "$image"; return
  fi
  docker pull -q --platform "linux/$ARCH" "$image" >/dev/null
  echo "FROM $image" | docker build -q --platform "linux/$ARCH" -t "$name:local" - >/dev/null
  echo "$name:local"
}
CONTROLLER_IMAGE=$(local_copy "$CONTROLLER_IMAGE" pingora-gateway-controller)
PROXY_IMAGE=$(local_copy "$PROXY_IMAGE" pingora-gateway-proxy)
kind load docker-image --name "$CLUSTER" "$CONTROLLER_IMAGE" "$PROXY_IMAGE" gw-conformance:dev >/dev/null

# The chart of this checkout, with the images loaded above. Helm installs
# its CRDs only on first install, so apply them for a reused cluster.
kubectl apply --server-side -f charts/pingora-gateway/crds >/dev/null
helm upgrade --install pingora-gateway charts/pingora-gateway --kube-context "kind-$CLUSTER" \
  --namespace pingora-gateway-system --create-namespace \
  --set image.repository="${CONTROLLER_IMAGE%:*}",image.tag="${CONTROLLER_IMAGE##*:}",image.pullPolicy=Never \
  --set proxy.image.repository="${PROXY_IMAGE%:*}",proxy.image.tag="${PROXY_IMAGE##*:}" >/dev/null
# Same tag, new image: restart to pick it up.
kubectl -n pingora-gateway-system rollout restart deploy/pingora-gateway-controller >/dev/null
kubectl -n pingora-gateway-system rollout status deploy/pingora-gateway-controller --timeout=120s
# Proxies kept from an earlier run (base Gateways) still run the old image.
for d in $(kubectl get deploy -A -l app.kubernetes.io/name=gw-proxy -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{" "}{end}'); do
  kubectl -n "${d%%/*}" rollout restart "deploy/${d#*/}" >/dev/null
  kubectl -n "${d%%/*}" rollout status "deploy/${d#*/}" --timeout=120s >/dev/null
done

kubectl -n gw-conformance delete job conformance --ignore-not-found >/dev/null 2>&1 || true
# The suite writes its report to a directory of the kind node, copied out
# when it is done. Its image runs as non-root.
REPORT_DIR=/var/gw-conformance-report
docker exec "$CLUSTER-control-plane" sh -c "rm -rf $REPORT_DIR && mkdir -m 777 $REPORT_DIR"
VERSION=${CONFORMANCE_VERSION:-$(git describe --tags --always --dirty)}
sed -e "s|FEATURES|$FEATURES|" -e "s|IMPLEMENTATION_VERSION|$VERSION|" -e "s|REPORT_DIR|$REPORT_DIR|" \
  test/conformance/job.yaml | kubectl apply -f - >/dev/null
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
top() { grep -cE "^    --- $1: TestConformance/[^/ ]+ " .kind/conformance.log || true; }
pass=$(top PASS) fail=$(top FAIL) skip=$(top SKIP)
printf 'tests: pass %s  fail %s  skip %s (subtests: pass %s  fail %s)\n' "$pass" "$fail" "$skip" \
  "$(grep -cE '^\s*--- PASS' .kind/conformance.log || true)" \
  "$(grep -cE '^\s*--- FAIL' .kind/conformance.log || true)"
rm -f .kind/conformance-report.yaml
if docker cp "$CLUSTER-control-plane:$REPORT_DIR/report.yaml" .kind/conformance-report.yaml >/dev/null 2>&1; then
  echo "report: .kind/conformance-report.yaml (version $VERSION)"
else
  echo "no report written"
fi
[[ "$fail" == 0 && "$pass" != 0 && -s .kind/conformance-report.yaml ]]
