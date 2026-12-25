#!/usr/bin/env bash
# Runs the OWASP Core Rule Set's regression tests (go-ftw) through the
# proxy, built with the waf feature, as the Core Rule Set's own CI runs them
# against ModSecurity: paranoia level 4, DetectionOnly, each test checked
# by the rule IDs the proxy logs. Request rules only: the proxy does not
# inspect responses.
#
# A test that fails must be in test/waf/crs-known-failures.txt, with the
# reason; one listed there that passes must be taken out. Needs `make build`
# and network the first time (the tests, go-ftw and the albedo backend are
# fetched into .waf-regression, each pinned).
set -euo pipefail
cd "$(dirname "$0")/../.."

CRS_VERSION=4.25.3
CRS_COMMIT=4e35c7cbd92487a2c98d5dda0ed8178965f24775
FTW_VERSION=2.1.0
ALBEDO_VERSION=0.3.0
case $(uname -m) in
  x86_64)
    ARCH=amd64
    FTW_SHA256=ce873a6b1369b2b565e87e882972de9d0995d0e1f48565dfcc2be9fdb3c2cd0f
    ALBEDO_SHA256=7b6408cd64935662a4d6ff8755d43ca06b57b39ff4f260e7c45c90acc33ba0b5 ;;
  aarch64 | arm64)
    ARCH=arm64
    FTW_SHA256=c5942c1f270ff02abac42129ce59b2af66984e22d058e2effce92b41b1d3153b
    ALBEDO_SHA256=c74f63f28f3e763b888f433c78888e4a928796d07d44e4edf3d53c8d07302e44 ;;
  *) echo "unsupported machine $(uname -m)" >&2; exit 1 ;;
esac

cache=$PWD/.waf-regression
mkdir -p "$cache"
# A release asset, checked against its SHA-256, unpacked into $cache/$1.
fetch() { # name, url, sha256
  [[ -x $cache/$1 ]] && return
  local t; t=$(mktemp -d)
  curl -fsSL --retry 3 -o "$t/a.tar.gz" "$2"
  echo "$3  $t/a.tar.gz" | sha256sum -c --quiet -
  tar -xzf "$t/a.tar.gz" -C "$t" "$1"
  mv "$t/$1" "$cache/$1"
  rm -rf "$t"
}
fetch ftw "https://github.com/coreruleset/go-ftw/releases/download/v$FTW_VERSION/ftw_${FTW_VERSION}_linux_$ARCH.tar.gz" "$FTW_SHA256"
fetch albedo "https://github.com/coreruleset/albedo/releases/download/v$ALBEDO_VERSION/albedo_${ALBEDO_VERSION}_linux_$ARCH.tar.gz" "$ALBEDO_SHA256"
if [[ ! -d $cache/crs-$CRS_VERSION ]]; then
  git -c advice.detachedHead=false clone -q --depth 1 --branch "v$CRS_VERSION" https://github.com/coreruleset/coreruleset.git "$cache/crs-tmp"
  [[ $(git -C "$cache/crs-tmp" rev-parse HEAD) == "$CRS_COMMIT" ]] || { echo "v$CRS_VERSION is not $CRS_COMMIT" >&2; exit 1; }
  mv "$cache/crs-tmp" "$cache/crs-$CRS_VERSION"
fi
build/fetch-crs.sh
[[ $(cat build/crs/VERSION) == "$CRS_VERSION" ]] || { echo "build/crs is not $CRS_VERSION" >&2; exit 1; }
cargo build -q --manifest-path proxy/Cargo.toml -p gw-proxy --features waf --target-dir proxy/target/waf

pids=()
tmp=$(mktemp -d)
cleanup() { kill "${pids[@]}" 2>/dev/null || true; wait 2>/dev/null || true; rm -rf "$tmp"; }
trap cleanup EXIT

# The settings of the Core Rule Set's test setup (tests/docker-compose.yml),
# and a rule that logs go-ftw's marker header.
cp -r build/crs "$tmp/crs"
cat >> "$tmp/crs/crs-setup.conf" <<'EOF'
SecAction "id:900320,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',setvar:tx.arg_length=400"
SecAction "id:900330,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',setvar:tx.total_arg_length=6400"
SecAction "id:900340,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',setvar:tx.max_file_size=64100"
SecAction "id:900350,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',setvar:tx.combined_file_sizes=65535"
SecAction "id:900950,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',setvar:tx.crs_validate_utf8_encoding=1"
SecRule REQUEST_HEADERS:X-CRS-Test "@rx ^.*$" "id:999999,phase:1,pass,t:none,log,msg:'X-CRS-Test %{MATCHED_VAR}'"
EOF
cat > "$tmp/edge.yaml" <<'EOF'
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {namespace: web, name: edge}
spec:
  gatewayClassName: krust
  listeners:
  - {name: http, port: 18080, protocol: HTTP}
---
apiVersion: v1
kind: Service
metadata: {namespace: web, name: albedo}
spec:
  ports: [{name: http, port: 80, targetPort: 19001}]
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {namespace: web, name: albedo-1, labels: {kubernetes.io/service-name: albedo}}
addressType: IPv4
ports: [{name: http, port: 19001}]
endpoints:
- addresses: [127.0.0.1]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {namespace: web, name: all}
spec:
  parentRefs: [{name: edge}]
  rules:
  - backendRefs: [{name: albedo, port: 80}]
---
apiVersion: gateway.krust.io/v1alpha1
kind: WAFPolicy
metadata: {namespace: web, name: edge}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: Gateway, name: edge}]
  mode: DetectionOnly
  paranoiaLevel: 4
EOF
cat > "$tmp/ftw.yaml" <<EOF
logfile: $tmp/proxy.log
logmarkerheadername: X-CRS-Test
testoverride:
  input:
    dest_addr: 127.0.0.1
    port: 18080
EOF

# Some tests look for ModSecurity's log line, 'Warning. ... [id "932220"]',
# to tell a match from "PCRE limits exceeded", which names the rule too. The
# proxy logs a rule only when it matched, so they are read as expect_ids.
cp -r "$cache/crs-$CRS_VERSION/tests/regression/tests" "$tmp/tests"
grep -rlF 'Warning\. .*' "$tmp/tests" | xargs -r sed -i -E \
  "s/^( *)match_regex: .*Warning\\\\+\. \.\*\\\\+\[id \\\\?\"([0-9]+)\\\\?\"\\\\+\].*$/\1expect_ids: [\2]/"

"$cache/albedo" --port 19001 >/dev/null 2>&1 & pids+=($!)
bin/gw-controller -xds-listen 127.0.0.1:18100 -static "$tmp/edge.yaml" 2>"$tmp/controller.log" & pids+=($!)
GW_NODE_ID=web/edge GW_XDS_ADDRESS=http://127.0.0.1:18100 GW_LISTEN_PORTS=18080 GW_METRICS_PORT=19091 \
  GW_WAF_CRS_DIR="$tmp/crs" RUST_LOG=info,gw_proxy::waf=debug \
  proxy/target/waf/debug/gw-proxy >/dev/null 2>"$tmp/proxy.log" & pids+=($!)
for _ in $(seq 100); do
  [[ $(curl -s -o /dev/null -w '%{http_code}' -H 'X-CRS-Test: ready' localhost:18080/) == 200 ]] && grep -q 'X-CRS-Test ready' "$tmp/proxy.log" && break
  sleep 0.3
done

# Response rules (950-959, 980) are left out: responses are not inspected.
"$cache/ftw" run --config "$tmp/ftw.yaml" -d "$tmp/tests" \
  -e '^(95[0-9]|980)' --show-failures-only >"$tmp/ftw.out" 2>&1 || true
grep -E 'run [0-9]+ total|skipped' "$tmp/ftw.out" || { cat "$tmp/ftw.out"; exit 1; }

failed=$(grep -oE 'failed to run: \[.*\]' "$tmp/ftw.out" | grep -oE '[0-9]+-[0-9]+' | sort -u || true)
known=$(grep -vE '^\s*(#|$)' test/waf/crs-known-failures.txt | awk '{print $1}' | sort -u)
new=$(comm -23 <(echo "$failed") <(echo "$known") | grep . || true)
fixed=$(comm -13 <(echo "$failed") <(echo "$known") | grep . || true)
echo "failed: $(echo "$failed" | grep -c . || true), all known: $([[ -z $new ]] && echo yes || echo no)"
status=0
if [[ -n $new ]]; then
  echo "New failures, not in test/waf/crs-known-failures.txt:"; echo "$new" | sed 's/^/  /'; status=1
fi
if [[ -n $fixed ]]; then
  echo "Listed in test/waf/crs-known-failures.txt but passing now; take them out:"; echo "$fixed" | sed 's/^/  /'; status=1
fi
exit $status
