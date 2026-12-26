#!/usr/bin/env bash
# WAF rules that change while the proxy runs (docs/design/waf-bundles.md):
# signs bundles, serves them, and checks what one proxy process makes of
# them, with requests going through it all the while. Needs `make build crs`
# first; builds the proxy with the waf feature.
set -euo pipefail
cd "$(dirname "$0")/../.."

cargo build --manifest-path proxy/Cargo.toml -p gw-proxy --features waf --target-dir proxy/target/waf
pids=()
tmp=$(mktemp -d)
cleanup() { kill -9 "${pids[@]}" 2>/dev/null || true; rm -rf "$tmp"; }
trap cleanup EXIT

# From when a bundle is signed, so it has to outlast the compiling, which
# takes a debug build on a busy CI machine 12 s.
TRIAL=40
key=$(bin/gw-waf-bundle keygen -out "$tmp/waf.key")
bin/gw-waf-bundle keygen -out "$tmp/other.key" >/dev/null
mkdir "$tmp/www" "$tmp/cache"
# What a rule for a new CVE looks like: denies by itself.
cat >"$tmp/cve.conf" <<'RULE'
SecRule ARGS:probe "@streq cve-2026-0001" "id:5001,phase:2,t:none,deny,status:403,log,msg:'Test CVE'"
RULE
sign() { bin/gw-waf-bundle sign -key "$tmp/waf.key" -out "$tmp/new" "$@" >/dev/null; }
# In one step: the proxy never fetches half a bundle.
publish() { mv "$tmp/new" "$tmp/www/waf.bundle"; }
serve() { python3 -m http.server 9002 --bind 127.0.0.1 -d "$tmp/www" 2>"$tmp/www.log" & pids+=($!); www_pid=$!; }

python3 test/local/echo.py 9001 & pids+=($!)
serve
bin/gw-controller -xds-listen 127.0.0.1:18000 -static test/waf/edge.yaml 2>"$tmp/controller.log" & pids+=($!)
proxy() { # cache directory, log
  GW_NODE_ID=web/edge GW_XDS_ADDRESS=http://127.0.0.1:18000 GW_LISTEN_PORTS=8080 GW_METRICS_PORT=19092 RUST_LOG=info \
    GW_WAF_CRS_DIR="$PWD/build/crs" GW_WAF_BUNDLE_URL=http://127.0.0.1:9002/waf.bundle GW_WAF_BUNDLE_KEYS="$key" \
    GW_WAF_BUNDLE_DIR="$1" GW_WAF_BUNDLE_POLL_SECONDS=1 GW_WAF_TRIAL_SECONDS=$TRIAL NO_PROXY=127.0.0.1 \
    proxy/target/waf/debug/gw-proxy >/dev/null 2>"$2" & pids+=($!)
  proxy_pid=$!
}

code() { # path
  curl -s -o /dev/null -w '%{http_code}' -H 'host: waf.example.com' -H 'user-agent: e2e' -H 'accept: */*' "localhost:8080$1"
}
until_is() { # seconds, expected, command...: waits for its output
  local end=$((SECONDS + $1)) want=$2 got=; shift 2
  while got=$("$@" || true); [[ $got != "$want" && $SECONDS -lt $end ]]; do sleep 0.2; done
  echo "$got"
}
fail=0
check() { # description, expected, actual
  if [[ "$3" == "$2" ]]; then echo "ok    $1"; else echo "FAIL  $1: want '$2', got '$3'"; fail=1; fi
}
metric() { curl -s localhost:19092/metrics | grep -F "$1" | awk '{print $2}' | grep . || echo none; }
version() { # state: which rules
  curl -s localhost:19092/metrics | sed -n "s/^gw_waf_rule_set_created_timestamp_seconds{state=\"$1\",source=\"\([a-z]*\)\",version=\"\([^\"]*\)\"}.*/\1 \2/p" | grep . || echo none
}
some() { [[ $(metric "$1") =~ ^[1-9] ]] && echo yes || echo no; }

cve='/?probe=cve-2026-0001'
sqli='/?q=1%20UNION%20SELECT%20password%20FROM%20users--'
crs=$(cat build/crs/VERSION)

proxy "$tmp/cache" "$tmp/proxy.log"
check "no bundle yet: the image's rules serve" 403 "$(until_is 20 403 code "$sqli")"
check "metrics: the image's rules" "image $crs" "$(version active)"
check "the CVE is not known yet" 200 "$(code "$cve")"

# Requests throughout: none may fail while rules change. Every other one is
# the CVE's: a trial looks at a sample only, which has to have some.
(while :; do code '/?q=books'; echo; code "$cve" >/dev/null; done) >"$tmp/load" 2>/dev/null & pids+=($!); load_pid=$!

sign -version urgent-1 -add "$tmp/cve.conf" -urgent; publish
check "an urgent bundle is in force at once" 403 "$(until_is 30 403 code "$cve")"
# Its rules reach one policy after another; the metrics follow the last.
check "metrics: its rules" "bundle urgent-1" "$(until_is 30 'bundle urgent-1' version active)"
check "the other rules still are" 403 "$(code "$sqli")"

sign -version plain-2; publish
check "a bundle is tried out first" "bundle plain-2" "$(until_is 30 'bundle plain-2' version trial)"
check "the rules in force decide meanwhile" 403 "$(code "$cve")"
check "the difference is counted" yes "$(until_is 15 yes some 'gw_waf_trial_requests_total{result="no_longer_denied"}')"
check "requests with the same verdict too" yes "$(until_is 15 yes some 'gw_waf_trial_requests_total{result="same"}')"
check "in force after the trial" 200 "$(until_is $((TRIAL + 4)) 200 code "$cve")"
# As above: the route can have its new rules before the last policy does.
check "metrics: no trial any more" none "$(until_is 30 none version trial)"

refused() { # description, reason in the log
  check "$1" yes "$(until_is 15 yes bash -c "grep -q 'rule bundle refused.*$2' '$tmp/proxy.log' && echo yes")"
}
sign -version old-3 -add "$tmp/cve.conf" -urgent; mv "$tmp/new" "$tmp/old"
sleep 1.1
sign -version good-4 -urgent; publish
check "a newer one" "bundle good-4" "$(until_is 30 'bundle good-4' version active)"
cp "$tmp/old" "$tmp/new"; publish
refused "an older bundle is refused" 'old-3: signed before'
sleep 1.1
bin/gw-waf-bundle sign -key "$tmp/other.key" -version other-5 -add "$tmp/cve.conf" -urgent -out "$tmp/new" >/dev/null; publish
refused "one signed with another key is refused" 'no signature by a key'
echo 'SecRule ARGS "@rx (?<=a)b" "id:5002,phase:2,deny"' >"$tmp/dead.conf"
sign -version dead-6 -add "$tmp/dead.conf" -urgent; publish
refused "a rule that could never match is refused" 'dead-6: rule 5002'
echo 'SecAction "id:5003,phase:1,deny"' >"$tmp/all.conf"
sign -version all-7 -add "$tmp/all.conf" -urgent; publish
refused "rules that deny everything are refused" 'all-7: the rules deny a plain request'
check "the last good rules are in force" "bundle good-4" "$(version active)"
check "metrics: refused" yes "$(some 'gw_waf_bundle_fetches_total{result="refused"}')"

kill "$load_pid"; wait "$load_pid" 2>/dev/null || true
check "no request failed meanwhile" "" "$(head -n -1 "$tmp/load" | sort | uniq -c | grep -v ' 200$' || true)"
echo "      ($(wc -l <"$tmp/load") requests)"
check "one process all the while" yes "$(kill -0 "$proxy_pid" 2>/dev/null && echo yes || echo no)"

sleep 1.1
sign -version urgent-8 -add "$tmp/cve.conf" -urgent; publish
check "a good one after refused ones" 403 "$(until_is 30 403 code "$cve")"
# For all policies, and kept for a restart.
until_is 30 'bundle urgent-8' version active >/dev/null

# A container that restarts while nobody serves bundles.
kill -9 "$www_pid" "$proxy_pid"; wait "$www_pid" "$proxy_pid" 2>/dev/null || true
proxy "$tmp/cache" "$tmp/proxy2.log"
until_is 20 200 code '/?q=books' >/dev/null
check "after a restart the last rules are in force" 403 "$(code "$cve")"
# A new pod: nothing kept, and the bundle is there.
kill -9 "$proxy_pid"; wait "$proxy_pid" 2>/dev/null || true
serve
until_is 5 200 curl -s -o /dev/null -w '%{http_code}' localhost:9002/waf.bundle >/dev/null
proxy "$tmp/cache2" "$tmp/proxy3.log"
until_is 20 200 code '/?q=books' >/dev/null
check "a new pod starts with the bundle" 403 "$(code "$cve")"

if [[ $fail != 0 ]]; then
  echo "--- proxy"; grep -v 'waf denied\|waf trial: would' "$tmp/proxy.log" | tail -40
fi
exit $fail
