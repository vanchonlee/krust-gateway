#!/usr/bin/env bash
# Runs the controller (static mode, test/waf/edge.yaml), a proxy built with
# the waf feature and an echo backend locally, then checks that each route
# rule gets the WAFPolicy meant for it. Needs `make build crs` first; builds
# the proxy with the waf feature.
set -euo pipefail
cd "$(dirname "$0")/../.."

cargo build --manifest-path proxy/Cargo.toml -p gw-proxy --features waf --target-dir proxy/target/waf
cargo build --manifest-path proxy/Cargo.toml -p gw-proxy
pids=()
tmp=$(mktemp -d)
cleanup() { kill -9 "${pids[@]}" 2>/dev/null || true; rm -rf "$tmp"; }
trap cleanup EXIT

python3 test/local/echo.py 9001 & pids+=($!)
bin/gw-controller -xds-listen 127.0.0.1:18000 -static test/waf/edge.yaml 2>"$tmp/controller.log" & pids+=($!)
proxy() { # binary, CRS directory, log
  GW_NODE_ID=web/edge GW_XDS_ADDRESS=http://127.0.0.1:18000 GW_LISTEN_PORTS=8080 RUST_LOG=info GW_WAF_CRS_DIR="$2" \
    "$1" >/dev/null 2>"$3" & pids+=($!)
  proxy_pid=$!
}
proxy proxy/target/waf/debug/gw-proxy "$PWD/build/crs" "$tmp/proxy.log"

code() { # host, then curl arguments
  local host=$1; shift
  curl -s -o /dev/null -w '%{http_code}' -H "host: $host" -H 'user-agent: e2e' -H 'accept: */*' "$@"
}
ready() { # host whose route has no WAF, or one that compiles
  for _ in $(seq 100); do
    [[ $(code "$1" localhost:8080/) == 200 ]] && return
    sleep 0.2
  done
}
ready waf.example.com

fail=0
check() { # description, expected, actual
  if [[ "$3" == "$2" ]]; then echo "ok    $1"; else echo "FAIL  $1: want '$2', got '$3'"; fail=1; fi
}
sqli='q=1%20UNION%20SELECT%20password%20FROM%20users--'
check "clean request passes" 200 "$(code waf.example.com 'localhost:8080/?q=books')"
check "Gateway policy denies SQL injection" 403 "$(code waf.example.com "localhost:8080/?$sqli")"
check "rule policy (SQL, Java, Unix) denies SQL injection" 403 "$(code waf.example.com "localhost:8080/api?$sqli")"
check "rule policy denies it in a form body" 403 \
  "$(code waf.example.com -d "${sqli//%20/+}" localhost:8080/api)"
check "rule policy passes a clean form body" 200 "$(code waf.example.com -d 'q=books' localhost:8080/api)"
check "exclusion: SQL rules skip ARGS:q" 200 "$(code waf.example.com "localhost:8080/search?$sqli")"
check "exclusion: other arguments still checked" 403 \
  "$(code waf.example.com "localhost:8080/search?${sqli/q=/r=}")"
check "DetectionOnly passes" 200 "$(code waf.example.com "localhost:8080/watch?$sqli")"
check "Disabled on a route passes" 200 "$(code legacy.example.com "localhost:8080/?$sqli")"
sleep 0.5
check "DetectionOnly logs what it would deny" 1 "$(grep -c 'waf would deny GET /watch' "$tmp/proxy.log" || true)"
check "four profiles compiled" 4 "$(grep -c 'waf profile .* rules, paranoia level' "$tmp/proxy.log" || true)"
check "the older policy for legacy is accepted" 1 \
  "$(grep -c 'policy=web/legacy condition=Accepted status=true' "$tmp/controller.log" || true)"
check "the newer one is Conflicted" 1 \
  "$(grep -c 'policy=web/legacy-too condition=Accepted status=false reason=Conflicted' "$tmp/controller.log" || true)"

# Fail closed: a rule whose profile is not compiled is answered 503, a
# route without a policy is served.
restart() { # binary, CRS directory
  kill -9 "$proxy_pid"; wait "$proxy_pid" 2>/dev/null || true
  proxy "$1" "$2" "$tmp/proxy2.log"
  ready legacy.example.com
}
restart proxy/target/waf/debug/gw-proxy "$tmp/no-such-dir"
check "no rule set: 503" 503 "$(code waf.example.com 'localhost:8080/?q=books')"
check "no rule set: Disabled route still served" 200 "$(code legacy.example.com 'localhost:8080/?q=books')"
check "no rule set: logged" yes "$(grep -q 'waf profile .*no-such-dir/rules' "$tmp/proxy2.log" && echo yes || echo no)"
restart proxy/target/debug/gw-proxy "$PWD/build/crs"
check "no waf feature: 503" 503 "$(code waf.example.com 'localhost:8080/?q=books')"
check "no waf feature: Disabled route still served" 200 "$(code legacy.example.com 'localhost:8080/?q=books')"

if [[ $fail != 0 ]]; then
  echo "--- controller"; tail -30 "$tmp/controller.log"
  echo "--- proxy"; tail -30 "$tmp/proxy.log"
fi
exit $fail
