#!/usr/bin/env bash
# Makes the key that .github/workflows/waf-rules.yaml signs rule bundles
# with. Run once, by someone who administers the repository, with `gh`
# signed in and Go installed:
#
#   build/waf-rules-key.sh
#
# The private key goes into the GitHub environment "waf-rules", which only
# workflows on main can use, and is kept nowhere else. The public key goes
# into build/waf-rules.pub: commit it. A lost key is replaced by a new one;
# proxies need its public key before bundles signed with it.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ -e build/waf-rules.pub ]]; then
  echo "build/waf-rules.pub exists: proxies trust that key. Move it away first to replace it." >&2
  exit 1
fi
repo=$(gh repo view --json nameWithOwner --jq .nameWithOwner)
echo "Repository: $repo"
gh api -X PUT "repos/$repo/environments/waf-rules" --input - >/dev/null <<'JSON'
{"deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}}
JSON
policies="repos/$repo/environments/waf-rules/deployment-branch-policies"
if [[ -z $(gh api "$policies" --jq '.branch_policies[] | select(.name == "main") | .name') ]]; then
  gh api -X POST "$policies" -f name=main >/dev/null
fi

tmp=$(mktemp -d)
trap 'rm -f "$tmp/waf.key" "$tmp/waf.pub"; rmdir "$tmp"' EXIT
go -C controller run ./cmd/gw-waf-bundle keygen -out "$tmp/waf.key" >"$tmp/waf.pub"
gh secret set WAF_RULES_KEY --repo "$repo" --env waf-rules <"$tmp/waf.key"
cp "$tmp/waf.pub" build/waf-rules.pub
echo "Public key, in build/waf-rules.pub (commit it): $(cat build/waf-rules.pub)"
