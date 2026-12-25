#!/usr/bin/env bash
# Moves the pinned Core Rule Set (build/fetch-crs.sh, and its tests in
# test/waf/crs-regression.sh) to VERSION, or without one to the newest patch
# release of the pinned minor line (4.25, an LTS line: fixes, no new rules
# for a feature). Does nothing when that is what is pinned.
#
# The archive must be signed by the Core Rule Set's release key,
# build/crs-release-key.asc, whose fingerprint is in the project's
# SECURITY.md. .github/workflows/crs-update.yaml runs this every day.
#
# Usage: build/update-crs.sh [VERSION]
set -euo pipefail
cd "$(dirname "$0")/.."

REPO=https://github.com/coreruleset/coreruleset
FINGERPRINT=36006F0E0BA167832158821138EEACA1AB8A6E72

pinned=$(sed -n 's/^VERSION=//p' build/fetch-crs.sh)
tags=$(git ls-remote --tags "$REPO.git")
version=${1:-$(grep -oE "refs/tags/v${pinned%.*}\.[0-9]+$" <<<"$tags" | sed 's|refs/tags/v||' | sort -V | tail -1)}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not a version: '$version'" >&2; exit 1; }
if [[ $version == "$pinned" ]]; then
  echo "Core Rule Set $pinned is up to date"
  exit 0
fi
# An annotated tag's commit is on its ^{} line.
commit=$(awk -v t="refs/tags/v$version" '$2 == t {c = $1} $2 == t "^{}" {p = $1} END {print p ? p : c}' <<<"$tags")
[[ -n $commit ]] || { echo "no tag v$version" >&2; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
url="$REPO/releases/download/v$version/coreruleset-$version-minimal.tar.gz"
curl -fsSL --retry 3 -o "$tmp/crs.tar.gz" "$url"
curl -fsSL --retry 3 -o "$tmp/crs.tar.gz.asc" "$url.asc"
mkdir -m 700 "$tmp/gpg"
gpg --homedir "$tmp/gpg" --batch --quiet --import build/crs-release-key.asc
gpg --homedir "$tmp/gpg" --batch --status-fd 1 --verify "$tmp/crs.tar.gz.asc" "$tmp/crs.tar.gz" >"$tmp/status" 2>"$tmp/gpg.log" &&
  grep -qE "^\[GNUPG:\] VALIDSIG .*\b$FINGERPRINT$" "$tmp/status" ||
  { echo "v$version is not signed by $FINGERPRINT" >&2; cat "$tmp/gpg.log" >&2; exit 1; }
sha256=$(sha256sum "$tmp/crs.tar.gz" | cut -d' ' -f1)

sed -i "s/^VERSION=.*/VERSION=$version/; s/^SHA256=.*/SHA256=$sha256/" build/fetch-crs.sh
sed -i "s/^CRS_VERSION=.*/CRS_VERSION=$version/; s/^CRS_COMMIT=.*/CRS_COMMIT=$commit/" test/waf/crs-regression.sh
echo "Core Rule Set $pinned -> $version"
