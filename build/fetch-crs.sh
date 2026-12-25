#!/usr/bin/env bash
# Fetches the OWASP Core Rule Set the proxy image ships into build/crs, for
# build/proxy.Dockerfile, which builds without network. The release is
# pinned by its SHA-256; a release that does not match is refused.
# build/update-crs.sh moves the pin to a new release.
set -euo pipefail

VERSION=4.25.3
SHA256=1cadbaa1fd9b916d0f55a7645a64912695bbfaa9468700c41e4dae01c96dc3c7
URL="https://github.com/coreruleset/coreruleset/releases/download/v${VERSION}/coreruleset-${VERSION}-minimal.tar.gz"
# ModSecurity's code page map, which its modsecurity.conf loads with
# SecUnicodeMapFile: without it urlDecodeUni does not map %uff0e to ".".
UNICODE_MAP_URL=https://raw.githubusercontent.com/owasp-modsecurity/ModSecurity/v3.0.17/unicode.mapping
UNICODE_MAP_SHA256=5e4500ef82e45c49d8edd9513648939710d6c8cc2d5997513b32866dc5d9be23

root=$(cd "$(dirname "$0")/.." && pwd)
dest="$root/build/crs"
if [[ -f "$dest/VERSION" && "$(cat "$dest/VERSION")" == "$VERSION" && -f "$dest/unicode.mapping" ]]; then
  exit 0
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 3 -o "$tmp/crs.tar.gz" "$URL"
echo "$SHA256  $tmp/crs.tar.gz" | sha256sum -c --quiet -
tar -xzf "$tmp/crs.tar.gz" -C "$tmp"

src="$tmp/coreruleset-$VERSION"
mkdir -p "$tmp/out"
cp -r "$src/rules" "$src/LICENSE" "$tmp/out/"
# The proxy includes crs-setup.conf; the example's defaults are CRS's own.
cp "$src/crs-setup.conf.example" "$tmp/out/crs-setup.conf"
curl -fsSL --retry 3 -o "$tmp/out/unicode.mapping" "$UNICODE_MAP_URL"
echo "$UNICODE_MAP_SHA256  $tmp/out/unicode.mapping" | sha256sum -c --quiet -
echo "$VERSION" > "$tmp/out/VERSION"
rm -rf "$dest"
mv "$tmp/out" "$dest"
