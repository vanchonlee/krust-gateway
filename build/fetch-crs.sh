#!/usr/bin/env bash
# Fetches the OWASP Core Rule Set the proxy image ships into build/crs, for
# build/proxy.Dockerfile, which builds without network. The release is
# pinned by its SHA-256; a release that does not match is refused.
set -euo pipefail

VERSION=4.25.0
SHA256=409a0da1f4daed0719150fcee5173c351e08ffa33b5b2f8936f30968b3ad4ff0
URL="https://github.com/coreruleset/coreruleset/releases/download/v${VERSION}/coreruleset-${VERSION}-minimal.tar.gz"

root=$(cd "$(dirname "$0")/.." && pwd)
dest="$root/build/crs"
if [[ -f "$dest/VERSION" && "$(cat "$dest/VERSION")" == "$VERSION" ]]; then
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
echo "$VERSION" > "$tmp/out/VERSION"
rm -rf "$dest"
mv "$tmp/out" "$dest"
