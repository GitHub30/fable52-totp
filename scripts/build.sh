#!/usr/bin/env bash
# Assemble the static app into dist/ (served by the Cloudflare Worker's [assets]).
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf dist
mkdir dist
cp -r index.html 404.html styles.css sw.js manifest.webmanifest robots.txt sitemap.xml llms.txt _headers js vendor icons dist/
# Stamp the service worker so each deploy precaches a fresh, consistent app shell.
VERSION="$(git rev-parse --short=12 HEAD 2>/dev/null || date +%s)"
if [ -n "$(git status --porcelain 2>/dev/null)" ]; then VERSION="$VERSION-$(date +%s)"; fi
sed -i "s/const VERSION = 'dev';/const VERSION = '$VERSION';/" dist/sw.js
grep -q "const VERSION = '$VERSION';" dist/sw.js
echo "built dist/ ($VERSION)"
