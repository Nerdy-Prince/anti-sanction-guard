#!/usr/bin/env bash
# Build a distributable zip of AntiSanction Guard v3 (unpacked-extension bundle).
#   ./scripts/package.sh
# Output: dist/anti-sanction-guard-vX.Y.Z.zip
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VER="$(node -p "require('./package.json').version")"
OUT_DIR="dist"
OUT="$OUT_DIR/anti-sanction-guard-v$VER.zip"
mkdir -p "$OUT_DIR"
rm -f "$OUT"

zip -rq "$OUT" \
  manifest.json background.js popup.html popup.css popup.js \
  options.html options.css options.js signature.css theme.css theme.js \
  spoof.js inject-loader.js webrtc_replacement.js icons/icon*.png \
  README.md LICENSE docs/fa.md docs/banner.png docs/port-guide.mp4 docs/port-guide.png docs/v3.6.0.md docs/v3.6.1.md docs/demo.mp4 \
  -x '*.DS_Store'

echo "built: $OUT ($(du -h "$OUT" | cut -f1))"
