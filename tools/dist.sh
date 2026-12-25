#!/usr/bin/env bash
# dist/: the drop-in files, regenerated from src/ by the compiler tools/clever.sh runs:
#   clever_sasl.c      `clever c --require-noabort` (one translation unit with clever-kdf's
#                      HMAC, PBKDF2 and SHA-256 inside; no dependencies)
#   clever_sasl.h      `clever header` (the exports' prototypes and host obligations), then
#                      src/abi.h (the sizes of the fixed arrays, the codes, flags and limits)
#   clever_sasl.wasm   `clever wasm --direct` (Clever's verified Wasm 2.0 emitter)
# Strict translation validation throughout. tests/run.sh checks they are current.
#   tools/dist.sh [DIR]
set -euo pipefail
cd "$(dirname "$0")/.."
d=${1:-dist}
mkdir -p "$d"
CLEVER_TV=strict tools/clever.sh c src/api.clvr --require-noabort -o "$d/clever_sasl.c" > /dev/null
CLEVER_TV=strict tools/clever.sh header src/api.clvr -o "$d/clever_sasl.h.tmp"
cat "$d/clever_sasl.h.tmp" src/abi.h > "$d/clever_sasl.h"
rm -f "$d/clever_sasl.h.tmp"
CLEVER_TV=strict tools/clever.sh wasm src/api.clvr --direct --require-noabort -o "$d/clever_sasl.wasm"
echo "dist: $(wc -c < "$d/clever_sasl.c" | tr -d ' ') bytes of C, $(wc -c < "$d/clever_sasl.wasm" | tr -d ' ') bytes of wasm"
