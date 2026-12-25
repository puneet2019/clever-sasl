#!/usr/bin/env bash
# The gate: everything that must hold before a commit (README.md, "Build and verify").
#
#   tests/run.sh            the fast tier (every step; sampled laws and OpenSSL exchanges: few)
#   tests/run.sh --full     the same with more samples: 300 inputs per tested law, 200 random
#                           exchanges against OpenSSL
#
#  1. obligations: `clever check` and `clever fmt --check` of every source and test program;
#     `clever prove` of every file (each law proven, or listed in tests/tested_laws.txt and
#     passing `clever test`; the list names no other law; nonce_must_extend proven);
#     `clever laws --vacuity` of src/laws.clvr, its log decided by tools/vacuity.sh, not by
#     its exit status (a law the solver shows vacuous fails, a law never sampled fails, a law
#     only sampling reports passes when tests/vacuity_ok.txt gives evidence that holds in this
#     run); every export `@noabort(strict)`, exactly the lines of tests/noabort.expect;
#     `clever c --require-noabort`; no `unsafe`
#  2. secrets: `clever secrets` of every file; the declassify sites, clever-kdf's included,
#     are exactly tests/declassify.expect (`clever gate`'s comparison)
#  3. CleverLang tests: tests/kat/ (a program with its own clever.toml) reads every record of
#     tests/vectors/*.tv and tests/kat/extra.tv (raw-mode exchanges, E_DOWNGRADE, NUL bytes,
#     salt lengths) through the Fs capability; tests/refusals/ checks every row of
#     docs/DESIGN.md, "Results and refusals" (main.clvr, and limits.c through the C ABI for
#     the lengths no buffer reaches, and one exchange)
#  4. OpenSSL: exchanges written as .tv records with `openssl kdf`, `openssl mac`,
#     `openssl dgst` and `openssl base64`, then read by tests/kat/ like the published vectors:
#     random ones (a third with SCRAM_RAW_PASSWORD and passwords of any byte 0x01-0xFF, each
#     with a control byte, 0x7F, a byte that is not UTF-8, or a space and a byte of 0x80 or
#     above: so every raw password holds a byte outside 0x20-0x7E and its `strict_error` is
#     never empty, which the generator checks), and one at every maximum (user of 255 ",", 64
#     bytes of entropy, a 32-character cb-name with 64 bytes of data, a server-first of 2048
#     bytes with a 1024-character nonce: client-final 1212 bytes, AuthMessage 4073)
#  5. dist/ regenerates byte for byte, and tests/unit/clever.lock (the trust surface of the
#     sasl package) is current
#
# Needs a C compiler that takes -fsanitize-trap=undefined (clang, or GCC 13 or newer) and
# OpenSSL 3 or newer on PATH. Heavy steps take the host lock (tools/heavy.sh). CLEVER_TV=strict:
# a function the translation validator rejects is an error. Expected outputs never come from the
# code under test: they are RFC 7677's exchange, the values Python, OpenSSL and a reference
# computed and agree on, the expectations written by hand from the RFC text
# (tests/vectors/README.md), the values Python and OpenSSL agree on (tests/kat/extra.tv), and
# OpenSSL's in step 4.
# The programs of steps 3 and 4 are built with --cgu 1: CleverLang 0.4.2 fails to build an
# executable with a secret computation in more than one codegen unit ("use of undefined value
# '@clv.stack.scrub'").
set -euo pipefail
cd "$(dirname "$0")/.."
export CLEVER_TV=strict
C=tools/clever.sh
OUT=out/test
mkdir -p "$OUT"
full=0; [[ ${1:-} == --full ]] && full=1
fail() { echo "FAIL: $*"; exit 1; }
step() { echo "== $*"; }
SRCS="src/api.clvr src/b64.clvr src/laws.clvr src/layout.clvr src/message.clvr src/saslprep.clvr
  src/scram.clvr"
nlaw=20; ncase=20; [[ $full == 1 ]] && { nlaw=300; ncase=200; }

step "obligations"
for f in $SRCS; do $C check "$f" > /dev/null || fail "clever check $f"; done
tfiles=$(ls tests/*/*.clvr 2> /dev/null || true)
$C fmt --check $SRCS $tfiles || fail "clever fmt --check: run clever fmt on the files above"
: > "$OUT/tested.txt"
: > "$OUT/held.txt"     # laws of src/laws.clvr proven or tested in this run (witnesses)
: > "$OUT/proven.txt"   # laws of src/laws.clvr proven in this run
for f in $SRCS; do
  log="$OUT/$(basename "$f" .clvr).prove.log"
  tools/heavy.sh tools/prove.sh "$f" "$OUT/$(basename "$f" .clvr).proofs.json" > "$log" 2>&1 \
    || { cat "$log"; fail "clever prove $f"; }
  if grep -Eq '^(FAILED|failed)|^prove: killed' "$log"; then cat "$log"; fail "a proof of $f fails"; fi
  tested=0
  for law in $(grep -E '^unproven' "$log" | awk '{print $2}'); do
    grep -q "^$f $law\( \|$\)" tests/tested_laws.txt \
      || fail "$f: law $law is neither proven nor in tests/tested_laws.txt"
    $C test "$f" --law "$law" --n "$nlaw" > "$OUT/test.log" 2>&1 \
      || { cat "$OUT/test.log"; fail "$f: law $law fails its test (tests/tested_laws.txt)"; }
    echo "$f $law" >> "$OUT/tested.txt"
    [[ $f == src/laws.clvr ]] && echo "$law" >> "$OUT/held.txt"
    tested=$((tested + 1))
  done
  nlaws=$(sed -n 's/^\([0-9][0-9]*\) laws;.*/\1/p' "$log")
  nproven=$(grep -c '^proven' "$log" || true)   # by the kernel `proven (clever kernel) L`, by Lean `proven L`
  [[ $f == src/laws.clvr ]] && sed -nE 's/^proven( \([^)]*\))? +([A-Za-z0-9_]+).*/\2/p' "$log" \
    | tee -a "$OUT/held.txt" > "$OUT/proven.txt"
  [[ $((nproven + tested)) == "${nlaws:-0}" ]] \
    || fail "$f: ${nlaws:-0} laws, but $nproven proven and $tested tested"
  [[ $f == src/api.clvr ]] && grep '^noabort' "$log" | sed -E 's/ +/ /g' > "$OUT/noabort.txt"
  echo "   $f: $nproven laws proven, $tested tested"
done
grep -v '^#' tests/tested_laws.txt | awk '{ print $1, $2 }' | sort | diff -u - <(sort "$OUT/tested.txt") \
  || fail "tests/tested_laws.txt lists a law that is proven or gone"
grep -qx nonce_must_extend "$OUT/proven.txt" \
  || fail "nonce_must_extend is not proven (docs/DESIGN.md, \"What is proven\")"
vs=0; $C laws src/laws.clvr --vacuity -n 100 --seed 1 > "$OUT/vacuity.log" 2>&1 || vs=$?
[[ $vs == 0 || $vs == 4 ]] || { cat "$OUT/vacuity.log"; fail "clever laws --vacuity src/laws.clvr: exit $vs"; }
tools/vacuity.sh "$OUT/vacuity.log" tests/vacuity_ok.txt "$OUT/proven.txt" "$OUT/held.txt" \
  || fail "a vacuous law of src/laws.clvr (tests/vacuity_ok.txt, tools/vacuity.sh)"
diff -u tests/noabort.expect "$OUT/noabort.txt" || fail "the @noabort obligations differ from tests/noabort.expect"
ne=$(grep -c '^export fun' src/api.clvr)
na=$(grep -B1 '^export fun' src/api.clvr | grep -c '^@noabort(strict)$')
[[ $ne == "$na" ]] || fail "$((ne - na)) of $ne exports are not @noabort(strict)"
$C c src/api.clvr --require-noabort -o "$OUT/sasl.c" > "$OUT/noabort.log" 2>&1 \
  || { cat "$OUT/noabort.log"; fail "--require-noabort src/api.clvr"; }
if grep -nE '\bunsafe\b' $SRCS | grep -vE '^[^:]+:[0-9]+:\s*//'; then fail "unsafe in src/"; fi
echo "   $ne exports @noabort(strict), proven; no unsafe"

step "secrets"
for f in $SRCS; do
  $C secrets "$f" > "$OUT/secrets.log" 2>&1 || { cat "$OUT/secrets.log"; fail "clever secrets $f"; }
done
# `clever secrets` labels a site reached through an import with the importing file's path, so
# the sites are compared by `clever gate`, which names each by its module path (SPEC-v3 8.10).
$C gate src/api.clvr --declassify tests/declassify.expect -o "$OUT/receipt.json" \
  > "$OUT/gate.log" 2>&1 || { cat "$OUT/gate.log"; fail "clever gate src/api.clvr"; }
grep -qE '^declassify +pass ' "$OUT/gate.log" \
  || { cat "$OUT/gate.log"; fail "the declassify sites differ from tests/declassify.expect"; }
echo "   clever secrets clean; $(wc -l < tests/declassify.expect | tr -d ' ') audited declassify sites"

# kat LOG FILE..: the vector program on the given .tv files, run from the package root (a
# native program opens paths relative to its working directory, and refuses `..`). It
# prints `records N`, N the records it read, which must be every record of the files.
kat() {
  local log=$1 want
  shift
  [[ -x $OUT/kat/kat ]] || (cd tests/kat && "../../$C" build --no-lock --cgu 1 -o "../../$OUT/kat") \
    > "$OUT/kat.build.log" 2>&1 || { cat "$OUT/kat.build.log"; fail "clever build tests/kat"; }
  "$OUT/kat/kat" "$@" > "$log" 2>&1 || { cat "$log"; fail "tests/kat on $*"; }
  want=$(cat "$@" | grep -c '^name = ')
  grep -qx "records $want" "$log" || { cat "$log"; fail "tests/kat did not read all $want records of $*"; }
}

step "CleverLang tests"
rm -rf "$OUT/kat" "$OUT/refusals"   # never a binary of an earlier run: src/ may have changed
for d in kat refusals; do
  [[ -f tests/$d/main.clvr ]] || fail "tests/$d/main.clvr is missing: the test program of docs/DESIGN.md, \"Tests\""
done
kat "$OUT/kat.log" tests/vectors/scram_exchanges.tv tests/vectors/scram_negative.tv \
  tests/vectors/saslprep.tv tests/kat/extra.tv
tail -1 "$OUT/kat.log" | sed 's/^/   kat: /'
(cd tests/refusals && "../../$C" build --no-lock --cgu 1 -o "../../$OUT/refusals") > "$OUT/refusals.build.log" 2>&1 \
  || { cat "$OUT/refusals.build.log"; fail "clever build tests/refusals"; }
"$OUT/refusals/refusals" > "$OUT/refusals.log" 2>&1 || { cat "$OUT/refusals.log"; fail "tests/refusals"; }
tail -1 "$OUT/refusals.log" | sed 's/^/   refusals: /'
[[ -f tests/refusals/limits.c ]] || fail "tests/refusals/limits.c is missing: the C test of docs/DESIGN.md, \"Tests\""
tools/dist.sh "$OUT/c" > /dev/null
cc -std=c11 -O1 -Wall -Wextra -Werror -fsanitize=undefined -fsanitize-trap=undefined -I "$OUT/c" \
  -o "$OUT/limits" tests/refusals/limits.c "$OUT/c/clever_sasl.c" > "$OUT/limits.log" 2>&1 || { cat "$OUT/limits.log"; fail "cc tests/refusals/limits.c"; }
"$OUT/limits" > "$OUT/limits.log" 2>&1 || { cat "$OUT/limits.log"; fail "tests/refusals/limits.c"; }
tail -1 "$OUT/limits.log" | sed 's/^/   limits: /'

step "against OpenSSL"
openssl version 2> /dev/null | grep -qE '^OpenSSL [3-9]' || fail "OpenSSL 3 or newer is not on PATH (openssl kdf)"
rnd() { od -An -tu4 -N4 /dev/urandom | tr -d ' '; }                  # a random 32-bit number
hexof() { [[ $1 == 0 ]] && return; od -An -v -tx1 -N"$1" /dev/urandom | tr -d ' \n'; }
bin() { printf '%b' "$(printf %s "$1" | sed 's/../\\x&/g')"; }        # hex to bytes
ohex() { od -An -v -tx1 | tr -d ' \n'; }
b64() { openssl base64 -A; }                                          # bytes to one base64 line
txt() { printf %s "$1" | ohex; }                                      # text to hex
mac() { bin "$2" | openssl mac -digest SHA256 -macopt "hexkey:$1" -binary HMAC | ohex; }
sha() { bin "$1" | openssl dgst -sha256 -binary | ohex; }
pbkdf2() { openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt "hexpass:$1" -kdfopt "hexsalt:$2" \
  -kdfopt "iter:$3" -binary PBKDF2 | ohex; }
xor() { local r= i; for ((i = 0; i < ${#1}; i += 2)); do r+=$(printf '%02x' $((0x${1:i:2} ^ 0x${2:i:2}))); done; echo "$r"; }
# n random characters: of `printable` (0x21-0x7E but ","), or with $2 = any, of 0x21-0x7E
chars() { [[ $1 == 0 ]] && return; od -An -v -tu1 -N"$1" /dev/urandom | tr -s ' ' '\n' | grep -v '^$' \
  | awk -v any="${2:-}" '{ if (any != "") { c = 33 + $1 % 94 } else { c = 33 + $1 % 93; if (c >= 44) c++ }
    printf "%c", c }'; }
# n random bytes of 0x01-0xFF, as hex
anyb() { [[ $1 == 0 ]] && return; od -An -v -tu1 -N"$1" /dev/urandom | tr -s ' ' '\n' | grep -v '^$' \
  | awk '{ printf "%02x", 1 + $1 % 255 }'; }
# the code sasl_scram_start gives a password (hex) without SCRAM_RAW_PASSWORD: tests/vectors/README.md
strict() { awk -v h="$1" 'BEGIN { p = 0; n = 0
  for (i = 1; i < length(h); i += 2) { b = index("0123456789abcdef", substr(h, i, 1)) * 16 - 16 \
    + index("0123456789abcdef", substr(h, i + 1, 1)) - 1; if (b < 32 || b == 127) p = 1; if (b > 127) n = 1 }
  print p ? "E_PREP_PROHIBITED" : n ? "E_PREP_NON_ASCII" : "" }'; }
# record NAME ENT USER PWHEX FLAGS HDR CBD SNONCE_TAIL SALT ITER: one exchange, every value by OpenSSL
record() {
  local name=$1 ent=$2 user=$3 pw=$4 flags=$5 hdr=$6 cbd=$7 tail=$8 salt=$9 it=${10}
  local nonce wire bare snonce sfirst cfwp auth sp ck proof ssig
  nonce=$(bin "$ent" | b64); wire=$(printf %s "$user" | sed 's/=/=3D/g; s/,/=2C/g')
  bare="n=$wire,r=$nonce"; snonce="$nonce$tail"
  sfirst="r=$snonce,s=$(bin "$salt" | b64),i=$it"
  cfwp="c=$( (printf %s "$hdr"; bin "$cbd") | b64),r=$snonce"
  auth=$(txt "$bare,$sfirst,$cfwp")
  sp=$(pbkdf2 "$pw" "$salt" "$it"); ck=$(mac "$sp" "$(txt 'Client Key')")
  proof=$(xor "$ck" "$(mac "$(sha "$ck")" "$auth")")
  ssig=$(mac "$(mac "$sp" "$(txt 'Server Key')")" "$auth")
  printf 'name = %s\nsource = openssl\nentropy = %s\nuser = %s\npassword_utf8 = %s\n' "$name" "$ent" "$user" "$pw"
  [[ -n $flags ]] && printf 'flags = %s\nstrict_error = %s\n' "$flags" "$(strict "$pw")"
  printf 'gs2_header = %s\ncbind_data = %s\nclient_nonce = %s\niterations = %s\n' "$hdr" "$cbd" "$nonce" "$it"
  printf 'client_first = %s%s\nserver_first = %s\nclient_final = %s,p=%s\nserver_final = v=%s\n\n' \
    "$hdr" "$bare" "$sfirst" "$cfwp" "$(bin "$proof" | b64)" "$(bin "$ssig" | b64)"
}
{ for i in $(seq 1 "$ncase"); do
    case $(($(rnd) % 3)) in
      0) hdr="n,,"; cbd= ;;
      1) hdr="y,,"; cbd= ;;
      *) cbd=$(hexof 32); hdr="p=tls-server-end-point,," ;;
    esac
    if ((i % 3 == 0)); then          # raw: any byte, and one of each class in turn
      case $((i / 3 % 4)) in 0) c=$(printf %02x $(($(rnd) % 31 + 1))) ;; 1) c=7f ;; 2) c=ff ;;
        *) c=20$(printf %02x $(($(rnd) % 128 + 128))) ;; esac   # a space, and a byte >= 0x80
      pw=$(anyb $(($(rnd) % 20)))$c$(anyb $(($(rnd) % 20))); flags=raw
    else
      pw=$(txt "$(chars $(($(rnd) % 40)) any)"); flags=
    fi
    record "openssl-scram-$i" "$(hexof $(($(rnd) % 47 + 18)))" "$(chars $(($(rnd) % 21)) any)" "$pw" "$flags" \
      "$hdr" "$cbd" "$(chars $(($(rnd) % 64 + 1)))" "$(hexof $(($(rnd) % 64 + 1)))" $(($(rnd) % 4096 + 1))
  done
  # every maximum at once: the sizes of docs/DESIGN.md "Messages", fixed bytes, so the record is
  # the same in every run
  fill() { local r= i; for ((i = 0; i < $2; i++)); do r+=$(printf %02x $((($1 + i) % 256))); done; echo "$r"; }
  ptext() { local r= i c; for ((i = 0; i < $1; i++)); do c=$((33 + i % 93)); ((c >= 44)) && c=$((c + 1))
    r+=$(printf "\\$(printf %03o $c)"); done; printf %s "$r"; }
  record openssl-scram-maximal "$(fill 64 64)" "$(printf ',%.0s' $(seq 1 255))" "$(txt pencil)" "" \
    "p=tls-server-end-point-padded-0000,," "$(fill 192 64)" "$(ptext 936)" "$(fill 7 759)" 4096
} > "$OUT/openssl_scram.tv"
! grep -qE '^strict_error = ?$' "$OUT/openssl_scram.tv" \
  || fail "a raw record has an empty strict_error: every raw password must hold a byte outside 0x20-0x7E"
grep -A12 '^name = openssl-scram-maximal' "$OUT/openssl_scram.tv" | awk -F ' = ' '
  $1 == "server_first" && length($2) != 2048 { print "server_first " length($2); bad = 1 }
  $1 == "client_final" && length($2) != 1212 { print "client_final " length($2); bad = 1 }
  END { exit bad }' || fail "the maximal record is not at the maxima"
kat "$OUT/openssl.log" "$OUT/openssl_scram.tv"
tail -1 "$OUT/openssl.log" | sed "s/^/   $ncase exchanges and the maximal one: /"

step "dist/ and clever.lock are current"
[[ -d dist ]] || fail "dist/ is missing: run tools/dist.sh"
tools/dist.sh "$OUT/dist" > /dev/null
for x in c h wasm; do
  cmp -s "$OUT/dist/clever_sasl.$x" "dist/clever_sasl.$x" \
    || fail "dist/clever_sasl.$x differs from what the sources and this compiler give: run tools/dist.sh"
done
[[ -f tests/unit/clever.lock ]] || fail "tests/unit/clever.lock is missing: review, then clever lock tests/unit --accept"
if ! $C lock tests/unit > "$OUT/lock.log" 2>&1; then
  grep -qv '^toolchain:' "$OUT/lock.log" && { cat "$OUT/lock.log"; fail "clever.lock differs from the sasl package: review, then clever lock tests/unit --accept"; }
  echo "   note: the compiler differs from the one clever.lock was accepted with"
fi
echo "   dist/ regenerates byte for byte; tests/unit/clever.lock's sasl surface matches"
echo "== ok"
