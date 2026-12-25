# clever-sasl test vectors

Expected values for the SCRAM-SHA-256 client (RFC 5802, RFC 7677) and SASLprep (RFC 4013 with RFC 3454).
Every computed value was produced by two or three independent routes that agree byte for byte. No value was taken from the
library under test, from memory, or from a single tool unless the record says so.

## Files

| File | Records | RFC-sourced | Multi-route | Single-source | Holds |
|---|---|---|---|---|---|
| `scram_exchanges.tv` | 15 | 1 (`rfc7677-section3`: messages, nonces, salt, count, proof, signature) | 15 (every derived value: python, openssl, reference) | 0 | complete exchanges, every intermediate value |
| `scram_negative.tv` | 82 (79 `refuse`, 3 `ok`) | 0 | 3 (the signatures the server-final records are tested against are computed by the three routes) | 0 | refusals and boundary cases for server-first and server-final; each expectation is written by hand from the RFC text and checked against a reference parser; `sf-iter-below-floor` and `sf-iter-above-cap` state the caller's floor and cap; `sf-salt-nonzero-pad-bits` also has its canonical form checked by two routes (Python and `openssl base64`) |
| `saslprep.tv` | 71 | 7 (`rfc4013-ex1` .. `ex7`, input and expected result from RFC 4013 section 3) | 66 (Python `stringprep` against PostgreSQL's tables and algorithm) | 5 (`invalid-utf8-*`: Python's strict UTF-8 decoder only) | SASLprep inputs with the result for stored strings, for queries, and PostgreSQL's result; includes the NFKC cases of RFC 5802 section 3 (U+00BD, U+00B4), Arabic and Hebrew presentation forms and multi-character bidi cases (`nfkc-compat-*`, `nfkc-arabic-*`, `bidi-order-*`, `bidi-mixed-*`, `bidi-rtl-*`) |

The 15 exchanges: the RFC 7677 section 3 exchange plus 14 more (`x01` .. `x14`). Together they cover iteration counts 1, 4096 and 100000;
salts of 1, 16 and 32 bytes; passwords of 0, 1, 64 and 100 bytes; a user name with `=` and `,`; an empty user name (PostgreSQL's form);
passwords that SASLprep changes (NO-BREAK SPACE, SOFT HYPHEN, ROMAN NUMERAL NINE, FEMININE ORDINAL INDICATOR); the three GS2 header forms
(`n,,`, `y,,`, `p=tls-server-end-point,,`) and a header with an authzid; nonces containing `%`, `)` and `$`; and a server-first that carries an unknown
optional attribute (x14). `x08` and `x09` differ only in the password (`I U+00AD X` and `U+2168`, both prepared to `IX`) and must have identical derived values.
`x13` (`x13-gs2-authzid`, header `n,a=admin,`) is server-side; not reproducible by a client: this client never sends an authzid (`docs/DESIGN.md`), so it cannot produce these messages. It checks a server or a parser, and a client's test program counts it and skips it.

## Record format

As in `clever-kdf/tests/vectors/README.md`: `#` comment lines; records separated by a blank line; each record is `key = value` lines; split each line
at the FIRST `=` and strip spaces; an empty value is written `key =`. Because spaces are stripped, a value that starts or ends with a space
cannot be written as text, so such messages are given as `*_hex` fields. Binary values are lower-case hex without separators. Integers are decimal.
Every record has `name` (unique in its file) and `source`. The header comments of each file define its fields; summary:

- `scram_exchanges.tv`: the field names of `scram_sha256.tv` in clever-kdf (`user`, `password`, `client_nonce`, `server_nonce` (the combined nonce),
  `salt`, `salt_b64`, `iterations`, `client_first_bare`, `server_first`, `client_final_without_proof`, `auth_message`, `client_proof(_b64)`,
  `server_signature(_b64)`, `salted_password`, `client_key`, `stored_key`, `client_signature`, `server_key`, `derived_source`) plus `user_wire`
  (name with `=3D` and `=2C`), `password_utf8` (hex, what the caller holds), `password_prepared` (hex, SASLprep output, the PBKDF2 input),
  `gs2_header`, `cbind_data` (hex), `client_first`, `client_final`, `server_final`. `password` is present only for printable ASCII.
- `scram_negative.tv`: `step` (`server-first` or `server-final`), the message under test (`server_first` or `server_final`, or the `_hex` form),
  `iteration_floor` and `iteration_cap` (decimal; optional: the caller's parameters (`iter_min` and `iter_max` of `sasl_scram_init`) that the record assumes; a record without them assumes floor 1 and cap 2147483647, so only the 31-bit rule applies), `expect` (`refuse` or `ok`), `reason`, `basis` (`RFC` = the standard's wording decides; `policy` = the grammar admits it and refusing is a choice made in the
  note), `rfc` (section and wording relied on), `note`. Every record sits in the RFC 7677 exchange (user `user`, password `pencil`,
  client nonce `rOprNGfwEbeRWgbNEkqO`); for `server-final` records `server_first` is the genuine one.
- `saslprep.tv`: `input_cp` (code points, hex), `input_utf8`, `covers`, `stored`, `query`, `pg`, optional `profile_ambiguity = yes`.
  Results are `ok:<UTF-8 hex>` or `refuse:<reason>`. `stored` and `query` differ only in RFC 3454 section 7 (unassigned code points). `pg` is what PostgreSQL's
  `pg_saslprep()` returns; where it does not succeed, libpq uses the password's bytes as given (`fe-auth-scram.c`).

Refusal reasons: `empty-message`, `bad-syntax`, `mandatory-extension`, `attribute-order`, `missing-attribute`, `nonce-prefix`, `nonce-no-server-part`,
`nonce-not-printable`, `salt-base64` (also a base64 text that is not in canonical form, non-zero pad bits), `salt-empty`, `iteration-syntax`, `iteration-overflow`, `iteration-below-floor`, `iteration-above-cap`, `server-error`, `signature-base64`, `signature-length`,
`signature-mismatch`; SASLprep: `invalid-utf8`, `unassigned-A.1`, `prohibited-C.2.1` .. `prohibited-C.9`, `bidi-randalcat-with-lcat`, `bidi-first-last`.
Where one message could break two rules, the record is built so that only one applies, except `sfin-m-first` and `sfin-e-then-m`, which break two on purpose to pin the order (the RFC refuses each under either rule; `reason` names the rule that comes first); the order the reference parser checks them in is: empty, syntax,
mandatory extension, order, missing, nonce printable, nonce prefix, nonce server part, salt (empty, alphabet and padding, canonical form), iteration (syntax, 31-bit overflow, floor, cap) (server-first); syntax, mandatory extension (`m=` at any position), error, base64, length, comparison (server-final).

## Provenance

- Tools and versions: Python 3.9.6 (`hashlib`, `hmac`, `base64`, `stringprep`, `unicodedata` only, run as `python3 -I`); `unicodedata.unidata_version` is
  13.0.0 and `unicodedata.ucd_3_2_0.unidata_version` is 3.2.0; OpenSSL 4.1.0 command line (`openssl kdf PBKDF2`, `openssl mac HMAC`, `openssl dgst`).
- Sources read: RFC 5802, RFC 7677, RFC 4013, RFC 3454 (rfc-editor.org, text; sha256 of the files used: 5802 `12fcaba0..`, 7677 `81490224..`, 4013 `63daa764..`, 3454 `eb722fa6..`).
  PostgreSQL `src/common/saslprep.c` on `REL_19_STABLE` at commit `dcda106f82ccbac1cbc7528366a182cd0104743f` (sha256 `5dadb3ae..`; the release behaviour). Master's
  file at `16951c4ef81fb923448c2ff14a9f3a831a0289ff` (2026-12-15, sha256 `e1eae474..`) differs: a HEAD-only change moves the prohibited and bidi checks after NFKC. The `pg` field follows the release.
  Also `src/test/authentication/t/002_saslprep.pl` (master of 2026-12-22, commit `9f6cbe516a97`), `src/include/common/unicode_norm_table.h` (same master).
- SCRAM values (`scram_exchanges.tv`): `client_key`, `proof` and the rest are computed by three routes: (1) Python `hashlib.pbkdf2_hmac`, `hmac`, `hashlib.sha256`;
  (2) the `openssl` command line (`kdf PBKDF2`, `mac HMAC`, `dgst -sha256`); (3) a reference written from RFC 2104, RFC 8018 section 5.2 and RFC 5802 over bare `hashlib` digests,
  as in the clever-kdf README. All three agree on all seven derived values of all 15 records. The RFC 7677 record equals the record in `clever-kdf/tests/vectors/scram_sha256.tv`
  (nine fields compared) and its four messages equal the RFC text (`rfccheck.py` below; the line wraps of the RFC are joined with no space).
- SASLprep, route 1: the Python `stringprep` module (tables A.1, B.1, C.1.2, C.2.1 to C.9, D.1, D.2 of RFC 3454) and `unicodedata.ucd_3_2_0.normalize("NFKC", ..)`, in the order of RFC 3454 section 2:
  map, normalise, prohibit (on the output), bidi.
  Route 2: the six range tables in PostgreSQL's `saslprep.c` (read as text, never compiled or run) and PostgreSQL's released algorithm re-written in Python (prohibited, unassigned and bidi tested on the mapped input before NFKC), with `unicodedata.normalize("NFKC", ..)` (Unicode 13.0; PostgreSQL 19 uses 17.0, equal on all code points assigned in 3.2) for the normalisation.
  Over all 1,114,112 code points the two sets of tables are identical (`scan_all.py` below prints `table diffs 0`): the Python `stringprep` module and PostgreSQL's file agree on A.1, B.1, C.1.2, the union of C.1.2 .. C.9, D.1 and D.2.
  That is the cross-check of the tables. PostgreSQL's own regression test (`002_saslprep.pl`) holds only the seven strings of RFC 4013 section 3, as login equalities. A second test module, `src/test/modules/test_saslprep`
  (on `REL_19_STABLE` and master), has expectations for the 128 ASCII bytes (`expected/test_saslprep.out`: 0x00-0x1F and 0x7F `PROHIBITED`, the rest `SUCCESS` unchanged), which agree with the ASCII records;
  for the other non-ASCII inputs the second route is the PostgreSQL source, not a PostgreSQL expectation.
- The ten `saslprep.tv` records `nfkc-compat-00bd`, `nfkc-compat-00b4`, `bidi-order-fb1d`, `bidi-order-fb2a`, `nfkc-arabic-fb50`, `nfkc-arabic-fe8d`, `bidi-order-05d0-fb1d`, `bidi-order-2135-05d1`, `bidi-mixed-hebrew-latin` and `bidi-rtl-phrase-ok` are multi-route like the other computed ones (`stored` and `query` from route 1, `pg` from route 2, the two compared by `check.py`; the NFKC outputs were also read back with `unicodedata`). Four have `profile_ambiguity = yes`. `bidi-order-2135-05d1` is the one place found where released PostgreSQL refuses and the RFC order accepts for a bidi reason (U+2135 is LCat and normalises to the RandALCat U+05D0); it is a multi-character case, outside the single code point scan below. The `scram_negative.tv` records `sf-iter-below-floor`, `sf-iter-above-cap` and `sf-salt-nonzero-pad-bits` are hand-written expectations, as the rest of that file; for the salt record the non-canonical form of `AB==` is shown by two routes (Python `b64decode` then `b64encode` gives `AA==`; `openssl base64 -d -A | openssl base64 -A` gives `AA==`; both decode to the octet `00`), and `check.py` repeats both.
- Single-source records (5): `invalid-utf8-*` in `saslprep.tv`. Route: Python's strict decoder. PostgreSQL's result is a reading of `saslprep.c` (`pg_utf8_string_len(input) < 0` returns `SASLPREP_INVALID_UTF8`), not a run. PostgreSQL's validity rule (`src/common/wchar.c` `pg_utf8_islegal`, `REL_19_STABLE` lines 1790-1840) refuses all five: lead bytes 0x80-0xC1 and above 0xF4, 0xED followed by 0xA0-0xBF (surrogates), and a truncated sequence.
- Not two-route: the expectations of `scram_negative.tv` are not computed values. Each is the reading of the RFC text recorded in `rfc` and `note`; `check.py` holds a reference parser written separately from the library's parser, and every record must agree with it. A reading error shared by both would not be found.
- Properties established by exhaustive scan (`scan_all.py`):
  - the NFKC of Unicode 3.2 and the NFKC of Unicode 13.0 differ for exactly five code points that are assigned in 3.2: U+2F868, U+2F874, U+2F91F, U+2F95F, U+2F9BF. The first two have records `nfkc-version-*`. PostgreSQL's `unicode_norm_table.h` confirms its values for U+2F868 (U+36FC), U+2F874 (U+5F53), U+2F95F (U+7AEE) and U+2F9BF (U+45D7); U+2F91F is stored as index 5071 there, which holds U+243AB (also the Unicode 13.0 value);
  - no code point outside the prohibited tables normalises (NFKC, 3.2) to a prohibited one, and none normalises to a C.1.2 space; so C.1.2 acts only as a mapping and its prohibition never fires;
  - exactly two code points in the prohibited tables (other than C.1.2 and B.1 members) normalise to permitted characters: U+0340 and U+0341 (C.8) become U+0300 and U+0301. Because prohibition is checked on the output (RFC 3454 section 2; RFC 4013 verified erratum 1812), they are accepted; record `prohibit-output-only-0340`. An implementation that checks the input refuses them, and released PostgreSQL does (its `pg` value);
  - released PostgreSQL (checks on the mapped input) and the RFC order give different results for 52 single code points: U+0340, U+0341, and 50 Hebrew and Arabic presentation forms (U+FB1D..U+FB4E, U+FC5B..U+FE7F) whose NFKC ends in a combining mark, which the RFC order refuses (bidi rule 3) and PostgreSQL accepts. Only U+0340 has a record.

## Facts the vectors rely on (RFC wording, short)

- RFC 5802 section 5.1 'm': "its presence in a client or a server message MUST cause authentication failure when the attribute is parsed by the other end". The grammar puts `m=` first only; the vectors refuse it anywhere, in server-first and in server-final (`sfin-m-after-v`, `sfin-m-first`, `sfin-e-then-m`: even after a matching `v=`, and before an `e=`).
- RFC 5802 section 5.1: "Unknown optional extensions MUST be ignored upon receipt." and section 7 `extensions`: "unrecognized attributes not defined in this document MUST be ignored". An unknown attribute after `i=` is accepted (x14, `sfin-v-with-unknown-ext`). One before `r=,s=,i=` is an order error.
- RFC 5802 section 7 grammar leaves open what the client should refuse by policy: an empty server part of the nonce (`nonce = "r=" c-nonce [s-nonce]`), and an iteration count of any number of digits. Those records have `basis = policy`. An empty salt (`salt = "s=" base64`, `base64 = *base64-4 ..`) is admitted by the grammar, but verified erratum 2652 RECOMMENDS rejecting a salt shorter than 2 characters, so `sf-salt-empty` has `basis = RFC`.
- A `s=` salt with non-zero padding bits (`AB==` for `AA==`) is refused (`sf-salt-nonzero-pad-bits`, `basis = policy`: a decision of this library, from RFC 5802's "canonical form"). The iteration floor and cap are caller parameters (`sasl_scram_init`): `sf-iter-below-floor` (floor 4096, `i=4095`) and `sf-iter-above-cap` (cap 100000, `i=100001`), `basis = policy`.
- A `v=` signature with non-zero padding bits (`...gR==` for `...gQ==`) is accepted by the grammar and by Python's decoder; strict decoders refuse it. No vector asserts either way.
- RFC 3454 section 7: stored strings "MUST NOT contain any unassigned code points"; queries "MAY". PostgreSQL treats every input as stored and checks A.1 on the mapped input (released) or on the input before mapping (master); the result is the same.
- PostgreSQL refuses an input that is empty after mapping (`saslprep.c`: "don't allow empty password"). RFC 4013 gives an empty output for it. U+200B is in both B.1 and C.1.2; the vector records the order C.1.2 first (result U+0020), which is PostgreSQL's order.

## Reproduce

Run from `tests/vectors/`. Needs `python3` and an `openssl` that prints `OpenSSL 3` or newer (not LibreSSL).

Fetch the public sources into a scratch directory (text only):

    T=$(mktemp -d)
    for n in 3454 4013 5802 7677; do curl -fsSL https://www.rfc-editor.org/rfc/rfc$n.txt -o "$T/rfc$n.txt"; done
    curl -fsSL https://raw.githubusercontent.com/postgres/postgres/dcda106f82ccbac1cbc7528366a182cd0104743f/src/common/saslprep.c -o "$T/saslprep.c"
    shasum -a 256 "$T"/*    # compare with the digests above

Save the three scripts below as `$T/check.py`, `$T/rfccheck.py`, `$T/scan_all.py`, then:

    VECDIR=. SASLPREP_C="$T/saslprep.c" python3 -I "$T/check.py"      # prints a count per file and TOTAL MISMATCHES: 0
    VECDIR=. RFCDIR="$T" python3 -I "$T/rfccheck.py"                  # RFC 7677 section 3 and RFC 4013 section 3 against the records
    (cd "$T" && python3 -I scan_all.py)                               # about 30 s: tables identical, five NFKC differences

Single values with the two tools (PBKDF2-HMAC-SHA-256, password `pencil`, the RFC 7677 salt, 4096 iterations; both print `c4a49510323ab4f952cac1fa99441939e78ea74d6be81ddf7096e87513dc615d`):

    python3 -I -c 'import hashlib,base64;print(hashlib.pbkdf2_hmac("sha256",b"pencil",base64.b64decode("W22ZaJ0SNY7soEsUEjb6gQ=="),4096,32).hex())'
    openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt hexpass:70656e63696c -kdfopt hexsalt:5b6d99689d12358eeca04b141236fa81 -kdfopt iter:4096 -binary PBKDF2 | xxd -p -c 64

`check.py` fails when a record is altered: changing one hex digit of `client_proof` of `rfc7677-section3`, of `stored` of `rfc4013-ex1`, or a `reason` of a negative record each prints a `MISMATCH` line.

### check.py

```python
import base64, hashlib, hmac, os, re, subprocess, stringprep, sys, unicodedata
U32 = unicodedata.ucd_3_2_0

class Refuse(Exception):
    pass

# ---- route 1: Python stringprep module + Unicode 3.2 data
def prep_py(cps, mode):
    """cps: list of code points. mode 'stored' or 'query'. returns list of cps or raises Refuse(reason)."""
    s = "".join(chr(c) for c in cps)
    if mode == "stored":
        for ch in s:
            if stringprep.in_table_a1(ch):
                raise Refuse("unassigned-A.1")
    out = []
    for ch in s:
        if stringprep.in_table_c12(ch):
            out.append(" ")
        elif stringprep.in_table_b1(ch):
            pass
        else:
            out.append(ch)
    s = U32.normalize("NFKC", "".join(out))
    for ch in s:
        for name, f in (("C.1.2", stringprep.in_table_c12), ("C.2.1", stringprep.in_table_c21),
                        ("C.2.2", stringprep.in_table_c22), ("C.3", stringprep.in_table_c3),
                        ("C.4", stringprep.in_table_c4), ("C.5", stringprep.in_table_c5),
                        ("C.6", stringprep.in_table_c6), ("C.7", stringprep.in_table_c7),
                        ("C.8", stringprep.in_table_c8), ("C.9", stringprep.in_table_c9)):
            if f(ch):
                raise Refuse("prohibited-" + name)
    if any(stringprep.in_table_d1(c) for c in s):
        if any(stringprep.in_table_d2(c) for c in s):
            raise Refuse("bidi-randalcat-with-lcat")
        if not (stringprep.in_table_d1(s[0]) and stringprep.in_table_d1(s[-1])):
            raise Refuse("bidi-first-last")
    return [ord(c) for c in s]

# ---- route 2: PostgreSQL's saslprep.c tables (parsed from its text) and algorithm, current Unicode NFKC
def load_pg(path):
    txt = open(path, encoding="utf-8").read()
    tabs = {}
    for name in ("non_ascii_space_ranges", "commonly_mapped_to_nothing_ranges", "prohibited_output_ranges",
                 "unassigned_codepoint_ranges", "RandALCat_codepoint_ranges", "LCat_codepoint_ranges"):
        m = re.search(r"static const char32_t %s\[\] =\s*\{(.*?)\};" % name, txt, re.S)
        body = re.sub(r"/\*.*?\*/", "", m.group(1), flags=re.S)
        nums = [int(x, 16) for x in re.findall(r"0x[0-9A-Fa-f]+", body)]
        assert len(nums) % 2 == 0
        tabs[name] = [(nums[i], nums[i + 1]) for i in range(0, len(nums), 2)]
    return tabs

def prep_pg(cps, tabs, mode="stored", pg_empty=True):
    def inn(c, t):
        return any(a <= c <= b for a, b in tabs[t])
    work = []
    for c in cps:
        if mode == "stored" and inn(c, "unassigned_codepoint_ranges"):
            raise Refuse("unassigned")
        if inn(c, "non_ascii_space_ranges"):
            work.append(0x20)
        elif inn(c, "commonly_mapped_to_nothing_ranges"):
            pass
        else:
            work.append(c)
    if pg_empty and not work:
        raise Refuse("empty")
    out = [ord(x) for x in unicodedata.normalize("NFKC", "".join(chr(c) for c in work))]
    for c in work:   # released PostgreSQL (REL_19_STABLE saslprep.c:1125-1187) tests the mapped input, not out
        if inn(c, "prohibited_output_ranges"):
            raise Refuse("prohibited")
    if work and any(inn(c, "RandALCat_codepoint_ranges") for c in work):
        if any(inn(c, "LCat_codepoint_ranges") for c in work):
            raise Refuse("bidi")
        if not (inn(work[0], "RandALCat_codepoint_ranges") and inn(work[-1], "RandALCat_codepoint_ranges")):
            raise Refuse("bidi")
    return out

B64RE = re.compile(r"^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{3}=|[A-Za-z0-9+/]{2}==)?\Z")
PRINT = set(range(0x21, 0x2C)) | set(range(0x2D, 0x7F))

def esc_name(u):
    return u.replace("=", "=3D").replace(",", "=2C")

def ossl(args, inp=b""):
    r = subprocess.run(["openssl"] + args, input=inp, capture_output=True)
    if r.returncode:
        raise SystemExit("openssl failed " + " ".join(args[:4]) + r.stderr.decode()[:200])
    return r.stdout

# ---- three routes for the SCRAM arithmetic. each returns dict of bytes
def route_py(pw, salt, it, am):
    sp = hashlib.pbkdf2_hmac("sha256", pw, salt, it, 32)
    hm = lambda k, m: hmac.new(k, m, "sha256").digest()
    ck = hm(sp, b"Client Key"); sk = hashlib.sha256(ck).digest(); cs = hm(sk, am)
    srv = hm(sp, b"Server Key")
    return dict(salted_password=sp, client_key=ck, stored_key=sk, client_signature=cs,
                client_proof=bytes(a ^ b for a, b in zip(ck, cs)), server_key=srv, server_signature=hm(srv, am))

def route_openssl(pw, salt, it, am):
    sp = ossl(["kdf", "-keylen", "32", "-kdfopt", "digest:SHA256", "-kdfopt", "hexpass:" + pw.hex(),
               "-kdfopt", "hexsalt:" + salt.hex(), "-kdfopt", "iter:%d" % it, "-binary", "PBKDF2"])
    hm = lambda k, m: ossl(["mac", "-digest", "SHA256", "-macopt", "hexkey:" + k.hex(), "-binary", "HMAC"], m)
    ck = hm(sp, b"Client Key"); sk = ossl(["dgst", "-sha256", "-binary"], ck); cs = hm(sk, am)
    srv = hm(sp, b"Server Key")
    return dict(salted_password=sp, client_key=ck, stored_key=sk, client_signature=cs,
                client_proof=bytes(a ^ b for a, b in zip(ck, cs)), server_key=srv, server_signature=hm(srv, am))

def route_ref(pw, salt, it, am):  # RFC 2104 / RFC 8018 / RFC 5802 written out over bare hashlib digests
    def pads(key):
        if len(key) > 64: key = hashlib.sha256(key).digest()
        key = key.ljust(64, b"\0")
        return hashlib.sha256(bytes(b ^ 0x36 for b in key)), hashlib.sha256(bytes(b ^ 0x5C for b in key))
    def hm(key, m):
        i, o = pads(key); i = i.copy(); i.update(m); o = o.copy(); o.update(i.digest()); return o.digest()
    i0, o0 = pads(pw)
    def prf(m):
        i = i0.copy(); i.update(m); o = o0.copy(); o.update(i.digest()); return o.digest()
    u = prf(salt + b"\0\0\0\1"); acc = int.from_bytes(u, "big")
    for _ in range(it - 1):
        u = prf(u); acc ^= int.from_bytes(u, "big")
    sp = acc.to_bytes(32, "big")
    ck = hm(sp, b"Client Key"); sk = hashlib.sha256(ck).digest(); cs = hm(sk, am); srv = hm(sp, b"Server Key")
    return dict(salted_password=sp, client_key=ck, stored_key=sk, client_signature=cs,
                client_proof=bytes(a ^ b for a, b in zip(ck, cs)), server_key=srv, server_signature=hm(srv, am))

def three(pw, salt, it, am):
    a = route_py(pw, salt, it, am); b = route_openssl(pw, salt, it, am); c = route_ref(pw, salt, it, am)
    assert a == b == c, "routes disagree"
    return a

# ---- reference client parsers (second statement of the rules; the expectations in the .tv are written by hand)
class R(Exception):
    pass

EXT = re.compile(r"^[A-Za-z]=[^\x00]+\Z")

def parse_server_first(msg, cn, floor=1, cap=2**31 - 1):
    """returns (server_nonce_full, salt_bytes, iterations) or raises R(reason)"""
    if msg == "":
        raise R("empty-message")
    toks = msg.split(",")
    if toks[0].startswith("m="):
        raise R("mandatory-extension")
    keys = [t[0] if len(t) >= 2 and t[1] == "=" and t[0].isalpha() else None for t in toks]
    if None in keys:
        raise R("bad-syntax")
    if "m" in keys:
        raise R("mandatory-extension")
    for k in "rsi":
        if k not in keys:
            raise R("missing-attribute")
    if keys[:3] != ["r", "s", "i"]:
        raise R("attribute-order")
    for t in toks[3:]:
        if not EXT.match(t):
            raise R("bad-syntax")
    r, s, i = toks[0][2:], toks[1][2:], toks[2][2:]
    if not all(ord(c) in PRINT for c in r):
        raise R("nonce-not-printable")
    if not r.startswith(cn):
        raise R("nonce-prefix")
    if r == cn:
        raise R("nonce-no-server-part")
    if s == "":
        raise R("salt-empty")
    if not B64RE.match(s):
        raise R("salt-base64")
    dec = base64.b64decode(s, validate=True)      # canonical form (RFC 5802 s.2.1): two routes must agree that re-encoding gives s
    c_py = base64.b64encode(dec).decode() == s
    c_ssl = ossl(["base64", "-A"], ossl(["base64", "-d", "-A"], s.encode())).decode() == s
    assert c_py == c_ssl, "canonical-form routes disagree on " + s
    if not c_py:
        raise R("salt-base64")
    if not re.match(r"^[1-9][0-9]*\Z", i):
        raise R("iteration-syntax")
    if int(i) > 2**31 - 1:
        raise R("iteration-overflow")
    if int(i) < floor:
        raise R("iteration-below-floor")
    if int(i) > cap:
        raise R("iteration-above-cap")
    return r, base64.b64decode(s, validate=True), int(i)

SERVER_ERRORS = ["invalid-encoding", "extensions-not-supported", "invalid-proof", "channel-bindings-dont-match",
                 "server-does-support-channel-binding", "channel-binding-not-supported",
                 "unsupported-channel-binding-type", "unknown-user", "invalid-username-encoding",
                 "no-resources", "other-error"]

def parse_server_final(msg, expected_sig):
    if msg == "":
        raise R("empty-message")
    toks = msg.split(",")
    if not all(EXT.match(t) for t in toks):
        raise R("bad-syntax")
    if any(t[0] == "m" for t in toks):
        raise R("mandatory-extension")
    if toks[0][0] == "e":
        raise R("server-error")
    if toks[0][0] != "v":
        raise R("missing-attribute")
    for t in toks[1:]:
        if t[0] == "e":
            raise R("server-error")
    v = toks[0][2:]
    if not B64RE.match(v):
        raise R("signature-base64")
    sig = base64.b64decode(v, validate=True)
    if len(sig) != 32:
        raise R("signature-length")
    if not hmac.compare_digest(sig, expected_sig):
        raise R("signature-mismatch")
    return sig


# ======================= checks =======================
D = os.environ.get("VECDIR", ".")
PGC = os.environ.get("SASLPREP_C", "saslprep.c")
tabs = load_pg(PGC)
bad = 0
def fail(*a):
    global bad
    bad += 1
    print("MISMATCH", *a)

def records(path):
    recs, cur = [], {}
    for line in open(path, encoding="ascii").read().split("\n"):
        if line.startswith("#"):
            continue
        if line.strip() == "":
            if cur: recs.append(cur); cur = {}
            continue
        k, _, v = line.partition("=")
        cur[k.strip()] = v.strip()
    if cur: recs.append(cur)
    return recs

def hx(s): return bytes.fromhex(s)
def b64(b): return base64.b64encode(b).decode()
def cps_of(s): return [int(x, 16) for x in s.split()] if s not in ("", "none") else []

# ---- SASLprep
def fmt(kind, val):
    return "ok:" + "".join(chr(c) for c in val).encode("utf-8").hex() if kind == "ok" else "refuse:" + val
n_sp = 0
for r in records(D + "/saslprep.tv"):
    n_sp += 1
    if r["input_cp"] == "none":      # not UTF-8: Python's strict decoder is the only route
        try: hx(r["input_utf8"]).decode("utf-8"); fail(r["name"], "decodes")
        except UnicodeDecodeError: pass
        if not (r["stored"] == r["query"] == "refuse:invalid-utf8"): fail(r["name"], "expected refuse:invalid-utf8")
        continue
    cps = cps_of(r["input_cp"])
    if r["input_utf8"] != "none" and r["input_utf8"] != "".join(chr(c) for c in cps).encode("utf-8").hex():
        fail(r["name"], "input_utf8 does not match input_cp")
    for mode in ("stored", "query"):
        try: got = fmt("ok", prep_py(cps, mode))
        except Refuse as e: got = fmt("refuse", str(e))
        if got != r[mode]: fail(r["name"], mode, "python", got, "expected", r[mode])
    try: got = fmt("ok", prep_pg(cps, tabs))
    except Refuse as e: got = "refuse:" + {"empty": "empty-result"}.get(str(e), str(e))
    if r["input_utf8"] == "none": got = "refuse:invalid-utf8"   # no byte form: PostgreSQL only sees invalid UTF-8
    if got != r["pg"]: fail(r["name"], "pg route", got, "expected", r["pg"])
    # the two routes against each other on stored mode: equal unless the record says why not
    if r["stored"] != r["pg"]:
        why = r.get("profile_ambiguity") == "yes" or r["pg"] == "refuse:empty-result" or (
            r["stored"].startswith("refuse") and r["pg"].startswith("refuse"))
        if not why: fail(r["name"], "routes differ without a reason")
print("saslprep.tv", n_sp, "records")

# ---- SCRAM exchanges
n_ex = 0
for r in records(D + "/scram_exchanges.tv"):
    n_ex += 1
    nm = r["name"]
    pw_raw = hx(r["password_utf8"])
    if "password" in r and r["password"].encode() != pw_raw: fail(nm, "password text")
    cps = [ord(c) for c in pw_raw.decode("utf-8")]
    try: pw = "".join(chr(c) for c in prep_py(cps, "stored")).encode()
    except Refuse as e: fail(nm, "prep refused", e); continue
    if pw != "".join(chr(c) for c in prep_pg(cps, tabs, pg_empty=False)).encode() or pw.hex() != r["password_prepared"]:
        fail(nm, "password_prepared")
    user = r["user"]
    if esc_name(user) != r["user_wire"]: fail(nm, "user_wire")
    cfb = "n=%s,r=%s" % (r["user_wire"], r["client_nonce"])
    if cfb != r["client_first_bare"] or r["gs2_header"] + cfb != r["client_first"]: fail(nm, "client_first")
    snonce, salt, it = parse_server_first(r["server_first"], r["client_nonce"])
    if snonce != r["server_nonce"] or salt.hex() != r["salt"] or b64(salt) != r["salt_b64"] and "x=" not in r["server_first"] or it != int(r["iterations"]):
        fail(nm, "server_first fields")
    cwp = "c=%s,r=%s" % (b64(r["gs2_header"].encode() + hx(r["cbind_data"])), snonce)
    if cwp != r["client_final_without_proof"]: fail(nm, "client_final_without_proof")
    am = (cfb + "," + r["server_first"] + "," + cwp)
    if am != r["auth_message"]: fail(nm, "auth_message")
    v = three(pw, salt, it, am.encode())
    for k in ("salted_password", "client_key", "stored_key", "client_signature", "server_key", "client_proof", "server_signature"):
        if v[k].hex() != r[k]: fail(nm, k)
    if b64(v["client_proof"]) != r["client_proof_b64"] or b64(v["server_signature"]) != r["server_signature_b64"]: fail(nm, "b64")
    if r["client_final"] != cwp + ",p=" + r["client_proof_b64"] or r["server_final"] != "v=" + r["server_signature_b64"]: fail(nm, "final messages")
    try: parse_server_final(r["server_final"], v["server_signature"])
    except R as e: fail(nm, "own server_final refused", e)
print("scram_exchanges.tv", n_ex, "records")

# ---- negatives
n_ng = 0
SIG = None
for r in records(D + "/scram_negative.tv"):
    n_ng += 1
    nm = r["name"]
    sf = r["server_first"] if "server_first" in r else bytes.fromhex(r["server_first_hex"]).decode("utf-8")
    cn = r["client_nonce"]
    fl = int(r.get("iteration_floor", 1)); cp = int(r.get("iteration_cap", 2**31 - 1))
    try:
        if r["step"] == "server-first":
            parse_server_first(sf, cn, fl, cp); got = ("ok", "")
        else:
            _, salt, it = parse_server_first(sf, cn)
            cwp = "c=biws,r=" + parse_server_first(sf, cn)[0]
            am = (r["client_first_bare"] + "," + sf + "," + cwp).encode()
            sig = three(b"pencil", salt, it, am)["server_signature"]
            if b64(sig) != r["server_signature_b64"]: fail(nm, "genuine signature")
            sfin = r["server_final"] if "server_final" in r else bytes.fromhex(r["server_final_hex"]).decode("utf-8")
            parse_server_final(sfin, sig); got = ("ok", "")
    except R as e:
        got = ("refuse", str(e))
    if got != (r["expect"], r["reason"]): fail(nm, "got", got, "expected", r["expect"], r["reason"])
print("scram_negative.tv", n_ng, "records")
print("TOTAL MISMATCHES:", bad)
sys.exit(1 if bad else 0)
```

### rfccheck.py

```python
import os, re
D = os.environ.get("VECDIR", ".")
def records(path):
    recs, cur = [], {}
    for line in open(path, encoding="ascii").read().split("\n"):
        if line.startswith("#"): continue
        if line.strip() == "":
            if cur: recs.append(cur); cur = {}
            continue
        k, _, v = line.partition("="); cur[k.strip()] = v.strip()
    if cur: recs.append(cur)
    return recs
t = open(os.environ.get("RFCDIR", ".") + "/rfc7677.txt").read()
i0 = t.index("   C: n,,n=user")
sec = t[i0:t.index("4.  Security Considerations", i0)]
msgs = []
for l in sec.split("\n"):
    if not l.strip() or l.startswith(("Hansen", "RFC 7677")): continue
    if l.startswith(("   C: ", "   S: ")): msgs.append(l[6:].strip())
    else: msgs[-1] += l.strip()          # wrapped lines: no space after the comma
r = [x for x in records(D + "/scram_exchanges.tv") if x["name"] == "rfc7677-section3"][0]
ok = msgs == [r["client_first"], r["server_first"], r["client_final"], r["server_final"]]
print("RFC 7677 section 3 messages equal the record:", ok)
# RFC 4013 section 3: the table rows in the RFC text against the records
t4 = open(os.environ.get("RFCDIR", ".") + "/rfc4013.txt").read()
rows = re.findall(r"^   ([1-7])  (.*?)\s{2,}(.*)$", t4, re.M)
print("RFC 4013 table rows read:", len(rows))
for n, inp, rest in rows: print("  ", n, inp.strip(), "|", rest.strip())
sp = {x["name"]: x for x in records(D + "/saslprep.tv")}
exp = {1: "ok:4958", 2: "ok:75736572", 3: "ok:55534552", 4: "ok:61", 5: "ok:4958"}
for n in range(1, 8):
    s = sp["rfc4013-ex%d" % n]["stored"]
    want = exp.get(n)
    print("ex%d record:" % n, s, "ok" if (want == s if want else s.startswith("refuse")) else "MISMATCH")
```

### scan_all.py

```python
import re, stringprep, unicodedata
U32 = unicodedata.ucd_3_2_0

class Refuse(Exception):
    pass

# ---- route 1: Python stringprep module + Unicode 3.2 data
def prep_py(cps, mode):
    """cps: list of code points. mode 'stored' or 'query'. returns list of cps or raises Refuse(reason)."""
    s = "".join(chr(c) for c in cps)
    if mode == "stored":
        for ch in s:
            if stringprep.in_table_a1(ch):
                raise Refuse("unassigned-A.1")
    out = []
    for ch in s:
        if stringprep.in_table_c12(ch):
            out.append(" ")
        elif stringprep.in_table_b1(ch):
            pass
        else:
            out.append(ch)
    s = U32.normalize("NFKC", "".join(out))
    for ch in s:
        for name, f in (("C.1.2", stringprep.in_table_c12), ("C.2.1", stringprep.in_table_c21),
                        ("C.2.2", stringprep.in_table_c22), ("C.3", stringprep.in_table_c3),
                        ("C.4", stringprep.in_table_c4), ("C.5", stringprep.in_table_c5),
                        ("C.6", stringprep.in_table_c6), ("C.7", stringprep.in_table_c7),
                        ("C.8", stringprep.in_table_c8), ("C.9", stringprep.in_table_c9)):
            if f(ch):
                raise Refuse("prohibited-" + name)
    if any(stringprep.in_table_d1(c) for c in s):
        if any(stringprep.in_table_d2(c) for c in s):
            raise Refuse("bidi-randalcat-with-lcat")
        if not (stringprep.in_table_d1(s[0]) and stringprep.in_table_d1(s[-1])):
            raise Refuse("bidi-first-last")
    return [ord(c) for c in s]

# ---- route 2: PostgreSQL's saslprep.c tables (parsed from its text) and algorithm, current Unicode NFKC
def load_pg(path):
    txt = open(path, encoding="utf-8").read()
    tabs = {}
    for name in ("non_ascii_space_ranges", "commonly_mapped_to_nothing_ranges", "prohibited_output_ranges",
                 "unassigned_codepoint_ranges", "RandALCat_codepoint_ranges", "LCat_codepoint_ranges"):
        m = re.search(r"static const char32_t %s\[\] =\s*\{(.*?)\};" % name, txt, re.S)
        body = re.sub(r"/\*.*?\*/", "", m.group(1), flags=re.S)
        nums = [int(x, 16) for x in re.findall(r"0x[0-9A-Fa-f]+", body)]
        assert len(nums) % 2 == 0
        tabs[name] = [(nums[i], nums[i + 1]) for i in range(0, len(nums), 2)]
    return tabs

def prep_pg(cps, tabs, mode="stored", pg_empty=True):
    def inn(c, t):
        return any(a <= c <= b for a, b in tabs[t])
    work = []
    for c in cps:
        if mode == "stored" and inn(c, "unassigned_codepoint_ranges"):
            raise Refuse("unassigned")
        if inn(c, "non_ascii_space_ranges"):
            work.append(0x20)
        elif inn(c, "commonly_mapped_to_nothing_ranges"):
            pass
        else:
            work.append(c)
    if pg_empty and not work:
        raise Refuse("empty")
    out = [ord(x) for x in unicodedata.normalize("NFKC", "".join(chr(c) for c in work))]
    for c in out:
        if inn(c, "prohibited_output_ranges"):
            raise Refuse("prohibited")
    if any(inn(c, "RandALCat_codepoint_ranges") for c in out):
        if any(inn(c, "LCat_codepoint_ranges") for c in out):
            raise Refuse("bidi")
        if not (inn(out[0], "RandALCat_codepoint_ranges") and inn(out[-1], "RandALCat_codepoint_ranges")):
            raise Refuse("bidi")
    return out

tabs = load_pg("saslprep.c")
print({k: len(v) for k,v in tabs.items()})
# table agreement over every code point (excluding surrogates which Python str can hold anyway)
names = {"non_ascii_space_ranges": stringprep.in_table_c12, "commonly_mapped_to_nothing_ranges": stringprep.in_table_b1,
 "unassigned_codepoint_ranges": stringprep.in_table_a1, "RandALCat_codepoint_ranges": stringprep.in_table_d1, "LCat_codepoint_ranges": stringprep.in_table_d2}
def inn(c,t): return any(a<=c<=b for a,b in tabs[t])
def prohib(ch): return any(f(ch) for f in (stringprep.in_table_c12, stringprep.in_table_c21, stringprep.in_table_c22, stringprep.in_table_c3, stringprep.in_table_c4, stringprep.in_table_c5, stringprep.in_table_c6, stringprep.in_table_c7, stringprep.in_table_c8, stringprep.in_table_c9))
diff = {}
for c in range(0x110000):
    ch = chr(c)
    for t,f in names.items():
        if inn(c,t) != f(ch): diff.setdefault(t,[]).append(c)
    if inn(c,"prohibited_output_ranges") != prohib(ch): diff.setdefault("prohibited",[]).append(c)
for t,v in diff.items(): print("DIFF", t, len(v), [hex(x) for x in v[:10]])
print("table diffs", sum(len(v) for v in diff.values()))
# NFKC 3.2 vs current, over code points assigned in 3.2
nd=[]; to_prohib=[]; to_c12=[]
for c in range(0x110000):
    ch=chr(c)
    if stringprep.in_table_a1(ch): continue
    a=U32.normalize("NFKC",ch); b=unicodedata.normalize("NFKC",ch)
    if a!=b: nd.append((c,a,b))
    if not prohib(ch) and any(prohib(x) for x in a) : to_prohib.append(c)
    if any(stringprep.in_table_c12(x) for x in a) and not stringprep.in_table_c12(ch): to_c12.append(c)
print("nfkc differ 3.2 vs 13.0 among 3.2-assigned:", len(nd), [(hex(c),[hex(ord(x)) for x in a],[hex(ord(x)) for x in b]) for c,a,b in nd[:12]])
print("nfkc to prohibited from non-prohibited:", [hex(c) for c in to_prohib][:20], len(to_prohib))
print("nfkc to C.1.2 from non-C.1.2:", [hex(c) for c in to_c12][:20])
```
