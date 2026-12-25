# Design

## Shape

A SCRAM-SHA-256 client (RFC 5802, RFC 7677) as a sans-I/O engine, and SASLprep (RFC 4013) for
printable ASCII. The caller owns all memory and the I/O: it passes each server message in,
gets each client message back in a buffer of its own, and supplies the entropy for the client
nonce. The engine owns the exchange: the grammar, the order of the steps, the keys and the
verdict. HMAC-SHA-256, PBKDF2 and SHA-256 are clever-kdf's (`kdf`, the only dependency). No
`unsafe`, no allocation, no host call.

| File | What |
|---|---|
| `src/api.clvr` | the exports, each delegating to one function below |
| `src/layout.clvr` | result codes, limits, options, the layout of st, pb and ks; guarded byte access |
| `src/b64.clvr` | base64 (RFC 4648 §4) with the canonical decoding RFC 5802 asks for |
| `src/saslprep.clvr` | SASLprep for printable ASCII, over secret bytes |
| `src/message.clvr` | the grammar: the client messages written, the server messages read |
| `src/scram.clvr` | the exchange: phases, keys, the proof and the verdict |
| `src/laws.clvr` | the laws |
| `src/abi.h` | appended to the C header: sizes of the fixed arrays, codes, flags, limits, mechanism names |

The layout is crypto/ssh's: one state of three caller-owned arrays, exports only in
`src/api.clvr`, results quic-style (a length, or an error at or above `SASL_ERR`), laws in one
file. The guarded byte access (`rd8`, `wr8`, `bytesEq`, `copyIn`) is clever-x509's, and the
base64 digits (`b64Enc`, `b64Dec`) and their three laws are clever-utf8's without the URL-safe
alphabet (NOTICE). `dist/` has one unit, `clever_sasl` (`.c`, `.h`, `.wasm`), with clever-kdf's
code inside.

## The exchange

| Export | Result |
|---|---|
| `sasl_scram_init(st, pb, ks, iter_min, iter_max, flags)` | 0: a new exchange |
| `sasl_scram_start(st, pb, ks, out, entropy, user, password, gs2, cb_name, cb_data)` | client-first in out; its length |
| `sasl_scram_server_first(st, pb, ks, out, msg)` | client-final in out; its length |
| `sasl_scram_server_final(st, pb, ks, msg, ev)` | 0: the server's signature matched |
| `sasl_scram_verified(st)` | `true` after that 0, and only then |
| `sasl_scram_error(st)` | 0, or the error that ended the exchange |
| `sasl_scram_wipe(st, pb, ks)` | all three zeroed |
| `sasl_scram_state_size(v)` | v = [32, 4224, 128, 1212] |
| `sasl_saslprep(out, input, flags)` | SASLprep of input in out; its length |
| `sasl_saslprep_out_max(n)` | the bytes `sasl_saslprep`'s out must hold for n input bytes |

The state is three arrays the caller keeps for the exchange: `st`, 32 public words (magic,
phase, first error, options, lengths and offsets), `pb`, 4224 public bytes (the GS2 header and
channel-binding data at 0, the AuthMessage at 128, at most 4073 bytes), and `ks`, 128 secret
bytes (the password's HMAC key at 0, then ServerKey at 64). `sasl_scram_init` writes all three;
a state it did not write, zeroed memory included, has no magic, and every step on it gives
E_STATE and writes nothing: not st, pb or ks (it is not known to be an exchange, so nothing
records the error there), nor out or ev. On it `sasl_scram_error` gives E_STATE and
`sasl_scram_verified` false; only `sasl_scram_init` and `sasl_scram_wipe` write it. Words 15 to
31 of st and bytes 96 to 127 of ks are reserved and zero.

The phases: `sasl_scram_init` gives READY; `start` moves READY to FIRST, `server_first` FIRST
to FINAL, `server_final` FINAL to DONE. Every other call, and every error but E_SPACE, moves to
FAILED (on a state with the magic). DONE and FAILED are final: a call in either gives E_STATE
and leaves FAILED, so a success is not left standing by a later call. One state serves one
exchange; a new exchange starts with `sasl_scram_init` and new entropy.

`scramInit` stores READY; after that every change of phase goes through one function,
`phaseNext(phase, step, passed)`. `start` and `server_first` also check the phase through it:
they proceed only when it gives the next phase for their step. `server_final` compares the phase
with FINAL itself, computes its result `r = finalResult(phase, parsed, sigOk)` and stores the
phase `finalPhase(..)` of the same arguments, which is
`phaseNext(phase, STEP_SERVER_FINAL, r == 0)`; nothing else sets DONE. `sasl_scram_verified` is
`magic && phase == DONE`, so it is true exactly after a 0 from `server_final` and false after
every refusal and every call out of order.

Each step checks in one order, and the first check that fails gives the code: the state (magic,
then phase); every length and range (`start`: the entropy, the user, the password, gs2, then
cb_name and cb_data against gs2; the other steps: the message); every content (the user's
SASLprep verdict, then the password's unless `SCRAM_RAW_PASSWORD`, then cb_name's characters;
or the message's grammar); then the space in out. Only after all of them does it derive a key,
write to st, pb, ks or out, or erase anything. So no refusal leaves a partial result. A refusal
other than E_SPACE then only ends the exchange (phase FAILED, the error kept, ks erased), except
on a state without the magic, which is left as it is; E_SPACE changes nothing, and st, pb and
ks are byte for byte as they were, so the retry starts from the same state. The one output a
refusal writes is `ev`, on E_SERVER and E_DOWNGRADE.

`start` takes:

- **entropy**: 18 to 64 bytes from the caller's random source, used once. The client nonce is
  their standard base64, 24 to 88 characters, which never contains `,` (RFC 5802 §5.1 "r" asks
  for printable characters other than `,`). 18 is what libpq, pgx and GNU SASL draw; no library
  checks the caller's.
- **user**: at most 255 bytes, prepared as a SASLprep query and escaped (`,` as `=2C`, `=` as
  `=3D`, RFC 5802 §5.1 "n"). Empty is accepted and sent as `n=`: PostgreSQL reads the name from
  its startup message and ignores this one, as libpq, pgx and postgres-protocol send it. RFC
  5802 §5.1 says a client SHOULD abort when a name prepares to the empty string; this client
  accepts it, which is right for PostgreSQL and a departure for any other server. The user is
  checked before the password and both refuse with the same two codes, so E_PREP_* after a
  non-empty, non-ASCII user name is the user's.
- **password**: secret bytes, at most `SCRAM_PASSWORD_MAX` (2^61 - 1, SHA-256's message limit,
  which clever-kdf's HMAC does not check); prepared as a SASLprep stored string (RFC 5802 §2.2),
  and its HMAC key kept in ks until client-final is written. The caller may erase its copy once
  `start` returns.
- **gs2**: `SCRAM_GS2_N` (`n,,`: no channel binding), `SCRAM_GS2_Y` (`y,,`: the client can bind
  but the server offered no `-PLUS`), or `SCRAM_GS2_P` (`p=<cb_name>,,`). With P, cb_name is the
  binding type (1 to 32 characters of ALPHA, DIGIT, `.` and `-`, RFC 5802 §7) and cb_data its
  data (1 to 64 bytes: `tls-server-end-point` is a hash of up to 64 bytes, RFC 5929 §4.1); with
  N and Y both are empty. The library does not compute binding data: the TLS layer does, from
  this connection (for `tls-server-end-point`, the hash of the certificate the server sent on
  it), never from a cached or configured certificate. `c=` is the base64 of the header and, with
  P only, the data (RFC 5802 §5.1 "c"). The mechanism name goes with the flag (RFC 5802 §4):
  `SCRAM_MECH_PLUS` (`SCRAM-SHA-256-PLUS`) with P and only then, `SCRAM_MECH` (`SCRAM-SHA-256`)
  with N and Y; `abi.h` has both as `CLEVER_SASL_MECH(_PLUS)`.

An authzid (`a=`, optional in RFC 5802 §5.1) is never sent; PostgreSQL refuses one.
`sasl_scram_init`'s flags hold the one option, `SCRAM_RAW_PASSWORD` (see SASLprep); iter_min and
iter_max are the iteration floor and cap (0 selects 1 and 10,000,000; a cap above 2^31 - 1, or a
floor above the cap, is E_ARG).

`server_first` checks the message (below) and out's space before the password is used, then
computes, with clever-kdf, SaltedPassword = PBKDF2(password, salt, i), ClientKey, StoredKey,
ClientSignature, ClientProof and ServerKey (RFC 5802 §3), writes client-final
`c=..,r=..,p=..`, keeps ServerKey and erases the password's key. `server_final` compares
the server's `v=` with HMAC(ServerKey, AuthMessage) in constant time; on a match it returns 0
and erases ks. Nothing else is returned: no key leaves the state, and none is kept after the
exchange, as in libpq, pgx, postgres-protocol, Cyrus SASL and com.ongres.scram.
`sasl_scram_verified` is what a PostgreSQL client asks before it accepts
`AuthenticationOk`.

Cost: PBKDF2 dominates, 2 compressions per iteration. With i = 4096, a password of at most 64
bytes, a 16-byte salt and a 200-byte AuthMessage an exchange costs 8192 compressions in PBKDF2,
2 for the password's HMAC key and 23 in the rest. The time is under Limits.

In CleverLang (`import sasl.*`) the exports are functions, and `scramStartNonce` is `start`
with the client nonce given as text (1 to 88 printable characters) instead of entropy: the
tests reproduce published exchanges with it, and a caller with its own nonce encoding may
use it. It is not exported to C. Its hazard: a nonce used twice lets a recorded
server-first and server-final be replayed, and the recorded `v=` verifies, because the
AuthMessage repeats. Without TLS that impersonates the server. Every nonce must be fresh.

## Messages

Every message is ASCII text in a caller buffer; the parsers return offsets into it and never
copy it, except into the AuthMessage. Limits:

| Limit | Value | Basis |
|---|---|---|
| client-first | at most 894 bytes | 36 header + `n=` + 765 escaped user + `,r=` + 88 nonce |
| client-final | at most 1212 bytes (`SCRAM_OUT_MAX`) | `c=` 136 + `,r=` 1024 + `,p=` 44 |
| server-first | 1 to 2048 bytes | Cyrus SASL's `MAX_SERVERIN_LEN`; PostgreSQL's is about 100 |
| combined nonce | at most 1024 characters, longer than ours | policy; stricter than libpq |
| salt | 1 to 1024 bytes decoded; `s=` at most 1368 characters | policy; GNU SASL and Cyrus refuse empty |
| iteration count | floor to cap, never above 2^31 - 1 | policy; PostgreSQL's `INT_MAX` |
| server-final | 1 to 512 bytes | `v=` is 46 |
| user name | at most 255 bytes | policy |
| password | at most 2^61 - 1 bytes | SHA-256 |

The nonce and salt maxima cannot both be reached in one server-first: `r=`, 1024 nonce
characters, `,s=`, `,i=4096` leave 1012 salt characters (759 bytes) within 2048.

server-first is read in the order of RFC 5802 §5.1 and its checks run in this order, the first
that fails deciding the code: empty or too long (E_MALFORMED); `m=` first (E_EXTENSION); an
attribute that is not ALPHA `=` (E_MALFORMED); `m=` anywhere (E_EXTENSION); `r`, `s` or `i`
missing, or not the first three in that order (E_MALFORMED); an extension value empty or with a
NUL (E_MALFORMED); a nonce character not `printable`, a nonce that does not start with ours,
adds nothing, or is longer than 1024 (E_NONCE); `s=` empty, over 1368 characters, over 1024
bytes by its length and padding (both before decoding: 1368 characters hold 1024, 1025 or 1026
bytes), or not canonical base64 (E_SALT); `i=` not a `posit-number` (E_ITERATIONS); `i=` above
2^31 - 1, below the floor or above the cap (E_ITER_RANGE). An extension after `i=` is skipped
(RFC 5802 §5.1): its text enters the AuthMessage and is never interpreted. The count is read
digit by digit with saturation, so no long count wraps to a small one. A helper's own code never
reaches a result: the base64 decoder's E_SPACE or E_MALFORMED becomes E_SALT, so a long salt
never looks like the retryable E_SPACE.

server-final: empty, too long or an attribute that is not ALPHA `=` value (E_MALFORMED); an
attribute named `m` at any position (E_EXTENSION, RFC 5802 §5.1: a mandatory extension we do not
understand fails the exchange; no other attribute is then interpreted, so `e=other-error,m=1` is
E_EXTENSION too); `e=` first (E_SERVER, or E_DOWNGRADE for
`e=server-does-support-channel-binding` after a `y,,` header, RFC 5802 §6); a first attribute
that is not `v=` (E_MALFORMED); an `e=` after `v=` (E_SERVER, even if `v=` matches); `v=` not
the canonical base64 of 32 bytes (E_MALFORMED); a mismatch (E_SIGNATURE). Any other extension
after `v=` is skipped. An empty `e=` value is E_MALFORMED (RFC 5802 §7: no `server-error-value`
is empty). E_DOWNGRADE needs the exact value after `y,,`; a longer or shorter value, or the same
value after `n,,` or `p=`, is E_SERVER. On E_SERVER and E_DOWNGRADE, ev holds the offset and
length of the `e=` value in msg: text for a log, never a reason to behave differently. It is the
server's text and may hold control characters (`value-char` allows 0x01-0x1F): remove them
before logging. After any other result ev is unchanged.

Base64 is decoded canonically: the alphabet of RFC 4648 §4, length a multiple of 4, `=` only
at the end, pad bits zero. A second text for the same bytes is refused, so a salt or a
signature has one spelling (RFC 5802 §7, `base64`).

## SASLprep

For printable ASCII SASLprep is the identity: tables A.1, B.1, C.1.2, C.2.2 and C.3 to C.9
hold no ASCII code point, NFKC leaves ASCII unchanged and D.1 holds none.
So the function returns 0x20 to 0x7E byte for byte, and refuses what it cannot prepare without
a result that differs from full SASLprep:

| Input | Result | Full SASLprep |
|---|---|---|
| 0x20-0x7E only, any length | the same bytes | the same |
| a byte 0x00-0x1F or 0x7F | E_PREP_PROHIBITED | refused (C.2.1) |
| a byte 0x80 or above | E_PREP_NON_ASCII | mapped, normalised, accepted or refused |

A control byte wins over a non-ASCII one, because full SASLprep refuses every control
character. Stored string and query differ only on unassigned code points (RFC 3454 §7), none
of them ASCII, so `SASLPREP_QUERY` changes no result here. The user name is prepared as a
query, the password as a stored string.

`sasl_saslprep`'s out must hold `sasl_saslprep_out_max(n)` bytes for an input of n, else
E_SPACE. It checks in the order of the steps: the flag (E_ARG), then the verdict (E_PREP_*),
then the space, the first failing check deciding; so an unknown flag with a short out gives
E_ARG, and a refused string with a short out its refusal code (ICU's `usprep_prepare` orders its
errors the same way: arguments, prohibited characters, then the buffer). The bound depends on
lengths only, so E_SPACE tells nothing beyond the verdict, which the caller is told anyway. The
empty input gives 0 with any out, of 0 bytes included. The bound is n: an accepted string comes
back unchanged, so the result's length is the input's and reveals nothing more. (Full SASLprep
can make a string longer, NFKC maps one code point to up to 18, and its result's length
depends on the secret.)

PostgreSQL hashes a password's raw bytes when its own SASLprep refuses it.
`SCRAM_RAW_PASSWORD` does the same on any refusal: the password's bytes are hashed as given.
That is PostgreSQL's hash exactly for printable ASCII (SASLprep is the identity), for control
characters (PostgreSQL refuses them and hashes the raw bytes) and for non-ASCII passwords that
PostgreSQL's SASLprep leaves unchanged or refuses. It differs where PostgreSQL's SASLprep
changes the password (`e` + U+0301, U+00BD, U+00A0, and 50 Hebrew and Arabic presentation forms
that PostgreSQL 19 normalises): the server then answers with an error, and the exchange fails;
it cannot succeed wrongly. Without the flag such a password is E_PREP_NON_ASCII at `start`,
before anything is sent. The flag does not apply to the user name.

There is no "PostgreSQL mode": a PostgreSQL client passes an empty user name, sets
`SCRAM_RAW_PASSWORD`, and raises the cap to 2^31 - 1 if it must log in wherever libpq does (see
Limits for the time that can take).

## Results and refusals

A result at or above `SASL_ERR` (2^64 - 256) is an error, its low byte the code. Every refusal of
an argument or of a message's form is decided before anything is derived, erased or written (the
order is under "The exchange"); a signature that does not match is the one refusal that needs a
derived value. On success every byte of the result's length is written. E_SPACE is the one error
that does not end the exchange: st, pb and ks are byte for byte as before, out is untouched, and
the call can be repeated with a larger out (as ssh's `SSH_ERR_SPACE`). Every other error ends it:
phase FAILED, ks zeroed, the first error kept for `sasl_scram_error`. Outputs must not overlap
inputs (a message received into the same buffer as out is the case to avoid).

| Code | Name | Call | Condition | Basis |
|---|---|---|---|---|
| 0x01 | E_ARG | init | cap above 2^31 - 1, floor above cap, unknown flag | policy |
| | | start | gs2 unknown; cb_name or cb_data given with N or Y, or out of range with P; user over 255 bytes; password over 2^61 - 1 bytes; cb_name with a character outside ALPHA, DIGIT, `.`, `-` | RFC 5802 §5.1 "c", §6, §7; lengths: policy |
| | | saslprep | unknown flag | policy |
| 0x02 | E_SPACE | start, server_first, saslprep | out shorter than the result (saslprep: than `sasl_saslprep_out_max`) | policy |
| 0x03 | E_ENTROPY | start | entropy under 18 or over 64 bytes | policy |
| 0x04 | E_PREP_PROHIBITED | start, saslprep | a control byte (password without the flag, or user) | RFC 5802 §2.2, §5.1 "n"; RFC 4013 §2.3 |
| 0x05 | E_PREP_NON_ASCII | start, saslprep | a byte 0x80 or above (password without the flag, or user) | RFC 5802 §2.2 (SASLprep, or no non-ASCII) |
| 0x10 | E_MALFORMED | server_first, server_final | grammar, order, length, `v=` not 32 bytes | RFC 5802 §5.1, §7; lengths: policy |
| 0x11 | E_EXTENSION | server_first, server_final | `m=` at any position | RFC 5802 §5.1 "m" |
| 0x12 | E_NONCE | server_first | not our nonce extended, or not printable | RFC 5802 §5.1 "r", §7; nothing added: policy |
| 0x13 | E_SALT | server_first | empty, not canonical, over 1368 characters or 1024 bytes | RFC 5802 §2.1; length: policy |
| 0x14 | E_ITERATIONS | server_first | `i=` not a `posit-number` | RFC 5802 §7 |
| 0x15 | E_ITER_RANGE | server_first | over 2^31 - 1, under the floor, over the cap | policy |
| 0x16 | E_SERVER | server_final | `e=` with a value (ev written) | RFC 5802 §5.1 "e" |
| 0x17 | E_DOWNGRADE | server_final | exactly `e=server-does-support-channel-binding` after `y,,` (ev written) | RFC 5802 §6 |
| 0x18 | E_SIGNATURE | server_final | a well-formed `v=` that does not match | RFC 5802 §5 |
| 0x20 | E_STATE | every step | no magic (nothing written), or a call out of order | policy |

Codes 0x06 to 0x0F are reserved for full SASLprep's reasons. E_SIGNATURE (the server does not
know the password) is never merged with E_SERVER (the server refused us): only typed errors
let a caller tell the two apart, as the `scram` crate and com.ongres.scram do. The Basis
column gives the RFC section a refusal follows, or `policy` for this library's choice.

## Secrets

`Secret<..>`: the password, its HMAC key in ks, SaltedPassword, ClientKey, StoredKey,
ClientSignature and ServerKey; also the input and output of `sasl_saslprep`. Public: the user
name, the nonces, the salt, the count, the AuthMessage, ClientProof and ServerSignature.
The compiler refuses a branch, an index or a trap that depends on a secret (`clever
secrets`, every file).

Three `declassify` sites (`tests/declassify.expect`):

- `proofOut` (scram.clvr): ClientProof = ClientKey XOR ClientSignature, 32 bytes. It goes on
  the wire (RFC 5802 §3), so it is public by the protocol. Each byte is declassified after the
  XOR; no other value is.
- `tagEq32` (clever-kdf, behind `hmacVerify`): the 1-bit verdict of comparing ServerSignature
  with `v=`, after the XORs of all 32 bytes are OR-ed into one word. It is the result the
  caller gets; where the tags differ does not change the time.
- `prepVerdict` (saslprep.clvr): which of the three SASLprep results a secret string gets
  (identity, a control byte, a non-ASCII byte), after every byte's class is OR-ed into one
  word without a branch. It is the result the caller gets as a code. With
  `SCRAM_RAW_PASSWORD` the verdict is not computed for the password.

The library erases ks by itself at the ends it sees: the password's key once client-final is
written, all of ks on success and on any error but E_SPACE. Between `start` and server-first ks
holds the password's HMAC key, which is worth the password (it computes PBKDF2 for any salt);
after it, ServerKey, which lets its holder impersonate the server to this client for this
password. PostgreSQL ends a failed login with an ErrorResponse, which the library never sees, so
the caller calls `sasl_scram_wipe` on every exit from an exchange: success, a refusal, an
ErrorResponse, an I/O error, giving up after E_SPACE. The stack is erased by the compiler, not
by this source: the generated code zeroes the stack a secret computation used when control
leaves it. For a C host that is each call of an export: on x86-64 and AArch64 everything the
call used, elsewhere a fixed 4 to 64 KiB below the caller's frame. A CleverLang caller holds ks
and the password, so it is part of the secret computation: nothing is erased between the steps,
and SaltedPassword, ClientKey and ServerKey stay on the stack until the caller's outermost
function that handles secret data returns to one that handles none. Keep the password and ks in
a function that is called from code holding no secret, as `authenticate` in the README is: the
stack below it is erased when it returns. Where the compiler does not measure the calls, as in
that example, the depth erased is its estimate (SPEC-v1 §9.7), at most 256 KiB in an executable
CleverLang 0.4.2 builds through LLVM, its default, and at most 64 KiB in one built through C.
The example's exchange reaches about 25,000 bytes unoptimized and 10,000 optimized (through C,
clang 19, x86-64), so keep large buffers out of that function and of what it calls: a receive
buffer belongs to its caller. A program that keeps a secret in `main` is erased only when it
exits. Not covered either way: registers, frames below the erased region, the caller's password
buffer, copies the system makes (swap, core dumps), and speculation. Registers reach the stack
in one known case, in a program built through C. In the README example built with clang 19 at
`-O1` on x86-64 with glibc, 16 bytes of an HMAC state keyed with ServerKey lay below the erased
region afterwards: the C library's erasing function is bound at its first call, and the dynamic
linker saves the vector registers while it binds. Binding at load time (`LD_BIND_NOW=1`,
`-z now`, a static link) removes it. The LLVM route erases with a loop that calls nothing, then
clears the call-used registers. A C host that calls `sasl_scram_init` first binds the function
there, before any secret exists. That no branch, index or trap depends on a secret is a property
of the source; clang keeping it and the CPU's instructions taking data-independent time are
assumed.

## What is proven

39 laws, in `src/laws.clvr`. **31 are proven**, 30 by Clever's kernel (`proof by bv`) and 1 in
Lean (`proof by lean:`):

- **Results and layout**: the codes are errors in increasing order, so distinct, and no length a
  step returns is one (`codes_distinct`); the regions of pb and ks fit and do not overlap
  (`layout_fits`).
- **Base64 digits**: the alphabet is RFC 4648's table and a bijection on 0..63 (`b64_dec_enc`,
  `b64_enc_dec`, `b64_alphabet_rfc4648`), and the branch-free digit maps the groups use are
  that table (`b64_enc_arith`, `b64_dec_arith`).
- **Phases and verdict**: the phase function `phaseNext` allows steps only in order (start only
  from READY, a client-final only from FIRST, success only from FINAL); DONE and FAILED lead
  only to FAILED; a refusal ends the exchange; each step that passes in its phase advances
  (`phase_*`). `start` and `server_first` proceed only when `phaseNext` gives the next phase, so
  these laws are about the check the exports make. The verdict function `finalResult` gives 0
  only in FINAL for a well-formed `v=` that matched, and otherwise an error code; `finalPhase`
  is DONE exactly when the result is 0 (`final_*`).
- **Messages**: the longest client-first and client-final fit SCRAM_OUT_MAX and the longest
  AuthMessage fits PB_AUTH_MAX (`client_first_fits`, `client_final_fits`, `auth_message_fits`);
  a digit extends a count in range, a count above 2^31 - 1 stays above it, and a non-digit makes
  it unreadable (`iter_digit_*`).
- **Base64 groups**: each of the three group functions decodes what it encodes, and a group that
  decodes is the encoding of its value, pad bits zero (`b64_group_*`, `b64_pad1_*`,
  `b64_pad2_*`).
- **SASLprep**: the branch-free class of a secret byte is the table's (`prep_class_secret`).

8 are tested by sampling, not proven (`tests/tested_laws.txt`; `clever test` samples at least
20 inputs each, 300 with `--full`), because they are stated over `Bytes`, which CleverLang's
model leaves unbounded: outside FINAL no server-final succeeds and `verified` stays
false, and outside FIRST server-first writes nothing (both over the exports themselves); a
printable extension of the client nonce is accepted; base64 over whole buffers (round trip, one
text per value); the verdict over a secret password of any length equals the plain loop's;
SASLprep returns printable ASCII byte for byte; the user name's escaping reads back.

`nonce_must_extend` is proven by Lean (`proof by lean:` against the model `clever lean` emits;
core Lean 4.34.0, no `sorry`, only the axioms `propext`, `Classical.choice`, `Quot.sound`): a
nonce that passes `nonceCheck` is printable, longer than ours and starts with ours, for any
offsets in pb and msg. It is over arrays, which `bv` does not take, hence Lean; `tests/run.sh`
fails unless it is proven. `clever prove src/laws.clvr` with an empty cache, which starts Lean
for it, takes about 32 s and 1.5 GB at its peak. The step from these helpers to the exports is
the order written above and the two export laws; it is not proven.

A law is accepted by `bv` only if every function it reaches is written without `return` and its
term stays under 100,000 nodes. So every helper named in a `bv` law is a single expression
(`val`s and `if .. else` allowed, no `return`, no loop), and the base64 group functions use the
branch-free digit maps (`b64EncA`, `b64DecA`, each range mask used once), not the copied
if-chains, which make a term over the limit when composed three or four times.

`@noabort(strict)` is proven for all ten exports on every build (`tests/noabort.expect`), and
`dist/` is built with `--require-noabort` under `CLEVER_TV=strict`.

**Not proven**: that an exchange computes RFC 5802's values (tested against RFC 7677's exchange
and 9 more that complete in the default mode, two raw-mode exchanges and random OpenSSL
exchanges; of the 15 records of `scram_exchanges.tv`, x07 to x10 are refusal checks and x13 is
skipped), that the parsers implement the grammar beyond the laws above (tested by 82 negative
vectors and 13 more), that SCRAM is secure, constant time beyond what `clever secrets` checks,
or anything about the C and Wasm on a machine.

## Tests

`tests/run.sh` (its head lists the steps). Expected values come from RFC 7677, from Python,
OpenSSL and a reference agreeing byte for byte, from Python and OpenSSL agreeing
(`tests/kat/extra.tv`), from expectations written by hand from the RFC text
(`tests/vectors/README.md`), and from the OpenSSL command line; never from the code.

- `tests/kat/` runs every record of `tests/vectors/*.tv` and `tests/kat/extra.tv` through the
  exports and `scramStartNonce`: 15 exchanges (every message equal, the verdict 0; exchanges
  whose nonce is the base64 of 18 to 64 bytes through `sasl_scram_start`; x13 has an authzid,
  which a client never sends: it is server-side, not reproducible by a client, counted and
  skipped; the four non-ASCII passwords give E_PREP_NON_ASCII, and with `SCRAM_RAW_PASSWORD`
  E_SIGNATURE), two exchanges that succeed only with `SCRAM_RAW_PASSWORD` (a tab, a byte 0xFF:
  the passwords PostgreSQL hashes raw) and give their SASLprep code without it, 82 + 13 server
  messages that must be refused with the code their reason maps to, or accepted (each with its
  own floor and cap, header and binding data; among them E_DOWNGRADE exactly, the downgrade text
  one character longer or shorter or after `p=`, an empty `e=`, NUL bytes, the client nonce
  changed in its last character, salts of 1024, 1025, 1026 and 1029 bytes), and 71 SASLprep
  inputs against the ASCII rule (one, the lone surrogate U+D800, has no UTF-8 form and is
  skipped). Outputs start as 0xA5, so a byte not written, or written past
  the length, shows; after a refusal they must be unchanged, and `verified` false.
- `tests/refusals/` checks every row of the table above, each beside the same call at the limit
  (accepted), one call per adjacent pair of the check order (the earlier check's code wins),
  and the phases: calls out of order, every call after DONE and FAILED, a wrong `v=`, a state
  without the magic (zeroed, and filled with 0xA5: E_STATE, and st, pb, ks, out and ev
  unchanged), the wipe, ks zero after every end, `verified` false after each. E_SPACE on RFC
  7677's exchange: st, pb and ks compared byte for byte before and after, then the retry must
  give the record's client-first and client-final and the exchange must succeed.
  `sasl_saslprep`'s order: an unknown flag with a short out, a control byte with a short out.
  `nonce-mutations` tests the nonce check through the export: from two accepted server-firsts
  (RFC 7677's, and one with an 88-character client nonce) it must refuse with E_NONCE every
  one-position change of the combined nonce within the client nonce, every removal and
  insertion there, every byte that is not printable (0x00, 0x20, 0x7F, 0x80, 0xFF) put at any
  position or added at the end, every cut to the client nonce's length or shorter, and the
  extension to 1025 characters, and accept the controls (the nonce itself, every printable
  change after the client nonce, the extension to 1024).
- `tests/refusals/limits.c` calls the C exports with lengths no buffer reaches and every slice
  argument (entropy, user, password, cb_name, cb_data, the message, out) pointing into an
  unreadable page, so an export that reads a byte before it refuses faults. st, pb, ks and ev
  are ordinary memory from `sasl_scram_init`, since the state check reads st first. Then an
  exchange through C, with buffers sized by `abi.h`.
- 20 random exchanges (200 with `--full`) from `openssl kdf`, `openssl mac`, `openssl dgst` and
  `openssl base64`: users with `,` and `=`, all three GS2 flags, counts 1 to 4096, salts 1 to
  64 bytes; a third of them with `SCRAM_RAW_PASSWORD` and passwords of any byte 0x01-0xFF
  (each with a control byte, 0x7F, a byte that is not UTF-8, or a space next to a byte of 0x80
  or above). So every raw password holds a byte outside 0x20-0x7E and its record's
  `strict_error` (the code without the flag) is never empty; the generator fails if one is,
  and `tests/kat/` fails such a record. One more at every
  maximum: a user of 255 `,`, 64 bytes of entropy, a 32-character cb-name with 64 bytes of data,
  a server-first of 2048 bytes with a 1024-character nonce, so client-final is 1212 bytes and
  the AuthMessage 4073. All read by `tests/kat/`. `dist/` must regenerate byte for byte and
  `tests/unit/clever.lock` must match the package.
- Vacuity: `clever laws --vacuity` exits 4 when sampling never makes a law's guard false, which
  happens to correct laws whose guard is false only on a few inputs (an exact phase triple, four
  base64 characters, a printable extension of a nonce), and exits 0 when a law could not be
  sampled at all (`untested`). The gate reads its log instead (`tools/vacuity.sh`, right after
  the proofs): a guard the solver shows always true fails; an `untested` law fails; a law only
  sampling reports passes when `tests/vacuity_ok.txt` lists it with evidence that holds in the
  same run, and fails otherwise. The evidence is `bv` (the solver's "the guard is false at") or
  `witness=W` (the law itself proven, and W proven or passing its test, as
  `nonce_accepts_extension` is for `nonce_must_extend`: a witness never vouches for a law that
  is only tested, since sampling never checked its conclusion). A line of any other form
  fails.

An exchange with a real PostgreSQL server is the PostgreSQL client's end-to-end test.

## Limits

SCRAM-SHA-256 only: no SCRAM-SHA-1 or -SHA-512. A client only. SASLprep for printable ASCII
only: a non-ASCII password needs `SCRAM_RAW_PASSWORD`, and a non-ASCII user name is refused.
Channel-binding data is the caller's; the library neither hashes a certificate nor derives a
`tls-exporter` value. No authzid. No reuse of SaltedPassword or of ClientKey and ServerKey
across exchanges. Mechanism negotiation is the caller's. The server-first limit is fixed at
2048 bytes. No fuzzing. Not audited.

Where libpq logs in and this client does not: a role whose iteration count is above the cap
(10,000,000 by default; PostgreSQL allows up to 2^31 - 1), and, without `SCRAM_RAW_PASSWORD`,
a password with a control or non-ASCII byte. With the flag, a non-ASCII password that
PostgreSQL's SASLprep changes still fails (the server refuses the proof). A secret set as a
pre-hashed `SCRAM-SHA-256$..` string whose salt is empty, not canonical (non-zero pad bits) or
over 1024 bytes is E_SALT: no flag relaxes it.

Time: `sasl_scram_server_first` in `dist/clever_sasl.c` (clang 19 `-O2`, x86_64, one core of a
virtual Intel Haswell, two runs), nearly all of it PBKDF2, takes 0.83 to 0.96 µs per iteration:
0.003 s at 4096, 0.09 s at 100,000, 0.85 to 0.92 s at 1,000,000 and 9.3 to 9.6 s at the default
cap of 10,000,000. At 2^31 - 1 it would take about 30 to 34 minutes, in one call that nothing
interrupts. A client that raises the cap for libpq parity accepts that wait.

The default floor is 1, as in libpq and pgx; Cyrus SASL and xdg-go/scram default to 4096, and RFC
7677 §3 says the count "SHOULD be at least 4096" (a PostgreSQL server can be configured lower). A
server impersonated on a connection that does not authenticate it (no TLS certificate check, no
channel binding) can ask for `i=1`, and the ClientProof it receives is then about 4096 times
cheaper to test password guesses against than at 4096. A caller that knows its servers passes a
floor to `sasl_scram_init` (4096 for PostgreSQL's default).
