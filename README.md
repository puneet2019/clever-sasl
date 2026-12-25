# clever-sasl

A SCRAM-SHA-256 client (RFC 5802, RFC 7677) and SASLprep for printable ASCII (RFC 4013) in pure
CleverLang 0.4 (0 C implementation files, 0 `unsafe` in `src/`; HMAC, PBKDF2 and SHA-256 from
clever-kdf).

You own the socket, the randomness and every buffer. The engine owns the exchange: it writes the
two client messages, reads the two server messages, and reports success only when the server has
proved that it knows the password. The password and every key derived from it are `Secret<..>`;
the server's signature is compared in constant time. The ten C exports are `@noabort(strict)`; a
refusal of an argument or of a message's form is decided before anything is derived or written
(a signature that does not match is the one refusal that needs a derived value), and returns a
code from a closed set, with a server's `e=` kept apart from a bad signature. The C and Wasm in
`dist/` are generated from `src/`.

Version 0.1.0 is new code. Its tests and proofs are described below; nobody outside the project has
audited it yet. Read [docs/DESIGN.md](docs/DESIGN.md) before you trust it with real passwords.

## Authenticate

Create a `demo/` directory in this checkout with these two files. The messages are a
PostgreSQL exchange (empty user name, password `pencil`, 4096 iterations) from
`tests/vectors/scram_exchanges.tv`, record `x06`.

`demo/clever.toml`

```toml
[package]
name = "demo"

[deps]
sasl = { path = ".." }

[[bin]]
name = "demo"
entry = "main.clvr"
```

`demo/main.clvr`

```clever
package demo

import sasl.*

fun same(a: &Bytes, n: U64, b: &Bytes): Bool {
  if (n != b.len) { return false }
  for (i in 0u64 until n) {
    if (a[i] != b[i]) { return false }
  }
  true
}

fun login(st: &mut Array<U64, 32>, pb: &mut Array<U8, 4224>, ks: &mut Array<Secret<U8>, 128>,
  out: &mut Array<U8, 1212>, ev: &mut Array<U64, 2>): U8 {
  // floor and cap of the iteration count: 0 and 0 select 1 and 10000000
  if (sasl_scram_init(st, pb, ks, 0u64, 0u64, 0u64) != 0u64) { return 1u8 }
  // entropy: 18 fresh bytes from your random source for every exchange. These are the
  // record's, so that the messages below match; a fixed nonce lets a recorded exchange be
  // replayed and verify.
  val n1 = sasl_scram_start(st, pb, ks, out, b"nullnullnullnullnu", b"", b"pencil", SCRAM_GS2_N,
    b"", b"")
  if (!same(out, n1, b"n,,n=,r=bnVsbG51bGxudWxsbnVsbG51")) { return 2u8 }
  val n2 = sasl_scram_server_first(st, pb, ks, out,
    b"r=bnVsbG51bGxudWxsbnVsbG51cHNxbHNlcnZlcm5vbmNlMDAw,s=BxIdKDM+SVRfanWAi5ahrA==,i=4096")
  if (!same(out, n2, b"c=biws,r=bnVsbG51bGxudWxsbnVsbG51cHNxbHNlcnZlcm5vbmNlMDAw,p=E8jrMXWJ4JEzIZmvpjaSLcQwyJ7V6t0erEWeV38waBo=")) {
    return 3u8
  }
  val r = sasl_scram_server_final(st, pb, ks, b"v=p9UQZTt0mRbTXUVjH1499kjFOR0ET1M93aoN2CJPPBk=", ev)
  if (r != 0u64 || !sasl_scram_verified(st)) { return 4u8 }
  0u8
}

fun authenticate(): U8 {
  var st: Array<U64, 32> = [0; 32]
  var pb: Array<U8, 4224> = [0; 4224]
  var ks: Array<Secret<U8>, 128> = [0; 128]
  var out: Array<U8, 1212> = [0; 1212]
  var ev: Array<U64, 2> = [0; 2]
  val r = login(st, pb, ks, out, ev)
  // every exit wipes: after a refusal, an ErrorResponse or an I/O error ks may still hold
  // the password's key or ServerKey
  sasl_scram_wipe(st, pb, ks)
  r
}

// main holds no secret, so the stack authenticate used is erased when it returns
fun main(io: Io): U8 {
  authenticate()
}
```

Build and run it from `demo/`. Success exits silently with status `0`.

```sh
clever build --no-lock --cgu 1 -o build
build/demo
```

`--cgu 1` is for CleverLang 0.4.2: without it, its LLVM build of a program this size that
handles secrets stops with "use of undefined value '@clv.stack.scrub'".

Each step returns the length of the message it wrote, or an error at or above `SASL_ERR`
(`isErr`). Send client-first in PostgreSQL's `SASLInitialResponse` and client-final in
`SASLResponse`; pass the payloads of `AuthenticationSASLContinue` and `AuthenticationSASLFinal`
to the two server steps. Accept `AuthenticationOk` only when `sasl_scram_verified` is true. Call
`sasl_scram_wipe` on every exit, as `authenticate` does: PostgreSQL refuses a password with an
ErrorResponse the library never sees, and until the wipe ks holds the password's key or
ServerKey. Keep the password and ks inside a function like `authenticate`: CleverLang erases the
stack below it when it returns to code that holds no secret, and a program that keeps them in
`main` is erased only at exit. The depth erased is the compiler's estimate and has a limit
(64 KiB through C, 256 KiB through LLVM), so a large buffer belongs to the caller of that
function and not in it (docs/DESIGN.md, "Secrets").
`E_SPACE` is the one error after which a call can be repeated (with a larger out; nothing has
changed); every other error ends the exchange. Keep the message you received and `out` in
separate buffers: outputs must not overlap inputs.

After an `e=` server-final the result is `E_SERVER` (or `E_DOWNGRADE`, below) and `ev` holds
the offset and length of the server's text. It may hold control characters: remove them
before you log it. A password that is not printable ASCII is refused at the start
(`E_PREP_NON_ASCII`, or `E_PREP_PROHIBITED` for a control character) unless the exchange was
made with `SCRAM_RAW_PASSWORD`, which hashes the password's own bytes as PostgreSQL does when
its SASLprep refuses one. For PostgreSQL pass an empty user name and `SCRAM_RAW_PASSWORD`; the
cases where that still differs from libpq, and the time a large iteration count takes, are in
[docs/DESIGN.md](docs/DESIGN.md), with every limit and code.

For channel binding pass `SCRAM_GS2_P`, the binding type (`tls-server-end-point` for
PostgreSQL) and its data, which your TLS layer computes from this connection (the hash of the
certificate the server sent on it), and send the mechanism name `SCRAM_MECH_PLUS`
(`SCRAM-SHA-256-PLUS`). Otherwise send `SCRAM_MECH`, with `SCRAM_GS2_Y` when you could bind but
the server offered no `-PLUS` (a server that then answers
`e=server-does-support-channel-binding` gives `E_DOWNGRADE`: someone removed `-PLUS` from its
list), or `SCRAM_GS2_N`.

From C, link `dist/clever_sasl.c` and include `dist/clever_sasl.h`. `dist/clever_sasl.c` is
compiled as its own translation unit (it declares the exports over byte pointers, so it does not
compile with the header included into it). A slice is a pointer and a `uint64_t` length. `st`,
`pb` and `ks` are pointers to `CLEVER_SASL_ST_WORDS` words and `CLEVER_SASL_PB_BYTES` and
`CLEVER_SASL_KS_BYTES` bytes, `ev` to 2 words; an `out` of `CLEVER_SASL_OUT_MAX` bytes is never
too small. The header also has every limit, the codes, `CLEVER_SASL_IS_ERR(r)` and the mechanism
names `CLEVER_SASL_MECH` and `CLEVER_SASL_MECH_PLUS`.

## Architecture and verified invariants

**39 laws; 31 proven: 30 bit-vector proofs by Clever's kernel and 1 Lean proof.** The kernel's
cover the result codes and the state layout, the base64 alphabet with the branch-free form of it
the decoder uses, the phase and verdict functions, the message lengths, the iteration count's
digits, the base64 group functions and the secret byte class. The Lean proof is the nonce check
(`nonce_must_extend`): a server nonce that passes is printable, longer than the client's and
starts with it. 8 more are tested by sampling, not proven (`tests/tested_laws.txt`). The laws
concern the order of the exchange, the verdict, the nonce check, the message lengths and the
encodings, not the security of SCRAM.

| Module | Laws | Proven | What the laws state |
|---|---:|---:|---|
| [Layout](src/layout.clvr) | 2 | 2 | The codes are distinct errors; the state's regions fit and do not overlap. |
| [Exchange](src/scram.clvr) | 10 | 10 | The phase function allows steps only in order; the verdict function gives success only for a matched signature; the phase server-final stores is DONE exactly when it succeeds. |
| [Exports](src/api.clvr) | 2 | 0 | Out of order, server-final never succeeds and server-first writes nothing (tested). |
| [Messages](src/message.clvr) | 9 | 7 | Messages fit their buffers; counts never wrap; the nonce extends ours; user names escape. |
| [Base64](src/b64.clvr) | 13 | 11 | RFC 4648's alphabet; every group decodes to what it encodes; one text per value. |
| [SASLprep](src/saslprep.clvr) | 3 | 1 | The branch-free verdict over secret bytes is the table's; ASCII comes back unchanged. |

That an exchange computes RFC 5802's values is tested, against RFC 7677's exchange and 9 more of
`tests/vectors/scram_exchanges.tv` that complete in the default mode (x07 to x10, whose
passwords are not ASCII, are refusal checks, and x13, with an authzid, is skipped), two raw-mode
exchanges, and random exchanges and one at every maximum computed with OpenSSL.
[docs/DESIGN.md](docs/DESIGN.md) says what is proven, tested and assumed.

## Build and verify

clever-kdf (package `kdf`) is the one dependency. `clever.toml` takes it from `../deps/kdf`, so a
checkout of clever-kdf 0.1.0 must sit there (or the path be changed) before anything builds.

Set `CLEVER_BIN` to the compiler or put `clever` on PATH. The gate also needs a C compiler that
takes `-fsanitize-trap=undefined` (clang, or GCC 13 or newer) and OpenSSL 3 or newer on PATH
(`openssl kdf`, `openssl mac`, `openssl dgst`, `openssl base64`).

```sh
tests/run.sh
tests/run.sh --full
```

The gate checks the sources and their formatting, proves every law (or tests it, if
`tests/tested_laws.txt` lists it) and checks the laws for vacuity (a law never sampled fails,
and one whose guard sampling seldom makes false passes only with the evidence
`tests/vacuity_ok.txt` names, if it holds in the same run), compares the
exports' @noabort obligations and the `declassify` sites with `tests/noabort.expect` and
`tests/declassify.expect`, runs the CleverLang vector and refusal tests and the C test,
compares random exchanges, raw-mode ones and one at every maximum with OpenSSL, and checks
that `dist/` and `tests/unit/clever.lock` are current. `--full` samples more.

## License

[Apache License 2.0 with LLVM Exceptions](LICENSE) (`Apache-2.0 WITH LLVM-exception`). See also [NOTICE](NOTICE).
