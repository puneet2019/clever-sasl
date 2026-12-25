/* The refusals no CleverLang buffer reaches, through the C ABI of dist/ (tests/run.sh step 3):
 * lengths up to 2^64 - 1 and pointers into a page mapped PROT_NONE, so an export that reads or
 * writes a byte before it refuses faults (caught with sigsetjmp) instead of passing. In each
 * case every slice argument of the call (entropy, user, password, cb_name, cb_data, msg, out;
 * sasl_saslprep's input and out) points at the start of the PROT_NONE page, with the length
 * the case gives. st, pb, ks and ev are not in it: they are ordinary memory made by
 * sasl_scram_init, because the state check reads st first. The order is docs/DESIGN.md's: the
 * state, then every length and range (entropy, user, password, gs2, cb_name and cb_data), then
 * every content, then the space, so each of these must refuse before touching the page (each
 * limit is tried just past it and at four lengths from 2^62 to 2^64 - 1):
 *   st not made by sasl_scram_init (zeros, 0xA5)  CLEVER_SASL_E_STATE, from all three steps
 *   entropy of 0 to 17 or 65 bytes or more        CLEVER_SASL_E_ENTROPY
 *   user of 256 bytes or more                     CLEVER_SASL_E_ARG
 *   password of CLEVER_SASL_PASSWORD_MAX + 1      CLEVER_SASL_E_ARG
 *   gs2 other than n, y and p                     CLEVER_SASL_E_ARG
 *   cb_name or cb_data with n or y; with p, a     CLEVER_SASL_E_ARG
 *   cb_name of 0 or 33 bytes or more, cb_data of
 *   0 or 65 or more
 *   server-first of 0 or 2049 bytes or more       CLEVER_SASL_E_MALFORMED
 *   server-final of 0 or 513 bytes or more        CLEVER_SASL_E_MALFORMED, ev not written
 *   sasl_saslprep, an unknown flag                CLEVER_SASL_E_ARG, whatever the lengths
 *   sasl_saslprep, "pencil" (readable: the verdict reads it before the space check) and out
 *   of 0 or sasl_saslprep_out_max(6) - 1 bytes in the page
 *                                                 CLEVER_SASL_E_SPACE, nothing written
 * And each length at both ends of its range, the other arguments valid, must reach the page:
 * the call faults, so a limit set too tight fails too. Then exchange x01 of
 * tests/vectors/scram_exchanges.tv (its messages copied below) through the C functions, with
 * st, pb and ks sized by abi.h's macros and checked against sasl_scram_state_size, the
 * mechanism name CLEVER_SASL_MECH, every result tested with CLEVER_SASL_IS_ERR, and
 * sasl_scram_wipe on the way out. A buffer of length 0 may be a null pointer (src/abi.h): NULL
 * and 0 for user, password, cb_name and cb_data of a start that succeeds (the same message as
 * with non-null empty buffers), for entropy (CLEVER_SASL_E_ENTROPY), for out of start and
 * server-first (CLEVER_SASL_E_SPACE) and for the msg of both server steps
 * (CLEVER_SASL_E_MALFORMED); an empty sasl_saslprep is 0 with NULL for both; none of them
 * faults. Prints `FAIL <case>: <what>` per failure and a last line
 * `N cases, F failed`; exits 1 if any case fails. */
#define _DEFAULT_SOURCE 1

#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "clever_sasl.h"

/* ---- abi.h at compile time: the sizes, limits, codes and flags of docs/DESIGN.md ------------- */

_Static_assert(CLEVER_SASL_ST_WORDS == 32, "st is 32 words");
_Static_assert(CLEVER_SASL_PB_BYTES == 4224, "pb is 4224 bytes");
_Static_assert(CLEVER_SASL_KS_BYTES == 128, "ks is 128 bytes");
_Static_assert(CLEVER_SASL_OUT_MAX == 1212, "the longest client message is 1212 bytes");
_Static_assert(CLEVER_SASL_PB_BYTES >= 128 + 4073, "pb holds the longest AuthMessage");
_Static_assert(CLEVER_SASL_ENTROPY_MIN == 18 && CLEVER_SASL_ENTROPY_MAX == 64, "entropy 18 to 64");
_Static_assert(CLEVER_SASL_USER_MAX == 255, "a user name of 255 bytes");
_Static_assert(CLEVER_SASL_PASSWORD_MAX == (((uint64_t)1 << 61) - 1), "a password of 2^61 - 1");
_Static_assert(CLEVER_SASL_CB_NAME_MAX == 32 && CLEVER_SASL_CB_DATA_MAX == 64, "cb-name, cb-data");
_Static_assert(CLEVER_SASL_SERVER_FIRST_MAX == 2048, "server-first 2048");
_Static_assert(CLEVER_SASL_SERVER_FINAL_MAX == 512, "server-final 512");
_Static_assert(CLEVER_SASL_NONCE_MAX == 1024 && CLEVER_SASL_SALT_MAX == 1024, "nonce, salt 1024");
_Static_assert(CLEVER_SASL_ITER_MIN == 1 && CLEVER_SASL_ITER_MAX == 10000000, "default floor, cap");
_Static_assert(CLEVER_SASL_ITER_LIMIT == 2147483647, "2^31 - 1");
_Static_assert(CLEVER_SASL_GS2_N == 0 && CLEVER_SASL_GS2_Y == 1 && CLEVER_SASL_GS2_P == 2, "gs2");
_Static_assert(CLEVER_SASL_RAW_PASSWORD == 4 && CLEVER_SASL_SASLPREP_QUERY == 1, "flags");
_Static_assert(CLEVER_SASL_ERR == UINT64_C(0xFFFFFFFFFFFFFF00), "errors start at 2^64 - 256");
_Static_assert(CLEVER_SASL_E_ARG == CLEVER_SASL_ERR + 0x01, "E_ARG 0x01");
_Static_assert(CLEVER_SASL_E_SPACE == CLEVER_SASL_ERR + 0x02, "E_SPACE 0x02");
_Static_assert(CLEVER_SASL_E_ENTROPY == CLEVER_SASL_ERR + 0x03, "E_ENTROPY 0x03");
_Static_assert(CLEVER_SASL_E_PREP_PROHIBITED == CLEVER_SASL_ERR + 0x04, "E_PREP_PROHIBITED 0x04");
_Static_assert(CLEVER_SASL_E_PREP_NON_ASCII == CLEVER_SASL_ERR + 0x05, "E_PREP_NON_ASCII 0x05");
_Static_assert(CLEVER_SASL_E_MALFORMED == CLEVER_SASL_ERR + 0x10, "E_MALFORMED 0x10");
_Static_assert(CLEVER_SASL_E_EXTENSION == CLEVER_SASL_ERR + 0x11, "E_EXTENSION 0x11");
_Static_assert(CLEVER_SASL_E_NONCE == CLEVER_SASL_ERR + 0x12, "E_NONCE 0x12");
_Static_assert(CLEVER_SASL_E_SALT == CLEVER_SASL_ERR + 0x13, "E_SALT 0x13");
_Static_assert(CLEVER_SASL_E_ITERATIONS == CLEVER_SASL_ERR + 0x14, "E_ITERATIONS 0x14");
_Static_assert(CLEVER_SASL_E_ITER_RANGE == CLEVER_SASL_ERR + 0x15, "E_ITER_RANGE 0x15");
_Static_assert(CLEVER_SASL_E_SERVER == CLEVER_SASL_ERR + 0x16, "E_SERVER 0x16");
_Static_assert(CLEVER_SASL_E_DOWNGRADE == CLEVER_SASL_ERR + 0x17, "E_DOWNGRADE 0x17");
_Static_assert(CLEVER_SASL_E_SIGNATURE == CLEVER_SASL_ERR + 0x18, "E_SIGNATURE 0x18");
_Static_assert(CLEVER_SASL_E_STATE == CLEVER_SASL_ERR + 0x20, "E_STATE 0x20");
_Static_assert(CLEVER_SASL_IS_ERR(CLEVER_SASL_ERR), "2^64 - 256 is an error");
_Static_assert(CLEVER_SASL_IS_ERR(CLEVER_SASL_E_STATE), "E_STATE is an error");
_Static_assert(CLEVER_SASL_IS_ERR(UINT64_MAX), "the largest value is an error");
_Static_assert(!CLEVER_SASL_IS_ERR(CLEVER_SASL_ERR - 1), "2^64 - 257 is a length");
_Static_assert(!CLEVER_SASL_IS_ERR(CLEVER_SASL_OUT_MAX), "no message length is an error");
_Static_assert(!CLEVER_SASL_IS_ERR(CLEVER_SASL_PASSWORD_MAX), "no password length is an error");
_Static_assert(!CLEVER_SASL_IS_ERR(0), "0 is a success");
_Static_assert(sizeof CLEVER_SASL_MECH == 14, "SCRAM-SHA-256");
_Static_assert(sizeof CLEVER_SASL_MECH_PLUS == 19, "SCRAM-SHA-256-PLUS");

#define NCASE_WILD 4

/* ---- the harness: one page that faults on any access ----------------------------------------- */

static uint8_t *guard;
static sigjmp_buf env;
static volatile sig_atomic_t last_signal;
static int cases;
static int wrong;

static void on_signal(int sig) {
  last_signal = sig;
  siglongjmp(env, 1);
}

typedef uint64_t (*callfn)(const uint64_t *a);

enum outcome { O_RETURNED, O_FAULT, O_TRAP, O_TIMEOUT };

static const char *const outcome_text[] = {"returned", "faulted (touched memory)", "trapped",
                                           "ran too long"};

/* What the call did: it returned (value in *res), or a signal ended it. */
static enum outcome attempt(callfn f, const uint64_t *a, uint64_t *res) {
  volatile int result = O_RETURNED;
  *res = 0;
  if (sigsetjmp(env, 1) == 0) {
    alarm(30);
    *res = f(a);
    alarm(0);
  } else {
    alarm(0);
    switch (last_signal) {
    case SIGSEGV:
    case SIGBUS:
      result = O_FAULT;
      break;
    case SIGALRM:
      result = O_TIMEOUT;
      break;
    default:
      result = O_TRAP;
      break;
    }
  }
  return (enum outcome)result;
}

static void fail(const char *name, const char *what) {
  wrong++;
  printf("FAIL %s: %s\n", name, what);
}

/* The call must return want and touch no byte of the guard page. */
static void expect_code(const char *name, callfn f, const uint64_t *a, uint64_t want) {
  uint64_t got;
  enum outcome o = attempt(f, a, &got);
  cases++;
  if (o != O_RETURNED) {
    char what[160];
    snprintf(what, sizeof what, "%s, want the code 0x%llx", outcome_text[o],
             (unsigned long long)(want & 0xFF));
    fail(name, what);
  } else if (got != want) {
    char what[160];
    snprintf(what, sizeof what, "returned 0x%llx, want 0x%llx", (unsigned long long)got,
             (unsigned long long)want);
    fail(name, what);
  }
}

/* The call must go on to use the memory: it faults. */
static void expect_fault(const char *name, callfn f, const uint64_t *a) {
  uint64_t got;
  enum outcome o = attempt(f, a, &got);
  cases++;
  if (o != O_FAULT) {
    char what[160];
    snprintf(what, sizeof what, "%s (0x%llx), want a fault: the limit refused too early",
             outcome_text[o], (unsigned long long)got);
    fail(name, what);
  }
}

/* The harness itself: a read and a write of the guard page fault, or no case below means
 * anything. */
static void harness(void) {
  for (int w = 0; w < 2; w++) {
    volatile int result = O_RETURNED;
    if (sigsetjmp(env, 1) == 0) {
      if (w == 0) {
        volatile uint8_t sink = ((volatile uint8_t *)guard)[0];
        (void)sink;
      } else {
        ((volatile uint8_t *)guard)[0] = 1;
      }
    } else {
      result = last_signal == SIGSEGV || last_signal == SIGBUS ? O_FAULT : O_TRAP;
    }
    cases++;
    if (result != O_FAULT) {
      fail("harness", w == 0 ? "a read of the PROT_NONE page did not fault"
                             : "a write of the PROT_NONE page did not fault");
    }
  }
}

/* ---- the exchange's memory, ordinary memory made by sasl_scram_init -------------------------- */

static uint64_t st[CLEVER_SASL_ST_WORDS];
static uint8_t pb[CLEVER_SASL_PB_BYTES];
static uint8_t ks[CLEVER_SASL_KS_BYTES];
static uint64_t ev[2];

/* tests/vectors/scram_exchanges.tv, x01: the user "user", the password "", 18 bytes of entropy
 * whose base64 is the client nonce fyko+d2lbbFgONRv9qkxdawL, one iteration. */
static const uint8_t x01_entropy[18] = {0x7f, 0x29, 0x28, 0xf9, 0xdd, 0xa5, 0x6d, 0xb1, 0x60,
                                        0x38, 0xd4, 0x6f, 0xf6, 0xa9, 0x31, 0x75, 0xac, 0x0b};
static const char x01_client_first[] = "n,,n=user,r=fyko+d2lbbFgONRv9qkxdawL";
static const char x01_server_first[] =
    "r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=pw==,i=1";
static const char x01_client_final[] =
    "c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,"
    "p=8AmkE+qP3KEgOQSs8SIe5Pb+dMdnysTDT52WghbaXKc=";
static const char x01_server_final[] = "v=NkbjTS5NlvwkxtC7TY6yvOCvqni89gpaYhwWdYRMwbE=";

/* a setup call that did not give what it must: a failed case, and the case after it runs on
 * whatever state that left */
static void die(const char *what) {
  cases++;
  wrong++;
  printf("FAIL setup: %s\n", what);
}

/* junk in all three, then sasl_scram_init */
static void fresh_ready(uint64_t flags) {
  memset(st, 0xA5, sizeof st);
  memset(pb, 0xA5, sizeof pb);
  memset(ks, 0xA5, sizeof ks);
  memset(ev, 0xA5, sizeof ev);
  if (sasl_scram_init(st, pb, ks, 0, 0, flags) != 0) { die("sasl_scram_init"); }
}

/* x01's client-first, written into a real buffer */
static void fresh_first(void) {
  static uint8_t out[CLEVER_SASL_OUT_MAX];
  fresh_ready(0);
  uint64_t n = sasl_scram_start(st, pb, ks, out, sizeof out, x01_entropy, sizeof x01_entropy,
                                (const uint8_t *)"user", 4, (const uint8_t *)"", 0,
                                CLEVER_SASL_GS2_N, (const uint8_t *)"", 0, (const uint8_t *)"", 0);
  if (n != sizeof x01_client_first - 1 || memcmp(out, x01_client_first, (size_t)n) != 0) {
    die("x01's client-first");
  }
}

/* and x01's server-first */
static void fresh_final(void) {
  static uint8_t out[CLEVER_SASL_OUT_MAX];
  fresh_first();
  uint64_t n = sasl_scram_server_first(st, pb, ks, out, sizeof out,
                                       (const uint8_t *)x01_server_first,
                                       sizeof x01_server_first - 1);
  if (n != sizeof x01_client_final - 1 || memcmp(out, x01_client_final, (size_t)n) != 0) {
    die("x01's client-final");
  }
}

/* ---- the calls: a null pointer with length 0 ------------------------------------------------- */

static uint8_t null_out[CLEVER_SASL_OUT_MAX];

/* a = {mask}: bit 0 user, 1 password, 2 cb_name, 3 cb_data are NULL (else a non-null empty
 * buffer); entropy and out are real */
static uint64_t call_start_nulls(const uint64_t *a) {
  static const uint8_t empty[1] = {0};
  return sasl_scram_start(st, pb, ks, null_out, sizeof null_out, x01_entropy, sizeof x01_entropy,
                          a[0] & 1 ? NULL : empty, 0, a[0] & 2 ? NULL : empty, 0,
                          CLEVER_SASL_GS2_N, a[0] & 4 ? NULL : empty, 0, a[0] & 8 ? NULL : empty,
                          0);
}

/* a = {which}: 0 entropy NULL/0, 1 out NULL/0; the rest valid */
static uint64_t call_start_null_arg(const uint64_t *a) {
  return sasl_scram_start(st, pb, ks, a[0] == 1 ? NULL : null_out, a[0] == 1 ? 0 : sizeof null_out,
                          a[0] == 0 ? NULL : x01_entropy, a[0] == 0 ? 0 : sizeof x01_entropy,
                          (const uint8_t *)"user", 4, (const uint8_t *)"", 0, CLEVER_SASL_GS2_N,
                          (const uint8_t *)"", 0, (const uint8_t *)"", 0);
}

/* a = {which}: 0 out NULL/0 with x01's server-first, 1 msg NULL/0 */
static uint64_t call_server_first_null(const uint64_t *a) {
  return sasl_scram_server_first(st, pb, ks, a[0] == 0 ? NULL : null_out,
                                 a[0] == 0 ? 0 : sizeof null_out,
                                 a[0] == 1 ? NULL : (const uint8_t *)x01_server_first,
                                 a[0] == 1 ? 0 : sizeof x01_server_first - 1);
}

/* no arguments: msg NULL/0 */
static uint64_t call_server_final_null(const uint64_t *a) {
  (void)a;
  return sasl_scram_server_final(st, pb, ks, NULL, 0, ev);
}

/* ---- the calls: every slice argument is the guard page --------------------------------------- */

/* a = {entropy_len, user_len, password_len, gs2, cb_name_len, cb_data_len, out_len} */
static uint64_t call_start(const uint64_t *a) {
  return sasl_scram_start(st, pb, ks, guard, a[6], guard, a[0], guard, a[1], guard, a[2], a[3],
                          guard, a[4], guard, a[5]);
}

/* a = {msg_len, out_len} */
static uint64_t call_server_first(const uint64_t *a) {
  return sasl_scram_server_first(st, pb, ks, guard, a[1], guard, a[0]);
}

/* a = {msg_len} */
static uint64_t call_server_final(const uint64_t *a) {
  return sasl_scram_server_final(st, pb, ks, guard, a[0], ev);
}

/* a = {out_len, input_len, flags}: out and input in the page */
static uint64_t call_prep_guard(const uint64_t *a) {
  return sasl_saslprep(guard, a[0], guard, a[1], a[2]);
}

/* a = {out_len, flags}: "pencil" readable, out in the page */
static uint64_t call_prep_pencil(const uint64_t *a) {
  return sasl_saslprep(guard, a[0], (const uint8_t *)"pencil", 6, a[1]);
}

static const uint64_t wild[NCASE_WILD] = {(uint64_t)1 << 62, (uint64_t)1 << 63, UINT64_MAX - 63,
                                          UINT64_MAX};

/* names: <what>/<value> */
static void name_of(char *buf, size_t n, const char *what, uint64_t v) {
  snprintf(buf, n, "%s/%llu", what, (unsigned long long)v);
}

/* start with the neutral lengths (entropy 18, nothing else, out 1212) but the one under test */
static void start_case(const char *what, int param, uint64_t value, uint64_t flags, uint64_t gs2,
                       uint64_t cbn, uint64_t cbd, int fault, uint64_t want) {
  uint64_t a[7] = {18, 0, 0, gs2, cbn, cbd, CLEVER_SASL_OUT_MAX};
  char name[96];
  if (param >= 0) { a[param] = value; }
  name_of(name, sizeof name, what, value);
  fresh_ready(flags);
  if (fault) {
    expect_fault(name, call_start, a);
  } else {
    expect_code(name, call_start, a, want);
  }
}

int main(void) {
  long page = sysconf(_SC_PAGESIZE);
  void *m = mmap(NULL, (size_t)page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (m == MAP_FAILED) {
    printf("FAIL harness: mmap failed\n1 cases, 1 failed\n");
    return 1;
  }
  guard = m;
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_signal;
  sigemptyset(&sa.sa_mask);
  int sigs[] = {SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE, SIGABRT, SIGALRM};
  for (size_t i = 0; i < sizeof sigs / sizeof sigs[0]; i++) { sigaction(sigs[i], &sa, NULL); }
  harness();

  /* ---- sasl_scram_start: refused before a byte of the page is touched ------------------------ */
  /* entropy: 18 to 64 bytes */
  for (uint64_t n = 0; n < 18; n++) {
    start_case("start/entropy", 0, n, 0, 0, 0, 0, 0, CLEVER_SASL_E_ENTROPY);
  }
  start_case("start/entropy", 0, 65, 0, 0, 0, 0, 0, CLEVER_SASL_E_ENTROPY);
  start_case("start/entropy", 0, 66, 0, 0, 0, 0, 0, CLEVER_SASL_E_ENTROPY);
  start_case("start/entropy", 0, 4096, 0, 0, 0, 0, 0, CLEVER_SASL_E_ENTROPY);
  for (int k = 0; k < NCASE_WILD; k++) {
    start_case("start/entropy", 0, wild[k], 0, 0, 0, 0, 0, CLEVER_SASL_E_ENTROPY);
  }
  start_case("start/entropy-with-other-errors", 0, 17, 0, 3, 0, 0, 0, CLEVER_SASL_E_ENTROPY);
  start_case("start/entropy-at-limit", 0, 18, 0, 0, 0, 0, 1, 0);
  start_case("start/entropy-at-limit", 0, 64, 0, 0, 0, 0, 1, 0);
  /* user: at most 255 bytes */
  start_case("start/user", 1, 256, 0, 0, 0, 0, 0, CLEVER_SASL_E_ARG);
  start_case("start/user", 1, 257, 0, 0, 0, 0, 0, CLEVER_SASL_E_ARG);
  start_case("start/user", 1, 65536, 0, 0, 0, 0, 0, CLEVER_SASL_E_ARG);
  for (int k = 0; k < NCASE_WILD; k++) {
    start_case("start/user", 1, wild[k], 0, 0, 0, 0, 0, CLEVER_SASL_E_ARG);
    start_case("start/user-raw", 1, wild[k], CLEVER_SASL_RAW_PASSWORD, 0, 0, 0, 0,
               CLEVER_SASL_E_ARG);
  }
  start_case("start/user-at-limit", 1, 255, 0, 0, 0, 0, 1, 0);
  start_case("start/user-at-limit", 1, 1, 0, 0, 0, 0, 1, 0);
  /* password: at most 2^61 - 1 bytes */
  start_case("start/password", 2, CLEVER_SASL_PASSWORD_MAX + 1, 0, 0, 0, 0, 0, CLEVER_SASL_E_ARG);
  start_case("start/password", 2, CLEVER_SASL_PASSWORD_MAX + 2, 0, 0, 0, 0, 0, CLEVER_SASL_E_ARG);
  start_case("start/password-raw", 2, CLEVER_SASL_PASSWORD_MAX + 1, CLEVER_SASL_RAW_PASSWORD, 0, 0,
             0, 0, CLEVER_SASL_E_ARG);
  for (int k = 0; k < NCASE_WILD; k++) {
    start_case("start/password", 2, wild[k], 0, 0, 0, 0, 0, CLEVER_SASL_E_ARG);
    start_case("start/password-raw", 2, wild[k], CLEVER_SASL_RAW_PASSWORD, 0, 0, 0, 0,
               CLEVER_SASL_E_ARG);
  }
  start_case("start/password-at-limit", 2, CLEVER_SASL_PASSWORD_MAX, 0, 0, 0, 0, 1, 0);
  start_case("start/password-at-limit-raw", 2, CLEVER_SASL_PASSWORD_MAX, CLEVER_SASL_RAW_PASSWORD,
             0, 0, 0, 1, 0);
  start_case("start/password-at-limit", 2, 1, 0, 0, 0, 0, 1, 0);
  /* gs2: n, y, p */
  start_case("start/gs2", 3, 3, 0, 0, 0, 0, 0, CLEVER_SASL_E_ARG);
  start_case("start/gs2", 3, 4, 0, 0, 0, 0, 0, CLEVER_SASL_E_ARG);
  start_case("start/gs2", 3, 255, 0, 0, 0, 0, 0, CLEVER_SASL_E_ARG);
  start_case("start/gs2", 3, (uint64_t)1 << 32, 0, 0, 0, 0, 0, CLEVER_SASL_E_ARG);
  start_case("start/gs2", 3, UINT64_MAX, 0, 0, 0, 0, 0, CLEVER_SASL_E_ARG);
  /* cb_name and cb_data: none for n and y, 1 to 32 and 1 to 64 for p */
  start_case("start/cb-name-with-n", 4, 1, 0, 0, 0, 0, 0, CLEVER_SASL_E_ARG);
  start_case("start/cb-data-with-n", 5, 1, 0, 0, 0, 0, 0, CLEVER_SASL_E_ARG);
  start_case("start/cb-name-with-y", 4, 1, 0, 1, 0, 0, 0, CLEVER_SASL_E_ARG);
  start_case("start/cb-data-with-y", 5, 1, 0, 1, 0, 0, 0, CLEVER_SASL_E_ARG);
  start_case("start/cb-name-0-with-p", 4, 0, 0, 2, 0, 1, 0, CLEVER_SASL_E_ARG);
  start_case("start/cb-data-0-with-p", 5, 0, 0, 2, 1, 0, 0, CLEVER_SASL_E_ARG);
  start_case("start/cb-name-33", 4, 33, 0, 2, 0, 1, 0, CLEVER_SASL_E_ARG);
  start_case("start/cb-name-1000", 4, 1000, 0, 2, 0, 1, 0, CLEVER_SASL_E_ARG);
  start_case("start/cb-data-65", 5, 65, 0, 2, 1, 0, 0, CLEVER_SASL_E_ARG);
  start_case("start/cb-data-1000", 5, 1000, 0, 2, 1, 0, 0, CLEVER_SASL_E_ARG);
  for (int k = 0; k < NCASE_WILD; k++) {
    start_case("start/cb-name-wild", 4, wild[k], 0, 2, 0, 1, 0, CLEVER_SASL_E_ARG);
    start_case("start/cb-data-wild", 5, wild[k], 0, 2, 1, 0, 0, CLEVER_SASL_E_ARG);
    start_case("start/cb-name-wild-n", 4, wild[k], 0, 0, 0, 0, 0, CLEVER_SASL_E_ARG);
    start_case("start/cb-data-wild-y", 5, wild[k], 0, 1, 0, 0, 0, CLEVER_SASL_E_ARG);
  }
  start_case("start/cb-name-at-limit", 4, 32, 0, 2, 0, 1, 1, 0);
  start_case("start/cb-data-at-limit", 5, 64, 0, 2, 1, 0, 1, 0);
  start_case("start/cb-name-1", 4, 1, 0, 2, 0, 1, 1, 0);
  start_case("start/cb-data-1", 5, 1, 0, 2, 1, 0, 1, 0);
  /* every length wrong at once: the first of the order, the entropy's */
  {
    uint64_t a[7] = {17, 256, CLEVER_SASL_PASSWORD_MAX + 1, 3, 33, 65, 0};
    fresh_ready(0);
    expect_code("start/all-wrong", call_start, a, CLEVER_SASL_E_ENTROPY);
    a[0] = 18;
    fresh_ready(0);
    expect_code("start/all-wrong-but-entropy", call_start, a, CLEVER_SASL_E_ARG);
  }
  /* every neutral length valid: the call reads its arguments, so it faults */
  start_case("start/neutral", -1, 0, 0, 0, 0, 0, 1, 0);
  start_case("start/neutral-y", -1, 0, 0, 1, 0, 0, 1, 0);

  /* ---- the same calls on memory sasl_scram_init did not make: E_STATE, nothing touched ------- */
  {
    uint64_t a[7] = {18, 0, 0, 0, 0, 0, CLEVER_SASL_OUT_MAX};
    uint64_t b[2] = {10, CLEVER_SASL_OUT_MAX};
    uint64_t c[1] = {10};
    memset(st, 0, sizeof st);
    expect_code("nomagic/start", call_start, a, CLEVER_SASL_E_STATE);
    expect_code("nomagic/server-first", call_server_first, b, CLEVER_SASL_E_STATE);
    expect_code("nomagic/server-final", call_server_final, c, CLEVER_SASL_E_STATE);
    a[0] = 17;
    a[1] = 256;
    expect_code("nomagic/start-wrong-lengths", call_start, a, CLEVER_SASL_E_STATE);
    b[0] = 2049;
    expect_code("nomagic/server-first-wrong-length", call_server_first, b, CLEVER_SASL_E_STATE);
    c[0] = 513;
    expect_code("nomagic/server-final-wrong-length", call_server_final, c, CLEVER_SASL_E_STATE);
    memset(st, 0xA5, sizeof st);
    expect_code("nomagic-a5/start", call_start, a, CLEVER_SASL_E_STATE);
    expect_code("nomagic-a5/server-first", call_server_first, b, CLEVER_SASL_E_STATE);
    expect_code("nomagic-a5/server-final", call_server_final, c, CLEVER_SASL_E_STATE);
    if (sasl_scram_verified(st)) { fail("nomagic-a5/verified", "true"); }
    cases++;
    if (sasl_scram_error(st) != CLEVER_SASL_E_STATE) { fail("nomagic-a5/error", "not E_STATE"); }
    cases++;
  }

  /* ---- sasl_scram_server_first: 2048 bytes at the most --------------------------------------- */
  for (int k = -3; k < NCASE_WILD; k++) {
    uint64_t len = k < 0 ? (uint64_t)(2049 + 100 * (k + 3)) : wild[k];
    if (k == -3) { len = 2049; }
    uint64_t a[2] = {len, CLEVER_SASL_OUT_MAX};
    char name[96];
    name_of(name, sizeof name, "server-first/msg", len);
    fresh_first();
    expect_code(name, call_server_first, a, CLEVER_SASL_E_MALFORMED);
  }
  {
    uint64_t a[2] = {0, CLEVER_SASL_OUT_MAX};
    fresh_first();
    expect_code("server-first/msg/0", call_server_first, a, CLEVER_SASL_E_MALFORMED);
    a[0] = 2048;
    fresh_first();
    expect_fault("server-first/msg-at-limit/2048", call_server_first, a);
    a[0] = 2047;
    fresh_first();
    expect_fault("server-first/msg-at-limit/2047", call_server_first, a);
    a[0] = 1;
    fresh_first();
    expect_fault("server-first/msg-at-limit/1", call_server_first, a);
  }

  /* ---- sasl_scram_server_final: 512 bytes at the most ---------------------------------------- */
  for (int k = -3; k < NCASE_WILD; k++) {
    uint64_t len = k < 0 ? (uint64_t)(513 + 100 * (k + 3)) : wild[k];
    uint64_t a[1] = {len};
    char name[96];
    name_of(name, sizeof name, "server-final/msg", len);
    fresh_final();
    expect_code(name, call_server_final, a, CLEVER_SASL_E_MALFORMED);
    cases++;
    if (ev[0] != 0xA5A5A5A5A5A5A5A5u || ev[1] != 0xA5A5A5A5A5A5A5A5u) {
      fail(name, "ev was written");
    }
  }
  {
    uint64_t a[1] = {0};
    fresh_final();
    expect_code("server-final/msg/0", call_server_final, a, CLEVER_SASL_E_MALFORMED);
    a[0] = 512;
    fresh_final();
    expect_fault("server-final/msg-at-limit/512", call_server_final, a);
    a[0] = 511;
    fresh_final();
    expect_fault("server-final/msg-at-limit/511", call_server_final, a);
    a[0] = 1;
    fresh_final();
    expect_fault("server-final/msg-at-limit/1", call_server_final, a);
  }

  /* ---- sasl_saslprep ------------------------------------------------------------------------- */
  {
    static const uint64_t flags_bad[] = {2, 3, 4, 5, 8, 256, (uint64_t)1 << 32, (uint64_t)1 << 63,
                                         UINT64_MAX};
    for (size_t i = 0; i < sizeof flags_bad / sizeof flags_bad[0]; i++) {
      char name[96];
      uint64_t a[3] = {0, 6, flags_bad[i]};
      name_of(name, sizeof name, "saslprep/flags-out0", flags_bad[i]);
      expect_code(name, call_prep_guard, a, CLEVER_SASL_E_ARG);
      a[0] = 6;
      name_of(name, sizeof name, "saslprep/flags-out6", flags_bad[i]);
      expect_code(name, call_prep_guard, a, CLEVER_SASL_E_ARG);
      for (int k = 0; k < NCASE_WILD; k++) {
        a[0] = wild[k];
        a[1] = wild[(k + 1) % NCASE_WILD];
        name_of(name, sizeof name, "saslprep/flags-wild-lengths", flags_bad[i]);
        expect_code(name, call_prep_guard, a, CLEVER_SASL_E_ARG);
      }
      uint64_t p[2] = {0, flags_bad[i]};
      name_of(name, sizeof name, "saslprep/flags-pencil", flags_bad[i]);
      expect_code(name, call_prep_pencil, p, CLEVER_SASL_E_ARG);
    }
    /* "pencil" is readable, so the verdict is computed; out of 5 bytes in the page: E_SPACE */
    for (uint64_t f = 0; f < 2; f++) {
      uint64_t p[2] = {sasl_saslprep_out_max(6) - 1, f};
      expect_code("saslprep/space-pencil", call_prep_pencil, p, CLEVER_SASL_E_SPACE);
      p[0] = 0;
      expect_code("saslprep/space-pencil-out0", call_prep_pencil, p, CLEVER_SASL_E_SPACE);
      p[0] = sasl_saslprep_out_max(6);
      expect_fault("saslprep/space-pencil-at-limit", call_prep_pencil, p);
      p[0] = sasl_saslprep_out_max(6) + 1;
      expect_fault("saslprep/space-pencil-over-limit", call_prep_pencil, p);
      uint64_t g[3] = {10, 1, f};
      expect_fault("saslprep/input-in-page", call_prep_guard, g);
      g[0] = 0;
      g[1] = 0;
      expect_code("saslprep/empty", call_prep_guard, g, 0);
      g[1] = UINT64_MAX;
      expect_fault("saslprep/input-wild", call_prep_guard, g);
    }
    cases++;
    if (sasl_saslprep_out_max(0) != 0) { fail("saslprep/out-max/0", "not 0"); }
    cases++;
    if (sasl_saslprep_out_max(6) != 6) { fail("saslprep/out-max/6", "not 6"); }
    for (int k = 0; k < NCASE_WILD; k++) {
      cases++;
      if (sasl_saslprep_out_max(wild[k]) != wild[k]) { fail("saslprep/out-max/wild", "not n"); }
    }
  }

  /* ---- a buffer of length 0 may be a null pointer -------------------------------------------- */
  {
    static uint8_t ref[CLEVER_SASL_OUT_MAX];
    uint64_t a[1] = {0};
    for (uint64_t mask = 0; mask < 16; mask++) {
      char name[96];
      a[0] = mask;
      name_of(name, sizeof name, "null/start-mask", mask);
      memset(null_out, 0xA5, sizeof null_out);
      fresh_ready(0);
      expect_code(name, call_start_nulls, a, 32);
      cases++;
      if (mask == 0) {
        memcpy(ref, null_out, sizeof ref);
        if (memcmp(ref, "n,,n=,r=", 8) != 0) { fail(name, "not client-first of an empty user"); }
      } else if (memcmp(null_out, ref, sizeof ref) != 0) {
        fail(name, "a message that differs from the one with non-null empty buffers");
      }
    }
    a[0] = 0;
    fresh_ready(0);
    expect_code("null/start-entropy", call_start_null_arg, a, CLEVER_SASL_E_ENTROPY);
    a[0] = 1;
    fresh_ready(0);
    expect_code("null/start-out", call_start_null_arg, a, CLEVER_SASL_E_SPACE);
    /* E_SPACE changed nothing: the same state takes the call again with a real out */
    a[0] = 2;
    expect_code("null/start-after-space", call_start_null_arg, a, sizeof x01_client_first - 1);
    a[0] = 0;
    fresh_first();
    expect_code("null/server-first-out", call_server_first_null, a, CLEVER_SASL_E_SPACE);
    a[0] = 1;
    fresh_first();
    expect_code("null/server-first-msg", call_server_first_null, a, CLEVER_SASL_E_MALFORMED);
    fresh_final();
    expect_code("null/server-final-msg", call_server_final_null, a, CLEVER_SASL_E_MALFORMED);
    cases++;
    if (ev[0] != 0xA5A5A5A5A5A5A5A5u || ev[1] != 0xA5A5A5A5A5A5A5A5u) {
      fail("null/server-final-msg", "ev was written");
    }
    cases++;
    if (sasl_saslprep(NULL, 0, NULL, 0, 0) != 0 || sasl_saslprep(NULL, 0, NULL, 0, 1) != 0) {
      fail("null/saslprep-empty", "not 0");
    }
  }

  /* ---- an exchange through the C functions, buffers sized by abi.h --------------------------- */
  {
    uint64_t st2[CLEVER_SASL_ST_WORDS];
    uint8_t pb2[CLEVER_SASL_PB_BYTES];
    uint8_t ks2[CLEVER_SASL_KS_BYTES];
    uint8_t out[CLEVER_SASL_OUT_MAX];
    uint64_t ev2[2] = {0xA5A5A5A5A5A5A5A5u, 0xA5A5A5A5A5A5A5A5u};
    uint64_t v[4] = {1, 2, 3, 4};
    sasl_scram_state_size(v);
    cases++;
    if (v[0] != CLEVER_SASL_ST_WORDS || v[1] != CLEVER_SASL_PB_BYTES ||
        v[2] != CLEVER_SASL_KS_BYTES || v[3] != CLEVER_SASL_OUT_MAX) {
      fail("exchange/state-size", "sasl_scram_state_size differs from abi.h");
    }
    cases++;
    if (strcmp(CLEVER_SASL_MECH, "SCRAM-SHA-256") != 0) { fail("exchange/mech", "name"); }
    cases++;
    if (strcmp(CLEVER_SASL_MECH_PLUS, "SCRAM-SHA-256-PLUS") != 0) {
      fail("exchange/mech-plus", "name");
    }
    memset(st2, 0xA5, sizeof st2);
    memset(pb2, 0xA5, sizeof pb2);
    memset(ks2, 0xA5, sizeof ks2);
    memset(out, 0xA5, sizeof out);
    uint64_t r = sasl_scram_init(st2, pb2, ks2, 0, 0, 0);
    cases++;
    if (CLEVER_SASL_IS_ERR(r) || r != 0) { fail("exchange/init", "not 0"); }
    r = sasl_scram_start(st2, pb2, ks2, out, sizeof out, x01_entropy, sizeof x01_entropy,
                         (const uint8_t *)"user", 4, (const uint8_t *)"", 0, CLEVER_SASL_GS2_N,
                         (const uint8_t *)"", 0, (const uint8_t *)"", 0);
    cases++;
    if (CLEVER_SASL_IS_ERR(r) || r != sizeof x01_client_first - 1 ||
        memcmp(out, x01_client_first, (size_t)r) != 0) {
      fail("exchange/client-first", "differs from x01's");
    }
    cases++;
    if (sasl_scram_verified(st2)) { fail("exchange/verified-after-start", "true"); }
    memset(out, 0xA5, sizeof out);
    r = sasl_scram_server_first(st2, pb2, ks2, out, sizeof out, (const uint8_t *)x01_server_first,
                                sizeof x01_server_first - 1);
    cases++;
    if (CLEVER_SASL_IS_ERR(r) || r != sizeof x01_client_final - 1 ||
        memcmp(out, x01_client_final, (size_t)r) != 0) {
      fail("exchange/client-final", "differs from x01's");
    }
    cases++;
    if (sasl_scram_verified(st2)) { fail("exchange/verified-after-server-first", "true"); }
    r = sasl_scram_server_final(st2, pb2, ks2, (const uint8_t *)x01_server_final,
                                sizeof x01_server_final - 1, ev2);
    cases++;
    if (CLEVER_SASL_IS_ERR(r) || r != 0) { fail("exchange/server-final", "not 0"); }
    cases++;
    if (!sasl_scram_verified(st2)) { fail("exchange/verified", "false after a 0"); }
    cases++;
    if (sasl_scram_error(st2) != 0) { fail("exchange/error", "not 0"); }
    cases++;
    if (ev2[0] != 0xA5A5A5A5A5A5A5A5u || ev2[1] != 0xA5A5A5A5A5A5A5A5u) {
      fail("exchange/ev", "written");
    }
    /* the next call: E_STATE, and the success is not left standing */
    r = sasl_scram_server_final(st2, pb2, ks2, (const uint8_t *)x01_server_final,
                                sizeof x01_server_final - 1, ev2);
    cases++;
    if (r != CLEVER_SASL_E_STATE || !CLEVER_SASL_IS_ERR(r)) {
      fail("exchange/after", "not E_STATE");
    }
    cases++;
    if (sasl_scram_verified(st2)) { fail("exchange/verified-after", "still true"); }
    sasl_scram_wipe(st2, pb2, ks2);
    int zero = 1;
    for (size_t i = 0; i < CLEVER_SASL_ST_WORDS; i++) { zero &= st2[i] == 0; }
    for (size_t i = 0; i < CLEVER_SASL_PB_BYTES; i++) { zero &= pb2[i] == 0; }
    for (size_t i = 0; i < CLEVER_SASL_KS_BYTES; i++) { zero &= ks2[i] == 0; }
    cases++;
    if (!zero) { fail("exchange/wipe", "not all zero"); }
    cases++;
    if (sasl_scram_verified(st2) || sasl_scram_error(st2) != CLEVER_SASL_E_STATE) {
      fail("exchange/after-wipe", "verified or not E_STATE");
    }
  }

  printf("%d cases, %d failed\n", cases, wrong);
  return wrong != 0;
}
