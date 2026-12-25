
/* ---- clever-sasl: what the prototypes do not show (src/abi.h, appended by tools/dist.sh;
 * docs/DESIGN.md, "The exchange" and "Results and refusals").
 *
 * Fixed-size arrays are bare pointers above. An exchange is three caller-owned buffers that
 * live as long as it: st, CLEVER_SASL_ST_WORDS uint64_t words; pb, CLEVER_SASL_PB_BYTES bytes;
 * ks, CLEVER_SASL_KS_BYTES bytes, which hold secrets. ev of sasl_scram_server_final is 2 words:
 * the offset and the length, in msg, of the server's e= value, written only with
 * CLEVER_SASL_E_SERVER and CLEVER_SASL_E_DOWNGRADE (server text: remove control characters
 * before logging it). v of sasl_scram_state_size is 4 words. Every other buffer is a pointer
 * and its length; outputs must not overlap inputs. A buffer of length 0 may be a null pointer:
 * nothing is read or written through it. An out of CLEVER_SASL_OUT_MAX bytes is never too
 * small for a client message; sasl_saslprep's out must hold sasl_saslprep_out_max(n) bytes for
 * an input of n.
 *
 * Call sasl_scram_wipe on every exit from an exchange, also those the library does not see: an
 * ErrorResponse after client-first or client-final (PostgreSQL's way of refusing a password),
 * an I/O error, giving up after CLEVER_SASL_E_SPACE. Otherwise ks keeps the password's HMAC key
 * (worth the password) or ServerKey. The library erases ks by itself only on success and on an
 * error other than CLEVER_SASL_E_SPACE.
 *
 * A uint64_t result at or above CLEVER_SASL_ERR is an error; its low byte is the code. Every
 * error but CLEVER_SASL_E_SPACE ends the exchange. CLEVER_SASL_E_SPACE is decided before
 * anything is derived or written and leaves st, pb and ks as they were. A call on memory that
 * sasl_scram_init did not make (zeroed memory included) gives CLEVER_SASL_E_STATE and writes
 * nothing. Accept PostgreSQL's AuthenticationOk only when sasl_scram_verified is true. (The
 * prefix is not SASL_: Cyrus SASL's <sasl/sasl.h> defines SASL_* names.) */
#ifndef CLEVER_SASL_ABI
#define CLEVER_SASL_ABI 1
#define CLEVER_SASL_ST_WORDS 32
#define CLEVER_SASL_PB_BYTES 4224
#define CLEVER_SASL_KS_BYTES 128
#define CLEVER_SASL_OUT_MAX 1212

/* the mechanism names: send CLEVER_SASL_MECH_PLUS with CLEVER_SASL_GS2_P and only then,
 * CLEVER_SASL_MECH with CLEVER_SASL_GS2_N or CLEVER_SASL_GS2_Y (RFC 5802 §4) */
#define CLEVER_SASL_MECH "SCRAM-SHA-256"
#define CLEVER_SASL_MECH_PLUS "SCRAM-SHA-256-PLUS"

/* sasl_scram_start's gs2, sasl_scram_init's flags, sasl_saslprep's flags */
#define CLEVER_SASL_GS2_N 0             /* "n,,": no channel binding */
#define CLEVER_SASL_GS2_Y 1             /* "y,,": we can bind, the server offered no -PLUS */
#define CLEVER_SASL_GS2_P 2             /* "p=<cb_name>,,": cb_data computed from this connection
                                           (tls-server-end-point: the hash of the certificate
                                           the server sent on it, RFC 5929 §4.1) */
#define CLEVER_SASL_RAW_PASSWORD 4      /* the password's bytes when SASLprep refuses it */
#define CLEVER_SASL_SASLPREP_QUERY 1    /* a query string (a user name) */

/* limits: inputs longer than these are refused (server messages before they are read) */
#define CLEVER_SASL_ENTROPY_MIN 18
#define CLEVER_SASL_ENTROPY_MAX 64
#define CLEVER_SASL_USER_MAX 255
#define CLEVER_SASL_PASSWORD_MAX 0x1FFFFFFFFFFFFFFFu
#define CLEVER_SASL_CB_NAME_MAX 32
#define CLEVER_SASL_CB_DATA_MAX 64
#define CLEVER_SASL_SERVER_FIRST_MAX 2048
#define CLEVER_SASL_SERVER_FINAL_MAX 512
#define CLEVER_SASL_NONCE_MAX 1024      /* combined nonce characters */
#define CLEVER_SASL_SALT_MAX 1024       /* decoded salt bytes */

/* the iteration count sasl_scram_init uses when given 0, and the largest cap it takes */
#define CLEVER_SASL_ITER_MIN 1
#define CLEVER_SASL_ITER_MAX 10000000
#define CLEVER_SASL_ITER_LIMIT 2147483647

#define CLEVER_SASL_ERR               0xFFFFFFFFFFFFFF00u
#define CLEVER_SASL_IS_ERR(r)         ((uint64_t)(r) >= CLEVER_SASL_ERR)
#define CLEVER_SASL_E_ARG             0xFFFFFFFFFFFFFF01u /* a bad argument */
#define CLEVER_SASL_E_SPACE           0xFFFFFFFFFFFFFF02u /* out too small; nothing changed */
#define CLEVER_SASL_E_ENTROPY         0xFFFFFFFFFFFFFF03u /* entropy not 18 to 64 bytes */
#define CLEVER_SASL_E_PREP_PROHIBITED 0xFFFFFFFFFFFFFF04u /* SASLprep: a control character */
#define CLEVER_SASL_E_PREP_NON_ASCII  0xFFFFFFFFFFFFFF05u /* SASLprep: a byte >= 0x80 */
#define CLEVER_SASL_E_MALFORMED       0xFFFFFFFFFFFFFF10u /* a server message breaks the grammar */
#define CLEVER_SASL_E_EXTENSION       0xFFFFFFFFFFFFFF11u /* m= in a server message */
#define CLEVER_SASL_E_NONCE           0xFFFFFFFFFFFFFF12u /* r= does not extend our nonce */
#define CLEVER_SASL_E_SALT            0xFFFFFFFFFFFFFF13u /* s= empty, not canonical, too long */
#define CLEVER_SASL_E_ITERATIONS      0xFFFFFFFFFFFFFF14u /* i= is not a posit-number */
#define CLEVER_SASL_E_ITER_RANGE      0xFFFFFFFFFFFFFF15u /* i= outside the floor and cap */
#define CLEVER_SASL_E_SERVER          0xFFFFFFFFFFFFFF16u /* server-final is e=; see ev */
#define CLEVER_SASL_E_DOWNGRADE       0xFFFFFFFFFFFFFF17u /* the server refused a "y,," header */
#define CLEVER_SASL_E_SIGNATURE       0xFFFFFFFFFFFFFF18u /* v= is not the ServerSignature */
#define CLEVER_SASL_E_STATE           0xFFFFFFFFFFFFFF20u /* not an exchange, or out of order */
#endif
