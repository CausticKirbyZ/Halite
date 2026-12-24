/* Host-side KAT rig for the malleable-profile runtime (src/profile.c +
 * src/wirecrypt.c) - the verification surface the Crystal spec suite
 * drives (server/spec/profile_spec.cr compiles and runs this natively;
 * no Windows, no mingw - the ciphertest precedent).
 *
 *   cc -std=c11 -O1 -Wall -Wextra -Iimplant/src \
 *      implant/tools/profiletest.c implant/src/profile.c \
 *      implant/src/wire.c implant/src/wirecrypt.c \
 *      implant/src/sleep_cipher.c -o profiletest
 *
 * Exit code 0 = every check passed. The crypt golden vectors come from
 * profile_vectors.h (independent sources: FIPS-197/RFC 8439/ECRYPT-
 * verified block functions pinned against OpenSSL/python by the
 * sleep-cipher KATs, xor/rc4 computed by the Crystal side). The codec
 * checks are round-trip + strictness + alphabet; the rig also PRINTS
 * "ENC"/"PCT"/"STREAM" parity lines (fixed input -> output bytes, hex)
 * that the spec compares against the Crystal side byte-for-byte.
 *
 * The rig compiles profile.c WITHOUT a builder-generated pic_profile.h,
 * so it additionally pins the built-in default fallback (== today's
 * wire): mapping absent, crypt absent, tag dispatch, slot-crypt
 * resolution.
 */

#include "profile.h"
#include "wirecrypt.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- allocator shims: the native rig stands in for pic_alloc.c ---- */

void *xmalloc(size_t n) { return malloc(n); }
void *xcalloc(size_t n, size_t sz) { return calloc(n, sz); }
void *xrealloc(void *p, size_t n) { return realloc(p, n); }
void  xfree(void *p) { free(p); }
char *xstrdup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *d = (char *)malloc(n);
    if (d) {
        memcpy(d, s, n);
    }
    return d;
}

/* ---- check plumbing ---- */

static int g_failures = 0;

static void check(const char *name, int cond)
{
    printf("%s: %s\n", cond ? "PASS" : "FAIL", name);
    if (!cond) {
        g_failures++;
    }
}

static void check_hex(const char *name, const char *got_hex,
                      const char *want_hex)
{
    int ok = got_hex && strcmp(got_hex, want_hex) == 0;
    if (!ok) {
        printf("  got  %s\n  want %s\n", got_hex ? got_hex : "(null)",
               want_hex);
    }
    check(name, ok);
}

/* ---- hex helpers ---- */

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decodes *hex* into a fresh malloc'd buffer; *out_len* set. NULL on
 * odd length / bad char. */
static unsigned char *hex_decode(const char *hex, size_t *out_len)
{
    size_t len = strlen(hex);
    if (len % 2 != 0) {
        return NULL;
    }
    unsigned char *out = (unsigned char *)malloc(len / 2 + 1);
    if (!out) {
        return NULL;
    }
    for (size_t i = 0; i < len; i += 2) {
        int hi = hex_val(hex[i]), lo = hex_val(hex[i + 1]);
        if (hi < 0 || lo < 0) {
            free(out);
            return NULL;
        }
        out[i / 2] = (unsigned char)((hi << 4) | lo);
    }
    out[len / 2] = '\0';
    *out_len = len / 2;
    return out;
}

static char *hex_encode(const unsigned char *data, size_t len)
{
    static const char H[] = "0123456789abcdef";
    char *out = (char *)malloc(len * 2 + 1);
    if (!out) {
        return NULL;
    }
    for (size_t i = 0; i < len; i++) {
        out[2 * i] = H[data[i] >> 4];
        out[2 * i + 1] = H[data[i] & 0xF];
    }
    out[len * 2] = '\0';
    return out;
}

#include "profile_vectors.h"

/* ---- 1. keystream KATs (zero plaintext => ct == ks) ---- */

static void test_keystreams(void)
{
    size_t key_len, nonce_len;
    unsigned char *key = hex_decode(PV_KEY_HEX, &key_len);
    unsigned char *nonce = hex_decode(PV_NONCE_HEX, &nonce_len);
    check("vectors: key/nonce decode", key && nonce && key_len == 32 &&
                                       nonce_len == 8);
    if (!key || !nonce) {
        return;
    }

    struct {
        int mode;
        const char *name;
        size_t block; /* keystream block size */
        const char *ks0, *ks1;
    } modes[] = {
        {WIRECRYPT_MODE_XOR, "xor", 16, PV_XOR_KS0, PV_XOR_KS1},
        {WIRECRYPT_MODE_RC4, "rc4", 16, PV_RC4_KS0, PV_RC4_KS1},
        {WIRECRYPT_MODE_AES, "aes", 16, PV_AES_KS0, PV_AES_KS1},
        {WIRECRYPT_MODE_CHACHA20, "chacha20", 64, PV_CHACHA20_KS0,
         PV_CHACHA20_KS1},
        {WIRECRYPT_MODE_SALSA20, "salsa20", 64, PV_SALSA20_KS0,
         PV_SALSA20_KS1},
    };

    for (size_t m = 0; m < sizeof(modes) / sizeof(modes[0]); m++) {
        size_t in_len = modes[m].block * 2;
        unsigned char *in = (unsigned char *)calloc(in_len, 1);
        unsigned char *out = (unsigned char *)malloc(in_len + 1);
        char *name = (char *)malloc(64);
        sprintf(name, "%s keystream block0", modes[m].name);
        wirecrypt_crypt(modes[m].mode, key, nonce, in, modes[m].block, out);
        out[modes[m].block] = '\0';
        char *got = hex_encode(out, modes[m].block);
        check_hex(name, got, modes[m].ks0);
        /* Block 1: the counter resets per value, so a two-block buffer
         * exercises counter 1 at offset block. */
        sprintf(name, "%s keystream block1", modes[m].name);
        wirecrypt_crypt(modes[m].mode, key, nonce, in, in_len, out);
        out[in_len] = '\0';
        got = hex_encode(out + modes[m].block, modes[m].block);
        check_hex(name, got, modes[m].ks1);
        free(in);
        free(out);
        free(got);
        free(name);
    }
    free(key);
    free(nonce);
}

/* ---- 2. encrypt/decrypt round-trips ---- */

static void test_roundtrip(void)
{
    size_t key_len;
    unsigned char *key = hex_decode(PV_KEY_HEX, &key_len);
    const char *plain_text = "attack at dawn";
    size_t plain_len = strlen(plain_text);
    int modes[] = {WIRECRYPT_MODE_XOR, WIRECRYPT_MODE_RC4,
                   WIRECRYPT_MODE_AES, WIRECRYPT_MODE_CHACHA20,
                   WIRECRYPT_MODE_SALSA20};
    const char *names[] = {"xor", "rc4", "aes", "chacha20", "salsa20"};

    for (int m = 0; m < 5; m++) {
        unsigned char *blob = (unsigned char *)malloc(plain_len + 8 + 1);
        long total = wirecrypt_encrypt(modes[m], key,
                                       (const unsigned char *)plain_text,
                                       plain_len, blob);
        char name[64];
        sprintf(name, "%s: encrypt length is nonce + plaintext", names[m]);
        check(name, total == (long)(plain_len + 8));
        sprintf(name, "%s: nonce prefix present", names[m]);
        check(name, blob[0] != 0 || blob[7] != 0); /* fresh-ish nonce */
        unsigned char *back = (unsigned char *)malloc(plain_len + 1);
        long back_len = wirecrypt_decrypt(modes[m], key, blob,
                                          (size_t)total, back);
        back[back_len > 0 ? back_len : 0] = '\0';
        sprintf(name, "%s: round-trip", names[m]);
        check(name, back_len == (long)plain_len &&
                     memcmp(back, plain_text, plain_len) == 0);
        free(blob);
        free(back);
    }

    /* Malformed inputs. */
    unsigned char short_blob[4] = {1, 2, 3, 4};
    unsigned char nonce8[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    unsigned char *out = (unsigned char *)malloc(16);
    check("decrypt: too-short blob rejected",
          wirecrypt_decrypt(WIRECRYPT_MODE_AES, key, short_blob,
                            sizeof(short_blob), out) < 0);
    check("crypt: unknown mode rejected",
          wirecrypt_crypt(9, key, nonce8, short_blob, 4, out) < 0);
    check("encrypt: unknown mode rejected",
          wirecrypt_encrypt(9, key, short_blob, 4, out) < 0);
    free(out);
    free(key);
}

/* ---- 3. slot-value codec ---- */

/* The fixed test input the parity lines are printed for (the spec
 * re-encodes/decodes the same bytes on the Crystal side). */
static unsigned char g_test_data[37];
static size_t g_test_data_len = sizeof(g_test_data);

static void make_test_data(void)
{
    for (size_t i = 0; i < sizeof(g_test_data); i++) {
        g_test_data[i] = (unsigned char)(i * 7 + 3);
    }
}

static void print_parity(const char *encoding)
{
    size_t idx = 0;
    if (strcmp(encoding, "raw") == 0) idx = PROFILE_ENC_RAW;
    else if (strcmp(encoding, "base32") == 0) idx = PROFILE_ENC_BASE32;
    else if (strcmp(encoding, "base64url") == 0) idx = PROFILE_ENC_BASE64URL;
    else if (strcmp(encoding, "netbios") == 0) idx = PROFILE_ENC_NETBIOS;
    else if (strcmp(encoding, "netbiosu") == 0) idx = PROFILE_ENC_NETBIOSU;
    else idx = PROFILE_ENC_HEX;
    size_t enc_len = 0;
    char *encoded = profile_encode((int)idx, g_test_data, g_test_data_len,
                                   &enc_len);
    if (!encoded) {
        printf("ENC %s ENCODE-FAIL\n", encoding);
        return;
    }
    char *data_hex = hex_encode(g_test_data, g_test_data_len);
    char *text_hex = hex_encode((const unsigned char *)encoded, enc_len);
    printf("ENC %s %s %s\n", encoding, data_hex, text_hex);
    free(encoded);
    free(data_hex);
    free(text_hex);
}

static void test_codec(void)
{
    make_test_data();
    const char *encs[] = {"raw", "base32", "base64url", "hex", "netbios",
                         "netbiosu"};
    int idxs[] = {PROFILE_ENC_RAW, PROFILE_ENC_BASE32,
                  PROFILE_ENC_BASE64URL, PROFILE_ENC_HEX,
                  PROFILE_ENC_NETBIOS, PROFILE_ENC_NETBIOSU};

    for (int i = 0; i < 6; i++) {
        size_t enc_len = 0;
        char *encoded = profile_encode(idxs[i], g_test_data,
                                       g_test_data_len, &enc_len);
        char name[64];
        sprintf(name, "%s: encodes", encs[i]);
        check(name, encoded != NULL);
        if (!encoded) {
            continue;
        }
        size_t dec_len = 0;
        unsigned char *decoded =
            profile_decode(idxs[i], encoded, enc_len, &dec_len);
        sprintf(name, "%s: decodes", encs[i]);
        check(name, decoded && dec_len == g_test_data_len &&
                         memcmp(decoded, g_test_data, g_test_data_len) == 0);

        /* Alphabet shape. */
        int shape = 1;
        if (idxs[i] == PROFILE_ENC_BASE32) {
            for (size_t k = 0; k < enc_len; k++) {
                char c = encoded[k];
                if (!((c >= 'a' && c <= 'z') || (c >= '2' && c <= '7'))) {
                    shape = 0;
                }
            }
        } else if (idxs[i] == PROFILE_ENC_BASE64URL) {
            for (size_t k = 0; k < enc_len; k++) {
                if (encoded[k] == '=' || encoded[k] == '+' ||
                    encoded[k] == '/') {
                    shape = 0;
                }
            }
        } else if (idxs[i] == PROFILE_ENC_HEX ||
                   idxs[i] == PROFILE_ENC_NETBIOS) {
            for (size_t k = 0; k < enc_len; k++) {
                char c = encoded[k];
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                    shape = 0;
                }
            }
        } else if (idxs[i] == PROFILE_ENC_NETBIOSU) {
            for (size_t k = 0; k < enc_len; k++) {
                char c = encoded[k];
                if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) {
                    shape = 0;
                }
            }
        }
        sprintf(name, "%s: alphabet shape", encs[i]);
        check(name, shape);
        free(encoded);
        free(decoded);

        print_parity(encs[i]);
    }

    /* Strictness: hex and base64url reject garbage; base32 is lenient
     * (unknown chars decode as 'a', mirroring the server). */
    size_t dl = 0;
    check("hex: odd length rejected",
          profile_decode(PROFILE_ENC_HEX, "abc", 3, &dl) == NULL);
    check("hex: bad char rejected",
          profile_decode(PROFILE_ENC_HEX, "zz", 2, &dl) == NULL);
    check("netbiosu: odd length rejected",
          profile_decode(PROFILE_ENC_NETBIOSU, "abc", 3, &dl) == NULL);
    check("netbiosu: bad char rejected",
          profile_decode(PROFILE_ENC_NETBIOSU, "zz", 2, &dl) == NULL);
    /* Case-insensitive across the hex family: netbios decodes the
     * uppercase form just the same (mirrors the server). */
    unsigned char *nb = profile_decode(PROFILE_ENC_NETBIOS, "AB", 2, &dl);
    check("netbios: decodes uppercase", nb && dl == 1 && nb[0] == 0xAB);
    free(nb);
    check("base64url: bad char rejected",
          profile_decode(PROFILE_ENC_BASE64URL, "ab!cd", 5, &dl) == NULL);
    /* 3 chars = 18 bits: the trailing 2 bits are dropped (floor rule),
     * matching the server's lenient decode ("abc" -> 69 b7); only a
     * single trailing char (12 bits, sub-byte) is invalid. */
    unsigned char *abc = profile_decode(PROFILE_ENC_BASE64URL, "abc", 3,
                                        &dl);
    check("base64url: 3 chars decode to 2 bytes (trailing bits dropped)",
          abc && dl == 2 && abc[0] == 0x69 && abc[1] == 0xb7);
    free(abc);
    check("base64url: single char rejected",
          profile_decode(PROFILE_ENC_BASE64URL, "a", 1, &dl) == NULL);
    unsigned char *lenient =
        profile_decode(PROFILE_ENC_BASE32, "!!", 2, &dl);
    check("base32: lenient decode (unknown chars -> 'a')", lenient != NULL);
    free(lenient);

    /* base64url maps the urlsafe alphabet back (parity with the
     * server's Base64.decode, which accepts both alphabets). */
    size_t el = 0;
    char *std_enc = profile_encode(PROFILE_ENC_BASE64URL, g_test_data,
                                   g_test_data_len, &el);
    /* Force a '+' and '/' into the standard form to prove the mapping:
     * encode bytes that produce them, then decode with '-'/'_'. */
    unsigned char plus_makers[] = {0xFB, 0xFF, 0xBF}; /* +/+/ in base64 */
    size_t pl = 0;
    char *plus_enc =
        profile_encode(PROFILE_ENC_BASE64URL, plus_makers,
                       sizeof(plus_makers), &pl);
    check("base64url: '+' becomes '-'", plus_enc && strchr(plus_enc, '+') ==
                                             NULL &&
                                             strchr(plus_enc, '-') != NULL);
    size_t back = 0;
    unsigned char *back_dec =
        profile_decode(PROFILE_ENC_BASE64URL, plus_enc, pl, &back);
    check("base64url: '-' decodes back to '+' bit",
          back_dec && back == sizeof(plus_makers) &&
              memcmp(back_dec, plus_makers, sizeof(plus_makers)) == 0);
    free(std_enc);
    free(plus_enc);
    free(back_dec);
}

/* ---- 4. percent-encoding ---- */

static void test_percent_encode(void)
{
    struct {
        const char *in, *want;
    } cases[] = {
        {"plain", "plain"},
        {"a-b.c_d~e", "a-b.c_d~e"},          /* unreserved set */
        {" ", "%20"},
        {"a=b&c", "a%3Db%26c"},
        {"\xc3\xa9", "%C3%A9"},              /* UTF-8 bytes pass through */
        {"\x01\x02", "%01%02"},              /* (strlen-based: no NULs in
                                              * query values by design) */
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char *got = profile_percent_encode(cases[i].in);
        char name[64];
        sprintf(name, "percent-encode: %s", cases[i].in);
        check(name, got && strcmp(got, cases[i].want) == 0);
        if (got && strcmp(got, cases[i].want) != 0) {
            printf("  got %s want %s\n", got, cases[i].want);
        }
        free(got);
    }
    /* Parity line: the spec re-encodes the same input on the Crystal
     * side (query-param emission must match byte-for-byte). */
    const char *pct_in = "a b=c&d/e+f%g~h-i.js_k~l";
    char *pct = profile_percent_encode(pct_in);
    char *in_hex = hex_encode((const unsigned char *)pct_in, strlen(pct_in));
    printf("PCT %s %s\n", in_hex, pct);
    free(pct);
    free(in_hex);
}

/* ---- 5. component/tag dispatch + default-profile accessors ---- */

static void test_dispatch(void)
{
    check("tag 0x01 (CI_AGENT_ID) -> identity",
          profile_component_of_tag(0x01) == 0);
    check("tag 0x02 (CI_KEY) -> identity",
          profile_component_of_tag(0x02) == 0);
    check("tag 0x03 (CI_PAYLOAD_ID) -> identity",
          profile_component_of_tag(0x03) == 0);
    check("tag 0x04 (CI_OS_INFO) -> os_info",
          profile_component_of_tag(0x04) == 1);
    check("tag 0x20 (CI_RESULT) -> results",
          profile_component_of_tag(0x20) == 2);
    check("tag 0x10 (CI_UPLOAD) -> uploads",
          profile_component_of_tag(0x10) == 3);
    check("tag 0x40 (CI_RELAY) -> relays",
          profile_component_of_tag(0x40) == 4);
    check("tag 0x05 (unknown) dropped",
          profile_component_of_tag(0x05) == -1);
    check("tag 0xFF (unknown) dropped",
          profile_component_of_tag(0xFF) == -1);
    check("component index bounds", profile_component_slot(-1) == -1 &&
                                        profile_component_slot(5) == -1);

    /* Built-in default fallback (no generated header in this build):
     * unmapped, crypt absent. */
    check("default: mapping absent", profile_mapping_present() == 0);
    size_t slot_count = 999;
    const profile_slot *slots = profile_slots(&slot_count);
    check("default: no slots", slots && slot_count == 0);
    check("default: crypt absent", profile_crypt_present() == 0);
    const uint8_t *key = (const uint8_t *)1;
    check("default: crypt key empty", profile_crypt_key(&key) == 0);
    check("slot crypt: 0 -> plaintext", profile_slot_crypt_mode(0) == -1);
    check("slot crypt: -1 -> global mode",
          profile_slot_crypt_mode(-1) == HALITE_PROFILE_CRYPT_MODE);
    check("slot crypt: 3 -> mode index 2",
          profile_slot_crypt_mode(3) == 2);
}

/* ---- 6. canonical DNS stream (mapped mode) ---- */

static void test_canonical_stream(void)
{
    /* A synthetic check-in body with records in NON-canonical arrival
     * order plus an unknown tag. The canonical stream regroups them by
     * component (identity, os_info, results, uploads, relays; unknown
     * tags dropped), arrival order preserved within each component,
     * WITHOUT the frame header. The spec re-derives the same bytes via
     * Profile#dns_checkin_stream (STREAM parity line). */
    struct rec {
        uint8_t tag;
        const char *val;
    };
    struct rec recs[] = {
        {0x40, "relay-one"},    /* relays   (arrival 1st) */
        {0x01, "agent-0001"},   /* identity (arrival 2nd) */
        {0xFF, "junk"},         /* unknown: dropped */
        {0x10, "upload-a"},     /* uploads */
        {0x04, "windows"},      /* os_info */
        {0x20, "result-1"},     /* results */
        {0x02, "key-material"}, /* identity (2nd record: arrival order) */
    };
    const size_t nrecs = sizeof(recs) / sizeof(recs[0]);
    size_t body_len = 0;
    for (size_t i = 0; i < nrecs; i++) {
        body_len += 5 + strlen(recs[i].val);
    }
    uint8_t *body = (uint8_t *)xmalloc(body_len);
    size_t p = 0;
    for (size_t i = 0; i < nrecs; i++) {
        uint32_t vlen = (uint32_t)strlen(recs[i].val);
        body[p++] = recs[i].tag;
        body[p++] = (uint8_t)(vlen & 0xFF);
        body[p++] = (uint8_t)((vlen >> 8) & 0xFF);
        body[p++] = (uint8_t)((vlen >> 16) & 0xFF);
        body[p++] = (uint8_t)((vlen >> 24) & 0xFF);
        memcpy(body + p, recs[i].val, vlen);
        p += vlen;
    }

    size_t frame_len = 0;
    uint8_t *frame = wire_frame(WIRE_KIND_CHECKIN, body, body_len, &frame_len);
    check("canonical stream: frame builds", frame != NULL);
    uint8_t *stream = NULL;
    size_t stream_len = 0;
    check("canonical stream: builds",
          frame && profile_canonical_stream(frame, frame_len, &stream,
                                            &stream_len) == 0);
    if (stream) {
        char *frame_hex = hex_encode(frame, frame_len);
        char *stream_hex = hex_encode(stream, stream_len);
        printf("STREAM %s %s\n", frame_hex, stream_hex);
        free(frame_hex);
        free(stream_hex);
    }
    /* Malformed frames fail cleanly (no output, no crash). */
    uint8_t *bad = NULL;
    size_t bad_len = 0;
    check("canonical stream: short frame rejected",
          profile_canonical_stream(body, 4, &bad, &bad_len) == -1);
    check("canonical stream: bad walk rejected",
          profile_canonical_stream(frame, frame_len - 1, &bad, &bad_len) == -1);

    xfree(body);
    xfree(frame);
    xfree(stream);
}

int main(void)
{
    test_keystreams();
    test_roundtrip();
    test_codec();
    test_percent_encode();
    test_dispatch();
    test_canonical_stream();
    printf("%s\n", g_failures ? "PROFILETEST FAILURES" : "ALL PROFILE TESTS PASSED");
    return g_failures ? 1 : 0;
}