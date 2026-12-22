/* Host-side KAT rig for src/sleep_cipher.c - the verification surface
 * the Crystal spec suite drives (server/spec/sleep_cipher_spec.cr
 * compiles and runs this; no Windows needed).
 *
 *   cc -std=c11 -O1 -Wall -Wextra -Iimplant/src \
 *      implant/tools/ciphertest.c implant/src/sleep_cipher.c -o ciphertest
 *
 * Exit code 0 = every check passed. Every vector comes from an
 * INDEPENDENT source (not from this implementation):
 *
 *   aes256_block_fips197   FIPS-197 example (key 000102...1f)
 *   aes256_block_alt       same construction, different key material
 *                          (cross-checked against python cryptography
 *                          51.0 / OpenSSL 4.1)
 *   aes256_ctr_pass        the CTR pass layout (12-byte zero nonce +
 *                          BE32 counter from 0) pinned against
 *                          OpenSSL CTR with a 16-byte zero IV; the
 *                          spec file carries the regeneration one-liner
 *   chacha20_block_rfc8439 RFC 8439 section 2.3.2
 *   chacha20_pass          zero-nonce counter-0 keystream, cross-checked
 *                          against python cryptography's ChaCha20
 *   salsa20_block_ecrypt   ECRYPT verified vectors as carried by Linux
 *                          crypto/testmgr.h ("Set 3, vector 27"; the
 *                          kernel maps the IV to state[6..7] and keeps
 *                          the counter in state[8..9] from 0 - the
 *                          layout this module uses)
 *   pass_symmetry_*        mask-then-unmask identity over a range with
 *                          an exclusion hole, for every mode
 */

#include "sleep_cipher.h"

#include <stdio.h>
#include <string.h>

static int g_fails;

static void check_bytes(const char *name, const uint8_t *got,
                        const uint8_t *want, size_t n)
{
    if (memcmp(got, want, n) == 0) {
        printf("PASS %s\n", name);
        return;
    }
    printf("FAIL %s\n", name);
    for (size_t i = 0; i < n; i++) {
        if (got[i] != want[i]) {
            printf("  first diff at %zu: got %02x want %02x\n", i,
                   got[i], want[i]);
            break;
        }
    }
    g_fails++;
}

static void check_true(const char *name, int cond)
{
    if (cond) {
        printf("PASS %s\n", name);
    } else {
        printf("FAIL %s\n", name);
        g_fails++;
    }
}

static void unhex(uint8_t *out, size_t n, const char *hex)
{
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        sscanf(hex + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static void fill(uint8_t *p, size_t n, unsigned seed)
{
    for (size_t i = 0; i < n; i++) {
        p[i] = (uint8_t)(seed * 31u + i * 17u + (unsigned)(i >> 5));
    }
}

int main(void)
{
    sleep_cipher_ctx ctx;
    uint8_t key[32];
    uint8_t in[16], out[16];
    uint8_t buf[256];
    const uint8_t zero_nonce8[8] = {0};

    /* ---- 1. AES-256 block: FIPS-197 example ---------------------- */
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)i;
    }
    sleep_cipher_setkey(&ctx, SLEEP_MASK_AES, key);
    unhex(in, 16, "00112233445566778899aabbccddeeff");
    memset(out, 0, sizeof(out));
    mask_aes_block(&ctx, in, out);
    {
        uint8_t want[16];
        unhex(want, 16, "8ea2b7ca516745bfeafc49904b496089");
        check_bytes("aes256_block_fips197", out, want, 16);
    }

    /* ---- 1b. AES-256 block: different key material ---------------- */
    unhex(key, 32, "030a11181f262d343b424950575e656c737a"
                   "81888f969da4abb2b9c0c7ced5dc");
    sleep_cipher_setkey(&ctx, SLEEP_MASK_AES, key);
    unhex(in, 16, "05101b26313c47525d68737e89949faa");
    memset(out, 0, sizeof(out));
    mask_aes_block(&ctx, in, out);
    {
        uint8_t want[16];
        unhex(want, 16, "3049e33efda5aea62839a5c3c5f91c6e");
        check_bytes("aes256_block_alt", out, want, 16);
    }

    /* ---- 2. AES-256-CTR pass: pinned keystream (key 00..1f) ------- */
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)i;
    }
    sleep_cipher_setkey(&ctx, SLEEP_MASK_AES, key);
    ctx.hole_lo = 0;
    ctx.hole_hi = 0;
    memset(buf, 0, sizeof(buf));
    mask_cipher_pass(&ctx, buf, 128);
    {
        uint8_t want[128];
        unhex(want, 128,
              "f29000b62a499fd0a9f39a6add2e7780"
              "f05d76ae4ab99fe5a6f69b3148c2363d"
              "0ebcb5deb52c83bd08a8a935182c9199"
              "d24356532881602f809eb383c5ff5d56"
              "4e5fe6bc2af2b80633c371f5c1ce694e"
              "a90741e6797146a550b63f264a604ee4"
              "e96f3e0a91d150e2d389d3c716244899"
              "5d15369920a8454134a61443fe5fd1b0");
        check_bytes("aes256_ctr_pass_zero_nonce", buf, want, 128);
    }

    /* ---- 3. ChaCha20 block: RFC 8439 section 2.3.2 ---------------- */
    {
        uint8_t nonce[12];
        unhex(nonce, 12, "000000090000004a00000000");
        for (int i = 0; i < 32; i++) {
            key[i] = (uint8_t)i;
        }
        uint8_t stream[64];
        memset(stream, 0, sizeof(stream));
        mask_chacha20_block(key, 1, nonce, stream);
        uint8_t want[64];
        unhex(want, 64,
              "10f1e7e4d13b5915500fdd1fa32071c4"
              "c7d1f4c733c068030422aa9ac3d46c4e"
              "d2826446079faa0914c2d705d98b02a2"
              "b5129cd1de164eb9cbd083e8a2503c4e");
        check_bytes("chacha20_block_rfc8439_2_3_2", stream, want, 64);
    }

    /* ---- 3b. ChaCha20 pass: zero nonce, counter from 0 ------------ */
    sleep_cipher_setkey(&ctx, SLEEP_MASK_CHACHA20, key);
    ctx.hole_lo = 0;
    ctx.hole_hi = 0;
    memset(buf, 0, sizeof(buf));
    mask_cipher_pass(&ctx, buf, 64);
    {
        uint8_t want[64];
        unhex(want, 64,
              "39fd2b7dd9c5196a8dbd0377b8dc4a49"
              "8a35d86fbcde6accb2cc7d4cd8ea2492"
              "2b23cce7a26023ab3f0eef693ac87f64"
              "258235eab1f7a32dc22762a0485b410c");
        check_bytes("chacha20_pass_zero_nonce", buf, want, 64);
    }

    /* ---- 4. Salsa20 block: ECRYPT "Set 3, vector 27" --------------- */
    unhex(key, 32, "1b1c1d1e1f202122232425262728292a"
                   "2b2c2d2e2f30313233343536373839"
                   "3a");
    {
        uint8_t stream[64];
        memset(stream, 0, sizeof(stream));
        mask_salsa20_block(key, 0, zero_nonce8, stream);
        uint8_t want[64];
        unhex(want, 64,
              "ae39508eac9aece7bf97bb20b9dee41f"
              "87d947f828913598db72cc232948565e"
              "837e0bf37d5d387b2d7102b43bb5d823"
              "b04adf3cecb6d93b9ba752bec5d45059");
        check_bytes("salsa20_block_ecrypt_ctr0", stream, want, 64);
    }
    {
        uint8_t stream[64];
        memset(stream, 0, sizeof(stream));
        mask_salsa20_block(key, 1, zero_nonce8, stream);
        uint8_t want[16];
        unhex(want, 16, "1514b40e40e653d1839c5ba092296b5e");
        check_bytes("salsa20_block_ecrypt_ctr1", stream, want, 16);
    }

    /* ---- 5. pass symmetry + exclusion hole, every mode ------------- */
    {
        struct {
            const char *name;
            int mode;
        } modes[] = {
            {"xor", SLEEP_MASK_XOR},
            {"aes", SLEEP_MASK_AES},
            {"chacha20", SLEEP_MASK_CHACHA20},
            {"salsa20", SLEEP_MASK_SALSA20},
        };
        for (unsigned m = 0; m < sizeof(modes) / sizeof(modes[0]); m++) {
            char name[64];
            uint8_t orig[256];
            fill(orig, sizeof(orig), m + 1);
            sleep_cipher_setkey(&ctx, modes[m].mode, key);
            /* One working buffer, masked then unmasked in place (the
             * production shape): the hole bounds are absolute, so they
             * must name the buffer the pass runs over. Byte-granular
             * bounds on purpose - the engine hands over page-granular
             * ones, the pass must not care. */
            memcpy(buf, orig, sizeof(buf));
            ctx.hole_lo = (uintptr_t)(buf + 80);
            ctx.hole_hi = (uintptr_t)(buf + 176);
            mask_cipher_pass(&ctx, buf, sizeof(buf));
            /* hole bytes untouched */
            int hole_intact = 1;
            for (size_t i = 80; i < 176; i++) {
                if (buf[i] != orig[i]) {
                    hole_intact = 0;
                }
            }
            /* xor mode: exact single-byte behavior outside the hole */
            int xor_exact = 1;
            if (modes[m].mode == SLEEP_MASK_XOR) {
                for (size_t i = 0; i < 80; i++) {
                    if (buf[i] != (uint8_t)(orig[i] ^ key[0])) {
                        xor_exact = 0;
                    }
                }
                for (size_t i = 176; i < sizeof(buf); i++) {
                    if (buf[i] != (uint8_t)(orig[i] ^ key[0])) {
                        xor_exact = 0;
                    }
                }
            }
            /* the pass is symmetric: the same call over the same range
             * restores the original bytes */
            mask_cipher_pass(&ctx, buf, sizeof(buf));
            int restored = memcmp(buf, orig, sizeof(orig)) == 0;
            snprintf(name, sizeof(name), "pass_symmetry_hole_%s",
                     modes[m].name);
            check_true(name, hole_intact && xor_exact && restored);
        }
    }

    /* ---- 6. xor mode: exact single-byte behavior ------------------- */
    {
        key[0] = 0x5a;
        sleep_cipher_setkey(&ctx, SLEEP_MASK_XOR, key);
        ctx.hole_lo = 0;
        ctx.hole_hi = 0;
        fill(buf, 64, 9);
        uint8_t want[64];
        memcpy(want, buf, 64);
        for (int i = 0; i < 64; i++) {
            want[i] ^= 0x5a;
        }
        mask_cipher_pass(&ctx, buf, 64);
        check_bytes("xor_pass_exact", buf, want, 64);
    }

    printf(g_fails ? "FAILURES: %d\n" : "ALL OK\n", g_fails);
    return g_fails ? 1 : 0;
}
