/* Sleep-time ciphers - see sleep_cipher.h.
 *
 * Layout note: everything that runs WHILE the image is encrypted (the
 * pass + the three block functions) carries the mask_* prefix and
 * noinline, and the quarter-rounds are macros, so no helper function
 * of this module can end up outside the exclusion hole. The init-time
 * helpers (sbox generation, key expansion) have plain names: they run
 * only while the image is readable.
 *
 * No CRT, no windows.h, no pic_api.h in here - the module compiles
 * natively for the KAT rig (tools/ciphertest.c, driven by the Crystal
 * spec suite). rand() is the one exception: it is the implant-local
 * PRNG (pic_mem.c) in both Windows builds and libc's on the host.
 */

#include "sleep_cipher.h"

#include <stdlib.h> /* rand(): the implant-local PRNG (pic_mem.c) */

#define SLEEP_CIPHER_PAGE 0x1000u

/* Galois-field multiply by x (the AES xtime), branch-free enough.
 * A macro so it can never become a non-mask_* function of its own. */
#define XTIME(x) ((uint8_t)(((uint8_t)(x) << 1) ^ ((uint8_t)(x) & 0x80u ? 0x1bu : 0u)))

#define ROL32(v, n) ((((uint32_t)(v)) << (n)) | ((uint32_t)(v) >> (32 - (n))))
#define ROL8(v, n)                                                              \
    ((uint8_t)(((uint8_t)(v) << (n)) | ((uint8_t)(v) >> (8 - (n)))))

/* ------------------------------------------------------------------ */
/* init-time helpers (image still readable)                            */
/* ------------------------------------------------------------------ */

/* AES S-box, generated (no static table - the project's salted-
 * signature philosophy): multiplicative inverses in GF(2^8) via
 * log/antilog tables over the generator 3, then the affine transform
 * s(x) = b ^ ROTL(b,1) ^ ROTL(b,2) ^ ROTL(b,3) ^ ROTL(b,4) ^ 0x63
 * with b = x^-1. The tables are stack-local; only the S-box lands in
 * the context (stack-resident for the caller, read during the window). */
static void cipher_sbox_gen(uint8_t sbox[256])
{
    uint8_t logt[256]; /* logt[v] = i with 3^i = v */
    uint8_t alog[256]; /* alog[i] = 3^i */
    uint32_t x = 1;
    for (int i = 0; i < 255; i++) {
        alog[i] = (uint8_t)x;
        logt[x] = (uint8_t)i;
        x = (uint32_t)XTIME((uint8_t)x) ^ x; /* multiply by 3 */
    }
    alog[255] = alog[0]; /* 3^255 = 1: alog[255 - log[x]] = x^-1 */
    logt[0] = 0;
    for (int i = 0; i < 256; i++) {
        uint8_t b = i ? alog[255 - logt[i]] : 0;
        sbox[i] = (uint8_t)(b ^ ROL8(b, 1) ^ ROL8(b, 2) ^ ROL8(b, 3) ^
                           ROL8(b, 4) ^ 0x63u);
    }
}

/* AES-256 key schedule: 60 round-key words (240 bytes), FIPS-197
 * section 5.2. w[i] for i >= 8 derives from w[i-8] with one of
 * RotWord+SubWord+Rcon (i % 8 == 0), SubWord alone (i % 8 == 4), or
 * nothing. Stored flattened: sched[16*r + i] is round key r's byte
 * i - the same order the block function adds it in. */
static void cipher_aes256_expand(const uint8_t key[32],
                                 const uint8_t sbox[256],
                                 uint8_t sched[240])
{
    uint8_t w[60][4];
    for (int i = 0; i < 8; i++) {
        w[i][0] = key[4 * i];
        w[i][1] = key[4 * i + 1];
        w[i][2] = key[4 * i + 2];
        w[i][3] = key[4 * i + 3];
    }
    uint8_t rcon = 0x01;
    for (int i = 8; i < 60; i++) {
        uint8_t t[4];
        t[0] = w[i - 1][0];
        t[1] = w[i - 1][1];
        t[2] = w[i - 1][2];
        t[3] = w[i - 1][3];
        if (i % 8 == 0) {
            /* RotWord then SubWord then Rcon */
            uint8_t r = t[0];
            t[0] = sbox[t[1]] ^ rcon;
            t[1] = sbox[t[2]];
            t[2] = sbox[t[3]];
            t[3] = sbox[r];
            rcon = XTIME(rcon);
        } else if (i % 8 == 4) {
            t[0] = sbox[t[0]];
            t[1] = sbox[t[1]];
            t[2] = sbox[t[2]];
            t[3] = sbox[t[3]];
        }
        for (int b = 0; b < 4; b++) {
            w[i][b] = (uint8_t)(w[i - 8][b] ^ t[b]);
        }
    }
    for (int i = 0; i < 60; i++) {
        sched[4 * i + 0] = w[i][0];
        sched[4 * i + 1] = w[i][1];
        sched[4 * i + 2] = w[i][2];
        sched[4 * i + 3] = w[i][3];
    }
}

/* ------------------------------------------------------------------ */
/* public setup                                                       */
/* ------------------------------------------------------------------ */

void sleep_cipher_setkey(sleep_cipher_ctx *ctx, int mode,
                         const uint8_t key[SLEEP_CIPHER_KEY_LEN])
{
    ctx->mode = mode;
    ctx->counter = 0;
    ctx->hole_lo = 0; /* no hole until the caller sets one */
    ctx->hole_hi = 0;
    for (int i = 0; i < SLEEP_CIPHER_KEY_LEN; i++) {
        ctx->key[i] = key[i];
    }
    if (mode == SLEEP_MASK_AES) {
        cipher_sbox_gen(ctx->sbox);
        cipher_aes256_expand(key, ctx->sbox, ctx->sched);
    }
}

void sleep_cipher_init(sleep_cipher_ctx *ctx, int mode)
{
    uint8_t key[SLEEP_CIPHER_KEY_LEN];
    for (int i = 0; i < SLEEP_CIPHER_KEY_LEN; i++) {
        key[i] = (uint8_t)(rand() >> 8);
    }
    sleep_cipher_setkey(ctx, mode, key);
    for (int i = 0; i < SLEEP_CIPHER_KEY_LEN; i++) {
        key[i] = 0; /* scrub the local copy; ctx->key keeps it */
    }
}

/* ------------------------------------------------------------------ */
/* the pass (runs inside the encrypted window)                         */
/* ------------------------------------------------------------------ */

/* AES-256 single block, FIPS-197. State is column-major: byte i of
 * the input is state row (i & 3), column (i >> 2), i.e. s[i & 3 |
 * 4*(i >> 2)] = s[(i & 3) + 4*(i >> 2)]. CTR mode only ever encrypts,
 * so there is no inverse cipher here - just the S-box. */
void __attribute__((noinline))
mask_aes_block(const sleep_cipher_ctx *ctx, const uint8_t in[16],
               uint8_t out[16])
{
    uint8_t s[16];
    for (int i = 0; i < 16; i++) {
        s[i] = (uint8_t)(in[i] ^ ctx->sched[i]); /* AddRoundKey(0) */
    }
    for (int r = 1; r < 14; r++) {
        for (int i = 0; i < 16; i++) {
            s[i] = ctx->sbox[s[i]]; /* SubBytes */
        }
        /* ShiftRows: row r rotates left by r (see the index map in
         * the function comment). One temp per rotation. */
        uint8_t t = s[1];
        s[1] = s[5];
        s[5] = s[9];
        s[9] = s[13];
        s[13] = t;
        uint8_t t0 = s[2];
        uint8_t t1 = s[6];
        s[2] = s[10];
        s[10] = t0;
        s[6] = s[14];
        s[14] = t1;
        t = s[15];
        s[15] = s[11];
        s[11] = s[7];
        s[7] = s[3];
        s[3] = t;
        /* MixColumns, one column at a time: with u = a0^a1^a2^a3 the
         * matrix [2 3 1 1] etc. reduces to a ^ u ^ xtime(a ^ next). */
        for (int c = 0; c < 4; c++) {
            uint8_t *col = &s[4 * c];
            uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
            uint8_t u = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
            col[0] = (uint8_t)(a0 ^ u ^ XTIME((uint8_t)(a0 ^ a1)));
            col[1] = (uint8_t)(a1 ^ u ^ XTIME((uint8_t)(a1 ^ a2)));
            col[2] = (uint8_t)(a2 ^ u ^ XTIME((uint8_t)(a2 ^ a3)));
            col[3] = (uint8_t)(a3 ^ u ^ XTIME((uint8_t)(a3 ^ a0)));
        }
        for (int i = 0; i < 16; i++) {
            s[i] = (uint8_t)(s[i] ^ ctx->sched[16 * r + i]);
        }
    }
    /* final round: no MixColumns */
    for (int i = 0; i < 16; i++) {
        s[i] = ctx->sbox[s[i]];
    }
    {
        uint8_t t = s[1];
        s[1] = s[5];
        s[5] = s[9];
        s[9] = s[13];
        s[13] = t;
        uint8_t t0 = s[2];
        uint8_t t1 = s[6];
        s[2] = s[10];
        s[10] = t0;
        s[6] = s[14];
        s[14] = t1;
        t = s[15];
        s[15] = s[11];
        s[11] = s[7];
        s[7] = s[3];
        s[3] = t;
    }
    for (int i = 0; i < 16; i++) {
        s[i] = (uint8_t)(s[i] ^ ctx->sched[224 + i]);
    }
    for (int i = 0; i < 16; i++) {
        out[i] = s[i];
    }
}

/* ChaCha20 block function, RFC 8439 section 2.3: constants + 256-bit
 * key + 32-bit counter + 96-bit nonce, 20 rounds, quarter-rounds as
 * the RFC specifies (column round then diagonal round per double
 * round). */
#define CHACHA_QR(a, b, c, d)                                                    \
    do {                                                                         \
        (a) += (b); (d) ^= (a); (d) = ROL32((d), 16);                            \
        (c) += (d); (b) ^= (c); (b) = ROL32((b), 12);                            \
        (a) += (b); (d) ^= (a); (d) = ROL32((d), 8);                             \
        (c) += (d); (b) ^= (c); (b) = ROL32((b), 7);                             \
    } while (0)

/* always_inline: these run inside the encrypted window (from the two
 * block functions) but carry no mask_* prefix - forcing the inline
 * keeps them out of the section layout entirely, so no helper can end
 * up outside the exclusion hole. */
static inline __attribute__((always_inline)) uint32_t
chacha_ld32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline __attribute__((always_inline)) void
chacha_st32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

void __attribute__((noinline))
mask_chacha20_block(const uint8_t key[32], uint32_t counter,
                    const uint8_t nonce[12], uint8_t out[64])
{
    uint32_t st[16], x[16];
    st[0] = 0x61707865u; /* "expand 32-byte k" */
    st[1] = 0x3320646eu;
    st[2] = 0x79622d32u;
    st[3] = 0x6b206574u;
    for (int i = 0; i < 8; i++) {
        st[4 + i] = chacha_ld32(key + 4 * i);
    }
    st[12] = counter;
    st[13] = chacha_ld32(nonce);
    st[14] = chacha_ld32(nonce + 4);
    st[15] = chacha_ld32(nonce + 8);
    for (int i = 0; i < 16; i++) {
        x[i] = st[i];
    }
    for (int r = 0; r < 10; r++) {
        CHACHA_QR(x[0], x[4], x[8], x[12]);
        CHACHA_QR(x[1], x[5], x[9], x[13]);
        CHACHA_QR(x[2], x[6], x[10], x[14]);
        CHACHA_QR(x[3], x[7], x[11], x[15]);
        CHACHA_QR(x[0], x[5], x[10], x[15]);
        CHACHA_QR(x[1], x[6], x[11], x[12]);
        CHACHA_QR(x[2], x[7], x[8], x[13]);
        CHACHA_QR(x[3], x[4], x[9], x[14]);
    }
    for (int i = 0; i < 16; i++) {
        chacha_st32(out + 4 * i, x[i] + st[i]);
    }
}

/* Salsa20 block function: the 256-bit-key stream layout (sigma
 * constants, key in w[1..4]/w[11..14], 64-bit nonce in w[6..7],
 * 64-bit counter in w[8..9]) and the column/row round pairing from
 * the specification - cross-checked line by line against the Linux
 * kernel's crypto/salsa20_generic.c expansion. */
#define SALSA_QR(a, b, c, d)                                                      \
    do {                                                                         \
        (b) ^= ROL32((uint32_t)((a) + (d)), 7);                                   \
        (c) ^= ROL32((uint32_t)((b) + (a)), 9);                                   \
        (d) ^= ROL32((uint32_t)((c) + (b)), 13);                                  \
        (a) ^= ROL32((uint32_t)((d) + (c)), 18);                                  \
    } while (0)

void __attribute__((noinline))
mask_salsa20_block(const uint8_t key[32], uint64_t counter,
                   const uint8_t nonce[8], uint8_t out[64])
{
    uint32_t st[16], x[16];
    st[0] = 0x61707865u; /* "expand 32-byte k" */
    st[5] = 0x3320646eu;
    st[10] = 0x79622d32u;
    st[15] = 0x6b206574u;
    for (int i = 0; i < 4; i++) {
        st[1 + i] = chacha_ld32(key + 4 * i);
        st[11 + i] = chacha_ld32(key + 16 + 4 * i);
    }
    st[6] = chacha_ld32(nonce);
    st[7] = chacha_ld32(nonce + 4);
    st[8] = (uint32_t)counter;
    st[9] = (uint32_t)(counter >> 32);
    for (int i = 0; i < 16; i++) {
        x[i] = st[i];
    }
    for (int r = 0; r < 10; r++) {
        /* column round */
        SALSA_QR(x[0], x[4], x[8], x[12]);
        SALSA_QR(x[5], x[9], x[13], x[1]);
        SALSA_QR(x[10], x[14], x[2], x[6]);
        SALSA_QR(x[15], x[3], x[7], x[11]);
        /* row round */
        SALSA_QR(x[0], x[1], x[2], x[3]);
        SALSA_QR(x[5], x[6], x[7], x[4]);
        SALSA_QR(x[10], x[11], x[8], x[9]);
        SALSA_QR(x[15], x[12], x[13], x[14]);
    }
    for (int i = 0; i < 16; i++) {
        chacha_st32(out + 4 * i, x[i] + st[i]);
    }
}

void __attribute__((noinline))
mask_cipher_pass(sleep_cipher_ctx *ctx, uint8_t *buf, size_t len)
{
    /* Symmetric: the counter resets on every entry, so the same call
     * over the same range masks and unmasks. */
    ctx->counter = 0;
    const uintptr_t lo = ctx->hole_lo;
    const uintptr_t hi = ctx->hole_hi;
    const uintptr_t start = (uintptr_t)buf;
    const uintptr_t end = start + len;

    if (ctx->mode == SLEEP_MASK_XOR) {
        const uint8_t k = ctx->key[0];
        for (uintptr_t p = start; p < end; p++) {
            if (p >= lo && p < hi) {
                continue; /* excluded page: leave it clear */
            }
            *(uint8_t *)p ^= k;
        }
        return;
    }

    if (ctx->mode == SLEEP_MASK_AES) {
        /* CTR: 12-byte zero nonce + 32-bit big-endian counter. The
         * image is <64 MB, so the counter never wraps. */
        uint8_t stream[16];
        uint8_t *dst = buf;
        for (uintptr_t p = start; p < end; p += 16, dst += 16) {
            size_t n = (size_t)(end - p);
            if (n > 16) {
                n = 16;
            }
            uint8_t cb[16] = {0};
            cb[12] = (uint8_t)(ctx->counter >> 24);
            cb[13] = (uint8_t)(ctx->counter >> 16);
            cb[14] = (uint8_t)(ctx->counter >> 8);
            cb[15] = (uint8_t)ctx->counter;
            ctx->counter++;
            mask_aes_block(ctx, cb, stream);
            for (size_t i = 0; i < n; i++) {
                if (p + i >= lo && p + i < hi) {
                    continue;
                }
                dst[i] = (uint8_t)(dst[i] ^ stream[i]);
            }
        }
        return;
    }

    /* chacha20 / salsa20: 64-byte keystream chunks, zero nonce,
     * counter from 0. Skipped (hole) bytes still consume their
     * keystream byte's slot - the walk is identical on mask and
     * unmask, which is all the symmetry needs. */
    {
        uint8_t stream[64];
        uint8_t zero[12] = {0};
        uint8_t *dst = buf;
        for (uintptr_t p = start; p < end; p += 64, dst += 64) {
            size_t n = (size_t)(end - p);
            if (n > 64) {
                n = 64;
            }
            if (ctx->mode == SLEEP_MASK_CHACHA20) {
                mask_chacha20_block(ctx->key, (uint32_t)ctx->counter++,
                                    zero, stream);
            } else { /* SLEEP_MASK_SALSA20 */
                uint8_t zero8[8] = {0};
                mask_salsa20_block(ctx->key, ctx->counter++, zero8,
                                   stream);
            }
            for (size_t i = 0; i < n; i++) {
                if (p + i >= lo && p + i < hi) {
                    continue;
                }
                dst[i] = (uint8_t)(dst[i] ^ stream[i]);
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* exclusion                                                           */
/* ------------------------------------------------------------------ */

void sleep_cipher_exclusion(uintptr_t fn_caller, uint8_t *img_base,
                            size_t img_size, uintptr_t *lo_out,
                            uintptr_t *hi_out)
{
    /* Every function that may run while the image is encrypted. The
     * first is the caller's own engine/recovery helper; the rest are
     * this module's in-window code. */
    uintptr_t anchors[5];
    anchors[0] = fn_caller;
    anchors[1] = (uintptr_t)(void *)mask_cipher_pass;
    anchors[2] = (uintptr_t)(void *)mask_aes_block;
    anchors[3] = (uintptr_t)(void *)mask_chacha20_block;
    anchors[4] = (uintptr_t)(void *)mask_salsa20_block;

    uintptr_t lo = 0, hi = 0;
    for (int i = 0; i < 5; i++) {
        /* The recipe sleep_mask.c has always used: two pages below
         * the anchor's page through two-to-three pages above it. */
        uintptr_t a_lo = (anchors[i] - 2 * SLEEP_CIPHER_PAGE) &
                         ~(uintptr_t)(SLEEP_CIPHER_PAGE - 1);
        uintptr_t a_hi = (anchors[i] + 3 * SLEEP_CIPHER_PAGE - 1) &
                         ~(uintptr_t)(SLEEP_CIPHER_PAGE - 1);
        if (i == 0 || a_lo < lo) {
            lo = a_lo;
        }
        if (i == 0 || a_hi > hi) {
            hi = a_hi;
        }
    }
    /* Clamp to the image. */
    uintptr_t base = (uintptr_t)img_base;
    uintptr_t end = base + img_size;
    if (lo < base) {
        lo = base;
    }
    if (hi > end) {
        hi = end;
    }
    *lo_out = lo;
    *hi_out = hi;
}
