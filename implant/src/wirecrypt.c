#include "wirecrypt.h"

#include "sleep_cipher.h"
#include "sleep_modes.h"

#include <stdlib.h> /* rand(): the implant-local PRNG (pic_mem.c) */
#include <string.h>

/*
 * The five wire-crypt modes (see wirecrypt.h). xor and rc4 are the
 * hand-rolled mirrors of profile.cr's ProfileCrypt; the block modes run
 * the KAT-tested in-image functions from sleep_cipher.c with the exact
 * counter/nonce layout the server's OpenSSL calls use (pinned by the
 * shared golden vectors, tools/profile_vectors.h).
 */

/* Repeating-key XOR (Vigenere) with the nonce mixed per byte. */
static void wc_xor(const uint8_t key[WIRECRYPT_KEY_LEN],
                   const uint8_t nonce[WIRECRYPT_NONCE_LEN],
                   const uint8_t *in, size_t len, uint8_t *out)
{
    for (size_t i = 0; i < len; i++) {
        out[i] = (uint8_t)(in[i] ^ key[i % WIRECRYPT_KEY_LEN] ^
                           nonce[i % WIRECRYPT_NONCE_LEN]);
    }
}

/* Hand-rolled RC4 (KSA + PRGA), nonce mixed per byte - the same
 * KSA/PRGA profile.cr runs (OpenSSL 3.x has no usable RC4). */
static void wc_rc4(const uint8_t key[WIRECRYPT_KEY_LEN],
                   const uint8_t nonce[WIRECRYPT_NONCE_LEN],
                   const uint8_t *in, size_t len, uint8_t *out)
{
    uint8_t s[256];
    for (int i = 0; i < 256; i++) {
        s[i] = (uint8_t)i;
    }
    unsigned j = 0;
    for (int i = 0; i < 256; i++) {
        j = (unsigned)((j + s[i] + key[i % WIRECRYPT_KEY_LEN]) & 0xFF);
        uint8_t t = s[i];
        s[i] = s[j];
        s[j] = t;
    }
    unsigned ii = 0;
    j = 0;
    for (size_t n = 0; n < len; n++) {
        ii = (ii + 1) & 0xFF;
        j = (unsigned)((j + s[ii]) & 0xFF);
        uint8_t t = s[ii];
        s[ii] = s[j];
        s[j] = t;
        uint8_t ks = s[(unsigned)((ii + j) & 0xFF)];
        out[n] = (uint8_t)(in[n] ^ ks ^ nonce[n % WIRECRYPT_NONCE_LEN]);
    }
}

/* AES-256-CTR: keystream block n = AES(key, nonce||BE64(n)). The IV's
 * low 64 bits are zero, so this equals OpenSSL's whole-block big-endian
 * increment for any real payload size. */
static void wc_aes(const uint8_t key[WIRECRYPT_KEY_LEN],
                   const uint8_t nonce[WIRECRYPT_NONCE_LEN],
                   const uint8_t *in, size_t len, uint8_t *out)
{
    sleep_cipher_ctx ctx;
    sleep_cipher_setkey(&ctx, SLEEP_MASK_AES, key);
    uint8_t cb[16];
    uint8_t ks[16];
    memcpy(cb, nonce, WIRECRYPT_NONCE_LEN);
    memset(cb + WIRECRYPT_NONCE_LEN, 0, 8);
    size_t off = 0;
    uint64_t counter = 0;
    while (off < len) {
        for (int i = 0; i < 8; i++) {
            cb[WIRECRYPT_NONCE_LEN + i] =
                (uint8_t)(counter >> (56 - 8 * i));
        }
        mask_aes_block(&ctx, cb, ks);
        size_t chunk = len - off;
        if (chunk > 16) {
            chunk = 16;
        }
        for (size_t i = 0; i < chunk; i++) {
            out[off + i] = (uint8_t)(in[off + i] ^ ks[i]);
        }
        off += chunk;
        counter++;
    }
}

/* ChaCha20 (RFC 8439): nonce12 = nonce(8) || zeros(4), counter from 0 -
 * the layout OpenSSL's "chacha20" with IV = LE32(counter)||nonce12
 * runs (counter starts at 0, increments per block). */
static void wc_chacha20(const uint8_t key[WIRECRYPT_KEY_LEN],
                        const uint8_t nonce[WIRECRYPT_NONCE_LEN],
                        const uint8_t *in, size_t len, uint8_t *out)
{
    uint8_t nonce12[12];
    memcpy(nonce12, nonce, WIRECRYPT_NONCE_LEN);
    memset(nonce12 + WIRECRYPT_NONCE_LEN, 0, 4);
    uint8_t ks[64];
    size_t off = 0;
    uint32_t counter = 0;
    while (off < len) {
        mask_chacha20_block(key, counter, nonce12, ks);
        size_t chunk = len - off;
        if (chunk > 64) {
            chunk = 64;
        }
        for (size_t i = 0; i < chunk; i++) {
            out[off + i] = (uint8_t)(in[off + i] ^ ks[i]);
        }
        off += chunk;
        counter++;
    }
}

/* Salsa20: 64-bit counter from 0, the 8-byte nonce in the block state
 * (mirrors profile.cr's hand-rolled salsa_crypt - OpenSSL 3.x ships no
 * salsa20). */
static void wc_salsa20(const uint8_t key[WIRECRYPT_KEY_LEN],
                       const uint8_t nonce[WIRECRYPT_NONCE_LEN],
                       const uint8_t *in, size_t len, uint8_t *out)
{
    uint8_t ks[64];
    size_t off = 0;
    uint64_t counter = 0;
    while (off < len) {
        mask_salsa20_block(key, counter, nonce, ks);
        size_t chunk = len - off;
        if (chunk > 64) {
            chunk = 64;
        }
        for (size_t i = 0; i < chunk; i++) {
            out[off + i] = (uint8_t)(in[off + i] ^ ks[i]);
        }
        off += chunk;
        counter++;
    }
}

static int wc_mode_valid(int mode)
{
    return mode >= WIRECRYPT_MODE_XOR && mode <= WIRECRYPT_MODE_SALSA20;
}

int wirecrypt_crypt(int mode, const uint8_t key[WIRECRYPT_KEY_LEN],
                    const uint8_t nonce[WIRECRYPT_NONCE_LEN],
                    const uint8_t *in, size_t len, uint8_t *out)
{
    switch (mode) {
    case WIRECRYPT_MODE_XOR:
        wc_xor(key, nonce, in, len, out);
        return 0;
    case WIRECRYPT_MODE_RC4:
        wc_rc4(key, nonce, in, len, out);
        return 0;
    case WIRECRYPT_MODE_AES:
        wc_aes(key, nonce, in, len, out);
        return 0;
    case WIRECRYPT_MODE_CHACHA20:
        wc_chacha20(key, nonce, in, len, out);
        return 0;
    case WIRECRYPT_MODE_SALSA20:
        wc_salsa20(key, nonce, in, len, out);
        return 0;
    default:
        return -1;
    }
}

long wirecrypt_encrypt(int mode, const uint8_t key[WIRECRYPT_KEY_LEN],
                       const uint8_t *plain, size_t len, uint8_t *out)
{
    if (!wc_mode_valid(mode)) {
        return -1;
    }
    uint8_t nonce[WIRECRYPT_NONCE_LEN];
    for (int i = 0; i < WIRECRYPT_NONCE_LEN; i++) {
        nonce[i] = (uint8_t)(rand() >> 8);
    }
    memcpy(out, nonce, WIRECRYPT_NONCE_LEN);
    if (wirecrypt_crypt(mode, key, nonce, plain, len,
                        out + WIRECRYPT_NONCE_LEN) != 0) {
        return -1;
    }
    return (long)(len + WIRECRYPT_NONCE_LEN);
}

long wirecrypt_decrypt(int mode, const uint8_t key[WIRECRYPT_KEY_LEN],
                       const uint8_t *blob, size_t len, uint8_t *out)
{
    if (!wc_mode_valid(mode) || len < WIRECRYPT_NONCE_LEN) {
        return -1;
    }
    if (wirecrypt_crypt(mode, key, blob, blob + WIRECRYPT_NONCE_LEN,
                        len - WIRECRYPT_NONCE_LEN, out) != 0) {
        return -1;
    }
    return (long)(len - WIRECRYPT_NONCE_LEN);
}
