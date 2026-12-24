#ifndef IMPLANT_WIRECRYPT_H
#define IMPLANT_WIRECRYPT_H

/*
 * Mutual wire crypt for malleable profiles (docs/protocol.md "Malleable
 * profiles"): obfuscation-grade symmetric crypto over slot values and
 * whole frames. NOT AEAD - matches the CS `mask` philosophy. The wire
 * format is always nonce(8) || ciphertext with a fresh random per-value
 * nonce; the keystream is keyed by (key, nonce) and the counter resets
 * per value, so both sides stay stateless (no desync from lost or
 * duplicate exchanges).
 *
 * The five modes mirror server/src/profile.cr's ProfileCrypt byte-for-
 * byte; the shared golden vectors live in tools/profile_vectors.h and
 * are asserted from BOTH sides (server/spec/profile_spec.cr compiles
 * and runs tools/profiletest.c natively, the ciphertest precedent).
 *
 *   xor       repeating-key XOR, the nonce mixed per byte
 *   rc4       hand-rolled KSA/PRGA, the nonce mixed per byte (OpenSSL
 *             3.x relegates RC4 to the legacy provider; both sides run
 *             this same KSA/PRGA)
 *   aes       AES-256-CTR: IV = nonce(8) || zeros(8), the full 128-bit
 *             block increments big-endian - the in-image block function
 *             over nonce||BE64(counter), counter from 0
 *   chacha20  ChaCha20 (RFC 8439): nonce12 = nonce(8) || zeros(4),
 *             counter from 0 (the in-image block function)
 *   salsa20   Salsa20: 64-bit counter from 0, 8-byte nonce (the
 *             in-image block function)
 *
 * Block modes bake the nonce into the block function (ct = pt ^ ks);
 * stream modes (xor/rc4) have a nonce-independent base keystream, so
 * the nonce is mixed per byte: ct[i] = pt[i] ^ ks[i] ^ nonce[i % 8].
 *
 * Windows-free (the block functions come from sleep_cipher.c), so the
 * native KAT rig builds it with the host cc.
 */

#include <stddef.h>
#include <stdint.h>

/* Mode indices: pinned by the generated pic_profile.h comments and
 * profile.cr's ProfileCrypt::MODES order. */
#define WIRECRYPT_MODE_XOR      0
#define WIRECRYPT_MODE_RC4      1
#define WIRECRYPT_MODE_AES      2
#define WIRECRYPT_MODE_CHACHA20 3
#define WIRECRYPT_MODE_SALSA20  4

#define WIRECRYPT_KEY_LEN   32
#define WIRECRYPT_NONCE_LEN 8

/* Applies the raw keystream for one mode: out[i] = in[i] ^ ks(key,
 * nonce, i). Symmetric (every mode is an involution given the nonce);
 * out may alias in. Returns 0 on success, -1 on an unknown mode. */
int wirecrypt_crypt(int mode, const uint8_t key[WIRECRYPT_KEY_LEN],
                    const uint8_t nonce[WIRECRYPT_NONCE_LEN],
                    const uint8_t *in, size_t len, uint8_t *out);

/* Encrypts *plain* (len bytes): writes a fresh random nonce(8) || ct
 * to *out (needs len + WIRECRYPT_NONCE_LEN bytes). Returns the total
 * length (len + WIRECRYPT_NONCE_LEN), or -1. */
long wirecrypt_encrypt(int mode, const uint8_t key[WIRECRYPT_KEY_LEN],
                       const uint8_t *plain, size_t len, uint8_t *out);

/* Decrypts a nonce(8) || ct blob: writes the plaintext to *out (needs
 * len - WIRECRYPT_NONCE_LEN bytes). Returns the plaintext length, or -1
 * when the blob is too short to carry a nonce / the mode is unknown. */
long wirecrypt_decrypt(int mode, const uint8_t key[WIRECRYPT_KEY_LEN],
                       const uint8_t *blob, size_t len, uint8_t *out);

#endif /* IMPLANT_WIRECRYPT_H */
