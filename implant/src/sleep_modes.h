#ifndef IMPLANT_SLEEP_MODES_H
#define IMPLANT_SLEEP_MODES_H

/*
 * Sleep mask axis (HALITE_SLEEP_MASK) mode constants.
 *
 * Their own header on purpose: no windows.h, no types beyond int -
 * sleep_cipher.c (and the host-side KAT rig that compiles it natively)
 * includes this instead of sleep_mask.h, so the cipher module builds
 * outside the Windows toolchain. sleep_mask.h includes it and keeps
 * re-exporting the names for the existing callers.
 *
 * The axis is orthogonal to HALITE_SLEEP_TECH (the wait primitive):
 * the mask wraps whichever wait the technique picked.
 */

#define SLEEP_MASK_NONE     0 /* no masking - plain wait */
#define SLEEP_MASK_XOR      1 /* single-byte XOR - cheap, classic sleep obfuscation */
#define SLEEP_MASK_RC4      2 /* advapi32 SystemFunction032, fresh random key per sleep */
#define SLEEP_MASK_AES      3 /* AES-256-CTR, in-image (runtime-generated S-box) */
#define SLEEP_MASK_CHACHA20 4 /* ChaCha20 (RFC 8439), in-image */
#define SLEEP_MASK_SALSA20  5 /* Salsa20 (256-bit key), in-image */

#endif /* IMPLANT_SLEEP_MODES_H */
