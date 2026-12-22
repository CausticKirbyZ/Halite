#ifndef IMPLANT_SLEEP_ROP_H
#define IMPLANT_SLEEP_ROP_H

/*
 * ROP sleep techniques (HALITE_SLEEP_TECH "ekko"/"zilean"/"foliage",
 * ports of Havoc's TimerObf/FoliageObf and Cracked5pider's Ekko).
 *
 * All three move the beacon's wait OFF the beacon thread onto a
 * delivery thread, and - unless the build's mask axis is "none" -
 * RC4-encrypt the WHOLE image (SystemFunction032, fresh random key)
 * while it waits. The chains are forged CONTEXTs delivered through
 * NtContinue; nothing image-resident runs in the window, so (unlike
 * sleep_mask.c) no page exclusion is needed.
 *
 * x64 only: the CONTEXT/NtContinue machinery is 64-bit. On x86
 * sleep.c falls back to the masked/plain win32 wait.
 */

#include <windows.h>

#define SLEEP_ROP_EKKO    0 /* win32 timer queue delivers the chain */
#define SLEEP_ROP_ZILEAN  1 /* RtlRegisterWait timeouts deliver it */
#define SLEEP_ROP_FOLIAGE 2 /* user APCs on a fresh thread deliver it */

/* Runs one ROP sleep with the build's mask mode (SLEEP_MASK_*). The
 * mode drops to SLEEP_MASK_NONE automatically when a background thread
 * (pivot/keylog) might be running image code - the wait still rides
 * the delivery thread either way. Returns 1 on success; 0 when the
 * mechanism is unavailable or failed, in which case nothing was masked
 * and the caller falls back to a plain (optionally sleep_mask-wrapped)
 * wait. */
int sleep_rop_run(int method, DWORD ms, int mode);

#endif /* IMPLANT_SLEEP_ROP_H */
