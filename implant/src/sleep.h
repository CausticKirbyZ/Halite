#ifndef IMPLANT_SLEEP_H
#define IMPLANT_SLEEP_H

/*
 * Sleep-technique vtable (PIC/modularity phase). The beacon loop computes
 * sleep +/- jitter and calls sleep_current()->sleep_ms(); WHICH Windows
 * primitive does the waiting is a build-time choice (-DHALITE_SLEEP_TECH,
 * baked by the payload builder, same pattern as HALITE_TRANSPORT):
 *
 *   "win32"  Sleep()                    — default, most compatible
 *   "nt"     NtDelayExecution()         — ntdll, alertable-capable, often
 *                                         skips userland hooks on Sleep
 *   "sys"    RtlGenSystemSleep()        — advapi32 SystemSleepEx; commonly
 *                                         unhooked by EDR product Sleep
 *                                         hooks
 *   "ekko"   ROP chain on a win32 timer queue (Ekko / Havoc TimerObf)
 *   "zilean" ROP chain on RtlRegisterWait timeouts (Havoc TimerObf)
 *   "foliage" ROP chain on user APCs of a fresh thread (Havoc FoliageObf)
 *
 * The ROP techniques move the wait off the beacon thread and - with the
 * mask axis on - RC4-encrypt the whole image while it runs; they are
 * x64-only and fall back to the masked win32 wait on x86.
 *
 * Each technique falls back to Sleep() when its primitive is unavailable
 * (e.g. a host that never loaded advapi32), so a bad pick degrades instead
 * of breaking the beacon.
 *
 * Orthogonal mask axis: -DHALITE_SLEEP_MASK='"none"'|'"xor"'|'"rc4"'
 * encrypts the implant image around win32/nt/sys waits (sleep_mask.c);
 * the ROP techniques carry their own in-chain RC4 when the mask is
 * non-none (the chain cipher is always SystemFunction032).
 */

#include <windows.h>

typedef struct {
    const char *name;
    void (*sleep_ms)(DWORD ms);
} implant_sleep;

/* Selected by HALITE_SLEEP_TECH ("win32" default). Never NULL. */
const implant_sleep *sleep_current(void);

#endif /* IMPLANT_SLEEP_H */