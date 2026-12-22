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
 *
 * Each technique falls back to Sleep() when its primitive is unavailable
 * (e.g. a host that never loaded advapi32), so a bad pick degrades instead
 * of breaking the beacon.
 */

#include <windows.h>

typedef struct {
    const char *name;
    void (*sleep_ms)(DWORD ms);
} implant_sleep;

/* Selected by HALITE_SLEEP_TECH ("win32" default). Never NULL. */
const implant_sleep *sleep_current(void);

#endif /* IMPLANT_SLEEP_H */