/* Sleep techniques — see sleep.h. All go through the *api* table so the
 * same object code serves the exe and PIC builds. */

#include "sleep.h"
#include "pic_api.h"

#include <string.h>

static void sleep_win32(DWORD ms)
{
    api.Sleep(ms);
}

static void sleep_nt(DWORD ms)
{
    if (api.NtDelayExecution) {
        LARGE_INTEGER li;
        li.QuadPart = -(LONGLONG)ms * 10000; /* 100 ns units */
        api.NtDelayExecution(FALSE, &li);
        return;
    }
    sleep_win32(ms);
}

static void sleep_sys(DWORD ms)
{
    if (api.RtlGenSystemSleep) {
        api.RtlGenSystemSleep(FALSE, ms);
        return;
    }
    sleep_win32(ms);
}

static const implant_sleep TECH_WIN32 = {"win32", sleep_win32};
static const implant_sleep TECH_NT    = {"nt", sleep_nt};
static const implant_sleep TECH_SYS   = {"sys", sleep_sys};

const implant_sleep *sleep_current(void)
{
#ifndef HALITE_SLEEP_TECH
#define HALITE_SLEEP_TECH "win32"
#endif
    if (strcmp(HALITE_SLEEP_TECH, "nt") == 0) {
        return &TECH_NT;
    }
    if (strcmp(HALITE_SLEEP_TECH, "sys") == 0) {
        return &TECH_SYS;
    }
    return &TECH_WIN32;
}