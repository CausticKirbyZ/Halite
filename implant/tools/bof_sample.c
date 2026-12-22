/*
 * bof_sample - test BOF for the geode loader ABI (src/bof.h), written in
 * the Cobalt Strike style: a `go(PCHAR Buffer, ULONG Length)` entry,
 * datap argument parsing and BeaconOutput/BeaconPrintf output.
 *
 * Compiled the way any BOF author compiles theirs (-c only, bof.h on the
 * include path), from implant/:
 *
 *   make bof_sample     ->  build/bof_sample.obj
 *   (or: x86_64-w64-mingw32-gcc -c -std=c11 -Wall -Isrc \
 *        -o build/bof_sample.obj tools/bof_sample.c)
 *
 * Run on Windows with the standalone harness (mirrors the loader in
 * src/bof.c against stub WinAPIs):
 *
 *   make boftest && build/boftest.exe build/bof_sample.obj [bof args...]
 *
 * Exercises: the datap blob (flat bof_pack field sequence: string
 * arguments read until the empty tail - no argc prefix),
 * the format API (accumulate then flush through BeaconOutput, the
 * base.c pattern), BeaconPrintf, a bare-name import through the
 * loader's relocation trampoline, and a CS-style dllimported
 * MODULE$Function import through the IAT-slot relocation path.
 */
#include "bof.h"

/* Raw import (plain extern, no dllimport): exercises the loader's fixed
 * import table and the REL32 in-image trampoline. */
extern void Sleep(unsigned long dwMilliseconds);

/* CS-style module import WITH the dllimport decoration (the bofdefs.h
 * form): the loader strips __imp_, resolves KERNEL32$GetTickCount64 via
 * GetProcAddress("kernel32.dll"), and relocates mingw's indirect
 * call-through-slot through a materialized 8-byte IAT slot. Regression
 * for the MODULE$Function resolution path. */
extern __declspec(dllimport) unsigned long long KERNEL32$GetTickCount64(void);

#define SAMPLE_LINE "appended line\n"

void go(char *Buffer, unsigned int Length)
{
    /* The CS blob is a flat typed-field sequence with no count prefix
     * (bof_pack "z"/"i"/"s"); bare `bof` arguments are all string
     * fields. Read them until the empty tail - stock BOFs like
     * nslookup dereference past-the-end Extract results, so the blob
     * is NUL-terminated and empty/short reads are safe. */
    datap parser;
    BeaconDataParse(&parser, Buffer, (int)Length);

    BeaconPrintf(CALLBACK_OUTPUT, "bof_sample: hello (%u byte(s) of args)\n",
                 Length);
    for (int i = 0; i < 16;) {
        char *arg = BeaconDataExtract(&parser, NULL);
        if (!arg || arg[0] == '\0') {
            break; /* empty tail: no more arguments */
        }
        BeaconPrintf(CALLBACK_OUTPUT, "argv[%d] = \"%s\"\n", i, arg);
        i++;
    }

    /* Format API: accumulate, then flush through BeaconOutput - the
     * cs-situational-awareness-bof base.c pattern. */
    formatp fmt;
    BeaconFormatAlloc(&fmt, 256);
    BeaconFormatPrintf(&fmt, "format api: 2 + 3 = %d\n", 2 + 3);
    BeaconFormatAppend(&fmt, (char *)SAMPLE_LINE,
                       (int)(sizeof(SAMPLE_LINE) - 1));
    int sz = 0;
    char *text = BeaconFormatToString(&fmt, &sz);
    BeaconOutput(CALLBACK_OUTPUT, text, sz);
    BeaconFormatFree(&fmt);

    /* Raw import through the loader's trampoline. */
    Sleep(10);
    BeaconPrintf(CALLBACK_OUTPUT,
                 "sleep(10) returned via the import trampoline\n");

    /* CS MODULE$Function import through the IAT-slot path. */
    unsigned long long ticks = KERNEL32$GetTickCount64();
    BeaconPrintf(CALLBACK_OUTPUT,
                 "KERNEL32$GetTickCount64 via the dllimport path: %llu\n",
                 ticks);
}
