#ifndef IMPLANT_BOF_H
#define IMPLANT_BOF_H

/*
 * geode BOF authoring ABI - Cobalt Strike compatible (wire task 22 "bof";
 * see docs/protocol.md "BOFs").
 *
 * A BOF is a plain x64 COFF object (mingw: x86_64-w64-mingw32-gcc -c
 * -std=c11 -I<implant>/src your_bof.c -o your_bof.obj) exporting exactly
 * one entry point, the Cobalt Strike signature:
 *
 *     void go(PCHAR Buffer, ULONG Length);
 *
 * Buffer is the datap blob described below; Length its byte size. The
 * implant's loader (src/bof.c) VirtualAllocs the object's sections,
 * applies its relocations and calls go. Output written through the
 * Beacon API shims declared below becomes the task's stdout (capped at
 * 1 MiB like every other task stream); the CALLBACK_FILE* shims instead
 * reassemble a file the BOF exfiltrates (see "File exfil" below and
 * docs/protocol.md).
 *
 * datap blob layout (the task's argv, packed) - the flat bof_pack field
 * sequence, one field per argument, with NO count prefix. Each argument
 * carries a format char selecting its layout (the same set stock CS
 * bof_pack schemas use):
 *
 *     'z' (default)  [int32 len][len bytes, NUL-terminated; len = strlen+1]
 *     'Z'            [int32 len][len bytes UTF-16LE, double NUL included]
 *     'b'            [int32 len][len raw bytes, no terminator]
 *     'i'            raw int32 little-endian (no length prefix)
 *     's'            raw int16 little-endian (no length prefix)
 *     plus one NUL byte after the last field (end-of-buffer reads safe)
 *
 * The loader's shims consume exactly these layouts: BeaconDataExtract
 * walks the length-prefixed fields ('z'/'Z'/'b'), BeaconDataInt/Short
 * read the raw 'i'/'s' fields in sequence. bof_run takes a per-argument
 * format string (one char per argv entry; NULL = all 'z'), which the
 * server ships in the bof task's TK_PATH slot and the client's `bof`
 * command expresses as `i:`/`s:`/`Z:`/`b:` token prefixes. Stock CS
 * builds the same field sequence from a CNA's bof_pack schema string.
 *
 * stock CS BOFs read the fields their own argument schema expects, e.g.
 * trustedsec's nslookup (domain, optional server, record type):
 *
 *     datap parser;
 *     BeaconDataParse(&parser, Buffer, Length);
 *     char *domain = BeaconDataExtract(&parser, NULL);
 *     char *server = BeaconDataExtract(&parser, NULL);
 *     unsigned short type = BeaconDataShort(&parser);
 *
 * (nanodump's Int-first schema "iziiii..." is the other extreme: a raw
 * int32 pid before any string field - only a typed pack reads it right.)
 * BOFs that take no arguments ignore the buffer entirely (as most of the
 * trustedsec/CS-Situational-Awareness-BOF collection does).
 *
 * Import resolution (undefined extern symbols, at relocation time):
 *   1. mingw's dllimport decoration ("__imp_" prefix, emitted for
 *      DECLSPEC_IMPORT/WINBASEAPI declarations) is stripped first;
 *   2. bare names resolve against the implant's fixed table (Sleep /
 *      VirtualAlloc / VirtualFree / GetTickCount64) and the Beacon API
 *      shims declared below;
 *   3. the CS "MODULE$Function" convention (bofdefs.h: KERNEL32$calloc,
 *      SECUR32$GetUserNameExA, ...) maps the module token to
 *      "<token>.dll" (case-insensitive, GetModuleHandleA-first /
 *      LoadLibraryA-second) and the function via GetProcAddress;
 *   4. any other bare name gets a last-resort scan of the common system
 *      modules (kernel32 / advapi32 / msvcrt / ntdll / secur32 / ws2_32 /
 *      iphlpapi / user32 / gdi32), so plain WinAPI externs work without
 *      the $ form.
 *
 * An __imp_-prefixed reference carries dllimport semantics: mingw emits
 * an indirect call / memory operand through the slot, so the loader
 * materializes an 8-byte slot holding the resolved pointer and relocates
 * the site against it. A bare-name reference is a direct call site and
 * goes through an in-image trampoline (the distance from the arbitrary
 * VirtualAlloc base to a system DLL can exceed 2 GiB).
 *
 * The Beacon API subset below mirrors Cobalt Strike's beacon.h (CS BOF
 * repos ship their own copy with DECLSPEC_IMPORT decorations; the
 * symbols the loader provides are the bare names). A BOF may include
 * either this header or the stock beacon.h - same entry point, same
 * shims. The header is deliberately windows-free (stdint/stddef only)
 * so the standalone test harness (tools/boftest.c) can include it too.
 */

#include <stddef.h>
#include <stdint.h>

/* ---- datap / format API (beacon.h compatible; implemented by the loader) */

typedef struct {
    char *original; /* the original buffer [so we can free it] */
    char *buffer;   /* current pointer into our buffer */
    int    length;  /* remaining length of data */
    int    size;    /* total size of this buffer */
} datap;

typedef struct {
    char *original; /* the original buffer [so we can free it] */
    char *buffer;   /* current pointer into our buffer */
    int    length;  /* used length of data */
    int    size;    /* total capacity of this buffer */
} formatp;

void    BeaconDataParse(datap *parser, char *buffer, int size);
int     BeaconDataInt(datap *parser);
short   BeaconDataShort(datap *parser);
int     BeaconDataLength(datap *parser);
char   *BeaconDataExtract(datap *parser, int *size);

void    BeaconFormatAlloc(formatp *format, int maxsz);
void    BeaconFormatReset(formatp *format);
void    BeaconFormatFree(formatp *format);
void    BeaconFormatAppend(formatp *format, char *text, int len);
void    BeaconFormatPrintf(formatp *format, char *fmt, ...);
char   *BeaconFormatToString(formatp *format, int *size);
void    BeaconFormatInt(formatp *format, int value);

/* ---- output API (beacon.h compatible) ------------------------------------ */

#define CALLBACK_OUTPUT      0x0
#define CALLBACK_OUTPUT_OEM  0x1e
#define CALLBACK_ERROR       0x0d
#define CALLBACK_OUTPUT_UTF8 0x20

/*
 * File-exfil callback types. Stock beacon.h leaves these to the BOF (the
 * trustedsec collection never emits them); nanodump defines the same
 * values in its nanodump.h, so a BOF including either header agrees.
 *
 * A BOF streams a file out through BeaconOutput with this framing - the
 * leading ids / lengths are BIG-endian (the CS teamserver reads them
 * Java-style; nanodump's download_file packs them that way), the chunk
 * itself is raw:
 *
 *   CALLBACK_FILE        [u32be fileId][u32be fileLength][name bytes]
 *   CALLBACK_FILE_WRITE  [u32be fileId][raw chunk]
 *   CALLBACK_FILE_CLOSE  [u32be fileId]
 *
 * The loader reassembles the chunks (capped at BOF_FILE_MAX, one file
 * per run - a new CALLBACK_FILE replaces the slot) and hands the file
 * to the task dispatcher, which reports it as the result's RES_DATA +
 * RES_FILENAME payload; the server lands it in the Downloads table.
 */
#define CALLBACK_FILE        0x02
#define CALLBACK_FILE_WRITE  0x08
#define CALLBACK_FILE_CLOSE  0x09

void BeaconPrintf(int type, char *fmt, ...);
void BeaconOutput(int type, char *data, int len);

/* ---- the entry point ----------------------------------------------------- */

typedef void (*bof_entry)(char *buffer, uint32_t length);

/* ---- loader API (implemented in src/bof.c) --------------------------------
 *
 * Not part of the authoring ABI above - declared here so the implant's
 * task dispatcher (tasks.c) and any future harness share one prototype.
 * struct strbuf is implant.h's growable capture buffer. */
struct strbuf;

/* A file the BOF exfiltrated through the CALLBACK_FILE* shims. bof_run
 * fills *file (when non-NULL) on a SUCCESSFUL run and hands over
 * ownership of both buffers (the caller xfrees them); the fields are
 * NULL/0 when the BOF sent no file. One file per run. */
typedef struct {
    char    *name; /* NUL-terminated, as the BOF reported it */
    uint8_t *data;
    size_t   len;
} bof_file;

/* *format* is the bof_pack schema: one char per argv entry ('z' default /
 * 'Z' wide / 'b' raw blob / 'i' int32 / 's' int16 - see the blob layout
 * above); NULL or "" packs every argument as a string field. A bad value
 * for a typed field fails the run with a descriptive err. */
int bof_run(const void *blob, size_t len, int argc, char **argv,
            const char *format, struct strbuf *out, char *err, size_t errlen,
            bof_file *file);

#endif /* IMPLANT_BOF_H */
