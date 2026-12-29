/*
 * boftest - standalone harness for the BOF loader ABI (developer tool).
 *
 * Mirrors what the implant's loader (src/bof.c) does to a COFF object -
 * parse, VirtualAlloc, copy sections, apply relocations, find `go` and
 * call it with the datap blob - but against stub Beacon shims (output ->
 * stdout; a BOF's CALLBACK_FILE* exfil is reassembled and written to disk
 * in the cwd) so a BOF can be exercised on a dev Windows box without a
 * running implant:
 *
 *   usage: boftest <file.obj> [bof args...]
 *
 * Everything after the object file is packed into the CS datap blob
 * exactly like the implant: one bof_pack field per argument (bare args
 * are string fields; the i:/s:/Z:/b:/z: token prefixes - the client's
 * `bof` command syntax, "--" escapes a value that starts with one -
 * select int32 / short / wide / raw-blob fields) and handed to the BOF's
 * `go(Buffer, Length)` entry.
 * Build (from implant/): make boftest   (the sample: make bof_sample).
 * Run: build/boftest.exe build/bof_sample.obj arg1 arg2 ...
 *      build/boftest.exe whoami.x64.o   (any Cobalt Strike BOF works)
 *      build/boftest.exe nanodump.obj i:1234 "C:\Temp\lsass.dmp" ...
 *
 * The relocation handling mirrors src/bof.c exactly: ADDR64 writes the
 * absolute address; REL32 writes a RIP-relative displacement, where
 * "__imp_"-prefixed imports (mingw's dllimport decoration - an indirect
 * call / memory operand through the slot) get an 8-byte slot holding the
 * resolved pointer, like a PE's IAT, and bare-name direct call sites go
 * through a 12-byte in-image trampoline (mov rax, imm64; jmp rax)
 * because the distance from an arbitrary VirtualAlloc base to a system
 * DLL can exceed 2 GiB.
 */
#include "bof.h"

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

#define BOF_MACHINE_X64 0x8664u
#define BOF_SCRATCH     8192u
#define BOF_TRAP_SIZE   12u
#define BOF_SLOT_SIZE   8u

#define BOF_SYM_C_EXT 2

#define SEC_VSIZE   8
#define SEC_VADDR   12
#define SEC_RAWSIZE 16
#define SEC_RAWOFF  20
#define SEC_RELOFF  24
#define SEC_NRELOC  32

#define SYM_VALUE   8
#define SYM_SECNUM  12
#define SYM_STORAGE 16
#define SYM_NAUX    17

static uint16_t rd16(const unsigned char *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

static uint32_t rd32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/* ---- Beacon API stubs (output -> stdout, files -> disk) -------------------
 *
 * Mirror src/bof.c's shims; the only difference is the sink (the harness
 * prints and writes received files to disk in the cwd, the implant
 * captures stdout and attaches the file to the task result).
 */

#define HT_FILE_MAX ((size_t)64 * 1024 * 1024) /* same cap as src/bof.c */

static struct {
    char           *name; /* as reported by CALLBACK_FILE (malloc'd) */
    unsigned char  *data;
    size_t          len;
    size_t          cap;
    int             capped;
} h_file;

static void h_file_free(void)
{
    free(h_file.name);
    free(h_file.data);
    h_file.name = NULL;
    h_file.data = NULL;
    h_file.len = 0;
    h_file.cap = 0;
    h_file.capped = 0;
}

/* Writes the reassembled file to disk (basename of the reported name;
 * "boftest-exfil.bin" when the BOF never named it) and resets the slot. */
static void h_file_flush(void)
{
    if (!h_file.name && !h_file.len) {
        return;
    }
    const char *name = h_file.name ? h_file.name : "boftest-exfil.bin";
    const char *base = name; /* basename: the BOF may report a full path */
    for (const char *q = name; *q; q++) {
        if (*q == '\\' || *q == '/') {
            base = q + 1;
        }
    }
    if (base[0] == '\0') {
        base = "boftest-exfil.bin";
    }
    if (h_file.capped) {
        fprintf(stdout, "\n[boftest] file truncated at %lu bytes\n",
                (unsigned long)HT_FILE_MAX);
    }
    FILE *fp = fopen(base, "wb");
    if (!fp) {
        fprintf(stderr, "[boftest] cannot write '%s'\n", base);
    } else {
        if (h_file.len && h_file.data) {
            fwrite(h_file.data, 1, h_file.len, fp);
        }
        fclose(fp);
        fprintf(stdout, "\n[boftest] file '%s' (%lu bytes) written\n", base,
                (unsigned long)h_file.len);
    }
    h_file_free();
}

static void h_beacon_output(int type, const char *data, int len)
{
    if (!data || len <= 0) {
        return;
    }
    const unsigned char *p = (const unsigned char *)data;
    size_t n = (size_t)len;

    if (type == CALLBACK_FILE) {
        /* [u32be fileId][u32be fileLength][name bytes] (bof.h) - a new
         * open replaces the slot, like src/bof.c. */
        if (n < 8) {
            return;
        }
        h_file_free();
        size_t name_len = n - 8;
        for (size_t i = 0; i < name_len; i++) {
            if (p[8 + i] == '\0') {
                name_len = i;
                break;
            }
        }
        h_file.name = (char *)malloc(name_len + 1);
        if (h_file.name) {
            memcpy(h_file.name, p + 8, name_len);
            h_file.name[name_len] = '\0';
        }
        return;
    }
    if (type == CALLBACK_FILE_WRITE) {
        /* [u32be fileId][raw chunk], appended in order. */
        if (n < 4) {
            return;
        }
        size_t chunk = n - 4;
        if (h_file.len + chunk > HT_FILE_MAX) {
            chunk = HT_FILE_MAX - h_file.len;
            h_file.capped = 1;
        }
        if (h_file.len + chunk > h_file.cap) {
            size_t cap = h_file.cap ? h_file.cap : 65536;
            while (cap < h_file.len + chunk) {
                cap *= 2;
            }
            unsigned char *fresh = (unsigned char *)realloc(h_file.data, cap);
            if (!fresh) {
                return;
            }
            h_file.data = fresh;
            h_file.cap = cap;
        }
        memcpy(h_file.data + h_file.len, p + 4, chunk);
        h_file.len += chunk;
        return;
    }
    if (type == CALLBACK_FILE_CLOSE) {
        h_file_flush();
        return;
    }
    fwrite(data, 1, n, stdout);
}

static void h_beacon_printf(int type, char *fmt, ...)
{
    (void)type;
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
}

static void h_data_parse(datap *parser, char *buffer, int size)
{
    parser->original = buffer;
    parser->buffer = buffer;
    parser->length = size;
    parser->size = size;
}

static int h_data_int(datap *parser)
{
    if (parser->length >= 4) {
        int v = (int)rd32((const unsigned char *)parser->buffer);
        parser->buffer += 4;
        parser->length -= 4;
        return v;
    }
    return 0;
}

static short h_data_short(datap *parser)
{
    if (parser->length >= 2) {
        short v = (short)rd16((const unsigned char *)parser->buffer);
        parser->buffer += 2;
        parser->length -= 2;
        return v;
    }
    return 0;
}

static int h_data_length(datap *parser)
{
    return parser->length;
}

static char *h_data_extract(datap *parser, int *size)
{
    int len = 0;
    if (parser->length >= 4) {
        len = (int)rd32((const unsigned char *)parser->buffer);
        parser->buffer += 4;
        parser->length -= 4;
    }
    if (len < 0) {
        len = 0;
    }
    if (len > parser->length) {
        len = parser->length;
    }
    char *out = parser->buffer;
    parser->buffer += len;
    parser->length -= len;
    if (size) {
        *size = len;
    }
    return out;
}

static void h_format_alloc(formatp *format, int maxsz)
{
    if (maxsz < 0) {
        maxsz = 0;
    }
    char *buf = (char *)malloc((size_t)maxsz + 1);
    format->original = buf;
    format->buffer = buf;
    format->length = 0;
    format->size = maxsz;
    if (buf) {
        buf[0] = '\0';
    }
}

static void h_format_reset(formatp *format)
{
    if (!format->original) {
        return;
    }
    format->buffer = format->original;
    format->length = 0;
    format->original[0] = '\0';
}

static void h_format_free(formatp *format)
{
    if (format->original) {
        free(format->original);
    }
    format->original = NULL;
    format->buffer = NULL;
    format->length = 0;
    format->size = 0;
}

static void h_format_append(formatp *format, char *text, int len)
{
    if (!format->original || !text || len <= 0 ||
        len > format->size - format->length) {
        return;
    }
    memcpy(format->buffer, text, (size_t)len);
    format->buffer += len;
    format->length += len;
    format->buffer[0] = '\0';
}

static void h_format_printf(formatp *format, char *fmt, ...)
{
    char stack[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(stack, sizeof(stack), fmt, ap);
    va_end(ap);
    if (n <= 0) {
        return;
    }
    if (n >= (int)sizeof(stack)) {
        n = (int)sizeof(stack) - 1;
    }
    h_format_append(format, stack, n);
}

static char *h_format_to_string(formatp *format, int *size)
{
    if (size) {
        *size = format->length;
    }
    return format->original ? format->original : (char *)"";
}

static void h_format_int(formatp *format, int value)
{
    unsigned char tmp[4];
    tmp[0] = (unsigned char)(value & 0xff);
    tmp[1] = (unsigned char)((value >> 8) & 0xff);
    tmp[2] = (unsigned char)((value >> 16) & 0xff);
    tmp[3] = (unsigned char)((value >> 24) & 0xff);
    h_format_append(format, (char *)tmp, 4);
}

/* The harness stands in for the implant's import resolution (same rules
 * as src/bof.c: __imp_ strip, fixed table, Beacon shims, the CS
 * MODULE$Function convention, last-resort system-module scan). */
static void *harness_import_lookup(const char *name)
{
    if (strncmp(name, "__imp_", 6) == 0) {
        name += 6;
    }

    if (strcmp(name, "Sleep") == 0) {
        return (void *)Sleep;
    }
    if (strcmp(name, "VirtualAlloc") == 0) {
        return (void *)VirtualAlloc;
    }
    if (strcmp(name, "VirtualFree") == 0) {
        return (void *)VirtualFree;
    }
    if (strcmp(name, "GetTickCount64") == 0) {
        return (void *)GetTickCount64;
    }

    if (strcmp(name, "BeaconOutput") == 0) {
        return (void *)h_beacon_output;
    }
    if (strcmp(name, "BeaconPrintf") == 0) {
        return (void *)h_beacon_printf;
    }
    if (strcmp(name, "BeaconDataParse") == 0) {
        return (void *)h_data_parse;
    }
    if (strcmp(name, "BeaconDataInt") == 0) {
        return (void *)h_data_int;
    }
    if (strcmp(name, "BeaconDataShort") == 0) {
        return (void *)h_data_short;
    }
    if (strcmp(name, "BeaconDataLength") == 0) {
        return (void *)h_data_length;
    }
    if (strcmp(name, "BeaconDataExtract") == 0) {
        return (void *)h_data_extract;
    }
    if (strcmp(name, "BeaconFormatAlloc") == 0) {
        return (void *)h_format_alloc;
    }
    if (strcmp(name, "BeaconFormatReset") == 0) {
        return (void *)h_format_reset;
    }
    if (strcmp(name, "BeaconFormatFree") == 0) {
        return (void *)h_format_free;
    }
    if (strcmp(name, "BeaconFormatAppend") == 0) {
        return (void *)h_format_append;
    }
    if (strcmp(name, "BeaconFormatPrintf") == 0) {
        return (void *)h_format_printf;
    }
    if (strcmp(name, "BeaconFormatToString") == 0) {
        return (void *)h_format_to_string;
    }
    if (strcmp(name, "BeaconFormatInt") == 0) {
        return (void *)h_format_int;
    }

    const char *mod_sep = strchr(name, '$');
    if (mod_sep) {
        char mod[64];
        size_t modlen = (size_t)(mod_sep - name);
        if (modlen && modlen < sizeof(mod) - 4) {
            for (size_t i = 0; i < modlen; i++) {
                char c = name[i];
                mod[i] = (char)(c >= 'A' && c <= 'Z' ? c + 32 : c);
            }
            memcpy(mod + modlen, ".dll", 4);
            mod[modlen + 4] = '\0';
            HMODULE h = GetModuleHandleA(mod);
            if (!h) {
                h = LoadLibraryA(mod);
            }
            if (h) {
                void *fn = (void *)GetProcAddress(h, mod_sep + 1);
                if (fn) {
                    return fn;
                }
            }
        }
        return NULL;
    }

    static const char *const mods[] = {
        "kernel32.dll", "advapi32.dll", "msvcrt.dll", "ntdll.dll",
        "secur32.dll", "ws2_32.dll", "iphlpapi.dll", "user32.dll",
        "gdi32.dll"
    };
    for (size_t i = 0; i < sizeof(mods) / sizeof(mods[0]); i++) {
        HMODULE h = GetModuleHandleA(mods[i]);
        if (!h) {
            h = LoadLibraryA(mods[i]);
        }
        if (!h) {
            continue;
        }
        void *fn = (void *)GetProcAddress(h, name);
        if (fn) {
            return fn;
        }
    }
    return NULL;
}

/* ---- symbol names --------------------------------------------------------- */

/* Mirrors src/bof.c's bof_sym_name: the string-table offset (and its NUL
 * terminator) must lie inside the table's declared length, or a
 * long-name symbol reads out of bounds. */
static const char *sym_name(const unsigned char *sym,
                            const unsigned char *strtab, size_t strtab_len)
{
    if (sym[0] == 0 && sym[1] == 0 && sym[2] == 0 && sym[3] == 0) {
        uint32_t off = rd32(sym + 4);
        if ((size_t)off >= strtab_len) {
            return "";
        }
        size_t i = off;
        while (i < strtab_len && strtab[i] != 0) {
            i++;
        }
        if (i >= strtab_len) {
            return "";
        }
        return (const char *)(strtab + off);
    }
    return (const char *)sym;
}

/* Mirrors src/bof.c's bof_parse_int exactly (same grammar, same limits):
 * decimal or 0x-prefixed hex, optional sign. 0 on success, -1 on an
 * empty / malformed / overflowing value. */
static int ht_parse_int(const char *s, long long *out)
{
    if (!s || !*s) {
        return -1;
    }
    int neg = 0;
    if (*s == '-' || *s == '+') {
        neg = (*s == '-');
        s++;
    }
    long long v = 0;
    if ((unsigned char)s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
        if (!*s) {
            return -1;
        }
        for (; *s; s++) {
            int d;
            if (*s >= '0' && *s <= '9') {
                d = *s - '0';
            } else if (*s >= 'a' && *s <= 'f') {
                d = *s - 'a' + 10;
            } else if (*s >= 'A' && *s <= 'F') {
                d = *s - 'A' + 10;
            } else {
                return -1;
            }
            if (v > (INT64_MAX - d) / 16) {
                return -1;
            }
            v = v * 16 + d;
        }
    } else {
        for (; *s; s++) {
            if (*s < '0' || *s > '9') {
                return -1;
            }
            int d = *s - '0';
            if (v > (INT64_MAX - d) / 10) {
                return -1;
            }
            v = v * 10 + d;
        }
    }
    *out = neg ? -v : v;
    return 0;
}

/* Mirrors src/bof.c's bof_pack_blob exactly (same layouts, same error
 * messages): one bof_pack field per argument, *format* selecting each
 * one's layout ('z' default / 'Z' wide / 'b' raw blob / 'i' raw int32 /
 * 's' raw int16), plus one NUL terminator byte after the last field.
 * NULL or "" format packs every argument as a string field. Returns a
 * malloc'd blob; *out_len is the field-sequence length (terminator
 * excluded). On failure returns NULL with a descriptive message in
 * err/errlen. */
static char *pack_argblob(int argc, char **argv, const char *format,
                          size_t *out_len, char *err, size_t errlen)
{
    /* One format char per argument; an absent or short format falls
     * back to 'z' (the default) for the trailing arguments. */
    size_t fmtlen = format ? strlen(format) : 0;
#define HT_FMT(i) ((size_t)(i) < fmtlen ? format[i] : 'z')

    size_t blob_len = 0;
    for (int i = 0; i < argc; i++) {
        char c = HT_FMT(i);
        if (c == 'z') {
            blob_len += 4 + strlen(argv[i]) + 1;
        } else if (c == 'b') {
            blob_len += 4 + strlen(argv[i]);
        } else if (c == 'i') {
            long long v;
            if (ht_parse_int(argv[i], &v) || v < INT32_MIN || v > INT32_MAX) {
                snprintf(err, errlen, "bof arg %d: '%s' is not an int32", i,
                         argv[i]);
                return NULL;
            }
            blob_len += 4;
        } else if (c == 's') {
            long long v;
            if (ht_parse_int(argv[i], &v) || v < INT16_MIN || v > INT16_MAX) {
                snprintf(err, errlen, "bof arg %d: '%s' is out of short range",
                         i, argv[i]);
                return NULL;
            }
            blob_len += 2;
        } else if (c == 'Z') {
            int wchars = MultiByteToWideChar(CP_UTF8, 0, argv[i], -1, NULL, 0);
            if (wchars <= 0) {
                snprintf(err, errlen,
                         "bof arg %d: wide conversion failed (error %lu)", i,
                         (unsigned long)GetLastError());
                return NULL;
            }
            blob_len += 4 + (size_t)wchars * 2;
        } else {
            snprintf(err, errlen,
                     "bof arg %d: unknown format char '%c' (expected z/Z/i/s/b)",
                     i, c);
            return NULL;
        }
    }

    char *blob = (char *)malloc(blob_len + 1);
    if (!blob) {
        snprintf(err, errlen, "oom packing bof arguments");
        return NULL;
    }
    unsigned char *p = (unsigned char *)blob;
#define HT_WR32(v)                                            \
    do {                                                      \
        uint32_t _w = (uint32_t)(v);                          \
        p[0] = (unsigned char)(_w & 0xff);                    \
        p[1] = (unsigned char)((_w >> 8) & 0xff);             \
        p[2] = (unsigned char)((_w >> 16) & 0xff);            \
        p[3] = (unsigned char)((_w >> 24) & 0xff);            \
        p += 4;                                               \
    } while (0)
#define HT_WR16(v)                                            \
    do {                                                      \
        uint16_t _w = (uint16_t)(v);                          \
        p[0] = (unsigned char)(_w & 0xff);                    \
        p[1] = (unsigned char)((_w >> 8) & 0xff);             \
        p += 2;                                               \
    } while (0)
    for (int i = 0; i < argc; i++) {
        char c = HT_FMT(i);
        if (c == 'z') {
            size_t alen = strlen(argv[i]) + 1;
            HT_WR32(alen);
            memcpy(p, argv[i], alen);
            p += alen;
        } else if (c == 'b') {
            size_t blen = strlen(argv[i]);
            HT_WR32(blen);
            memcpy(p, argv[i], blen);
            p += blen;
        } else if (c == 'i') {
            long long v;
            ht_parse_int(argv[i], &v); /* validated in pass 1 */
            HT_WR32((uint32_t)(int32_t)v);
        } else if (c == 's') {
            long long v;
            ht_parse_int(argv[i], &v);
            HT_WR16((uint16_t)(int16_t)v);
        } else { /* 'Z' */
            int wchars = MultiByteToWideChar(CP_UTF8, 0, argv[i], -1, NULL, 0);
            wchar_t *wide = (wchar_t *)malloc((size_t)wchars * sizeof(wchar_t));
            if (!wide ||
                MultiByteToWideChar(CP_UTF8, 0, argv[i], -1, wide, wchars) == 0) {
                free(wide);
                snprintf(err, errlen,
                         "bof arg %d: wide conversion failed (error %lu)", i,
                         (unsigned long)GetLastError());
                free(blob);
                return NULL;
            }
            HT_WR32((size_t)wchars * 2);
            memcpy(p, wide, (size_t)wchars * 2);
            p += (size_t)wchars * 2;
            free(wide);
        }
    }
#undef HT_WR16
#undef HT_WR32
#undef HT_FMT
    blob[blob_len] = '\0';
    *out_len = blob_len;
    return blob;
}

/* Splits the command-line bof args into (values, format) exactly the way
 * the client's `bof` command does: each token may carry a type prefix
 * ("i:" / "s:" / "Z:" / "b:" / "z:"), a bare token is a string field,
 * and a leading "--" escape forces a string field for values that
 * themselves start with a prefix. *out_values receives argc malloc'd
 * string copies; *out_format receives a malloc'd one-char-per-value
 * schema. Returns 1 on success, 0 on OOM. */
static int split_typed_args(int argc, char **argv, char ***out_values,
                            char **out_format)
{
    char **values = NULL;
    char *format = NULL;
    if (argc > 0) {
        values = (char **)calloc((size_t)argc, sizeof(*values));
        format = (char *)malloc((size_t)argc + 1);
        if (!values || !format) {
            free(values);
            free(format);
            return 0;
        }
    }
    for (int i = 0; i < argc; i++) {
        const char *tok = argv[i];
        char c = 'z';
        if (tok[0] == '-' && tok[1] == '-') {
            tok += 2; /* escape: force a string field */
        } else if (tok[0] && tok[1] == ':' &&
                   (tok[0] == 'z' || tok[0] == 'Z' || tok[0] == 'i' ||
                    tok[0] == 's' || tok[0] == 'b')) {
            c = tok[0];
            tok += 2;
        }
        values[i] = strdup(tok);
        if (!values[i]) {
            for (int j = 0; j < i; j++) {
                free(values[j]);
            }
            free(values);
            free(format);
            return 0;
        }
        format[i] = c;
    }
    if (format && argc > 0) {
        format[argc] = '\0';
    }
    *out_values = values;
    *out_format = format;
    return 1;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <file.obj> [bof args...]\n", argv[0]);
        return 2;
    }
    setvbuf(stdout, NULL, _IONBF, 0); /* BOF output interleaves live */

    FILE *fp = fopen(argv[1], "rb");
    if (!fp) {
        perror(argv[1]);
        return 1;
    }
    fseek(fp, 0, SEEK_END);
    long flen = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (flen < 20) {
        fprintf(stderr, "not a COFF object (too short)\n");
        return 1;
    }
    unsigned char *f = malloc((size_t)flen);
    if (!f || fread(f, 1, (size_t)flen, fp) != (size_t)flen) {
        fprintf(stderr, "short read\n");
        return 1;
    }
    fclose(fp);
    size_t len = (size_t)flen;

    /* ---- file header ---- */
    uint16_t machine = rd16(f);
    uint16_t nsec = rd16(f + 2);
    uint32_t symoff = rd32(f + 8);
    uint32_t nsyms = rd32(f + 12);
    uint16_t optsize = rd16(f + 16);
    if (machine != BOF_MACHINE_X64) {
        fprintf(stderr, "COFF machine 0x%04x is not x64 (0x8664)\n", machine);
        return 1;
    }
    if (nsec == 0 || nsec > 512 ||
        (size_t)20 + optsize + (size_t)nsec * 40 > len) {
        fprintf(stderr, "bad COFF headers\n");
        return 1;
    }
    const unsigned char *secoff = f + 20 + optsize;

    /* Section layout: COFF object VirtualAddress fields are all zero; the
     * loader lays sections out itself (index order, 16-byte aligned). */
    uint32_t layout[512];
    size_t cursor = 0;
    for (uint16_t i = 0; i < nsec; i++) {
        const unsigned char *s = secoff + (size_t)i * 40;
        uint32_t vsize = rd32(s + SEC_VSIZE);
        uint32_t rawsize = rd32(s + SEC_RAWSIZE);
        uint32_t rawoff = rd32(s + SEC_RAWOFF);
        uint32_t span = vsize > rawsize ? vsize : rawsize;
        layout[i] = (uint32_t)cursor;
        cursor = (cursor + span + 15u) & ~(size_t)15u;
        if (rawsize && (uint64_t)rawoff + rawsize > len) {
            fprintf(stderr, "truncated section data (section %u)\n", i);
            return 1;
        }
    }
    size_t image_len = cursor;
    if (image_len == 0) {
        fprintf(stderr, "COFF image is empty\n");
        return 1;
    }

    /* symbol + string tables */
    if ((size_t)symoff + (size_t)nsyms * 18 > len) {
        fprintf(stderr, "truncated COFF symbol table\n");
        return 1;
    }
    const unsigned char *symtab = f + symoff;
    size_t stroff = (size_t)symoff + (size_t)nsyms * 18;
    if (stroff + 4 > len) {
        fprintf(stderr, "truncated COFF string table\n");
        return 1;
    }
    uint32_t strlen_field = rd32(f + stroff);
    if ((size_t)stroff + strlen_field > len) {
        fprintf(stderr, "truncated COFF string table\n");
        return 1;
    }
    const unsigned char *strtab = f + stroff;

    /* ---- map + copy ---- */
    unsigned char *base =
        VirtualAlloc(NULL, image_len + BOF_SCRATCH,
                     MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!base) {
        fprintf(stderr, "VirtualAlloc(%lu) failed: %lu\n",
                (unsigned long)(image_len + BOF_SCRATCH),
                (unsigned long)GetLastError());
        return 1;
    }
    memset(base, 0, image_len);
    size_t scratch_used = 0;
    for (uint16_t i = 0; i < nsec; i++) {
        const unsigned char *s = secoff + (size_t)i * 40;
        uint32_t rawsize = rd32(s + SEC_RAWSIZE);
        uint32_t rawoff = rd32(s + SEC_RAWOFF);
        if (rawsize) {
            memcpy(base + layout[i], f + rawoff, rawsize);
        }
    }

    /* ---- relocations (mirror of src/bof.c) ---- */
    for (uint16_t i = 0; i < nsec; i++) {
        const unsigned char *s = secoff + (size_t)i * 40;
        uint32_t reloff = rd32(s + SEC_RELOFF);
        uint16_t nreloc = rd16(s + SEC_NRELOC);
        uint32_t sec_off = layout[i];
        if (!nreloc) {
            continue;
        }
        if ((size_t)reloff + (size_t)nreloc * 10 > len) {
            fprintf(stderr, "truncated relocation block (section %u)\n", i);
            return 1;
        }
        for (uint16_t r = 0; r < nreloc; r++) {
            const unsigned char *e = f + reloff + (size_t)r * 10;
            uint32_t va = rd32(e);
            uint32_t symidx = rd32(e + 4);
            uint16_t type = rd16(e + 8);
            if (type == 0) {
                continue;
            }
            size_t fixw = type == 1 ? 8 : 4;
            if (type != 1 && type != 4) {
                continue;
            }
            uint64_t fixoff = (uint64_t)sec_off + va;
            if (fixoff + fixw > image_len) {
                fprintf(stderr, "relocation past the image (section %u)\n", i);
                return 1;
            }
            unsigned char *fix = base + fixoff;
            /* The fixup site's raw content is the implicit addend (COFF
             * has no addend field); see src/bof.c. */
            int32_t addend = (int32_t)rd32(fix);
            if (symidx >= nsyms) {
                fprintf(stderr, "relocation symbol index %u out of range\n",
                        symidx);
                return 1;
            }
            const unsigned char *sym = symtab + (size_t)symidx * 18;
            int16_t secnum = (int16_t)rd16(sym + SYM_SECNUM);
            uint8_t storage = sym[SYM_STORAGE];
            uint64_t img_target = 0, fn_target = 0;
            int external = 0, ext_iat = 0;
            if (secnum > 0) {
                if ((uint16_t)secnum > nsec) {
                    fprintf(stderr, "relocation symbol section %d out of range\n",
                            secnum);
                    return 1;
                }
                img_target = (uint64_t)layout[secnum - 1] +
                             rd32(sym + SYM_VALUE);
            } else if (secnum == 0 && storage == BOF_SYM_C_EXT) {
                const char *name = sym_name(sym, strtab, strlen_field);
                void *fn = harness_import_lookup(name);
                if (!fn) {
                    fprintf(stderr, "unresolved import '%s'\n", name);
                    return 1;
                }
                fn_target = (uint64_t)(uintptr_t)fn;
                external = 1;
                ext_iat = (strncmp(name, "__imp_", 6) == 0);
            } else if (secnum < 0) {
                continue; /* debug/absolute pseudo-sections */
            } else {
                fprintf(stderr, "unresolved symbol (section %d, class %u)\n",
                        secnum, storage);
                return 1;
            }

            if (type == 1) {
                uint64_t v = (external ? fn_target
                                       : (uint64_t)(uintptr_t)base + img_target) +
                             (uint64_t)(int64_t)addend;
                memcpy(fix, &v, 8);
            } else {
                uint64_t abs_target;
                if (external && ext_iat) {
                    /* dllimport: an 8-byte slot holding the resolved
                     * pointer, relocated against like a PE's IAT. */
                    if (scratch_used + BOF_SLOT_SIZE > BOF_SCRATCH) {
                        fprintf(stderr, "too many import references\n");
                        return 1;
                    }
                    unsigned char *slot = base + image_len + scratch_used;
                    scratch_used += BOF_SLOT_SIZE;
                    memcpy(slot, &fn_target, 8);
                    abs_target = (uint64_t)(uintptr_t)slot;
                } else if (external) {
                    if (scratch_used + BOF_TRAP_SIZE > BOF_SCRATCH) {
                        fprintf(stderr, "too many import call sites\n");
                        return 1;
                    }
                    unsigned char *trap = base + image_len + scratch_used;
                    scratch_used += BOF_TRAP_SIZE;
                    trap[0] = 0x48;
                    trap[1] = 0xB8; /* REX.W mov rax, imm64 */
                    memcpy(trap + 2, &fn_target, 8);
                    trap[10] = 0xFF;
                    trap[11] = 0xE0; /* jmp rax */
                    abs_target = (uint64_t)(uintptr_t)trap;
                } else {
                    abs_target = (uint64_t)(uintptr_t)base + img_target;
                }
                uint32_t rel = (uint32_t)((int64_t)abs_target +
                                          (int64_t)addend -
                                          (int64_t)((uintptr_t)fix + 4));
                memcpy(fix, &rel, 4);
            }
        }
    }

    /* ---- find `go` and run ---- */
    const unsigned char *go_sym = NULL;
    for (uint32_t i = 0; i < nsyms;) {
        const unsigned char *sym = symtab + (size_t)i * 18;
        if (sym[SYM_STORAGE] == BOF_SYM_C_EXT && rd16(sym + SYM_SECNUM) > 0 &&
            strcmp(sym_name(sym, strtab, strlen_field), "go") == 0) {
            go_sym = sym;
            break;
        }
        i += 1 + sym[SYM_NAUX];
    }
    if (!go_sym) {
        fprintf(stderr, "no 'go' entry point in the object\n");
        return 1;
    }
    uint16_t go_sec = rd16(go_sym + SYM_SECNUM);
    uint32_t go_val = rd32(go_sym + SYM_VALUE);
    /* Mirror src/bof.c: validate the section index and the entry
     * against the image before the indirect call. */
    if (go_sec < 1 || go_sec > nsec) {
        fprintf(stderr, "'go' section %u out of range (nsec %u)\n",
                go_sec, nsec);
        return 1;
    }
    if ((uint64_t)layout[go_sec - 1] + go_val > image_len) {
        fprintf(stderr, "'go' entry outside the image\n");
        return 1;
    }
    bof_entry entry =
        (bof_entry)(uintptr_t)(base + layout[go_sec - 1] + go_val);

    /* Split the CLI args into the pack format + bare values (the client's
     * `bof` token-prefix syntax), then pack - exactly the implant's
     * do_bof -> bof_run path. */
    char **values = NULL;
    char *format = NULL;
    if (!split_typed_args(argc - 2, argv + 2, &values, &format)) {
        fprintf(stderr, "oom splitting bof arguments\n");
        return 1;
    }
    size_t blob_len = 0;
    char err[256];
    char *argblob =
        pack_argblob(argc - 2, values, format, &blob_len, err, sizeof(err));
    for (int i = 0; i < argc - 2; i++) {
        free(values[i]);
    }
    free(values);
    free(format);
    if (!argblob) {
        fprintf(stderr, "%s\n", err);
        return 1;
    }

    printf("mapped %s: base=%p image=%lu bytes\n", argv[1], (void *)base,
           (unsigned long)image_len);
    fflush(stdout);

    entry(argblob, (uint32_t)blob_len);

    printf("go returned\n");
    free(argblob);
    free(f);
    VirtualFree(base, 0, MEM_RELEASE);
    return 0;
}
