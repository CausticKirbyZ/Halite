#include "util.h"
#include "pic_api.h"
#include "pic_alloc.h"
#include "pic_fmt.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

/*
 * Console output. Neither Windows build links a C runtime, so the exe's
 * fatal/usage messages and every debug line (-DHALITE_DEBUG, baked in by
 * the payload builder's "debug" option) go through msvcrt's printf,
 * resolved lazily with LoadLibraryA/GetProcAddress; OutputDebugStringA
 * is the fallback when msvcrt is unavailable. Debug builds additionally
 * mirror every debug_log line to OutputDebugStringA, so Sysinternals
 * DebugView shows them even with no console to read (a manually mapped
 * PIC blob). The native test rig (no HALITE_NO_CRT, POSIX libc) keeps
 * plain stderr output.
 */
#ifdef HALITE_NO_CRT

typedef int (*pfn_console_printf)(const char *, ...);

static pfn_console_printf g_console_printf;
static int g_console_dead;

static pfn_console_printf console_printf_get(void)
{
    if (g_console_printf || g_console_dead) {
        return g_console_printf;
    }
    /* Names come from api_names.def as XOR-encoded chunks decoded onto the
     * stack, so neither build carries plaintext "msvcrt.dll"/"printf". */
    char mod[PIC_XSTR_MAX_LEN + 1];
    char fn[PIC_XSTR_MAX_LEN + 1];
    PIC_XSTR(mod, msvcrt_dll);
    PIC_XSTR(fn, printf);
    HMODULE msvcrt = api.LoadLibraryA ? api.LoadLibraryA(mod) : NULL;
    FARPROC f = NULL;
    if (msvcrt && api.GetProcAddress) {
        f = api.GetProcAddress(msvcrt, fn);
    }
#ifndef HALITE_PIC
    /* The exe build also carries the plain kernel32 imports, so output
     * still works before api_init() has run (or after a partial one). */
    if (!msvcrt) {
        msvcrt = LoadLibraryA(mod);
    }
    if (msvcrt && !f) {
        f = GetProcAddress(msvcrt, fn);
    }
#endif
    if (f) {
        g_console_printf = (pfn_console_printf)(void *)f;
    } else {
        g_console_dead = 1;
    }
    return g_console_printf;
}

void console_print(const char *msg)
{
    pfn_console_printf p = console_printf_get();
    if (p) {
        p("%s", msg);
        return;
    }
    if (api.OutputDebugStringA) {
        api.OutputDebugStringA(msg);
        return;
    }
#ifndef HALITE_PIC
    OutputDebugStringA(msg);
#endif
}

#else /* native test rig: POSIX libc */

void console_print(const char *msg)
{
    fprintf(stderr, "%s", msg);
}

#endif /* HALITE_NO_CRT */

#ifdef HALITE_DEBUG

#ifdef HALITE_NO_CRT
/* DebugView mirror (Sysinternals DebugView). PIC builds go through the
 * api-table slot, resolved from kernel32 during api_init - lines logged
 * before that simply skip the mirror; the exe build has the plain
 * kernel32 import, always present. */
static void debug_ods(const char *msg)
{
#ifdef HALITE_PIC
    if (api.OutputDebugStringA) {
        api.OutputDebugStringA(msg);
    }
#else
    OutputDebugStringA(msg);
#endif
}
#endif /* HALITE_NO_CRT */

/* Detail line for debug builds: millisecond tick + the formatted message.
 * The tick makes beacon-loop ordering/timing obvious. */
void debug_log(const char *fmt, ...)
{
    char line[1088];
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    pic_vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    unsigned long tick =
        api.GetTickCount64 ? (unsigned long)api.GetTickCount64() : 0;
    pic_snprintf(line, sizeof(line), "geode [%lums]: %s\n", tick, buf);
    console_print(line);
#ifdef HALITE_NO_CRT
    /* Mirror to DebugView as well, so debug builds are watchable without
     * a terminal. Skipped when console_print already fell back to
     * OutputDebugStringA (printf sink dead): one line, one sink. */
    if (console_printf_get()) {
        debug_ods(line);
    }
#endif
}
#endif /* HALITE_DEBUG */

void sb_init(strbuf *sb)
{
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

void sb_free(strbuf *sb)
{
    xfree(sb->data);
    sb_init(sb);
}

int sb_append(strbuf *sb, const void *data, size_t n)
{
    if (n == 0) {
        return 0;
    }
    if (sb->len + n + 1 > sb->cap) {
        size_t cap = sb->cap ? sb->cap : 256;
        while (cap < sb->len + n + 1) {
            cap *= 2;
        }
        char *fresh = xrealloc(sb->data, cap);
        if (!fresh) {
            return -1;
        }
        sb->data = fresh;
        sb->cap = cap;
    }
    memcpy(sb->data + sb->len, data, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
    return 0;
}

/*
 * Format into a stack buffer first (pic_vsnprintf counts correctly even
 * when it truncates), retry with a heap buffer when the output overflowed.
 */
static int sb_vappendf(strbuf *sb, const char *fmt, va_list ap)
{
    char    stack[1024];
    va_list ap2;
    va_copy(ap2, ap);
    int n = pic_vsnprintf(stack, sizeof(stack), fmt, ap);
    va_end(ap2);

    if (n < 0) {
        return -1;
    }
    if ((size_t)n < sizeof(stack)) {
        return sb_append(sb, stack, (size_t)n);
    }

    char *heap = xmalloc((size_t)n + 1);
    if (!heap) {
        return -1;
    }
    va_copy(ap2, ap);
    pic_vsnprintf(heap, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
    int rc = sb_append(sb, heap, (size_t)n);
    xfree(heap);
    return rc;
}

int sb_appendf(strbuf *sb, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int rc = sb_vappendf(sb, fmt, ap);
    va_end(ap);
    return rc;
}

int sb_printf_safe(strbuf *sb, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int rc = sb_vappendf(sb, fmt, ap);
    va_end(ap);
    return rc;
}

static const char B64_TABLE[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

size_t b64_encode(const unsigned char *src, size_t len, char *dst)
{
    size_t i = 0, o = 0;
    while (i + 3 <= len) {
        dst[o++] = B64_TABLE[(src[i] >> 2) & 0x3F];
        dst[o++] = B64_TABLE[((src[i] & 0x03) << 4) | ((src[i + 1] >> 4) & 0x0F)];
        dst[o++] = B64_TABLE[((src[i + 1] & 0x0F) << 2) | ((src[i + 2] >> 6) & 0x03)];
        dst[o++] = B64_TABLE[src[i + 2] & 0x3F];
        i += 3;
    }
    size_t rem = len - i;
    if (rem == 1) {
        dst[o++] = B64_TABLE[(src[i] >> 2) & 0x3F];
        dst[o++] = B64_TABLE[((src[i] & 0x03) << 4)];
        dst[o++] = '=';
        dst[o++] = '=';
    } else if (rem == 2) {
        dst[o++] = B64_TABLE[(src[i] >> 2) & 0x3F];
        dst[o++] = B64_TABLE[((src[i] & 0x03) << 4) | ((src[i + 1] >> 4) & 0x0F)];
        dst[o++] = B64_TABLE[((src[i + 1] & 0x0F) << 2)];
        dst[o++] = '=';
    }
    dst[o] = '\0';
    return o;
}

static int b64_value(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

unsigned char *b64_decode(const char *src, size_t *out_len)
{
    size_t len = strlen(src);
    if (len % 4 != 0) {
        return NULL;
    }
    size_t pad = 0;
    if (len >= 2 && src[len - 1] == '=') pad++;
    if (len >= 1 && src[len - 2] == '=') pad++;

    size_t cap = (len / 4) * 3;
    if (cap < pad) {
        return NULL;
    }
    unsigned char *out = xmalloc(cap ? cap : 1);
    if (!out) {
        return NULL;
    }

    size_t o = 0;
    for (size_t i = 0; i < len; i += 4) {
        int a = b64_value(src[i]);
        int b = b64_value(src[i + 1]);
        int c = src[i + 2] == '=' ? 0 : b64_value(src[i + 2]);
        int d = src[i + 3] == '=' ? 0 : b64_value(src[i + 3]);
        if (a < 0 || b < 0 || c < 0 || d < 0) {
            xfree(out);
            return NULL;
        }
        out[o++] = (unsigned char)((a << 2) | (b >> 4));
        if (src[i + 2] != '=') {
            out[o++] = (unsigned char)(((b & 0x0F) << 4) | (c >> 2));
        }
        if (src[i + 3] != '=') {
            out[o++] = (unsigned char)(((c & 0x03) << 6) | d);
        }
    }
    *out_len = o;
    return out;
}

char *oem_to_utf8(const char *oem)
{
    if (!oem || !*oem) {
        char *empty = xmalloc(1);
        if (empty) {
            empty[0] = '\0';
        }
        return empty;
    }
    int wlen = api.MultiByteToWideChar(CP_OEMCP, 0, oem, -1, NULL, 0);
    if (wlen <= 0) {
        return xstrdup(oem); /* fall through: return a copy as-is */
    }
    wchar_t *wide = xmalloc((size_t)wlen * sizeof(wchar_t));
    if (!wide) {
        return NULL;
    }
    if (api.MultiByteToWideChar(CP_OEMCP, 0, oem, -1, wide, wlen) <= 0) {
        xfree(wide);
        return xstrdup(oem);
    }
    int ulen = api.WideCharToMultiByte(CP_UTF8, 0, wide, -1, NULL, 0, NULL, NULL);
    if (ulen <= 0) {
        xfree(wide);
        return xstrdup(oem);
    }
    char *utf8 = xmalloc((size_t)ulen);
    if (!utf8) {
        xfree(wide);
        return NULL;
    }
    if (api.WideCharToMultiByte(CP_UTF8, 0, wide, -1, utf8, ulen, NULL, NULL) <= 0) {
        xfree(wide);
        xfree(utf8);
        return NULL;
    }
    xfree(wide);
    return utf8;
}

void oem_decode_strbuf(strbuf *sb)
{
    if (!sb || sb->len == 0 || !sb->data) {
        return;
    }
    char *decoded = oem_to_utf8(sb->data);
    if (decoded) {
        xfree(sb->data);
        sb->data = decoded;
        sb->len = strlen(decoded);
        sb->cap = sb->len + 1;
    }
}

int hex_to_bytes(const char *hex, unsigned char *out, size_t out_cap, size_t *out_len)
{
    size_t len = strlen(hex);
    if (len % 2 != 0 || len / 2 > out_cap) {
        return -1;
    }
    for (size_t i = 0; i < len; i += 2) {
        int hi, lo;
        char c = hex[i], d = hex[i + 1];
        if (c >= '0' && c <= '9') hi = c - '0';
        else if (c >= 'a' && c <= 'f') hi = c - 'a' + 10;
        else return -1;
        if (d >= '0' && d <= '9') lo = d - '0';
        else if (d >= 'a' && d <= 'f') lo = d - 'a' + 10;
        else return -1;
        out[i / 2] = (unsigned char)((hi << 4) | lo);
    }
    *out_len = len / 2;
    return 0;
}

char *read_whole_file(const char *path, size_t *len)
{
    /* Win32 file I/O (no CRT): one open, size via GetFileSizeEx, one read. */
    HANDLE h = api.CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return NULL;
    }
    LARGE_INTEGER size;
    if (!api.GetFileSizeEx(h, &size) || size.QuadPart < 0) {
        api.CloseHandle(h);
        return NULL;
    }
    /* x86: size_t is 32 bits - a size above SIZE_MAX used to wrap to a
     * small allocation and silently truncate the read. */
    if ((uint64_t)(size_t)size.QuadPart != (uint64_t)size.QuadPart) {
        api.CloseHandle(h);
        return NULL;
    }
    size_t total = (size_t)size.QuadPart;
    char *buf = xmalloc(total + 1);
    if (!buf) {
        api.CloseHandle(h);
        return NULL;
    }
    size_t got = 0;
    while (got < total) {
        DWORD n = 0;
        if (!api.ReadFile(h, buf + got, (DWORD)(total - got), &n, NULL) || !n) {
            break;
        }
        got += n;
    }
    api.CloseHandle(h);
    buf[got] = '\0';
    if (len) {
        *len = got;
    }
    return buf;
}

int write_whole_file(const char *path, const void *data, size_t len, int overwrite)
{
    if (!overwrite &&
        api.GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES) {
        return -2; /* exists, caller maps to exit_code 1 */
    }
    /* CREATE_ALWAYS fails on a read-only existing file: clear the
     * attribute first and put it back if the open does not land. */
    DWORD attrs = api.GetFileAttributesA(path);
    int cleared_ro = 0;
    if (attrs != INVALID_FILE_ATTRIBUTES &&
        (attrs & FILE_ATTRIBUTE_READONLY)) {
        if (api.SetFileAttributesA(path, attrs & ~FILE_ATTRIBUTE_READONLY)) {
            cleared_ro = 1;
        }
    }
    HANDLE h = api.CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        if (cleared_ro) {
            api.SetFileAttributesA(path, attrs); /* roll back */
        }
        return -1;
    }
    size_t wrote = 0;
    while (wrote < len) {
        DWORD n = 0;
        if (!api.WriteFile(h, (const char *)data + wrote,
                           (DWORD)(len - wrote), &n, NULL) ||
            !n) {
            break;
        }
        wrote += n;
    }
    api.CloseHandle(h);
    if (wrote != len) {
        /* Partial write: drop the truncated remnant (best effort) so it
         * is not mistaken for the uploaded file. */
        api.DeleteFileA(path);
        return -1;
    }
    return 0;
}