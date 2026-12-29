#ifndef IMPLANT_UTIL_H
#define IMPLANT_UTIL_H

#include "implant.h"

/*
 * Debug builds (HALITE_DEBUG, baked in by the payload builder's "debug"
 * option): debug_log writes a timestamped detail line to the console and
 * mirrors it to OutputDebugStringA, so Sysinternals DebugView shows every
 * line even without a terminal. The Windows builds link no CRT, so console
 * output goes through msvcrt's printf (resolved at runtime via
 * LoadLibraryA/GetProcAddress), with OutputDebugStringA as fallback; the
 * native test rig uses plain stderr. Release builds compile every call
 * away.
 */
#ifdef HALITE_DEBUG
void debug_log(const char *fmt, ...);
#else
#define debug_log(...) ((void)0)
#endif

/* Writes a NUL-terminated line to the console (same routing as
 * debug_log). Used for the exe's fatal/usage messages, which must print
 * in release builds too. */
void console_print(const char *msg);

/* base64: src may be NULL-terminated text; dst needs 4/3*len + 5 bytes. */
size_t b64_encode(const unsigned char *src, size_t len, char *dst);
/* Returns malloc'd NUL-terminated decoded bytes (empty string -> NULL? no:
 * empty input yields empty output, caller checks len via out_len). */
unsigned char *b64_decode(const char *src, size_t *out_len);

/* Converts a console OEM string to UTF-8 (malloc'd), for cmd.exe/powershell. */
char *oem_to_utf8(const char *oem);

/* Translates a captured stream in place from the console OEM codepage to
 * UTF-8 (redirected cmd/powershell/.NET Console output); no-op on empty
 * buffers, keeps the original bytes when the conversion fails. */
void oem_decode_strbuf(strbuf *sb);

/* Percent/hex helpers for agent ids/keys (input is lowercase hex text). */
int hex_to_bytes(const char *hex, unsigned char *out, size_t out_cap, size_t *out_len);

/* Reads whole file; returns malloc'd buffer, sets *len. NULL on failure. */
char *read_whole_file(const char *path, size_t *len);
/* Writes len bytes to path. 0 on success, -1 on failure (a partial
 * write removes the truncated remnant), -2 when the file exists and
 * overwrite was not requested. */
int write_whole_file(const char *path, const void *data, size_t len, int overwrite);

/* Appends a formatted error line to a strbuf (heap-safe vs _snprintf). */
int sb_printf_safe(strbuf *sb, const char *fmt, ...);

#endif /* IMPLANT_UTIL_H */