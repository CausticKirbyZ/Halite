#ifndef IMPLANT_PIC_FMT_H
#define IMPLANT_PIC_FMT_H

/*
 * Minimal printf family for the CRT-free build (PIC substrate). Covers the
 * exact conversion set the implant uses: %s (with
 * .precision), %d/%i, %u, %x/%X/%p, %c, %%, the float set %f/%e/%g (with
 * uppercase variants), flags - 0 + space #, width via digits or '*',
 * length modifiers l/ll/z (unsigned/signed 64-bit and size_t). Float
 * precision is capped at 64 fraction digits. Returns the number of chars
 * that WOULD be written (vsnprintf semantics); dst may be NULL with n == 0.
 */

#include <stdarg.h>
#include <stddef.h>

int pic_vsnprintf(char *dst, size_t n, const char *fmt, va_list ap);
int pic_snprintf(char *dst, size_t n, const char *fmt, ...);
int pic_vsnprintf_msvcrt(char *dst, size_t n, const char *fmt, va_list ap);
int pic_snprintf_msvcrt(char *dst, size_t n, const char *fmt, ...);

#endif /* IMPLANT_PIC_FMT_H */