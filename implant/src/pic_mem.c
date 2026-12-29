/*
 * pic_mem.c - CRT-free shims (see pic_mem.h). Straightforward reference
 * implementations; nothing here is hot enough to matter.
 */

#include "pic_mem.h"

#include <math.h> /* HUGE_VAL / NAN for pic_strtod's inf/nan acceptance */

void *pic_memcpy(void *dst, const void *src, size_t n)
{
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    for (size_t i = 0; i < n; i++) {
        d[i] = s[i];
    }
    return dst;
}

void *pic_memmove(void *dst, const void *src, size_t n)
{
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    if (d == s || n == 0) {
        return dst;
    }
    if (d < s) {
        for (size_t i = 0; i < n; i++) {
            d[i] = s[i];
        }
    } else {
        size_t i = n;
        while (i--) {
            d[i] = s[i];
        }
    }
    return dst;
}

void *pic_memset(void *dst, int c, size_t n)
{
    unsigned char *d = (unsigned char *)dst;
    for (size_t i = 0; i < n; i++) {
        d[i] = (unsigned char)c;
    }
    return dst;
}

int pic_memcmp(const void *a, const void *b, size_t n)
{
    const unsigned char *x = (const unsigned char *)a;
    const unsigned char *y = (const unsigned char *)b;
    for (size_t i = 0; i < n; i++) {
        if (x[i] != y[i]) {
            return (int)x[i] - (int)y[i];
        }
    }
    return 0;
}

void *pic_memchr(const void *s, int c, size_t n)
{
    const unsigned char *p = (const unsigned char *)s;
    unsigned char cc = (unsigned char)c;
    for (size_t i = 0; i < n; i++) {
        if (p[i] == cc) {
            return (void *)(p + i);
        }
    }
    return NULL;
}

size_t pic_strlen(const char *s)
{
    size_t n = 0;
    while (s[n]) {
        n++;
    }
    return n;
}

int pic_strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) {
        a++, b++;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

int pic_strncmp(const char *a, const char *b, size_t n)
{
    while (n && *a && *a == *b) {
        a++, b++, n--;
    }
    if (!n) {
        return 0;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

char *pic_strcpy(char *dst, const char *src)
{
    char *d = dst;
    while ((*d++ = *src++)) {
        /* copy through the NUL */
    }
    return dst;
}

char *pic_strncpy(char *dst, const char *src, size_t n)
{
    size_t i = 0;
    while (i < n && src[i]) {
        dst[i] = src[i];
        i++;
    }
    while (i < n) {
        dst[i++] = '\0';
    }
    return dst;
}

char *pic_strchr(const char *s, int c)
{
    char cc = (char)c;
    for (; *s; s++) {
        if (*s == cc) {
            return (char *)s;
        }
    }
    return cc == '\0' ? (char *)s : NULL;
}

char *pic_strrchr(const char *s, int c)
{
    char cc = (char)c;
    const char *last = NULL;
    for (; *s; s++) {
        if (*s == cc) {
            last = s;
        }
    }
    if (cc == '\0') {
        return (char *)s;
    }
    return (char *)last;
}

/* Insertion sort: stable, no scratch, fine for directory listings. */
void pic_qsort(void *base, size_t n, size_t size,
               int (*cmp)(const void *, const void *))
{
    char *arr = (char *)base;
    static char scratch[64];
    if (size > sizeof(scratch)) {
        return; /* oversized elements: never happens in the implant */
    }
    for (size_t i = 1; i < n; i++) {
        pic_memcpy(scratch, arr + i * size, size);
        size_t j = i;
        while (j > 0 && cmp(arr + (j - 1) * size, scratch) > 0) {
            pic_memcpy(arr + j * size, arr + (j - 1) * size, size);
            j--;
        }
        pic_memcpy(arr + j * size, scratch, size);
    }
}

static unsigned g_rand_state = 0x12345678u;

int pic_rand(void)
{
    /* xorshift32 — determinism only matters for jitter, not secrecy. */
    g_rand_state ^= g_rand_state << 13;
    g_rand_state ^= g_rand_state >> 17;
    g_rand_state ^= g_rand_state << 5;
    return (int)(g_rand_state & 0x7FFF);
}

void pic_srand(unsigned seed)
{
    g_rand_state = seed ? seed : 1;
}

int pic_atoi(const char *s)
{
    int sign = 1, n = 0;
    while (*s == ' ' || *s == '\t') {
        s++;
    }
    if (*s == '-') {
        sign = -1;
        s++;
    } else if (*s == '+') {
        s++;
    }
    while (*s >= '0' && *s <= '9') {
        n = n * 10 + (*s++ - '0');
    }
    return sign * n;
}

long long pic_atoll(const char *s)
{
    int sign = 1;
    long long n = 0;
    while (*s == ' ' || *s == '\t') {
        s++;
    }
    if (*s == '-') {
        sign = -1;
        s++;
    } else if (*s == '+') {
        s++;
    }
    while (*s >= '0' && *s <= '9') {
        n = n * 10 + (*s++ - '0');
    }
    return sign * n;
}

/* ------------------------------------------------------------------ */
/* plain-name surface: the implant sources call the ordinary C names; */
/* NEITHER build links a C runtime (-nostdlib), so these definitions  */
/* ARE the implementation in both builds.                             */
/* ------------------------------------------------------------------ */

#include <stdio.h>
#include <string.h>

void *memcpy(void *d, const void *s, size_t n) { return pic_memcpy(d, s, n); }
void *memmove(void *d, const void *s, size_t n) { return pic_memmove(d, s, n); }
void *memset(void *d, int c, size_t n) { return pic_memset(d, c, n); }
int memcmp(const void *a, const void *b, size_t n) { return pic_memcmp(a, b, n); }
void *memchr(const void *s, int c, size_t n) { return pic_memchr(s, c, n); }
size_t strlen(const char *s) { return pic_strlen(s); }
int strcmp(const char *a, const char *b) { return pic_strcmp(a, b); }
int strncmp(const char *a, const char *b, size_t n) { return pic_strncmp(a, b, n); }
char *strcpy(char *d, const char *s) { return pic_strcpy(d, s); }
char *strncpy(char *d, const char *s, size_t n) { return pic_strncpy(d, s, n); }
char *strchr(const char *s, int c) { return pic_strchr(s, c); }
char *strrchr(const char *s, int c) { return pic_strrchr(s, c); }
void qsort(void *b, size_t n, size_t size, int (*cmp)(const void *, const void *))
{
    pic_qsort(b, n, size, cmp);
}
int rand(void) { return pic_rand(); }
void srand(unsigned seed) { pic_srand(seed); }
int atoi(const char *s) { return pic_atoi(s); }
long long atoll(const char *s) { return pic_atoll(s); }

int pic_tolower(int c)
{
    if (c >= 'A' && c <= 'Z') {
        return c + 32;
    }
    /* glibc's locale table maps -128..-2 to their unsigned-char values
     * (-1 is the lone exception); match it so the harness byte-compares. */
    if (c >= -128 && c <= -2) {
        return c + 256;
    }
    return c;
}

/* mingw's <ctype.h> declares tolower with _CRTIMP (dllimport), so calls
 * compile to the import spelling even in plain C. Neither Windows build
 * links an import library (-nostdlib), so define it here; the native test
 * rig (no HALITE_NO_CRT) keeps libc's. The object-level spelling is
 * arch-specific: x86-64 wants __imp_tolower; on i386 the dllimport
 * machinery calls __imp__tolower directly (and i386 prepends an
 * underscore to every C symbol, so a plain __imp_tolower definition
 * would land at ___imp_tolower and not match). */
#ifdef HALITE_NO_CRT
int tolower(int c) { return pic_tolower(c); }
/* The __imp_ spellings are IAT SLOTS, not call targets: dllimport code
 * loads the pointer from them ("mov __imp_tolower(%rip),%rdi; call *%rdi"),
 * so they must hold the function's ADDRESS. Defining them as functions
 * makes such a call site read the first bytes of machine code as a
 * pointer - a latent AV on any path that reaches tolower's dllimport. */
#if defined(__i386__)
int (*_imp__tolower)(int) = pic_tolower;
#else
int (*__imp_tolower)(int) = pic_tolower;
#endif
#endif

int pic_sscanf_v(const char *s, const char *fmt, va_list ap);

/* strtod: decimal string parsing for numeric command parsing.
 * Covers decimal numbers with optional exponent; inf/nan; no hex floats
 * (nothing in the implant produces them). */
double pic_strtod(const char *s, char **endp)
{
    while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') {
        s++;
    }
    const char *start = s;
    double sign = 1.0;
    if (*s == '-') {
        sign = -1.0;
        s++;
    } else if (*s == '+') {
        s++;
    }

    /* inf/nan (glibc also accepts hexadecimal; not needed here). */
    if ((s[0] == 'i' || s[0] == 'I') && s[1] == 'n' && s[2] == 'f') {
        s += 3;
        *endp = (char *)s;
        return sign * (sign < 0 ? -HUGE_VAL : HUGE_VAL);
    }
    if ((s[0] == 'n' || s[0] == 'N') && (s[1] == 'a' || s[1] == 'A') &&
        s[2] == 'n') {
        s += 3;
        *endp = (char *)s;
        return sign * (double)NAN; /* sign bit is irrelevant for nan */
    }

    /* Mantissa with at most 19 digits (uint64 accumulation; overflow is
     * clamped, so a 30-digit mantissa still parses to the right value). */
    double mant = 0.0;
    int digits = 0;
    int seen_dot = 0;
    while ((*s >= '0' && *s <= '9') || (*s == '.' && !seen_dot)) {
        if (*s == '.') {
            seen_dot = 1;
            s++;
            continue;
        }
        if (digits < 19) {
            mant = mant * 10.0 + (double)(*s - '0');
            digits++;
        }
        s++;
    }
    if (!digits) {
        *endp = (char *)start;
        return 0.0; /* no conversion */
    }

    /* Exact powers of ten up to 1e22 (glibc's table boundary); beyond
     * that the double rounding of chained multiplication is at worst 1 ulp
     * and the input itself usually carries less precision. */
    static const double p10[] = {
        1e0,  1e1,  1e2,  1e3,  1e4,  1e5,  1e6,  1e7,  1e8,  1e9,
        1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16, 1e17, 1e18, 1e19,
        1e20, 1e21, 1e22,
    };
    int exponent = 0;
    if (*s == 'e' || *s == 'E') {
        const char *es = s + 1;
        int esign = 1;
        if (*es == '-') {
            esign = -1;
            es++;
        } else if (*es == '+') {
            es++;
        }
        if (*es >= '0' && *es <= '9') {
            int ev = 0;
            while (*es >= '0' && *es <= '9') {
                if (ev < 99999999) {
                    ev = ev * 10 + (*es - '0');
                }
                es++;
            }
            exponent = esign * ev;
            s = es;
        }
    }
    /* Apply the scale: divide by an exact power, then by repeated powers
     * (or multiply) — keeps the common exponents single-op exact. */
    if (exponent > 0) {
        while (exponent > 0) {
            int chunk = exponent > 22 ? 22 : exponent;
            mant *= p10[chunk];
            exponent -= chunk;
        }
    } else if (exponent < 0) {
        while (exponent < 0) {
            int chunk = -exponent > 22 ? 22 : -exponent;
            mant /= p10[chunk];
            exponent += chunk;
        }
    }

    *endp = (char *)s;
    return sign * mant;
}

double strtod(const char *s, char **endp) { return pic_strtod(s, endp); }

/* Minimal sscanf: the conversion set the implant parses with —
 * %d/%i/%u/%x, %lg/%g/%f/%e (routed to pic_strtod), %s, and width
 * bounds; l/L modifiers accepted and ignored. Literal characters in the
 * format must match exactly; whitespace in the format skips whitespace
 * in the input; other format characters are skipped without input
 * consumption. Integer overflow saturates like glibc (LLONG_MAX /
 * ULLONG_MAX); a failing first conversion returns EOF, like glibc. */
int pic_sscanf_v(const char *s, const char *fmt, va_list ap)
{
    int nconv = 0;

    while (*fmt) {
        if (*fmt == '%' && fmt[1] == '%') {
            fmt++;
        } else if (*fmt == '%') {
            fmt++;
            /* skip modifiers (l, h, L, ll, z, j) */
            while (*fmt == 'l' || *fmt == 'h' || *fmt == 'L' || *fmt == 'z' ||
                   *fmt == 'j' || *fmt == 't') {
                fmt++;
            }
            int width = 0;
            while (*fmt >= '0' && *fmt <= '9') {
                width = width * 10 + (*fmt++ - '0');
            }
            char spec = *fmt ? *fmt++ : 0;
            if (spec == 'd' || spec == 'i' || spec == 'u' || spec == 'x' ||
                spec == 'X') {
                while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') {
                    s++;
                }
                const char *ns = s;
                int neg = 0;
                if (*ns == '-' || *ns == '+') {
                    neg = (*ns == '-');
                    ns++;
                }
                int hex = (spec == 'x' || spec == 'X');
                if (hex && ns[0] == '0' && (ns[1] == 'x' || ns[1] == 'X') &&
                    ((ns[2] >= '0' && ns[2] <= '9') ||
                     (ns[2] >= 'a' && ns[2] <= 'f') ||
                     (ns[2] >= 'A' && ns[2] <= 'F'))) {
                    ns += 2;
                }
                unsigned long long acc = 0;
                int sat = 0, any = 0;
                unsigned long long maxv =
                    (spec == 'd' || spec == 'i') ? 9223372036854775807ull
                                                 : ~0ull;
                for (;; ns++) {
                    int d;
                    if (*ns >= '0' && *ns <= '9') {
                        d = *ns - '0';
                    } else if (hex && *ns >= 'a' && *ns <= 'f') {
                        d = *ns - 'a' + 10;
                    } else if (hex && *ns >= 'A' && *ns <= 'F') {
                        d = *ns - 'A' + 10;
                    } else {
                        break;
                    }
                    any = 1;
                    if (!sat) {
                        if (acc > (maxv - (unsigned)d) / (hex ? 16u : 10u)) {
                            sat = 1;
                            acc = maxv;
                        } else {
                            acc = acc * (hex ? 16u : 10u) + (unsigned)d;
                        }
                    }
                }
                if (!any) {
                    if (!nconv) {
                        return -1; /* EOF: first conversion failed */
                    }
                    break;
                }
                s = ns;
                if (spec == 'd' || spec == 'i') {
                    long long v = neg ? -(long long)acc : (long long)acc;
                    *va_arg(ap, int *) = (int)v;
                } else {
                    *va_arg(ap, unsigned *) = (unsigned)acc;
                }
                nconv++;
            } else if (spec == 'f' || spec == 'g' || spec == 'e' ||
                       spec == 'G' || spec == 'E' || spec == 'a' ||
                       spec == 'A') {
                char *end = NULL;
                double v = pic_strtod(s, &end);
                if (end == s) {
                    if (!nconv) {
                        return -1; /* EOF: first conversion failed */
                    }
                    break;
                }
                s = end;
                *va_arg(ap, double *) = v;
                nconv++;
            } else if (spec == 's') {
                char *dst = va_arg(ap, char *);
                int w = width ? width : 255; /* default bound: caller buffer */
                int i = 0;
                while ((*s == ' ' || *s == '\t' || *s == '\n') && *s) {
                    s++;
                }
                while (i < w - 1 && *s && *s != ' ' && *s != '\t' &&
                       *s != '\n') {
                    dst[i++] = *s++;
                }
                dst[i] = '\0';
                if (!i) {
                    if (!nconv) {
                        return -1;
                    }
                    break;
                }
                nconv++;
            }
            continue;
        } else if (*fmt == ' ' || *fmt == '\t' || *fmt == '\n') {
            while (*fmt == ' ' || *fmt == '\t' || *fmt == '\n') {
                fmt++;
            }
            while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') {
                s++;
            }
            continue;
        }
        /* Any other literal format char: must match the input char. */
        if (*fmt == *s) {
            fmt++;
            s++;
        } else if (*fmt) {
            break; /* mismatch: stop */
        }
    }

    return nconv;
}

int pic_sscanf(const char *s, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int rc = pic_sscanf_v(s, fmt, ap);
    va_end(ap);
    return rc;
}

int sscanf(const char *s, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int rc = pic_sscanf_v(s, fmt, ap);
    va_end(ap);
    return rc;
}

#include "pic_fmt.h"

int sprintf(char *dst, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int rc = pic_vsnprintf(dst, (size_t)-1, fmt, ap);
    va_end(ap);
    return rc;
}
int snprintf(char *dst, size_t n, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int rc = pic_vsnprintf(dst, n, fmt, ap);
    va_end(ap);
    return rc;
}

/* mingw emits a call to __chkstk / __chkstk_ms for stack frames over one
 * page when building -nostdlib; every implant allocation is committed up
 * front, so a no-op probe is safe (and the stack the blob runs on belongs
 * to the loader/injector, which commits it). The C-level spelling differs
 * per arch: x86-64 calls ___chkstk_ms directly, while i386 calls the
 * two-underscore __chkstk_ms, which its leading-underscore mangling turns
 * into the same object name. */
void __chkstk(unsigned long n)
{
    (void)n;
}
#if defined(__i386__)
void __chkstk_ms(void)
#else
void ___chkstk_ms(void)
#endif
{
}