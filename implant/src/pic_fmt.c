/*
 * pic_fmt.c - minimal printf family (see pic_fmt.h). The _msvcrt variants
 * mimic the mingw quirk the implant already works around: two-pass formatting
 * (stack buffer, retry on heap) — they are thin wrappers kept so existing
 * call sites swap in cleanly.
 */

#include "pic_fmt.h"

#include <stdint.h>
#include <string.h>

typedef struct {
    char  *dst;
    size_t cap;   /* 0 = pure counting */
    size_t len;   /* chars written so far (excl. NUL) */
    int    trunc;
} fmt_out;

static void out_char(fmt_out *o, char c)
{
    if (o->dst && o->len + 1 < o->cap) {
        o->dst[o->len] = c;
    }
    o->len++;
}

static void out_n(fmt_out *o, const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        out_char(o, s[i]);
    }
}

static void out_pad(fmt_out *o, char c, int n)
{
    for (int i = 0; i < n; i++) {
        out_char(o, c);
    }
}

static int out_uint(fmt_out *o, unsigned long long v, unsigned base,
                    int uppercase, int width, int prec, int left, int zeropad,
                    int alt)
{
    char digits[24];
    const char *table = uppercase ? "0123456789ABCDEF" : "0123456789abcdef";
    int  n = 0;
    if (v == 0) {
        digits[n++] = '0';
    }
    while (v) {
        digits[n++] = table[v % base];
        v /= base;
    }
    /* digits[] is reversed. */
    for (int i = 0; i < n / 2; i++) {
        char t = digits[i];
        digits[i] = digits[n - 1 - i];
        digits[n - 1 - i] = t;
    }
    /* Precision pads with zeros for numeric conversions. */
    int zeros = prec > n ? prec - n : 0;
    int body = n + zeros;
    int pad = width - body;
    if (pad < 0) {
        pad = 0;
    }
    if (!left && !(zeropad && prec < 0)) {
        out_pad(o, ' ', pad);
    }
    if (zeropad && prec < 0) {
        out_pad(o, '0', pad);
    }
    out_pad(o, '0', zeros);
    out_n(o, digits, (size_t)n);
    if (left) {
        out_pad(o, ' ', pad);
    }
    (void)alt;
    return body;
}

static int out_int(fmt_out *o, long long v, int width, int prec, int left,
                   int zeropad, int show_sign, int show_space)
{
    char sign = 0;
    unsigned long long uv;
    if (v < 0) {
        sign = '-';
        uv = (unsigned long long)(-(v + 1)) + 1;
    } else {
        sign = show_sign ? '+' : (show_space ? ' ' : 0);
        uv = (unsigned long long)v;
    }
    /* Render digits (prec pads with zeros). */
    char digits[24];
    int  n = 0;
    if (uv == 0) {
        digits[n++] = '0';
    }
    while (uv) {
        digits[n++] = (char)('0' + uv % 10);
        uv /= 10;
    }
    /* digits[] is reversed. */
    for (int i = 0; i < n / 2; i++) {
        char t = digits[i];
        digits[i] = digits[n - 1 - i];
        digits[n - 1 - i] = t;
    }
    int zeros = prec > n ? prec - n : 0;
    int body = (sign ? 1 : 0) + n + zeros;
    int pad = width - body;
    if (pad < 0) {
        pad = 0;
    }
    if (!left && !(zeropad && prec < 0)) {
        out_pad(o, ' ', pad);
    }
    if (sign) {
        out_char(o, sign);
    }
    if (zeropad && prec < 0) {
        out_pad(o, '0', pad);
    }
    out_pad(o, '0', zeros);
    out_n(o, digits, (size_t)n);
    if (left) {
        out_pad(o, ' ', pad);
    }
    return body;
}

/* ------------------------------------------------------------------ */
/* floating point (%f %e %g and uppercase variants)                    */
/*                                                                     */
/* The implant's own code only prints integers, but float              */
/* conversions complete the printf family. Strategy: decompose         */
/* the double into its exact                                           */
/* decimal digit string with small-integer arithmetic (a double is     */
/* m * 2^e, so the exact expansion is m * 5^k or m * 2^e, computed in  */
/* a base-1e9 bignum — no accumulated error), then round half-even per */
/* the conversion rules, byte-matching glibc.                          */
/* ------------------------------------------------------------------ */

/* Base-1e9 bignum sized for the largest exact expansion: m * 5^1074
 * is below 10^767 (86 limbs), m * 2^971 below 2^1024 (35 limbs). */
#define FP_LIMBS  96
#define FP_DIGMAX 780 /* largest exact digit count (767) + carry slack */

typedef struct {
    uint32_t l[FP_LIMBS]; /* little-endian limbs, each < 10^9 */
    int      n;           /* limbs in use; l[n-1] != 0 unless n == 0 */
} fp_big;

typedef struct {
    char dig[FP_DIGMAX]; /* exact decimal digits, most significant first,
                          * no leading zeros ('0' only for zero) */
    int  ndig;
    int  exp10;          /* value = 0.dig x 10^exp10 */
} fp_dec;

static void fp_big_mul_small(fp_big *b, uint32_t m)
{
    uint64_t carry = 0;
    for (int i = 0; i < b->n; i++) {
        uint64_t cur = (uint64_t)b->l[i] * m + carry;
        b->l[i] = (uint32_t)(cur % 1000000000u);
        carry = cur / 1000000000u;
    }
    while (carry && b->n < FP_LIMBS) {
        b->l[b->n++] = (uint32_t)(carry % 1000000000u);
        carry /= 1000000000u;
    }
}

/* Decompose af (> 0, finite) into exact decimal digits + exponent.
 * Digit d[i] sits at decimal position i - exp10 + 1 (1-based after the
 * decimal point); positions past the exact expansion are zero. */
static void fp_decompose(double af, fp_dec *out)
{
    union {
        double   v;
        uint64_t u;
    } x;
    x.v = af;
    int      E = (int)((x.u >> 52) & 0x7FF);
    uint64_t m = x.u & 0xFFFFFFFFFFFFFull;
    int      e2;
    if (E) {
        m |= 1ull << 52; /* implicit leading bit */
        e2 = E - 1075;
    } else {
        e2 = -1074; /* subnormal; af > 0 so m != 0 */
    }

    fp_big   b;
    b.n = 0;
    uint64_t mm = m;
    while (mm) {
        b.l[b.n++] = (uint32_t)(mm % 1000000000u);
        mm /= 1000000000u;
    }

    /* value = b x 10^-k: fold the binary exponent into exact decimal. */
    int k = 0;
    if (e2 >= 0) {
        while (e2 >= 30) {
            fp_big_mul_small(&b, 1u << 30);
            e2 -= 30;
        }
        if (e2 > 0) {
            fp_big_mul_small(&b, 1u << e2);
        }
    } else {
        k = -e2;
        for (int i = 0; i < k; i++) {
            fp_big_mul_small(&b, 5u);
        }
    }

    /* Render limbs as digits, most significant first. */
    int      n = 0;
    uint32_t v = b.l[b.n - 1]; /* b.n >= 1: m != 0 */
    char     t[10];
    int      tn = 0;
    while (v) {
        t[tn++] = (char)('0' + v % 10);
        v /= 10;
    }
    if (tn == 0) {
        t[tn++] = '0';
    }
    for (int i = tn - 1; i >= 0; i--) {
        out->dig[n++] = t[i];
    }
    for (int i = b.n - 2; i >= 0; i--) {
        uint32_t w = b.l[i];
        char     f[9];
        for (int j = 8; j >= 0; j--) {
            f[j] = (char)('0' + w % 10);
            w /= 10;
        }
        for (int j = 0; j < 9; j++) {
            out->dig[n++] = f[j];
        }
    }
    out->ndig  = n;
    out->exp10 = n - k;
}

/* Round the exact digit string to `keep` significant digits, half-to-
 * even (glibc's rule for exactly representable ties). keep <= 0 drops
 * everything; a carry past the first kept digit shifts the string and
 * bumps exp10 (0.999... -> 1.0...). */
static void fp_round(fp_dec *d, int keep)
{
    if (keep >= d->ndig) {
        return; /* already fits exactly */
    }
    int up;
    if (keep < 0) {
        up = 0; /* no digit precedes dig[0]: conceptually '0' */
    } else {
        char r = d->dig[keep];
        if (r > '5') {
            up = 1;
        } else if (r < '5') {
            up = 0;
        } else {
            /* Exact '5': up only if nonzero digits follow, else even. */
            int nz = 0;
            for (int i = keep + 1; i < d->ndig; i++) {
                if (d->dig[i] != '0') {
                    nz = 1;
                    break;
                }
            }
            up = nz || (keep > 0 ? (int)(d->dig[keep - 1] & 1) : 0);
        }
    }
    if (!up) {
        d->ndig = keep > 0 ? keep : 0;
        return;
    }
    /* Add one at the last kept digit; the carry propagates left. */
    int i = keep - 1;
    while (i >= 0 && d->dig[i] == '9') {
        d->dig[i] = '0';
        i--;
    }
    if (i >= 0) {
        d->dig[i]++;
        d->ndig = keep;
    } else {
        for (int j = keep; j >= 1; j--) {
            d->dig[j] = d->dig[j - 1];
        }
        d->dig[0] = '1';
        d->exp10++;
        d->ndig = keep > 0 ? keep : 1;
    }
}

/* Digit at decimal position `pos` (1-based after the decimal point), or
 * '0' when the exact expansion ran out. */
static char fp_digit_at(const fp_dec *d, int pos)
{
    int i = pos + d->exp10 - 1;
    if (i < 0 || i >= d->ndig) {
        return '0';
    }
    return d->dig[i];
}

/* Formats one double; returns the body length (excl. field padding). */
static int out_double(fmt_out *o, double d, char conv, int prec, int width,
                      int left, int zeropad, int show_sign, int show_space,
                      int alt)
{
    union {
        double   v;
        uint64_t u;
    } x;
    x.v = d;
    int neg = (int)(x.u >> 63);
    uint64_t mag = x.u & 0x7FFFFFFFFFFFFFFFull;

    char sign = neg ? '-' : (show_sign ? '+' : (show_space ? ' ' : 0));
    /* Holds the unsigned body. Caps below keep prec/width sane: fraction
     * capped at 64 digits, integer part at 400 digits (glibc would emit
     * more for %.300f of 1e308; the implant never asks). */
    char num[512];
    int  nn = 0;

    if (mag > 0x7FF0000000000000ull) {
        num[nn++] = 'n';
        num[nn++] = 'a';
        num[nn++] = 'n';
    } else if (mag == 0x7FF0000000000000ull) {
        num[nn++] = 'i';
        num[nn++] = 'n';
        num[nn++] = 'f';
    } else {
        x.u &= 0x7FFFFFFFFFFFFFFFull;
        double af = x.v; /* >= 0, finite */
        fp_dec fd;
        if (af == 0.0) {
            fd.dig[0] = '0';
            fd.ndig = 1;
            fd.exp10 = 1;
        } else {
            fp_decompose(af, &fd);
        }

        /* Significant digits to keep after rounding. %g keeps P digits in
         * either style; %e keeps 1 + p; %f keeps everything up to p
         * fractional digits (p + exp10 significant digits). */
        int style_e = (conv == 'e' || conv == 'E');
        int P = 0, p = 0, keep;
        if (conv == 'g' || conv == 'G') {
            P = prec > 0 ? prec : 1;
            if (P > 64) {
                P = 64;
            }
            keep = P;
        } else if (style_e) {
            p = prec > 64 ? 64 : prec;
            keep = p + 1;
        } else {
            p = prec > 64 ? 64 : prec;
            keep = p + fd.exp10;
        }
        fp_round(&fd, keep);
        if (P) {
            /* Style keys off the ROUNDED exponent: a 9.99... -> 10 carry
             * can push X up to P and flip the conversion to scientific. */
            int X = fd.exp10 - 1;
            if (X < -4 || X >= P) {
                style_e = 1;
                p = P - 1;
            } else {
                style_e = 0;
                p = P - 1 - X;
                if (p < 0) {
                    p = 0;
                }
            }
        }

        if (style_e) {
            num[nn++] = fd.dig[0];
            if (p > 0 || alt) {
                num[nn++] = '.';
                for (int i = 1; i <= p; i++) {
                    num[nn++] = (i < fd.ndig) ? fd.dig[i] : '0';
                }
            }
            int X = fd.exp10 - 1;
            char echr = (conv == 'E' || conv == 'G') ? 'E' : 'e';
            num[nn++] = echr;
            num[nn++] = (X < 0) ? '-' : '+';
            int ax = X < 0 ? -X : X;
            char eb[12];
            int  en = 0;
            while (ax) {
                eb[en++] = (char)('0' + ax % 10);
                ax /= 10;
            }
            while (en < 2) {
                eb[en++] = '0'; /* glibc prints at least two exp digits */
            }
            for (int i = en - 1; i >= 0; i--) {
                num[nn++] = eb[i];
            }
        } else {
            /* %f style: integer part, point, p fractional digits. */
            int ipd = fd.exp10 > 0 ? fd.exp10 : 0;
            if (ipd > 400) {
                ipd = 400;
            }
            if (ipd == 0) {
                num[nn++] = '0';
            } else {
                for (int i = 0; i < ipd; i++) {
                    num[nn++] = (i < fd.ndig) ? fd.dig[i] : '0';
                }
            }
            if (p > 0 || alt) {
                num[nn++] = '.';
                for (int pos = 1; pos <= p; pos++) {
                    num[nn++] = fp_digit_at(&fd, pos);
                }
            }
        }

        if ((conv == 'g' || conv == 'G') && !alt) {
            /* %g: strip the fraction's trailing zeros (and the point when
             * the fraction was all zeros); integer-part zeros stay. In
             * scientific style the exponent trails the fraction, so trim
             * only up to it and splice the exponent back behind. */
            int dot = -1, end = nn;
            for (int i = 0; i < nn; i++) {
                if (num[i] == '.') {
                    dot = i;
                } else if (num[i] == 'e' || num[i] == 'E') {
                    end = i;
                    break;
                }
            }
            if (dot >= 0) {
                int t = end;
                while (t > dot + 1 && num[t - 1] == '0') {
                    t--;
                }
                if (t == dot + 1) {
                    t = dot;
                }
                if (end < nn) {
                    /* Move the exponent tail ('e..' and beyond) to t.
                     * t <= end, so a forward copy is safe. */
                    int tail = nn - end;
                    for (int i = 0; i < tail; i++) {
                        num[t + i] = num[end + i];
                    }
                    nn = t + tail;
                } else {
                    nn = t;
                }
            }
        }
    }

    int pad = width - ((sign ? 1 : 0) + nn);
    if (pad < 0) {
        pad = 0;
    }
    if (!left && !zeropad) {
        out_pad(o, ' ', pad);
    }
    if (sign) {
        out_char(o, sign);
    }
    if (!left && zeropad) {
        out_pad(o, '0', pad);
    }
    out_n(o, num, (size_t)nn);
    if (left) {
        out_pad(o, ' ', pad);
    }
    return (sign ? 1 : 0) + nn;
}

int pic_vsnprintf(char *dst, size_t n, const char *fmt, va_list ap)
{
    fmt_out o = {dst, n, 0, 0};

    for (; *fmt; ) {
        if (*fmt != '%') {
            out_char(&o, *fmt);
            fmt++;
            continue;
        }
        fmt++;
        int left = 0, zeropad = 0, show_sign = 0, show_space = 0, alt = 0;
        for (;;) {
            if (*fmt == '-') left = 1;
            else if (*fmt == '0') zeropad = 1;
            else if (*fmt == '+') show_sign = 1;
            else if (*fmt == ' ') show_space = 1;
            else if (*fmt == '#') alt = 1;
            else break;
            fmt++;
        }
        int width = 0;
        if (*fmt == '*') {
            width = va_arg(ap, int);
            fmt++;
            if (width < 0) {
                left = 1;
                width = -width;
            }
        } else {
            while (*fmt >= '0' && *fmt <= '9') {
                width = width * 10 + (*fmt++ - '0');
            }
        }
        int prec = -1;
        if (*fmt == '.') {
            fmt++;
            prec = 0;
            if (*fmt == '*') {
                prec = va_arg(ap, int);
                fmt++;
            } else {
                while (*fmt >= '0' && *fmt <= '9') {
                    prec = prec * 10 + (*fmt++ - '0');
                }
            }
        }
        int len_l = 0, len_ll = 0, len_z = 0;
        for (;;) {
            if (*fmt == 'l') {
                len_l = 1;
                fmt++;
                if (*fmt == 'l') {
                    len_ll = 1;
                    fmt++;
                }
                break;
            }
            if (*fmt == 'z') {
                len_z = 1;
                fmt++;
                break;
            }
            if (*fmt == 'h') {
                fmt++;
                if (*fmt == 'h') {
                    fmt++;
                }
                break;
            }
            break;
        }

        char c = *fmt;
        if (!c) {
            break;
        }
        fmt++;

        switch (c) {
        case 'd':
        case 'i': {
            long long v = len_ll || len_z
                                ? va_arg(ap, long long)
                                : (len_l ? va_arg(ap, long)
                                         : va_arg(ap, int));
            int body = out_int(&o, v, width, prec, left, zeropad, show_sign,
                               show_space);
            (void)body;
            break;
        }
        case 'u': {
            unsigned long long v = len_ll || len_z
                                       ? va_arg(ap, unsigned long long)
                                       : (len_l ? va_arg(ap, unsigned long)
                                                : va_arg(ap, unsigned int));
            out_uint(&o, v, 10, 0, width, prec, left, zeropad, alt);
            break;
        }
        case 'o': {
            unsigned long long v = len_ll || len_z
                                       ? va_arg(ap, unsigned long long)
                                       : (len_l ? va_arg(ap, unsigned long)
                                                : va_arg(ap, unsigned int));
            out_uint(&o, v, 8, 0, width, prec, left, zeropad, alt);
            break;
        }
        case 'x':
        case 'X': {
            unsigned long long v = len_ll || len_z
                                       ? va_arg(ap, unsigned long long)
                                       : (len_l ? va_arg(ap, unsigned long)
                                                : va_arg(ap, unsigned int));
            out_uint(&o, v, 16, c == 'X', width, prec, left, zeropad, alt);
            break;
        }
        case 'p': {
            unsigned long long v = (unsigned long long)(uintptr_t)
                va_arg(ap, void *);
            out_uint(&o, v, 16, 0, width, prec, left, zeropad, alt);
            break;
        }
        case 'c': {
            out_char(&o, (char)va_arg(ap, int));
            break;
        }
        case 's': {
            const char *s = va_arg(ap, const char *);
            if (!s) {
                s = "(null)";
            }
            size_t slen = 0;
            while (s[slen] && (prec < 0 || (int)slen < prec)) {
                slen++;
            }
            int pad = width - (int)slen;
            if (pad < 0) {
                pad = 0;
            }
            if (!left) {
                out_pad(&o, ' ', pad);
            }
            out_n(&o, s, slen);
            if (left) {
                out_pad(&o, ' ', pad);
            }
            break;
        }
        case 'f':
        case 'F':
        case 'e':
        case 'E':
        case 'g':
        case 'G': {
            double v = va_arg(ap, double); /* float promotes in varargs */
            if (prec < 0) {
                prec = 6;
            }
            out_double(&o, v, c, prec, width, left, zeropad, show_sign,
                       show_space, alt);
            break;
        }
        case '%':
            out_char(&o, '%');
            break;
        default:
            /* Unknown conversion: emit it verbatim, like the CRT does. */
            out_char(&o, '%');
            out_char(&o, c);
            break;
        }
    }

    if (o.dst && o.cap) {
        size_t term = o.len + 1 < o.cap ? o.len : o.cap - 1;
        o.dst[term] = '\0';
    }
    return (int)o.len;
}

int pic_snprintf(char *dst, size_t n, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int rc = pic_vsnprintf(dst, n, fmt, ap);
    va_end(ap);
    return rc;
}

/* mingw-compatible _snprintf/vsnprintf names for drop-in swaps. */
int pic_vsnprintf_msvcrt(char *dst, size_t n, const char *fmt, va_list ap)
{
    return pic_vsnprintf(dst, n, fmt, ap);
}

int pic_snprintf_msvcrt(char *dst, size_t n, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int rc = pic_vsnprintf(dst, n, fmt, ap);
    va_end(ap);
    return rc;
}