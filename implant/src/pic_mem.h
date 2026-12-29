#ifndef IMPLANT_PIC_MEM_H
#define IMPLANT_PIC_MEM_H

/*
 * CRT-free memory/string/stdlib shims (PIC substrate). The exe build links
 * the mingw runtime, which also defines these names; the definitions here
 * win at link time (object definitions take precedence over import-library
 * members), so both builds run identical code. Names the implant does not
 * use are omitted — the PIC linker is the completeness check.
 */

#include <stddef.h>
#include <stdarg.h>

void *pic_memcpy(void *dst, const void *src, size_t n);
void *pic_memmove(void *dst, const void *src, size_t n);
void *pic_memset(void *dst, int c, size_t n);
int   pic_memcmp(const void *a, const void *b, size_t n);
void *pic_memchr(const void *s, int c, size_t n);
size_t pic_strlen(const char *s);
int   pic_strcmp(const char *a, const char *b);
int   pic_strncmp(const char *a, const char *b, size_t n);
char *pic_strcpy(char *dst, const char *src);
char *pic_strncpy(char *dst, const char *src, size_t n);
char *pic_strchr(const char *s, int c);
char *pic_strrchr(const char *s, int c);

void  pic_qsort(void *base, size_t n, size_t size,
                int (*cmp)(const void *, const void *));
int   pic_rand(void);
void  pic_srand(unsigned seed);
int   pic_atoi(const char *s);
long long pic_atoll(const char *s);

/* Number/string helpers for the CRT surface (see pic_mem.c for details). */
double pic_strtod(const char *s, char **endp);
int    pic_sscanf(const char *s, const char *fmt, ...);
int    pic_sscanf_v(const char *s, const char *fmt, va_list ap);
int    pic_tolower(int c);

#endif /* IMPLANT_PIC_MEM_H */