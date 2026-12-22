#ifndef IMPLANT_PIC_ALLOC_H
#define IMPLANT_PIC_ALLOC_H

/*
 * CRT-free allocator (PIC substrate). Every allocation in the implant goes
 * through these, so the same sources run against the mingw runtime (exe) or
 * a VirtualAlloc-backed heap with zero CRT (PIC blob). The heap is a list
 * of VirtualAlloc'd chunks; blocks are first-fit with forward coalescing,
 * spinlocked (the pipe-reader threads in tasks.c can outlive a timed-out
 * join and still append to a strbuf).
 */

#include <stddef.h>

void *xmalloc(size_t n);
void *xcalloc(size_t n, size_t sz);
void *xrealloc(void *p, size_t n);
void  xfree(void *p);
char *xstrdup(const char *s);

/* Reserves the first chunk. Idempotent; called once at startup (the API
 * table's VirtualAlloc/VirtualFree are used, so call after api_init). */
void  pic_alloc_init(void);

#endif /* IMPLANT_PIC_ALLOC_H */