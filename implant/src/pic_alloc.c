/*
 * pic_alloc.c - VirtualAlloc-backed heap (see pic_alloc.h).
 *
 * Block layout inside a chunk (blocks are appended at the bump edge of the
 * newest chunk; free blocks anywhere are reused first-fit):
 *
 *   [blk_hdr][payload ...][blk_hdr][payload ...] ...
 *
 * blk_hdr.size is the PAYLOAD size, 16-byte aligned, so every payload stays
 * 16-byte aligned (blk_hdr itself is 16 bytes). xfree marks the block free
 * and merges it forward with a free neighbour. No backward coalescing: the
 * workload (short-lived result buffers + a few large ones) never fragments
 * badly, and the address space is VirtualAlloc's, not RAM's.
 *
 * The OOM fallback maps a block DEDICATED (header + payload in one
 * VirtualAlloc); the magic field tells xfree those apart from heap blocks.
 */

#include "pic_api.h"
#include "pic_alloc.h"

#include <stdint.h>
#include <string.h>
#ifdef PIC_ALLOC_DEBUG
#include <stdio.h>
#endif

#define BLK_HDR 16
#define ALIGN   16

#define MAGIC_HEAP 0x48454150u /* "HEAP" */
#define MAGIC_DED  0x44454431u /* "DED1" */

typedef struct blk_hdr {
    size_t   size;  /* payload bytes, aligned */
    int      free;
    uint32_t magic;
} blk_hdr;

typedef struct chunk {
    struct chunk *next;
    char         *base;
    size_t       cap;  /* committed bytes */
    size_t       used; /* bytes consumed at the bump edge */
} chunk;

static chunk *g_chunks;
static size_t g_chunk_target = 1024 * 1024; /* first chunk: 1 MiB */
static volatile int g_lock;

static void lock(void)
{
    while (__sync_lock_test_and_set(&g_lock, 1)) {
        /* spin; the critical sections are short */
    }
}

static void unlock(void)
{
    __sync_lock_release(&g_lock);
}

/* Lock held. Reserves the first chunk once. */
static void heap_init_locked(void)
{
    static int done;
    if (done) {
        return;
    }
    done = 1;
    chunk *c = (chunk *)api.VirtualAlloc(NULL, BLK_HDR + g_chunk_target,
                                         MEM_COMMIT | MEM_RESERVE,
                                         PAGE_READWRITE);
    if (c) {
        c->next = NULL;
        c->base = (char *)(c + 1);
        c->cap = g_chunk_target;
        c->used = 0;
        c->next = g_chunks;
        g_chunks = c;
    }
}

void pic_alloc_init(void)
{
    lock();
    heap_init_locked();
    unlock();
}

/* Lock held. Appends a fresh (in-use) block at the bump edge of the newest
 * chunk; grows the commit when the headroom runs out. NULL on OOM. */
static void *chunk_append(size_t n)
{
    chunk *c = g_chunks;
    if (!c) {
        return NULL;
    }
    size_t need = BLK_HDR + n;
    if (c->cap - c->used < need + 4096) {
        /* Commit more room in one go (amortises the syscall). */
        size_t grow = c->cap < (8u * 1024 * 1024) ? c->cap
                                                  : 8u * 1024 * 1024;
        if (!api.VirtualAlloc(c->base + c->cap, grow, MEM_COMMIT,
                              PAGE_READWRITE)) {
            return NULL;
        }
        c->cap += grow;
    }
    blk_hdr *h = (blk_hdr *)(c->base + c->used);
    h->size = n;
    h->free = 0;
    h->magic = MAGIC_HEAP;
    c->used += need;
    return h + 1;
}

static void *heap_alloc(size_t n)
{
    if (n == 0) {
        n = 1;
    }
    n = (n + ALIGN - 1) & ~(size_t)(ALIGN - 1);
    lock();
    heap_init_locked();

    /* First fit across every chunk. */
    for (chunk *c = g_chunks; c; c = c->next) {
        size_t off = 0;
        while (off + BLK_HDR <= c->used) {
            blk_hdr *h = (blk_hdr *)(c->base + off);
            size_t bsize = BLK_HDR + h->size;
            if (h->free && h->size >= n) {
                if (h->size >= n + BLK_HDR + ALIGN) {
                    /* Split: park the remainder as a free block. The
                     * remainder's payload is what is left of the parent
                     * payload MINUS its own header. */
                    blk_hdr *r = (blk_hdr *)(c->base + off + BLK_HDR + n);
                    r->size = h->size - n - BLK_HDR;
                    r->free = 1;
                    r->magic = MAGIC_HEAP;
                    h->size = n;
                }
                h->free = 0;
                void *p = h + 1;
                unlock();
                return p;
            }
            off += bsize;
        }
    }

    void *p = chunk_append(n);
    unlock();
    return p;
}

void *xmalloc(size_t n)
{
    void *p = heap_alloc(n);
    if (p) {
        return p;
    }
    /* Last resort: a dedicated mapping (only under real memory pressure). */
    size_t sz = ((n + ALIGN - 1) & ~(size_t)(ALIGN - 1)) + BLK_HDR;
    char *raw = (char *)api.VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE,
                                         PAGE_READWRITE);
    if (!raw) {
        return NULL;
    }
    blk_hdr *h = (blk_hdr *)raw;
    h->size = n;
    h->free = 0;
    h->magic = MAGIC_DED;
    return h + 1;
}

void *xcalloc(size_t n, size_t sz)
{
    size_t total = n * sz;
    void *p = xmalloc(total);
    if (p) {
        memset(p, 0, total);
    }
    return p;
}

void *xrealloc(void *p, size_t n)
{
    if (!p) {
        return xmalloc(n);
    }
    void *q = xmalloc(n);
    if (!q) {
        return NULL;
    }
    blk_hdr *h = (blk_hdr *)((char *)p - BLK_HDR);
    size_t old = h->size;
    memcpy(q, p, old < n ? old : n);
    xfree(p);
    return q;
}

static chunk *chunk_of(const void *p)
{
    for (chunk *c = g_chunks; c; c = c->next) {
        if ((const char *)p >= c->base && (const char *)p < c->base + c->cap) {
            return c;
        }
    }
    return NULL;
}

void xfree(void *p)
{
    if (!p) {
        return;
    }
    blk_hdr *h = (blk_hdr *)((char *)p - BLK_HDR);
    if (h->magic == MAGIC_DED) {
        api.VirtualFree(h, 0, MEM_RELEASE);
        return;
    }
    lock();
    h->free = 1;
    /* Forward coalesce: the next block header sits right past this payload
     * (blocks are laid out contiguously). Only trust the peek when it
     * lands inside the SAME chunk — a neighboring mapping could alias it. */
    chunk *c = chunk_of(h);
    if (c) {
        blk_hdr *next = (blk_hdr *)((char *)h + BLK_HDR + h->size);
        if ((char *)next + BLK_HDR <= c->base + c->cap &&
            next->magic == MAGIC_HEAP && next->free) {
            h->size += BLK_HDR + next->size;
        }
    }
    unlock();
}

char *xstrdup(const char *s)
{
    if (!s) {
        return NULL;
    }
    size_t n = strlen(s) + 1;
    char *p = (char *)xmalloc(n);
    if (p) {
        memcpy(p, s, n);
    }
    return p;
}

#ifdef PIC_ALLOC_DEBUG
/* Walk every chunk, validating block headers end-to-end. Returns 0 on the
 * first inconsistency (printed), 1 when the heap is clean. Test hook only. */
int pic_heap_check(void)
{
    int ok = 1;
    for (chunk *c = g_chunks; c; c = c->next) {
        size_t off = 0;
        while (off < c->used) {
            blk_hdr *h = (blk_hdr *)(c->base + off);
            if (h->magic != MAGIC_HEAP) {
                printf("chunk %p off %zu: bad magic %08x\n", (void *)c, off,
                       h->magic);
                ok = 0;
                break;
            }
            size_t bsize = BLK_HDR + h->size;
            if (h->size % ALIGN != 0) {
                printf("chunk %p off %zu: unaligned size %zu\n", (void *)c,
                       off, h->size);
                ok = 0;
            }
            if (bsize < BLK_HDR + ALIGN || off + bsize > c->used) {
                printf("chunk %p off %zu: block overruns bump edge "
                       "(size %zu, used %zu)\n",
                       (void *)c, off, h->size, c->used);
                ok = 0;
                break;
            }
            off += bsize;
        }
        if (off != c->used) {
            printf("chunk %p: walk ended at %zu, bump edge %zu\n", (void *)c,
                   off, c->used);
            ok = 0;
        }
    }
    return ok;
}
#endif