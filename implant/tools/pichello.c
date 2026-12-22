/*
 * pichello.c - the smallest possible PIC blob.
 *
 * It walks the PEB loaded-module list, probes each module's export directory
 * for "printf", calls it to print "hello world", and returns. That is the
 * whole point: a minimal end-to-end exercise of the manual-map /
 * reflective-loader substrate (the same PEB walk + export-directory machinery
 * implant/src/pic_api.c uses) with the least code that still proves it.
 *
 * Build (from implant/):   make pichello      -> build/pichello.bin
 * Run on Windows:          build\blobtest.exe build\pichello.bin
 *
 * Section purity: there is no CRT and no linker import table. Every string
 * ("printf", "fflush", the message) is packed into immediates on the stack,
 * so no .data/.rodata section carries file contents - .text is the only
 * section with data.
 */
#include <windows.h>

/* ---- minimal x64 loader structures (stable offsets; mirrors pic_api.c) ----
 * PEB.Ldr is at 0x18, PEB_LDR_DATA.InMemoryOrderModuleList at 0x20, and
 * LDR_DATA_TABLE_ENTRY.DllBase at 0x30 with its InMemoryOrderLinks member at
 * 0x10. BaseDllName is never read: we probe each module's export directory
 * for "printf" instead, so the module name is irrelevant. */
typedef struct ph_ldr_table {
    LIST_ENTRY in_load_order;   /* 0x00 */
    LIST_ENTRY in_memory_order; /* 0x10 */
    LIST_ENTRY in_init_order;   /* 0x20 */
    PVOID      dll_base;        /* 0x30 */
} ph_ldr_table;

typedef struct ph_ldr_data {
    BYTE       reserved[0x20];
    LIST_ENTRY in_memory_order; /* 0x20 */
} ph_ldr_data;

typedef struct ph_peb {
    BYTE        reserved[0x18];
    ph_ldr_data *ldr;           /* 0x18 */
} ph_peb;

/* Freestanding string equality (no CRT in the blob). */
static int ph_streq(const char *a, const char *b)
{
    while (*a != '\0') {
        if (*a != *b) {
            return 0;
        }
        a++;
        b++;
    }
    return *b == '\0';
}

/* Exact-name export lookup inside one module image; NULL when absent.
 * (msvcrt's printf/fflush are direct exports, so no forwarding hop needed.) */
static void *ph_export(void *base, const char *name)
{
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return NULL;
    }
    PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)((char *)base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return NULL;
    }
    IMAGE_DATA_DIRECTORY *exp =
        &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!exp->VirtualAddress || !exp->Size) {
        return NULL;
    }
    PIMAGE_EXPORT_DIRECTORY ed =
        (PIMAGE_EXPORT_DIRECTORY)((char *)base + exp->VirtualAddress);
    const DWORD *names = (const DWORD *)((char *)base + ed->AddressOfNames);
    const WORD *ords   = (const WORD *)((char *)base + ed->AddressOfNameOrdinals);
    const DWORD *funcs = (const DWORD *)((char *)base + ed->AddressOfFunctions);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        if (ph_streq((const char *)base + names[i], name)) {
            return (void *)((char *)base + funcs[ords[i]]);
        }
    }
    return NULL;
}

void pic_hello(void)
{
    /* Strings packed as little-endian immediates; the high zero bytes give
     * NUL termination, so nothing has to live in .rodata. The single-word
     * names compile to one movabs each. The 13-byte message is stored through
     * volatile pointers so the compiler emits two separate movabs stores
     * instead of folding a 16-byte constant into a .rdata template + movdqa. */
    unsigned long long w_printf = 0x000066746e697270ULL; /* "printf" */
    unsigned long long w_fflush = 0x00006873756c6666ULL; /* "fflush" */
    char hello_buf[16];
    {
        volatile unsigned long long *hb =
            (volatile unsigned long long *)hello_buf;
        hb[0] = 0x6f77206f6c6c6568ULL; /* "hello wor"     */
        hb[1] = 0x000000000a646c72ULL; /* "rld\n\0\0\0\0" */
    }
    char *s_printf = (char *)&w_printf;
    char *s_fflush = (char *)&w_fflush;
    char *s_hello  = hello_buf;

    /* PEB via the x64 thread segment: the TEB sits at gs, and the PEB
     * pointer is the first field past the TEB's fixed header (TEB+0x60). */
    ph_peb *peb;
    __asm__ volatile("mov %%gs:0x60, %0" : "=r"(peb));
    if (!peb || !peb->ldr) {
        return;
    }

    /* First loaded module that exports printf is msvcrt in any normal
     * process; grab fflush from the same module so the line actually lands. */
    void *printf_fn = NULL;
    void *fflush_fn = NULL;
    LIST_ENTRY *head = &peb->ldr->in_memory_order;
    for (LIST_ENTRY *it = head->Flink; it && it != head; it = it->Flink) {
        ph_ldr_table *lte = CONTAINING_RECORD(it, ph_ldr_table, in_memory_order);
        void *fn = ph_export(lte->dll_base, s_printf);
        if (fn) {
            printf_fn = fn;
            fflush_fn = ph_export(lte->dll_base, s_fflush);
            break;
        }
    }
    if (!printf_fn) {
        return; /* nothing loaded exports printf */
    }

    int (*crt_printf)(const char *) = (int (*)(const char *))printf_fn;
    crt_printf(s_hello);
    if (fflush_fn) {
        int (*crt_fflush)(void *) = (int (*)(void *))fflush_fn;
        crt_fflush(NULL); /* flush before the loader regains control */
    }
}