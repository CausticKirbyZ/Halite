/*
 * binify - turn a mingw -shared PE link of the implant objects into the
 * `pic` artifact the payload builder ships for manual-map / reflective
 * loaders.
 *
 * The link is self-contained by construction (pic_mem resolves the CRT
 * names; imports are found at runtime by walking the PEB), so the only
 * relocations the PE carries are DIR64 self-references inside .data/.rdata
 * (pointer tables, string literals) - no import thunks.
 *
 * What this tool does:
 *   - applies every relocation at image base 0, so the stored pointers are
 *     plain offsets from the load base;
 *   - zeroes the header ImageBase, so a standard reflective loader computes
 *     delta = loadBase - ImageBase = loadBase and the offsets become
 *     load-base-relative (the usual ReflectiveDLLInjection contract);
 *   - keeps .reloc so that standard loader still has its fixup list;
 *   - drops .idata (an empty import descriptor table - gc-sections removed
 *     every import);
 *   - recomputes SizeOfImage / NumberOfSections for the surviving layout.
 *
 * .edata/.pdata/.xdata stay: the exception directory (.edata) drives
 * unwinding if the loader ever walks frames; keeping it costs nothing.
 *
 * Usage: binify <input.so> <output.bin>
 * Prints the entry-point RVA to stdout (the blob's entry = pic_main).
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PE_SIG 0x00004550 /* "PE\0\0" */

typedef struct {
    uint8_t  name[8];
    uint32_t vsize;   /* Misc.VirtualSize */
    uint32_t vaddr;   /* VirtualAddress */
    uint32_t rawsize; /* SizeOfRawData */
    uint32_t rawoff;  /* PointerToRawData */
    uint32_t reloff;  /* PointerToRelocations */
    uint32_t linoeff; /* PointerToLinenumbers */
    uint16_t nreloc;  /* NumberOfRelocations */
    uint16_t nlnum;   /* NumberOfLinenumbers */
    uint32_t flags;   /* Characteristics */
} sec_hdr;            /* exactly 40 bytes */

static uint16_t rd16(const unsigned char *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}
static uint32_t rd32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/* RVA -> file offset via the section table (returns UINT32_MAX if none
 * covers the RVA; sections here are contiguous so a linear scan is fine). */
static uint32_t rva_to_off(const sec_hdr *secs, int nsec, uint32_t rva)
{
    for (int i = 0; i < nsec; i++) {
        const sec_hdr *s = &secs[i];
        uint32_t span = s->vsize ? s->vsize : s->rawsize;
        if (rva >= s->vaddr && rva - s->vaddr < span) {
            return s->rawoff + (rva - s->vaddr);
        }
    }
    return 0xFFFFFFFFu;
}

static void die(const char *msg)
{
    fprintf(stderr, "binify: %s\n", msg);
    exit(1);
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s <input.so> <output.bin>\n", argv[0]);
        return 2;
    }

    FILE *fp = fopen(argv[1], "rb");
    if (!fp) {
        perror(argv[1]);
        return 1;
    }
    fseek(fp, 0, SEEK_END);
    long len = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    unsigned char *f = malloc((size_t)len);
    if (!f || fread(f, 1, (size_t)len, fp) != (size_t)len) {
        die("short read");
    }
    fclose(fp);

    if (len < 64) {
        die("not a PE file");
    }
    uint32_t pcoff = rd32(f + 0x3c);
    /* 64-bit arithmetic: a pcoff near UINT32_MAX must not wrap past
     * len (the old +4 check did), and the optional header plus the
     * ENTIRE section table must be inside the file - a truncated blob
     * used to read the section records (and their rawoff/rawsize) out
     * of bounds. */
    if ((uint64_t)pcoff + 24 > (uint64_t)len) {
        die("not a PE file");
    }
    if (rd32(f + pcoff) != PE_SIG) {
        die("missing PE signature");
    }

    uint16_t nsec = rd16(f + pcoff + 6);
    uint16_t optsize = rd16(f + pcoff + 20);
    if ((uint64_t)pcoff + 24 + optsize + (uint64_t)nsec * 40 > (uint64_t)len) {
        die("truncated PE headers");
    }
    unsigned char *opt = f + pcoff + 24;
    uint16_t magic = rd16(opt); /* 0x20b = PE32+, 0x10b = PE32 */
    if (magic != 0x20b) {
        die("expected PE32+ (x64)");
    }
    uint64_t imagebase = 0;
    for (int b = 0; b < 8; b++) {
        imagebase |= (uint64_t)opt[24 + b] << (8 * b);
    }
    uint32_t entry_rva = rd32(opt + 16); /* AddressOfEntryPoint */
    uint32_t filealign = rd32(opt + 0x24);
    if (filealign == 0) {
        die("FileAlignment is zero (division by zero below)");
    }
    unsigned char *secoff = opt + optsize;
    /* Every section's raw extent must be inside the file before the
     * relocation walk / section copy touch it. */
    for (int i = 0; i < nsec; i++) {
        sec_hdr *s = (sec_hdr *)(secoff + (size_t)i * 40);
        if ((uint64_t)s->rawoff + s->rawsize > (uint64_t)len) {
            die("section raw data out of range");
        }
    }

    /* ---- pass 1: apply base relocations at image base 0 ---- */
    int reloc_idx = -1, idata_idx = -1;
    for (int i = 0; i < nsec; i++) {
        sec_hdr *s = (sec_hdr *)(secoff + i * 40);
        if (!memcmp(s->name, ".reloc", 6)) {
            reloc_idx = i;
        } else if (!memcmp(s->name, ".idata", 6)) {
            idata_idx = i;
        }
    }
    /* A fully-relative blob (every reference RIP/relative, no absolute data
     * pointers - e.g. tools/pichello.c) carries no .reloc at all; there are
     * simply no fixups to apply. The implant blob always has one. */
    uint32_t roff = 0, rlen = 0; /* vsize: data, not padded rawsize */
    if (reloc_idx >= 0) {
        sec_hdr *rs = (sec_hdr *)(secoff + reloc_idx * 40);
        roff = rs->rawoff;
        rlen = rs->vsize;
        /* The walk reads vsize bytes from rawoff (vsize may exceed
         * rawsize): bound it against the file, not just rawsize. */
        if ((uint64_t)roff + rlen > (uint64_t)len) {
            die("truncated .reloc section");
        }
    }
    uint32_t pos = 0;
    long applied = 0, padding = 0;
    while (pos + 8 <= rlen) {
        uint32_t page_rva = rd32(f + roff + pos);
        uint32_t bsize = rd32(f + roff + pos + 4);
        if (bsize < 8 || pos + bsize > rlen) {
            die("truncated relocation block");
        }
        uint32_t n = (bsize - 8) / 2;
        for (uint32_t i = 0; i < n; i++) {
            uint32_t e = rd16(f + roff + pos + 8 + i * 2);
            uint32_t type = e >> 12;
            uint32_t rva = page_rva + (e & 0xFFF);
            uint32_t off = rva_to_off((sec_hdr *)secoff, nsec, rva);
            if (off == 0xFFFFFFFFu) {
                fprintf(stderr, "binify: warning: reloc RVA 0x%x not in any "
                                "section (skipped)\n", rva);
                continue;
            }
            switch (type) {
            case 0: /* padding */
                padding++;
                break;
            case 3: /* DIR32: absolute VA -> base-relative */
                if (off + 4 > (uint32_t)len) {
                    die("DIR32 relocation out of range");
                }
                {
                    uint32_t v = rd32(f + off);
                    if (v >= imagebase) {
                        v -= imagebase;
                    }
                    f[off] = (unsigned char)(v & 0xff);
                    f[off + 1] = (unsigned char)((v >> 8) & 0xff);
                    f[off + 2] = (unsigned char)((v >> 16) & 0xff);
                    f[off + 3] = (unsigned char)((v >> 24) & 0xff);
                    applied++;
                }
                break;
            case 10: /* DIR64 */
                if (off + 8 > (uint32_t)len) {
                    die("DIR64 relocation out of range");
                }
                {
                    uint64_t v = 0;
                    for (int b = 0; b < 8; b++) {
                        v |= (uint64_t)f[off + b] << (8 * b);
                    }
                    if (v >= imagebase) {
                        v -= imagebase;
                    }
                    for (int b = 0; b < 8; b++) {
                        f[off + b] = (unsigned char)((v >> (8 * b)) & 0xff);
                    }
                    applied++;
                }
                break;
            default:
                fprintf(stderr, "binify: warning: unhandled reloc type %u "
                                "at RVA 0x%x (left as-is)\n", type, off);
                break;
            }
        }
        pos += bsize;
    }
    if (pos != rlen) {
        die("relocation blocks do not fill .reloc");
    }

    /* ---- pass 2: strip the vestigial .idata, rewrite the section table ---- */
    /* calloc, not malloc: the alignment padding between the section table and
     * the first surviving section stays zeroed instead of holding heap
     * garbage, so the blob's only non-zero bytes are the headers and the
     * section raw data. */
    unsigned char *out = calloc((size_t)len, 1);
    if (!out) {
        die("oom");
    }
    /* Copy everything up to (and including) the section table; sections
     * that survive get copied after it at new raw offsets laid out with
     * the file's own FileAlignment. */
    uint32_t hdr_end = secoff + nsec * 40 - f;
    memcpy(out, f, hdr_end);
    uint32_t outlen = hdr_end;

    sec_hdr *newsecs = (sec_hdr *)(out + pcoff + 24 + optsize);
    int nout = 0;
    uint32_t max_virt_end = 0;
    for (int i = 0; i < nsec; i++) {
        sec_hdr *s = (sec_hdr *)(secoff + i * 40);
        if (i == idata_idx) {
            continue; /* .reloc is kept: the loader still applies it */
        }
        sec_hdr *d = &newsecs[nout++];
        memcpy(d, s, sizeof(*d));
        outlen = (outlen + filealign - 1) / filealign * filealign;
        d->rawoff = outlen;
        memcpy(out + outlen, f + s->rawoff, s->rawsize);
        outlen += s->rawsize;
        uint32_t vend = s->vaddr + s->vsize;
        if (vend > max_virt_end) {
            max_virt_end = vend;
        }
    }

    unsigned char *outopt = out + pcoff + 24; /* optional header in output */

    /* Shrink SizeOfImage to the surviving sections (rounded up to the
     * section alignment, as the PE spec requires). */
    uint32_t secalign = rd32(outopt + 0x20);
    if (secalign == 0) {
        die("SectionAlignment is zero");
    }
    uint32_t new_soi = (max_virt_end + secalign - 1) / secalign * secalign;
    if (new_soi < max_virt_end) { /* overflow guard */
        die("SizeOfImage overflow");
    }
    if (rd32(outopt + 0x38)) { /* SizeOfImage, PE32+ offset 0x38 */
        outopt[0x38] = (unsigned char)(new_soi & 0xff);
        outopt[0x39] = (unsigned char)((new_soi >> 8) & 0xff);
        outopt[0x3a] = (unsigned char)((new_soi >> 16) & 0xff);
        outopt[0x3b] = (unsigned char)((new_soi >> 24) & 0xff);
    }
    /* Zero ImageBase: relocations were applied at base 0, so the loader's
     * delta = loadBase - ImageBase reduces to plain loadBase. */
    for (int b = 0; b < 8; b++) {
        outopt[24 + b] = 0; /* ImageBase, PE32+ offset 0x18 */
    }
    /* NumberOfSections (file header offset 6): we dropped .idata. */
    out[pcoff + 6] = (unsigned char)(nout & 0xff);
    out[pcoff + 7] = (unsigned char)((nout >> 8) & 0xff);

    FILE *fo = fopen(argv[2], "wb");
    if (!fo) {
        perror(argv[2]);
        return 1;
    }
    if (fwrite(out, 1, outlen, fo) != outlen) {
        perror(argv[2]);
        return 1;
    }
    fclose(fo);

    printf("0x%x\n", entry_rva);
    fprintf(stderr, "binify: %ld relocations applied (%ld padding), "
                    "%d sections kept, %ld bytes\n",
            applied, padding, nout, (long)outlen);
    return 0;
}