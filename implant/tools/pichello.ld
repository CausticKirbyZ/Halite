/*
 * pichello.ld - section layout for the minimal PIC hello-world blob
 * (tools/pichello.c), linked with:
 *
 *   ld -shared -e pic_hello -nostdlib --gc-sections --no-insert-timestamp
 *      --exclude-all-symbols --script tools/pichello.ld
 *
 * A default mingw PE link of a -nostdlib object still emits a pile of
 * auxiliary sections: a .rdata runtime-pseudo-reloc stub, .pdata/.xdata
 * unwind tables, an .edata export directory and a vestigial .idata. None of
 * them carry program data here - every string in pichello.c is a movabs
 * immediate, so all of it lives in .text - and the manual-map loader never
 * reads them (blobtest calls the entry point by RVA).
 *
 * This script keeps the single .text section and discards the rest, so the
 * binified blob has file data in .text alone. .text is placed at the DLL
 * default image base (0x180000000) + 0x1000, right after the headers, so the
 * layout stays compact (binify zeroes ImageBase anyway; the loader's
 * delta = loadBase - ImageBase reduces to plain loadBase).
 */
SECTIONS
{
  .text 0x180001000 : { *(.text$*) *(.text) }
  /DISCARD/ : {
    *(.idata$*)
    *(.edata*)
    *(.rdata$*)
    *(.xdata$*)
    *(.pdata$*)
  }
}