/*
 * newc2.ld - section layout for the implant PIC blob, linked with:
 *
 *   ld -shared -e pic_main -nostdlib --gc-sections --no-insert-timestamp
 *      --script tools/newc2.ld
 *
 * The default mingw PE link emits a pile of auxiliary sections the manual-map
 * loader never reads: .edata (empty export directory), .pdata/.xdata (SEH
 * unwind tables - the implant is plain C, nothing throws), a vestigial
 * .idata (gc-sections removed every import), plus CRT/delay-load stubs in
 * .rdata. This script keeps the four sections that carry program state:
 *
 *   .text   code (function sections via -ffunction-sections)
 *   .data   initialized globals and const tables
 *   .rdata  string literals and read-only tables
 *   .bss    zero-initialized storage (g_pic_modules, the api table, ...) -
 *           rawsize 0, so it costs nothing in the blob file; the loader
 *           VirtualAllocs/memsets it to zero (tools/blobtest.c)
 *   .reloc  DIR64 fixups for the self-referential pointers in .data/.rdata
 *           (binify applies them at base 0 and keeps the section)
 *
 * Everything else is discarded. Layout mirrors the default script's gather
 * patterns (SORTed fragments, same section order) so the surviving sections
 * stay byte-stable for a given source set; .text sits right after the
 * headers at the DLL default image base, like tools/pichello.ld.
 */
SECTIONS
{
  .text 0x180001000 : {
    *(.text)
    *(SORT(.text$*))
    *(.text.*)
    *(.gnu.linkonce.t.*)
  }
  .data BLOCK(__section_alignment__) : {
    *(.data)
    *(.data2)
    *(SORT(.data$*))
    KEEP(*(.jcr))
  }
  .rdata BLOCK(__section_alignment__) : {
    *(.rdata)
    *(SORT(.rdata$*))
  }
  .bss BLOCK(__section_alignment__) : {
    *(.bss)
    *(COMMON)
  }
  /DISCARD/ : {
    *(.idata$*)
    *(.edata*)
    *(.pdata*)
    *(.xdata*)
    *(.eh_frame*)
    *(.gcc_except_table)
    *(.didat$*)
    *(.rdata_runtime_pseudo_reloc)
    *(.ctors)
    *(.dtors)
    *(.CRT$*)
    *(.tls$*)
    *(.debug$*)
    *(.drectve)
    *(.note.GNU-stack)
  }
  .reloc BLOCK(__section_alignment__) : {
    *(.reloc)
  }
}