# A minimal x64 COFF object: one initialized .text section, one zero-raw
# .data section, a defined `go` symbol, one undefined external (`Sleep`),
# and one REL32 relocation. It keeps the info-endpoint contract test
# independent of a compiler or a binary fixture.
module BofCoffFixture
  def self.put_u16(bytes : Bytes, offset : Int, value : UInt16)
    2.times do |i|
      bytes[offset.to_i + i] = ((value >> (i * 8)) & 0xff).to_u8
    end
  end

  def self.put_u32(bytes : Bytes, offset : Int, value : UInt32)
    4.times do |i|
      bytes[offset.to_i + i] = ((value >> (i * 8)) & 0xff).to_u8
    end
  end

  def self.object(machine : UInt16 = 0x8664_u16) : Bytes
    bytes = Bytes.new(0x200)

    # COFF file header.
    put_u16(bytes, 0, machine)
    put_u16(bytes, 2, 2_u16)        # two sections
    put_u32(bytes, 4, 0x12345678_u32)
    put_u32(bytes, 8, 0x100_u32)    # symbol table
    put_u32(bytes, 12, 2_u32)       # symbols
    put_u16(bytes, 16, 0_u16)       # no optional header
    put_u16(bytes, 18, 0x0004_u16)  # line numbers stripped

    # .text: initialized, executable, one relocation.
    text = 20
    ".text".to_slice.copy_to(bytes[text...])
    put_u32(bytes, text + 8, 0x20_u32)   # virtual size
    put_u32(bytes, text + 12, 0_u32)     # virtual address (objects use 0)
    put_u32(bytes, text + 16, 0x20_u32)  # raw size
    put_u32(bytes, text + 20, 0x80_u32)  # raw pointer
    put_u32(bytes, text + 24, 0x90_u32)  # relocation pointer
    put_u16(bytes, text + 32, 1_u16)     # one relocation
    put_u32(bytes, text + 36, 0x60000020_u32)

    # .data: uninitialized, no raw storage.
    data = text + 40
    ".data".to_slice.copy_to(bytes[data...])
    put_u32(bytes, data + 8, 0x10_u32)
    put_u32(bytes, data + 24, 0_u32)
    put_u32(bytes, data + 36, 0x40000040_u32)

    # Section contents and the REL32 relocation (Sleep, type 4).
    (0x20_u8).times { |i| bytes[0x80 + i] = i.to_u8 }
    put_u32(bytes, 0x90, 4_u32)       # section-relative offset
    put_u32(bytes, 0x94, 1_u32)       # symbol index: Sleep
    put_u16(bytes, 0x98, 4_u16)       # IMAGE_REL_AMD64_REL32

    # Symbol table: go (defined) and Sleep (undefined external).
    "go".to_slice.copy_to(bytes[0x100...])
    put_u32(bytes, 0x108, 0_u32)
    put_u16(bytes, 0x10C, 1_u16)      # .text
    put_u16(bytes, 0x10E, 0x20_u16)
    bytes[0x110] = 2_u8               # C_EXT
    bytes[0x111] = 0_u8               # no auxiliary records

    "Sleep".to_slice.copy_to(bytes[0x112...])
    put_u32(bytes, 0x11A, 0_u32)
    put_u16(bytes, 0x11E, 0_u16)      # undefined
    put_u16(bytes, 0x120, 0x20_u16)
    bytes[0x122] = 2_u8               # C_EXT
    bytes[0x123] = 0_u8

    # String table (size only; both symbol names fit inline).
    put_u32(bytes, 0x124, 4_u32)
    bytes
  end
end
