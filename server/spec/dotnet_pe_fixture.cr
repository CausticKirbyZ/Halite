# A minimal PE32 with one section, a CLI header, and a metadata root. It keeps
# the version tests independent of a .NET compiler or a binary fixture.
module DotnetPEFixture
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

  def self.managed(version : String) : Bytes
    bytes = Bytes.new(0x400)
    bytes[0] = 0x4d
    bytes[1] = 0x5a
    put_u32(bytes, 0x3c, 0x80_u32) # e_lfanew

    pe = 0x80
    bytes[pe] = 0x50 # PE\0\0
    bytes[pe + 1] = 0x45
    put_u16(bytes, pe + 4, 0x14c_u16)       # i386 machine
    put_u16(bytes, pe + 6, 1_u16)           # number of sections
    put_u16(bytes, pe + 20, 0xe0_u16)       # PE32 optional header size
    put_u16(bytes, pe + 22, 0x0002_u16)     # executable image

    optional = pe + 24
    put_u16(bytes, optional, 0x10b_u16)
    put_u32(bytes, optional + 56, 0x400_u32) # size of image
    put_u32(bytes, optional + 60, 0x200_u32) # size of headers
    put_u16(bytes, optional + 68, 3_u16)     # Windows console subsystem
    put_u32(bytes, optional + 92, 16_u32)    # data directory count
    put_u32(bytes, optional + 96 + 14 * 8, 0x1000_u32)       # CLI RVA
    put_u32(bytes, optional + 96 + 14 * 8 + 4, 72_u32)

    section = optional + 0xe0
    ".text".to_slice.copy_to(bytes[section...])
    put_u32(bytes, section + 8, 0x200_u32)   # virtual size
    put_u32(bytes, section + 12, 0x1000_u32) # virtual address
    put_u32(bytes, section + 16, 0x200_u32)  # raw size
    put_u32(bytes, section + 20, 0x200_u32)  # raw pointer

    cli = 0x200
    put_u32(bytes, cli, 72_u32)
    put_u16(bytes, cli + 4, 2_u16)
    put_u16(bytes, cli + 6, 5_u16)
    put_u32(bytes, cli + 8, 0x1050_u32) # metadata RVA

    metadata = 0x250
    padded_length = (version.bytesize + 3) & ~3
    put_u32(bytes, cli + 12, (16 + padded_length + 4).to_u32)
    put_u32(bytes, metadata, 0x424a5342_u32)
    put_u16(bytes, metadata + 4, 1_u16)
    put_u16(bytes, metadata + 6, 1_u16)
    put_u32(bytes, metadata + 12, padded_length.to_u32)
    version.to_slice.copy_to(bytes[metadata + 16..])
    bytes
  end
end
