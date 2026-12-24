require "log"
require "crystalpe"

module Halite
  # Extracts the runtime version string from a managed PE's CLI metadata.
  # CrystalPE parses the metadata root; the PE/RVA walk here is bounded so
  # arbitrary uploaded bytes never make the upload fail.
  module DotnetMetadata
    PE32_MAGIC        = 0x010b_u16
    PE32_PLUS_MAGIC   = 0x020b_u16
    METADATA_SIGNATURE = 0x424a5342_u32

    def self.version(bytes : Bytes) : String?
      location = metadata_location(bytes)
      return nil unless location
      metadata_offset, metadata_size = location
      metadata = bytes[metadata_offset, metadata_size]
      return nil unless read_u32(metadata, 0) == METADATA_SIGNATURE

      # Let CrystalPE decode the metadata root. The bounds checks above and
      # below ensure its version-string and stream-header reads stay inside
      # the metadata blob, even for a malformed upload.
      parsed = CrystalPE::DotNetMetadataHeader.from_bytes(metadata)
      length = parsed.version_string_length.to_i64
      return nil if length <= 0 || length > metadata_size - 20

      raw = metadata[16, length.to_i]
      end_offset = 0
      while end_offset < raw.size && raw[end_offset] != 0
        end_offset += 1
      end
      raw = raw[0, end_offset]
      return nil if raw.empty?

      # Metadata version strings are ASCII. Reject other bytes instead of
      # putting invalid UTF-8 into the API's JSON response.
      raw.each do |byte|
        return nil if byte < 0x20_u8 || byte > 0x7e_u8
      end
      String.new(raw).strip
    rescue IndexError | ArgumentError | OverflowError
      nil
    end

    # Returns the file offset and size of the CLI metadata root, or nil for
    # native PEs and malformed/truncated images.
    private def self.metadata_location(bytes : Bytes) : Tuple(Int32, Int32)?
      return nil if bytes.size < 64 || bytes[0, 2] != Bytes[0x4d, 0x5a]

      pe_offset = read_u32(bytes, 0x3c)
      return nil unless pe_offset
      pe = pe_offset.to_i64
      return nil unless pe + 24 <= bytes.size
      return nil unless bytes[pe.to_i, 4] == Bytes[0x50, 0x45, 0x00, 0x00]

      optional_size = read_u16(bytes, pe + 20)
      return nil unless optional_size
      optional = pe + 24
      return nil unless optional + optional_size.to_i64 <= bytes.size

      magic = read_u16(bytes, optional)
      return nil unless magic
      data_directories = case magic
                         when PE32_MAGIC      then optional + 96
                         when PE32_PLUS_MAGIC then optional + 112
                         else
                           return nil
                         end
      count_offset = magic == PE32_MAGIC ? optional + 92 : optional + 108
      directory_count = read_u32(bytes, count_offset)
      return nil unless directory_count && directory_count >= 15

      # IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR (14): CLI header RVA and size.
      cli_directory = data_directories + 14 * 8
      return nil unless cli_directory + 8 <= optional + optional_size.to_i64
      cli_rva = read_u32(bytes, cli_directory)
      return nil unless cli_rva && cli_rva > 0

      section_count = read_u16(bytes, pe + 6)
      return nil unless section_count
      sections = optional + optional_size.to_i64
      return nil unless sections + section_count.to_i64 * 40 <= bytes.size

      cli_offset = rva_to_offset(bytes, sections, section_count, cli_rva)
      return nil unless cli_offset && cli_offset + 72 <= bytes.size
      metadata_rva = read_u32(bytes, cli_offset + 8)
      metadata_size = read_u32(bytes, cli_offset + 12)
      return nil unless metadata_rva && metadata_size && metadata_rva > 0 && metadata_size >= 20

      metadata_offset = rva_to_offset(bytes, sections, section_count, metadata_rva)
      return nil unless metadata_offset
      return nil unless metadata_offset + metadata_size.to_i64 <= bytes.size
      {metadata_offset.to_i, metadata_size.to_i}
    end

    private def self.rva_to_offset(bytes : Bytes, sections : Int64, count : UInt16, rva : UInt32) : Int64?
      count.times do |i|
        header = sections + i.to_i64 * 40
        virtual_size = read_u32(bytes, header + 8)
        virtual_address = read_u32(bytes, header + 12)
        raw_size = read_u32(bytes, header + 16)
        raw_pointer = read_u32(bytes, header + 20)
        next unless virtual_size && virtual_address && raw_size && raw_pointer

        span = virtual_size > raw_size ? virtual_size : raw_size
        delta = rva.to_i64 - virtual_address.to_i64
        if delta >= 0 && delta < span.to_i64 && delta < raw_size.to_i64
          offset = raw_pointer.to_i64 + delta
          return offset if offset >= 0 && offset < bytes.size
        end
      end
      nil
    end

    private def self.read_u16(bytes : Bytes, offset : Int) : UInt16?
      return nil if offset < 0 || offset.to_i64 + 2 > bytes.size
      IO::ByteFormat::LittleEndian.decode(UInt16, bytes[offset.to_i, 2])
    end

    private def self.read_u32(bytes : Bytes, offset : Int) : UInt32?
      return nil if offset < 0 || offset.to_i64 + 4 > bytes.size
      IO::ByteFormat::LittleEndian.decode(UInt32, bytes[offset.to_i, 4])
    end
  end
end
