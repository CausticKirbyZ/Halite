require "json"
require "time"

module Halite
  # Parses the basic COFF-object surface shown by the client's BOF info
  # dialog. BOFs are plain object files (no PE headers), so this is a small
  # sibling of DotnetInfo: header, sections, symbols, undefined-extern
  # imports and per-section relocations. Everything is bounded; a malformed
  # object degrades to {"valid": false} instead of failing the request.
  module BofInfo
    MAX_SECTIONS      = 512
    MAX_SYMBOLS       = 4096
    MAX_IMPORTS       = 1024
    MAX_RELOCATIONS   = 4096

    record SectionInfo, name : String, virtual_size : UInt32,
      virtual_address : UInt32, size_of_raw_data : UInt32,
      pointer_to_raw_data : UInt32, pointer_to_relocations : UInt32,
      number_of_relocations : UInt16, number_of_line_numbers : UInt16,
      characteristics : UInt32, layout_offset : Int64

    record SymbolInfo, index : Int32, name : String, section : Int16,
      section_name : String, value : UInt32, type : UInt16,
      storage : UInt8, storage_name : String

    record ImportInfo, name : String, value : UInt32, type : UInt16

    record RelocationInfo, section : String, offset : UInt32,
      type : UInt16, type_name : String, symbol_index : UInt32,
      symbol : String

    def self.to_json(json : JSON::Builder, bytes : Bytes)
      image = BofImage.new(bytes)
      unless image.valid
        return json.object { json.field "valid", false }
      end

      # Gather before opening the JSON object: malformed data can only
      # produce the valid=false document above, never a partial response.
      sections = image.sections
      symbols = image.symbols
      imports = image.imports
      relocations = image.relocations
      entry_point = image.entry_point

      json.object do
        json.field "valid", true
        json.field "machine", machine_name(image.machine)
        json.field "machine_raw", image.machine
        json.field "loader_supported", image.machine == 0x8664_u16
        json.field "timestamp", image.timestamp
        json.field "timestamp_utc", timestamp_text(image.timestamp)
        json.field "characteristics", image.characteristics
        json.field "size_of_optional_header", image.optional_size
        json.field "number_of_sections", sections.size
        json.field "number_of_symbols", image.symbol_count
        json.field "number_of_imports", imports.size
        json.field "number_of_relocations", relocations.size
        json.field "image_size", image.image_size
        json.field "has_go_entry", !entry_point.nil?

        json.field "entry_point" do
          if entry_point
            json.object do
              json.field "name", entry_point.name
              json.field "section", entry_point.section
              json.field "value", entry_point.value
            end
          else
            json.null
          end
        end

        json.field "sections" do
          json.array do
            sections.each do |section|
              json.object do
                json.field "name", section.name
                json.field "virtual_size", section.virtual_size
                json.field "virtual_address", section.virtual_address
                json.field "size_of_raw_data", section.size_of_raw_data
                json.field "pointer_to_raw_data", section.pointer_to_raw_data
                json.field "pointer_to_relocations", section.pointer_to_relocations
                json.field "number_of_relocations", section.number_of_relocations
                json.field "number_of_line_numbers", section.number_of_line_numbers
                json.field "characteristics", section.characteristics
                json.field "layout_offset", section.layout_offset
              end
            end
          end
        end

        json.field "symbols" do
          json.array do
            symbols.each do |symbol|
              json.object do
                json.field "index", symbol.index
                json.field "name", symbol.name
                json.field "section", symbol.section
                json.field "section_name", symbol.section_name
                json.field "value", symbol.value
                json.field "type", symbol.type
                json.field "storage", symbol.storage
                json.field "storage_name", symbol.storage_name
              end
            end
          end
        end

        json.field "imports" do
          json.array do
            imports.each do |import|
              json.object do
                json.field "name", import.name
                json.field "value", import.value
                json.field "type", import.type
              end
            end
          end
        end

        json.field "relocations" do
          json.array do
            relocations.each do |relocation|
              json.object do
                json.field "section", relocation.section
                json.field "offset", relocation.offset
                json.field "type", relocation.type
                json.field "type_name", relocation.type_name
                json.field "symbol_index", relocation.symbol_index
                json.field "symbol", relocation.symbol
              end
            end
          end
        end
      end
    rescue IndexError | ArgumentError | OverflowError | NilAssertionError
      json.object { json.field "valid", false }
    end

    private def self.machine_name(machine : UInt16) : String
      case machine
      when 0x014c_u16 then "x86"
      when 0x8664_u16 then "x64"
      when 0xaa64_u16 then "ARM64"
      when 0x01c0_u16 then "ARM"
      when 0x0200_u16 then "IA64"
      else "unknown"
      end
    end

    def self.storage_name(storage : UInt8) : String
      case storage
      when 2_u8   then "external"
      when 3_u8   then "static"
      when 6_u8   then "union"
      when 102_u8 then "section"
      when 103_u8 then "file"
      when 107_u8 then "weak external"
      else "other"
      end
    end

    def self.relocation_name(machine : UInt16, type : UInt16) : String
      return "unknown" unless machine == 0x8664_u16
      case type
      when 0_u16 then "ABSOLUTE"
      when 1_u16 then "ADDR64"
      when 2_u16 then "ADDR32B"
      when 3_u16 then "ADDR32NB"
      when 4_u16 then "REL32"
      when 5_u16 then "REL32_1"
      when 6_u16 then "REL32_2"
      when 7_u16 then "REL32_3"
      when 8_u16 then "REL32_4"
      when 9_u16 then "REL32_5"
      when 10_u16 then "SECTION"
      when 11_u16 then "SECREL"
      when 12_u16 then "SECREL7"
      when 13_u16 then "TOKEN"
      when 14_u16 then "SREL32"
      when 15_u16 then "PAIR"
      when 16_u16 then "SSPAN32"
      else "unknown"
      end
    end

    private def self.timestamp_text(timestamp : UInt32) : String?
      return nil if timestamp == 0_u32
      Time.unix(timestamp.to_i64).to_rfc3339
    rescue ArgumentError
      nil
    end

    # A bounds-checked view of one stored COFF object.
    private class BofImage
      property valid : Bool = false
      property machine : UInt16 = 0
      property timestamp : UInt32 = 0
      property characteristics : UInt16 = 0
      property optional_size : UInt16 = 0
      property section_count : UInt16 = 0
      property sections_offset : Int64 = 0
      property image_size : Int64 = 0
      property symbol_table_offset : Int64 = 0
      property symbol_count : UInt32 = 0
      property string_table_offset : Int64 = 0
      property string_table_size : Int64 = 0

      def initialize(@bytes : Bytes)
        parse
      end

      def sections : Array(SectionInfo)
        return [] of SectionInfo unless valid
        sections = [] of SectionInfo
        cursor = 0_i64
        @section_count.to_i.times do |i|
          break if sections.size >= MAX_SECTIONS
          header = @sections_offset + i.to_i64 * 40
          virtual_size = read_u32(header + 8).not_nil!
          raw_size = read_u32(header + 16).not_nil!
          span = virtual_size > raw_size ? virtual_size : raw_size
          layout_offset = cursor
          # Mirror implant/src/bof.c: sections are placed in index order,
          # each 16-byte aligned, because object VirtualAddress fields are 0.
          cursor = (cursor + span.to_i64 + 15) & ~15_i64
          sections << SectionInfo.new(
            section_name(header),
            virtual_size,
            read_u32(header + 12).not_nil!,
            raw_size,
            read_u32(header + 20).not_nil!,
            read_u32(header + 24).not_nil!,
            read_u16(header + 32).not_nil!,
            read_u16(header + 34).not_nil!,
            read_u32(header + 36).not_nil!,
            layout_offset,
          )
        end
        @image_size = cursor
        sections
      end

      def symbols : Array(SymbolInfo)
        return [] of SymbolInfo unless valid
        section_names = sections.map(&.name)
        symbols = [] of SymbolInfo
        index = 0_i64
        while index < @symbol_count.to_i64 && symbols.size < MAX_SYMBOLS
          offset = @symbol_table_offset + index * 18
          break unless offset + 18 <= @bytes.size
          name = symbol_name(offset)
          value = read_u32(offset + 8).not_nil!
          section = read_i16(offset + 12).not_nil!
          section_name = section > 0 && section.to_i <= section_names.size ?
            section_names[section.to_i - 1]? || "" : ""
          type = read_u16(offset + 14).not_nil!
          storage = @bytes[offset.to_i + 16]
          auxiliary = @bytes[offset.to_i + 17]
          symbols << SymbolInfo.new(
            index.to_i, name, section, section_name, value, type, storage,
            BofInfo.storage_name(storage),
          )
          index += 1 + auxiliary.to_i64
        end
        symbols
      end

      def imports : Array(ImportInfo)
        imports = [] of ImportInfo
        symbols.each do |symbol|
          # The implant loader resolves undefined C_EXTERNAL symbols through
          # its fixed table, Beacon shims and system-module scan.
          next unless symbol.section == 0_i16 && symbol.storage == 2_u8
          break if imports.size >= MAX_IMPORTS
          imports << ImportInfo.new(symbol.name, symbol.value, symbol.type)
        end
        imports
      end

      def relocations : Array(RelocationInfo)
        return [] of RelocationInfo unless valid
        symbol_names = {} of Int32 => String
        symbols.each { |symbol| symbol_names[symbol.index] = symbol.name }

        relocations = [] of RelocationInfo
        sections.each do |section|
          count = section.number_of_relocations.to_i64
          offset = section.pointer_to_relocations.to_i64
          next if count == 0
          next unless offset >= 0 && count >= 0 &&
                    offset + count * 10 <= @bytes.size
          count.times do |i|
            break if relocations.size >= MAX_RELOCATIONS
            entry = offset + i.to_i64 * 10
            address = read_u32(entry).not_nil!
            symbol_index = read_u32(entry + 4).not_nil!
            type = read_u16(entry + 8).not_nil!
            relocations << RelocationInfo.new(
              section.name, address, type,
              BofInfo.relocation_name(@machine, type), symbol_index,
              symbol_names[symbol_index.to_i]? || "",
            )
          end
        end
        relocations
      end

      def entry_point : SymbolInfo?
        symbols.find { |symbol| symbol.name == "go" && symbol.section > 0_i16 }
      end

      private def parse
        return unless @bytes.size >= 20
        @machine = read_u16(0).not_nil!
        @section_count = read_u16(2).not_nil!
        @timestamp = read_u32(4).not_nil!
        @symbol_table_offset = read_u32(8).not_nil!.to_i64
        @symbol_count = read_u32(12).not_nil!
        @optional_size = read_u16(16).not_nil!
        @characteristics = read_u16(18).not_nil!

        # Mirror the implant loader's structural checks so the dialog agrees
        # with what bof_run will accept (it only supports x64 objects).
        return if @section_count == 0_u16 || @section_count > 512_u16
        @sections_offset = 20_i64 + @optional_size.to_i64
        return unless @sections_offset + @section_count.to_i64 * 40 <= @bytes.size
        return unless @symbol_table_offset + @symbol_count.to_i64 * 18 <= @bytes.size

        @string_table_offset = @symbol_table_offset + @symbol_count.to_i64 * 18
        return unless @string_table_offset + 4 <= @bytes.size
        @string_table_size = read_u32(@string_table_offset).not_nil!.to_i64
        return unless @string_table_offset + @string_table_size <= @bytes.size
        @valid = true
      end

      private def section_name(header : Int64) : String
        raw = read_bytes(header, 8)
        return "" unless raw

        # A long section name is either "/offset" (MINGW) or a zero first
        # word plus a string-table offset in the second word.
        if raw[0] == '/'.ord.to_u8
          return string_at(decimal_offset(raw[1..]), 256)
        end
        if raw[0] == 0_u8 && raw[1] == 0_u8 && raw[2] == 0_u8 && raw[3] == 0_u8
          offset = read_u32(header + 4)
          return string_at(offset.to_i64, 256) if offset
        end
        read_cstring(header, 8)
      end

      private def symbol_name(offset : Int64) : String
        raw = read_bytes(offset, 8)
        return "" unless raw

        # Long symbol names use a zero first word plus a string-table
        # offset; MINGW file symbols can also use the section-name "/n" form.
        if raw[0] == '/'.ord.to_u8
          return string_at(decimal_offset(raw[1..]), 256)
        end
        if raw[0] == 0_u8 && raw[1] == 0_u8 && raw[2] == 0_u8 && raw[3] == 0_u8
          string_offset = read_u32(offset + 4)
          return string_at(string_offset.to_i64, 256) if string_offset
        end
        read_cstring(offset, 8)
      end

      private def decimal_offset(bytes : Bytes) : Int64
        value = 0_i64
        bytes.each do |byte|
          break if byte < '0'.ord.to_u8 || byte > '9'.ord.to_u8
          value = value * 10 + (byte - '0'.ord.to_u8).to_i64
          break if value > 16 * 1024 * 1024
        end
        value
      end

      private def string_at(offset : Int64, max : Int32) : String
        return "" if offset < 0 || offset >= @string_table_size
        absolute = @string_table_offset + offset
        return "" if absolute + 1 > @bytes.size
        read_cstring(absolute, max)
      end

      private def read_bytes(offset : Int64, size : Int32) : Bytes?
        return nil if offset < 0 || offset + size > @bytes.size
        @bytes[offset.to_i, size]
      end

      private def read_cstring(offset : Int64, max : Int32) : String
        result = [] of UInt8
        position = offset
        while position >= 0 && position < @bytes.size && result.size < max
          byte = @bytes[position]
          break if byte == 0_u8
          result << byte
          position += 1
        end
        clean_string(result)
      end

      private def clean_string(bytes : Bytes) : String
        string = String.new(bytes)
        bytes.each do |byte|
          return "" if byte < 0x20_u8 || byte > 0x7e_u8
        end
        string
      end

      private def clean_string(bytes : Array(UInt8)) : String
        clean_string(Slice.new(bytes.to_unsafe, bytes.size))
      end

      private def read_i16(offset : Int64) : Int16?
        return nil if offset < 0 || offset + 2 > @bytes.size
        IO::ByteFormat::LittleEndian.decode(Int16, @bytes[offset.to_i, 2])
      end

      private def read_u16(offset : Int64) : UInt16?
        return nil if offset < 0 || offset + 2 > @bytes.size
        IO::ByteFormat::LittleEndian.decode(UInt16, @bytes[offset.to_i, 2])
      end

      private def read_u32(offset : Int64) : UInt32?
        return nil if offset < 0 || offset + 4 > @bytes.size
        IO::ByteFormat::LittleEndian.decode(UInt32, @bytes[offset.to_i, 4])
      end
    end
  end
end
