require "json"
require "time"
require "./dotnet_metadata"

module Halite
  # Parses the basic PE surface shown by the client's Dotnet info dialog:
  # headers, sections, directories, imports, exports and CLI metadata. The
  # walk is deliberately bounded — stored files are operator uploads, and a
  # malformed image should degrade to an empty info object rather than fail
  # the request or allocate without limit.
  module DotnetInfo
    MAX_SECTIONS               = 96
    MAX_IMPORT_DLLS            = 256
    MAX_IMPORT_FUNCTIONS       = 1024
    MAX_EXPORTS                = 1024
    MAX_METADATA_STREAMS       = 16
    DIRECTORY_NAMES            = {"export", "import", "resource", "exception", "security", "basereloc", "debug", "architecture", "global_ptr", "tls", "load_config", "bound_import", "iat", "delay_import", "com_descriptor"}

    record SectionInfo, name : String, virtual_address : UInt32,
      virtual_size : UInt32, size_of_raw_data : UInt32,
      pointer_to_raw_data : UInt32, characteristics : UInt32

    record DirectoryInfo, name : String, virtual_address : UInt32, size : UInt32

    record DirectoryRef, virtual_address : UInt32, size : UInt32

    record ImportInfo, dll : String, functions : Array(String)

    record ExportInfo, name : String, ordinal : Int32, function_rva : UInt32

    record CliInfo, clr_version : String, metadata_version : String?,
      metadata_rva : UInt32, metadata_size : UInt32,
      metadata_major : UInt16, metadata_minor : UInt16,
      flags : UInt32, entry_point_token : UInt32,
      streams : Array(String)

    def self.to_json(json : JSON::Builder, bytes : Bytes)
      image = Image.new(bytes)
      unless image.valid
        return json.object { json.field "valid", false }
      end

      # Gather everything before opening the JSON object: a malformed image
      # can only produce {"valid": false}, never a half-written document.
      directories = image.directories
      sections = image.sections
      imports = image.imports
      exports = image.exports
      export_name = image.export_name
      dotnet = image.dotnet_metadata

      json.object do
        json.field "valid", true
        json.field "managed", image.managed?
        json.field "machine", machine_name(image.machine)
        json.field "machine_raw", image.machine
        json.field "optional_format", image.pe32_plus? ? "PE32+" : "PE32"
        json.field "file_characteristics", image.file_characteristics
        json.field "timestamp", image.timestamp
        json.field "timestamp_utc", timestamp_text(image.timestamp)
        json.field "entry_point_rva", image.entry_point_rva
        json.field "image_base", image.image_base
        json.field "size_of_image", image.size_of_image
        json.field "size_of_headers", image.size_of_headers
        json.field "subsystem", image.subsystem
        json.field "subsystem_name", subsystem_name(image.subsystem)
        json.field "dll_characteristics", image.dll_characteristics
        json.field "number_of_sections", sections.size

        json.field "directories" do
          json.array do
            directories.each do |directory|
              json.object do
                json.field "name", directory.name
                json.field "virtual_address", directory.virtual_address
                json.field "size", directory.size
              end
            end
          end
        end

        json.field "sections" do
          json.array do
            sections.each do |section|
              json.object do
                json.field "name", section.name
                json.field "virtual_address", section.virtual_address
                json.field "virtual_size", section.virtual_size
                json.field "size_of_raw_data", section.size_of_raw_data
                json.field "pointer_to_raw_data", section.pointer_to_raw_data
                json.field "characteristics", section.characteristics
              end
            end
          end
        end

        json.field "imports" do
          json.array do
            imports.each do |import|
              json.object do
                json.field "dll", import.dll
                json.field "functions" do
                  json.array do
                    import.functions.each { |name| json.scalar(name) }
                  end
                end
              end
            end
          end
        end

        json.field "exports" do
          json.object do
            json.field "name", export_name
            json.field "functions" do
              json.array do
                exports.each do |export|
                  json.object do
                    json.field "name", export.name
                    json.field "ordinal", export.ordinal
                    json.field "function_rva", export.function_rva
                  end
                end
              end
            end
          end
        end

        if dotnet
          json.field "dotnet" do
            json.object do
              json.field "clr_version", dotnet.clr_version
              json.field "metadata_version", dotnet.metadata_version
              json.field "metadata_rva", dotnet.metadata_rva
              json.field "metadata_size", dotnet.metadata_size
              json.field "metadata_major", dotnet.metadata_major
              json.field "metadata_minor", dotnet.metadata_minor
              json.field "flags", dotnet.flags
              json.field "entry_point_token", dotnet.entry_point_token
              json.field "streams" do
                json.array do
                  dotnet.streams.each { |stream| json.scalar(stream) }
                end
              end
            end
          end
        else
          json.field "dotnet" do
            json.null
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

    private def self.subsystem_name(subsystem : UInt16) : String
      case subsystem
      when 1_u16  then "native"
      when 2_u16  then "Windows GUI"
      when 3_u16  then "Windows console"
      when 5_u16  then "OS/2 console"
      when 7_u16  then "POSIX console"
      when 9_u16  then "Windows CE"
      when 10_u16 then "EFI application"
      else "unknown"
      end
    end

    private def self.timestamp_text(timestamp : UInt32) : String?
      return nil if timestamp == 0_u32
      Time.unix(timestamp.to_i64).to_rfc3339
    rescue ArgumentError
      nil
    end

    # A bounds-checked view of one stored PE image. Every reader returns nil
    # for a truncated field; RVA resolution checks the containing section.
    private class Image
      property valid : Bool = false
      property pe_offset : Int64 = 0
      property optional_offset : Int64 = 0
      property optional_size : Int64 = 0
      property sections_offset : Int64 = 0
      property section_count : UInt16 = 0
      property data_directories_offset : Int64 = 0
      property magic : UInt16 = 0
      property machine : UInt16 = 0
      property file_characteristics : UInt16 = 0
      property timestamp : UInt32 = 0
      property entry_point_rva : UInt32 = 0
      property image_base : UInt64 = 0
      property size_of_image : UInt32 = 0
      property size_of_headers : UInt32 = 0
      property subsystem : UInt16 = 0
      property dll_characteristics : UInt16 = 0

      def initialize(@bytes : Bytes)
        parse
      end

      def pe32_plus? : Bool
        magic == 0x020b_u16
      end

      def managed? : Bool
        directory(14).virtual_address > 0_u32
      end

      private def parse
        return unless @bytes.size >= 64
        return unless @bytes[0, 2] == Bytes[0x4d, 0x5a]

        pe_offset_value = read_u32(0x3c)
        return unless pe_offset_value
        @pe_offset = pe_offset_value.to_i64
        return unless @pe_offset + 24 <= @bytes.size
        return unless @bytes[@pe_offset.to_i, 4] == Bytes[0x50, 0x45, 0x00, 0x00]

        optional_size = read_u16(@pe_offset + 20)
        return unless optional_size
        @optional_size = optional_size.to_i64
        @optional_offset = @pe_offset + 24
        return unless @optional_offset + @optional_size <= @bytes.size

        @magic = read_u16(@optional_offset).not_nil!
        return unless @magic == 0x010b_u16 || @magic == 0x020b_u16
        @machine = read_u16(@pe_offset + 4).not_nil!
        @section_count = read_u16(@pe_offset + 6).not_nil!
        @timestamp = read_u32(@pe_offset + 8).not_nil!
        @file_characteristics = read_u16(@pe_offset + 22).not_nil!

        number_of_rvas = read_u32(rva_count_offset).not_nil!
        return unless number_of_rvas >= 15
        @data_directories_offset = data_directory_offset
        return unless @data_directories_offset + 15 * 8 <= @optional_offset + @optional_size

        @entry_point_rva = read_u32(@optional_offset + 16).not_nil!
        @image_base = pe32_plus? ? read_u64(@optional_offset + 24).not_nil!.to_u64 : read_u32(@optional_offset + 28).not_nil!.to_u64
        @size_of_image = read_u32(@optional_offset + 56).not_nil!
        @size_of_headers = read_u32(@optional_offset + 60).not_nil!
        @subsystem = read_u16(@optional_offset + 68).not_nil!
        @dll_characteristics = read_u16(@optional_offset + 70).not_nil!

        @sections_offset = @optional_offset + @optional_size
        return unless @sections_offset + @section_count.to_i64 * 40 <= @bytes.size
        @valid = true
      end

      private def rva_count_offset : Int64
        pe32_plus? ? @optional_offset + 108 : @optional_offset + 92
      end

      private def data_directory_offset : Int64
        pe32_plus? ? @optional_offset + 112 : @optional_offset + 96
      end

      def directory(index : Int) : DirectoryRef
        offset = @data_directories_offset + index * 8
        DirectoryRef.new(read_u32(offset).not_nil!, read_u32(offset + 4).not_nil!)
      end

      def directories : Array(DirectoryInfo)
        return [] of DirectoryInfo unless valid
        directories = [] of DirectoryInfo
        DIRECTORY_NAMES.each_with_index do |name, index|
          entry = directory(index)
          next if entry.virtual_address == 0_u32
          directories << DirectoryInfo.new(name, entry.virtual_address, entry.size)
        end
        directories
      end

      def sections : Array(SectionInfo)
        return [] of SectionInfo unless valid
        sections = [] of SectionInfo
        @section_count.to_i.times do |i|
          break if sections.size >= MAX_SECTIONS
          header = @sections_offset + i.to_i64 * 40
          sections << SectionInfo.new(
            clean_string(read_cstring(header, 8)),
            read_u32(header + 12).not_nil!,
            read_u32(header + 8).not_nil!,
            read_u32(header + 16).not_nil!,
            read_u32(header + 20).not_nil!,
            read_u32(header + 36).not_nil!,
          )
        end
        sections
      end

      def imports : Array(ImportInfo)
        return [] of ImportInfo unless valid
        import_directory = directory(1)
        return [] of ImportInfo if import_directory.virtual_address == 0_u32
        offset = rva_to_offset(import_directory.virtual_address)
        return [] of ImportInfo unless offset

        imports = [] of ImportInfo
        entry_size = pe32_plus? ? 8 : 4
        MAX_IMPORT_DLLS.times do |i|
          descriptor = offset + i.to_i64 * 20
          name_rva = read_u32(descriptor + 12).not_nil!
          first_thunk = read_u32(descriptor + 16).not_nil!
          original_first_thunk = read_u32(descriptor).not_nil!
          break if name_rva == 0_u32 && first_thunk == 0_u32

          functions = [] of String
          thunk_rva = original_first_thunk != 0_u32 ? original_first_thunk : first_thunk
          if thunk_rva != 0_u32
            thunk_offset = rva_to_offset(thunk_rva)
            if thunk_offset
              MAX_IMPORT_FUNCTIONS.times do |j|
                thunk = thunk_offset + j.to_i64 * entry_size
                value = read_u32(thunk).not_nil!
                break if value == 0_u32
                if value & 0x8000_0000_u32 != 0_u32
                  functions << "ordinal:#{value & 0xffff_u32}"
                else
                  function_name = clean_string(read_cstring(rva_to_offset(value & 0x7fff_ffff_u32) || 0_i64, 256))
                  functions << (function_name.empty? ? "ordinal:#{value & 0xffff_u32}" : function_name)
                end
              end
            end
          end
          imports << ImportInfo.new(clean_string(read_cstring(rva_to_offset(name_rva) || 0_i64, 256)), functions)
        end
        imports
      end

      def export_name : String
        return "" unless valid
        export_directory = directory(0)
        return "" if export_directory.virtual_address == 0_u32
        offset = rva_to_offset(export_directory.virtual_address)
        return "" unless offset
        clean_string(read_cstring(rva_to_offset(read_u32(offset + 12).not_nil!) || 0_i64, 256))
      end

      def exports : Array(ExportInfo)
        return [] of ExportInfo unless valid
        export_directory = directory(0)
        return [] of ExportInfo if export_directory.virtual_address == 0_u32
        offset = rva_to_offset(export_directory.virtual_address)
        return [] of ExportInfo unless offset

        base = read_u32(offset + 16).not_nil!
        number_of_names = read_u32(offset + 24).not_nil!
        address_of_functions = read_u32(offset + 28).not_nil!
        address_of_names = read_u32(offset + 32).not_nil!
        address_of_ordinals = read_u32(offset + 36).not_nil!
        functions_offset = rva_to_offset(address_of_functions)
        names_offset = rva_to_offset(address_of_names)
        ordinals_offset = rva_to_offset(address_of_ordinals)
        return [] of ExportInfo unless functions_offset && names_offset && ordinals_offset

        exports = [] of ExportInfo
        number_of_names.to_i.times do |i|
          break if exports.size >= MAX_EXPORTS
          name_offset = names_offset + i.to_i64 * 4
          ordinal_offset = ordinals_offset + i.to_i64 * 2
          name_rva = read_u32(name_offset).not_nil!
          ordinal_index = read_u16(ordinal_offset).not_nil!
          function_rva = read_u32(functions_offset + ordinal_index.to_i64 * 4).not_nil!
          name = clean_string(read_cstring(rva_to_offset(name_rva) || 0_i64, 256))
          name = "ordinal:#{base.to_i64 + ordinal_index.to_i64}" if name.empty?
          exports << ExportInfo.new(name, (base.to_i64 + ordinal_index.to_i64).to_i, function_rva)
        end
        exports
      end

      def dotnet_metadata : CliInfo?
        return nil unless valid
        cli_directory = directory(14)
        return nil if cli_directory.virtual_address == 0_u32
        cli_offset = rva_to_offset(cli_directory.virtual_address)
        return nil unless cli_offset && cli_offset + 72 <= @bytes.size

        metadata_rva = read_u32(cli_offset + 8).not_nil!
        metadata_size = read_u32(cli_offset + 12).not_nil!
        return nil if metadata_size < 20
        metadata_offset = rva_to_offset(metadata_rva)
        return nil unless metadata_offset && metadata_offset + metadata_size.to_i64 <= @bytes.size
        metadata = @bytes[metadata_offset.to_i, metadata_size.to_i]
        return nil unless read_u32(metadata_offset).not_nil! == 0x424a5342_u32

        # CrystalPE decodes the metadata root; the bounds above guarantee its
        # version-string and stream-header reads stay inside the blob.
        parsed = CrystalPE::DotNetMetadataHeader.from_bytes(metadata)
        version_length = parsed.version_string_length.to_i64
        return nil if version_length <= 0 || version_length > metadata_size.to_i64 - 20
        version = clean_string(read_cstring(metadata_offset + 16, version_length.to_i))
        return nil if version.empty?

        streams = [] of String
        cursor = 16 + version_length + 4
        MAX_METADATA_STREAMS.times do
          break if streams.size >= parsed.number_of_streams
          break unless cursor + 8 <= metadata_size.to_i
          offset_value = IO::ByteFormat::LittleEndian.decode(UInt32, metadata[cursor, 4])
          size = IO::ByteFormat::LittleEndian.decode(UInt32, metadata[cursor + 4, 4])
          name, padded_length = read_padded_string(metadata_offset + cursor + 8, 256)
          streams << name unless name.empty?
          cursor += 8 + padded_length
          break if offset_value == 0 && size == 0
        end

        major = read_u16(cli_offset + 4).not_nil!
        minor = read_u16(cli_offset + 6).not_nil!
        CliInfo.new(
          "v#{major}.#{minor}",
          version,
          metadata_rva,
          metadata_size,
          read_u16(metadata_offset + 4).not_nil!.to_u16,
          read_u16(metadata_offset + 6).not_nil!.to_u16,
          read_u32(cli_offset + 16).not_nil!,
          read_u32(cli_offset + 20).not_nil!,
          streams,
        )
      end

      private def rva_to_offset(rva : UInt32) : Int64?
        return nil unless valid
        return rva.to_i64 if size_of_headers > 0 && rva < size_of_headers && rva.to_i64 < @bytes.size
        @section_count.to_i.times do |i|
          header = @sections_offset + i.to_i64 * 40
          virtual_size = read_u32(header + 8).not_nil!
          virtual_address = read_u32(header + 12).not_nil!
          raw_size = read_u32(header + 16).not_nil!
          raw_pointer = read_u32(header + 20).not_nil!
          span = virtual_size > raw_size ? virtual_size : raw_size
          delta = rva.to_i64 - virtual_address.to_i64
          next unless delta >= 0 && delta < span.to_i64 && delta < raw_size.to_i64
          offset = raw_pointer.to_i64 + delta
          return offset if offset >= 0 && offset < @bytes.size
        end
        nil
      end

      private def read_padded_string(offset : Int64, max : Int32) : Tuple(String, Int32)
        result = [] of UInt8
        position = offset
        while position >= 0 && position < @bytes.size && result.size < max
          byte = @bytes[position]
          break if byte == 0_u8
          result << byte
          position += 1
        end
        # The name field includes its NUL and is padded to a 4-byte boundary.
        padded_length = (result.size + 1 + 3) & ~3
        {clean_string(result), padded_length}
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

      private def clean_string(string : String) : String
        string
      end

      private def read_u16(offset : Int64) : UInt16?
        return nil if offset < 0 || offset + 2 > @bytes.size
        IO::ByteFormat::LittleEndian.decode(UInt16, @bytes[offset.to_i, 2])
      end

      private def read_u32(offset : Int64) : UInt32?
        return nil if offset < 0 || offset + 4 > @bytes.size
        IO::ByteFormat::LittleEndian.decode(UInt32, @bytes[offset.to_i, 4])
      end

      private def read_u64(offset : Int64) : UInt64?
        return nil if offset < 0 || offset + 8 > @bytes.size
        IO::ByteFormat::LittleEndian.decode(UInt64, @bytes[offset.to_i, 8])
      end

    end
  end
end
