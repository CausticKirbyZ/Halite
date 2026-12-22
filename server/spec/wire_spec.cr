require "./spec_helper"
require "./wire_frames"

# Protocol-level tests: the two hand-maintained copies of the tag/enum tables
# (implant/src/wire.h and src/wire.cr) are pinned together by parsing the
# header at test time, plus codec round-trips and the args -> TK_* mapping.
WIRE_H = File.expand_path(File.join(__DIR__, "..", "..", "implant", "src", "wire.h"))

# WIRE_* constants with no server-side counterpart (framing character
# literals and a writer-implementation detail).
HEADER_ONLY = %w[WIRE_MAGIC_0 WIRE_MAGIC_1 WIRE_MAGIC_2 WIRE_MAX_DEPTH]

# The server's copy of every tag constant, keyed by the C name it must equal.
# Two-way pinned: a constant here without a #define in wire.h fails, and so
# does a #define there without a counterpart here.
def wire_cr_tags : Hash(String, UInt64)
  {
    "WIRE_VERSION"    => NewC2::Wire::VERSION.to_u64,
    "WIRE_HEADER_LEN" => NewC2::Wire::HEADER_LEN.to_u64,

    "WIRE_KIND_CHECKIN"  => NewC2::Wire::KIND_CHECKIN.to_u64,
    "WIRE_KIND_RESPONSE" => NewC2::Wire::KIND_RESPONSE.to_u64,

    "WIRE_CI_AGENT_ID"   => NewC2::Wire::CI_AGENT_ID.to_u64,
    "WIRE_CI_KEY"        => NewC2::Wire::CI_KEY.to_u64,
    "WIRE_CI_PAYLOAD_ID" => NewC2::Wire::CI_PAYLOAD_ID.to_u64,
    "WIRE_CI_OS_INFO"    => NewC2::Wire::CI_OS_INFO.to_u64,
    "WIRE_CI_UPLOAD"     => NewC2::Wire::CI_UPLOAD.to_u64,
    "WIRE_CI_RESULT"     => NewC2::Wire::CI_RESULT.to_u64,
    "WIRE_CI_RELAY"      => NewC2::Wire::CI_RELAY.to_u64,

    "WIRE_RS_SLEEP"    => NewC2::Wire::RS_SLEEP.to_u64,
    "WIRE_RS_JITTER"   => NewC2::Wire::RS_JITTER.to_u64,
    "WIRE_RS_AGENT_ID" => NewC2::Wire::RS_AGENT_ID.to_u64,
    "WIRE_RS_KEY"      => NewC2::Wire::RS_KEY.to_u64,
    "WIRE_RS_TASK"     => NewC2::Wire::RS_TASK.to_u64,
    "WIRE_RS_ACK"      => NewC2::Wire::RS_ACK.to_u64,
    "WIRE_RS_ERROR"    => NewC2::Wire::RS_ERROR.to_u64,
    "WIRE_RS_RELAY"    => NewC2::Wire::RS_RELAY.to_u64,

    "WIRE_REL_ID"    => NewC2::Wire::REL_ID.to_u64,
    "WIRE_REL_FRAME" => NewC2::Wire::REL_FRAME.to_u64,

    "WIRE_OS_HOSTNAME"  => NewC2::Wire::OS_HOSTNAME.to_u64,
    "WIRE_OS_USERNAME"  => NewC2::Wire::OS_USERNAME.to_u64,
    "WIRE_OS_NAME"      => NewC2::Wire::OS_NAME.to_u64,
    "WIRE_OS_ARCH"      => NewC2::Wire::OS_ARCH.to_u64,
    "WIRE_OS_PID"       => NewC2::Wire::OS_PID.to_u64,
    "WIRE_OS_PPID"      => NewC2::Wire::OS_PPID.to_u64,
    "WIRE_OS_EXE"       => NewC2::Wire::OS_EXE.to_u64,
    "WIRE_OS_UPTIME"    => NewC2::Wire::OS_UPTIME.to_u64,
    "WIRE_OS_INTEGRITY" => NewC2::Wire::OS_INTEGRITY.to_u64,

    "WIRE_RES_TASK_ID"  => NewC2::Wire::RES_TASK_ID.to_u64,
    "WIRE_RES_STATUS"   => NewC2::Wire::RES_STATUS.to_u64,
    "WIRE_RES_EXIT"     => NewC2::Wire::RES_EXIT.to_u64,
    "WIRE_RES_STDOUT"   => NewC2::Wire::RES_STDOUT.to_u64,
    "WIRE_RES_STDERR"   => NewC2::Wire::RES_STDERR.to_u64,
    "WIRE_RES_DATA"     => NewC2::Wire::RES_DATA.to_u64,
    "WIRE_RES_FILENAME" => NewC2::Wire::RES_FILENAME.to_u64,

    "WIRE_RESULT_DONE"   => NewC2::Wire::RESULT_DONE.to_u64,
    "WIRE_RESULT_FAILED" => NewC2::Wire::RESULT_FAILED.to_u64,

    "WIRE_UP_TASK_ID" => NewC2::Wire::UP_TASK_ID.to_u64,
    "WIRE_UP_OFFSET"  => NewC2::Wire::UP_OFFSET.to_u64,
    "WIRE_UP_TOTAL"   => NewC2::Wire::UP_TOTAL.to_u64,
    "WIRE_UP_DATA"    => NewC2::Wire::UP_DATA.to_u64,

    "WIRE_ACK_TASK_ID"  => NewC2::Wire::ACK_TASK_ID.to_u64,
    "WIRE_ACK_STATUS"   => NewC2::Wire::ACK_STATUS.to_u64,
    "WIRE_ACK_RECEIVED" => NewC2::Wire::ACK_RECEIVED.to_u64,

    "WIRE_ACK_STATUS_RECEIVED" => NewC2::Wire::ACK_STATUS_RECEIVED.to_u64,
    "WIRE_ACK_STATUS_COMPLETE" => NewC2::Wire::ACK_STATUS_COMPLETE.to_u64,

    "WIRE_TK_TASK_ID" => NewC2::Wire::TK_TASK_ID.to_u64,
    "WIRE_TK_TYPE"    => NewC2::Wire::TK_TYPE.to_u64,
    "WIRE_TK_PATH"    => NewC2::Wire::TK_PATH.to_u64,
    "WIRE_TK_ARG"     => NewC2::Wire::TK_ARG.to_u64,
    "WIRE_TK_DATA"    => NewC2::Wire::TK_DATA.to_u64,
    "WIRE_TK_FLAGS"   => NewC2::Wire::TK_FLAGS.to_u64,
    "WIRE_TK_PID"     => NewC2::Wire::TK_PID.to_u64,
    "WIRE_TK_SECONDS" => NewC2::Wire::TK_SECONDS.to_u64,
    "WIRE_TK_JITTER"  => NewC2::Wire::TK_JITTER.to_u64,
    "WIRE_TK_QUALITY" => NewC2::Wire::TK_QUALITY.to_u64,

    "WIRE_UPLOAD_OVERWRITE" => NewC2::Wire::UPLOAD_OVERWRITE.to_u64,
    "WIRE_UPLOAD_HIDDEN"    => NewC2::Wire::UPLOAD_HIDDEN.to_u64,
    "WIRE_SCREENSHOT_JPEG"  => NewC2::Wire::SCREENSHOT_JPEG.to_u64,

    "WIRE_TASK_INVALID" => NewC2::Wire::TASK_INVALID.to_u64,
  }
end

# WIRE_* constants from wire.h: "#define" lines plus the bare `enum { ... }`
# members (the WIRE_KIND_* pair lives in an enum, not a #define). Hex or
# decimal. WIRE_TASK_* enum members are excluded — the task-enum test pins
# those against TASK_TYPES.
def wire_h_defines : Hash(String, UInt64)
  defines = {} of String => UInt64
  in_enum = false
  File.read(WIRE_H).each_line do |line|
    in_enum = true if line.includes?("enum {")
    in_enum = false if in_enum && line.lstrip.starts_with?('}')
    name = nil
    raw = nil
    if match = line.match(/^\s*#define\s+(WIRE_\w+)\s+(0[xX][0-9a-fA-F]+|\d+)/)
      name, raw = match[1], match[2]
    elsif in_enum && (match = line.match(/^\s*(WIRE_\w+)\s*=\s*(0[xX][0-9a-fA-F]+|\d+)/))
      # Enum members only: the WIRE_TASK_* type codes are pinned separately
      # against TASK_TYPES (WIRE_TASK_INVALID is a #define and stays here).
      next if match[1].starts_with?("WIRE_TASK_")
      name, raw = match[1], match[2]
    end
    next unless name && raw
    defines[name] =
      if raw.starts_with?("0x") || raw.starts_with?("0X")
        raw[2..].to_u64(16) # base-16 parse wants the prefix stripped
      else
        raw.to_u64
      end
  end
  defines
end

# Task-type enum members ("WIRE_TASK_SYSINFO = 0" ... inside the
# typedef enum block), as (short name, value) — short = the part after
# WIRE_TASK_ (SYSINFO, ENUM_DIR, COUNT, ...).
def wire_h_task_enum : Array(Tuple(String, UInt64))
  members = [] of Tuple(String, UInt64)
  in_enum = false
  File.read(WIRE_H).each_line do |line|
    in_enum = true if line.includes?("typedef enum")
    if in_enum && (match = line.match(/^\s*(WIRE_TASK_\w+)\s*=\s*(\d+)/))
      members << {match[1][10..], match[2].to_u64}
    end
    in_enum = false if in_enum && line.includes?("} wire_task_type;")
  end
  members
end

describe NewC2::Wire do
  it "pins every WIRE_* tag in wire.h to its Wire:: counterpart, both ways" do
    header = wire_h_defines
    expected = wire_cr_tags

    expected.each do |name, value|
      header[name]?.should_not be_nil,
        "Wire::#{name.sub(/^WIRE_/, "")} has no #define in wire.h"
      header[name].should(eq(value),
        "#{name}: wire.h says #{header[name]}, wire.cr says #{value}")
    end
    header.each_key do |name|
      next if HEADER_ONLY.includes?(name)
      expected.has_key?(name).should be_true,
        "wire.h defines #{name} but wire.cr has no counterpart"
    end
    expected.size.should be > 40 # the table is not empty
  end

  it "pins the frame magic and version bytes" do
    frame = NewC2::Wire.frame(NewC2::Wire::KIND_RESPONSE, Bytes.empty)
    frame[0, 3].should eq Bytes[78_u8, 67_u8, 50_u8] # "NC2"
    frame[3].should eq NewC2::Wire::VERSION
    frame[4].should eq NewC2::Wire::KIND_RESPONSE
  end

  it "pins the task type enum to TASK_TYPES" do
    NewC2::Wire::TASK_TYPES.size.should eq NewC2::Wire::TASK_COUNT
    wire_h_task_enum.each do |(short, index)|
      if short == "COUNT"
        NewC2::Wire::TASK_TYPES.size.should eq index
      else
        # The C name lowercased IS the REST type name (ENUM_DIR -> enum_dir).
        NewC2::Wire.task_type_name(index.to_i).should(eq(short.downcase),
          "wire.h WIRE_TASK_#{short} = #{index} but TASK_TYPES[#{index}] differs")
      end
    end
    # Every server-side TASK_* code agrees with its enum slot, too.
    {
      "SYSINFO"    => NewC2::Wire::TASK_SYSINFO,
      "SHELL"      => NewC2::Wire::TASK_SHELL,
      "POWERSHELL" => NewC2::Wire::TASK_POWERSHELL,
      "EXEC"       => NewC2::Wire::TASK_EXEC,
      "DIR"        => NewC2::Wire::TASK_DIR,
      "ENUM_DIR"   => NewC2::Wire::TASK_ENUM_DIR,
      "TYPE"       => NewC2::Wire::TASK_TYPE,
      "DOWNLOAD"   => NewC2::Wire::TASK_DOWNLOAD,
      "UPLOAD"     => NewC2::Wire::TASK_UPLOAD,
      "PS"         => NewC2::Wire::TASK_PS,
      "PRIVS"      => NewC2::Wire::TASK_PRIVS,
      "CD"         => NewC2::Wire::TASK_CD,
      "SCREENSHOT" => NewC2::Wire::TASK_SCREENSHOT,
      "SPAWN"      => NewC2::Wire::TASK_SPAWN,
      "SPAWNAS"    => NewC2::Wire::TASK_SPAWNAS,
      "SLEEP"      => NewC2::Wire::TASK_SLEEP,
      "KILL"       => NewC2::Wire::TASK_KILL,
      "INJECT"     => NewC2::Wire::TASK_INJECT,
      "KILLPROC"   => NewC2::Wire::TASK_KILLPROC,
      "DEL"        => NewC2::Wire::TASK_DEL,
      "KEYLOG"     => NewC2::Wire::TASK_KEYLOG,
      "PIVOT"      => NewC2::Wire::TASK_PIVOT,
      "BOF"        => NewC2::Wire::TASK_BOF,
      "DOTNET"     => NewC2::Wire::TASK_DOTNET,
      "TOKEN"      => NewC2::Wire::TASK_TOKEN,
    }.each do |short, code|
      NewC2::Wire.task_type_name(code.to_i).should eq short.downcase
    end
    NewC2::Wire::TASK_TYPES.size.should eq 25
  end

  it "round-trips frames and bodies" do
    body = NewC2::Wire::Writer.new.tap do |w|
      w.put_str NewC2::Wire::CI_AGENT_ID, "agent-1"
      w.put_u64 NewC2::Wire::CI_PAYLOAD_ID, 7_u64
    end.to_slice
    kind, payload =
      NewC2::Wire.parse_frame(NewC2::Wire.frame(NewC2::Wire::KIND_CHECKIN, body))
    kind.should eq NewC2::Wire::KIND_CHECKIN
    payload.should eq body
    checkin = NewC2::Wire.parse_checkin(payload)
    checkin.agent_id.should eq "agent-1"
    checkin.key.should be_nil
    checkin.payload_id.should eq 7_u64
    checkin.results.should be_empty
    checkin.upload.should be_nil
  end

  it "round-trips a full response with tasks, acks and issued identity" do
    tasks = [
      task_fixture(101_i64, "shell", JSON.parse(%({"command":"whoami"}))),
      task_fixture(102_i64, "exec",
        JSON.parse(%({"path":"/bin/sh","args":["-c","id"]}))),
    ]
    ack = NewC2::Wire::UploadAck.new(101_i64, NewC2::Wire::ACK_STATUS_COMPLETE,
      4096_i64)
    body = NewC2::Wire.build_response(30, 20, tasks, ack, {"agent-9", "key-9"})

    info = NewC2::Wire.parse_checkin_reply(body)
    info.sleep.should eq 30
    info.jitter.should eq 20
    info.agent_id.should eq "agent-9"
    info.key.should eq "key-9"
    info.error.should be_nil
    info.tasks.size.should eq 2

    shell = parse_task_record(info.tasks[0])
    shell.id.should eq 101_i64
    shell.type.should eq "shell"
    shell.path.should eq "whoami"

    exec = parse_task_record(info.tasks[1])
    exec.id.should eq 102_i64
    exec.type.should eq "exec"
    exec.path.should eq "/bin/sh"
    exec.args.should eq ["-c", "id"]

    info.acks.size.should eq 1
    info.acks[0].task_id.should eq 101_i64
    info.acks[0].status.should eq NewC2::Wire::ACK_STATUS_COMPLETE
    info.acks[0].received.should eq 4096_i64
  end

  it "maps every task type's args to the documented TK_* fields" do
    # One representative task per type; assertions mirror the mapping table
    # in docs/protocol.md (args -> TK_*).
    cases = {
      "shell"      => JSON.parse(%({"command":"id"})),
      "powershell" => JSON.parse(%({"command":"Get-NetTCPConnection"})),
      "exec"       => JSON.parse(%({"path":"/usr/bin/env","args":["--version"]})),
      "spawn"      => JSON.parse(%({"path":"cmd.exe","args":["/c","dir"]})),
      "dir"        => JSON.parse(%({"path":"/tmp"})),
      "enum_dir"   => JSON::Any.new({} of String => JSON::Any),
      "type"       => JSON.parse(%({"path":"/etc/hosts"})),
      "cd"         => JSON.parse(%({"path":"/var/log"})),
      "download"   => JSON.parse(%({"path":"/etc/shadow"})),
      "upload"     => JSON.parse(%({"path":"/tmp/x","data_b64":"AAECAw==","overwrite":true,"hidden":true})),
      "screenshot" => JSON.parse(%({"format":"jpeg","quality":80})),
      "spawnas"    => JSON.parse(%({"pid":1234,"path":"notepad.exe","args":["note.txt"]})),
      "sleep"      => JSON.parse(%({"seconds":45,"jitter":10})),
      # data_b64 source (client-shipped blob); the payload_id source
      # reads the build dir and needs a configured server.
      "inject"   => JSON.parse(%({"method":"createremotethread","pid":4242,"data_b64":"AQID"})),
      "killproc" => JSON.parse(%({"pid":4321})),
      "del"      => JSON.parse(%({"path":"C:/Users/op/notes.txt"})),
      # action rides TK_PATH; interval reuses TK_SECONDS and the buffer
      # cap reuses TK_QUALITY (plain u32 slots, per task type).
      "keylog" => JSON.parse(%({"action":"start","interval":60,"max":131072})),
      # bind rides TK_PATH; the port REUSES TK_PID (same precedent).
      "pivot" => JSON.parse(%({"port":4444,"bind":"10.0.0.5"})),
      # data_b64 source (client-shipped object); the bof_id source reads
      # the bofs table and needs a configured server. argv rides the
      # repeated TK_ARG list.
      "bof" => JSON.parse(%({"data_b64":"AQID","args":["-t","gain"]})),
      # mode rides TK_PATH (the keylog/pivot precedent); data_b64 source
      # (the dotnet_id source reads the dotnets table and needs a
      # configured server). argv rides the repeated TK_ARG list.
      "dotnet" => JSON.parse(%({"mode":"inline","data_b64":"AQID","args":["-t","gain"]})),
      # action rides TK_PATH (the keylog precedent); the slot/pid REUSES
      # TK_PID (1-based) and the optional label the first TK_ARG slot.
      "token" => JSON.parse(%({"action":"impersonate","slot":3})),
    }
    cases.each_with_index do |(type, args), i|
      task = task_fixture((200 + i).to_i64, type, args)
      parsed = parse_task_record(NewC2::Wire.task_record(task))
      parsed.id.should eq task.id
      parsed.type.should eq type

      case type
      when "shell", "powershell"
        parsed.path.should eq args["command"].as_s
        parsed.args.should be_empty
      when "exec", "spawn"
        parsed.path.should eq args["path"].as_s
        parsed.args.should eq args["args"].as_a.map(&.as_s)
      when "dir", "type", "cd", "download", "del"
        parsed.path.should eq args["path"].as_s
      when "enum_dir"
        parsed.path.should be_nil
      when "upload"
        parsed.path.should eq "/tmp/x"
        parsed.data.should eq Bytes[0x00, 0x01, 0x02, 0x03] # RAW, no base64
        parsed.flags.should eq(NewC2::Wire::UPLOAD_OVERWRITE |
                               NewC2::Wire::UPLOAD_HIDDEN)
      when "screenshot"
        parsed.flags.should eq NewC2::Wire::SCREENSHOT_JPEG
        parsed.quality.should eq 80_u32
      when "spawnas"
        parsed.pid.should eq 1234_u32
        parsed.path.should eq "notepad.exe"
        parsed.args.should eq ["note.txt"]
      when "sleep"
        parsed.seconds.should eq 45_u32
        parsed.jitter.should eq 10_u32
      when "inject"
        parsed.path.should eq "createremotethread" # method rides TK_PATH
        parsed.pid.should eq 4242_u32
        parsed.data.should eq Bytes[0x01, 0x02, 0x03] # RAW, no base64
      when "killproc"
        parsed.pid.should eq 4321_u32
        parsed.path.should be_nil
      when "keylog"
        parsed.path.should eq "start"       # the action rides TK_PATH
        parsed.seconds.should eq 60_u32     # interval reuses TK_SECONDS
        parsed.quality.should eq 131072_u32 # max reuses TK_QUALITY
      when "pivot"
        parsed.path.should eq "10.0.0.5" # bind rides TK_PATH
        parsed.pid.should eq 4444_u32    # port reuses TK_PID
      when "bof"
        parsed.path.should be_nil
        parsed.data.should eq Bytes[0x01, 0x02, 0x03] # RAW, no base64
        parsed.args.should eq ["-t", "gain"]
      when "dotnet"
        parsed.path.should eq "inline"                # the mode rides TK_PATH
        parsed.data.should eq Bytes[0x01, 0x02, 0x03] # RAW, no base64
        parsed.args.should eq ["-t", "gain"]
      when "token"
        parsed.path.should eq "impersonate" # the action rides TK_PATH
        parsed.pid.should eq 3_u32          # the slot reuses TK_PID
        parsed.args.should be_empty
      end
    end

    # Argument-less types ship id + type only.
    ["sysinfo", "ps", "privs", "kill"].each do |type|
      parsed = parse_task_record(NewC2::Wire.task_record(
        task_fixture(300_i64, type, JSON::Any.new({} of String => JSON::Any))))
      parsed.id.should eq 300_i64
      parsed.type.should eq type
      parsed.path.should be_nil
      parsed.args.should be_empty
    end

    # A PNG screenshot ships no flags TLV at all.
    parsed = parse_task_record(NewC2::Wire.task_record(
      task_fixture(301_i64, "screenshot", JSON.parse(%({"format":"png"})))))
    parsed.flags.should eq 0_u32

    # A bof with a pack format rides TK_PATH (the dotnet-mode precedent):
    # one char per TK_ARG, selecting the datap-blob field layout the
    # implant packs (implant/src/bof.c). The no-format bof fixture above
    # ships no TK_PATH - every argument is then a string field.
    parsed = parse_task_record(NewC2::Wire.task_record(
      task_fixture(303_i64, "bof",
        JSON.parse(%({"data_b64":"AQID",
                                 "args":["812","lsass.dmp","1"],
                                 "format":"izi"})))))
    parsed.path.should eq "izi"
    parsed.data.should eq Bytes[0x01, 0x02, 0x03]
    parsed.args.should eq ["812", "lsass.dmp", "1"]

    # An unknown type ships as TASK_INVALID (the implant fails it gracefully,
    # like the old JSON path did).
    raw = NewC2::Wire.task_record(
      task_fixture(302_i64, "teleport", JSON::Any.new({} of String => JSON::Any)))
    type_codes = [] of UInt8
    NewC2::Wire::Reader.new(raw).each do |tag, val|
      type_codes << NewC2::Wire.get_u8(val) if tag == NewC2::Wire::TK_TYPE
    end
    type_codes.should eq [NewC2::Wire::TASK_INVALID]
  end

  it "maps os_info and result records to their REST JSON key names" do
    os_info = JSON.parse(%({"hostname":"PC","username":"op","os":"Win11","arch":"x64",
                            "pid":7,"ppid":1,"exe":"C:\\\\x.exe","uptime_seconds":99,
                            "integrity":"System"}))
    checkin_body = implant_checkin_body(agent_id: "a", key: "k",
      os_info: os_info,
      results: [JSON.parse(%({"task_id":5,"status":"failed","exit_code":-1,
                              "stdout":"boom","data_b64":"/w=="})),
      # A bof task that exfiltrated a file: RES_FILENAME names the
      # RES_DATA payload (the download task's name comes from the
      # task's path arg instead). (Windows paths need doubled
      # backslashes in the JSON text.)
                JSON.parse(%({"task_id":6,"status":"done","stdout":"dumped",
                              "filename":"C:\\\\Windows\\\\Temp\\\\lsass.dmp",
                              "data_b64":"AQID"}))])
    _kind, payload = NewC2::Wire.parse_frame(checkin_body)
    checkin = NewC2::Wire.parse_checkin(payload)
    info = checkin.os_info.not_nil!.as_h
    info["hostname"].as_s.should eq "PC"
    info["os"].as_s.should eq "Win11"              # OS_NAME -> "os", NOT "name"
    info["uptime_seconds"].as_i64.should eq 99_i64 # keeps the _seconds suffix
    info["integrity"].as_s.should eq "System"      # OS_INTEGRITY -> "integrity"
    result = checkin.results[0]
    result["task_id"].as_i64.should eq 5_i64
    result["status"].as_s.should eq "failed"
    result["exit_code"].as_i64.should eq(-1)
    result["stdout"].as_s.should eq "boom"
    result["data_b64"].as_s.should eq "/w=="         # RES_DATA re-encoded REST-side
    result.as_h.has_key?("filename").should be_false # absent tag: no key
    bof_result = checkin.results[1]
    bof_result["filename"].as_s.should eq "C:\\Windows\\Temp\\lsass.dmp"
    bof_result["data_b64"].as_s.should eq "AQID"
  end

  it "raises Wire::Error on malformed frames and records" do
    good = NewC2::Wire.frame(NewC2::Wire::KIND_CHECKIN,
      NewC2::Wire::Writer.new.to_slice)

    # Too short / bad magic / bad version / declared-length mismatch.
    expect_raises(NewC2::Wire::Error) { NewC2::Wire.parse_frame(Bytes.new(4)) }
    expect_raises(NewC2::Wire::Error) { NewC2::Wire.parse_frame(Bytes[0x58, 0x43, 0x32, 1, 2, 0, 0, 0, 0]) }
    bad_version = good.dup
    bad_version[3] = 2_u8
    expect_raises(NewC2::Wire::Error) { NewC2::Wire.parse_frame(bad_version) }
    padded = Bytes.new(good.bytesize + 1) # one byte of trailing padding
    good.each_with_index { |b, i| padded[i] = b }
    expect_raises(NewC2::Wire::Error) { NewC2::Wire.parse_frame(padded) }
    expect_raises(NewC2::Wire::Error) { NewC2::Wire.parse_frame(good[0, good.bytesize - 1]) }

    # A TLV whose declared value length overruns the body (truncation).
    w = NewC2::Wire::Writer.new
    w.put_str NewC2::Wire::CI_AGENT_ID, "abc"
    broken = Bytes.new(w.to_slice.bytesize)
    w.to_slice.each_with_index { |b, i| broken[i] = b }
    broken[1] = 100_u8 # length field: claims 100 value bytes, has 3
    _kind, broken_body =
      NewC2::Wire.parse_frame(NewC2::Wire.frame(NewC2::Wire::KIND_CHECKIN, broken))
    expect_raises(NewC2::Wire::Error) { NewC2::Wire.parse_checkin(broken_body) }

    # A check-in frame parsed as a response (kind mismatch).
    expect_raises(NewC2::Wire::Error) { NewC2::Wire.parse_checkin_reply(good) }
  end
end

# Builds a Task row fixture without touching the DB (task_record only reads
# id/type/args).
private def task_fixture(id : Int64, type : String, args : JSON::Any) : NewC2::Task
  NewC2::Task.new(id, "agent-fixture", type, args, "dispatched",
    Time.utc.to_rfc3339, nil, nil)
end
