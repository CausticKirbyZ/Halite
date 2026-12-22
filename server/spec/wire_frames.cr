require "../src/wire"

# ---------------------------------------------------------------------------
# Implant-side helpers for the check-in specs: build NC2 wire frames the way
# implant/src/main.c does, and parse replies/tasks the way it does. The JSON
# shapes accepted here (os_info / results) are the *legacy* check-in shapes —
# they are converted to TLV on the way out, which keeps the specs readable
# and mirrors what the REST API has always used.
# ---------------------------------------------------------------------------

# One dispatched task record, parsed back out of a response frame (mirrors
# the implant's wire_task_parse). Absent fields keep their zero/nil defaults.
record SpecTask,
  id : Int64 = 0_i64,
  type : String = "",
  path : String? = nil,
  args : Array(String) = [] of String,
  data : Bytes? = nil,
  flags : UInt32 = 0_u32,
  pid : UInt32 = 0_u32,
  seconds : UInt32 = 0_u32,
  jitter : UInt32 = 0_u32,
  quality : UInt32 = 0_u32

def parse_task_record(rec : Bytes) : SpecTask
  task = SpecTask.new
  NewC2::Wire::Reader.new(rec).each do |tag, val|
    case tag
    when NewC2::Wire::TK_TASK_ID then task = task.copy_with id: NewC2::Wire.get_u64(val).to_i64
    when NewC2::Wire::TK_TYPE
      code = NewC2::Wire.get_u8(val).to_i
      task = task.copy_with type: NewC2::Wire.task_type_name(code) || "invalid"
    when NewC2::Wire::TK_PATH    then task = task.copy_with path: NewC2::Wire.str(val)
    when NewC2::Wire::TK_ARG     then task = task.copy_with args: task.args + [NewC2::Wire.str(val)]
    when NewC2::Wire::TK_DATA    then task = task.copy_with data: val
    when NewC2::Wire::TK_FLAGS   then task = task.copy_with flags: NewC2::Wire.get_u32(val)
    when NewC2::Wire::TK_PID     then task = task.copy_with pid: NewC2::Wire.get_u32(val)
    when NewC2::Wire::TK_SECONDS then task = task.copy_with seconds: NewC2::Wire.get_u32(val)
    when NewC2::Wire::TK_JITTER  then task = task.copy_with jitter: NewC2::Wire.get_u32(val)
    when NewC2::Wire::TK_QUALITY then task = task.copy_with quality: NewC2::Wire.get_u32(val)
    end
  end
  task
end

# ---- pivot relay records --------------------------------------------

# A CI_RELAY / RS_RELAY nested record body (REL_* sub-TLVs): *rel_id* is
# the parent-assigned relay slot id and *frame* is ONE COMPLETE nested
# child frame (9-byte header included) — exactly what the parent implant
# puts on the wire in either direction.
def spec_relay_tlv(rel_id : Int64, frame : Bytes) : Bytes
  w = NewC2::Wire::Writer.new
  w.put_u64 NewC2::Wire::REL_ID, rel_id.to_u64
  w.put_tlv NewC2::Wire::REL_FRAME, frame
  w.to_slice
end

# Legacy JSON os_info shape -> a CI_OS_INFO nested record (OS_* TLVs).
def spec_os_info_tlv(os_info : JSON::Any) : Bytes
  w = NewC2::Wire::Writer.new
  h = os_info.as_h? || {} of String => JSON::Any
  if v = h["hostname"]?.try &.as_s?
    w.put_str NewC2::Wire::OS_HOSTNAME, v
  end
  if v = h["username"]?.try &.as_s?
    w.put_str NewC2::Wire::OS_USERNAME, v
  end
  if v = h["os"]?.try &.as_s?
    w.put_str NewC2::Wire::OS_NAME, v
  end
  if v = h["arch"]?.try &.as_s?
    w.put_str NewC2::Wire::OS_ARCH, v
  end
  if v = h["pid"]?.try &.as_i?
    w.put_u32 NewC2::Wire::OS_PID, v.to_u32
  end
  if v = h["ppid"]?.try &.as_i?
    w.put_u32 NewC2::Wire::OS_PPID, v.to_u32
  end
  if v = h["exe"]?.try &.as_s?
    w.put_str NewC2::Wire::OS_EXE, v
  end
  if v = h["uptime_seconds"]?.try &.as_i?
    w.put_u64 NewC2::Wire::OS_UPTIME, v.to_u64
  end
  if v = h["integrity"]?.try &.as_s?
    w.put_str NewC2::Wire::OS_INTEGRITY, v
  end
  w.to_slice
end

# Legacy JSON result shape (task_id/status/exit_code/stdout/stderr/data_b64)
# -> a CI_RESULT nested record (RES_* TLVs).
def spec_result_tlv(result : JSON::Any) : Bytes
  w = NewC2::Wire::Writer.new
  h = result.as_h? || {} of String => JSON::Any
  if v = h["task_id"]?.try &.as_i64?
    w.put_u64 NewC2::Wire::RES_TASK_ID, v.to_u64
  end
  status = h["status"]?.try &.as_s? || "done"
  w.put_u8 NewC2::Wire::RES_STATUS,
    status == "failed" ? NewC2::Wire::RESULT_FAILED : NewC2::Wire::RESULT_DONE
  if v = h["exit_code"]?.try &.as_i?
    w.put_i32 NewC2::Wire::RES_EXIT, v
  end
  if v = h["stdout"]?.try &.as_s?
    w.put_str NewC2::Wire::RES_STDOUT, v
  end
  if v = h["stderr"]?.try &.as_s?
    w.put_str NewC2::Wire::RES_STDERR, v
  end
  if v = h["filename"]?.try &.as_s?
    w.put_str NewC2::Wire::RES_FILENAME, v
  end
  if v = h["data_b64"]?.try &.as_s?
    w.put_tlv NewC2::Wire::RES_DATA, Base64.decode_string(v).to_slice
  end
  w.to_slice
end

# Builds a complete framed implant check-in. *os_info*/*results* take the
# legacy JSON shapes and are encoded to TLV; *upload* is
# {task_id, offset, total, data} with the slice already raw; *relays* are
# {rel_id, complete nested child frame} pivot records (mixed check-ins —
# the parent's own records plus relayed child frames — ride together).
def implant_checkin_body(
  agent_id : String? = nil,
  key : String? = nil,
  payload_id : Int64? = nil,
  os_info : JSON::Any? = nil,
  results : Array(JSON::Any) = [] of JSON::Any,
  upload : Tuple(Int64, Int64, Int64, Bytes)? = nil,
  relays : Array(Tuple(Int64, Bytes)) = [] of Tuple(Int64, Bytes),
) : Bytes
  w = NewC2::Wire::Writer.new
  w.put_str NewC2::Wire::CI_AGENT_ID, agent_id if agent_id
  w.put_str NewC2::Wire::CI_KEY, key if key
  w.put_u64 NewC2::Wire::CI_PAYLOAD_ID, payload_id.to_u64 if payload_id
  w.put_tlv NewC2::Wire::CI_OS_INFO, spec_os_info_tlv(os_info) if os_info
  results.each do |result|
    w.put_tlv NewC2::Wire::CI_RESULT, spec_result_tlv(result)
  end
  relays.each do |(rel_id, frame)|
    w.put_tlv NewC2::Wire::CI_RELAY, spec_relay_tlv(rel_id, frame)
  end
  if upload
    task_id, offset, total, data = upload
    rec = NewC2::Wire::Writer.new
    rec.put_u64 NewC2::Wire::UP_TASK_ID, task_id.to_u64
    rec.put_u64 NewC2::Wire::UP_OFFSET, offset.to_u64
    rec.put_u64 NewC2::Wire::UP_TOTAL, total.to_u64
    rec.put_tlv NewC2::Wire::UP_DATA, data
    w.put_tlv NewC2::Wire::CI_UPLOAD, rec.to_slice
  end
  NewC2::Wire.frame(NewC2::Wire::KIND_CHECKIN, w.to_slice)
end

# Parses a check-in reply frame. The ResponseInfo's task slices point into
# *body*, so keep the response (and its body string) alive while asserting.
def parse_implant_reply(body : String) : NewC2::Wire::ResponseInfo
  NewC2::Wire.parse_checkin_reply(body.to_slice)
end

# Same for a raw frame (e.g. an RS_RELAY payload, which is a complete
# child response frame as Bytes).
def parse_implant_reply(frame : Bytes) : NewC2::Wire::ResponseInfo
  NewC2::Wire.parse_checkin_reply(frame)
end

# Headers for an implant check-in POST (the X-Agent-Key header transport;
# the body may also carry CI_KEY for headerless DNS transports).
def implant_headers(key : String) : HTTP::Headers
  HTTP::Headers{"X-Agent-Key" => key, "Content-Type" => "application/octet-stream"}
end
