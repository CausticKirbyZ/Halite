require "./spec_helper"
require "./wire_frames"

# SMB is a carrier/pivot feature, not another socket listener. These specs
# exercise the server contract without needing a Windows named-pipe endpoint.
describe "Halite SMB pivot server" do
  it "creates a no-bind carrier and snapshots its pipe path" do
    pipe = "\\\\host\\pipe\\smb spec"
    body = JSON::Any.new({
      "name" => JSON::Any.new("spec-smb-carrier-#{Random::Secure.hex(4)}"),
      "kind" => JSON::Any.new("smb"),
      "pipe_path" => JSON::Any.new(pipe),
    })
    result = Halite.create_listener(body)
    result.status.should eq 201
    listener = result.body["listener"]
    listener["pipe_path"].as_s.should eq pipe
    listener["listening"].as_bool.should be_false
    listener["bind_error"].raw.should be_nil

    payload = Halite.store.create_payload("exe", "x64", "", 0, 30, 20,
      "smb-spec", listener["id"].as_s, transport: "smb", pipe_path: pipe)
    payload.pipe_path.should eq pipe
    defines = Halite.builder.defines_for(payload)
    defines.should contain %(-DHALITE_TRANSPORT='"smb"')
    defines.should contain "HALITE_PIPE_PATH"

    Halite.store.delete_payload(payload.id)
    Halite.delete_listener(listener["id"].as_s)
  end

  it "requires a relay parent and preserves it for cloned SMB payloads" do
    pipe = "\\\\.\\pipe\\smb-relay-spec"
    listener = Halite.store.create_listener(
      "spec-smb-relay-#{Random::Secure.hex(4)}", "", 0,
      kind: "smb", pipe_path: pipe)
    payload = Halite.store.create_payload("exe", "x64", "", 0, 30, 20,
      "smb-relay-spec", listener.id, transport: "smb", pipe_path: pipe)
    parent = Halite.store.create_agent("spec-smb-parent-#{Random::Secure.hex(4)}")
    child_ids = [] of String
    begin
      child_frame = implant_checkin_body(payload_id: payload.id,
        os_info: JSON::Any.new({"hostname" => JSON::Any.new("SMB-CHILD")}))
      direct = Halite.process_checkin(nil, child_frame, nil, nil)
      direct.status.should eq 403

      outer = implant_checkin_body(agent_id: parent.id, key: parent.key,
        relays: [{1_i64, child_frame}])
      reply = Halite.process_checkin(nil, outer, nil, nil)
      reply.status.should eq 200
      nested = Halite::Wire.parse_checkin_reply(
        Halite::Wire.parse_checkin_reply(reply.body).relays[0].frame)
      nested.error.should be_nil
      child_id = nested.agent_id.not_nil!
      child_ids << child_id
      child = Halite.store.agent(child_id).not_nil!
      child.pivot_only.should be_true
      child.listener_id.should be_nil
      child.parent_agent_id.should eq parent.id

      direct = Halite.process_checkin(nil,
        implant_checkin_body(agent_id: child_id, key: nested.key.not_nil!), nil, nil)
      direct.status.should eq 403

      outer = implant_checkin_body(agent_id: parent.id, key: parent.key,
        relays: [{2_i64, implant_checkin_body(agent_id: child_id,
          key: nested.key.not_nil!)}])
      reply = Halite.process_checkin(nil, outer, nil, nil)
      nested = Halite::Wire.parse_checkin_reply(
        Halite::Wire.parse_checkin_reply(reply.body).relays[0].frame)
      nested.error.should be_nil

      # A copied payload is a new implant, but retains the same immutable
      # pivot-only marker and does not acquire the carrier as a dependency.
      outer = implant_checkin_body(agent_id: parent.id, key: parent.key,
        relays: [{3_i64, child_frame}])
      reply = Halite.process_checkin(nil, outer, nil, nil)
      clone = Halite::Wire.parse_checkin_reply(
        Halite::Wire.parse_checkin_reply(reply.body).relays[0].frame)
      clone_id = clone.agent_id.not_nil!
      child_ids << clone_id
      clone_id.should_not eq child_id
      Halite.store.agent(clone_id).not_nil!.pivot_only.should be_true
      Halite.store.agent(clone_id).not_nil!.listener_id.should be_nil
    ensure
      child_ids.each { |id| Halite.store.delete_agent(id) }
      Halite.store.delete_agent(parent.id)
      Halite.store.delete_payload(payload.id)
      Halite.store.delete_listener(listener.id)
    end
  end

  it "validates and maps typed TCP and SMB pivot tasks" do
    parent = Halite.store.create_agent("spec-smb-pivot-#{Random::Secure.hex(4)}")
    begin
      bad = Halite.create_agent_task(parent.id, JSON::Any.new({
        "type" => JSON::Any.new("pivot"),
        "args" => JSON::Any.new({"type" => JSON::Any.new("smb")}),
      }))
      bad.status.should eq 400

      tcp = Halite.create_agent_task(parent.id, JSON::Any.new({
        "type" => JSON::Any.new("pivot"),
        "args" => JSON::Any.new({
          "type" => JSON::Any.new("tcp"), "port" => JSON::Any.new(4444),
          "bind" => JSON::Any.new("10.0.0.5"),
        }),
      }))
      tcp.status.should eq 201
      pipe = "\\\\.\\pipe\\smb-task"
      smb = Halite.create_agent_task(parent.id, JSON::Any.new({
        "type" => JSON::Any.new("pivot"),
        "args" => JSON::Any.new({
          "type" => JSON::Any.new("smb"), "pipe" => JSON::Any.new(pipe),
          "allow_all" => JSON::Any.new(true),
        }),
      }))
      smb.status.should eq 201

      reply = Halite.process_checkin(nil,
        implant_checkin_body(agent_id: parent.id, key: parent.key), nil, nil)
      info = Halite::Wire.parse_checkin_reply(reply.body)
      records = info.tasks.map { |rec| parse_task_record(rec) }
      tcp_task = records.find { |task| task.pid == 4444_u32 }.not_nil!
      tcp_task.path.should eq "10.0.0.5"
      tcp_task.args.should eq ["tcp"]
      smb_task = records.find { |task| task.path == pipe }.not_nil!
      smb_task.args.should eq ["smb", "allow_all"]
      smb_task.flags.should eq Halite::Wire::PIVOT_SMB |
        Halite::Wire::PIVOT_ALLOW_ALL
    ensure
      Halite.store.delete_agent(parent.id)
    end
  end
end
