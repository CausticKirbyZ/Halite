require "./spec_helper"
require "./wire_frames"

# Beacon->beacon pivot relay specs (docs/protocol.md "Pivoting"): a parent
# implant's check-in carries CI_RELAY records holding COMPLETE child
# check-in frames; the server runs each through the ordinary check-in
# pipeline and wraps the child's complete response frame back as an
# RS_RELAY record on the parent's response. Cross-checks the routes.cr
# relay pre-pass against the implant's pivot.c relay state machine.

# One exchange on a raw-tcp listener: send *frame*, read the whole reply
# frame back (same shape as tcp_spec's helper; the relay specs keep
# running standalone-readable). Returns the complete reply frame.
def relay_exchange(port : Int, frame : Bytes) : Bytes
  tcp = TCPSocket.new("127.0.0.1", port)
  tcp.read_timeout = 5.seconds
  begin
    tcp.write frame
    tcp.flush
    header = Bytes.new(Halite::Wire::HEADER_LEN)
    tcp.read_fully(header)
    decl = IO::ByteFormat::LittleEndian.decode(UInt32, header[5, 4])
    body = Bytes.new(decl)
    tcp.read_fully(body) if decl > 0
    full = IO::Memory.new
    full.write header
    full.write body
    full.to_slice
  ensure
    tcp.close
  end
end

describe "Halite pivot relay" do
  it "relays child check-ins, attributes them, gates them and keeps the parent session" do
    client = api_client
    headers = auth_headers
    port = Halite::TEST_TCP_PORT2

    # A raw-tcp listener: the parent checks in on its socket, so the
    # nested child calls carry the SAME listener_id (gating applies to
    # them exactly as to a direct connection).
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-pivot-raw","host":"127.0.0.1","port":#{port},"sleep":30,"jitter":10,"kind":"tcp"}))
    response.status_code.should eq 201
    listener_id = JSON.parse(response.body)["listener"]["id"].as_s

    parent = Halite.provision_agent("pivot-parent", listener_id)
    child = Halite.provision_agent("pivot-child", listener_id)

    # The parent's own result rides the SAME check-in as the relay
    # (mixed check-ins: parse_checkin skips CI_RELAY, the pre-pass picks
    # it up). The queued shell task gives the result a real task id.
    response = client.post("/api/v1/agents/#{parent.id}/tasks", headers,
      %({"type":"shell","args":{"command":"whoami"}}))
    response.status_code.should eq 201
    parent_task_id = JSON.parse(response.body)["task"]["id"].as_i64

    # The child's complete check-in frame, exactly what pivot.c queues:
    # header + identity + os_info, keyed by CI_KEY (no HTTP headers on
    # the raw transport).
    child_frame = implant_checkin_body(agent_id: child.id, key: child.key,
      os_info: JSON::Any.new({"hostname" => JSON::Any.new("RELAY-CHILD")}))

    body = implant_checkin_body(agent_id: parent.id, key: parent.key,
      results: [JSON.parse(%({"task_id":#{parent_task_id},"status":"done",
                              "exit_code":0,"stdout":"parent ok"}))],
      relays: [{42_i64, child_frame}])
    full = relay_exchange(port, body)
    info = Halite::Wire.parse_checkin_reply(full)

    # The parent's own half: its result was ingested, its response is a
    # normal one ...
    response = client.get("/api/v1/tasks/#{parent_task_id}", headers)
    result = JSON.parse(response.body)["result"]
    result.should_not be_nil
    result["stdout"].as_s.should eq "parent ok"

    # ... and the relay came back paired by rel_id. The RS_RELAY payload
    # is the child's COMPLETE response frame, byte-identical to what the
    # child's own (direct) check-in gets — no re-framing on the way back.
    info.relays.size.should eq 1
    info.relays[0].rel_id.should eq 42_i64
    relayed = info.relays[0].frame
    nested = Halite::Wire.parse_checkin_reply(relayed)
    nested.error.should be_nil
    nested.sleep.should eq child.sleep
    nested.tasks.should be_empty

    direct_checkin = relay_exchange(port,
      implant_checkin_body(agent_id: child.id, key: child.key,
        os_info: JSON::Any.new({"hostname" => JSON::Any.new("RELAY-CHILD")})))
    direct_checkin.should eq relayed

    # Attribution: the child now belongs to the relaying parent (set on
    # its FIRST check-in; the AgentSummary exposes it).
    response = client.get("/api/v1/agents/#{child.id}", headers)
    agent = JSON.parse(response.body)["agent"]
    agent["parent_agent_id"].raw.should_not be_nil
    agent["parent_agent_id"].as_s.should eq parent.id
    agent["listener_id"].as_s.should eq listener_id # fell out of the nested call
    agent["hostname"].as_s.should eq "RELAY-CHILD"

    # Gating: a child attributed to ANOTHER listener is rejected inside
    # the nested call — but the error frame wraps into RS_RELAY and the
    # parent session carries on.
    other = Halite.store.create_listener("spec-pivot-other", "127.0.0.1", 39_335)
    foreign = Halite.provision_agent("pivot-foreign", other.id)
    body = implant_checkin_body(agent_id: parent.id, key: parent.key,
      relays: [{7_i64, implant_checkin_body(agent_id: foreign.id, key: foreign.key)}])
    info = Halite::Wire.parse_checkin_reply(relay_exchange(port, body))
    info.error.should be_nil # the parent itself is fine
    info.relays.size.should eq 1
    info.relays[0].rel_id.should eq 7_i64
    Halite::Wire.parse_checkin_reply(info.relays[0].frame).error.should eq "wrong listener"

    # A garbage nested frame earns the standard invalid-frame error the
    # same way — and the parent's next check-in still works.
    body = implant_checkin_body(agent_id: parent.id, key: parent.key,
      relays: [{8_i64, Bytes.new(16)}])
    info = Halite::Wire.parse_checkin_reply(relay_exchange(port, body))
    info.error.should be_nil
    Halite::Wire.parse_checkin_reply(info.relays[0].frame).error.
      should eq "invalid wire frame"
    info = Halite::Wire.parse_checkin_reply(
      relay_exchange(port, implant_checkin_body(agent_id: parent.id, key: parent.key)))
    info.error.should be_nil

    # Self-relay guard: relaying the parent's OWN frame does not
    # attribute the parent to itself.
    body = implant_checkin_body(agent_id: parent.id, key: parent.key,
      relays: [{9_i64, implant_checkin_body(agent_id: parent.id, key: parent.key)}])
    relay_exchange(port, body)
    response = client.get("/api/v1/agents/#{parent.id}", headers)
    JSON.parse(response.body)["agent"]["parent_agent_id"].raw.should be_nil

    client.delete("/api/v1/listeners/#{listener_id}", headers).status_code.should eq 200
    client.delete("/api/v1/listeners/#{other.id}", headers).status_code.should eq 200
  end

  it "relays a registration and attributes the fresh agent to the parent" do
    client = api_client
    headers = auth_headers

    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-pivot-reg","host":"127.0.0.1","port":#{Halite::TEST_LISTENER_PORT2},"sleep":60,"jitter":5}))
    response.status_code.should eq 201
    listener_id = JSON.parse(response.body)["listener"]["id"].as_s

    # A payload on the listener: the relayed child registers with its id.
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers, %({}))
    response.status_code.should eq 202
    payload_id = JSON.parse(response.body)["payload"]["id"].as_i64
    wait_for_payload(client, headers, payload_id)

    parent = Halite.provision_agent("pivot-reg-parent")
    identity = %({"hostname":"RELAY-NEW"})
    body = implant_checkin_body(agent_id: parent.id, key: parent.key,
      relays: [{3_i64, implant_checkin_body(payload_id: payload_id,
        os_info: JSON.parse(identity))}])
    response = client.post("/api/v1/implant/checkin", implant_headers(parent.key), body)
    response.status_code.should eq 200
    info = parse_implant_reply(response.body)

    # The registration ran inside the nested call: the RS_RELAY frame
    # carries the minted identity (RS_AGENT_ID/RS_KEY).
    info.relays.size.should eq 1
    nested = parse_implant_reply(info.relays[0].frame)
    child_id = nested.agent_id.not_nil!
    nested.key.not_nil!.should_not be_empty
    nested.sleep.should eq 60 # the payload's baked beacon config

    # ... and the fresh agent is attributed to the relaying parent, with
    # the payload's listener as its own.
    response = client.get("/api/v1/agents/#{child_id}", headers)
    agent = JSON.parse(response.body)["agent"]
    agent["parent_agent_id"].raw.should_not be_nil
    agent["parent_agent_id"].as_s.should eq parent.id
    agent["listener_id"].raw.should_not be_nil
    agent["listener_id"].as_s.should eq listener_id
    agent["hostname"].as_s.should eq "RELAY-NEW"

    client.delete("/api/v1/listeners/#{listener_id}", headers)
  end

  it "attributes a relayed registration to the parent's listener, not the payload's" do
    client = api_client
    headers = auth_headers

    # The documented pivot flow: the child payload is generated from an
    # ENDPOINT-CARRIER listener (the phantom at the parent's pivot
    # address), while the parent beacons on its OWN listener socket —
    # the registration must land attributed to the PARENT's listener
    # instead of being rejected on the payload's build-time attribution.
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-pivot-parent-lis","host":"127.0.0.1","port":#{Halite::TEST_LISTENER_PORT},"sleep":60,"jitter":5}))
    response.status_code.should eq 201
    parent_listener_id = JSON.parse(response.body)["listener"]["id"].as_s

    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-pivot-carrier","host":"127.0.0.1","port":#{Halite::TEST_LISTENER_PORT2},"sleep":30,"jitter":10,"kind":"tcp"}))
    response.status_code.should eq 201
    carrier_id = JSON.parse(response.body)["listener"]["id"].as_s

    # A payload on the carrier listener: the child registers with its id.
    response = client.post("/api/v1/listeners/#{carrier_id}/payloads", headers, %({}))
    response.status_code.should eq 202
    payload_id = JSON.parse(response.body)["payload"]["id"].as_i64
    wait_for_payload(client, headers, payload_id)

    parent = Halite.provision_agent("pivot-lis-parent", parent_listener_id)
    child_frame = implant_checkin_body(payload_id: payload_id,
      os_info: JSON::Any.new({"hostname" => JSON::Any.new("RELAY-LIS-CHILD")}))
    body = implant_checkin_body(agent_id: parent.id, key: parent.key,
      relays: [{5_i64, child_frame}])
    # The parent's check-in rides its OWN listener's socket.
    response = HTTP::Client.post(
      "http://127.0.0.1:#{Halite::TEST_LISTENER_PORT}/api/v1/implant/checkin",
      implant_headers(parent.key), body)
    response.status_code.should eq 200
    info = parse_implant_reply(response.body)
    info.error.should be_nil
    nested = parse_implant_reply(info.relays[0].frame)
    nested.error.should be_nil # the carrier attribution no longer rejects
    child_id = nested.agent_id.not_nil!
    child_key = nested.key.not_nil!

    # The fresh agent belongs to the parent's listener, NOT the carrier.
    response = client.get("/api/v1/agents/#{child_id}", headers)
    agent = JSON.parse(response.body)["agent"]
    agent["parent_agent_id"].raw.should_not be_nil
    agent["parent_agent_id"].as_s.should eq parent.id
    agent["listener_id"].as_s.should eq parent_listener_id

    # ... so the child's NEXT relayed check-in passes the established-
    # agent gate (its attribution matches the parent's socket).
    body2 = implant_checkin_body(agent_id: parent.id, key: parent.key,
      relays: [{6_i64, implant_checkin_body(agent_id: child_id, key: child_key)}])
    response = HTTP::Client.post(
      "http://127.0.0.1:#{Halite::TEST_LISTENER_PORT}/api/v1/implant/checkin",
      implant_headers(parent.key), body2)
    response.status_code.should eq 200
    info2 = parse_implant_reply(response.body)
    parse_implant_reply(info2.relays[0].frame).error.should be_nil

    client.delete("/api/v1/listeners/#{parent_listener_id}", headers)
    client.delete("/api/v1/listeners/#{carrier_id}", headers)
  end

  it "relays chunked uploads transparently and validates pivot task args" do
    client = api_client
    headers = auth_headers

    child = Halite.provision_agent("pivot-upload")
    # The upload completes a real task on the child, so the reassembled
    # record ingests against a task that exists.
    response = client.post("/api/v1/agents/#{child.id}/tasks", headers,
      %({"type":"shell","args":{"command":"whoami"}}))
    response.status_code.should eq 201
    task_id = JSON.parse(response.body)["task"]["id"].as_i64

    # The serialized result record (a RES_* TLV stream) split across two
    # upload slices; each slice rides its own parent check-in as a relay.
    rec = spec_result_tlv(JSON.parse(%({"task_id":#{task_id},"status":"done",
                                        "exit_code":0,"stdout":"relay chunk ok"})))
    half = rec.bytesize // 2
    slice1, slice2 = rec[0, half], rec[half, rec.bytesize - half]

    parent = Halite.provision_agent("pivot-upload-parent")
    {0_i64 => slice1, half.to_i64 => slice2}.each do |offset, data|
      frame = implant_checkin_body(agent_id: child.id, key: child.key,
        upload: {task_id, offset, rec.bytesize.to_i64, data})
      body = implant_checkin_body(agent_id: parent.id, key: parent.key,
        relays: [{11_i64, frame}])
      response = client.post("/api/v1/implant/checkin",
        implant_headers(parent.key), body)
      response.status_code.should eq 200
      info = parse_implant_reply(response.body)
      info.relays.size.should eq 1
      nested = parse_implant_reply(info.relays[0].frame)
      nested.error.should be_nil
      # The child's upload ack rides inside the wrapped frame.
      nested.acks.size.should eq 1
    end

    # The reassembled record ingested exactly like a direct upload.
    response = client.get("/api/v1/tasks/#{task_id}", headers)
    result = JSON.parse(response.body)["result"]
    result.should_not be_nil
    result["stdout"].as_s.should eq "relay chunk ok"

    # Pivot task args: 400s at creation (bad/missing port, bad bind
    # charset), then a valid one dispatches with the documented mapping
    # (bind rides TK_PATH, the port reuses TK_PID).
    response = client.post("/api/v1/agents/#{parent.id}/tasks", headers,
      %({"type":"pivot","args":{}}))
    response.status_code.should eq 400
    JSON.parse(response.body)["error"].as_s.should eq "pivot requires a 'port' (1-65535)"
    response = client.post("/api/v1/agents/#{parent.id}/tasks", headers,
      %({"type":"pivot","args":{"port":0}}))
    response.status_code.should eq 400
    response = client.post("/api/v1/agents/#{parent.id}/tasks", headers,
      %({"type":"pivot","args":{"port":65536}}))
    response.status_code.should eq 400
    response = client.post("/api/v1/agents/#{parent.id}/tasks", headers,
      %({"type":"pivot","args":{"port":"4444"}}))
    response.status_code.should eq 400
    response = client.post("/api/v1/agents/#{parent.id}/tasks", headers,
      %({"type":"pivot","args":{"port":4444,"bind":"bad host!"}}))
    response.status_code.should eq 400
    JSON.parse(response.body)["error"].as_s.should eq(
      "pivot 'bind' may only contain letters, digits, dot, dash, underscore")

    response = client.post("/api/v1/agents/#{parent.id}/tasks", headers,
      %({"type":"pivot","args":{"port":4444,"bind":"10.0.0.5"}}))
    response.status_code.should eq 201
    response = client.post("/api/v1/implant/checkin",
      implant_headers(parent.key),
      implant_checkin_body(agent_id: parent.id, key: parent.key))
    response.status_code.should eq 200
    info = parse_implant_reply(response.body)
    info.tasks.size.should eq 1
    dispatched = parse_task_record(info.tasks[0])
    dispatched.type.should eq "pivot"
    dispatched.path.should eq "10.0.0.5" # bind rides TK_PATH
    dispatched.pid.should eq 4444_u32    # port reuses TK_PID
  end
end
