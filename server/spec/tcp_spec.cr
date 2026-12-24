require "./spec_helper"
require "./wire_frames"

# Raw-tcp listener specs: the listener's socket speaks bare Halite frames —
# no HTTP parsing — so a check-in is one plain TCP connection carrying the
# whole frame, header and all (the agent key rides in-frame as CI_KEY, like
# the DNS path). Cross-checks RawTcpHandler (server/src/listener_manager.cr)
# against the implant's tcp transport (implant/src/tcp.c).

# One exchange on a raw-tcp listener: send *frame*, read the whole reply
# frame back (header first — the declared body length says how much
# follows). Returns the complete reply frame.
def tcp_exchange(port : Int, frame : Bytes) : Bytes
  tcp = TCPSocket.new("127.0.0.1", port)
  tcp.read_timeout = 2.seconds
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

# Parses an exchange reply: frame kind + the whole frame + ResponseInfo
# (parse_checkin_reply takes the complete frame; the info's task slices
# point into it, which the caller keeps alive).
def tcp_exchange_parsed(port : Int, frame : Bytes) : Tuple(UInt8, Bytes, Halite::Wire::ResponseInfo)
  full = tcp_exchange(port, frame)
  kind, _ = Halite::Wire.parse_frame(full)
  {kind, full, Halite::Wire.parse_checkin_reply(full)}
end

describe "Halite raw tcp listener" do
  it "answers raw-frame check-ins, dispatches tasks and gates foreign agents" do
    client = api_client
    headers = auth_headers
    port = Halite::TEST_TCP_PORT

    # Creating the listener over the API binds its raw accept loop; the
    # record (kind, no domain) rides the response.
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-tcp-raw","host":"127.0.0.1","port":#{port},"sleep":30,"jitter":10,"kind":"tcp"}))
    response.status_code.should eq 201
    listener = JSON.parse(response.body)["listener"]
    listener_id = listener["id"].as_s
    listener["kind"].as_s.should eq "tcp"
    listener["domain"].raw.should be_nil
    listener["listening"].as_bool.should be_true

    # An agent attributed to this listener checks in over the raw socket —
    # no headers, the key rides CI_KEY in the frame. The queued shell task
    # is dispatched by that very check-in.
    agent = Halite.provision_agent("tcp-raw", listener_id)
    response = client.post("/api/v1/agents/#{agent.id}/tasks", headers,
      %({"type":"shell","args":{"command":"whoami"}}))
    response.status_code.should eq 201
    task_id = JSON.parse(response.body)["task"]["id"].as_i64

    body = implant_checkin_body(agent_id: agent.id, key: agent.key,
      os_info: JSON::Any.new({"hostname" => JSON::Any.new("tcp-host")}))
    kind, _, info = tcp_exchange_parsed(port, body)
    kind.should eq Halite::Wire::KIND_RESPONSE
    info.error.should be_nil
    info.sleep.should eq agent.sleep # the agent's row, not the listener's
    info.jitter.should eq agent.jitter
    info.tasks.size.should eq 1
    dispatched = parse_task_record(info.tasks[0])
    dispatched.id.should eq task_id
    dispatched.type.should eq "shell"
    dispatched.path.should eq "whoami" # the shell command rides TK_PATH

    # Attribution: an agent belonging to ANOTHER listener is rejected with
    # an error frame on this socket (the raw transport has no HTTP status
    # to carry it, so the frame is the only channel).
    other = Halite.store.create_listener("spec-tcp-other", "127.0.0.1", 39_334)
    foreign = Halite.provision_agent("tcp-foreign", other.id)
    body = implant_checkin_body(agent_id: foreign.id, key: foreign.key)
    _, _, info = tcp_exchange_parsed(port, body)
    info.error.should eq "wrong listener"

    # A malformed frame earns the standard invalid-frame error.
    _, _, info = tcp_exchange_parsed(port, Bytes.new(16))
    info.error.should eq "invalid wire frame"

    client.delete("/api/v1/listeners/#{listener_id}", headers).status_code.should eq 200
    client.delete("/api/v1/listeners/#{other.id}", headers).status_code.should eq 200
  end

  it "closes the socket on disable and rebinds it on enable" do
    client = api_client
    headers = auth_headers
    port = Halite::TEST_TCP_PORT

    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-tcp-toggle","host":"127.0.0.1","port":#{port},"sleep":30,"jitter":10,"kind":"tcp"}))
    response.status_code.should eq 201
    listener_id = JSON.parse(response.body)["listener"]["id"].as_s

    agent = Halite.provision_agent("tcp-toggle", listener_id)
    body = implant_checkin_body(agent_id: agent.id, key: agent.key)

    # Enabled: the bare-frame exchange works.
    _, _, info = tcp_exchange_parsed(port, body)
    info.error.should be_nil

    # Disabled: the manager closes the listening socket synchronously
    # with the PATCH, so the next connect is refused (the implant treats
    # that as a retryable miss).
    client.patch("/api/v1/listeners/#{listener_id}", headers,
      %({"enabled":false})).status_code.should eq 200
    expect_raises(Socket::ConnectError) { tcp_exchange(port, body) }

    # Re-enabled: the socket is back and serving again.
    client.patch("/api/v1/listeners/#{listener_id}", headers,
      %({"enabled":true})).status_code.should eq 200
    _, _, info = tcp_exchange_parsed(port, body)
    info.error.should be_nil

    client.delete("/api/v1/listeners/#{listener_id}", headers).status_code.should eq 200
  end
end

def api_client
  HTTP::Client.new("127.0.0.1", port: Halite::TEST_PORT, tls: false)
end

def auth_headers
  HTTP::Headers{"Authorization" => "Bearer #{Halite::TEST_TOKEN}", "Content-Type" => "application/json"}
end
