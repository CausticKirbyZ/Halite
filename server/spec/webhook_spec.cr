require "./spec_helper"
require "./wire_frames"

# ---------------------------------------------------------------------------
# Webhook specs: REST CRUD + validation, the synchronous /test endpoint, and
# async delivery against stub HTTP::Server endpoints (the stub records every
# POST so specs can assert bodies, counts and retry behaviour).
#
# The stub ports sit clear of the ports spec_helper reserves. CRUD-only
# webhooks point at the DEAD port (nothing listens): any stray event they
# happen to catch just writes a webhook_failed row, which the delivery
# specs filter by webhook name — no cross-talk with the stub counts.
# ---------------------------------------------------------------------------

WEBHOOK_STUB_PORT  = 39_411 # recording stub endpoint
WEBHOOK_STUB_PORT2 = 39_413 # second recording stub (filter/enabled spec)
WEBHOOK_DEAD_PORT  = 39_412 # nothing listens here: instant connection refused

# Stub webhook endpoint: records every request and answers with a fixed
# status. *fail_times* makes the first N requests answer 500 (retry specs);
# the counter is only touched from the handler (mutex-protected).
class WebhookStub
  record Request, path : String, body : String, content_type : String?

  @requests = [] of Request
  @mutex = Mutex.new
  @server : HTTP::Server

  def initialize(@port : Int32, @status : Int32 = 204, @fail_times : Int32 = 0)
    @server = HTTP::Server.new do |context|
      body_io = IO::Memory.new
      if (body = context.request.body)
        IO.copy(body, body_io)
      end
      @mutex.synchronize do
        @requests << Request.new(
          context.request.path,
          body_io.to_s,
          context.request.headers["Content-Type"]?,
        )
        context.response.status_code =
          if @fail_times > 0
            @fail_times -= 1
            500
          else
            @status
          end
      end
    end
    @server.bind_tcp("127.0.0.1", @port)
    spawn { @server.listen }
  end

  def requests : Array(Request)
    @mutex.synchronize { @requests.dup }
  end

  # Polls until the stub has seen at least *count* requests.
  def wait_for(count : Int32, timeout : Time::Span = 8.seconds) : Array(Request)
    deadline = Time.utc + timeout
    loop do
      reqs = requests
      return reqs if reqs.size >= count
      if Time.utc > deadline
        fail "webhook stub :#{@port} never received #{count} request(s) (got #{reqs.size})"
      end
      sleep 20.milliseconds
    end
  end

  def close
    @server.close
  end
end

def wh_client
  HTTP::Client.new("127.0.0.1", port: Halite::TEST_PORT, tls: false)
end

def wh_headers
  HTTP::Headers{"Authorization" => "Bearer #{Halite::TEST_TOKEN}", "Content-Type" => "application/json"}
end

# Logs in through the public route (fires the user_login webhook hook).
def trigger_login(client : HTTP::Client)
  client.post("/api/v1/auth/login", wh_headers,
    %({"username":"#{Halite::TEST_ADMIN_USER}","password":"#{Halite::TEST_ADMIN_PASSWORD}"}))
end

# Polls GET /api/v1/events until a webhook_failed row for *webhook_name*
# shows up (delivery is async; the dispatcher records the failure).
def wait_for_webhook_failure(webhook_name : String, timeout : Time::Span = 8.seconds) : JSON::Any
  deadline = Time.utc + timeout
  loop do
    response = wh_client.get("/api/v1/events?limit=500", wh_headers)
    response.status_code.should eq 200
    events = JSON.parse(response.body)["events"].as_a
    events.each do |event|
      next unless event["kind"].as_s? == "webhook_failed"
      payload = event["payload"]
      if payload["webhook"]?.try &.as_s? == webhook_name
        return payload
      end
    end
    if Time.utc > deadline
      fail "no webhook_failed event for #{webhook_name.inspect} within #{timeout}"
    end
    sleep 20.milliseconds
  end
end

# All webhook_failed rows recorded for *webhook_name* right now (no wait).
def webhook_failure_rows(webhook_name : String) : Array(JSON::Any)
  response = wh_client.get("/api/v1/events?limit=500", wh_headers)
  response.status_code.should eq 200
  events = JSON.parse(response.body)["events"].as_a
  events.select do |event|
    event["kind"].as_s? == "webhook_failed" &&
      event["payload"]?.try(&.["webhook"]?).try(&.as_s?) == webhook_name
  end
end

describe "webhook REST API" do
  it "creates, lists, patches and deletes a webhook" do
    client = wh_client
    headers = wh_headers
    name = "wh-crud-main"
    url = "http://127.0.0.1:#{WEBHOOK_DEAD_PORT}/hook"

    body = JSON.build do |b|
      b.object do
        b.field "name", name
        b.field "url", url
        b.field "events", "task_complete,user_login"
        b.field "template", %({"content": "{event} on {name}"})
        b.field "enabled", true
      end
    end
    response = client.post("/api/v1/settings/webhooks", headers, body)
    response.status_code.should eq 201
    webhook = JSON.parse(response.body)["webhook"]
    webhook["id"].as_i.should be > 0
    webhook["name"].as_s.should eq name
    webhook["url"].as_s.should eq url
    webhook["events"].raw.should eq "task_complete,user_login"
    webhook["template"].raw.should eq %({"content": "{event} on {name}"})
    webhook["enabled"].as_bool.should be_true
    webhook["created_at"].as_s.should_not be_empty

    # Shows up in the list (filtered to this spec's record: the table is
    # shared with the delivery specs' rows).
    response = client.get("/api/v1/settings/webhooks", headers)
    response.status_code.should eq 200
    listed = JSON.parse(response.body)["webhooks"].as_a.select { |h| h["name"].as_s == name }
    listed.size.should eq 1

    # PATCH re-applies only the mentioned fields.
    response = client.patch("/api/v1/settings/webhooks/#{webhook["id"].as_i}", headers,
      %({"url": "http://127.0.0.1:#{WEBHOOK_DEAD_PORT}/hook2", "enabled": false}))
    response.status_code.should eq 200
    patched = JSON.parse(response.body)["webhook"]
    patched["url"].as_s.should eq "http://127.0.0.1:#{WEBHOOK_DEAD_PORT}/hook2"
    patched["enabled"].as_bool.should be_false
    patched["events"].raw.should eq "task_complete,user_login" # untouched

    # DELETE removes it.
    response = client.delete("/api/v1/settings/webhooks/#{webhook["id"].as_i}", headers)
    response.status_code.should eq 200
    JSON.parse(response.body)["ok"].as_bool.should be_true
    response = client.get("/api/v1/settings/webhooks", headers)
    JSON.parse(response.body)["webhooks"].as_a.any? { |h| h["name"].as_s == name }.should be_false
  end

  it "rejects invalid names, urls, events and templates with 400" do
    client = wh_client
    headers = wh_headers

    # missing name
    response = client.post("/api/v1/settings/webhooks", headers,
      %({"url": "http://127.0.0.1:#{WEBHOOK_DEAD_PORT}/h"}))
    response.status_code.should eq 400
    JSON.parse(response.body)["error"].as_s.should eq "name is required"

    # blank name
    response = client.post("/api/v1/settings/webhooks", headers,
      %({"name": "   ", "url": "http://127.0.0.1:#{WEBHOOK_DEAD_PORT}/h"}))
    response.status_code.should eq 400

    # missing url
    response = client.post("/api/v1/settings/webhooks", headers, %({"name": "wh-no-url"}))
    response.status_code.should eq 400
    JSON.parse(response.body)["error"].as_s.should eq "url is required"

    # bad urls: no scheme, wrong scheme, host with a space (each must be a
    # 400; none ever reaches the insert, so the name can be reused)
    ["not a url", "ftp://example.com/x", "http://ex ample.com/h"].each do |bad|
      body = JSON.build { |b| b.object { b.field "name", "wh-bad-url"; b.field "url", bad } }
      response = client.post("/api/v1/settings/webhooks", headers, body)
      response.status_code.should eq 400
    end

    # unknown event kind in the csv
    body = JSON.build do |b|
      b.object do
        b.field "name", "wh-bad-events"
        b.field "url", "http://127.0.0.1:#{WEBHOOK_DEAD_PORT}/h"
        b.field "events", "task_complete,bogus"
      end
    end
    response = client.post("/api/v1/settings/webhooks", headers, body)
    response.status_code.should eq 400
    JSON.parse(response.body)["error"].as_s.should contain "unknown webhook event"

    # template must be valid JSON ...
    body = JSON.build do |b|
      b.object do
        b.field "name", "wh-bad-template"
        b.field "url", "http://127.0.0.1:#{WEBHOOK_DEAD_PORT}/h"
        b.field "template", "not json"
      end
    end
    response = client.post("/api/v1/settings/webhooks", headers, body)
    response.status_code.should eq 400
    JSON.parse(response.body)["error"].as_s.should eq "template must be valid JSON"

    # ... and a JSON object.
    body = JSON.build do |b|
      b.object do
        b.field "name", "wh-bad-template2"
        b.field "url", "http://127.0.0.1:#{WEBHOOK_DEAD_PORT}/h"
        b.field "template", "[1, 2]"
      end
    end
    response = client.post("/api/v1/settings/webhooks", headers, body)
    response.status_code.should eq 400
    JSON.parse(response.body)["error"].as_s.should eq "template must be a JSON object"
  end

  it "rejects duplicate webhook names with 409" do
    client = wh_client
    headers = wh_headers
    name = "wh-dup"
    body = JSON.build do |b|
      b.object do
        b.field "name", name
        b.field "url", "http://127.0.0.1:#{WEBHOOK_DEAD_PORT}/a"
      end
    end
    response = client.post("/api/v1/settings/webhooks", headers, body)
    response.status_code.should eq 201
    first_id = JSON.parse(response.body)["webhook"]["id"].as_i

    response = client.post("/api/v1/settings/webhooks", headers, body)
    response.status_code.should eq 409
    JSON.parse(response.body)["error"].as_s.should eq "webhook name already exists"

    # PATCHing onto another webhook's name collides too.
    other = JSON.build do |b|
      b.object do
        b.field "name", "wh-dup-other"
        b.field "url", "http://127.0.0.1:#{WEBHOOK_DEAD_PORT}/b"
      end
    end
    response = client.post("/api/v1/settings/webhooks", headers, other)
    response.status_code.should eq 201
    other_id = JSON.parse(response.body)["webhook"]["id"].as_i
    response = client.patch("/api/v1/settings/webhooks/#{other_id}", headers,
      %({"name": "wh-dup"}))
    response.status_code.should eq 409

    client.delete("/api/v1/settings/webhooks/#{first_id}", headers)
    client.delete("/api/v1/settings/webhooks/#{other_id}", headers)
  end

  it "404s unknown webhook ids" do
    client = wh_client
    headers = wh_headers
    response = client.patch("/api/v1/settings/webhooks/987654", headers, %({"enabled": false}))
    response.status_code.should eq 404
    JSON.parse(response.body)["error"].as_s.should eq "webhook not found"
    response = client.delete("/api/v1/settings/webhooks/987654", headers)
    response.status_code.should eq 404
    response = client.post("/api/v1/settings/webhooks/987654/test", headers, "")
    response.status_code.should eq 404
    # a non-numeric id is a 404 too (not a 500)
    response = client.delete("/api/v1/settings/webhooks/not-a-number", headers)
    response.status_code.should eq 404
  end
end

describe "webhook test endpoint" do
  it "delivers a sample payload and reports the endpoint's status" do
    stub = WebhookStub.new(WEBHOOK_STUB_PORT)
    client = wh_client
    headers = wh_headers
    id = nil.as(Int64?)
    begin
      body = JSON.build do |b|
        b.object do
          b.field "name", "wh-test-endpoint"
          b.field "url", "http://127.0.0.1:#{WEBHOOK_STUB_PORT}/hook"
        end
      end
      response = client.post("/api/v1/settings/webhooks", headers, body)
      response.status_code.should eq 201
      id = JSON.parse(response.body)["webhook"]["id"].as_i64

      response = client.post("/api/v1/settings/webhooks/#{id}/test", headers, "")
      response.status_code.should eq 200
      result = JSON.parse(response.body)
      result["ok"].as_bool.should be_true
      result["status"].as_i.should eq 204
      result["error"].raw.should be_nil

      # The sample rides the default template with kind "test".
      requests = stub.wait_for(1)
      requests[0].content_type.should eq "application/json"
      payload = JSON.parse(requests[0].body)
      payload["content"].as_s.should contain "test"
    ensure
      client.delete("/api/v1/settings/webhooks/#{id}", headers) if id
      stub.close
    end
  end

  it "reports transport failures from the test endpoint" do
    client = wh_client
    headers = wh_headers
    body = JSON.build do |b|
      b.object do
        b.field "name", "wh-test-dead"
        b.field "url", "http://127.0.0.1:#{WEBHOOK_DEAD_PORT}/hook"
      end
    end
    response = client.post("/api/v1/settings/webhooks", headers, body)
    response.status_code.should eq 201
    id = JSON.parse(response.body)["webhook"]["id"].as_i64

    response = client.post("/api/v1/settings/webhooks/#{id}/test", headers, "")
    response.status_code.should eq 200
    result = JSON.parse(response.body)
    result["ok"].as_bool.should be_false
    result["status"].raw.should be_nil
    result["error"].as_s.should_not be_empty

    client.delete("/api/v1/settings/webhooks/#{id}", headers)
  end
end

describe "webhook delivery" do
  it "posts on agent registration using the default template" do
    stub = WebhookStub.new(WEBHOOK_STUB_PORT)
    client = wh_client
    headers = wh_headers
    ids = [] of Int64
    begin
      # No filter: receives every event kind.
      response = client.post("/api/v1/settings/webhooks", headers,
        JSON.build do |b|
          b.object do
            b.field "name", "wh-deliver-reg"
            b.field "url", "http://127.0.0.1:#{WEBHOOK_STUB_PORT}/hook"
          end
        end)
      response.status_code.should eq 201
      ids << JSON.parse(response.body)["webhook"]["id"].as_i64

      # A first check-in with a fresh payload registers the agent.
      payload = Halite.store.create_payload("exe", "x64", "127.0.0.1",
        Halite::TEST_PORT, 30, 20, "hook-reg")
      os_info = JSON.parse(%({"hostname": "HOOK-REG-PC", "username": "op", "os": "Windows 10"}))
      response = client.post("/api/v1/implant/checkin", implant_headers("reg"),
        implant_checkin_body(payload_id: payload.id, os_info: os_info))
      response.status_code.should eq 200

      requests = stub.wait_for(1)
      body = JSON.parse(requests[0].body)
      content = body["content"].as_s
      content.should start_with "<halite> agent_registered:"
      content.should contain "HOOK-REG-PC"
    ensure
      ids.each { |id| client.delete("/api/v1/settings/webhooks/#{id}", headers) }
      stub.close
    end
  end

  it "delivers task results with a custom template and an events filter" do
    stub = WebhookStub.new(WEBHOOK_STUB_PORT)
    client = wh_client
    headers = wh_headers
    ids = [] of Int64
    begin
      # A string that is exactly "{detail}" inserts the raw detail object
      # (see WebhookDispatcher.render_json); templates must parse as JSON
      # objects, so the placeholder rides in quotes.
      template = %({"msg": "{event} on {name}", "detail": "{detail}"})
      response = client.post("/api/v1/settings/webhooks", headers,
        JSON.build do |b|
          b.object do
            b.field "name", "wh-deliver-task"
            b.field "url", "http://127.0.0.1:#{WEBHOOK_STUB_PORT}/hook"
            b.field "events", "task_complete,task_failed"
            b.field "template", template
          end
        end)
      response.status_code.should eq 201
      ids << JSON.parse(response.body)["webhook"]["id"].as_i64

      agent = Halite.provision_agent("hook-task-agent")
      key = agent.key

      # A completed task.
      response = client.post("/api/v1/agents/#{agent.id}/tasks", headers,
        %({"type": "shell", "args": {"command": "whoami"}}))
      response.status_code.should eq 201
      task_id = JSON.parse(response.body)["task"]["id"].as_i64
      response = client.post("/api/v1/implant/checkin", implant_headers(key),
        implant_checkin_body(agent_id: agent.id, key: key,
          results: [JSON.parse(%({"task_id": #{task_id}, "status": "done", "exit_code": 0, "stdout": "", "stderr": ""}))]))
      response.status_code.should eq 200

      # A failed task.
      response = client.post("/api/v1/agents/#{agent.id}/tasks", headers,
        %({"type": "shell", "args": {"command": "id"}}))
      response.status_code.should eq 201
      failed_task_id = JSON.parse(response.body)["task"]["id"].as_i64
      response = client.post("/api/v1/implant/checkin", implant_headers(key),
        implant_checkin_body(agent_id: agent.id, key: key,
          results: [JSON.parse(%({"task_id": #{failed_task_id}, "status": "failed", "exit_code": 1, "stdout": "", "stderr": "boom"}))]))
      response.status_code.should eq 200

      # Exactly the two task events arrive — the check-ins' agent_checkin
      # emits are not in the webhook's filter and stay undelivered.
      requests = stub.wait_for(2)
      requests.size.should eq 2

      first = JSON.parse(requests[0].body)
      first["msg"].as_s.should eq "task_complete on hook-task-agent"
      first["detail"]["task_id"].as_i64.should eq task_id
      first["detail"]["task_type"].as_s.should eq "shell"
      first["detail"]["status"].as_s.should eq "done"
      first["detail"]["exit_code"].as_i.should eq 0

      second = JSON.parse(requests[1].body)
      second["msg"].as_s.should eq "task_failed on hook-task-agent"
      second["detail"]["task_id"].as_i64.should eq failed_task_id
      second["detail"]["status"].as_s.should eq "failed"
      second["detail"]["exit_code"].as_i.should eq 1
    ensure
      ids.each { |id| client.delete("/api/v1/settings/webhooks/#{id}", headers) }
      stub.close
    end
  end

  it "keeps filtered and disabled webhooks quiet" do
    stub = WebhookStub.new(WEBHOOK_STUB_PORT2)
    client = wh_client
    headers = wh_headers
    ids = [] of Int64
    begin
      url = "http://127.0.0.1:#{WEBHOOK_STUB_PORT2}/hook"
      # A: subscribed to agent_checkin only. B: every kind, but disabled.
      response = client.post("/api/v1/settings/webhooks", headers,
        JSON.build do |b|
          b.object do
            b.field "name", "wh-filter-a"
            b.field "url", url
            b.field "events", "agent_checkin"
          end
        end)
      response.status_code.should eq 201
      ids << JSON.parse(response.body)["webhook"]["id"].as_i64
      response = client.post("/api/v1/settings/webhooks", headers,
        JSON.build do |b|
          b.object do
            b.field "name", "wh-filter-b"
            b.field "url", url
            b.field "enabled", false
          end
        end)
      response.status_code.should eq 201
      ids << JSON.parse(response.body)["webhook"]["id"].as_i64

      agent = Halite.provision_agent("hook-filter-agent")
      key = agent.key
      # A plain check-in (no results): fires agent_checkin only.
      response = client.post("/api/v1/implant/checkin", implant_headers(key),
        implant_checkin_body(agent_id: agent.id, key: key))
      response.status_code.should eq 200

      # A receives it; disabled B stays quiet.
      stub.wait_for(1)
      stub.requests.size.should eq 1

      # Enable B: the next check-in reaches both webhooks.
      response = client.patch("/api/v1/settings/webhooks/#{ids[1]}", headers, %({"enabled": true}))
      response.status_code.should eq 200
      response = client.post("/api/v1/implant/checkin", implant_headers(key),
        implant_checkin_body(agent_id: agent.id, key: key))
      response.status_code.should eq 200
      stub.wait_for(3)
      stub.requests.size.should eq 3
    ensure
      ids.each { |id| client.delete("/api/v1/settings/webhooks/#{id}", headers) }
      stub.close
    end
  end

  it "records webhook_failed when the endpoint is dead" do
    client = wh_client
    headers = wh_headers
    ids = [] of Int64
    name = "wh-deliver-dead"
    begin
      response = client.post("/api/v1/settings/webhooks", headers,
        JSON.build do |b|
          b.object do
            b.field "name", name
            b.field "url", "http://127.0.0.1:#{WEBHOOK_DEAD_PORT}/hook"
          end
        end)
      response.status_code.should eq 201
      ids << JSON.parse(response.body)["webhook"]["id"].as_i64

      # A login fires user_login (also exercises the login hook point).
      response = trigger_login(client)
      response.status_code.should eq 200

      payload = wait_for_webhook_failure(name)
      payload["event"].as_s.should eq "user_login"
      payload["webhook"].as_s.should eq name
      payload["webhook_id"].as_i64.should be > 0
      payload["error"].as_s.should_not be_empty
    ensure
      ids.each { |id| client.delete("/api/v1/settings/webhooks/#{id}", headers) }
    end
  end

  it "retries a failed delivery once before giving up" do
    # First request answers 500, the retry answers 204.
    stub = WebhookStub.new(WEBHOOK_STUB_PORT, fail_times: 1)
    client = wh_client
    headers = wh_headers
    ids = [] of Int64
    name = "wh-deliver-retry"
    begin
      response = client.post("/api/v1/settings/webhooks", headers,
        JSON.build do |b|
          b.object do
            b.field "name", name
            b.field "url", "http://127.0.0.1:#{WEBHOOK_STUB_PORT}/hook"
          end
        end)
      response.status_code.should eq 201
      ids << JSON.parse(response.body)["webhook"]["id"].as_i64

      trigger_login(client)

      requests = stub.wait_for(2)
      requests.size.should eq 2
      # The retry re-sends the identical body.
      requests[0].body.should eq requests[1].body

      # The retry succeeded: no webhook_failed row for this webhook.
      sleep 300.milliseconds
      webhook_failure_rows(name).should be_empty
    ensure
      ids.each { |id| client.delete("/api/v1/settings/webhooks/#{id}", headers) }
      stub.close
    end
  end
end