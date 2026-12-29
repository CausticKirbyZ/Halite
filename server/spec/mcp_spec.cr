require "./spec_helper"
require "mcp"

# The MCP endpoint (mcp_tools.cr): the operator API mirrored onto MCP
# tools, mounted at Halite::MCP_PATH under AuthHandler — so the same
# Bearer API key as the REST API authenticates it, and nothing else.

def mcp_url
  "http://127.0.0.1:#{Halite::TEST_PORT}#{Halite::MCP_PATH}"
end

def mcp_client(api_key : String? = Halite::TEST_TOKEN)
  headers = HTTP::Headers.new
  headers["Authorization"] = "Bearer #{api_key}" if api_key
  MCP::Client.http(mcp_url, headers: headers)
end

# The tool surface must mirror the operator API 1:1 (every read AND write
# operation in api.cr). Adding a REST operation without its tool — or a
# tool without an operation — fails here.
MCP_TOOL_NAMES = [
  "list_agents", "get_agent", "get_agent_session", "update_agent", "delete_agent",
  "list_agent_tasks", "create_agent_task", "list_tasks", "get_task",
  "list_loops", "create_loop", "delete_loop",
  "list_screenshots", "list_downloads", "get_download", "download_file",
  "list_listeners", "get_listener", "create_listener", "update_listener", "delete_listener",
  "list_bind_addresses",
  "list_payloads", "create_payload", "get_payload", "delete_payload", "download_payload",
  "list_bofs", "upload_bof", "get_bof", "get_bof_info", "delete_bof", "download_bof",
  "list_dotnets", "upload_dotnet", "get_dotnet", "get_dotnet_info", "delete_dotnet", "download_dotnet",
  "list_events", "list_users", "add_user", "delete_user",
  "list_webhooks", "create_webhook", "update_webhook", "delete_webhook", "test_webhook",
]

describe "MCP endpoint" do
  it "requires an API key" do
    client = mcp_client(nil)
    ex = expect_raises(MCP::Client::TransportError) do
      client.list_tools
    end
    ex.status.should eq 401
  end

  it "rejects an unknown API key" do
    client = mcp_client("not-the-key")
    ex = expect_raises(MCP::Client::TransportError) do
      client.list_tools
    end
    ex.status.should eq 401
  end

  it "advertises the server and the full tool surface" do
    client = mcp_client
    begin
      client.connect
      info = client.server_info
      info.should_not be_nil
      info.not_nil!["name"].as_s.should eq "halite"
      info.not_nil!["version"].as_s.should eq Halite::VERSION

      names = client.list_tools.map(&.name).sort
      names.should eq MCP_TOOL_NAMES.sort
    ensure
      client.close
    end
  end

  it "runs a task end to end (create via MCP, read via MCP)" do
    client = mcp_client
    agent = Halite.provision_agent("mcp-e2e")
    begin
      created = client.call_tool("create_agent_task", {
        "agent_id" => JSON::Any.new(agent.id),
        "type"     => JSON::Any.new("shell"),
        "args"     => JSON::Any.new({"command" => JSON::Any.new("whoami")}),
      })
      created.error?.should be_false
      task = created.structured.not_nil!["task"]
      task["type"].as_s.should eq "shell"
      task["agent_id"].as_s.should eq agent.id
      task["status"].as_s.should eq "queued"

      listed = client.call_tool("list_agent_tasks", {
        "agent_id" => JSON::Any.new(agent.id),
      })
      listed.error?.should be_false
      tasks = listed.structured.not_nil!["tasks"].as_a
      tasks.size.should eq 1
      tasks[0]["id"].as_i.to_i64.should eq task["id"].as_i.to_i64
    ensure
      Halite.store.delete_agent(agent.id)
      client.close
    end
  end

  it "surfaces operation errors as tool errors" do
    client = mcp_client
    agent = Halite.provision_agent("mcp-err")
    begin
      # killproc requires a positive pid (validate_killproc_args): the 400
      # the REST API would return comes back as an isError tool result.
      failed = client.call_tool("create_agent_task", {
        "agent_id" => JSON::Any.new(agent.id),
        "type"     => JSON::Any.new("killproc"),
      })
      failed.error?.should be_true
      failed.text.should contain("pid")

      missing = client.call_tool("get_agent", {
        "agent_id" => JSON::Any.new("no-such-agent"),
      })
      missing.error?.should be_true
      missing.text.should contain("not found")
    ensure
      Halite.store.delete_agent(agent.id)
      client.close
    end
  end

  it "carries artifact bytes back base64 (upload + download round trip)" do
    client = mcp_client
    blob = Base64.strict_encode("MZ\x00\x03\x00stub")
    begin
      uploaded = client.call_tool("upload_bof", {
        "name"     => JSON::Any.new("mcp-spec.obj"),
        "data_b64" => JSON::Any.new(blob),
      })
      uploaded.error?.should be_false
      bof_id = uploaded.structured.not_nil!["bof"]["id"].as_i.to_i64

      downloaded = client.call_tool("download_bof", {
        "bof_id" => JSON::Any.new(bof_id),
      })
      downloaded.error?.should be_false
      artifact = downloaded.structured.not_nil!
      artifact["name"].as_s.should eq "mcp-spec.obj"
      artifact["size"].as_i.to_i64.should eq Base64.decode_string(blob).bytesize.to_i64
      artifact["data_b64"].as_s.should eq blob

      deleted = client.call_tool("delete_bof", {"bof_id" => JSON::Any.new(bof_id)})
      deleted.error?.should be_false
    ensure
      client.close
    end
  end
end