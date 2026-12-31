require "base64"
require "mcp"
require "./api"

module Halite
  # The MCP endpoint (docs/protocol.md "MCP endpoint"): the operator API
  # (api.cr) mapped 1:1 onto MCP tools. Enabled by the server config's
  # `mcp: true` (env HALITE_MCP, flag --mcp); the handler rides the same
  # /api/v1 path as the REST routes, so AuthHandler's operator API-key
  # check (Bearer header or ?token= fallback) guards it unchanged — the
  # tool surface authenticates with the users' API keys, nothing else.
  #
  # Reads and writes call the SAME operations the Kemal routes call, so
  # validation, side effects (hub broadcasts, listener sync, build
  # queueing) and response shapes are identical on both transports. The
  # only MCP-specific pieces are the download_* tools: REST streams raw
  # bytes, MCP tools carry them base64 inline, capped at the server's
  # max_result_bytes (larger artifacts come back as metadata plus the
  # REST URL to fetch them).
  MCP_PATH = "/api/v1/mcp"

  @@mcp_server : MCP::Server?

  # The tool server, built once (handlers resolve the store/settings/
  # hub lazily at call time, so build order vs. setup does not matter).
  def self.mcp_server : MCP::Server
    @@mcp_server ||= build_mcp_server
  end

  # ------------------------------------------------------------ tool helpers

  # Renders an APIResult for a tool call: success bodies pass through as
  # structured content; failures (the {"error": ...} the REST layer would
  # have returned with a 4xx/5xx) become isError results the model can
  # see and react to.
  def self.tool_result(result : APIResult) : MCP::ToolResult
    if result.status >= 400
      MCP.error_result(result.body.to_json)
    else
      MCP::ToolResult.structured(result.body)
    end
  end

  # Builds the JSON body a write operation expects — the same shape the
  # REST endpoint receives — setting only the fields the call provided
  # (the operations apply their own defaults for the rest).
  def self.tool_body(&) : JSON::Any
    io = IO::Memory.new
    JSON.build(io) { |b| yield b }
    JSON.parse(io.to_s)
  end

  # The download_* tools' shared result: metadata always, the bytes as
  # base64 while they fit the cap. Over the cap the result points at the
  # REST /download endpoint instead of flooding the client's context.
  def self.artifact_result(name : String, size : Int64, bytes : Bytes, rest_url : String) : MCP::ToolResult
    cap = config.max_result_bytes.to_i64
    body = Halite.tool_body do |b|
      b.object do
        b.field "name", name
        b.field "size", size
        if bytes.bytesize.to_i64 <= cap
          b.field "data_b64", Base64.strict_encode(bytes)
        else
          b.field "truncated", true
          b.field "rest_url", rest_url
        end
      end
    end
    MCP::ToolResult.structured(body)
  end

  def self.read_file_bytes(path : String) : Bytes
    io = IO::Memory.new
    File.open(path) { |file| IO.copy(file, io) }
    io.to_slice
  end

  # ------------------------------------------------------------ the server

  private def self.build_mcp_server : MCP::Server
    MCP::Server.build(name: "halite", version: VERSION) do
      instructions(
        "Halite C2 server over the operator API. Agents beacon in through " \
        "listeners; list them, queue tasks (shell, powershell, exec, ...) " \
        "and read results, events, downloads and screenshots. Auth is the " \
        "operator API key (the same Bearer key as the REST API)."
      )

      # ---------------------------------------------------------------- agents

      tool "list_agents" do
        description "List every registered agent (implants appear when one first checks in with a built payload)"
        annotations read_only: true
        call do |_args, _ctx|
          Halite.tool_result(Halite.list_agents)
        end
      end

      tool "get_agent" do
        description "One agent's record (including its API key) plus its 20 most recent tasks"
        annotations read_only: true
        input do
          string :agent_id, required: true, description: "agent id"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.get_agent(args.string("agent_id")))
        end
      end

      tool "get_agent_session" do
        description "An agent's persistent session state: console transcript, newest ps snapshot, enum_dir listings and working directory"
        annotations read_only: true
        input do
          string :agent_id, required: true, description: "agent id"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.get_agent_session(args.string("agent_id")))
        end
      end

      tool "update_agent" do
        description "Update an agent's name, notes, tags, beacon timing or status"
        input do
          string :agent_id, required: true, description: "agent id"
          string :name, description: "new display name"
          string :notes, description: "operator notes"
          string :tags, description: "comma-separated tags"
          integer :sleep, minimum: 1, description: "beacon sleep seconds"
          integer :jitter, minimum: 0, maximum: 100, description: "beacon jitter percent"
          string :status, enum: ["active", "killed"], description: "agent status"
        end
        call do |args, _ctx|
          body = Halite.tool_body do |b|
            b.object do
              args.string?("name").try { |v| b.field "name", v }
              args.string?("notes").try { |v| b.field "notes", v }
              args.string?("tags").try { |v| b.field "tags", v }
              args.int?("sleep").try { |v| b.field "sleep", v }
              args.int?("jitter").try { |v| b.field "jitter", v }
              args.string?("status").try { |v| b.field "status", v }
            end
          end
          Halite.tool_result(Halite.update_agent(args.string("agent_id"), body))
        end
      end

      tool "delete_agent" do
        description "Delete an agent (payload build history survives, attribution nulled)"
        annotations destructive: true
        input do
          string :agent_id, required: true, description: "agent id"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.delete_agent(args.string("agent_id")))
        end
      end

      # ---------------------------------------------------------------- tasks

      tool "list_agent_tasks" do
        description "Tasks queued for one agent, newest first"
        annotations read_only: true
        input do
          string :agent_id, required: true, description: "agent id"
          string :status, description: "filter by task status"
          integer :limit, minimum: 1, description: "max rows (default 100)"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.list_agent_tasks(
            args.string("agent_id"),
            args.string?("status"),
            args.int?("limit").try(&.to_i) || 100,
          ))
        end
      end

      tool "create_agent_task" do
        description(
          "Queue a task on an agent. type is one of: #{TASK_TYPES.to_a.sort.join(", ")}. " \
          "args is a free-form JSON object with per-type fields (docs/protocol.md " \
          "\"Task types\"); it is validated here, so a bad task fails immediately " \
          "instead of failing on the implant."
        )
        input do
          string :agent_id, required: true, description: "agent id"
          string :type, required: true, enum: TASK_TYPES.to_a.sort, description: "task type"
          property :args, JSON::Any.new({
            "type"        => JSON::Any.new("object"),
            "description" => JSON::Any.new("per-type task arguments (see the tool description)"),
          })
        end
        call do |args, _ctx|
          body = Halite.tool_body do |b|
            b.object do
              b.field "type", args.string("type")
              if (task_args = args[:args]?)
                b.field "args", task_args
              end
            end
          end
          Halite.tool_result(Halite.create_agent_task(args.string("agent_id"), body))
        end
      end

      tool "list_tasks" do
        description "Tasks across all agents (or one), newest first"
        annotations read_only: true
        input do
          string :agent_id, description: "only tasks for this agent"
          string :status, description: "filter by task status"
          integer :limit, minimum: 1, description: "max rows (default 100)"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.list_tasks(
            args.string?("agent_id"),
            args.string?("status"),
            args.int?("limit").try(&.to_i) || 100,
          ))
        end
      end

      tool "get_task" do
        description "One task and its result (stdout/stderr/exit code/data, null while pending)"
        annotations read_only: true
        input do
          integer :task_id, required: true, description: "task id"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.get_task(args.int("task_id")))
        end
      end

      # ---------------------------------------------------------------- loops

      tool "list_loops" do
        description "TimeLoops (repeated commands), newest first"
        annotations read_only: true
        input do
          string :agent_id, description: "only loops for this agent"
          string :status, description: "filter by loop status"
          integer :limit, minimum: 1, description: "max rows (default 100)"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.list_loops(
            args.string?("agent_id"),
            args.string?("status"),
            args.int?("limit").try(&.to_i) || 100,
          ))
        end
      end

      tool "create_loop" do
        description(
          "Queue a repeated task: the first iteration runs immediately, the " \
          "rest at a fixed cadence. The inner task is validated exactly like " \
          "create_agent_task. interval_sec 0 queues every iteration at once."
        )
        input do
          string :agent_id, required: true, description: "agent id"
          string :type, required: true, enum: TASK_TYPES.to_a.sort, description: "task type"
          property :args, JSON::Any.new({
            "type"        => JSON::Any.new("object"),
            "description" => JSON::Any.new("per-type task arguments"),
          })
          integer :count, required: true, minimum: 1, maximum: MAX_LOOP_COUNT.to_i, description: "how many iterations"
          integer :interval_sec, minimum: 0, maximum: MAX_LOOP_INTERVAL_SEC.to_i, description: "seconds between iterations (default 0)"
        end
        call do |args, _ctx|
          body = Halite.tool_body do |b|
            b.object do
              b.field "type", args.string("type")
              if (task_args = args[:args]?)
                b.field "args", task_args
              end
              b.field "count", args.int("count")
              args.int?("interval_sec").try { |v| b.field "interval_sec", v }
            end
          end
          Halite.tool_result(Halite.create_loop(args.string("agent_id"), body))
        end
      end

      tool "delete_loop" do
        description "Stop an active loop (already-enqueued iterations still run)"
        annotations destructive: true
        input do
          integer :loop_id, required: true, description: "loop id"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.delete_loop(args.int("loop_id")))
        end
      end

      # ---------------------------------------------- screenshots / downloads

      tool "list_screenshots" do
        description "Every completed screenshot task for one agent, newest first, captures inline (base64)"
        annotations read_only: true
        input do
          string :agent_id, required: true, description: "agent id"
          integer :limit, minimum: 1, description: "max rows (default 200)"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.list_screenshots(
            args.string("agent_id"),
            args.int?("limit").try(&.to_i) || 200,
          ))
        end
      end

      tool "list_downloads" do
        description "Files pulled from one implant with the download task (metadata; bytes via download_file)"
        annotations read_only: true
        input do
          string :agent_id, required: true, description: "agent id"
          integer :limit, minimum: 1, description: "max rows (default 200)"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.list_downloads(
            args.string("agent_id"),
            args.int?("limit").try(&.to_i) || 200,
          ))
        end
      end

      tool "get_download" do
        description "One downloaded file's metadata"
        annotations read_only: true
        input do
          integer :download_id, required: true, description: "download id"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.get_download(args.int("download_id")))
        end
      end

      tool "download_file" do
        description(
          "A pulled file's bytes as base64 (capped at the server's " \
          "max_result_bytes; larger files come back as metadata plus a " \
          "rest_url to fetch them over REST)"
        )
        annotations read_only: true
        input do
          integer :download_id, required: true, description: "download id"
        end
        call do |args, _ctx|
          id = args.int("download_id")
          download = Halite.store.download(id)
          if download.nil?
            MCP.error_result("download not found")
          else
            bytes = Halite.store.download_bytes(download.id)
            if bytes.nil?
              MCP.error_result("download bytes not found")
            else
              Halite.artifact_result(download.filename, bytes.bytesize.to_i64, bytes,
                "/api/v1/downloads/#{download.id}/download")
            end
          end
        end
      end

      # ----------------------------------------------------------- listeners

      tool "list_listeners" do
        description "Every callback listener with its live socket status"
        annotations read_only: true
        call do |_args, _ctx|
          Halite.tool_result(Halite.list_listeners)
        end
      end

      tool "get_listener" do
        description "One listener with its live socket status"
        annotations read_only: true
        input do
          string :listener_id, required: true, description: "listener id"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.get_listener(args.string("listener_id")))
        end
      end

      tool "create_listener" do
        description "Create a callback listener (http, tcp, dns, doh or smb); socket transports bind, SMB is a no-bind carrier"
        input do
          string :name, required: true, description: "unique listener name"
          string :host, description: "bind address (required except for smb)"
          integer :port, minimum: 1, maximum: 65_535, description: "bind port (required except for smb)"
          integer :sleep, minimum: 1, description: "beacon sleep seconds (default 30)"
          integer :jitter, minimum: 0, maximum: 100, description: "beacon jitter percent (default 20)"
          string :notes, description: "operator notes"
          string :kind, enum: ["http", "tcp", "dns", "doh", "smb"], description: "transport (default http)"
          string :domain, description: "DNS zone (required for kind dns/doh)"
          string :pipe_path, description: "SMB named-pipe path (required for kind smb)"
          string :doh_url, description: "advertised DoH callback URL, http/https " \
            "(kind doh; default path /dns-query, defaulted off the bind endpoint when absent)"
          string :tls_cert, description: "HTTPS server certificate path " \
            "(kind http to serve HTTPS on the listener socket; kind doh with an https doh_url)"
          string :tls_key, description: "HTTPS server key path (paired with tls_cert; " \
            "kind http, or kind doh with an https doh_url)"
          boolean :tls_generate, description: "generate a self-signed certificate for an " \
            "http listener instead of supplying paths (mutually exclusive with tls_cert/tls_key)"
          string :profile, description: "malleable traffic-shaping profile, a JSON " \
            "object string (docs/protocol.md \"Malleable profiles\"); empty/absent = " \
            "the default wire. Immutable once created."
        end
        call do |args, _ctx|
          body = Halite.tool_body do |b|
            b.object do
              b.field "name", args.string("name")
              args.string?("host").try { |v| b.field "host", v }
              args.int?("port").try { |v| b.field "port", v }
              args.int?("sleep").try { |v| b.field "sleep", v }
              args.int?("jitter").try { |v| b.field "jitter", v }
              args.string?("notes").try { |v| b.field "notes", v }
              args.string?("kind").try { |v| b.field "kind", v }
              args.string?("domain").try { |v| b.field "domain", v }
              args.string?("pipe_path").try { |v| b.field "pipe_path", v }
              args.string?("doh_url").try { |v| b.field "doh_url", v }
              args.string?("tls_cert").try { |v| b.field "tls_cert", v }
              args.string?("tls_key").try { |v| b.field "tls_key", v }
              args.bool?("tls_generate").try { |v| b.field "tls_generate", v }
              # Blank rides as ABSENT (the description promises empty =
              # the default wire; Profile.parse rejects "").
              if (profile = args.string?("profile")) && !profile.strip.empty?
                b.field "profile", profile
              end
            end
          end
          Halite.tool_result(Halite.create_listener(body))
        end
      end

      tool "update_listener" do
        description(
          "Toggle a listener's kill switch. Listeners are immutable " \
          "(docs/protocol.md \"Malleable profiles\"): disabling closes the " \
          "socket and rejects check-ins, enabling re-binds it; any other " \
          "change means delete + recreate."
        )
        input do
          string :listener_id, required: true, description: "listener id"
          boolean :enabled, required: true, description: "kill switch: false closes the socket"
        end
        call do |args, _ctx|
          body = Halite.tool_body do |b|
            b.object do
              b.field "enabled", args.bool("enabled")
            end
          end
          Halite.tool_result(Halite.update_listener(args.string("listener_id"), body))
        end
      end

      tool "delete_listener" do
        description "Delete a listener (closes its socket first)"
        annotations destructive: true
        input do
          string :listener_id, required: true, description: "listener id"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.delete_listener(args.string("listener_id")))
        end
      end

      tool "list_bind_addresses" do
        description(
          "Server-provided bind-address candidates (docs/protocol.md " \
          "\"Bind addresses\"): stable wildcard/loopback first, then the " \
          "machine's local IPs, then the configured addresses"
        )
        annotations read_only: true
        call do |_args, _ctx|
          Halite.tool_result(Halite.list_bind_addresses)
        end
      end

      # ------------------------------------------------------------- payloads

      tool "create_payload" do
        description(
          "Queue a one-shot implant build for a listener (202: the build runs " \
          "in the background; poll get_payload for status). NO agent is created " \
          "— the agent record appears when an implant first checks in with the " \
          "payload. Requires the server's implant source tree (HALITE_IMPLANT_DIR)."
        )
        input do
          string :listener_id, required: true, description: "listener to build against"
          string :artifact, enum: ["exe", "bin"], description: "artifact kind (default exe; bin = raw PIC blob for template loaders)"
          string :arch, enum: ["x64", "x86"], description: "target architecture (default x64)"
          integer :sleep, minimum: 1, description: "beacon sleep seconds (default: listener's)"
          integer :jitter, minimum: 0, maximum: 100, description: "beacon jitter percent (default: listener's)"
          string :name, description: "output file name (default geode.<artifact>)"
          boolean :debug, description: "bake per-step stderr logging (default false)"
          string :kill_date, description: "optional kill date, ISO YYYY-MM-DD (2000-2100)"
          string :sleep_tech, enum: ["win32", "nt", "sys", "ekko", "zilean", "foliage"], description: "sleep primitive (default win32)"
          string :sleep_mask, enum: ["none", "xor", "rc4", "aes", "chacha20", "salsa20"], description: "in-memory sleep mask (default none)"
        end
        call do |args, _ctx|
          body = Halite.tool_body do |b|
            b.object do
              args.string?("artifact").try { |v| b.field "artifact", v }
              args.string?("arch").try { |v| b.field "arch", v }
              args.int?("sleep").try { |v| b.field "sleep", v }
              args.int?("jitter").try { |v| b.field "jitter", v }
              args.string?("name").try { |v| b.field "name", v }
              args.bool?("debug").try { |v| b.field "debug", v }
              args.string?("kill_date").try { |v| b.field "kill_date", v }
              args.string?("sleep_tech").try { |v| b.field "sleep_tech", v }
              args.string?("sleep_mask").try { |v| b.field "sleep_mask", v }
            end
          end
          Halite.tool_result(Halite.create_payload(args.string("listener_id"), body))
        end
      end

      tool "list_payloads" do
        description "Built (and building) payloads, newest first"
        annotations read_only: true
        input do
          string :agent_id, description: "only payloads for this agent"
          integer :limit, minimum: 1, description: "max rows (default 100)"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.list_payloads(
            args.string?("agent_id"),
            args.int?("limit").try(&.to_i) || 100,
          ))
        end
      end

      tool "get_payload" do
        description "One payload's record (build status, snapshot of the listener endpoint)"
        annotations read_only: true
        input do
          integer :payload_id, required: true, description: "payload id"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.get_payload(args.int("payload_id")))
        end
      end

      tool "delete_payload" do
        description "Delete a payload record and its built files"
        annotations destructive: true
        input do
          integer :payload_id, required: true, description: "payload id"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.delete_payload(args.int("payload_id")))
        end
      end

      tool "download_payload" do
        description(
          "A built payload's bytes as base64 (capped at the server's " \
          "max_result_bytes; larger artifacts come back as metadata plus a " \
          "rest_url to fetch them over REST)"
        )
        annotations read_only: true
        input do
          integer :payload_id, required: true, description: "payload id"
        end
        call do |args, _ctx|
          id = args.int("payload_id")
          payload = Halite.store.payload(id)
          if payload.nil?
            MCP.error_result("payload not found")
          else
            path = Builder.payload_file(payload.id, payload.artifact)
            unless File.file?(path)
              MCP.error_result("payload file not found (status: #{payload.status})")
            else
              size = File.size(path).to_i64
              if size > Halite.config.max_result_bytes.to_i64
                # Too big to inline: metadata only, no read.
                body = Halite.tool_body do |b|
                  b.object do
                    b.field "name", payload.name
                    b.field "size", size
                    b.field "truncated", true
                    b.field "rest_url", "/api/v1/payloads/#{payload.id}/download"
                  end
                end
                MCP::ToolResult.structured(body)
              else
                Halite.artifact_result(payload.name, size, Halite.read_file_bytes(path),
                  "/api/v1/payloads/#{payload.id}/download")
              end
            end
          end
        end
      end

      # ---------------------------------------------------------------- bofs

      tool "list_bofs" do
        description "Stored COFF object files (metadata)"
        annotations read_only: true
        call do |_args, _ctx|
          Halite.tool_result(Halite.list_bofs)
        end
      end

      tool "upload_bof" do
        description "Store a COFF object file for bof tasks (data_b64, max 1 MiB)"
        input do
          string :name, required: true, description: "unique object name"
          string :data_b64, required: true, description: "the object, base64"
        end
        call do |args, _ctx|
          body = Halite.tool_body do |b|
            b.object do
              b.field "name", args.string("name")
              b.field "data_b64", args.string("data_b64")
            end
          end
          Halite.tool_result(Halite.upload_bof(body))
        end
      end

      tool "get_bof" do
        description "One stored BOF's metadata"
        annotations read_only: true
        input do
          integer :bof_id, required: true, description: "bof id"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.get_bof(args.int("bof_id")))
        end
      end

      tool "get_bof_info" do
        description "Parsed COFF info for one stored BOF (header, sections, symbols, imports, relocations)"
        annotations read_only: true
        input do
          integer :bof_id, required: true, description: "bof id"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.get_bof_info(args.int("bof_id")))
        end
      end

      tool "delete_bof" do
        description "Delete a stored BOF"
        annotations destructive: true
        input do
          integer :bof_id, required: true, description: "bof id"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.delete_bof(args.int("bof_id")))
        end
      end

      tool "download_bof" do
        description "A stored BOF's bytes as base64 (capped like download_file)"
        annotations read_only: true
        input do
          integer :bof_id, required: true, description: "bof id"
        end
        call do |args, _ctx|
          id = args.int("bof_id")
          bof = Halite.store.bof(id)
          if bof.nil?
            MCP.error_result("bof not found")
          else
            bytes = Halite.store.bof_bytes(bof.id)
            if bytes.nil?
              MCP.error_result("bof bytes not found")
            else
              Halite.artifact_result(bof.name, bytes.bytesize.to_i64, bytes,
                "/api/v1/bofs/#{bof.id}/download")
            end
          end
        end
      end

      # -------------------------------------------------------------- dotnets

      tool "list_dotnets" do
        description "Stored .NET executables (metadata)"
        annotations read_only: true
        call do |_args, _ctx|
          Halite.tool_result(Halite.list_dotnets)
        end
      end

      tool "upload_dotnet" do
        description "Store a .NET executable for dotnet tasks (data_b64, no size cap)"
        input do
          string :name, required: true, description: "unique file name"
          string :data_b64, required: true, description: "the file, base64"
        end
        call do |args, _ctx|
          body = Halite.tool_body do |b|
            b.object do
              b.field "name", args.string("name")
              b.field "data_b64", args.string("data_b64")
            end
          end
          Halite.tool_result(Halite.upload_dotnet(body))
        end
      end

      tool "get_dotnet" do
        description "One stored .NET file's metadata"
        annotations read_only: true
        input do
          integer :dotnet_id, required: true, description: "dotnet id"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.get_dotnet(args.int("dotnet_id")))
        end
      end

      tool "get_dotnet_info" do
        description "Parsed PE info for one stored .NET file (headers, sections, imports, exports, CLI metadata)"
        annotations read_only: true
        input do
          integer :dotnet_id, required: true, description: "dotnet id"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.get_dotnet_info(args.int("dotnet_id")))
        end
      end

      tool "delete_dotnet" do
        description "Delete a stored .NET file"
        annotations destructive: true
        input do
          integer :dotnet_id, required: true, description: "dotnet id"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.delete_dotnet(args.int("dotnet_id")))
        end
      end

      tool "download_dotnet" do
        description "A stored .NET file's bytes as base64 (capped like download_file)"
        annotations read_only: true
        input do
          integer :dotnet_id, required: true, description: "dotnet id"
        end
        call do |args, _ctx|
          id = args.int("dotnet_id")
          dotnet = Halite.store.dotnet(id)
          if dotnet.nil?
            MCP.error_result("dotnet not found")
          else
            bytes = Halite.store.dotnet_bytes(dotnet.id)
            if bytes.nil?
              MCP.error_result("dotnet bytes not found")
            else
              Halite.artifact_result(dotnet.name, bytes.bytesize.to_i64, bytes,
                "/api/v1/dotnets/#{dotnet.id}/download")
            end
          end
        end
      end

      # ---------------------------------------------------------------- events

      tool "list_events" do
        description "The audit/event log (agent registrations, check-ins, task results, logins, ...)"
        annotations read_only: true
        input do
          string :agent_id, description: "only events for this agent"
          integer :limit, minimum: 1, description: "max rows (default 100)"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.list_events(
            args.string?("agent_id"),
            args.int?("limit").try(&.to_i) || 100,
          ))
        end
      end

      # ---------------------------------------------------------- users (settings)

      tool "list_users" do
        description "Operator accounts (username, created_at — key-free summaries; a fresh API key is exposed only by add_user)"
        annotations read_only: true
        call do |_args, _ctx|
          Halite.tool_result(Halite.list_users)
        end
      end

      tool "add_user" do
        description "Create an operator account; the response is the only place its fresh API key is exposed"
        input do
          string :username, required: true, description: "unique username"
          string :password, required: true, description: "login password"
        end
        call do |args, _ctx|
          body = Halite.tool_body do |b|
            b.object do
              b.field "username", args.string("username")
              b.field "password", args.string("password")
            end
          end
          Halite.tool_result(Halite.add_user(body))
        end
      end

      tool "delete_user" do
        description "Delete an operator account"
        annotations destructive: true
        input do
          string :username, required: true, description: "username"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.delete_user(args.string("username")))
        end
      end

      # --------------------------------------------------------------- webhooks

      tool "list_webhooks" do
        description "Configured event webhooks (Discord-style POSTs)"
        annotations read_only: true
        call do |_args, _ctx|
          Halite.tool_result(Halite.list_webhooks)
        end
      end

      tool "create_webhook" do
        description(
          "Add an event webhook. events is a comma-separated subscription list " \
          "(empty = every kind); template is an optional JSON body template " \
          "(omitted = the Discord-compatible default)."
        )
        input do
          string :name, required: true, description: "unique webhook name"
          string :url, required: true, description: "POST endpoint"
          string :events, description: "comma-separated event kinds (empty = all)"
          string :template, description: "JSON body template with {event}/{summary}/{detail} placeholders"
          boolean :enabled, description: "deliver or hold (default true)"
        end
        call do |args, _ctx|
          body = Halite.tool_body do |b|
            b.object do
              b.field "name", args.string("name")
              b.field "url", args.string("url")
              args.string?("events").try { |v| b.field "events", v }
              args.string?("template").try { |v| b.field "template", v }
              args.bool?("enabled").try { |v| b.field "enabled", v }
            end
          end
          Halite.tool_result(Halite.create_webhook(body))
        end
      end

      tool "update_webhook" do
        description "Update a webhook (only the fields given)"
        input do
          integer :webhook_id, required: true, description: "webhook id"
          string :name, description: "new name"
          string :url, description: "new POST endpoint"
          string :events, description: "comma-separated event kinds"
          string :template, description: "JSON body template"
          boolean :enabled, description: "deliver or hold"
        end
        call do |args, _ctx|
          body = Halite.tool_body do |b|
            b.object do
              args.string?("name").try { |v| b.field "name", v }
              args.string?("url").try { |v| b.field "url", v }
              args.string?("events").try { |v| b.field "events", v }
              args.string?("template").try { |v| b.field "template", v }
              args.bool?("enabled").try { |v| b.field "enabled", v }
            end
          end
          Halite.tool_result(Halite.update_webhook(args.int("webhook_id"), body))
        end
      end

      tool "delete_webhook" do
        description "Delete a webhook"
        annotations destructive: true
        input do
          integer :webhook_id, required: true, description: "webhook id"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.delete_webhook(args.int("webhook_id")))
        end
      end

      tool "test_webhook" do
        description "Deliver one sample payload to a webhook synchronously and report the endpoint's answer"
        input do
          integer :webhook_id, required: true, description: "webhook id"
        end
        call do |args, _ctx|
          Halite.tool_result(Halite.test_webhook(args.int("webhook_id")))
        end
      end
    end
  end
end