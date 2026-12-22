require "json"
require "uri"
require "yaml"

module Halite
  # Task types understood by the implant (see docs/protocol.md).
  TASK_TYPES = Set.new(%w[sysinfo shell powershell exec dir enum_dir type download upload
    ps privs cd screenshot spawn spawnas sleep kill inject killproc
    del keylog pivot bof dotnet token])

  # Injection methods the implant understands for `inject` tasks (see
  # docs/protocol.md and implant/src/tasks.c do_inject).
  INJECT_METHODS = Set.new(%w[createremotethread apc processhollowing
    threadhijack])

  # A row of `listeners` — a named callback endpoint implants check into.
  # Each enabled listener owns a dedicated socket on the server (see
  # ListenerManager); payloads are generated against a listener and inherit
  # its host/port/sleep/jitter (snapshotted onto the payload row at build
  # time, so history survives later listener edits).
  #
  # JSON::Serializable / YAML::Serializable are mixed in so a listener can
  # round-trip through the JSON/YAML forms the API and config file speak
  # (from_rs stays the row-based constructor). Nullable fields emit null
  # like the wire format always did; to_json(json, &) additionally lets
  # callers append runtime fields (socket status) inside the object.
  struct Listener
    include JSON::Serializable
    include YAML::Serializable

    getter id : String
    getter name : String
    getter host : String
    getter port : Int32
    getter sleep : Int32
    getter jitter : Int32
    getter enabled : Bool
    getter notes : String
    getter created_at : String
    getter agent_count : Int32
    getter payload_count : Int32
    # Transport: "http" (HTTP over TCP, the default), "tcp" (raw Halite frames
    # over TCP, no HTTP) or "dns" (UDP TXT queries). DNS listeners
    # additionally carry the zone *domain* check-in queries are encoded
    # under (required for kind "dns", NULL otherwise).
    getter kind : String
    @[JSON::Field(emit_null: true)]
    getter domain : String?

    def initialize(@id, @name, @host, @port, @sleep, @jitter, @enabled, @notes,
                   @created_at, @agent_count = 0, @payload_count = 0,
                   @kind = "http", @domain = nil)
    end

    def self.from_rs(rs)
      new(
        id: rs.read(String),
        name: rs.read(String),
        host: rs.read(String),
        port: rs.read(Int32),
        sleep: rs.read(Int32),
        jitter: rs.read(Int32),
        enabled: rs.read(Int32) != 0,
        notes: rs.read(String),
        created_at: rs.read(String),
        kind: rs.read(String),
        domain: rs.read(String?),
        agent_count: rs.read(Int64).to_i,
        payload_count: rs.read(Int64).to_i,
      )
    end

    def endpoint : String
      "#{host}:#{port}"
    end

    # The block runs inside the object, letting the API layer append
    # runtime fields (listener socket status) without the model knowing
    # about the ListenerManager.
    def to_json(json : JSON::Builder, &)
      json.object do
        json.field "id", id
        json.field "name", name
        json.field "host", host
        json.field "port", port
        json.field "sleep", sleep
        json.field "jitter", jitter
        json.field "enabled", enabled
        json.field "notes", notes
        json.field "created_at", created_at
        json.field "agent_count", agent_count
        json.field "payload_count", payload_count
        json.field "kind", kind
        json.field "domain", domain
        yield
      end
    end
  end

  # A row of `agents` (column order of Store::AGENT_SELECT).
  #
  # JSON::Serializable / YAML::Serializable are mixed in for the same
  # round-tripping reason as Listener (os_info is JSON-only: JSON::Any has
  # no YAML constructor). The hand-written to_json below stays the wire
  # format — it takes precedence over the macro's overloads — because the
  # API exposes *key* selectively.
  struct Agent
    include JSON::Serializable
    include YAML::Serializable

    getter id : String
    getter name : String
    getter key : String
    getter status : String
    getter tags : String
    getter notes : String
    @[JSON::Field(emit_null: true)]
    @[YAML::Field(emit_null: true)]
    getter hostname : String?
    @[JSON::Field(emit_null: true)]
    @[YAML::Field(emit_null: true)]
    getter username : String?
    @[JSON::Field(emit_null: true)]
    @[YAML::Field(emit_null: true)]
    getter ip : String?
    @[JSON::Field(emit_null: true)]
    @[YAML::Field(ignore: true)]
    getter os_info : JSON::Any?
    # NULL until the agent's first check-in initializes the record.
    @[JSON::Field(emit_null: true)]
    @[YAML::Field(emit_null: true)]
    getter first_seen : String?
    @[JSON::Field(emit_null: true)]
    @[YAML::Field(emit_null: true)]
    getter last_seen : String?
    getter sleep : Int32
    getter jitter : Int32
    @[JSON::Field(emit_null: true)]
    @[YAML::Field(emit_null: true)]
    getter listener_id : String?
    # Beacon->beacon pivot attribution (docs/protocol.md "Pivoting"): the
    # agent whose pivot listener relayed this agent's first check-in; NULL
    # for direct connections. Set once, never changed afterwards.
    @[JSON::Field(emit_null: true)]
    @[YAML::Field(emit_null: true)]
    getter parent_agent_id : String?
    getter pending_tasks : Int32

    def initialize(@id, @name, @key, @status, @tags, @notes, @hostname, @username, @ip,
                   @os_info, @first_seen, @last_seen, @sleep, @jitter,
                   @listener_id = nil, @parent_agent_id = nil, @pending_tasks = 0)
    end

    def self.from_rs(rs)
      new(
        id: rs.read(String),
        name: rs.read(String),
        key: rs.read(String),
        status: rs.read(String),
        tags: rs.read(String),
        notes: rs.read(String),
        hostname: rs.read(String?),
        username: rs.read(String?),
        ip: rs.read(String?),
        os_info: parse_os_info(rs.read(String?)),
        first_seen: rs.read(String?),
        last_seen: rs.read(String?),
        sleep: rs.read(Int32),
        jitter: rs.read(Int32),
        listener_id: rs.read(String?),
        parent_agent_id: rs.read(String?),
        pending_tasks: rs.read(Int64).to_i,
      )
    end

    def self.parse_os_info(raw : String?) : JSON::Any?
      return nil unless raw
      JSON.parse(raw)
    rescue JSON::ParseException
      nil
    end

    # *include_key* exposes the agent key (creation / operator detail views).
    def to_json(json : JSON::Builder, include_key : Bool = false)
      json.object do
        json.field "id", id
        json.field "name", name
        json.field "status", status
        json.field "tags", tags
        json.field "notes", notes
        json.field "hostname", hostname
        json.field "username", username
        json.field "ip", ip
        json.field "os_info", os_info
        json.field "first_seen", first_seen
        json.field "last_seen", last_seen
        json.field "sleep", sleep
        json.field "jitter", jitter
        json.field "listener_id", listener_id
        json.field "parent_agent_id", parent_agent_id
        json.field "pending_tasks", pending_tasks
        json.field "key", key if include_key
      end
    end
  end

  # Validates an operator-supplied kill date (payload builds) and converts
  # it to epoch seconds at UTC midnight — the value baked into the implant
  # as -DHALITE_KILL_EPOCH. Accepts the ISO form YYYY-MM-DD only, with a
  # sane year range (2000-2100) and a real calendar date; blank input is
  # "no kill date" (nil). Raises ArgumentError with a human-readable reason
  # otherwise (the payload route turns that into a 400 before persisting).
  def self.parse_kill_date(raw : String?) : Int64?
    text = raw.try &.strip
    return nil if text.nil? || text.empty?
    unless text.matches?(/\A\d{4}-\d{2}-\d{2}\z/)
      raise ArgumentError.new("kill_date must be an ISO date (YYYY-MM-DD)")
    end
    year = text[0, 4].to_i
    month = text[5, 2].to_i
    day = text[8, 2].to_i
    unless (2000..2100).includes?(year)
      raise ArgumentError.new("kill_date year must be between 2000 and 2100")
    end
    # Time.utc raises on an impossible calendar date (Feb 30, month 13, ...);
    # re-raise with an operator-readable message (the route surfaces it).
    begin
      time = Time.utc(year, month, day)
    rescue ArgumentError
      raise ArgumentError.new("kill_date is not a real calendar date")
    end
    time.to_unix
  end

  # A row of `payloads` — one server-side implant build. A build carries no
  # agent identity: the implant registers itself (by payload id) on its first
  # check-in, and *agent_id* is set then to the agent that registered — NULL
  # until (unless) some implant checks in with this payload.
  struct Payload
    getter id : Int64
    getter agent_id : String?
    getter listener_id : String?
    getter artifact : String # "exe" | "ps1" | "bin" (ps1 = dropper script with the binary base64-embedded; bin = raw PIC blob for manual-map loaders)
    getter arch : String     # "x64" | "x86"
    getter host : String
    getter port : Int32
    getter sleep : Int32
    getter jitter : Int32
    getter name : String   # operator-chosen file name (download disposition)
    getter status : String # "building" | "ready" | "failed"
    getter size : Int64
    getter log : String # compiler output (tail), for failed builds
    getter created_at : String
    # Transport snapshot of the listener at build time: "http" or "dns",
    # plus the DNS zone domain for dns builds (baked in as -D defines).
    getter transport : String
    getter dns_domain : String?
    # Debug build: bakes -DHALITE_DEBUG in; the implant then logs a detail
    # line per protocol step to stderr instead of staying silent.
    getter debug : Bool
    # Optional kill date (ISO YYYY-MM-DD): the builder converts it to UTC
    # midnight epoch seconds and bakes -DHALITE_KILL_EPOCH in; the implant
    # exits cleanly on/after it. NULL when the build had no kill date.
    getter kill_date : String?

    def initialize(@id, @agent_id, @listener_id, @artifact, @arch, @host, @port, @sleep,
                   @jitter, @name, @status, @size, @log, @created_at,
                   @transport = "http", @dns_domain = nil, @debug = false,
                   @kill_date = nil)
    end

    def self.from_rs(rs)
      new(
        id: rs.read(Int64),
        agent_id: rs.read(String?),
        listener_id: rs.read(String?),
        artifact: rs.read(String),
        arch: rs.read(String),
        host: rs.read(String),
        port: rs.read(Int32),
        sleep: rs.read(Int32),
        jitter: rs.read(Int32),
        name: rs.read(String),
        status: rs.read(String),
        size: rs.read(Int64),
        log: rs.read(String),
        created_at: rs.read(String),
        transport: rs.read(String),
        dns_domain: rs.read(String?),
        debug: rs.read(Int32) != 0,
        kill_date: rs.read(String?),
      )
    end

    def to_json(json : JSON::Builder)
      json.object do
        json.field "id", id
        json.field "agent_id", agent_id
        json.field "listener_id", listener_id
        json.field "artifact", artifact
        json.field "arch", arch
        json.field "host", host
        json.field "port", port
        json.field "sleep", sleep
        json.field "jitter", jitter
        json.field "name", name
        json.field "status", status
        json.field "size", size
        json.field "log", log
        json.field "created_at", created_at
        json.field "transport", transport
        json.field "dns_domain", dns_domain
        json.field "debug", debug
        json.field "kill_date", kill_date
      end
    end
  end

  # A row of `tasks`.
  struct Task
    getter id : Int64
    getter agent_id : String
    getter type : String
    getter args : JSON::Any
    getter status : String
    getter created_at : String
    getter dispatched_at : String?
    getter completed_at : String?

    def initialize(@id, @agent_id, @type, @args, @status, @created_at, @dispatched_at, @completed_at)
    end

    def self.from_rs(rs)
      new(
        id: rs.read(Int64),
        agent_id: rs.read(String),
        type: rs.read(String),
        args: parse_args(rs.read(String)),
        status: rs.read(String),
        created_at: rs.read(String),
        dispatched_at: rs.read(String?),
        completed_at: rs.read(String?),
      )
    end

    def self.parse_args(raw : String) : JSON::Any
      JSON.parse(raw)
    rescue JSON::ParseException
      JSON::Any.new({} of String => JSON::Any)
    end

    def to_json(json : JSON::Builder)
      json.object do
        json.field "id", id
        json.field "agent_id", agent_id
        json.field "type", type
        json.field "args", args
        json.field "status", status
        json.field "created_at", created_at
        json.field "dispatched_at", dispatched_at
        json.field "completed_at", completed_at
      end
    end
  end

  # A row of `task_results`, looked up by task.
  struct TaskResult
    getter task_id : Int64
    getter agent_id : String
    getter exit_code : Int32?
    getter stdout : String
    getter stderr : String
    getter data_b64 : String?
    getter created_at : String

    def initialize(@task_id, @agent_id, @exit_code, @stdout, @stderr, @data_b64, @created_at)
    end

    def self.from_rs(rs)
      new(
        task_id: rs.read(Int64),
        agent_id: rs.read(String),
        exit_code: rs.read(Int32?),
        stdout: rs.read(String),
        stderr: rs.read(String),
        data_b64: rs.read(String?),
        created_at: rs.read(String),
      )
    end

    def to_json(json : JSON::Builder)
      json.object do
        json.field "task_id", task_id
        json.field "agent_id", agent_id
        json.field "exit_code", exit_code
        json.field "stdout", stdout
        json.field "stderr", stderr
        json.field "data_b64", data_b64
        json.field "created_at", created_at
      end
    end
  end

  # A row of `loops` — a TimeLoop the operator started (docs/protocol.md
  # "TimeLoop"): re-run the *type*/*args* task *count* times, one iteration
  # every *interval_sec* seconds (0 = queue them all at once). The
  # scheduler fiber (loop_scheduler.cr) enqueues due iterations as regular
  # task rows tagged args.loop = {id, iteration, total}; *iteration* counts
  # the iterations already enqueued and *status* is one of active/done/
  # stopped. Iterations are ordinary tasks, so dispatch, results, the Jobs
  # table, the session transcript and webhooks all work unchanged.
  struct Loop
    getter id : Int64
    getter agent_id : String
    getter type : String
    getter args : JSON::Any
    getter count : Int64
    getter interval_sec : Int64
    getter iteration : Int64
    getter status : String
    getter created_at : String
    getter next_run_at : String

    def initialize(@id, @agent_id, @type, @args, @count, @interval_sec,
                   @iteration, @status, @created_at, @next_run_at)
    end

    def self.from_rs(rs)
      new(
        id: rs.read(Int64),
        agent_id: rs.read(String),
        type: rs.read(String),
        args: Task.parse_args(rs.read(String)),
        count: rs.read(Int64),
        interval_sec: rs.read(Int64),
        iteration: rs.read(Int64),
        status: rs.read(String),
        created_at: rs.read(String),
        next_run_at: rs.read(String),
      )
    end

    def to_json(json : JSON::Builder)
      json.object do
        json.field "id", id
        json.field "agent_id", agent_id
        json.field "type", type
        json.field "args", args
        json.field "count", count
        json.field "interval_sec", interval_sec
        json.field "iteration", iteration
        json.field "status", status
        json.field "created_at", created_at
        json.field "next_run_at", next_run_at
      end
    end
  end

  # A row of `events` (audit log).
  struct Event
    getter id : Int64
    getter agent_id : String?
    getter kind : String
    getter payload : JSON::Any
    getter created_at : String

    def initialize(@id, @agent_id, @kind, @payload, @created_at)
    end

    def self.from_rs(rs)
      new(
        id: rs.read(Int64),
        agent_id: rs.read(String?),
        kind: rs.read(String),
        payload: parse_payload(rs.read(String)),
        created_at: rs.read(String),
      )
    end

    def self.parse_payload(raw : String) : JSON::Any
      JSON.parse(raw)
    rescue JSON::ParseException
      JSON::Any.new({} of String => JSON::Any)
    end

    def to_json(json : JSON::Builder)
      json.object do
        json.field "id", id
        json.field "agent_id", agent_id
        json.field "kind", kind
        json.field "payload", payload
        json.field "created_at", created_at
      end
    end
  end

  # ---------------------------------------------------------------- session

  # A row of `agent_console` — one line of an implant's persistent console
  # transcript (docs/protocol.md "Session state"). *level* matches the
  # client's log levels (0 = debug, 1 = info).
  struct ConsoleLine
    getter id : Int64
    getter agent_id : String
    getter level : Int32
    getter text : String
    getter created_at : String

    def initialize(@id, @agent_id, @level, @text, @created_at)
    end

    def self.from_rs(rs)
      new(
        id: rs.read(Int64),
        agent_id: rs.read(String),
        level: rs.read(Int32),
        text: rs.read(String),
        created_at: rs.read(String),
      )
    end
  end

  # The newest `ps` snapshot of `agent_processes` — one completed process
  # listing, raw stdout. Reconstruction just takes the newest row.
  struct ProcessSnapshot
    getter task_id : Int64
    getter executed_at : String
    getter retrieved_at : String
    getter stdout : String

    def initialize(@task_id, @executed_at, @retrieved_at, @stdout)
    end

    def self.from_rs(rs)
      new(
        task_id: rs.read(Int64),
        executed_at: rs.read(String),
        retrieved_at: rs.read(String),
        stdout: rs.read(String),
      )
    end

    def to_json(json : JSON::Builder)
      json.object do
        json.field "task_id", task_id
        json.field "executed_at", executed_at
        json.field "retrieved_at", retrieved_at
        json.field "stdout", stdout
      end
    end
  end

  # One row of `agent_dir_listings` — a completed `enum_dir` listing. The
  # session replay applies rows oldest-first, so a folder listed twice
  # ends up with the newest data.
  struct DirListing
    getter task_id : Int64
    getter path : String
    getter executed_at : String
    getter retrieved_at : String
    getter listing : String

    def initialize(@task_id, @path, @executed_at, @retrieved_at, @listing)
    end

    def self.from_rs(rs)
      new(
        task_id: rs.read(Int64),
        path: rs.read(String),
        executed_at: rs.read(String),
        retrieved_at: rs.read(String),
        listing: rs.read(String),
      )
    end

    def to_json(json : JSON::Builder)
      json.object do
        json.field "task_id", task_id
        json.field "path", path
        json.field "executed_at", executed_at
        json.field "retrieved_at", retrieved_at
        json.field "listing", listing
      end
    end
  end

  # One implant's persistent session state (docs/protocol.md "Session
  # state"): what GET /api/v1/agents/:id/session serves and the client
  # replays when it (re)selects the implant. Console lines and listings
  # are chronological (oldest first); *process* is the newest snapshot
  # (or nil when `ps` never ran).
  struct AgentSession
    getter agent_id : String
    getter cwd : String?
    getter console : Array(ConsoleLine)
    getter process : ProcessSnapshot?
    getter listings : Array(DirListing)

    def initialize(@agent_id, @cwd, @console, @process, @listings)
    end

    def to_json(json : JSON::Builder)
      json.object do
        json.field "agent_id", agent_id
        json.field "cwd", cwd
        json.field "console" do
          json.array do
            console.each do |line|
              json.object do
                json.field "ts", line.created_at
                json.field "level", line.level
                json.field "text", line.text
              end
            end
          end
        end
        json.field "process" do
          if snap = process
            snap.to_json(json)
          else
            json.null
          end
        end
        json.field "listings" do
          json.array do
            listings.each &.to_json(json)
          end
        end
      end
    end
  end

  # Event kinds a webhook can subscribe to (docs/protocol.md "Webhooks").
  # The order here is the documented one; the Set is the membership check.
  WEBHOOK_EVENT_KINDS = ["agent_registered", "agent_checkin", "task_complete",
                         "task_failed", "listener_bind_error", "user_login",
                         "user_login_failed"]
  WEBHOOK_EVENTS = Set.new(WEBHOOK_EVENT_KINDS)

  # A row of `webhooks` — a Discord-style event POST endpoint. Recorded
  # events are delivered asynchronously as JSON bodies to *url* (see
  # WebhookDispatcher); *events* narrows delivery to a comma-separated list
  # of event kinds (NULL or empty = every kind), *template* is an optional
  # JSON body template with {event}/{agent}/{name}/{time}/{detail}/{summary}
  # placeholders (NULL = the Discord-compatible default), *enabled* is the
  # kill switch.
  struct Webhook
    include JSON::Serializable
    include YAML::Serializable

    getter id : Int64
    getter name : String
    getter url : String
    @[JSON::Field(emit_null: true)]
    getter events : String?
    @[JSON::Field(emit_null: true)]
    getter template : String?
    getter enabled : Bool
    getter created_at : String

    def initialize(@id, @name, @url, @events, @template, @enabled, @created_at)
    end

    def self.from_rs(rs)
      new(
        id: rs.read(Int64),
        name: rs.read(String),
        url: rs.read(String),
        events: rs.read(String?),
        template: rs.read(String?),
        enabled: rs.read(Int32) != 0,
        created_at: rs.read(String),
      )
    end

    def to_json(json : JSON::Builder)
      json.object do
        json.field "id", id
        json.field "name", name
        json.field "url", url
        json.field "events", events
        json.field "template", template
        json.field "enabled", enabled
        json.field "created_at", created_at
      end
    end
  end

  # A row of `bofs` — a stored COFF object file for in-memory execution
  # (docs/protocol.md "BOFs"; the implant-side loader is implant/src/bof.c).
  # The row's metadata only: raw *bytes* are read on demand at task
  # dispatch time (Store#bof_bytes) and never ride JSON. *sha256* is
  # computed server-side at insert over exactly the stored bytes.
  struct Bof
    getter id : Int64
    getter name : String
    getter sha256 : String
    getter size : Int64
    getter created_at : String

    def initialize(@id, @name, @sha256, @size, @created_at)
    end

    def self.from_rs(rs)
      new(
        id: rs.read(Int64),
        name: rs.read(String),
        sha256: rs.read(String),
        size: rs.read(Int64),
        created_at: rs.read(String),
      )
    end

    def to_json(json : JSON::Builder)
      json.object do
        json.field "id", id
        json.field "name", name
        json.field "sha256", sha256
        json.field "size", size
        json.field "created_at", created_at
      end
    end
  end

  # A row of `dotnets` — a stored .NET executable for the `dotnet` task
  # (docs/protocol.md "Dotnet"; the implant-side executors are
  # implant/src/dotnet.c — inline .NET Framework hosting or a spawned
  # process). The row's metadata only: raw *bytes* are read on demand at
  # task dispatch time (Store#dotnet_bytes) and never ride JSON. *sha256*
  # is computed server-side at insert over exactly the stored bytes.
  struct Dotnet
    getter id : Int64
    getter name : String
    getter sha256 : String
    getter size : Int64
    getter created_at : String

    def initialize(@id, @name, @sha256, @size, @created_at)
    end

    def self.from_rs(rs)
      new(
        id: rs.read(Int64),
        name: rs.read(String),
        sha256: rs.read(String),
        size: rs.read(Int64),
        created_at: rs.read(String),
      )
    end

    def to_json(json : JSON::Builder)
      json.object do
        json.field "id", id
        json.field "name", name
        json.field "sha256", sha256
        json.field "size", size
        json.field "created_at", created_at
      end
    end
  end

  # A row of `downloads` — a file an implant pulled with the `download`
  # task. The row's metadata only: raw *bytes* are read on demand via
  # Store#download_bytes (/api/v1/downloads/:id/download) and never ride
  # JSON. *sha256* is computed server-side at insert over exactly the
  # stored bytes (bofs precedent); *filename* is the basename of *path*,
  # the save-dialog / Content-Disposition suggestion.
  struct Download
    getter id : Int64
    getter agent_id : String
    getter task_id : Int64
    getter path : String
    getter filename : String
    getter size : Int64
    getter sha256 : String
    getter created_at : String

    def initialize(@id, @agent_id, @task_id, @path, @filename, @size, @sha256, @created_at)
    end

    def self.from_rs(rs)
      new(
        id: rs.read(Int64),
        agent_id: rs.read(String),
        task_id: rs.read(Int64),
        path: rs.read(String),
        filename: rs.read(String),
        size: rs.read(Int64),
        sha256: rs.read(String),
        created_at: rs.read(String),
      )
    end

    def to_json(json : JSON::Builder)
      json.object do
        json.field "id", id
        json.field "agent_id", agent_id
        json.field "task_id", task_id
        json.field "path", path
        json.field "filename", filename
        json.field "size", size
        json.field "sha256", sha256
        json.field "created_at", created_at
      end
    end
  end

  # ------------------------------------------------------- webhook validation

  # Field validation shared by the REST layer (routes.cr) and the config
  # file parser (server_config.cr). Each returns an error message, or nil
  # when the value is acceptable; *events*/*template* accept nil (field not
  # mentioned / no filter / default template).

  def self.validate_webhook_name(name : String) : String?
    name = name.strip
    return "name is required" if name.empty?
    return "name too long (max 128 characters)" if name.size > 128
    nil
  end

  def self.validate_webhook_url(url : String) : String?
    url = url.strip
    return "url is required" if url.empty?
    return "url too long (max 2048 characters)" if url.size > 2048
    begin
      uri = URI.parse(url)
    rescue URI::Error
      return "url is not a valid URI"
    end
    unless {"http", "https"}.includes?(uri.scheme)
      return "url must be an http(s) URL"
    end
    host = uri.host
    if host.nil? || host.empty?
      return "url must include a host"
    end
    # URI parsing is lenient (it accepts spaces and other oddities in the
    # authority); keep the host to characters real hostnames/IPv6 literals
    # use so a typo fails at creation, not at delivery time.
    unless host.matches?(/^[A-Za-z0-9.\[\]:-]+$/)
      return "url host may only contain letters, digits, dot, bracket, colon and dash"
    end
    nil
  end

  def self.validate_webhook_events(events : String?) : String?
    return nil unless events
    return "events too long (max 512 characters)" if events.size > 512
    events.split(',').each do |item|
      item = item.strip
      next if item.empty?
      unless WEBHOOK_EVENTS.includes?(item)
        return "unknown webhook event: #{item} (valid: #{WEBHOOK_EVENT_KINDS.join(", ")})"
      end
    end
    nil
  end

  def self.validate_webhook_template(template : String?) : String?
    return nil unless template
    return "template too long (max 4096 characters)" if template.size > 4096
    parsed =
      begin
        JSON.parse(template)
      rescue JSON::ParseException
        return "template must be valid JSON"
      end
    return "template must be a JSON object" unless parsed.as_h?
    nil
  end

  # ---------------------------------------------------------- bof validation

  # Field validation shared by the REST layer (routes.cr).
  def self.validate_bof_name(name : String) : String?
    name = name.strip
    return "name is required" if name.empty?
    return "name too long (max 128 characters)" if name.size > 128
    nil
  end

  # ------------------------------------------------------- dotnet validation

  # Field validation shared by the REST layer (routes.cr) — same rules as
  # BOF names (the dotnets table is the bofs table's sibling, just without
  # the 1 MiB size cap).
  def self.validate_dotnet_name(name : String) : String?
    name = name.strip
    return "name is required" if name.empty?
    return "name too long (max 128 characters)" if name.size > 128
    nil
  end

  # The execution modes a `dotnet` task accepts (implant/src/dotnet.c:
  # inline = .NET Framework hosting in the implant process, subproc = a
  # spawned process). Mode is REQUIRED in the task args.
  DOTNET_MODES = Set.new(%w[inline subproc])
end
