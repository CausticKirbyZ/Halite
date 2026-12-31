require "json"
require "uri"
require "yaml"
require "db"

module Halite
  # Task types understood by the implant (see docs/protocol.md).
  TASK_TYPES = Set.new(%w[sysinfo shell powershell exec dir enum_dir type download upload
    ps privs cd screenshot spawn spawnas sleep kill inject killproc
    del keylog pivot bof dotnet token])

  # SMB named-pipe endpoint validation shared by the listener API, config
  # seed and pivot-task validation. A pipe path is either \\.\pipe\name or
  # \\host\pipe\name. The final component is a single named-pipe component;
  # Windows limits the complete path to 256 characters.
  module SMB
    def self.valid_pipe_path?(path : String) : Bool
      return false if path.empty? || path.size > 256
      return false unless path.each_char.all? { |c| c.ord >= 0x20 && c.ord != 0x7f }
      # The implant also accepts a bare local pipe component. Keep that
      # shorthand usable by the operator UI while accepting both UNC forms.
      return !path.includes?('\\') && !path.includes?('/') if !path.starts_with?("\\\\")
      return false unless path.starts_with?("\\\\")

      parts = path[2..].split('\\')
      return false unless parts.size == 3
      host, pipe, name = parts
      return false if host.empty? || name.empty?
      return false unless host.matches?(/^[A-Za-z0-9._:\[\]-]+$/)
      return false unless pipe.downcase == "pipe"
      return false if name.includes?('/')
      true
    end

    def self.pipe_host(path : String) : String?
      return nil unless valid_pipe_path?(path) && path.starts_with?("\\\\")
      path[2..].split('\\')[0]
    end
  end

  # Injection methods the implant understands for `inject` tasks (see
  # docs/protocol.md and implant/src/tasks.c do_inject).
  INJECT_METHODS = Set.new(%w[createremotethread apc processhollowing
    threadhijack])

  # ---------------------------------------------------------- doh validation

  # DoH listener fields (docs/protocol.md "DoH transport wire contract"):
  # the advertised callback URL and its HTTPS certificate/key paths.
  module DoH
    # The advertised path a doh_url without one resolves to.
    DEFAULT_PATH = "/dns-query"

    # Validates an operator-supplied doh_url: an http/https URI with a
    # host, no query/fragment (the URL is baked verbatim into the implant
    # and compared verbatim at request time — extra parts would silently
    # diverge), host charset like the webhook URL validator. Returns an
    # error message, or nil when the value is acceptable.
    def self.validate_url(raw : String) : String?
      url = raw.strip
      return "doh_url is required" if url.empty?
      return "doh_url too long (max 2048 characters)" if url.size > 2048
      uri =
        begin
          URI.parse(url)
        rescue URI::Error
          return "doh_url is not a valid URI"
        end
      unless {"http", "https"}.includes?(uri.scheme)
        return "doh_url must be an http or https URL"
      end
      host = uri.host
      if host.nil? || host.empty?
        return "doh_url must include a host"
      end
      unless host.matches?(/^[A-Za-z0-9.\[\]:-]+$/)
        return "doh_url host may only contain letters, digits, dot, bracket, colon and dash"
      end
      unless uri.query.nil? && uri.fragment.nil?
        return "doh_url must not carry a query or fragment"
      end
      # The path is matched verbatim against incoming request paths: keep
      # it to the charset a request path can carry without escaping.
      if (path = uri.path) && !path.empty? && path != "/"
        unless path.matches?(/^[A-Za-z0-9._\/-]+$/)
          return "doh_url path may only contain letters, digits, dot, slash, dash, underscore"
        end
      end
      nil
    end

    # The URL scheme (nil when unparseable — validated before this runs).
    def self.https?(raw : String) : Bool
      URI.parse(raw).scheme == "https"
    rescue URI::Error
      false
    end

    # Resolves the doh_url STORED on a listener row: *raw* when given
    # (path defaulted to DEFAULT_PATH when the URL carries none), else the
    # plain-HTTP default off the bind endpoint (http://host:port/dns-query).
    # The resolved form is what the implant bakes in and what the listener
    # handler matches request paths against, so a doh row always carries a
    # complete URL.
    def self.resolve_url(raw : String?, host : String, port : Int32) : String
      text = raw.try &.strip
      if text.nil? || text.empty?
        return "http://#{host}:#{port}#{DEFAULT_PATH}"
      end
      uri = URI.parse(text)
      if uri.path.empty? || uri.path == "/"
        uri.path = DEFAULT_PATH
        uri.to_s
      else
        text
      end
    end
  end

  # DB::Serializable converters for columns that store JSON as TEXT. The
  # converter is called with the ResultSet positioned at the field's column
  # and must consume exactly that one column (see DB::Field(converter:)).
  module OsInfoConverter
    def self.from_rs(rs : DB::ResultSet) : JSON::Any?
      Agent.parse_os_info(rs.read(String?))
    end
  end

  # Shared by Task#args and Loop#args.
  module ArgsConverter
    def self.from_rs(rs : DB::ResultSet) : JSON::Any
      Task.parse_args(rs.read(String))
    end
  end

  module EventPayloadConverter
    def self.from_rs(rs : DB::ResultSet) : JSON::Any
      Event.parse_payload(rs.read(String))
    end
  end

  # listeners.profile / payloads.profile store a normalized malleable-profile
  # JSON blob as TEXT (NULL == the default wire). Profile.from_stored is lenient
  # (corrupt JSON -> nil), so a bad row degrades to "unprofiled" rather than
  # breaking every listener read.
  module ProfileConverter
    def self.from_rs(rs : DB::ResultSet) : Profile?
      Profile.from_stored(rs.read(String?))
    end
  end

  # A row of `listeners` — a named callback endpoint implants check into.
  # Each enabled listener owns a dedicated socket on the server (see
  # ListenerManager); payloads are generated against a listener and inherit
  # its host/port/sleep/jitter (snapshotted onto the payload row at build
  # time, so history survives later listener edits).
  #
  # JSON::Serializable / YAML::Serializable are mixed in so a listener can
  # round-trip through the JSON/YAML forms the API and config file speak;
  # DB::Serializable maps the listeners row by column name. Nullable fields
  # emit null like the wire format always did; to_json(json, &) additionally
  # lets callers append runtime fields (socket status) inside the object.
  struct Listener
    include JSON::Serializable
    include YAML::Serializable
    include DB::Serializable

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
    # over TCP, no HTTP), "dns" (UDP TXT queries) or "doh" (the same chunked
    # DNS exchange carried by RFC 8484 HTTP). DNS-family listeners
    # additionally carry the zone *domain* check-in queries are encoded
    # under (required for kind "dns"/"doh", NULL otherwise).
    getter kind : String
    @[JSON::Field(emit_null: true)]
    getter domain : String?
    # SMB endpoint carrier path. NULL for socket-backed transports; required
    # for kind "smb" (local \\.\pipe\name or remote \\host\pipe\name).
    @[JSON::Field(emit_null: true)]
    @[YAML::Field(emit_null: true)]
    getter pipe_path : String?
    # DoH listener fields (kind "doh" only; NULL otherwise). *doh_url* is
    # the advertised callback URL the implant POSTs to (http or https,
    # default path /dns-query — resolved at creation, so a doh row always
    # carries it). *tls_cert*/*tls_key* are the HTTPS server certificate/key
    # paths (kind "doh" for an https:// doh_url, kind "http" for an HTTPS
    # listener — generated or operator-supplied; server-side only, never
    # snapshotted onto a payload build beyond its boolean tls flag).
    @[JSON::Field(emit_null: true)]
    @[YAML::Field(emit_null: true)]
    getter doh_url : String?
    @[JSON::Field(emit_null: true)]
    @[YAML::Field(emit_null: true)]
    getter tls_cert : String?
    @[JSON::Field(emit_null: true)]
    @[YAML::Field(emit_null: true)]
    getter tls_key : String?
    # Malleable traffic-shaping profile (docs/protocol.md "Malleable profiles").
    # NULL == the default (today's fixed wire). Immutable once the listener
    # exists; payloads snapshot it at build time. Read through ProfileConverter.
    @[JSON::Field(emit_null: true)]
    @[DB::Field(converter: Halite::ProfileConverter)]
    getter profile : Profile?

    def initialize(@id, @name, @host, @port, @sleep, @jitter, @enabled, @notes,
                   @created_at, @agent_count = 0, @payload_count = 0,
                   @kind = "http", @domain = nil, @profile = nil, @pipe_path = nil,
                   @doh_url = nil, @tls_cert = nil, @tls_key = nil)
    end

    def endpoint : String
      kind == "smb" ? (pipe_path || "") : "#{host}:#{port}"
    end

    # True when the listener serves HTTPS: an http listener carrying a
    # certificate/key pair (generated or operator-supplied — see
    # docs/protocol.md "HTTPS listeners"). DoH carries TLS through its
    # doh_url scheme instead, so it never reports here.
    def https? : Bool
      kind == "http" && !tls_cert.nil? && !tls_key.nil?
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
        json.field "pipe_path", pipe_path
        json.field "doh_url", doh_url
        json.field "tls_cert", tls_cert
        json.field "tls_key", tls_key
        json.field "profile", profile
        yield
      end
    end
  end

  # A row of `agents` (column order of Store::AGENT_SELECT).
  #
  # JSON::Serializable / YAML::Serializable are mixed in for the same
  # round-tripping reason as Listener (os_info is JSON-only: JSON::Any has
  # no YAML constructor); DB::Serializable maps the agents row, with os_info
  # read through OsInfoConverter. The hand-written to_json below stays the
  # wire format — it takes precedence over the macro's overloads — because
  # the API exposes *key* selectively.
  struct Agent
    include JSON::Serializable
    include YAML::Serializable
    include DB::Serializable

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
    @[DB::Field(converter: Halite::OsInfoConverter)]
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
    # SMB payloads are pivot-only. This is fixed at registration from the
    # payload's transport snapshot and is never changed by later check-ins.
    getter pivot_only : Bool = false
    getter pending_tasks : Int32

    def initialize(@id, @name, @key, @status, @tags, @notes, @hostname, @username, @ip,
                   @os_info, @first_seen, @last_seen, @sleep, @jitter,
                   @listener_id = nil, @parent_agent_id = nil, @pending_tasks = 0,
                   @pivot_only = false)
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
        json.field "pivot_only", pivot_only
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
    include DB::Serializable

    getter id : Int64
    getter agent_id : String?
    getter listener_id : String?
    getter artifact : String # "exe" | "bin" (exe = standalone binary; bin = raw PIC blob for manual-map / template loaders)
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
    # Transport snapshot of the listener at build time: "http", "dns" or
    # "doh", plus the DNS zone domain for dns/doh builds and the advertised
    # callback URL for doh builds (baked in as -D defines).
    getter transport : String
    getter dns_domain : String?
    # DoH builds only: the listener's advertised callback URL snapshot
    # (-DHALITE_DOH_URL). NULL for every other transport.
    getter doh_url : String?
    # Debug build: bakes -DHALITE_DEBUG in; the implant then logs a detail
    # line per protocol step to stderr instead of staying silent.
    getter debug : Bool
    # Optional kill date (ISO YYYY-MM-DD): the builder converts it to UTC
    # midnight epoch seconds and bakes -DHALITE_KILL_EPOCH in; the implant
    # exits cleanly on/after it. NULL when the build had no kill date.
    getter kill_date : String?
    # Sleep obfuscation, baked in as -DHALITE_SLEEP_TECH / -DHALITE_SLEEP_MASK
    # (implant/src/sleep.h): the wait primitive (win32/nt/sys/ekko/zilean/
    # foliage) and the in-memory mask axis (none/xor/rc4).
    getter sleep_tech : String
    getter sleep_mask : String
    # SMB named-pipe endpoint snapshot. NULL for socket-backed transports;
    # required for transport "smb" and baked into the build as a C string.
    getter pipe_path : String?
    # HTTP builds only: the listener served HTTPS at build time (baked in
    # as -DHALITE_HTTPS; the implant's http transport upgrades to TLS).
    # The cert/key paths themselves stay server-side.
    getter tls : Bool
    # Malleable-profile snapshot of the listener at build time (the builder
    # bakes it into gen/pic_profile.h). NULL == the default wire. Read through
    # ProfileConverter.
    @[DB::Field(converter: Halite::ProfileConverter)]
    getter profile : Profile?

    def initialize(@id, @agent_id, @listener_id, @artifact, @arch, @host, @port, @sleep,
                   @jitter, @name, @status, @size, @log, @created_at,
                   @transport = "http", @dns_domain = nil, @doh_url = nil,
                   @debug = false, @kill_date = nil, @sleep_tech = "win32",
                   @sleep_mask = "none", @profile = nil, @pipe_path = nil,
                   @tls = false)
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
        json.field "doh_url", doh_url
        json.field "debug", debug
        json.field "kill_date", kill_date
        json.field "sleep_tech", sleep_tech
        json.field "sleep_mask", sleep_mask
        json.field "profile", profile
        json.field "pipe_path", pipe_path
        json.field "tls", tls
      end
    end
  end

  # A row of `tasks`.
  struct Task
    include DB::Serializable

    getter id : Int64
    getter agent_id : String
    getter type : String
    @[DB::Field(converter: Halite::ArgsConverter)]
    getter args : JSON::Any
    getter status : String
    getter created_at : String
    getter dispatched_at : String?
    getter completed_at : String?

    def initialize(@id, @agent_id, @type, @args, @status, @created_at, @dispatched_at, @completed_at)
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
    include DB::Serializable

    getter task_id : Int64
    getter agent_id : String
    getter exit_code : Int32?
    getter stdout : String
    getter stderr : String
    getter data_b64 : String?
    getter created_at : String

    def initialize(@task_id, @agent_id, @exit_code, @stdout, @stderr, @data_b64, @created_at)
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
    include DB::Serializable

    getter id : Int64
    getter agent_id : String
    getter type : String
    @[DB::Field(converter: Halite::ArgsConverter)]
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
    include DB::Serializable

    getter id : Int64
    getter agent_id : String?
    getter kind : String
    @[DB::Field(converter: Halite::EventPayloadConverter)]
    getter payload : JSON::Any
    getter created_at : String

    def initialize(@id, @agent_id, @kind, @payload, @created_at)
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
    include DB::Serializable

    getter id : Int64
    getter agent_id : String
    getter level : Int32
    getter text : String
    getter created_at : String

    def initialize(@id, @agent_id, @level, @text, @created_at)
    end

  end

  # The newest `ps` snapshot of `agent_processes` — one completed process
  # listing, raw stdout. Reconstruction just takes the newest row.
  struct ProcessSnapshot
    include DB::Serializable

    getter task_id : Int64
    getter executed_at : String
    getter retrieved_at : String
    getter stdout : String

    def initialize(@task_id, @executed_at, @retrieved_at, @stdout)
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
    include DB::Serializable

    getter task_id : Int64
    getter path : String
    getter executed_at : String
    getter retrieved_at : String
    getter listing : String

    def initialize(@task_id, @path, @executed_at, @retrieved_at, @listing)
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
    include DB::Serializable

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
    include DB::Serializable

    getter id : Int64
    getter name : String
    getter sha256 : String
    getter size : Int64
    getter created_at : String

    def initialize(@id, @name, @sha256, @size, @created_at)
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
    include DB::Serializable

    getter id : Int64
    getter name : String
    getter sha256 : String
    getter size : Int64
    getter dotnet_version : String?
    getter created_at : String

    def initialize(@id, @name, @sha256, @size, @dotnet_version, @created_at)
    end

    def to_json(json : JSON::Builder)
      json.object do
        json.field "id", id
        json.field "name", name
        json.field "sha256", sha256
        json.field "size", size
        json.field "dotnet_version", dotnet_version
        json.field "created_at", created_at
      end
    end
  end

  # A row of `loaders` — a stored, editable loader template (Crinja/Jinja
  # text) rendered around a bin payload at download/hosting time (see
  # src/loaders.cr). Templates are small text: list JSON carries metadata
  # only (like the BOF/.NET rows), the single-get response adds *body*.
  struct Loader
    include DB::Serializable

    getter id : Int64
    getter name : String
    getter kind : String
    getter body : String
    getter created_at : String
    getter updated_at : String

    def initialize(@id, @name, @kind, @body, @created_at, @updated_at)
    end

    def size : Int64
      body.bytesize.to_i64
    end

    def to_json(json : JSON::Builder)
      json.object do
        json.field "id", id
        json.field "name", name
        json.field "kind", kind
        json.field "size", size
        json.field "created_at", created_at
        json.field "updated_at", updated_at
      end
    end

    def to_json_with_body(json : JSON::Builder)
      json.object do
        json.field "id", id
        json.field "name", name
        json.field "kind", kind
        json.field "size", size
        json.field "body", body
        json.field "created_at", created_at
        json.field "updated_at", updated_at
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
    include DB::Serializable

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

  # ------------------------------------------------------ hosting validation

  # The payload-hosting URL path (docs/protocol.md "Payload hosting"):
  # must start with "/", letters/digits/dot/dash/underscore/slash only,
  # max 128 characters. Shared by the config parser (config.cr /
  # server_config.cr) and the hosting settings API (api.cr). Returns an
  # error message, or nil when the value is acceptable.
  def self.validate_hosting_path(path : String) : String?
    path = path.strip
    return "path is required" if path.empty?
    return "path must start with /" unless path.starts_with?('/')
    return "path too long (max 128 characters)" if path.size > 128
    unless path.matches?(/^[A-Za-z0-9._\/-]+$/)
      return "path may only contain letters, digits, dot, slash, dash, underscore"
    end
    nil
  end

  # Normalizes a hosting path for storage and matching: trailing slashes
  # are stripped (the leading "/" stays). "/" remains "/". The hosting
  # handler compares request paths against the normalized value, so
  # "/payloads/" and "/payloads" behave identically.
  def self.normalize_hosting_path(path : String) : String
    path = path.strip
    return "/" if path == "/"
    trimmed = path.rstrip('/')
    trimmed.empty? ? "/" : trimmed
  end

  # ---------------------------------------------------------- UTF-8 truncation

  # Truncates *text* to *max_bytes* on a TRUE UTF-8 character boundary.
  # A naive byte cut can split a multibyte character; String.new(Bytes)
  # does NOT validate (the validating form is the separate encoding-
  # taking overload), so the invalid remainder would be persisted and
  # propagated (DB rows, JSON/session replay) instead of raising here.
  # The cut therefore never splits a character: trailing continuation
  # bytes are skipped to the sequence's lead byte; when that character
  # fits the cut entirely it is restored whole, and when it does not,
  # the exposed lead byte goes with its (now missing) continuations.
  def self.truncate_utf8(text : String, max_bytes : Int) : String
    return text if text.bytesize <= max_bytes
    bytes = text.to_slice[0, max_bytes]
    # Skip the trailing continuation bytes of the last (possibly split)
    # character; the byte before them is ASCII, a lead byte, or nothing.
    cut = bytes.size
    while cut > 0 && (bytes[cut - 1] & 0xC0_u8) == 0x80_u8
      cut -= 1
    end
    if cut > 0
      lead = bytes[cut - 1]
      if lead >= 0xC0_u8
        seq_len =
          case
          when lead >= 0xF0_u8 then 4
          when lead >= 0xE0_u8 then 3
          else                      2
          end
        if cut + seq_len - 1 <= bytes.size
          # The whole character fits the cut — the skipped continuation
          # bytes belong to it: keep the complete prefix.
          cut = bytes.size
        else
          # Split character: drop the exposed lead byte too.
          cut -= 1
        end
      end
    end
    String.new(bytes[0, cut])
  end
end
