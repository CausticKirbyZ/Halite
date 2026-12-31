require "json"
require "yaml"
require "./models"
require "./profile"

module Halite
  # Contents of the optional server config file (--config / HALITE_CONFIG),
  # parsed from JSON or YAML. One struct carries both serializers, so the
  # same shape round-trips in either format. Unknown keys are captured per
  # format instead of failing (the "unmapped" behaviour of
  # JSON::Serializable::Unmapped / YAML::Serializable::Unmapped — hand-rolled
  # here because including both stock Unmapped modules on one type collides).
  #
  # Load-time precedence (see Config.from_cli): built-in defaults < config
  # file < HALITE_* environment variables < command-line flags.
  struct ServerConfigFile
    include JSON::Serializable
    include YAML::Serializable

    # Scalar server settings; nil means "leave it to the environment or the
    # built-in default". Mirrors the Config fields of the same name.
    property bind : String?
    property port : Int32?
    property db_path : String?
    property api_token : String?
    property checkin_task_limit : Int32?
    property max_result_bytes : Int32?
    property implant_dir : String?
    property build_dir : String?
    property cc : String?

    # Serve the MCP endpoint (Streamable HTTP) at /api/v1/mcp, guarded by
    # the operator API keys (see mcp_tools.cr). nil = off.
    property mcp : Bool?

    # Payload hosting seeds (docs/protocol.md "Payload hosting"): the
    # settings table's `hosting` row is authoritative once it exists;
    # these seed it on the first run. nil = built-in default.
    property hosting_bind : String?
    property hosting_port : Int32?
    property hosting_path : String?
    property hosting_token : String?

    # Operator accounts seeded into the settings users section. Passwords
    # are bcrypt-hashed on load; an existing username has its password
    # (and api_key, when given) re-applied (see Settings#upsert_user).
    property users : Array(UserEntry) = [] of UserEntry

    # Callback listeners seeded into the listeners table: created when the
    # name is new, re-applied onto the existing row otherwise. The same
    # constraints the listener API enforces apply (see #validate!).
    property listeners : Array(ListenerEntry) = [] of ListenerEntry

    # Webhooks seeded into the webhooks table (Discord-style event POSTs):
    # upserted by name on every startup — the file is authoritative (see
    # Store#upsert_webhook). The same constraints the webhooks API
    # enforces apply (see #validate!).
    property webhooks : Array(WebhookEntry) = [] of WebhookEntry

    # Unknown keys, kept per source format so a file survives a
    # parse -> render round trip even with keys this build doesn't know.
    @[YAML::Field(ignore: true)]
    @[JSON::Field(ignore_serialize: true)]
    property unmapped_json : Hash(String, JSON::Any) = Hash(String, JSON::Any).new

    @[JSON::Field(ignore: true)]
    @[YAML::Field(ignore_serialize: true)]
    property unmapped_yaml : Hash(String, YAML::Any) = Hash(String, YAML::Any).new

    def initialize(
      @bind = nil, @port = nil, @db_path = nil, @api_token = nil,
      @checkin_task_limit = nil, @max_result_bytes = nil,
      @implant_dir = nil, @build_dir = nil, @cc = nil, @mcp = nil,
      @hosting_bind = nil, @hosting_port = nil, @hosting_path = nil,
      @hosting_token = nil,
      @users = [] of UserEntry, @listeners = [] of ListenerEntry,
      @webhooks = [] of WebhookEntry,
    )
    end

    # An operator account from the file. *api_key* is optional: a random one
    # is generated for new users, and an existing user keeps its stored key
    # unless a new one is given.
    struct UserEntry
      include JSON::Serializable
      include YAML::Serializable

      property username : String
      property password : String
      property api_key : String?

      def initialize(@username, @password, @api_key = nil)
      end
    end

    # A listener from the file. Defaults mirror Store#create_listener and
    # the API's POST /api/v1/listeners validation. (The defaults live on
    # the properties — the serializer macros only honour those — and are
    # mirrored in #initialize for hand-built entries.)
    struct ListenerEntry
      include JSON::Serializable
      include YAML::Serializable

      property name : String
      property host : String = "0.0.0.0"
      property port : Int32 = 0
      property sleep : Int32 = 30
      property jitter : Int32 = 20
      property enabled : Bool = true
      property notes : String = ""
      property kind : String = "http"
      property domain : String?
      property pipe_path : String?
      # DoH listener fields (docs/protocol.md "DoH transport wire
      # contract"): the advertised callback URL (http/https, default path
      # /dns-query — resolved at seed time like the REST path). The
      # certificate/key paths are http/doh fields (docs/protocol.md "HTTPS
      # listeners"): doh carries them for an https:// doh_url, an http
      # listener serves HTTPS with them — or generates a self-signed pair
      # on the spot (tls_generate, http only; the generated PEMs land
      # under Config#tls_dir and are seeded like any pair).
      property doh_url : String?
      property tls_cert : String?
      property tls_key : String?
      property tls_generate : Bool = false
      # Malleable profile (docs/protocol.md "Malleable profiles"): a JSON
      # document as a STRING (the API accepts the same form), validated
      # in #validate! and seeded like the REST path. nil = the default
      # wire. Re-application is exact: an entry without a profile clears
      # a stored one (see Store#reapply_listener).
      property profile : String?

      def initialize(@name, @port, @host = "0.0.0.0", @sleep = 30, @jitter = 20,
                     @enabled = true, @notes = "", @kind = "http", @domain = nil,
                     @profile = nil, @pipe_path = nil, @doh_url = nil,
                     @tls_cert = nil, @tls_key = nil, @tls_generate = false)
      end
    end

    # A webhook from the file (Discord-style event POST). *events* is a
    # comma-separated subscription list (nil/empty = every event kind);
    # *template* is an optional JSON body template (nil = the
    # Discord-compatible default). The same constraints the webhooks API
    # enforces apply (see #validate!).
    struct WebhookEntry
      include JSON::Serializable
      include YAML::Serializable

      property name : String
      property url : String
      property events : String?
      property template : String?
      property enabled : Bool = true

      def initialize(@name, @url, @events = nil, @template = nil, @enabled = true)
      end
    end

    # Reads and parses *path*. The extension decides the format (.json vs
    # .yaml/.yml); anything else is tried as JSON first, then as YAML (YAML
    # is a superset of JSON, so the fallback is safe). Raises ArgumentError
    # — with the path in the message — when the file can't be read or parsed.
    def self.parse(path : String) : self
      raw =
        begin
          File.read(path)
        rescue ex : File::Error | IO::Error
          raise ArgumentError.new("cannot read config file #{path}: #{ex.message}")
        end
      case File.extname(path).downcase
      when ".json"  then from_json_raw(raw, path)
      when ".yaml", ".yml" then from_yaml_raw(raw, path)
      else
        begin
          from_json_raw(raw, path)
        rescue ArgumentError
          from_yaml_raw(raw, path)
        end
      end
    end

    private def self.from_json_raw(raw : String, path : String) : self
      from_json(raw)
    rescue ex : JSON::ParseException | TypeCastError
      raise ArgumentError.new("invalid JSON in config file #{path}: #{ex.message}")
    end

    private def self.from_yaml_raw(raw : String, path : String) : self
      from_yaml(raw)
    rescue ex : YAML::ParseException | TypeCastError
      raise ArgumentError.new("invalid YAML in config file #{path}: #{ex.message}")
    end

    # Renders the file in the given format ("json" or "yaml"); used by
    # --example-config. Raises ArgumentError on an unknown format.
    def render(format : String) : String
      case format
      when "json" then to_pretty_json(indent: "  ")
      when "yaml" then to_yaml
      else raise ArgumentError.new("unknown config format #{format.inspect} (expected json or yaml)")
      end
    end

    # A representative file, for --example-config.
    def self.example : self
      new(
        bind: "127.0.0.1",
        port: 3000,
        mcp: true,
        hosting_bind: "127.0.0.1",
        hosting_port: 8080,
        hosting_path: "/payloads",
        users: [
          UserEntry.new(username: "admin", password: "change-me"),
          UserEntry.new(username: "ops", password: "another-change-me", api_key: "fixed-api-key-here"),
        ],
        listeners: [
          ListenerEntry.new(name: "http-main", host: "0.0.0.0", port: 4444),
          # An HTTPS listener without touching openssl: the server mints a
          # self-signed pair at seed time (docs/protocol.md "HTTPS
          # listeners"). Operator-supplied tls_cert/tls_key paths work on
          # http listeners too.
          ListenerEntry.new(name: "https-example", host: "0.0.0.0", port: 8444,
            tls_generate: true),
          ListenerEntry.new(name: "dns-example", host: "0.0.0.0", port: 5353,
            kind: "dns", domain: "example.com", sleep: 45, jitter: 15),
          ListenerEntry.new(name: "doh-example", host: "0.0.0.0", port: 8443,
            kind: "doh", domain: "doh.example", sleep: 60, jitter: 25,
            doh_url: "https://doh.example:8443/dns-query",
            tls_cert: "/etc/halite/doh.example.crt",
            tls_key: "/etc/halite/doh.example.key"),
        ],
        webhooks: [
          WebhookEntry.new(
            name: "discord-ops",
            url: "https://discord.com/api/webhooks/000000/xxxxxxxxxxxxxxxx",
            events: "agent_registered,task_complete",
          ),
        ],
      )
    end

    # Cross-field checks mirroring the API's user/listener validation.
    # Raises ArgumentError describing the first problem found.
    def validate! : Nil
      seen_users = Set(String).new
      users.each do |user|
        label = "config users"
        raise ArgumentError.new("#{label}: username must not be empty") if user.username.strip.empty?
        unless seen_users.add?(user.username)
          raise ArgumentError.new("#{label}: duplicate username #{user.username.inspect}")
        end
        if user.password.empty?
          raise ArgumentError.new("#{label}: #{user.username}: password must not be empty")
        end
      end

      seen_listeners = Set(String).new
      listeners.each do |listener|
        label = "config listener #{listener.name.inspect}"
        raise ArgumentError.new("config listeners: name must not be empty") if listener.name.strip.empty?
        unless seen_listeners.add?(listener.name)
          raise ArgumentError.new("#{label}: duplicate listener name")
        end
        unless {"http", "tcp", "dns", "doh", "smb"}.includes?(listener.kind)
          raise ArgumentError.new("#{label}: kind must be http, tcp, dns, doh or smb")
        end
        if listener.kind == "smb"
          pipe = listener.pipe_path
          unless pipe && SMB.valid_pipe_path?(pipe)
            raise ArgumentError.new("#{label}: pipe_path must be \\\\.\\pipe\\name or \\\\host\\pipe\\name")
          end
        else
          if listener.host.strip.empty?
            raise ArgumentError.new("#{label}: host must not be empty")
          end
          unless listener.host.matches?(/^[A-Za-z0-9._:\[\]-]+$/)
            raise ArgumentError.new("#{label}: host may only contain letters, digits, dot, colon, bracket, dash, underscore")
          end
          unless (1..65_535).includes?(listener.port)
            raise ArgumentError.new("#{label}: port #{listener.port} out of range (must be 1-65535)")
          end
        end
        unless listener.sleep > 0
          raise ArgumentError.new("#{label}: sleep must be positive")
        end
        unless (0..100).includes?(listener.jitter)
          raise ArgumentError.new("#{label}: jitter must be 0-100")
        end
        domain = listener.domain
        if domain
          unless domain.matches?(/^[A-Za-z0-9.-]+$/)
            raise ArgumentError.new("#{label}: domain may only contain letters, digits, dot and dash")
          end
          if domain.size > 127
            raise ArgumentError.new("#{label}: domain too long (max 127 characters)")
          end
        end
        if listener.kind == "dns" && domain.nil?
          raise ArgumentError.new("#{label}: dns listeners require a domain")
        end
        if listener.kind == "doh" && domain.nil?
          raise ArgumentError.new("#{label}: doh listeners require a domain")
        end
        # The same doh_url/tls rules the listener API enforces (the
        # resolution to the stored form happens in seed_config_file).
        if listener.kind == "doh"
          if (raw = listener.doh_url) && !raw.strip.empty? &&
             (err = Halite::DoH.validate_url(raw))
            raise ArgumentError.new("#{label}: #{err}")
          end
          tls_cert = listener.tls_cert.try &.strip
          tls_key = listener.tls_key.try &.strip
          tls_cert = nil if tls_cert.try &.empty?
          tls_key = nil if tls_key.try &.empty?
          if (tls_cert || tls_key) && !(tls_cert && tls_key)
            raise ArgumentError.new("#{label}: tls_cert and tls_key must be given together")
          end
          if (raw = listener.doh_url) && !raw.strip.empty? &&
             Halite::DoH.https?(raw) && !(tls_cert && tls_key)
            raise ArgumentError.new("#{label}: https doh_url requires tls_cert and tls_key")
          end
          if (tls_cert || tls_key) && (tls_cert.not_nil!.size > 4096 || tls_key.not_nil!.size > 4096)
            raise ArgumentError.new("#{label}: tls_cert/tls_key too long (max 4096 characters)")
          end
          if listener.tls_generate
            raise ArgumentError.new("#{label}: tls_generate is only valid for http listeners")
          end
        elsif listener.kind == "http"
          if (value = listener.doh_url) && !value.strip.empty?
            raise ArgumentError.new("#{label}: doh_url is only valid for doh listeners")
          end
          tls_cert = listener.tls_cert.try &.strip
          tls_key = listener.tls_key.try &.strip
          tls_cert = nil if tls_cert.try &.empty?
          tls_key = nil if tls_key.try &.empty?
          if (tls_cert || tls_key) && !(tls_cert && tls_key)
            raise ArgumentError.new("#{label}: tls_cert and tls_key must be given together")
          end
          if (tls_cert || tls_key) && (tls_cert.not_nil!.size > 4096 || tls_key.not_nil!.size > 4096)
            raise ArgumentError.new("#{label}: tls_cert/tls_key too long (max 4096 characters)")
          end
          if listener.tls_generate && (tls_cert || tls_key)
            raise ArgumentError.new("#{label}: tls_generate and tls_cert/tls_key are mutually exclusive")
          end
          # NB: the pair itself is not loaded here — the config file seeds
          # at startup and a bad path surfaces as a bind error then (the
          # doh precedent); the REST route validates at creation.
        else
          if (value = listener.doh_url) && !value.strip.empty?
            raise ArgumentError.new("#{label}: doh_url is only valid for doh listeners")
          end
          [{name: "tls_cert", value: listener.tls_cert},
           {name: "tls_key", value: listener.tls_key}].each do |field|
            value = field[:value]
            next if value.nil? || value.strip.empty?
            raise ArgumentError.new("#{label}: #{field[:name]} is only valid for http or doh listeners")
          end
          if listener.tls_generate
            raise ArgumentError.new("#{label}: tls_generate is only valid for http listeners")
          end
        end
        if (profile_text = listener.profile)
          # The same Profile.parse the listener API runs (charsets,
          # enums, slot grammar, crypt-key minting): a bad profile fails
          # at startup with the field named, not at seed time.
          begin
            Profile.parse(JSON.parse(profile_text), listener.kind)
          rescue ex : ArgumentError | JSON::ParseException
            raise ArgumentError.new("#{label}: profile: #{ex.message}")
          end
        end
      end

      seen_webhooks = Set(String).new
      webhooks.each do |hook|
        name = hook.name.strip
        label = "config webhook #{name.inspect}"
        if (err = Halite.validate_webhook_name(hook.name))
          raise ArgumentError.new("config webhooks: #{err}")
        end
        unless seen_webhooks.add?(name)
          raise ArgumentError.new("#{label}: duplicate webhook name")
        end
        if (err = Halite.validate_webhook_url(hook.url))
          raise ArgumentError.new("#{label}: #{err}")
        end
        if (err = Halite.validate_webhook_events(hook.events))
          raise ArgumentError.new("#{label}: #{err}")
        end
        if (err = Halite.validate_webhook_template(hook.template))
          raise ArgumentError.new("#{label}: #{err}")
        end
      end

      if (bind = hosting_bind) && bind.strip.empty?
        raise ArgumentError.new("config hosting: bind must not be empty")
      end
      if (port = hosting_port) && !(1..65_535).includes?(port)
        raise ArgumentError.new("config hosting: port #{port} out of range (must be 1-65535)")
      end
      if (path = hosting_path) && (err = Halite.validate_hosting_path(path))
        raise ArgumentError.new("config hosting: #{err}")
      end
    end

    # ------------------------------------------------------------- unmapped

    protected def on_unknown_json_attribute(pull, key, key_location)
      unmapped_json[key] = JSON::Any.new(pull)
    rescue ex : JSON::ParseException
      raise JSON::SerializableError.new(ex.message, self.class.to_s, key, *key_location, ex)
    end

    protected def on_unknown_yaml_attribute(ctx, key, key_node, value_node)
      unmapped_yaml[key] = YAML::Any.new(ctx, value_node)
    end

    protected def on_to_json(json)
      unmapped_json.each do |key, value|
        json.field(key) { value.to_json(json) }
      end
    end

    protected def on_to_yaml(yaml)
      unmapped_yaml.each do |key, value|
        key.to_yaml(yaml)
        value.to_yaml(yaml)
      end
    end
  end
end