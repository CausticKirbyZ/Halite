require "option_parser"
require "./server_config"

module Halite
  # Runtime configuration. Precedence (highest first): command-line flags
  # (.from_cli), then environment variables (.from_env), then the optional
  # config file (--config / HALITE_CONFIG), then built-in defaults. Specs
  # construct Config.new directly with an explicit config.
  struct Config
    getter bind : String
    getter port : Int32
    getter db_path : String
    getter api_token : String
    getter admin_user : String
    getter admin_password : String
    getter checkin_task_limit : Int32
    getter max_result_bytes : Int32
    getter implant_dir : String
    getter build_dir : String
    getter cc : String
    # Parsed contents of the --config file, when one was given (its users
    # and listeners sections are seeded into the database at startup — see
    # Halite.setup). nil when no config file was passed.
    getter config_file : ServerConfigFile?
    getter config_path : String?

    # Raised by .from_cli for --help/--version so the caller can print the
    # payload and exit without the parser itself touching the process.
    class InfoExit < Exception
      getter text : String

      def initialize(@text : String)
      end
    end

    def initialize(bind : String = "127.0.0.1", port : Int32 = 3000, db_path : String = "halite.db",
                   api_token : String = "", admin_user : String = "", admin_password : String = "",
                   checkin_task_limit : Int32 = 16,
                   max_result_bytes : Int32 = 1_048_576, implant_dir : String = "",
                   build_dir : String = "", cc : String = "",
                   config_file : ServerConfigFile? = nil, config_path : String? = nil)
      @bind = bind
      @port = port
      @db_path = db_path
      @api_token = api_token.empty? ? Random::Secure.hex(16) : api_token
      # Bootstrap operator account (Settings users section). Empty password
      # means "generate one at startup and print it".
      @admin_user = admin_user.empty? ? "admin" : admin_user
      @admin_password = admin_password
      @checkin_task_limit = checkin_task_limit
      @max_result_bytes = max_result_bytes
      @implant_dir = implant_dir
      # Built payloads live under <db dir>/payloads unless told otherwise.
      @build_dir = build_dir.empty? ? File.join(File.dirname(File.expand_path(db_path)), "payloads") : build_dir
      @cc = cc
      @config_file = config_file
      @config_path = config_path
    end

    # Environment-derived configuration. *file* (when given) sits between
    # the built-in defaults and the environment: every HALITE_* variable
    # still wins over a config-file value. *config_path* is only recorded
    # for logging when a file is present.
    def self.from_env(file : ServerConfigFile? = nil, config_path : String? = nil) : self
      # Numeric settings: env wins over the file, the file wins over the
      # default; a missing value anywhere falls through to the default.
      port = ENV["HALITE_PORT"]? || file.try(&.port).try(&.to_s) || "3000"
      task_limit = ENV["HALITE_TASK_LIMIT"]? || file.try(&.checkin_task_limit).try(&.to_s) || "16"
      max_result = ENV["HALITE_MAX_RESULT"]? || file.try(&.max_result_bytes).try(&.to_s) || "1048576"
      new(
        bind: ENV["HALITE_BIND"]? || file.try(&.bind) || "127.0.0.1",
        port: port.to_i,
        db_path: ENV["HALITE_DB"]? || file.try(&.db_path) || "halite.db",
        api_token: ENV["HALITE_API_TOKEN"]? || file.try(&.api_token) || "",
        admin_user: ENV["HALITE_USER"]? || "",
        admin_password: ENV["HALITE_PASSWORD"]? || "",
        checkin_task_limit: task_limit.to_i,
        max_result_bytes: max_result.to_i,
        implant_dir: ENV["HALITE_IMPLANT_DIR"]? || file.try(&.implant_dir) || "",
        build_dir: ENV["HALITE_BUILD_DIR"]? || file.try(&.build_dir) || "",
        cc: ENV["HALITE_CC"]? || file.try(&.cc) || "",
        config_file: file,
        config_path: file ? config_path : nil,
      )
    end

    # Parses command-line *args*, layered on top of the environment-derived
    # defaults and the optional config file. Raises ArgumentError when a
    # value is out of range or not an integer, OptionParser::InvalidOption/
    # MissingOption for unknown or value-less flags, and InfoExit for
    # --help/--version/--example-config.
    def self.from_cli(args = ARGV) : self
      # The config file has to be located before parsing (everything else
      # may come from it), so scan the raw args for the flag the way
      # OptionParser would; the environment variable is the fallback.
      config_path = extract_config_path(args) || ENV["HALITE_CONFIG"]?
      file =
        if config_path
          parsed = ServerConfigFile.parse(config_path)
          parsed.validate!
          parsed
        end

      base = from_env(file, config_path)

      bind = base.bind
      port = base.port
      db_path = base.db_path
      api_token = base.api_token
      admin_user = base.admin_user
      admin_password = base.admin_password
      checkin_task_limit = base.checkin_task_limit
      max_result_bytes = base.max_result_bytes
      implant_dir = base.implant_dir
      build_dir = base.build_dir
      cc = base.cc

      parser = OptionParser.new do |opts|
        opts.banner = "Usage: Halite [options]"
        opts.separator ""
        opts.separator "Options (each overrides the matching HALITE_* environment variable;"
        opts.separator "the config file sits between the defaults and the environment):"
        opts.separator ""
        opts.on("-c PATH", "--config PATH",
                "config file to load (JSON or YAML; env HALITE_CONFIG)") do
          # Already resolved by the pre-scan above (the scan mirrors the
          # parser's last-occurrence-wins resolution); the flag exists so a
          # value-less or unknown -c is still reported.
        end
        opts.on("-b HOST", "--bind HOST",
                "address to bind (default: #{base.bind}; env HALITE_BIND)") do |value|
          bind = value
        end
        opts.on("-p PORT", "--port PORT",
                "port to bind, 1-65535 (default: #{base.port}; env HALITE_PORT)") do |value|
          port = Config.parse_int(value, "--port")
        end
        opts.on("-d PATH", "--db PATH",
                "SQLite database path (default: #{base.db_path}; env HALITE_DB)") do |value|
          db_path = value
        end
        opts.on("-t TOKEN", "--token TOKEN",
                "operator API token (env HALITE_API_TOKEN; generated when empty)") do |value|
          api_token = value
        end
        opts.on("-u NAME", "--user NAME",
                "bootstrap operator username (default: #{base.admin_user}; env HALITE_USER)") do |value|
          admin_user = value
        end
        opts.on("--password PASS",
                "bootstrap operator password (generated when empty; env HALITE_PASSWORD)") do |value|
          admin_password = value
        end
        opts.on("--task-limit N",
                "max tasks handed out per check-in (default: #{base.checkin_task_limit}; env HALITE_TASK_LIMIT)") do |value|
          checkin_task_limit = Config.parse_int(value, "--task-limit")
        end
        opts.on("--max-result N",
                "max result bytes before truncation (default: #{base.max_result_bytes}; env HALITE_MAX_RESULT)") do |value|
          max_result_bytes = Config.parse_int(value, "--max-result")
        end
        opts.on("--implant-dir DIR",
                "implant source tree used by payload builds (default: #{base.implant_dir}; env HALITE_IMPLANT_DIR)") do |value|
          implant_dir = value
        end
        opts.on("--build-dir DIR",
                "directory where built payloads are stored (default: <db dir>/payloads; env HALITE_BUILD_DIR)") do |value|
          build_dir = value
        end
        opts.on("--cc COMPILER",
                "mingw compiler for payload builds, overrides the per-arch default (default: #{base.cc}; env HALITE_CC)") do |value|
          cc = value
        end
        opts.separator ""
        opts.on("--example-config [FORMAT]",
                "print an example config file and exit (FORMAT: json|yaml, default: yaml)") do |format|
          example = ServerConfigFile.example
          raise InfoExit.new(example.render(format.empty? ? "yaml" : format))
        end
        opts.on("-h", "--help", "show this help and exit") do
          raise InfoExit.new(String.build { |io| opts.to_s(io) })
        end
        opts.on("-v", "--version", "show version and exit") do
          raise InfoExit.new("Halite #{VERSION}")
        end
      end
      parser.parse(args)

      config = new(
        bind: bind,
        port: port,
        db_path: db_path,
        api_token: api_token,
        admin_user: admin_user,
        admin_password: admin_password,
        checkin_task_limit: checkin_task_limit,
        max_result_bytes: max_result_bytes,
        implant_dir: implant_dir,
        build_dir: build_dir,
        cc: cc,
        config_file: file,
        config_path: file ? config_path : nil,
      )
      config.validate!
      config
    end

    # Pulls the -c/--config value out of raw args the way OptionParser
    # resolves it (-c VALUE, --config VALUE, --config=VALUE; the last
    # occurrence wins), so the config file can be located before the parser
    # runs. Returns nil when the flag is absent or value-less (the parser
    # itself then reports the missing value).
    private def self.extract_config_path(args : Array(String)) : String?
      found = nil.as(String?)
      args.each_with_index do |arg, i|
        case arg
        when "-c", "--config"
          found = args[i + 1]? if args[i + 1]?
        end
        if arg.starts_with?("--config=")
          found = arg["--config=".size..]
        end
      end
      found
    end

    # Strict integer parse for a flag value; the constraint checks (range,
    # positivity) live in #validate! so env-sourced values are covered too.
    def self.parse_int(value : String, name : String) : Int32
      parsed = value.to_i?
      raise ArgumentError.new("invalid #{name}: #{value.inspect} (expected an integer)") unless parsed
      parsed
    end

    def validate! : Nil
      raise ArgumentError.new("bind address must not be empty") if bind.empty?
      unless (1..65_535).includes?(port)
        raise ArgumentError.new("port #{port} out of range (must be 1-65535)")
      end
      raise ArgumentError.new("database path must not be empty") if db_path.empty?
      raise ArgumentError.new("admin user must not be empty") if admin_user.strip.empty?
      if checkin_task_limit < 1
        raise ArgumentError.new("checkin task limit must be positive (got #{checkin_task_limit})")
      end
      if max_result_bytes < 1
        raise ArgumentError.new("max result bytes must be positive (got #{max_result_bytes})")
      end
    end
  end
end