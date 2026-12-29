require "./spec_helper"

# Env keys .from_env / .from_cli read; listed so tests can force them unset.
C2_ENV_KEYS = ["HALITE_BIND", "HALITE_PORT", "HALITE_DB", "HALITE_API_TOKEN",
               "HALITE_TASK_LIMIT", "HALITE_MAX_RESULT", "HALITE_IMPLANT_DIR",
               "HALITE_BUILD_DIR", "HALITE_CC", "HALITE_MCP", "HALITE_CONFIG"]

# Applies *vars* to the environment; a nil value means "make sure unset".
def apply_env(vars : Hash(String, String?))
  vars.each do |key, value|
    if value
      ENV[key] = value
    else
      ENV.delete(key)
    end
  end
end

# Runs the block with *vars* applied to the environment, then restores the
# previous state.
def with_env(vars : Hash(String, String?))
  saved = {} of String => String?
  vars.each_key { |key| saved[key] = ENV[key]? }
  apply_env(vars)
  begin
    yield
  ensure
    apply_env(saved)
  end
end

# Hash forcing every C2 env key unset, for tests that need a known baseline.
def clean_c2_env : Hash(String, String?)
  vars = {} of String => String?
  C2_ENV_KEYS.each { |key| vars[key] = nil }
  vars
end

# Writes *content* to a uniquely-named temp config file (the extension
# decides the format) and yields the path; removed afterwards.
def with_config(name, content)
  path = File.tempname("halite_cfg_spec", File.extname(name))
  File.write(path, content)
  begin
    yield path
  ensure
    File.delete(path) if File.exists?(path)
  end
end

# A config file exercising every scalar setting, in both formats.
CFG_SPEC_JSON = %({"bind": "10.5.5.5", "port": 39700, "db_path": "/tmp/cfgspec.db",
                   "api_token": "file-token", "checkin_task_limit": 8,
                   "max_result_bytes": 4096, "implant_dir": "/tmp/cfg-implant",
                   "cc": "file-cc", "mcp": true})
CFG_SPEC_YAML = <<-YAML
  bind: 10.5.5.5
  port: 39700
  db_path: /tmp/cfgspec.db
  api_token: file-token
  checkin_task_limit: 8
  max_result_bytes: 4096
  implant_dir: /tmp/cfg-implant
  cc: file-cc
  mcp: true
  YAML

describe Halite::Config do
  describe "defaults" do
    it "has safe built-in defaults" do
      config = Halite::Config.new
      config.bind.should eq "127.0.0.1"
      config.port.should eq 3000
      config.db_path.should eq "halite.db"
      config.checkin_task_limit.should eq 16
      config.max_result_bytes.should eq 1_048_576
      config.implant_dir.should eq ""
      config.cc.should eq ""
      config.mcp.should be_false
      # Payloads default to <dir of db>/payloads.
      config.build_dir.should eq File.join(File.dirname(File.expand_path("halite.db")), "payloads")
    end

    it "generates a random token when none is given" do
      Halite::Config.new.api_token.should match /^[0-9a-f]{32}$/
      Halite::Config.new(api_token: "").api_token.should match /^[0-9a-f]{32}$/
      Halite::Config.new(api_token: "explicit").api_token.should eq "explicit"
    end
  end

  describe ".from_cli" do
    it "falls back to the environment, then to defaults, with no flags" do
      with_env(clean_c2_env) do
        config = Halite::Config.from_cli([] of String)
        config.bind.should eq "127.0.0.1"
        config.port.should eq 3000
        config.db_path.should eq "halite.db"
        config.checkin_task_limit.should eq 16
        config.max_result_bytes.should eq 1_048_576
      end
    end

    it "reads values from the environment when no flags are given" do
      with_env({
        "HALITE_BIND"       => "10.0.0.5",
        "HALITE_PORT"       => "39123",
        "HALITE_DB"         => "/tmp/env-db.sqlite",
        "HALITE_API_TOKEN"  => "env-token",
        "HALITE_TASK_LIMIT" => "7",
        "HALITE_MAX_RESULT" => "2048",
      }) do
        config = Halite::Config.from_cli([] of String)
        config.bind.should eq "10.0.0.5"
        config.port.should eq 39123
        config.db_path.should eq "/tmp/env-db.sqlite"
        config.api_token.should eq "env-token"
        config.checkin_task_limit.should eq 7
        config.max_result_bytes.should eq 2048
      end
    end

    it "lets flags override the environment" do
      with_env({
        "HALITE_BIND"       => "10.0.0.5",
        "HALITE_PORT"       => "39123",
        "HALITE_DB"         => "/tmp/env-db.sqlite",
        "HALITE_API_TOKEN"  => "env-token",
        "HALITE_TASK_LIMIT" => "7",
        "HALITE_MAX_RESULT" => "2048",
      }) do
        config = Halite::Config.from_cli([
          "--bind", "0.0.0.0", "--port", "40000", "--db", "/tmp/cli.db",
          "--token", "cli-token", "--task-limit", "3", "--max-result", "4096",
        ])
        config.bind.should eq "0.0.0.0"
        config.port.should eq 40000
        config.db_path.should eq "/tmp/cli.db"
        config.api_token.should eq "cli-token"
        config.checkin_task_limit.should eq 3
        config.max_result_bytes.should eq 4096
      end
    end

    it "accepts short flags and the --flag=value form" do
      with_env(clean_c2_env) do
        config = Halite::Config.from_cli(["-b", "127.0.0.2", "-p", "41000", "-d", "/tmp/short.db", "-t", "short"])
        config.bind.should eq "127.0.0.2"
        config.port.should eq 41000
        config.db_path.should eq "/tmp/short.db"
        config.api_token.should eq "short"

        config = Halite::Config.from_cli(["--bind=127.0.0.3", "--port=41001"])
        config.bind.should eq "127.0.0.3"
        config.port.should eq 41001
      end
    end

    it "generates a token when --token is empty" do
      with_env(clean_c2_env) do
        Halite::Config.from_cli(["--token", ""]).api_token.should match /^[0-9a-f]{32}$/
      end
    end

    it "validates values coming from the environment too" do
      with_env({"HALITE_PORT" => "99999"}) do
        expect_raises(ArgumentError, /out of range/) do
          Halite::Config.from_cli([] of String)
        end
      end
    end

    it "rejects non-integer and out-of-range numbers" do
      expect_raises(ArgumentError, /invalid --port/) do
        Halite::Config.from_cli(["--port", "abc"])
      end
      expect_raises(ArgumentError, /out of range/) do
        Halite::Config.from_cli(["--port", "0"])
      end
      expect_raises(ArgumentError, /out of range/) do
        Halite::Config.from_cli(["--port", "65536"])
      end
      expect_raises(ArgumentError, /invalid --task-limit/) do
        Halite::Config.from_cli(["--task-limit", "12x"])
      end
      expect_raises(ArgumentError, /must be positive/) do
        Halite::Config.from_cli(["--task-limit", "0"])
      end
      expect_raises(ArgumentError, /must be positive/) do
        Halite::Config.from_cli(["--max-result", "0"])
      end
    end

    it "reads payload build settings from the environment, with flag overrides" do
      with_env({
        "HALITE_IMPLANT_DIR" => "/tmp/implant",
        "HALITE_BUILD_DIR"   => "/tmp/builds",
        "HALITE_CC"          => "env-cc",
      }) do
        config = Halite::Config.from_cli([] of String)
        config.implant_dir.should eq "/tmp/implant"
        config.build_dir.should eq "/tmp/builds"
        config.cc.should eq "env-cc"

        config = Halite::Config.from_cli(["--implant-dir", "/tmp/other", "--cc", "flag-cc"])
        config.implant_dir.should eq "/tmp/other"
        config.build_dir.should eq "/tmp/builds"
        config.cc.should eq "flag-cc"
      end
    end

    it "reads the MCP setting from the environment, with flag overrides" do
      with_env({"HALITE_MCP" => "true"}) do
        Halite::Config.from_cli([] of String).mcp.should be_true
        # The flags are plain on/off switches; the last one wins.
        Halite::Config.from_cli(["--no-mcp"]).mcp.should be_false
        Halite::Config.from_cli(["--mcp"]).mcp.should be_true
        Halite::Config.from_cli(["--mcp", "--no-mcp"]).mcp.should be_false
      end
      with_env({"HALITE_MCP" => "false"}) do
        Halite::Config.from_cli([] of String).mcp.should be_false
        Halite::Config.from_cli(["--mcp"]).mcp.should be_true
      end
      with_env({"HALITE_MCP" => nil}) do
        Halite::Config.from_cli([] of String).mcp.should be_false
      end
      # Strict parse: a typo is an error, never a silent default.
      with_env({"HALITE_MCP" => "yes"}) do
        expect_raises(ArgumentError, /HALITE_MCP/) do
          Halite::Config.from_cli([] of String)
        end
      end
    end

    it "rejects empty bind address and database path" do
      expect_raises(ArgumentError, /bind address must not be empty/) do
        Halite::Config.from_cli(["--bind", ""])
      end
      expect_raises(ArgumentError, /database path must not be empty/) do
        Halite::Config.from_cli(["--db", ""])
      end
    end

    it "reports unknown options and missing values" do
      expect_raises(OptionParser::InvalidOption, /--nope/) do
        Halite::Config.from_cli(["--nope"])
      end
      expect_raises(OptionParser::MissingOption) do
        Halite::Config.from_cli(["--bind"])
      end
    end

    it "prints help for -h/--help" do
      ["-h", "--help"].each do |flag|
        ex = expect_raises(Halite::Config::InfoExit) { Halite::Config.from_cli([flag]) }
        ex.text.should contain "Usage: Halite"
        ex.text.should contain "--bind"
        ex.text.should contain "--task-limit"
      end
    end

    it "prints the version for -v/--version" do
      ["-v", "--version"].each do |flag|
        ex = expect_raises(Halite::Config::InfoExit) { Halite::Config.from_cli([flag]) }
        ex.text.should eq "Halite #{Halite::VERSION}"
      end
    end
  end

  describe "config file" do
    it "loads scalar settings from a JSON config file" do
      with_config("x.json", CFG_SPEC_JSON) do |path|
        with_env(clean_c2_env) do
          config = Halite::Config.from_cli(["-c", path])
          config.bind.should eq "10.5.5.5"
          config.port.should eq 39700
          config.db_path.should eq "/tmp/cfgspec.db"
          config.api_token.should eq "file-token"
          config.checkin_task_limit.should eq 8
          config.max_result_bytes.should eq 4096
          config.implant_dir.should eq "/tmp/cfg-implant"
          config.cc.should eq "file-cc"
          config.mcp.should be_true
          config.config_path.should eq path
          file = config.config_file.not_nil!
          file.users.should be_empty
          file.listeners.should be_empty
        end
      end
    end

    it "loads scalar settings from a YAML config file (via --config=PATH too)" do
      with_config("x.yaml", CFG_SPEC_YAML) do |path|
        with_env(clean_c2_env) do
          config = Halite::Config.from_cli(["--config=#{path}"])
          config.bind.should eq "10.5.5.5"
          config.port.should eq 39700
          config.checkin_task_limit.should eq 8
          config.mcp.should be_true
        end
      end
    end

    it "accepts the attached short form -cPATH (OptionParser accepts it too)" do
      with_config("x.json", CFG_SPEC_JSON) do |path|
        with_env(clean_c2_env) do
          # "-c" + path glued together: the pre-scan must resolve the
          # value exactly the way OptionParser does, or the file is
          # silently skipped (defaults instead of the seeded database).
          config = Halite::Config.from_cli(["-c#{path}"])
          config.bind.should eq "10.5.5.5"
          config.port.should eq 39700
          config.config_path.should eq path
          config.config_file.not_nil!.bind.should eq "10.5.5.5"
        end
      end
    end

    it "lets the environment override the file, and flags override both" do
      with_config("x.json", CFG_SPEC_JSON) do |path|
        with_env({"HALITE_CONFIG" => nil, "HALITE_BIND" => "10.6.6.6",
                  "HALITE_PORT" => "39701", "HALITE_MCP" => "false"}) do
          # Env wins over the file.
          config = Halite::Config.from_cli(["-c", path])
          config.bind.should eq "10.6.6.6"
          config.port.should eq 39701
          config.mcp.should be_false
          # ...but settings the env doesn't mention still come from the file.
          config.db_path.should eq "/tmp/cfgspec.db"
          config.checkin_task_limit.should eq 8

          # Flags win over everything.
          config = Halite::Config.from_cli(["-c", path, "--bind", "10.7.7.7",
                                            "--port", "39702", "--mcp"])
          config.bind.should eq "10.7.7.7"
          config.port.should eq 39702
          config.mcp.should be_true
        end
      end
    end

    it "reads the file path from HALITE_CONFIG when no flag is given" do
      with_config("x.json", CFG_SPEC_JSON) do |path|
        with_env({"HALITE_CONFIG" => path}) do
          config = Halite::Config.from_cli([] of String)
          config.bind.should eq "10.5.5.5"
          config.config_path.should eq path
        end
      end
    end

    it "carries users and listeners sections for the database seed" do
      with_config("x.yaml", <<-YAML) do |path|
        users:
          - username: carol
            password: carol-pw
        listeners:
          - name: cfg-spec-listener
            host: 127.0.0.1
            port: 39703
        YAML
        with_env(clean_c2_env) do
          config = Halite::Config.from_cli(["-c", path])
          file = config.config_file.not_nil!
          file.users.map(&.username).should eq ["carol"]
          file.listeners.map(&.name).should eq ["cfg-spec-listener"]
        end
      end
    end

    it "validates the file and reports problems as ArgumentError" do
      with_config("bad.json", %({"port": 99999})) do |path|
        with_env(clean_c2_env) do
          expect_raises(ArgumentError, /out of range/) do
            Halite::Config.from_cli(["-c", path])
          end
        end
      end
      with_config("bad.yaml", "users:\n  - username: dup\n    password: a\n  - username: dup\n    password: b\n") do |path|
        with_env(clean_c2_env) do
          expect_raises(ArgumentError, /duplicate username/) do
            Halite::Config.from_cli(["-c", path])
          end
        end
      end
      with_config("missing.json", "") do |path|
        File.delete(path)
        with_env(clean_c2_env) do
          expect_raises(ArgumentError, /cannot read config file/) do
            Halite::Config.from_cli(["-c", path])
          end
        end
      end
    end

    it "prints an example config for --example-config" do
      ex = expect_raises(Halite::Config::InfoExit) { Halite::Config.from_cli(["--example-config"]) }
      ex.text.should contain "users:"
      ex.text.should contain "listeners:"
      ex.text.should contain "mcp: true"

      ex = expect_raises(Halite::Config::InfoExit) { Halite::Config.from_cli(["--example-config", "json"]) }
      ex.text.should contain %("users")
      ex.text.should contain %("mcp")
      Halite::ServerConfigFile.from_json(ex.text).should_not be_nil
    end
  end
end