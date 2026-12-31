require "./spec_helper"
require "../src/server_config"

# Writes *content* to a uniquely-named temp file with the given extension
# and yields the path; the file is removed afterwards.
def with_config_file(name : String, content : String)
  path = File.tempname("halite_config", File.extname(name))
  File.write(path, content)
  begin
    yield path
  ensure
    File.delete(path) if File.exists?(path)
  end
end

SAMPLE_JSON = %({"bind": "10.1.2.3", "port": 39610, "db_path": "/tmp/cfg.db",
  "mcp": true,
  "users": [
    {"username": "alice", "password": "pw-alice"},
    {"username": "bob", "password": "pw-bob", "api_key": "bob-key"}
  ],
  "listeners": [
    {"name": "cfg-http", "host": "127.0.0.1", "port": 39611},
    {"name": "cfg-dns", "host": "0.0.0.0", "port": 39612, "kind": "dns",
     "domain": "cfg.example", "sleep": 45, "jitter": 10, "enabled": false,
     "notes": "from file"}
  ]})

SAMPLE_YAML = <<-YAML
  bind: 10.1.2.3
  port: 39610
  db_path: /tmp/cfg.db
  mcp: true
  users:
    - username: alice
      password: pw-alice
    - username: bob
      password: pw-bob
      api_key: bob-key
  listeners:
    - name: cfg-http
      host: 127.0.0.1
      port: 39611
    - name: cfg-dns
      host: 0.0.0.0
      port: 39612
      kind: dns
      domain: cfg.example
      sleep: 45
      jitter: 10
      enabled: false
      notes: from file
  YAML

# Builds a ListenerEntry with the given overrides (defaults mirror the
# config-file schema).
def entry(name : String, port : Int32, host : String = "0.0.0.0",
          sleep : Int32 = 30, jitter : Int32 = 20, enabled : Bool = true,
          notes : String = "", kind : String = "http", domain : String? = nil,
          doh_url : String? = nil, tls_cert : String? = nil,
          tls_key : String? = nil)
  Halite::ServerConfigFile::ListenerEntry.new(
    name, port, host: host, sleep: sleep, jitter: jitter,
    enabled: enabled, notes: notes, kind: kind, domain: domain,
    doh_url: doh_url, tls_cert: tls_cert, tls_key: tls_key
  )
end

describe Halite::ServerConfigFile do
  it "parses a JSON config file" do
    with_config_file("x.json", SAMPLE_JSON) do |path|
      file = Halite::ServerConfigFile.parse(path)
      file.bind.should eq "10.1.2.3"
      file.port.should eq 39610
      file.db_path.should eq "/tmp/cfg.db"
      file.mcp.should eq true
      file.users.map(&.username).should eq ["alice", "bob"]
      file.users[1].api_key.should eq "bob-key"
      file.users[0].api_key.should be_nil
      file.listeners.size.should eq 2
      dns = file.listeners[1]
      dns.kind.should eq "dns"
      dns.domain.should eq "cfg.example"
      dns.sleep.should eq 45
      dns.enabled.should be_false
      dns.notes.should eq "from file"
      file.validate! # must not raise
    end
  end

  it "parses a YAML config file" do
    with_config_file("x.yaml", SAMPLE_YAML) do |path|
      file = Halite::ServerConfigFile.parse(path)
      file.bind.should eq "10.1.2.3"
      file.port.should eq 39610
      file.mcp.should eq true
      file.users.map(&.username).should eq ["alice", "bob"]
      file.listeners[1].domain.should eq "cfg.example"
      file.validate!
    end
  end

  it "reads the mcp switch from both formats (omitted = nil)" do
    with_config_file("mcp-on.json", %({"mcp": true})) do |path|
      Halite::ServerConfigFile.parse(path).mcp.should eq true
    end
    with_config_file("mcp-off.json", %({"mcp": false})) do |path|
      Halite::ServerConfigFile.parse(path).mcp.should eq false
    end
    with_config_file("mcp-off.yaml", "mcp: false\n") do |path|
      Halite::ServerConfigFile.parse(path).mcp.should eq false
    end
    with_config_file("mcp-absent.json", %({"bind": "127.0.0.1"})) do |path|
      Halite::ServerConfigFile.parse(path).mcp.should be_nil
    end
  end

  it "falls back to YAML for extensionless files (and parses JSON content)" do
    with_config_file("noext-json", SAMPLE_JSON) do |path|
      Halite::ServerConfigFile.parse(path).bind.should eq "10.1.2.3"
    end
    with_config_file("noext-yaml", SAMPLE_YAML) do |path|
      Halite::ServerConfigFile.parse(path).bind.should eq "10.1.2.3"
    end
  end

  it "parses a webhooks section (JSON), with defaults for omitted keys" do
    template = %({"content": "{event}: {summary}"})
    # JSON.build keeps the nested-quote escaping of the template value
    # unambiguous (a %(...) literal would eat the backslashes).
    content = JSON.build do |b|
      b.object do
        b.field "webhooks" do
          b.array do
            b.object do
              b.field "name", "discord"
              b.field "url", "https://discord.com/api/webhooks/1/abc"
              b.field "events", "agent_registered,task_complete"
              b.field "template", template
            end
            b.object do
              b.field "name", "plain"
              b.field "url", "http://127.0.0.1:9/hook"
            end
          end
        end
      end
    end
    with_config_file("hooks.json", content) do |path|
      file = Halite::ServerConfigFile.parse(path)
      file.webhooks.size.should eq 2

      discord = file.webhooks[0]
      discord.name.should eq "discord"
      discord.url.should eq "https://discord.com/api/webhooks/1/abc"
      discord.events.should eq "agent_registered,task_complete"
      discord.template.should eq template
      discord.enabled.should be_true # default

      plain = file.webhooks[1]
      plain.events.should be_nil # default: every event
      plain.template.should be_nil # default template
      plain.enabled.should be_true
      file.validate! # must not raise
    end
  end

  it "parses a webhooks section (YAML)" do
    yaml = <<-HOOKS
      webhooks:
        - name: discord
          url: https://discord.com/api/webhooks/1/abc
          events: agent_registered
          enabled: false
      HOOKS
    with_config_file("hooks.yaml", yaml) do |path|
      file = Halite::ServerConfigFile.parse(path)
      file.webhooks.size.should eq 1
      hook = file.webhooks[0]
      hook.name.should eq "discord"
      hook.events.should eq "agent_registered"
      hook.enabled.should be_false
      hook.template.should be_nil
      file.validate!
    end
  end

  it "rejects bad webhook fields at validate! time" do
    # bad url scheme
    expect_raises(ArgumentError, /url must be an http\(s\) URL/) do
      Halite::ServerConfigFile.new(
        webhooks: [Halite::ServerConfigFile::WebhookEntry.new("n", "ftp://example.com/x")],
      ).validate!
    end
    # empty url
    expect_raises(ArgumentError, /url is required/) do
      Halite::ServerConfigFile.new(
        webhooks: [Halite::ServerConfigFile::WebhookEntry.new("n", "")],
      ).validate!
    end
    # unknown event kind
    expect_raises(ArgumentError, /unknown webhook event/) do
      Halite::ServerConfigFile.new(
        webhooks: [Halite::ServerConfigFile::WebhookEntry.new("n", "http://127.0.0.1:9/h", events: "agent_registered,bogus")],
      ).validate!
    end
    # template that isn't a JSON object
    expect_raises(ArgumentError, /template must be a JSON object/) do
      Halite::ServerConfigFile.new(
        webhooks: [Halite::ServerConfigFile::WebhookEntry.new("n", "http://127.0.0.1:9/h", template: "[1,2]")],
      ).validate!
    end
    # empty name
    expect_raises(ArgumentError, /name is required/) do
      Halite::ServerConfigFile.new(
        webhooks: [Halite::ServerConfigFile::WebhookEntry.new("  ", "http://127.0.0.1:9/h")],
      ).validate!
    end
  end

  it "applies defaults for omitted optional keys" do
    with_config_file("minimal.json", %({"users": [], "listeners": [
      {"name": "only-name", "port": 1234}
    ]})) do |path|
      file = Halite::ServerConfigFile.parse(path)
      file.bind.should be_nil
      file.port.should be_nil
      file.users.should be_empty
      listener = file.listeners[0]
      listener.host.should eq "0.0.0.0"
      listener.sleep.should eq 30
      listener.jitter.should eq 20
      listener.enabled.should be_true
      listener.notes.should eq ""
      listener.kind.should eq "http"
      listener.domain.should be_nil
      file.validate!
    end
  end

  it "keeps unknown keys (unmapped) instead of failing" do
    with_config_file("unknown.json", %({"port": 1, "some_future_key": {"a": [1,2]},
      "listeners": [{"name": "n", "port": 2, "future_listener_key": true}]})) do |path|
      file = Halite::ServerConfigFile.parse(path)
      file.port.should eq 1
      file.unmapped_json["some_future_key"].as_h["a"].as_a.size.should eq 2
      # Round trip preserves the unknown key next to the known ones.
      rendered = file.to_json
      rendered.should contain %("some_future_key")
      rendered.should contain %("port":1)
    end
    with_config_file("unknown.yaml", "port: 1\nfuture_top_key: hi\n") do |path|
      file = Halite::ServerConfigFile.parse(path)
      file.unmapped_yaml["future_top_key"].raw.should eq "hi"
      file.to_yaml.should contain "future_top_key"
    end
  end

  it "reports unreadable and malformed files as ArgumentError" do
    expect_raises(ArgumentError, /cannot read config file/) do
      Halite::ServerConfigFile.parse("/nonexistent/halite_config_xyz.yml")
    end
    with_config_file("broken.json", "{not json") do |path|
      expect_raises(ArgumentError, /invalid JSON in config file/) do
        Halite::ServerConfigFile.parse(path)
      end
    end
    with_config_file("broken.yaml", "users: [unbalanced\n") do |path|
      expect_raises(ArgumentError, /invalid YAML in config file/) do
        Halite::ServerConfigFile.parse(path)
      end
    end
    # Wrong scalar type is reported, not swallowed.
    with_config_file("badtype.json", %({"port": "not-a-number"})) do |path|
      expect_raises(ArgumentError) { Halite::ServerConfigFile.parse(path) }
    end
  end

  describe "#validate!" do
    it "rejects duplicate usernames and listener names" do
      file = Halite::ServerConfigFile.new(
        users: [
          Halite::ServerConfigFile::UserEntry.new("dup", "pw"),
          Halite::ServerConfigFile::UserEntry.new("dup", "pw"),
        ],
      )
      expect_raises(ArgumentError, /duplicate username/) { file.validate! }

      file = Halite::ServerConfigFile.new(
        listeners: [entry(name: "same", port: 1), entry(name: "same", port: 2)],
      )
      expect_raises(ArgumentError, /duplicate listener name/) { file.validate! }
    end

    it "rejects duplicate webhook names" do
      file = Halite::ServerConfigFile.new(
        webhooks: [
          Halite::ServerConfigFile::WebhookEntry.new("dup", "http://127.0.0.1:1/a"),
          Halite::ServerConfigFile::WebhookEntry.new("dup", "http://127.0.0.1:2/b"),
        ],
      )
      expect_raises(ArgumentError, /duplicate webhook name/) { file.validate! }
    end

    it "rejects empty usernames, passwords and listener names" do
      file = Halite::ServerConfigFile.new(
        users: [Halite::ServerConfigFile::UserEntry.new("  ", "pw")],
      )
      expect_raises(ArgumentError, /username must not be empty/) { file.validate! }

      file = Halite::ServerConfigFile.new(
        users: [Halite::ServerConfigFile::UserEntry.new("u", "")],
      )
      expect_raises(ArgumentError, /password must not be empty/) { file.validate! }

      file = Halite::ServerConfigFile.new(listeners: [entry(name: "", port: 1)])
      expect_raises(ArgumentError, /name must not be empty/) { file.validate! }
    end

    it "rejects out-of-range ports, sleep and jitter" do
      expect_raises(ArgumentError, /out of range/) { Halite::ServerConfigFile.new(listeners: [entry(name: "n", port: 0)]).validate! }
      expect_raises(ArgumentError, /out of range/) { Halite::ServerConfigFile.new(listeners: [entry(name: "n", port: 70_000)]).validate! }
      expect_raises(ArgumentError, /sleep must be positive/) { Halite::ServerConfigFile.new(listeners: [entry(name: "n", port: 1, sleep: 0)]).validate! }
      expect_raises(ArgumentError, /jitter must be 0-100/) { Halite::ServerConfigFile.new(listeners: [entry(name: "n", port: 1, jitter: 101)]).validate! }
    end

    it "rejects bad hosts and kinds" do
      expect_raises(ArgumentError, /host may only contain/) { Halite::ServerConfigFile.new(listeners: [entry(name: "n", port: 1, host: "bad host")]).validate! }
      expect_raises(ArgumentError, /kind must be http, tcp, dns, doh or smb/) { Halite::ServerConfigFile.new(listeners: [entry(name: "n", port: 1, kind: "quic")]).validate! }
    end

    it "requires a valid domain for dns listeners" do
      expect_raises(ArgumentError, /dns listeners require a domain/) do
        Halite::ServerConfigFile.new(listeners: [entry(name: "n", port: 1, kind: "dns")]).validate!
      end
      expect_raises(ArgumentError, /domain may only contain/) do
        Halite::ServerConfigFile.new(listeners: [entry(name: "n", port: 1, kind: "dns", domain: "bad domain")]).validate!
      end
      expect_raises(ArgumentError, /domain too long/) do
        Halite::ServerConfigFile.new(listeners: [entry(name: "n", port: 1, kind: "dns", domain: "x" * 128)]).validate!
      end
    end

    it "requires a valid domain and doh fields for doh listeners" do
      expect_raises(ArgumentError, /doh listeners require a domain/) do
        Halite::ServerConfigFile.new(listeners: [entry(name: "n", port: 1, kind: "doh")]).validate!
      end
      # doh_url: http(s) with a host, no query/fragment.
      expect_raises(ArgumentError, /doh_url must be an http or https URL/) do
        Halite::ServerConfigFile.new(listeners: [entry(name: "n", port: 1, kind: "doh", domain: "d.example", doh_url: "ftp://d.example")]).validate!
      end
      expect_raises(ArgumentError, /doh_url must not carry a query/) do
        Halite::ServerConfigFile.new(listeners: [entry(name: "n", port: 1, kind: "doh", domain: "d.example", doh_url: "http://d.example/dns-query?x=1")]).validate!
      end
      # The cert/key pair is all-or-nothing; https requires both.
      expect_raises(ArgumentError, /tls_cert and tls_key must be given together/) do
        Halite::ServerConfigFile.new(listeners: [entry(name: "n", port: 1, kind: "doh", domain: "d.example", tls_cert: "/etc/cert.pem")]).validate!
      end
      expect_raises(ArgumentError, /https doh_url requires tls_cert and tls_key/) do
        Halite::ServerConfigFile.new(listeners: [entry(name: "n", port: 1, kind: "doh", domain: "d.example", doh_url: "https://d.example/dns-query")]).validate!
      end
      # The doh fields belong to doh listeners only.
      expect_raises(ArgumentError, /doh_url is only valid for doh listeners/) do
        Halite::ServerConfigFile.new(listeners: [entry(name: "n", port: 1, kind: "http", doh_url: "http://d.example/dns-query")]).validate!
      end
      # A fully-formed https entry validates.
      Halite::ServerConfigFile.new(listeners: [
        Halite::ServerConfigFile::ListenerEntry.new(name: "n", port: 8443, kind: "doh",
          domain: "d.example", doh_url: "https://d.example:8443/dns-query",
          tls_cert: "/etc/cert.pem", tls_key: "/etc/key.pem"),
      ]).validate!
    end
  end

  describe ".example / #render" do
    it "renders a sample file in both formats, both parseable" do
      example = Halite::ServerConfigFile.example

      yaml = example.render("yaml")
      yaml.should contain "users:"
      yaml.should contain "mcp: true"
      Halite::ServerConfigFile.from_yaml(yaml).users.size.should eq 2
      # The example carries a webhook entry too (round-trips in YAML).
      yaml_hooks = Halite::ServerConfigFile.from_yaml(yaml).webhooks
      yaml_hooks.size.should eq 1
      yaml_hooks[0].name.should eq "discord-ops"

      json = example.render("json")
      json.should contain %("users")
      json.should contain %("mcp")
      # http + https + dns + doh example listeners, webhook included.
      Halite::ServerConfigFile.from_json(json).listeners.size.should eq 4
      Halite::ServerConfigFile.from_json(json).webhooks.size.should eq 1

      expect_raises(ArgumentError, /unknown config format/) { example.render("toml") }
    end
  end
end

describe "Halite.seed_config_file" do
  it "seeds users and listeners into a fresh database, upserting on re-run" do
    store = Halite::Store.new(File.tempname("halite_seed"))
    begin
      settings = Halite::Settings.new(store.db)

      # Nil file: no-op.
      Halite.seed_config_file(store, settings, nil)
      settings.users.should be_empty

      file = Halite::ServerConfigFile.new(
        users: [
          Halite::ServerConfigFile::UserEntry.new("alice", "pw-alice"),
          Halite::ServerConfigFile::UserEntry.new("bob", "pw-bob", "bob-key"),
        ],
        listeners: [
          Halite::ServerConfigFile::ListenerEntry.new(name: "cfg-http", port: 39611, host: "127.0.0.1", sleep: 15, jitter: 5),
        ],
      )
      Halite.seed_config_file(store, settings, file)

      settings.users.map(&.username).should eq ["alice", "bob"]
      settings.authenticate("alice", "pw-alice").should_not be_nil
      settings.find_user("bob").not_nil!.api_key.should eq "bob-key"

      listener = store.listener_by_name("cfg-http").not_nil!
      listener.host.should eq "127.0.0.1"
      listener.port.should eq 39611
      listener.sleep.should eq 15
      listener.jitter.should eq 5
      listener.enabled.should be_true

      # Re-run with changed values: the config file is authoritative.
      file2 = Halite::ServerConfigFile.new(
        users: [
          Halite::ServerConfigFile::UserEntry.new("alice", "new-pw-alice"),
          Halite::ServerConfigFile::UserEntry.new("bob", "pw-bob-bis"), # no api_key -> keep the old one
        ],
        listeners: [
          Halite::ServerConfigFile::ListenerEntry.new(name: "cfg-http", port: 39620, host: "10.0.0.1", sleep: 60, jitter: 10, enabled: false),
          Halite::ServerConfigFile::ListenerEntry.new(name: "cfg-dns", port: 39621, host: "0.0.0.0", kind: "dns", domain: "seed.example"),
        ],
      )
      Halite.seed_config_file(store, settings, file2)

      settings.authenticate("alice", "new-pw-alice").should_not be_nil
      settings.authenticate("alice", "pw-alice").should be_nil
      bob = settings.find_user("bob").not_nil!
      bob.api_key.should eq "bob-key"
      settings.authenticate("bob", "pw-bob-bis").should_not be_nil

      updated = store.listener_by_name("cfg-http").not_nil!
      updated.id.should eq listener.id # same row, re-applied
      updated.host.should eq "10.0.0.1"
      updated.port.should eq 39620
      updated.sleep.should eq 60
      updated.enabled.should be_false

      added = store.listener_by_name("cfg-dns").not_nil!
      added.kind.should eq "dns"
      added.domain.should eq "seed.example"
    ensure
      store.close
    end
  end

  it "resolves a doh listener's advertised URL at seed time" do
    store = Halite::Store.new(File.tempname("halite_seed"))
    begin
      settings = Halite::Settings.new(store.db)

      # No doh_url: the seed resolves the default off the bind endpoint
      # (the stored row always carries the complete URL the implant bakes).
      file = Halite::ServerConfigFile.new(
        listeners: [
          Halite::ServerConfigFile::ListenerEntry.new(name: "cfg-doh", port: 39630,
            host: "127.0.0.1", kind: "doh", domain: "seed.example"),
        ],
      )
      file.validate!
      Halite.seed_config_file(store, settings, file)
      listener = store.listener_by_name("cfg-doh").not_nil!
      listener.kind.should eq "doh"
      listener.doh_url.should eq "http://127.0.0.1:39630/dns-query"
      listener.tls_cert.should be_nil
      listener.tls_key.should be_nil

      # Re-run with an explicit https URL + cert pair: re-applied exactly
      # (the file is authoritative, like every other listener field).
      file2 = Halite::ServerConfigFile.new(
        listeners: [
          Halite::ServerConfigFile::ListenerEntry.new(name: "cfg-doh", port: 39631,
            host: "0.0.0.0", kind: "doh", domain: "seed.example",
            doh_url: "https://seed.example:8443/dns-query",
            tls_cert: "/etc/halite/seed.crt", tls_key: "/etc/halite/seed.key"),
        ],
      )
      Halite.seed_config_file(store, settings, file2)
      updated = store.listener_by_name("cfg-doh").not_nil!
      updated.id.should eq listener.id # same row, re-applied
      updated.port.should eq 39631
      updated.doh_url.should eq "https://seed.example:8443/dns-query"
      updated.tls_cert.should eq "/etc/halite/seed.crt"
      updated.tls_key.should eq "/etc/halite/seed.key"

      # A re-run WITHOUT the doh fields falls back to the resolved
      # default (a doh row never stores a NULL doh_url).
      file3 = Halite::ServerConfigFile.new(
        listeners: [
          Halite::ServerConfigFile::ListenerEntry.new(name: "cfg-doh", port: 39631,
            host: "0.0.0.0", kind: "doh", domain: "seed.example"),
        ],
      )
      Halite.seed_config_file(store, settings, file3)
      cleared = store.listener_by_name("cfg-doh").not_nil!
      cleared.doh_url.should eq "http://0.0.0.0:39631/dns-query"
      cleared.tls_cert.should be_nil
      cleared.tls_key.should be_nil
    ensure
      store.close
    end
  end

  it "upserts webhooks by name, re-applying the file exactly on re-run" do
    store = Halite::Store.new(File.tempname("halite_seed"))
    begin
      settings = Halite::Settings.new(store.db)

      file = Halite::ServerConfigFile.new(
        webhooks: [
          Halite::ServerConfigFile::WebhookEntry.new(
            "cfg-hook", "http://127.0.0.1:39700/hook",
            events: "agent_registered,task_complete",
            template: %({"content": "v1 {event}"}),
          ),
        ],
      )
      Halite.seed_config_file(store, settings, file)

      hook = store.webhook_by_name("cfg-hook").not_nil!
      hook.url.should eq "http://127.0.0.1:39700/hook"
      hook.events.should eq "agent_registered,task_complete"
      hook.template.should eq %({"content": "v1 {event}"})
      hook.enabled.should be_true
      created = hook.created_at

      # Re-run with the file authoritative: the url moves, the events
      # filter and template are cleared (file omits them), and the hook is
      # disabled. id + created_at survive; the row is re-applied, not
      # duplicated.
      file2 = Halite::ServerConfigFile.new(
        webhooks: [
          Halite::ServerConfigFile::WebhookEntry.new(
            "cfg-hook", "http://10.0.0.9:39701/hook", enabled: false,
          ),
        ],
      )
      Halite.seed_config_file(store, settings, file2)

      updated = store.webhook_by_name("cfg-hook").not_nil!
      updated.id.should eq hook.id
      updated.created_at.should eq created
      updated.url.should eq "http://10.0.0.9:39701/hook"
      updated.events.should be_nil # cleared: file is authoritative
      updated.template.should be_nil
      updated.enabled.should be_false

      # A second webhook is simply created alongside.
      file3 = Halite::ServerConfigFile.new(
        webhooks: [
          Halite::ServerConfigFile::WebhookEntry.new("other", "http://127.0.0.1:39702/hook"),
        ],
      )
      Halite.seed_config_file(store, settings, file3)
      store.webhook_by_name("other").not_nil!.url.should eq "http://127.0.0.1:39702/hook"
      store.list_webhooks.size.should eq 2
    ensure
      store.close
    end
  end
end