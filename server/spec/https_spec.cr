require "./spec_helper"
require "./wire_frames"

# HTTPS listeners (docs/protocol.md "HTTPS listeners"): an http listener
# carrying a certificate — generated on the spot (tls_generate) or
# operator-supplied paths (tls_cert/tls_key) — binds its socket with TLS,
# and payload builds snapshot the boolean flag (-DHALITE_HTTPS) so the
# implant's http transport upgrades to TLS.

# Spec-local helpers (top-level: crystal spec compiles every spec file
# into one program, so the names stay https_-prefixed).

def https_api_client
  HTTP::Client.new("127.0.0.1", port: Halite::TEST_PORT, tls: false)
end

def https_auth_headers
  HTTP::Headers{"Authorization" => "Bearer #{Halite::TEST_TOKEN}", "Content-Type" => "application/json"}
end

# Chain-skipping client — the generated certs are self-signed, exactly
# what the implant's https path does.
def https_tls_client(port : Int32)
  ctx = OpenSSL::SSL::Context::Client.new
  ctx.verify_mode = OpenSSL::SSL::VerifyMode::NONE
  HTTP::Client.new("127.0.0.1", port: port, tls: ctx)
end

# Creates an http listener with the given TLS body fields (a raw JSON
# fragment spliced into the body) and returns the parsed listener.
def https_create(client : HTTP::Client, headers : HTTP::Headers, name : String,
                 port : Int32, tls_fields : String) : JSON::Any
  response = client.post("/api/v1/listeners", headers,
    %({"name":"#{name}","host":"127.0.0.1","port":#{port},"kind":"http",#{tls_fields}}))
  response.status_code.should eq 201
  JSON.parse(response.body)["listener"]
end

# One check-in over the listener's TLS socket, parsed.
def https_checkin(listener_id : String, port : Int32, tag : String)
  agent = Halite.provision_agent("https-#{tag}", listener_id)
  tls_client = https_tls_client(port)
  response = tls_client.post("/api/v1/implant/checkin", implant_headers(agent.key),
    implant_checkin_body(agent_id: agent.id, key: agent.key))
  response.status_code.should eq 200
  parse_implant_reply(response.body)
end

describe "HTTPS listeners" do
  it "generates a self-signed certificate and serves TLS check-ins" do
    client = https_api_client
    headers = https_auth_headers
    port = Halite::TEST_HTTPS_PORT
    listener = https_create(client, headers, "spec-https-gen", port, %("tls_generate":true))
    listener_id = listener["id"].as_s
    cert = listener["tls_cert"].as_s
    key = listener["tls_key"].as_s
    # The generated pair lands under the server's tls dir; the key file
    # is owner-only like every other secret on disk.
    (cert.starts_with?(Halite.config.tls_dir)).should be_true
    (key.starts_with?(Halite.config.tls_dir)).should be_true
    File.exists?(cert).should be_true
    File.exists?(key).should be_true
    (File.info(key).permissions.value & 0o777).should eq 0o600
    listener["listening"].as_bool.should be_true # bind_tls succeeded
    listener["bind_error"].raw.should be_nil

    info = https_checkin(listener_id, port, "gen")
    info.sleep.should eq 30

    # The same port is no longer plain HTTP: a plaintext request fails
    # the TLS handshake.
    expect_raises(IO::Error) do
      HTTP::Client.new("127.0.0.1", port: port, tls: false)
        .post("/api/v1/implant/checkin", implant_headers("spec-https-plain"),
          implant_checkin_body(agent_id: "spec-https-plain", key: "spec-https-plain"))
    end

    client.delete("/api/v1/listeners/#{listener_id}", headers).status_code.should eq 200
  end

  it "accepts an operator-supplied cert/key pair" do
    dir = File.tempname("halite_https_pair")
    Dir.mkdir(dir)
    pair : Halite::Tls::Pair? = nil
    begin
      # Mint the pair with the same library the server uses — no openssl
      # CLI dependency in the spec.
      pair = Halite::Tls.generate("127.0.0.1", dir)
      client = https_api_client
      headers = https_auth_headers
      port = Halite::TEST_HTTPS_PORT2
      listener = https_create(client, headers, "spec-https-pair", port,
        %("tls_cert":"#{pair.cert}","tls_key":"#{pair.key}"))
      listener_id = listener["id"].as_s
      listener["tls_cert"].as_s.should eq pair.cert
      listener["tls_key"].as_s.should eq pair.key
      listener["listening"].as_bool.should be_true
      info = https_checkin(listener_id, port, "pair")
      info.sleep.should eq 30
      client.delete("/api/v1/listeners/#{listener_id}", headers).status_code.should eq 200
      # An operator-supplied path belongs to the OPERATOR: deleting the
      # listener must not remove it (only files under the tls dir go).
      File.exists?(pair.cert).should be_true
      File.exists?(pair.key).should be_true
    ensure
      if (p = pair)
        File.delete?(p.cert)
        File.delete?(p.key)
      end
      Dir.delete?(dir)
    end
  end

  it "removes generated certificates on listener delete" do
    client = https_api_client
    headers = https_auth_headers
    port = Halite::TEST_HTTPS_PORT
    listener = https_create(client, headers, "spec-https-del", port, %("tls_generate":true))
    listener_id = listener["id"].as_s
    cert = listener["tls_cert"].as_s
    key = listener["tls_key"].as_s
    File.exists?(cert).should be_true
    client.delete("/api/v1/listeners/#{listener_id}", headers).status_code.should eq 200
    File.exists?(cert).should be_false
    File.exists?(key).should be_false
  end

  it "rejects bad TLS field combinations" do
    client = https_api_client
    headers = https_auth_headers
    port = Halite::TEST_HTTPS_PORT
    # The pair is all-or-nothing.
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-https-bad1","host":"127.0.0.1","port":#{port},"kind":"http","tls_cert":"/etc/hostname"}))
    response.status_code.should eq 400
    # Paths that do not exist.
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-https-bad2","host":"127.0.0.1","port":#{port},"kind":"http","tls_cert":"/nonexistent.crt","tls_key":"/nonexistent.key"}))
    response.status_code.should eq 400
    response.body.should contain "not found"
    # A key that does not match the certificate.
    dir = File.tempname("halite_https_mismatch")
    Dir.mkdir(dir)
    begin
      a = Halite::Tls.generate("127.0.0.1", dir)
      b = Halite::Tls.generate("10.0.0.1", dir)
      response = client.post("/api/v1/listeners", headers,
        %({"name":"spec-https-bad3","host":"127.0.0.1","port":#{port},"kind":"http","tls_cert":"#{a.cert}","tls_key":"#{b.key}"}))
      response.status_code.should eq 400
      response.body.should contain "not a valid certificate/key pair"
    ensure
      Dir.each_child(dir) { |f| File.delete?(File.join(dir, f)) }
      Dir.delete?(dir)
    end
    # Generation and explicit paths are mutually exclusive.
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-https-bad4","host":"127.0.0.1","port":#{port},"kind":"http","tls_generate":true,"tls_cert":"/etc/hostname","tls_key":"/etc/hostname"}))
    response.status_code.should eq 400
    # tls_generate belongs to http listeners only.
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-https-bad5","host":"127.0.0.1","port":#{port},"kind":"doh","domain":"d.example","tls_generate":true}))
    response.status_code.should eq 400
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-https-bad6","host":"127.0.0.1","port":#{port},"kind":"tcp","tls_generate":true}))
    response.status_code.should eq 400
    # cert/key belong to http/doh listeners only.
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-https-bad7","host":"127.0.0.1","port":#{port},"kind":"tcp","tls_cert":"/etc/hostname"}))
    response.status_code.should eq 400
    response.body.should contain "http or doh"
  end

  it "snapshots the tls flag onto payload builds" do
    client = https_api_client
    headers = https_auth_headers

    # https listener -> the payload carries tls: true and the builder
    # bakes -DHALITE_HTTPS in (pinned directly — the build itself runs
    # async like every other payload spec).
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-https-snap","host":"127.0.0.1","port":#{Halite::TEST_HTTPS_PORT},"kind":"http","tls_generate":true}))
    response.status_code.should eq 201
    listener_id = JSON.parse(response.body)["listener"]["id"].as_s
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers,
      %({"artifact":"exe","arch":"x64"}))
    response.status_code.should eq 202
    payload = JSON.parse(response.body)["payload"]
    payload["tls"].as_bool.should be_true
    record = Halite.store.payload(payload["id"].as_i64).not_nil!
    Halite.builder.defines_for(record).should contain "-DHALITE_HTTPS"

    # plain http listener -> tls false, no define.
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-https-snap2","host":"127.0.0.1","port":#{Halite::TEST_HTTPS_PORT2},"kind":"http"}))
    response.status_code.should eq 201
    plain_id = JSON.parse(response.body)["listener"]["id"].as_s
    response = client.post("/api/v1/listeners/#{plain_id}/payloads", headers,
      %({"artifact":"exe","arch":"x64"}))
    response.status_code.should eq 202
    payload = JSON.parse(response.body)["payload"]
    payload["tls"].as_bool.should be_false
    record = Halite.store.payload(payload["id"].as_i64).not_nil!
    Halite.builder.defines_for(record).should_not contain "-DHALITE_HTTPS"

    client.delete("/api/v1/listeners/#{listener_id}", headers).status_code.should eq 200
    client.delete("/api/v1/listeners/#{plain_id}", headers).status_code.should eq 200
  end

  it "seeds config-file https listeners" do
    store = Halite::Store.new(File.tempname("halite_https_seed"))
    begin
      settings = Halite::Settings.new(store.db)
      file = Halite::ServerConfigFile.new(
        listeners: [
          Halite::ServerConfigFile::ListenerEntry.new(name: "cfg-https",
            port: Halite::TEST_HTTPS_PORT, host: "127.0.0.1", kind: "http",
            tls_generate: true),
        ],
      )
      file.validate!
      Halite.seed_config_file(store, settings, file)
      listener = store.listener_by_name("cfg-https").not_nil!
      listener.kind.should eq "http"
      cert = listener.tls_cert.not_nil!
      key = listener.tls_key.not_nil!
      (cert.starts_with?(Halite.config.tls_dir)).should be_true
      File.exists?(cert).should be_true
      File.exists?(key).should be_true
    ensure
      store.close
    end
  end

  it "validates config-file TLS fields per kind" do
    # The pair is all-or-nothing on http too.
    expect_raises(ArgumentError, /tls_cert and tls_key must be given together/) do
      Halite::ServerConfigFile.new(
        listeners: [Halite::ServerConfigFile::ListenerEntry.new(name: "n", port: 1,
          kind: "http", tls_cert: "/etc/cert.pem")]).validate!
    end
    # Generation and explicit paths are mutually exclusive.
    expect_raises(ArgumentError, /mutually exclusive/) do
      Halite::ServerConfigFile.new(
        listeners: [Halite::ServerConfigFile::ListenerEntry.new(name: "n", port: 1,
          kind: "http", tls_generate: true, tls_cert: "/etc/cert.pem",
          tls_key: "/etc/key.pem")]).validate!
    end
    # tls_generate is http-only; cert/key are http-or-doh.
    expect_raises(ArgumentError, /tls_generate is only valid for http listeners/) do
      Halite::ServerConfigFile.new(
        listeners: [Halite::ServerConfigFile::ListenerEntry.new(name: "n", port: 1,
          kind: "doh", domain: "d.example", tls_generate: true)]).validate!
    end
    expect_raises(ArgumentError, /tls_cert is only valid for http or doh listeners/) do
      Halite::ServerConfigFile.new(
        listeners: [Halite::ServerConfigFile::ListenerEntry.new(name: "n", port: 1,
          kind: "tcp", tls_cert: "/etc/cert.pem")]).validate!
    end
  end
end