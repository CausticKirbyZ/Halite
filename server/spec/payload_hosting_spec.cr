require "./spec_helper"

# Payload hosting (docs/protocol.md "Payload hosting"): the second HTTP
# surface that serves built artifacts by id. Specs seed a ready payload
# row + artifact file directly (no build flake) and exercise the settings
# API plus the hosting socket itself.

describe "payload hosting" do
  it "exposes the persisted settings with live socket state" do
    client = HTTP::Client.new("127.0.0.1", port: Halite::TEST_PORT, tls: false)
    headers = HTTP::Headers{"Authorization" => "Bearer #{Halite::TEST_TOKEN}"}

    # The row seeds from the test Config on first boot: off, loopback
    # bind, on the dedicated spec port, default path, open (no token).
    response = client.get("/api/v1/settings/hosting", headers)
    response.status_code.should eq 200
    hosting = JSON.parse(response.body)["hosting"]
    hosting["enabled"].as_bool.should be_false
    hosting["bind"].as_s.should eq "127.0.0.1"
    hosting["port"].as_i.should eq Halite::TEST_HOSTING_PORT
    hosting["path"].as_s.should eq "/payloads"
    hosting["token"].as_s.should be_empty
    hosting["listening"].as_bool.should be_false
    hosting["bind_error"].raw.should be_nil
  end

  it "validates and normalizes hosting paths" do
    Halite.validate_hosting_path("/payloads").should be_nil
    Halite.validate_hosting_path("/").should be_nil
    Halite.validate_hosting_path("/drop/v2").should be_nil
    Halite.validate_hosting_path("").should_not be_nil
    Halite.validate_hosting_path("payloads").should_not be_nil # no leading /
    Halite.validate_hosting_path("/ok path").should_not be_nil
    Halite.normalize_hosting_path("/drop/").should eq "/drop"
    Halite.normalize_hosting_path("/drop///").should eq "/drop"
    Halite.normalize_hosting_path("/").should eq "/"
    Halite.normalize_hosting_path("///").should eq "/"
  end

  it "serves artifacts over the hosting port and toggles via the API" do
    client = HTTP::Client.new("127.0.0.1", port: Halite::TEST_PORT, tls: false)
    headers = HTTP::Headers{
      "Authorization" => "Bearer #{Halite::TEST_TOKEN}",
      "Content-Type"  => "application/json",
    }

    # Seed a ready payload + its artifact file directly — the hosting
    # surface only needs the row and the file, not a build.
    artifact = "MZ-spec-hosted-artifact"
    payload = Halite.store.create_payload("exe", "x64", "127.0.0.1", 8888, 60, 10, "spec-hosted.exe")
    Halite.store.update_payload(payload.id, "ready", artifact.size.to_i64, "")
    Dir.mkdir_p(Halite::Builder.payload_dir(payload.id))
    File.write(Halite::Builder.payload_file(payload.id, "exe"), artifact)

    # A second ready payload WITHOUT a file (artifact deleted post-build).
    missing = Halite.store.create_payload("exe", "x64", "127.0.0.1", 8888, 60, 10, "spec-missing.exe")
    Halite.store.update_payload(missing.id, "ready", 0, "")

    hosting_url = ->(path : String, query : String) do
      "http://127.0.0.1:#{Halite::TEST_HOSTING_PORT}#{path}?#{query}"
    end

    # WS client for the hosting_updated broadcast.
    channel = Channel(String).new
    ws = HTTP::WebSocket.new(URI.parse("ws://127.0.0.1:#{Halite::TEST_PORT}/api/v1/ws?token=#{Halite::TEST_TOKEN}"))
    ws.on_message { |message| channel.send(message) }
    spawn { ws.run }
    # Let the handshake finish before triggering the event.
    sleep 250.milliseconds

    # Enable on the seeded port, move the path (trailing slash is
    # normalized away) and set a token.
    response = client.patch("/api/v1/settings/hosting", headers,
      %({"enabled":true,"path":"/drop/","token":"spec-drop-token"}))
    response.status_code.should eq 200
    hosting = JSON.parse(response.body)["hosting"]
    hosting["enabled"].as_bool.should be_true
    hosting["port"].as_i.should eq Halite::TEST_HOSTING_PORT
    hosting["path"].as_s.should eq "/drop"
    hosting["token"].as_s.should eq "spec-drop-token"
    hosting["listening"].as_bool.should be_true

    # The toggle broadcasts on the event hub.
    timer = Channel(Nil).new
    spawn do
      sleep 3.seconds
      timer.send(nil)
    end
    event = JSON.parse("{}")
    found = false
    loop do
      select
      when msg = channel.receive
        obj = JSON.parse(msg)
        if obj["type"]?.try &.as_s? == "hosting_updated"
          event = obj
          found = true
          break
        end
      when timer.receive
        fail "no hosting_updated websocket event within 3s"
      end
    end
    found.should be_true
    event["hosting"]["listening"].as_bool.should be_true
    event["hosting"]["path"].as_s.should eq "/drop"
    ws.close

    # Happy path: the exact artifact bytes, octet-stream, attachment
    # disposition with the operator-chosen name.
    response = HTTP::Client.get(hosting_url.call("/drop", "payload_id=#{payload.id}&token=spec-drop-token"))
    response.status_code.should eq 200
    response.body.should eq artifact
    response.headers["Content-Type"].should eq "application/octet-stream"
    response.headers["Content-Disposition"].should eq %{attachment; filename="spec-hosted.exe"}

    # loader_id renders a loader template around a bin payload's blob —
    # the same helper the download API uses (docs/protocol.md "Loaders").
    blob = "MZ-spec-hosted-blob"
    bin_payload = Halite.store.create_payload("bin", "x64", "127.0.0.1", 8888, 60, 10, "spec-hosted.bin")
    Halite.store.update_payload(bin_payload.id, "ready", blob.size.to_i64, "")
    Dir.mkdir_p(Halite::Builder.payload_dir(bin_payload.id))
    File.write(Halite::Builder.payload_file(bin_payload.id, "bin"), blob)
    loader = Halite.store.create_loader("spec-hosted-loader", "ps1", "B64={{ payload.base64 }}\n")
    response = HTTP::Client.get(hosting_url.call("/drop", "token=spec-drop-token&payload_id=#{bin_payload.id}&loader_id=#{loader.id}"))
    response.status_code.should eq 200
    response.body.should eq "B64=#{Base64.strict_encode(blob.to_slice)}\r\n"
    response.headers["Content-Disposition"].should contain "spec-hosted.ps1"

    # loader_id gates: unknown loader 404, malformed id 400, non-bin 400.
    HTTP::Client.get(hosting_url.call("/drop", "token=spec-drop-token&payload_id=#{bin_payload.id}&loader_id=999999"))
      .status_code.should eq 404
    HTTP::Client.get(hosting_url.call("/drop", "token=spec-drop-token&payload_id=#{bin_payload.id}&loader_id=abc"))
      .status_code.should eq 400
    HTTP::Client.get(hosting_url.call("/drop", "token=spec-drop-token&payload_id=#{payload.id}&loader_id=#{loader.id}"))
      .status_code.should eq 400
    Halite.store.delete_loader(loader.id)
    Halite.store.delete_payload(bin_payload.id)

    # Path gate: anything off the configured path is a plain 404 (the old
    # default path no longer matches).
    HTTP::Client.get(hosting_url.call("/payloads", "payload_id=#{payload.id}&token=spec-drop-token"))
      .status_code.should eq 404

    # Method gate.
    HTTP::Client.post("http://127.0.0.1:#{Halite::TEST_HOSTING_PORT}/drop")
      .status_code.should eq 405

    # Token gate: missing or wrong token is 401 (checked before payload_id).
    HTTP::Client.get(hosting_url.call("/drop", "payload_id=#{payload.id}"))
      .status_code.should eq 401
    HTTP::Client.get(hosting_url.call("/drop", "token=wrong&payload_id=#{payload.id}"))
      .status_code.should eq 401

    # payload_id gate: missing or non-integer is 400.
    HTTP::Client.get(hosting_url.call("/drop", "token=spec-drop-token"))
      .status_code.should eq 400
    HTTP::Client.get(hosting_url.call("/drop", "token=spec-drop-token&payload_id=abc"))
      .status_code.should eq 400

    # Unknown payload and missing artifact file are both 404.
    HTTP::Client.get(hosting_url.call("/drop", "token=spec-drop-token&payload_id=999999"))
      .status_code.should eq 404
    response = HTTP::Client.get(hosting_url.call("/drop", "token=spec-drop-token&payload_id=#{missing.id}"))
    response.status_code.should eq 404
    JSON.parse(response.body)["error"].as_s.should eq "payload file not found (status: ready)"

    # Port change rebinds the socket (path/token changes do not — the
    # handler reads them per request).
    client.patch("/api/v1/settings/hosting", headers,
      %({"port":#{Halite::TEST_HOSTING_PORT2}})).status_code.should eq 200
    refused = begin
      HTTP::Client.get(hosting_url.call("/drop", "payload_id=#{payload.id}&token=spec-drop-token"))
      false
    rescue IO::Error
      true
    end
    refused.should be_true
    HTTP::Client.get("http://127.0.0.1:#{Halite::TEST_HOSTING_PORT2}/drop?payload_id=#{payload.id}&token=spec-drop-token")
      .status_code.should eq 200

    # A conflicting port is recorded, not fatal: the row keeps the value
    # (so the operator can fix it) and listening goes false. TEST_PORT is
    # the main Kemal socket, so the bind must fail.
    client.patch("/api/v1/settings/hosting", headers,
      %({"port":#{Halite::TEST_PORT}})).status_code.should eq 200
    broken = JSON.parse(client.get("/api/v1/settings/hosting", headers).body)["hosting"]
    broken["port"].as_i.should eq Halite::TEST_PORT
    broken["enabled"].as_bool.should be_true
    broken["listening"].as_bool.should be_false
    broken["bind_error"].raw.should_not be_nil

    # ...and moving off the conflict rebinds cleanly (error cleared).
    client.patch("/api/v1/settings/hosting", headers,
      %({"port":#{Halite::TEST_HOSTING_PORT2}})).status_code.should eq 200
    fixed = JSON.parse(client.get("/api/v1/settings/hosting", headers).body)["hosting"]
    fixed["listening"].as_bool.should be_true
    fixed["bind_error"].raw.should be_nil

    # Bind address changes rebind too. An empty one is rejected; then
    # 127.0.0.2 (a distinct loopback address) proves the rebind — the
    # old 127.0.0.1 socket must be gone — and 0.0.0.0 (the GUI's
    # "serve over the network" option) covers both addresses.
    client.patch("/api/v1/settings/hosting", headers, %({"bind":"  "})).status_code.should eq 400
    client.patch("/api/v1/settings/hosting", headers, %({"bind":"127.0.0.2"})).status_code.should eq 200
    refused = begin
      HTTP::Client.get("http://127.0.0.1:#{Halite::TEST_HOSTING_PORT2}/drop?payload_id=#{payload.id}&token=spec-drop-token")
      false
    rescue IO::Error
      true
    end
    refused.should be_true
    HTTP::Client.get("http://127.0.0.2:#{Halite::TEST_HOSTING_PORT2}/drop?payload_id=#{payload.id}&token=spec-drop-token")
      .status_code.should eq 200
    client.patch("/api/v1/settings/hosting", headers, %({"bind":"0.0.0.0"})).status_code.should eq 200
    HTTP::Client.get("http://127.0.0.1:#{Halite::TEST_HOSTING_PORT2}/drop?payload_id=#{payload.id}&token=spec-drop-token")
      .status_code.should eq 200

    # Clearing the token re-opens the surface WITHOUT a rebind.
    client.patch("/api/v1/settings/hosting", headers, %({"token":""}))
      .status_code.should eq 200
    HTTP::Client.get("http://127.0.0.1:#{Halite::TEST_HOSTING_PORT2}/drop?payload_id=#{payload.id}")
      .status_code.should eq 200

    # Kill switch: the socket goes away; the row remembers it was on.
    response = client.patch("/api/v1/settings/hosting", headers, %({"enabled":false}))
    response.status_code.should eq 200
    JSON.parse(response.body)["hosting"]["listening"].as_bool.should be_false
    refused = begin
      HTTP::Client.get("http://127.0.0.1:#{Halite::TEST_HOSTING_PORT2}/drop?payload_id=#{payload.id}")
      false
    rescue IO::Error
      true
    end
    refused.should be_true

    # The settings API still reports the persisted state while off.
    hosting = JSON.parse(client.get("/api/v1/settings/hosting", headers).body)["hosting"]
    hosting["enabled"].as_bool.should be_false
    hosting["bind"].as_s.should eq "0.0.0.0"
    hosting["port"].as_i.should eq Halite::TEST_HOSTING_PORT2
    hosting["path"].as_s.should eq "/drop"
    hosting["token"].as_s.should be_empty
    hosting["listening"].as_bool.should be_false
  end
end