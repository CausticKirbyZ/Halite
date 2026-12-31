require "./spec_helper"
require "./wire_frames"

# Spec-local DoH wire helpers: a base32 codec mirror, a DNS query builder,
# a response TXT extractor and full-exchange drivers — the DoH analogue of
# dns_spec's helpers. Names are doh_-prefixed because crystal spec compiles
# every spec file into one program (no redefinitions across files).

def doh_b32_encode(src : Bytes) : String
  String.build do |io|
    bitbuf = 0_u32
    bitcount = 0
    src.each do |byte|
      bitbuf = (bitbuf << 8) | byte.to_u32
      bitcount += 8
      while bitcount >= 5
        io << Halite::B32_ALPHABET[(bitbuf >> (bitcount - 5)) & 0x1F]
        bitcount -= 5
      end
    end
    if bitcount > 0
      io << Halite::B32_ALPHABET[(bitbuf << (5 - bitcount)) & 0x1F]
    end
  end
end

def doh_b32_decode(chars : String) : Bytes
  decoded = Bytes.new(chars.size)
  o = 0
  bitbuf = 0_u32
  bitcount = 0
  chars.each_char do |c|
    v =
      case c
      when 'a'..'z' then c.ord - 97
      when 'A'..'Z' then c.ord - 65
      when '2'..'7' then c.ord - 50 + 26
      else               0
      end
    bitbuf = (bitbuf << 5) | v.to_u32
    bitcount += 5
    if bitcount >= 8
      decoded[o] = ((bitbuf >> (bitcount - 8)) & 0xFF).to_u8
      o += 1
      bitcount -= 8
    end
  end
  decoded[0, o]
end

# Builds one DNS query datagram: <sid>.<seq>[.<data labels>].<zone>,
# QTYPE=TXT. An empty *sid* emits no sid label (the sid_chars 0 shaped
# layout). *data* splits into <= 63-char labels exactly like the implant.
def doh_query(sid : String, seq : String, data : String, zone : String,
              tid : UInt16 = 0x4242_u16) : Bytes
  io = IO::Memory.new
  io.write_bytes(tid, IO::ByteFormat::BigEndian)
  io.write_bytes(0x0100_u16, IO::ByteFormat::BigEndian) # flags: RD=1, query
  io.write_bytes(1_u16, IO::ByteFormat::BigEndian)      # QDCOUNT=1
  3.times { io.write_bytes(0_u16, IO::ByteFormat::BigEndian) } # AN/NS/ARCOUNT
  label = ->(text : String) {
    io.write_byte(text.bytesize.to_u8)
    io << text
  }
  label.call(sid) unless sid.empty?
  label.call(seq)
  offset = 0
  while offset < data.size
    take = Math.min(Halite::DNS_LABEL_MAX, data.size - offset)
    label.call(data[offset, take])
    offset += take
  end
  zone.split('.').each { |part| label.call(part) }
  io.write_byte(0_u8) # root label
  io.write_bytes(16_u16, IO::ByteFormat::BigEndian) # QTYPE=TXT
  io.write_bytes(1_u16, IO::ByteFormat::BigEndian)  # QCLASS=IN
  io.to_slice
end

# The full chunked query list for one encoded body: full chunks plus the
# short/empty end marker (the implant's lock-step chunking).
def doh_chunk_queries(sid : String, body : Bytes, zone : String,
                      tid : UInt16) : Array(Bytes)
  stream = doh_b32_encode(body)
  n_queries = stream.size // Halite::DNS_CHUNK_MAX + 1
  (0...n_queries).map do |i|
    off = i * Halite::DNS_CHUNK_MAX
    doh_query(sid, i.to_s, stream[off, Math.min(Halite::DNS_CHUNK_MAX, stream.size - off)],
      zone, tid)
  end
end

# Extracts the first TXT answer's character string from a reply datagram
# ("" for an empty TXT record). Verifies the QR bit and the tid.
def doh_reply_txt(reply : Bytes, tid : UInt16) : String
  (reply[2] & 0x80_u8).should_not eq 0_u8
  ((reply[0].to_u16 << 8) | reply[1].to_u16).should eq tid
  skip_name = ->(p : Int32) {
    loop do
      len = reply[p].to_i
      p += 1
      if len == 0
        break
      elsif (len & 0xC0) != 0
        p += 1 # second byte of the compression pointer
        break
      end
      p += len
    end
    p
  }
  pos = skip_name.call(12) # question qname
  pos += 4                 # QTYPE + QCLASS
  pos = skip_name.call(pos) # answer name (compression pointer)
  pos += 8                 # TYPE + CLASS + TTL
  rdlen = (reply[pos].to_u16 << 8) | reply[pos + 1].to_u16
  pos += 2
  return "" if rdlen == 0
  slen = reply[pos].to_i
  String.new(reply[pos + 1, Math.min(slen, rdlen - 1)])
end

# Runs one full check-in exchange through Halite.handle_doh the way the
# implant does over DoH: chunked queries (lock step), the marker's reply
# carries response chunk 0 (fast path), later chunks are fetched until one
# comes back short/empty — every request of ONE exchange carries the same
# *exchange* correlation id (nil exercises the DNS-ID fallback). Returns
# the decoded (binary) response frame.
def doh_exchange(listener_id : String, remote : String, sid : String, body : Bytes,
                 zone : String, tid : UInt16 = 0x4242_u16,
                 exchange : String? = "ex-doh") : Bytes
  queries = doh_chunk_queries(sid, body, zone, tid)
  received = String.new
  fetch_from = 0
  queries.each_with_index do |query, i|
    reply = Halite.handle_doh(query, remote, listener_id, exchange).not_nil!
    txt = doh_reply_txt(reply, tid)
    received += txt
    fetch_from = txt.empty? ? 0 : 1 if i == queries.size - 1
  end
  k = fetch_from
  while true
    reply = Halite.handle_doh(doh_query(sid, "f#{k}", "", zone, tid),
      remote, listener_id, exchange).not_nil!
    txt = doh_reply_txt(reply, tid)
    received += txt
    break if txt.size < Halite::DNS_CHUNK_MAX
    k += 1
  end
  doh_b32_decode(received)
end

def doh_api_client
  HTTP::Client.new("127.0.0.1", port: Halite::TEST_PORT, tls: false)
end

def doh_auth_headers
  HTTP::Headers{"Authorization" => "Bearer #{Halite::TEST_TOKEN}", "Content-Type" => "application/json"}
end

# The DoH request headers the Halite implant sends: raw DNS message body,
# the dns-message media type and the per-exchange correlation id.
def doh_post_headers(exchange : String)
  HTTP::Headers{
    "Content-Type"      => "application/dns-message",
    "X-Halite-Exchange" => exchange,
  }
end

describe "DoH transport (exchange core)" do
  it "carries a full check-in exchange through handle_doh" do
    listener = Halite.store.create_listener("spec-doh-unit", "127.0.0.1", 39_360,
      kind: "doh", domain: "unit.example")
    agent = Halite.provision_agent("doh-unit", listener.id)

    # A padded body needs several request chunks; the response stays one
    # chunk (no tasks), so the marker's fast-path reply completes it.
    body = implant_checkin_body(agent_id: agent.id, key: agent.key,
      os_info: JSON::Any.new({"hostname" => JSON::Any.new("x" * 200)}))
    doh_b32_encode(body).size.should be > Halite::DNS_CHUNK_MAX

    response = doh_exchange(listener.id, "10.9.0.1", "du01", body, "unit.example",
      exchange: "ex-unit")
    info = Halite::Wire.parse_checkin_reply(response)
    info.sleep.should eq 30
    info.jitter.should eq 20
    info.tasks.should be_empty

    Halite.store.delete_listener(listener.id)
  end

  it "keys concurrent exchanges on X-Halite-Exchange, not the connection" do
    # sid_chars 0 drops the sid label: the shaped name is <seq>.<data>.
    # <zone> and two exchanges from ONE client ip with the SAME DNS ID
    # would collapse into a single session on every component EXCEPT the
    # exchange id (the UDP transport keys on the source port instead).
    profile = Halite::Profile.parse(JSON.parse(%({"dns":{"sid_chars":0}})), "doh")
    listener = Halite.store.create_listener("spec-doh-conc", "127.0.0.1", 39_361,
      kind: "doh", domain: "conc.example", profile: profile.to_json)
    a = Halite.provision_agent("doh-conc-a", listener.id)
    b = Halite.provision_agent("doh-conc-b", listener.id)
    Halite.store.update_agent(b.id, sleep_sec: 45)

    body_a = implant_checkin_body(agent_id: a.id, key: a.key,
      os_info: JSON::Any.new({"hostname" => JSON::Any.new("x" * 200)}))
    body_b = implant_checkin_body(agent_id: b.id, key: b.key,
      os_info: JSON::Any.new({"hostname" => JSON::Any.new("y" * 200)}))
    queries_a = doh_chunk_queries("", body_a, "conc.example", 0x1234_u16)
    queries_b = doh_chunk_queries("", body_b, "conc.example", 0x1234_u16)

    # Interleave the two exchanges chunk by chunk from one ip.
    replies_a = [] of Bytes
    replies_b = [] of Bytes
    Math.max(queries_a.size, queries_b.size).times do |i|
      if i < queries_a.size
        replies_a << Halite.handle_doh(queries_a[i], "10.9.0.9", listener.id, "ex-a").not_nil!
      end
      if i < queries_b.size
        replies_b << Halite.handle_doh(queries_b[i], "10.9.0.9", listener.id, "ex-b").not_nil!
      end
    end

    # Each end marker's fast-path reply carries ITS OWN exchange's
    # response (both fit one chunk: no tasks dispatched).
    txt_a = doh_reply_txt(replies_a.last, 0x1234_u16)
    txt_b = doh_reply_txt(replies_b.last, 0x1234_u16)
    txt_a.size.should be < Halite::DNS_CHUNK_MAX
    txt_b.size.should be < Halite::DNS_CHUNK_MAX
    info_a = Halite::Wire.parse_checkin_reply(doh_b32_decode(txt_a))
    info_b = Halite::Wire.parse_checkin_reply(doh_b32_decode(txt_b))
    info_a.sleep.should eq 30
    info_b.sleep.should eq 45

    Halite.store.delete_listener(listener.id)
  end

  it "falls back to the DNS ID for headerless clients" do
    # A standards client omits the Halite header; the session keys on the
    # query's DNS ID instead, so exchanges with DIFFERENT ids stay apart
    # even with sid_chars 0 and one client ip.
    profile = Halite::Profile.parse(JSON.parse(%({"dns":{"sid_chars":0}})), "doh")
    listener = Halite.store.create_listener("spec-doh-fb", "127.0.0.1", 39_362,
      kind: "doh", domain: "fallback.example", profile: profile.to_json)
    agent = Halite.provision_agent("doh-fb", listener.id)
    body = implant_checkin_body(agent_id: agent.id, key: agent.key)

    r1 = doh_exchange(listener.id, "10.9.0.10", "", body, "fallback.example",
      tid: 0x2345_u16, exchange: nil)
    Halite::Wire.parse_checkin_reply(r1).sleep.should eq 30
    r2 = doh_exchange(listener.id, "10.9.0.10", "", body, "fallback.example",
      tid: 0x3456_u16, exchange: nil)
    Halite::Wire.parse_checkin_reply(r2).sleep.should eq 30

    Halite.store.delete_listener(listener.id)
  end

  it "gates on zone, listener state and message shape" do
    listener = Halite.store.create_listener("spec-doh-gate", "127.0.0.1", 39_363,
      kind: "doh", domain: "gate.example")
    agent = Halite.provision_agent("doh-gate", listener.id)
    body = implant_checkin_body(agent_id: agent.id, key: agent.key)
    query = doh_chunk_queries("dg01", body, "gate.example", 0x4242_u16).first

    # Foreign zone, truncated message, unknown listener.
    Halite.handle_doh(doh_query("fg01", "0", "aaaa", "other.example"),
      "10.9.0.11", listener.id, "ex-g").should be_nil
    Halite.handle_doh(Bytes.new(4), "10.9.0.11", listener.id, "ex-g").should be_nil
    Halite.handle_doh(query, "10.9.0.11", "deadbeefdeadbeef", "ex-g").should be_nil

    # Disabled: the message is not answered (the HTTP layer turns the nil
    # into a retryable 503); re-enabled: answering resumes.
    Halite.store.update_listener(listener.id, enabled: false)
    Halite.handle_doh(query, "10.9.0.11", listener.id, "ex-g").should be_nil
    Halite.store.update_listener(listener.id, enabled: true)
    Halite.handle_doh(query, "10.9.0.11", listener.id, "ex-g").should_not be_nil

    Halite.store.delete_listener(listener.id)
  end
end

describe "DoH listener (HTTP surface)" do
  it "answers POST and GET exchanges, including the chunked fetch phase" do
    client = doh_api_client
    headers = doh_auth_headers
    port = Halite::TEST_DOH_PORT

    # Creating the listener over the API binds its HTTP socket; the whole
    # record (kind + resolved doh_url) rides the response.
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-doh-http","host":"127.0.0.1","port":#{port},"sleep":45,"jitter":10,"kind":"doh","domain":"http.example"}))
    response.status_code.should eq 201
    listener = JSON.parse(response.body)["listener"]
    listener_id = listener["id"].as_s
    listener["kind"].as_s.should eq "doh"
    listener["doh_url"].as_s.should eq "http://127.0.0.1:#{port}/dns-query"
    listener["listening"].as_bool.should be_true

    doh = HTTP::Client.new("127.0.0.1", port: port, tls: false)

    # ---- POST: a task rides the response, so the exchange needs the
    # fetch phase — several HTTP requests correlated ONLY by the
    # X-Halite-Exchange header (no source port in the key).
    agent = Halite.provision_agent("doh-http", listener_id)
    # The response carries the AGENT's beacon values (the listener's
    # sleep/jitter only seed NEW registrations, not existing rows).
    Halite.store.update_agent(agent.id, sleep_sec: 45, jitter_pct: 10)
    task = Halite.store.create_task(agent.id, "shell",
      JSON::Any.new({"command" => JSON::Any.new("z" * 400)})).not_nil!
    body = implant_checkin_body(agent_id: agent.id, key: agent.key)
    queries = doh_chunk_queries("dh01", body, "http.example", 0x4242_u16)

    received = String.new
    fetch_from = 0
    queries.each_with_index do |query, i|
      resp = doh.post("/dns-query", doh_post_headers("ex-http"), query)
      resp.status_code.should eq 200
      resp.headers["Content-Type"]?.should eq "application/dns-message"
      resp.headers["Cache-Control"]?.should eq "no-store"
      txt = doh_reply_txt(resp.body.to_slice, 0x4242_u16)
      received += txt
      fetch_from = txt.empty? ? 0 : 1 if i == queries.size - 1
    end
    k = fetch_from
    while true
      resp = doh.post("/dns-query", doh_post_headers("ex-http"),
        doh_query("dh01", "f#{k}", "", "http.example", 0x4242_u16))
      resp.status_code.should eq 200
      txt = doh_reply_txt(resp.body.to_slice, 0x4242_u16)
      received += txt
      break if txt.size < Halite::DNS_CHUNK_MAX
      k += 1
    end
    fetch_from.should be > 0 # the response outgrew one chunk: fetched
    info = Halite::Wire.parse_checkin_reply(doh_b32_decode(received))
    info.sleep.should eq 45
    info.jitter.should eq 10
    info.tasks.size.should eq 1
    parse_task_record(info.tasks.first).id.should eq task.id

    # ---- GET: the same exchange shape via the ?dns= base64url parameter
    # (standards-client form). A second agent keeps the session separate.
    agent2 = Halite.provision_agent("doh-get", listener_id)
    body2 = implant_checkin_body(agent_id: agent2.id, key: agent2.key)
    stream2 = doh_b32_encode(body2)
    stream2.size.should be < Halite::DNS_CHUNK_MAX # single-query exchange
    msg = doh_query("dg02", "0", stream2, "http.example", 0x5151_u16)
    resp = doh.get("/dns-query?dns=#{Base64.urlsafe_encode(msg, padding: false)}")
    resp.status_code.should eq 200
    resp.headers["Content-Type"]?.should eq "application/dns-message"
    resp.headers["Cache-Control"]?.should eq "no-store"
    info2 = Halite::Wire.parse_checkin_reply(doh_b32_decode(doh_reply_txt(resp.body.to_slice, 0x5151_u16)))
    info2.sleep.should eq 30 # agent2 kept the provision defaults
    info2.tasks.should be_empty

    client.delete("/api/v1/listeners/#{listener_id}", headers).status_code.should eq 200
  end

  it "rejects malformed, oversized and misrouted requests" do
    client = doh_api_client
    headers = doh_auth_headers
    port = Halite::TEST_DOH_PORT

    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-doh-err","host":"127.0.0.1","port":#{port},"kind":"doh","domain":"err.example"}))
    response.status_code.should eq 201
    listener_id = JSON.parse(response.body)["listener"]["id"].as_s
    doh = HTTP::Client.new("127.0.0.1", port: port, tls: false)

    # GET without the dns parameter, and with garbage base64url.
    resp = doh.get("/dns-query")
    resp.status_code.should eq 400
    resp = doh.get("/dns-query?dns=%21%21%21") # "!!!" is not base64url
    resp.status_code.should eq 400

    # A well-formed message for a FOREIGN zone: not this listener's
    # query, on either method.
    foreign = doh_query("fg01", "0", "aaaa", "other.example", 0x4242_u16)
    resp = doh.post("/dns-query", doh_post_headers("ex-err"), foreign)
    resp.status_code.should eq 400
    resp = doh.get("/dns-query?dns=#{Base64.urlsafe_encode(foreign, padding: false)}")
    resp.status_code.should eq 400

    # Wrong path (the listener advertises /dns-query) and wrong method.
    resp = doh.get("/other")
    resp.status_code.should eq 404
    resp = doh.put("/dns-query")
    resp.status_code.should eq 405

    # POST without the dns-message media type, and with an empty body.
    resp = doh.post("/dns-query", HTTP::Headers{"Content-Type" => "application/octet-stream", "X-Halite-Exchange" => "ex-err"}, foreign)
    resp.status_code.should eq 415
    resp = doh.post("/dns-query", doh_post_headers("ex-err"), Bytes.empty)
    resp.status_code.should eq 400

    # Oversized: a declared body past the 65,535-byte message cap is cut
    # off mid-read (413), and a GET parameter that decodes past the cap
    # is rejected after decoding (400).
    resp = doh.post("/dns-query", doh_post_headers("ex-err"), Bytes.new(65_536))
    resp.status_code.should eq 413
    resp = doh.get("/dns-query?dns=#{Base64.urlsafe_encode(Bytes.new(65_538), padding: false)}")
    resp.status_code.should eq 400

    # The kill switch: a disabled listener answers 503 (the socket stays
    # bound; the handler re-reads the row per request), then recovers.
    Halite.store.update_listener(listener_id, enabled: false)
    good = doh_query("de01", "0", "", "err.example", 0x4242_u16)
    resp = doh.post("/dns-query", doh_post_headers("ex-err"), good)
    resp.status_code.should eq 503
    Halite.store.update_listener(listener_id, enabled: true)
    resp = doh.post("/dns-query", doh_post_headers("ex-err"), good)
    resp.status_code.should eq 200

    client.delete("/api/v1/listeners/#{listener_id}", headers).status_code.should eq 200
  end

  it "validates doh listener fields like the other kinds" do
    client = doh_api_client
    headers = doh_auth_headers

    # doh requires a domain (the DNS zone), like dns.
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-doh-nodom","host":"127.0.0.1","port":39364,"kind":"doh"}))
    response.status_code.should eq 400
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-doh-baddom","host":"127.0.0.1","port":39364,"kind":"doh","domain":"bad domain!"}))
    response.status_code.should eq 400

    # doh_url must be an http(s) URL with a host, no query/fragment.
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-doh-url1","host":"127.0.0.1","port":39364,"kind":"doh","domain":"u.example","doh_url":"ftp://u.example"}))
    response.status_code.should eq 400
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-doh-url2","host":"127.0.0.1","port":39364,"kind":"doh","domain":"u.example","doh_url":"not a url"}))
    response.status_code.should eq 400
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-doh-url3","host":"127.0.0.1","port":39364,"kind":"doh","domain":"u.example","doh_url":"http://u.example/dns-query?x=1"}))
    response.status_code.should eq 400

    # The cert/key pair is all-or-nothing, and https requires both.
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-doh-tls1","host":"127.0.0.1","port":39364,"kind":"doh","domain":"t.example","tls_cert":"/etc/cert.pem"}))
    response.status_code.should eq 400
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-doh-tls2","host":"127.0.0.1","port":39364,"kind":"doh","domain":"t.example","doh_url":"https://t.example/dns-query"}))
    response.status_code.should eq 400

    # The doh fields belong to doh listeners only.
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-doh-httpkind","host":"127.0.0.1","port":39364,"kind":"http","doh_url":"http://x.example/dns-query"}))
    response.status_code.should eq 400

    # A valid custom-path listener: the URL is stored verbatim (path
    # included) and ONLY that path serves exchanges.
    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-doh-path","host":"127.0.0.1","port":39365,"kind":"doh","domain":"path.example","doh_url":"http://c2.example/custom"}))
    response.status_code.should eq 201
    listener = JSON.parse(response.body)["listener"]
    listener_id = listener["id"].as_s
    listener["doh_url"].as_s.should eq "http://c2.example/custom"
    doh = HTTP::Client.new("127.0.0.1", port: 39_365, tls: false)
    msg = doh_query("dp01", "0", "", "path.example", 0x4242_u16)
    resp = doh.get("/custom?dns=#{Base64.urlsafe_encode(msg, padding: false)}")
    resp.status_code.should eq 200 # empty-data marker: a valid (if empty) exchange
    resp = doh.get("/dns-query?dns=#{Base64.urlsafe_encode(msg, padding: false)}")
    resp.status_code.should eq 404 # not the advertised path

    # Immutable: doh_url cannot change after creation (like every other
    # field except enabled).
    response = client.patch("/api/v1/listeners/#{listener_id}", headers,
      %({"doh_url":"http://other.example/dns-query"}))
    response.status_code.should eq 400

    client.delete("/api/v1/listeners/#{listener_id}", headers).status_code.should eq 200
  end

  it "binds TLS for an https doh_url" do
    dir = File.tempname("halite_doh_tls")
    cert = File.join(dir, "cert.pem")
    key = File.join(dir, "key.pem")
    begin
      Dir.mkdir(dir)
      next unless Process.find_executable("openssl")

      gen = Process.run("openssl",
        ["req", "-x509", "-newkey", "rsa:2048", "-keyout", key, "-out", cert,
         "-days", "1", "-nodes", "-subj", "/CN=127.0.0.1"],
        output: Process::Redirect::Close, error: Process::Redirect::Close)
      gen.success?.should be_true

      client = doh_api_client
      headers = doh_auth_headers
      port = Halite::TEST_DOH_PORT2
      response = client.post("/api/v1/listeners", headers,
        %({"name":"spec-doh-tls","host":"127.0.0.1","port":#{port},"kind":"doh","domain":"tls.example","doh_url":"https://127.0.0.1:#{port}/dns-query","tls_cert":"#{cert}","tls_key":"#{key}"}))
      response.status_code.should eq 201
      listener = JSON.parse(response.body)["listener"]
      listener_id = listener["id"].as_s
      listener["listening"].as_bool.should be_true # bind_tls succeeded
      listener["bind_error"].raw.should be_nil

      # The HTTPS exchange: same mapping, direct TLS on the socket.
      ctx = OpenSSL::SSL::Context::Client.new
      ctx.verify_mode = OpenSSL::SSL::VerifyMode::NONE
      doh = HTTP::Client.new("127.0.0.1", port: port, tls: ctx)
      agent = Halite.provision_agent("doh-tls", listener_id)
      body = implant_checkin_body(agent_id: agent.id, key: agent.key)
      msg = doh_chunk_queries("dt01", body, "tls.example", 0x4242_u16).last
      resp = doh.post("/dns-query", doh_post_headers("ex-tls"), msg)
      resp.status_code.should eq 200
      resp.headers["Content-Type"]?.should eq "application/dns-message"
      info = Halite::Wire.parse_checkin_reply(doh_b32_decode(doh_reply_txt(resp.body.to_slice, 0x4242_u16)))
      info.sleep.should eq 30

      client.delete("/api/v1/listeners/#{listener_id}", headers).status_code.should eq 200
    ensure
      File.delete(cert) if File.exists?(cert)
      File.delete(key) if File.exists?(key)
      Dir.delete(dir) if Dir.exists?(dir)
    end
  end

  it "snapshots doh_url and dns_domain onto payload builds" do
    client = doh_api_client
    headers = doh_auth_headers
    port = Halite::TEST_DOH_PORT2

    response = client.post("/api/v1/listeners", headers,
      %({"name":"spec-doh-snap","host":"127.0.0.1","port":#{port},"kind":"doh","domain":"snap.example"}))
    response.status_code.should eq 201
    listener = JSON.parse(response.body)["listener"]
    listener_id = listener["id"].as_s

    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers, %({"artifact":"exe","arch":"x64"}))
    response.status_code.should eq 202
    payload = JSON.parse(response.body)["payload"]
    payload["transport"].as_s.should eq "doh"
    payload["dns_domain"].as_s.should eq "snap.example"
    payload["doh_url"].as_s.should eq "http://127.0.0.1:#{port}/dns-query"
    # The TLS cert/key paths are server-side only: never on the payload.
    payload["tls_cert"]?.should be_nil

    # The builder bakes the transport, the advertised URL and the zone
    # domain into the build defines (pinned directly — the stub tree's
    # Makefile ignores defines).
    record = Halite.store.payload(payload["id"].as_i64).not_nil!
    defines = Halite.builder.defines_for(record)
    defines.should contain %(-DHALITE_TRANSPORT='"doh"')
    defines.should contain %(-DHALITE_DOH_URL='"http://127.0.0.1:#{port}/dns-query"')
    defines.should contain %(-DHALITE_DNS_DOMAIN='"snap.example"')

    client.delete("/api/v1/listeners/#{listener_id}", headers).status_code.should eq 200
  end
end