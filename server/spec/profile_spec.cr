require "./spec_helper"
require "./wire_frames"
require "mcp"

# Malleable-profile specs (docs/protocol.md "Malleable profiles"). Four
# surfaces, one file:
#
#   1. The native KAT rig (implant/tools/profiletest.c) compiled and run
#      against implant/src/{profile,wire,wirecrypt,sleep_cipher}.c - the
#      ciphertest precedent. It pins the C side (keystream golden
#      vectors, codec round-trips/strictness, tag dispatch, the
#      built-in default fallback) and PRINTS parity lines the Crystal
#      side re-checks below.
#   2. Golden-vector parity: the shared vectors
#      (implant/tools/profile_vectors.h) asserted against BOTH the
#      rig's internals and the Crystal ProfileCrypt/ProfileEncoding.
#   3. The codec smoke suite: default profile == today's wire,
#      whole-frame shaping (wrappers + crypt + response placement),
#      mapped split/encrypt/reassemble, and the normalizer's accepted
#      shorthand forms.
#   4. The operator surfaces: REST create/snapshot/immutability, a live
#      profile-shaped listener (mapped slots + crypt end to end,
#      including the disable kill switch), and the MCP mirror.

IMPLANT_DIR     = File.expand_path(File.join(__DIR__, "..", "..", "implant"))
PROFILE_SRC     = File.join(IMPLANT_DIR, "src", "profile.c")
WIRE_SRC        = File.join(IMPLANT_DIR, "src", "wire.c")
WIRECRYPT_SRC   = File.join(IMPLANT_DIR, "src", "wirecrypt.c")
PROFILE_SLEEP_CIPHER_SRC = File.join(IMPLANT_DIR, "src", "sleep_cipher.c")
PROFILETEST_SRC = File.join(IMPLANT_DIR, "tools", "profiletest.c")
PROFILE_VECTORS = File.join(IMPLANT_DIR, "tools", "profile_vectors.h")
PROFILE_H       = File.join(IMPLANT_DIR, "src", "profile.h")

# The rig's stdout, compiled + run once per process (memoized).
module ProfileSpecRig
  @@output : String? = nil

  def self.output : String
    @@output ||= begin
      cc = Process.find_executable("cc")
      raise "no host cc for the native profile KAT rig" unless cc

      bin = File.join(ENV["TMPDIR"]? || "/tmp",
                      "halite_profiletest-#{Random::Secure.hex(8)}")
      begin
        compile_err = IO::Memory.new
        compile_status = Process.run(cc, [
          "-std=c11", "-O1", "-Wall", "-Wextra",
          "-I" + File.dirname(PROFILE_SRC),
          PROFILETEST_SRC, PROFILE_SRC, WIRE_SRC, WIRECRYPT_SRC,
          PROFILE_SLEEP_CIPHER_SRC, "-o", bin,
        ], output: IO::Memory.new, error: compile_err)
        raise "profile KAT rig failed to compile:\n#{compile_err}" unless compile_status.success?

        run_out = IO::Memory.new
        run_err = IO::Memory.new
        run_status = Process.run(bin, output: run_out, error: run_err)
        out = run_out.to_s
        raise "profile KAT rig failed (exit #{run_status.exit_code}):\n#{out}#{run_err}" unless run_status.success?
        out
      ensure
        File.delete?(bin)
      end
    end
  end
end

# Parses the shared golden vectors out of profile_vectors.h (the
# wire_spec.cr precedent for reading #defines out of implant headers).
def pv_vectors : Hash(String, String)
  vectors = {} of String => String
  File.read(PROFILE_VECTORS).each_line do |line|
    if match = line.match(/^#define\s+(PV_\w+)\s+"([0-9a-fA-F]+)"/)
      vectors[match[1]] = match[2]
    end
  end
  vectors
end

# Every HALITE_PROFILE_* #define in *src* as name -> raw right-hand side.
def halite_profile_defines(src : String) : Hash(String, String)
  defines = {} of String => String
  src.each_line do |line|
    if match = line.match(/^#define\s+(HALITE_PROFILE_\w+)\s+(.*)$/)
      defines[match[1]] = match[2].rstrip
    end
  end
  defines
end

# Mirrors implant profile.c's profile_percent_encode byte-for-byte (the
# rig's PCT parity line pins the two together): the RFC 3986 unreserved
# set passes through, everything else becomes %XX with uppercase hex.
def profile_spec_percent_encode(text : String) : String
  io = IO::Memory.new
  text.each_byte do |b|
    c = b.chr
    if ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') ||
       ('0' <= c && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~'
      io.write_byte b
    else
      io << '%' << sprintf("%02X", b)
    end
  end
  io.to_s
end

# One shaped check-in POST: fresh headers per call (the one-shot client
# mutates the object it is given - api_spec's Connection: close gotcha),
# the body as an IO (placed slot bytes are not a String).
def shaped_post(url : String, headers : HTTP::Headers, body : Bytes)
  HTTP::Client.post(url, headers.dup, IO::Memory.new(body))
end

# The profile used by the live-wire example: every component mapped to
# its own spot (body / header / two params), global rc4 crypt with a
# pinned key, base64url response encoding. identity + relays share the
# body slot, so they must agree on (encoding, crypt) - they do.
LIVE_PROFILE_JSON = %q({
  "http": {"uri": "/api/v1/imp/checkin", "response": {"encoding": "base64url"}},
  "crypt": {"enabled": true, "mode": "rc4", "key": "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"},
  "mapping": {"checkin": {
    "identity": ["body", "base64url", true],
    "os_info": ["header:X-Stat", "hex", true],
    "results": ["parameter:r", "base32"],
    "uploads": ["parameter:u", "raw"],
    "relays": {"slot": "body", "encoding": "base64url", "crypt": true}
  }}
})

describe "malleable profile codec parity" do
  it "compiles and passes the native KAT rig" do
    out = ProfileSpecRig.output
    out.should contain "ALL PROFILE TESTS PASSED"
    out.should_not contain "FAIL:"
  end

  it "pins the Crystal crypt against the shared golden vectors" do
    vectors = pv_vectors
    vectors.keys.should contain "PV_AES_KS0"
    vectors.keys.should contain "PV_XOR_KS0"
    vectors.keys.should contain "PV_RC4_KS0"
    vectors["PV_KEY_HEX"].should eq "a5" * 32
    vectors["PV_NONCE_HEX"].should eq "0102030405060708"

    key = Bytes.new(32, 0xA5_u8)
    nonce = Bytes.new(8) { |i| (i + 1).to_u8 }

    # xor/rc4: 16-byte blocks, two of them.
    ks = Halite::ProfileCrypt.crypt_bytes("xor", key, nonce, Bytes.new(32, 0_u8))
    ks[0, 16].hexstring.should eq vectors["PV_XOR_KS0"]
    ks[16, 16].hexstring.should eq vectors["PV_XOR_KS1"]
    ks = Halite::ProfileCrypt.crypt_bytes("rc4", key, nonce, Bytes.new(32, 0_u8))
    ks[0, 16].hexstring.should eq vectors["PV_RC4_KS0"]
    ks[16, 16].hexstring.should eq vectors["PV_RC4_KS1"]

    # AES-256-CTR: 16-byte blocks.
    ks = Halite::ProfileCrypt.crypt_bytes("aes", key, nonce, Bytes.new(32, 0_u8))
    ks[0, 16].hexstring.should eq vectors["PV_AES_KS0"]
    ks[16, 16].hexstring.should eq vectors["PV_AES_KS1"]

    # ChaCha20 / Salsa20: 64-byte blocks (counter resets per value, so
    # block 1 is the second half of a 128-byte zero buffer).
    ks = Halite::ProfileCrypt.crypt_bytes("chacha20", key, nonce, Bytes.new(128, 0_u8))
    ks[0, 64].hexstring.should eq vectors["PV_CHACHA20_KS0"]
    ks[64, 64].hexstring.should eq vectors["PV_CHACHA20_KS1"]
    ks = Halite::ProfileCrypt.crypt_bytes("salsa20", key, nonce, Bytes.new(128, 0_u8))
    ks[0, 64].hexstring.should eq vectors["PV_SALSA20_KS0"]
    ks[64, 64].hexstring.should eq vectors["PV_SALSA20_KS1"]
  end

  it "pins the Crystal encoders and percent-encoder against the rig" do
    data = Bytes.new(37) { |i| (i * 7 + 3).to_u8 }
    data_hex = data.hexstring
    ProfileSpecRig.output.each_line do |line|
      line = line.strip
      if line.starts_with?("ENC ")
        _, name, rig_data_hex, rig_text_hex = line.split(' ')
        rig_data_hex.should eq data_hex
        encoded = Halite::ProfileEncoding.encode(name, data)
        encoded.to_slice.should eq rig_text_hex.hexbytes
        Halite::ProfileEncoding.decode(name, encoded).should eq data
      elsif line.starts_with?("PCT ")
        _, in_hex, want = line.split(' ')
        profile_spec_percent_encode(String.new(in_hex.hexbytes)).should eq want
      end
    end
  end

  it "pins the DNS canonical stream against the rig" do
    mapped = Halite::Profile.parse(JSON.parse(%q({
      "dns": {"encoding": "base32"},
      "mapping": {"checkin": {
        "identity": "data", "os_info": "data", "results": "data",
        "uploads": "data", "relays": "data"
      }}
    })), "dns")
    mapped.mapped?.should be_true

    seen = 0
    ProfileSpecRig.output.each_line do |line|
      line = line.strip
      next unless line.starts_with?("STREAM ")
      _, frame_hex, stream_hex = line.split(' ')
      frame = frame_hex.hexbytes
      seen += 1
      # The rig's canonical regrouping (records grouped by component,
      # arrival order within each, unknown tags dropped, no frame header)
      # and Crystal's must agree byte-for-byte.
      canonical = mapped.dns_checkin_stream(frame)
      canonical.hexstring.should eq stream_hex
      # The rebuild re-wraps the header-less stream in a fresh check-in
      # frame; the regrouped records are byte-identical to the stream
      # (full semantic parsing is pinned by the http mapped spec and the
      # dns mapping live exchange).
      kind, body = Halite::Wire.parse_frame(mapped.dns_rebuild_frame(canonical))
      kind.should eq Halite::Wire::KIND_CHECKIN
      body.should eq canonical
      # Unmapped profiles pass both directions through verbatim.
      Halite::Profile.default.dns_checkin_stream(frame).should eq frame
      Halite::Profile.default.dns_rebuild_frame(frame).should eq frame
    end
    seen.should eq 1
  end

  it "keeps the built-in default header in step with Profile.default.to_c_header" do
    generated = halite_profile_defines(Halite::Profile.default.to_c_header)
    fallback_src = File.read(PROFILE_H)
    # The built-in fallback block (what a plain `make` compiles against).
    block = fallback_src[/#ifndef HALITE_PROFILE_PRESENT\n(.*?)#endif/m].not_nil!
    halite_profile_defines(block).should eq generated
  end

  it "round-trips every crypt mode and keeps the encoding alphabets" do
    key = Bytes.new(32, 0xA5_u8)
    plain = "attack at dawn".to_slice
    Halite::ProfileCrypt::MODES.each do |mode|
      blob = Halite::ProfileCrypt.encrypt(mode, key, plain)
      blob.bytesize.should eq plain.bytesize + 8
      Halite::ProfileCrypt.decrypt(mode, key, blob).should eq plain
    end
    data = Bytes.new(37) { |i| (i * 7 + 3).to_u8 }
    Halite::ProfileEncoding::ENCODINGS.each do |enc|
      Halite::ProfileEncoding.decode(enc, Halite::ProfileEncoding.encode(enc, data)).should eq data
    end
    Halite::ProfileEncoding.encode("base32", data).should match(/\A[a-z2-7]+\z/)
    Halite::ProfileEncoding.encode("base64url", data).should_not contain '='
    Halite::ProfileEncoding.encode("hex", data).should match(/\A[0-9a-f]+\z/)
  end
end

describe "malleable profile codec" do
  it "reproduces today's wire with the default profile" do
    default = Halite::Profile.parse(JSON.parse("null"), "http")
    default.mapped?.should be_false
    default.match_verb?("POST").should be_true
    default.match_uri?("/api/v1/implant/checkin").should be_true

    frame = implant_checkin_body(agent_id: "abc", payload_id: 42_i64)
    placed = default.place_checkin_frame(frame)
    placed[:body].should eq frame
    placed[:headers].should be_empty
    placed[:query].should be_empty
    default.extract_checkin_frame(placed[:body]).should eq frame
  end

  it "wraps, encrypts and encodes whole frames (no mapping)" do
    shaped = Halite::Profile.parse(JSON.parse(%q({
      "http": {"verb": "GET", "uri": "/news.php", "prepend": "x=", "append": ";y", "response": {"encoding": "base64url"}},
      "crypt": {"enabled": true, "mode": "salsa20"}
    })), "http")
    shaped.crypt.try(&.key).try(&.size).should eq 64 # minted
    shaped.match_verb?("GET").should be_true
    shaped.match_verb?("POST").should be_false
    shaped.match_uri?("/news.php").should be_true

    frame = implant_checkin_body(agent_id: "abc", payload_id: 42_i64)
    placed = shaped.place_checkin_frame(frame)
    body = placed[:body]
    String.new(body[0, 2]).should eq "x="
    String.new(body[body.bytesize - 2, 2]).should eq ";y"
    shaped.extract_checkin_frame(body).should eq frame

    # Tampered body: the HLT magic check fails -> nil (legacy fallback).
    bad = body.dup
    bad[10] ^= 0xFF_u8
    shaped.extract_checkin_frame(bad).should be_nil

    # Response placement: frame -> crypt -> encoding -> wrapped body.
    resp_frame = Halite::Wire.error_frame("no tasks")
    placed_resp = shaped.place_response(resp_frame)
    String.new(placed_resp.body[0, 2]).should eq "x="
    String.new(placed_resp.body[placed_resp.body.bytesize - 2, 2]).should eq ";y"
    inner = String.new(placed_resp.body[2, placed_resp.body.bytesize - 4])
    decoded = Halite::ProfileEncoding.decode("base64url", inner).not_nil!
    Halite::ProfileCrypt.decrypt("salsa20", shaped.crypt_key, decoded).should eq resp_frame
  end

  it "splits, encrypts and reassembles a fully mapped check-in" do
    mapped = Halite::Profile.parse(JSON.parse(%q({
      "http": {"uri": "/img.php", "uris": ["/a.php", "/b.php"], "headers": [{"name": "X-Real-Ip", "value": "1.2.3.4"}]},
      "crypt": {"enabled": true, "mode": "rc4"},
      "mapping": {"checkin": {
        "identity": ["body", "base64url", true],
        "os_info": "header:X-Stat|hex|true",
        "results": ["parameter:r", "base32"],
        "uploads": "parameter:u",
        "relays": {"slot": "body", "encoding": "base64url", "crypt": true}
      }}
    })), "http")
    mapped.mapped?.should be_true
    mapped.all_uris.should eq ["/img.php", "/a.php", "/b.php"]
    mapped.match_uri?("/b.php").should be_true

    child = implant_checkin_body(agent_id: "child")
    full_frame = implant_checkin_body(
      agent_id: "agent-1", key: "key-1", payload_id: 7_i64,
      os_info: JSON::Any.new({"hostname" => JSON::Any.new("pc")}),
      results: [JSON::Any.new({"task_id" => JSON::Any.new(1_i64), "status" => JSON::Any.new("done")})],
      upload: {2_i64, 0_i64, 5_i64, "hello".to_slice},
      relays: [{3_i64, child}],
    )

    placed = mapped.place_checkin_frame(full_frame)
    placed[:body].bytesize.should be > 0
    placed[:headers]["X-Stat"]?.try &.matches?(/\A[0-9a-f]+\z/).should be_true
    placed[:query]["r"]?.should_not be_nil
    placed[:query]["u"]?.should_not be_nil

    # The handler hands the codec a lowercased header hash (Kemal's
    # header contract); the codec lowercases slot lookups itself.
    recovered = mapped.extract_checkin_frame(placed[:body],
      placed[:headers].transform_keys(&.downcase), placed[:query])
    recovered.should_not be_nil
    if recovered
      kind, stream = Halite::Wire.parse_frame(recovered)
      kind.should eq Halite::Wire::KIND_CHECKIN
      info = Halite::Wire.parse_checkin(stream)
      info.agent_id.should eq "agent-1"
      info.key.should eq "key-1"
      info.payload_id.should eq 7_u64
      info.os_info.try(&.["hostname"]?).try(&.as_s?).should eq "pc"
      info.results.size.should eq 1
      info.upload.try(&.task_id).should eq 2_i64
      relays = Halite::Wire.parse_relays(stream)
      relays.size.should eq 1
      relays[0].frame.should eq child
    end

    # Everything empty -> nil (the legacy fallback path).
    mapped.extract_checkin_frame(Bytes.empty, {} of String => String,
      {} of String => String).should be_nil
  end

  it "accepts every shorthand form and rejects the invalid ones" do
    key_json = %q("a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5")
    # Decimal CI tag keys normalize to component names.
    p1 = Halite::Profile.parse(JSON.parse(%q({
      "crypt": {"enabled": true, "mode": "rc4", "key": ) + key_json + %q(},
      "mapping": {"checkin": {"1": "body|hex|rc4", "4": "body|hex|rc4", "32": "body|hex|rc4", "16": "body|hex|rc4", "64": "body|hex|rc4"}}
    })), "http")
    p1.mapping.not_nil!.checkin.keys.sort.should eq Halite::Profile::CHECKIN_COMPONENTS.sort

    # Object / array / pipe-string shorthands are one canonical form.
    p2 = Halite::Profile.parse(JSON.parse(%q({
      "crypt": {"enabled": true, "mode": "rc4", "key": ) + key_json + %q(},
      "mapping": {"checkin": {
        "identity": "body|hex|rc4",
        "os_info": ["body", "hex", "rc4"],
        "results": {"slot": "body", "encoding": "hex", "crypt": "rc4"},
        "uploads": "body|hex|rc4",
        "relays": "body|hex|rc4"
      }}
    })), "http")
    p1.to_json.should eq p2.to_json

    # A slot crypt without an enabled crypt section is rejected.
    expect_raises(ArgumentError) do
      Halite::Profile.parse(JSON.parse(%q({
        "mapping": {"checkin": {"identity": "body|hex|rc4", "os_info": "body", "results": "body", "uploads": "body", "relays": "body"}}
      })), "http")
    end

    # An unknown slot crypt MODE name is rejected at creation (codegen
    # and the decode path index the fixed mode table, so a typo like
    # "rc5" would otherwise break every payload build and every shaped
    # check-in for the listener — a persistent outage, not a 400).
    expect_raises(ArgumentError, /crypt mode must be one of/) do
      Halite::Profile.parse(JSON.parse(%q({
        "crypt": {"enabled": true, "mode": "rc4", "key": ) + key_json + %q(},
        "mapping": {"checkin": {"identity": "body|hex|rc5", "os_info": "body", "results": "body", "uploads": "body", "relays": "body"}}
      })), "http")
    end

    # A non-string crypt key is a 400 (ArgumentError), not a
    # TypeCastError 500.
    expect_raises(ArgumentError) do
      Halite::Profile.parse(JSON.parse(%q({"crypt": {"enabled": true, "key": 5}})), "http")
    end

    # Header slot names canonicalize to lowercase: HTTP header names are
    # case-insensitive, and "header:X" / "header:x" must be ONE slot
    # identity (two raw variants would decode the same request header
    # twice and duplicate component bytes on reassembly).
    pc = Halite::Profile.parse(JSON.parse(%q({
      "mapping": {"checkin": {
        "identity": "header:X-Halite", "os_info": "header:x-halite",
        "results": "body", "uploads": "body", "relays": "body"
      }}
    })), "http")
    pc.mapping.not_nil!.checkin.each_value do |slot|
      next unless slot.slot.starts_with?("header:")
      slot.slot.should eq "header:x-halite"
    end

    # Partial mappings are rejected (all five components or nothing).
    expect_raises(ArgumentError) do
      Halite::Profile.parse(JSON.parse(%q({"mapping": {"checkin": {"identity": "body"}}})), "http")
    end

    # The check-in mapping is HTTP-only in P1.
    expect_raises(ArgumentError) do
      Halite::Profile.parse(JSON.parse(%q({
        "mapping": {"checkin": {"identity": "body", "os_info": "body", "results": "body", "uploads": "body", "relays": "body"}}
      })), "dns")
    end

    # Malformed values -> ArgumentError (the API turns that into a 400).
    [
      %q({"http": {"verb": "PO ST"}}),
      %q({"http": {"uri": "api/x"}}),
      %q({"http": {"prepend": "bad\u0001byte"}}),
      %q({"crypt": {"enabled": true, "key": "zz"}}),
      %q({"dns": {"label_max": 99}}),
      %q({"version": 2}),
    ].each do |bad|
      begin
        Halite::Profile.parse(JSON.parse(bad), "http")
        fail "expected ArgumentError for #{bad}"
      rescue ArgumentError
      end
    end
  end

  it "emits the generated C header for a mapped profile" do
    mapped = Halite::Profile.parse(JSON.parse(%q({
      "crypt": {"enabled": true, "mode": "rc4", "key": "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"},
      "mapping": {"checkin": {
        "identity": "body", "os_info": "body", "results": "body", "uploads": "body", "relays": "body"
      }}
    })), "http")
    hdr = mapped.to_c_header
    hdr.should contain "#define HALITE_PROFILE_MAPPING_PRESENT 1"
    hdr.should contain "#define HALITE_PROFILE_CRYPT_MODE 1" # rc4
    defines = halite_profile_defines(hdr)
    defines["HALITE_PROFILE_SLOT_COUNT"].should eq "1"
    defines["HALITE_PROFILE_COMPONENT_SLOT"].should eq "{0, 0, 0, 0, 0}"
    Halite::Profile.default.to_c_header.should contain "#define HALITE_PROFILE_MAPPING_PRESENT 0"
  end

  it "validates and carries the P3 knobs" do
    http_profile = Halite::Profile.parse(JSON.parse(%q({
      "checkin_delay": 300,
      "http": {"headers": [{"name": "X-A", "value": "1", "probability": 40},
                           {"name": "X-B", "value": "2"}],
               "data_jitter": 64, "status": 202}
    })), "http")
    http_profile.checkin_delay.should eq 300
    http_profile.http_shape.headers[0].probability.should eq 40
    http_profile.http_shape.headers[1].probability.should be_nil
    http_profile.http_shape.data_jitter.should eq 64
    http_profile.http_shape.status.should eq 202

    dns_profile = Halite::Profile.parse(JSON.parse(%q({
      "dns": {"qtypes": ["A", "MX"]}
    })), "dns")
    # The primary qtype leads the allowed set, then the fallback list.
    dns_profile.dns_shape.allowed_qtypes.should eq ["TXT", "A", "MX"]

    rejects = {
      %q({"checkin_delay": -1})                                       => "checkin_delay",
      %q({"checkin_delay": 86401})                                     => "checkin_delay",
      %q({"http": {"headers": [{"name": "X", "value": "v", "probability": 101}]}}) => "probability",
      %q({"http": {"headers": [{"name": "X", "value": "v", "probability": -1}]}}) => "probability",
      %q({"http": {"data_jitter": 65536}})                             => "data_jitter",
      %q({"http": {"status": 99}})                                     => "status",
      %q({"http": {"status": 600}})                                    => "status",
      %q({"dns": {"qtypes": ["BOGUS"]}})                               => "qtypes",
      %q({"http": {"uris": ["/gate/%{bogus}"]}})                       => "charset",
    }
    rejects.each do |json, fragment|
      expect_raises(ArgumentError, /#{fragment}/) do
        Halite::Profile.parse(JSON.parse(json), "http")
      end
    end
    # Boundary values pass.
    Halite::Profile.parse(JSON.parse(%q({"checkin_delay": 0})), "http").checkin_delay.should eq 0
    Halite::Profile.parse(JSON.parse(%q({"checkin_delay": 86400})), "http").checkin_delay.should eq 86400
    Halite::Profile.parse(JSON.parse(%q({"http": {"status": 100}})), "http").http_shape.status.should eq 100
    Halite::Profile.parse(JSON.parse(%q({"http": {"status": 599}})), "http").http_shape.status.should eq 599
  end

  it "matches %{agent_id} URI templates" do
    profile = Halite::Profile.parse(JSON.parse(%q({
      "http": {"uri": "/api/v1/implant/checkin",
               "uris": ["/gate/%{agent_id}", "/static/%{agent_id}/update"]}
    })), "http")
    profile.all_uris.should eq ["/api/v1/implant/checkin", "/gate/%{agent_id}",
                                "/static/%{agent_id}/update"]
    # Plain patterns stay exact matches.
    profile.match_uri?("/api/v1/implant/checkin").should be_true
    profile.match_uri?("/api/v1/implant/checkin/").should be_false
    # Templates match id-shaped runs; the first, unregistered check-in
    # carries an EMPTY id, so the zero-or-more quantifier matters.
    profile.match_uri?("/gate/agent-1").should be_true
    profile.match_uri?("/gate/").should be_true
    profile.match_uri?("/static/agent-42/update").should be_true
    profile.match_uri?("/gate/agent-1/extra").should be_false
    profile.match_uri?("/gate").should be_false
    profile.match_uri?("/other").should be_false
  end

  it "validates DNS mapping slots (label-allocation mapping)" do
    # All five components on the ONE label stream: raw encoding (the dns
    # envelope codec owns the stream) and no per-slot crypt (the
    # profile-level crypt owns the whole unit).
    ok = Halite::Profile.parse(JSON.parse(%q({
      "dns": {"encoding": "base32"},
      "mapping": {"checkin": {
        "identity": "data", "os_info": "data", "results": "data",
        "uploads": "data", "relays": "data"
      }}
    })), "dns")
    ok.mapped?.should be_true
    defines = halite_profile_defines(ok.to_c_header)
    defines["HALITE_PROFILE_SLOT_COUNT"].should eq "1"
    defines["HALITE_PROFILE_SLOTS"].should eq %q({{3, "", 0, 0}})

    rejects = {
      # Only the one stream slot exists on a DNS listener.
      %q({"mapping": {"checkin": {"identity": "body", "os_info": "data", "results": "data", "uploads": "data", "relays": "data"}}}) => "must be 'data'",
      # The envelope codec owns the stream: per-slot encoding would be
      # ambiguous (double transform).
      %q({"mapping": {"checkin": {"identity": "data|hex", "os_info": "data", "results": "data", "uploads": "data", "relays": "data"}}}) => "raw encoding",
      %q({"mapping": {"checkin": {"identity": ["data", "raw", true], "os_info": "data", "results": "data", "uploads": "data", "relays": "data"}}}) => "profile-level crypt",
    }
    rejects.each do |json, fragment|
      expect_raises(ArgumentError, /#{fragment}/) do
        Halite::Profile.parse(JSON.parse(json), "dns")
      end
    end
    # Mapping needs an http, dns OR doh listener (tcp still rejects it).
    expect_raises(ArgumentError, /http, dns or doh/) do
      Halite::Profile.parse(JSON.parse(%q({"mapping": {"checkin": {"identity": "data", "os_info": "data", "results": "data", "uploads": "data", "relays": "data"}}})), "tcp")
    end
  end

  it "emits the P3 knobs into the generated C header" do
    profile = Halite::Profile.parse(JSON.parse(%q({
      "checkin_delay": 120,
      "http": {"headers": [{"name": "X-A", "value": "1", "probability": 30},
                           {"name": "X-B", "value": "2"}],
               "data_jitter": 32},
      "dns": {"qtypes": ["A", "NULL"]}
    })), "http")
    defines = halite_profile_defines(profile.to_c_header)
    defines["HALITE_PROFILE_CHECKIN_DELAY"].should eq "120"
    defines["HALITE_PROFILE_HEADER_PROBABILITY"].should eq "{30, 100}"
    defines["HALITE_PROFILE_DATA_JITTER"].should eq "32"
    defines["HALITE_PROFILE_DNS_QTYPE_COUNT"].should eq "2"
    defines["HALITE_PROFILE_DNS_QTYPES"].should eq %q({"A", "NULL"})
    # An empty probability list keeps the initializer valid (COUNT 0).
    Halite::Profile.default.to_c_header.should contain "#define HALITE_PROFILE_HEADER_PROBABILITY {100}"
  end

  it "pads placed responses inside the unit when data_jitter is set" do
    frame = Halite::Wire.frame(Halite::Wire::KIND_RESPONSE, "hello".to_slice)
    # rand_pad keeps the strict codecs happy: group-aligned, in the
    # encoding's own alphabet (and a sub-group count rounds to nothing).
    20.times do
      pad = Halite::ProfileEncoding.rand_pad("base64url", 64)
      (pad.size <= 64).should be_true
      (pad.size % 4).should eq 0
      pad.should match /\A[A-Za-z0-9_-]*\z/
    end
    Halite::ProfileEncoding.rand_pad("base64url", 3).should be_empty
    Halite::ProfileEncoding.rand_pad("hex", 10).should match /\A[0-9a-f]{10}\z/
    Halite::ProfileEncoding.rand_pad("netbios", 10).should match /\A[0-9a-f]{10}\z/
    Halite::ProfileEncoding.rand_pad("netbiosu", 10).should match /\A[0-9A-F]{10}\z/
    Halite::ProfileEncoding.rand_pad("base32", 10).should match /\A[a-z2-7]{10}\z/
    Halite::ProfileEncoding.rand_pad("raw", 8).bytesize.should eq 8

    # The padding rides INSIDE the placed unit: the encoded frame stays a
    # prefix of the body, the pad is group-aligned and within the ceiling.
    profile = Halite::Profile.parse(
      JSON.parse(%q({"http": {"data_jitter": 64, "response": {"encoding": "base64url"}}})), "http")
    encoded = Halite::ProfileEncoding.encode("base64url", frame)
    10.times do
      placed = profile.place_response(frame)
      text = String.new(placed.body)
      text[0, encoded.size].should eq encoded
      pad = text.size - encoded.size
      (pad <= 64).should be_true
      (pad % 4).should eq 0
    end
    # Without data_jitter the placement is exactly the encoded frame.
    plain = Halite::Profile.default
    String.new(plain.place_response(frame).body).should eq Halite::ProfileEncoding.encode("raw", frame)
  end
end

describe "malleable profile operator surfaces" do
  it "creates, snapshots and freezes a listener profile over REST" do
    client = api_client
    headers = auth_headers
    port = Halite::TEST_PROFILE_PORT2

    body = JSON::Any.new({
      "name" => JSON::Any.new("spec-profile-lifecycle"),
      "host" => JSON::Any.new("127.0.0.1"),
      "port" => JSON::Any.new(port.to_i64),
      "sleep" => JSON::Any.new(30_i64),
      "jitter" => JSON::Any.new(10_i64),
      "kind" => JSON::Any.new("http"),
      "profile" => JSON::Any.new(LIVE_PROFILE_JSON),
    }).to_json
    response = client.post("/api/v1/listeners", headers, body)
    response.status_code.should eq 201
    listener = JSON.parse(response.body)["listener"]
    listener_id = listener["id"].as_s
    listener["listening"].as_bool.should be_true

    # The canonical profile rides the record: shorthand normalized,
    # crypt key minted/pinned, mapping present.
    profile = listener["profile"]
    profile["crypt"]["mode"].as_s.should eq "rc4"
    profile["crypt"]["key"].as_s.size.should eq 64
    profile["mapping"]["checkin"]["identity"]["slot"].as_s.should eq "body"
    profile["mapping"]["checkin"]["identity"]["encoding"].as_s.should eq "base64url"
    profile["mapping"]["checkin"]["identity"]["crypt"].as_bool.should be_true
    # Header slot names canonicalize to lowercase (HTTP header names are
    # case-insensitive; two case variants must be ONE slot identity, not
    # two slots decoding the same header).
    profile["mapping"]["checkin"]["os_info"]["slot"].as_s.should eq "header:x-stat"
    profile["mapping"]["checkin"]["results"]["encoding"].as_s.should eq "base32"

    # A payload snapshots the listener's profile.
    response = client.post("/api/v1/listeners/#{listener_id}/payloads", headers,
      %({"arch":"x86"}))
    response.status_code.should eq 202 # the build is async
    payload = JSON.parse(response.body)["payload"]
    payload_id = payload["id"].as_i64
    payload["profile"].should eq profile # structural JSON equality

    # Immutability: the profile is frozen like every other field.
    response = client.patch("/api/v1/listeners/#{listener_id}", headers,
      %({"profile":{"http":{"verb":"GET"}}}))
    response.status_code.should eq 400
    response.body.should contain "immutable"
    client.get("/api/v1/listeners/#{listener_id}", headers).body.should contain profile["crypt"]["key"].as_s

    client.delete("/api/v1/payloads/#{payload_id}", headers).status_code.should eq 200
    client.delete("/api/v1/listeners/#{listener_id}", headers).status_code.should eq 200
  end

  it "answers a profile-shaped check-in over the live wire and kills it on disable" do
    client = api_client
    headers = auth_headers
    port = Halite::TEST_PROFILE_PORT

    body = JSON::Any.new({
      "name" => JSON::Any.new("spec-profile-live"),
      "host" => JSON::Any.new("127.0.0.1"),
      "port" => JSON::Any.new(port.to_i64),
      "sleep" => JSON::Any.new(30_i64),
      "jitter" => JSON::Any.new(10_i64),
      "kind" => JSON::Any.new("http"),
      "profile" => JSON::Any.new(LIVE_PROFILE_JSON),
    }).to_json
    response = client.post("/api/v1/listeners", headers, body)
    response.status_code.should eq 201
    listener = JSON.parse(response.body)["listener"]
    listener_id = listener["id"].as_s

    profile = Halite::Profile.parse(JSON.parse(LIVE_PROFILE_JSON), "http")
    agent = Halite.provision_agent("spec-profile-live", listener_id)
    response = client.post("/api/v1/agents/#{agent.id}/tasks", headers,
      %({"type":"shell","args":{"command":"whoami"}}))
    response.status_code.should eq 201
    task_id = JSON.parse(response.body)["task"]["id"].as_i64

    # A full five-component check-in, shaped the way the implant shapes
    # it (the codec IS the implant's mirror): slots split, crypt, encodings.
    # The result references an UNRELATED task id - reporting the queued
    # task's own id here would complete it before dispatch_tasks runs.
    child = implant_checkin_body(agent_id: "child")
    frame = implant_checkin_body(
      agent_id: agent.id, key: agent.key,
      os_info: JSON::Any.new({"hostname" => JSON::Any.new("prof-host")}),
      results: [JSON::Any.new({"task_id" => JSON::Any.new(424_242_i64), "status" => JSON::Any.new("done"), "stdout" => JSON::Any.new("ok")})],
      upload: {2_i64, 0_i64, 5_i64, "hello".to_slice},
      relays: [{3_i64, child}],
    )
    placed = profile.place_checkin_frame(frame)

    uri = "/api/v1/imp/checkin"
    query = placed[:query].map { |k, v| "#{k}=#{profile_spec_percent_encode(v)}" }.join("&")
    req_headers = HTTP::Headers.new
    placed[:headers].each { |k, v| req_headers[k] = v }
    url = "http://127.0.0.1:#{port}#{uri}#{query.empty? ? "" : "?#{query}"}"

    response = shaped_post(url, req_headers, placed[:body])
    response.status_code.should eq 200
    # Response placement: base64url(crypt(response frame)) in the body.
    decoded = Halite::ProfileEncoding.decode("base64url", response.body).not_nil!
    reply_frame = Halite::ProfileCrypt.decrypt("rc4", profile.crypt_key, decoded).not_nil!
    info = Halite::Wire.parse_checkin_reply(reply_frame)
    info.error.should be_nil
    info.tasks.size.should eq 1
    dispatched = parse_task_record(info.tasks[0])
    dispatched.id.should eq task_id
    dispatched.type.should eq "shell"
    dispatched.path.should eq "whoami"

    # Kill switch: disabling CLOSES the listener socket (the manager
    # reconciles synchronously), so the next shaped check-in is refused
    # at connect - the implant treats that as a retryable miss.
    client.patch("/api/v1/listeners/#{listener_id}", headers,
      %({"enabled":false})).status_code.should eq 200
    expect_raises(Socket::ConnectError) do
      shaped_post(url, req_headers, placed[:body])
    end

    # Re-enabled: a bare identity-only check-in rides the same profile
    # (empty slots contribute nothing; the frame reassembles anyway).
    client.patch("/api/v1/listeners/#{listener_id}", headers,
      %({"enabled":true})).status_code.should eq 200
    bare = profile.place_checkin_frame(implant_checkin_body(agent_id: agent.id, key: agent.key))
    bare_headers = HTTP::Headers.new
    bare[:headers].each { |k, v| bare_headers[k] = v }
    response = shaped_post(url, bare_headers, bare[:body])
    response.status_code.should eq 200
    decoded = Halite::ProfileEncoding.decode("base64url", response.body).not_nil!
    reply_frame = Halite::ProfileCrypt.decrypt("rc4", profile.crypt_key, decoded).not_nil!
    Halite::Wire.parse_checkin_reply(reply_frame).tasks.should be_empty

    client.delete("/api/v1/listeners/#{listener_id}", headers).status_code.should eq 200
  end

  it "mirrors the profile lifecycle onto MCP" do
    client = mcp_client
    port = Halite::TEST_PROFILE_PORT2
    begin
      client.connect
      created = client.call_tool("create_listener", {
        "name"    => JSON::Any.new("spec-mcp-profile"),
        "host"    => JSON::Any.new("127.0.0.1"),
        "port"    => JSON::Any.new(port.to_i64),
        "kind"    => JSON::Any.new("http"),
        "profile" => JSON::Any.new(LIVE_PROFILE_JSON),
      })
      created.error?.should be_false
      listener = created.structured.not_nil!["listener"]
      listener_id = listener["id"].as_s
      listener["profile"]["mapping"]["checkin"]["identity"]["slot"].as_s.should eq "body"

      # update_listener is the enabled toggle and nothing else.
      off = client.call_tool("update_listener", {
        "listener_id" => JSON::Any.new(listener_id),
        "enabled"     => JSON::Any.new(false),
      })
      off.error?.should be_false
      off.structured.not_nil!["listener"]["enabled"].as_bool.should be_false
      on = client.call_tool("update_listener", {
        "listener_id" => JSON::Any.new(listener_id),
        "enabled"     => JSON::Any.new(true),
      })
      on.error?.should be_false
      on.structured.not_nil!["listener"]["enabled"].as_bool.should be_true

      deleted = client.call_tool("delete_listener", {
        "listener_id" => JSON::Any.new(listener_id),
      })
      deleted.error?.should be_false
    ensure
      client.close
    end
  end
end

describe Halite::Profile do
  it "keeps the docs/profile-examples gallery parseable and round-trip stable" do
    # The gallery README promises every example was validated against
    # Profile.parse; this pins that — a schema change that breaks a sample
    # (or makes the canonical form not re-parse) fails here. The
    # round-trip is the real contract: parse -> to_json -> parse must be
    # stable, because the API re-parses stored listener profiles (e.g. a
    # per-build payload override inheriting the listener's).
    dir = File.join(__DIR__, "..", "..", "docs", "profile-examples")
    kinds = {
      "default.json"           => "http",
      "http-plain-get.json"    => "http",
      "http-decoy.json"        => "http",
      "http-uri-template.json" => "http",
      "http-mapped-crypt.json" => "http",
      "dns-shaped.json"        => "dns",
      "dns-mapped.json"        => "dns",
      "tcp-crypt.json"         => "tcp",
    }
    kinds.each do |file, kind|
      raw = File.read(File.join(dir, file))
      profile = Halite::Profile.parse(JSON.parse(raw), kind)
      once = profile.to_json
      twice = Halite::Profile.parse(JSON.parse(once), kind).to_json
      once.should eq twice
    end
  end
end