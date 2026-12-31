require "json"
require "yaml"
require "openssl"
require "base64"
require "./wire"

module Halite
  # Malleable payload profile (docs/protocol.md "Malleable profiles"): a
  # CS/Havoc-style traffic-shaping config that is part of a listener and is
  # IMMUTABLE after creation (only `enabled` may change), so a running
  # implant's wire shape can never change underneath it — iterating on a
  # shape means creating a new listener. A payload snapshots its listener's
  # profile at build time (payloads.profile); the builder bakes it into the
  # implant via the generated gen/pic_profile.h (Profile#to_c_header).
  #
  # NULL profile == the default == today's wire byte-for-byte: the fixed
  # legacy contract (POST /api/v1/implant/checkin, X-Agent-Key header, the
  # whole frame in the body). The codec reproduces that shape exactly when
  # every section is absent, so the legacy fallback and the profiled path
  # are one code path.
  #
  # Wire semantics (http listeners — the dns transport has its own
  # one-stream mapped mode, docs/protocol.md "Mapped check-ins"):
  #
  #   check-in (implant -> server), mapping ABSENT:
  #     body = prepend || frame || append, where *frame* is the complete
  #     Halite frame and — with crypt.enabled — nonce||ct replaces the
  #     frame. The HLT magic is validated after decrypt.
  #
  #   check-in, mapping PRESENT:
  #     no frame header on the wire. Each of the five components
  #     (identity/os_info/results/uploads/relays) is mapped to a slot
  #     (body | header:<Name> | parameter:<name>). Components sharing a
  #     slot are packed by the implant into that slot's value in canonical
  #     component order, then the whole slot value runs through its own
  #     transform chain (crypt -> encoding) before placement. The server
  #     decodes each slot, concatenates the slot values in slot order (by
  #     each slot's first component in canonical order), checks the TLV
  #     walk is well-formed, and re-wraps a fresh KIND_CHECKIN frame.
  #
  #   response (server -> implant): ALWAYS one whole unit — the complete
  #     frame Wire.build_response produced — run through the profile-level
  #     crypt (when enabled) and http.response.encoding, then placed per
  #     http.response (body: wrapped in prepend/append; header: not
  #     wrapped, empty body, non-raw encoding required). The response is
  #     never split into components (rev-2 decision).
  #
  # Crypt is obfuscation-grade symmetric crypto (CS `mask` philosophy), not
  # AEAD: the wire format is always nonce(8) || ciphertext with a random
  # per-value nonce, keystream keyed by (key, nonce) and the counter reset
  # per value — stateless on both sides, no desync from lost/duplicate
  # exchanges. Block modes (aes/chacha20/salsa20) bake the nonce into the
  # IV/block function (ct = pt ^ ks); stream modes (xor/rc4) have a
  # nonce-independent base keystream, so the nonce is mixed per byte:
  # ct[i] = pt[i] ^ ks[i] ^ nonce[i % 8]. The implant mirrors all five over
  # the same golden vectors (implant/tools/profiletest.c); the parity spec
  # pins them.
  module ProfileCrypt
    # Mode names in C-header index order (0..4). Pinned by profile_spec.
    MODES = %w[xor rc4 aes chacha20 salsa20]
    KEY_BYTES  = 32
    NONCE_BYTES = 8

    extend self

    # Encrypt *plain* under *mode*/*key*: returns nonce(8) || ct.
    def encrypt(mode : String, key : Bytes, plain : Bytes) : Bytes
      nonce = Random::Secure.random_bytes(NONCE_BYTES)
      nonce + crypt_bytes(mode, key, nonce, plain)
    end

    # Decrypt a nonce(8) || ct blob; nil when it is too short to carry a
    # nonce. Symmetric with #encrypt (every mode is an involution given the
    # nonce): the block modes run the same CTR/keystream, the stream modes
    # XOR the same way.
    def decrypt(mode : String, key : Bytes, blob : Bytes) : Bytes?
      return nil if blob.bytesize < NONCE_BYTES
      crypt_bytes(mode, key, blob[0, NONCE_BYTES], blob[NONCE_BYTES..])
    end

    # The raw (ke)stream application for one mode, nonce already split out.
    # Public so the parity spec can drive it with a FIXED nonce and diff
    # against the C harness vectors (implant/tools/ciphertest.c).
    def crypt_bytes(mode : String, key : Bytes, nonce : Bytes, data : Bytes) : Bytes
      case mode
      when "xor"      then xor_crypt(key, nonce, data)
      when "rc4"      then rc4_crypt(key, nonce, data)
      when "aes"      then openssl_stream("aes-256-ctr", key, nonce + Bytes.new(8, 0_u8), data)
      when "chacha20" then openssl_stream("chacha20", key, Bytes.new(4, 0_u8) + nonce + Bytes.new(4, 0_u8), data)
      when "salsa20"  then salsa_crypt(key, nonce, data)
      else raise ArgumentError.new("unknown crypt mode #{mode.inspect}")
      end
    end

    # 64 hex chars -> 32 key bytes (case-insensitive; shape validated by the
    # caller too, but re-checked here so a corrupt DB row can't slip through).
    def key_bytes(hex : String) : Bytes
      raise ArgumentError.new("crypt key must be 64 hex characters") unless hex.matches?(/\A[0-9a-fA-F]{64}\z/)
      out = Bytes.new(KEY_BYTES)
      KEY_BYTES.times do |i|
        out[i] = (hex_digit(hex[2*i]) << 4) | hex_digit(hex[2*i + 1])
      end
      out
    end

    def random_key : String
      Random::Secure.hex(KEY_BYTES)
    end

    private def self.hex_digit(c : Char) : UInt8
      case c
      when '0'..'9' then (c.ord - 48).to_u8
      when 'a'..'f' then (c.ord - 97 + 10).to_u8
      when 'A'..'F' then (c.ord - 65 + 10).to_u8
      else raise ArgumentError.new("invalid hex digit #{c.inspect}")
      end
    end

    # Repeating-key XOR (Vigenere) with the nonce mixed per byte. The base
    # keystream is the key repeated (period 32); the random nonce varies the
    # ciphertext per value so identical plaintexts (e.g. the identity slot on
    # every check-in) do not fingerprint.
    private def self.xor_crypt(key : Bytes, nonce : Bytes, data : Bytes) : Bytes
      Bytes.new(data.bytesize) do |i|
        data[i] ^ key[i % key.bytesize] ^ nonce[i % NONCE_BYTES]
      end
    end

    # Hand-rolled RC4 (KSA + PRGA). OpenSSL 3.x relegates RC4 to the legacy
    # provider, and the implant hand-rolls it too (sleep_mask's RC4 goes
    # through advapi32 SystemFunction032, but the wire crypt must match the
    # server byte-for-byte, so both sides run this same KSA/PRGA). The
    # keystream depends only on the key; the nonce is mixed per byte like xor.
    private def self.rc4_crypt(key : Bytes, nonce : Bytes, data : Bytes) : Bytes
      s = StaticArray(UInt8, 256).new { |i| i.to_u8 }
      j = 0
      256.times do |i|
        j = (j + s[i].to_i + key[i % key.bytesize].to_i) & 0xFF
        s[i], s[j] = s[j], s[i]
      end
      out = Bytes.new(data.bytesize)
      i = 0
      j = 0
      data.each_with_index do |byte, n|
        i = (i + 1) & 0xFF
        j = (j + s[i].to_i) & 0xFF
        s[i], s[j] = s[j], s[i]
        ks = s[(i + j) & 0xFF]
        out[n] = byte ^ ks ^ nonce[n % NONCE_BYTES]
      end
      out
    end

    # AES-256-CTR / ChaCha20 through OpenSSL (both verified available; CTR is
    # a stream cipher, so encrypt and decrypt are the same update()). IVs:
    #   aes-256-ctr: 16 bytes = nonce(8) || zeros(8); the full 128-bit block
    #     increments big-endian, matching the implant's nonce||BE64(counter).
    #   chacha20:    16 bytes = counter_LE32(4) || nonce12(12), where
    #     nonce12 = nonce(8) || zeros(4) and the counter starts at 0
    #     (reset per value), matching mask_chacha20_block.
    private def self.openssl_stream(name : String, key : Bytes, iv : Bytes, data : Bytes) : Bytes
      cipher = OpenSSL::Cipher.new(name)
      cipher.encrypt
      cipher.key = key
      cipher.iv = iv
      cipher.update(data) + cipher.final
    end

    # Salsa20 (256-bit key): hand-rolled mirror of sleep_cipher.c's
    # mask_salsa20_block (OpenSSL 3.x ships no salsa20 — verified). Counter
    # starts at 0 and runs across 64-byte blocks; nonce lands in st[6..7],
    # the LE counter in st[8..9]. ct = pt ^ ks (the nonce is in the block
    # function, not mixed per byte like the stream modes).
    private def self.salsa_crypt(key : Bytes, nonce : Bytes, data : Bytes) : Bytes
      out = Bytes.new(data.bytesize)
      offset = 0
      counter = 0_u64
      while offset < data.bytesize
        ks = salsa20_block(key, counter, nonce)
        chunk = Math.min(64, data.bytesize - offset)
        chunk.times { |i| out[offset + i] = data[offset + i] ^ ks[i] }
        offset += chunk
        counter = counter &+ 1_u64
      end
      out
    end

    private def self.salsarol(v : UInt32, n : Int32) : UInt32
      (v << n) | (v >> (32 - n))
    end

    private def self.salSld32(p : Bytes, off : Int) : UInt32
      p[off].to_u32 | (p[off + 1].to_u32 << 8) |
        (p[off + 2].to_u32 << 16) | (p[off + 3].to_u32 << 24)
    end

    private def self.salsaqR(x : Pointer(UInt32), a : Int32, b : Int32, c : Int32, d : Int32)
      x[b] = x[b] ^ salsarol(x[a] &+ x[d], 7)
      x[c] = x[c] ^ salsarol(x[b] &+ x[a], 9)
      x[d] = x[d] ^ salsarol(x[c] &+ x[b], 13)
      x[a] = x[a] ^ salsarol(x[d] &+ x[c], 18)
    end

    private def self.salsa20_block(key : Bytes, counter : UInt64, nonce : Bytes) : Bytes
      st = StaticArray(UInt32, 16).new(0_u32)
      st[0]  = 0x61707865_u32 # "expa"
      st[5]  = 0x3320646e_u32 # "nd 3"
      st[10] = 0x79622d32_u32 # "2-by"
      st[15] = 0x6b206574_u32 # "te k"
      4.times do |i|
        st[1 + i]  = salSld32(key, 4*i)
        st[11 + i] = salSld32(key, 16 + 4*i)
      end
      st[6] = salSld32(nonce, 0)
      st[7] = salSld32(nonce, 4)
      st[8] = counter.to_u32
      st[9] = (counter >> 32).to_u32
      x = st.clone
      px = x.to_unsafe
      10.times do
        # column rounds
        salsaqR(px, 0, 4, 8, 12)
        salsaqR(px, 5, 9, 13, 1)
        salsaqR(px, 10, 14, 2, 6)
        salsaqR(px, 15, 3, 7, 11)
        # row rounds
        salsaqR(px, 0, 1, 2, 3)
        salsaqR(px, 5, 6, 7, 4)
        salsaqR(px, 10, 11, 8, 9)
        salsaqR(px, 15, 12, 13, 14)
      end
      out = Bytes.new(64)
      16.times do |i|
        v = x[i] &+ st[i]
        out[4*i + 0] = v.to_u8!
        out[4*i + 1] = (v >> 8).to_u8!
        out[4*i + 2] = (v >> 16).to_u8!
        out[4*i + 3] = (v >> 24).to_u8!
      end
      out
    end
  end

  # Slot-value encodings (docs/protocol.md "Malleable profiles" — the
  # transform chain's last step before placement). base32 mirrors dns.cr's
  # codec (RFC 4648, lowercase, unpadded, same alphabet); base64url is
  # unpadded URL-safe; hex is lowercase. netbios/netbiosu are the CS-style
  # hex names (lowercase/uppercase — CS has no plain hex transform); the
  # decoder accepts either case for all of them.
  module ProfileEncoding
    ENCODINGS = %w[raw base32 base64url hex netbios netbiosu]
    # The dns envelope codec rides a label char stream, so "raw" is out
    # (raw bytes could carry label separators / control chars); the hex
    # family decodes case-insensitively on both edges.
    DNS_ENCODINGS = ENCODINGS.reject { |e| e == "raw" }
    B32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"
    B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    extend self

    def encode(encoding : String, bytes : Bytes) : String
      case encoding
      when "raw"       then String.new(bytes) # String is a byte container
      when "base32"    then b32_encode(bytes)
      when "base64url" then Base64.urlsafe_encode(bytes, padding: false)
      when "hex", "netbios" then bytes.hexstring
      when "netbiosu"  then bytes.hexstring.upcase
      else raise ArgumentError.new("unknown encoding #{encoding.inspect}")
      end
    end

    # Decode; nil when the text is not valid for the encoding (the caller
    # treats that as "shape mismatch" and falls back to the legacy path).
    def decode(encoding : String, text : String) : Bytes?
      case encoding
      when "raw"       then text.to_slice
      when "base32"    then b32_decode(text)
      when "base64url"
        begin
          Base64.decode(text)
        rescue Base64::Error | ArgumentError
          nil
        end
      when "hex", "netbios", "netbiosu" then hex_decode(text)
      else nil
      end
    end

    # data_jitter padding: *count* random chars drawn from *encoding*'s
    # own alphabet, group-aligned so the strict decoders stay happy
    # (base64url in multiples of 4 — a trailing single char is not a byte
    # boundary; hex/netbios* in pairs). The implant trims the decoded
    # frame back to its declared length, so the padding rides INSIDE the
    # placed unit (before any append wrapper) without confusing anyone.
    def rand_pad(encoding : String, count : Int32) : String
      return String.new if count <= 0
      case encoding
      when "raw" then String.new(Random::Secure.random_bytes(count))
      when "base32"
        String.build(count) do |io|
          count.times { io << B32_ALPHABET[Random.rand(B32_ALPHABET.size)] }
        end
      when "base64url"
        count -= count % 4 # strict codec: whole groups only
        String.build(count) do |io|
          count.times { io << B64URL_ALPHABET[Random.rand(B64URL_ALPHABET.size)] }
        end
      when "hex", "netbios"
        count -= count % 2
        String.build do |io|
          (count // 2).times { io << Random::Secure.hex(1) }
        end
      when "netbiosu"
        count -= count % 2
        String.build do |io|
          (count // 2).times { io << Random::Secure.hex(1).upcase }
        end
      else String.new
      end
    end

    private def self.b32_encode(src : Bytes) : String
      String.build do |io|
        bitbuf = 0_u32
        bitcount = 0
        src.each do |byte|
          bitbuf = (bitbuf << 8) | byte.to_u32
          bitcount += 8
          while bitcount >= 5
            io << B32_ALPHABET[(bitbuf >> (bitcount - 5)) & 0x1F]
            bitcount -= 5
          end
        end
        if bitcount > 0
          io << B32_ALPHABET[(bitbuf << (5 - bitcount)) & 0x1F]
        end
      end
    end

    # Lenient, mirroring dns.cr's decoder: unknown chars decode as 'a' and a
    # trailing partial group is dropped. The TLV well-formedness walk in the
    # codec catches anything this glosses over.
    private def self.b32_decode(chars : String) : Bytes
      decoded = Bytes.new(chars.size)
      o = 0
      bitbuf = 0_u32
      bitcount = 0
      chars.each_char do |c|
        v =
          case
          when 'a' <= c <= 'z' then c.ord - 97
          when 'A' <= c <= 'Z' then c.ord - 65
          when '2' <= c <= '7' then c.ord - 50 + 26
          else 0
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

    private def self.hex_decode(text : String) : Bytes?
      return nil unless text.bytesize.even?
      out = Bytes.new(text.size // 2)
      text.each_char.with_index do |c, i|
        v =
          case c
          when '0'..'9' then c.ord - 48
          when 'a'..'f' then c.ord - 97 + 10
          when 'A'..'F' then c.ord - 65 + 10
          else return nil
          end
        if i.even?
          out[i // 2] = v.to_u8 << 4
        else
          out[i // 2] |= v.to_u8
        end
      end
      out
    end
  end

  # One decoy/extra HTTP header (name, value). *probability* (0-100) is
  # the per-check-in chance the implant actually sends it (null/absent =
  # always); the server never looks for it, so a skipped header is simply
  # absent from that request.
  struct ProfileHttpHeader
    include JSON::Serializable
    include YAML::Serializable

    getter name : String
    getter value : String
    getter probability : Int32? = nil

    def initialize(@name, @value, @probability = nil); end
  end

  # One static query parameter baked into every request URI.
  struct ProfileHttpParam
    include JSON::Serializable
    include YAML::Serializable

    getter name : String
    getter value : String

    def initialize(@name, @value); end
  end

  # Where the (whole) response unit is extracted from. *from* is "body"
  # (default) or "header" ("parameter" is schema-accepted but rejected
  # by validation until the implant parses response queries). *encoding*
  # transforms the unit before placement (raw = the frame bytes verbatim).
  struct ProfileHttpResponse
    include JSON::Serializable
    include YAML::Serializable

    getter from : String = "body"
    getter name : String? = nil
    getter encoding : String = "raw"

    def initialize(@from = "body", @name = nil, @encoding = "raw"); end
  end

  # The HTTP shaping section. Defaults ARE today's wire (POST
  # /api/v1/implant/checkin, no UA, no extra headers, no wrappers).
  struct ProfileHttp
    include JSON::Serializable
    include YAML::Serializable

    getter verb : String = "POST"
    getter uri : String = "/api/v1/implant/checkin"
    getter uris : Array(String) = [] of String
    getter hosts : Array(String) = [] of String
    getter host_rotation : String = "random"
    getter host_header : String? = nil
    getter user_agent : String? = nil
    getter headers : Array(ProfileHttpHeader) = [] of ProfileHttpHeader
    getter parameters : Array(ProfileHttpParam) = [] of ProfileHttpParam
    getter prepend : String? = nil
    getter append : String? = nil
    getter data_jitter : Int32 = 0
    getter status : Int32? = nil
    getter response : ProfileHttpResponse = ProfileHttpResponse.new

    def initialize(@verb = "POST", @uri = "/api/v1/implant/checkin",
                   @uris = [] of String, @hosts = [] of String,
                   @host_rotation = "random", @host_header = nil,
                   @user_agent = nil, @headers = [] of ProfileHttpHeader,
                   @parameters = [] of ProfileHttpParam, @prepend = nil,
                   @append = nil, @data_jitter = 0, @status = nil,
                   @response = ProfileHttpResponse.new)
    end
  end

  # The DNS shaping section — the DNS beacon's name layout, envelope codec
  # and answer record type. Consumed by dns.cr (server) and implant's
  # dns.c via the generated HALITE_PROFILE_DNS_* macros.
  struct ProfileDns
    include JSON::Serializable
    include YAML::Serializable

    getter qtype : String = "TXT"
    getter rtype : String = "same"
    getter encoding : String = "base32"
    getter label_max : Int32 = 63
    getter labels_per_query : Int32 = 3
    getter sid_chars : Int32 = 4
    getter prefix_labels : Array(String) = [] of String
    getter qtypes : Array(String) = [] of String

    def initialize(@qtype = "TXT", @rtype = "same", @encoding = "base32",
                   @label_max = 63, @labels_per_query = 3, @sid_chars = 4,
                   @prefix_labels = [] of String, @qtypes = [] of String)
    end

    # The QTYPEs a shaped exchange may ride: the primary first, then the
    # dnscat2-style fallback list (the implant advances through it when a
    # query keeps failing; the server accepts any of them).
    def allowed_qtypes : Array(String)
      ([qtype] + qtypes).uniq
    end
  end

  # Mutual (optional) encryption parameters. *key* is 32 bytes hex; the API
  # mints one (ProfileCrypt.random_key) when the block is enabled and no key
  # was supplied, so a stored profile always carries its key.
  struct ProfileCryptSection
    include JSON::Serializable
    include YAML::Serializable

    getter enabled : Bool = false
    getter mode : String = "aes"
    getter key : String? = nil

    def initialize(@enabled = false, @mode = "aes", @key = nil); end
  end

  # One mapped check-in component -> slot placement. *slot* is "body",
  # "header:<Name>", "parameter:<name>" (http listeners) or "data" (dns
  # listeners — the one label stream). *encoding* transforms the slot
  # value after crypt. *crypt* is false/absent (plaintext), true (encrypt
  # with the profile's crypt.mode) or a mode name overriding it.
  struct ProfileCheckinSlot
    include JSON::Serializable
    include YAML::Serializable

    getter slot : String = "body"
    getter encoding : String = "raw"
    getter crypt : Bool | String = false

    def initialize(@slot = "body", @encoding = "raw", @crypt = false); end
  end

  # mapping.checkin: component name -> slot placement. Present => ALL five
  # components must be mapped (validation-enforced); absent => the whole
  # frame rides as one unit.
  struct ProfileMapping
    include JSON::Serializable
    include YAML::Serializable

    getter checkin : Hash(String, ProfileCheckinSlot) = {} of String => ProfileCheckinSlot

    def initialize(@checkin = {} of String => ProfileCheckinSlot); end
  end

  # A whole malleable profile. Every section is nullable: an absent section
  # means "use the defaults" at read time (see #http_shape and friends), so
  # an operator can set just the one knob they care about.
  struct Profile
    include JSON::Serializable
    include YAML::Serializable

    # The five check-in components in canonical packing order. A slot shared
    # by several components carries their TLVs concatenated in THIS order;
    # the server reassembles slots by each slot's first component here.
    CHECKIN_COMPONENTS = ["identity", "os_info", "results", "uploads", "relays"]

    # The URI template token (Sliver-ish): %{agent_id} anywhere in a uri /
    # uris entry is replaced by the implant's own agent id at request time
    # (empty on the first, unregistered check-in). The server matches the
    # token as an id-shaped run.
    URI_TOKEN = "%{agent_id}"

    getter version : Int32 = 1
    getter checkin_delay : Int32 = 0
    getter http : ProfileHttp? = nil
    getter dns : ProfileDns? = nil
    getter crypt : ProfileCryptSection? = nil
    getter mapping : ProfileMapping? = nil

    def initialize(@version = 1, @checkin_delay = 0, @http = nil, @dns = nil,
                   @crypt = nil, @mapping = nil); end

    # ---- section accessors (nil section => defaults) -------------------------

    def http_shape : ProfileHttp
      @http || ProfileHttp.new
    end

    def dns_shape : ProfileDns
      @dns || ProfileDns.new
    end

    def crypt_enabled? : Bool
      !!(@crypt.try &.enabled)
    end

    def crypt_mode : String
      @crypt.try &.mode || "aes"
    end

    # The 32-byte crypt key. Only called when encryption is in play (the
    # create path mints a key whenever the crypt block is enabled), so a
    # missing key here is a corrupt row, not a config gap.
    def crypt_key : Bytes
      hex = @crypt.try &.key
      raise ArgumentError.new("profile crypt key missing") unless hex
      ProfileCrypt.key_bytes(hex)
    end

    def mapped? : Bool
      !@mapping.nil?
    end

    # ---- request matching ----------------------------------------------------

    # The effective URI set: the default uri plus the rotation set, deduped.
    # The implant rotates across the same set (generated header); the server
    # accepts any of them.
    def all_uris : Array(String)
      h = http_shape
      ([h.uri] + h.uris).uniq
    end

    def match_verb?(verb : String) : Bool
      verb == http_shape.verb
    end

    def match_uri?(path : String) : Bool
      all_uris.any? { |pattern| uri_matches?(pattern, path) }
    end

    # One URI pattern against a request path. A plain pattern is an exact
    # match; a %{agent_id} template compiles to a regex with the literal
    # parts escaped and the token matched as an id-shaped run (zero or
    # more chars — the first, unregistered check-in has an empty id).
    private def uri_matches?(pattern : String, path : String) : Bool
      return pattern == path unless pattern.includes?(URI_TOKEN)
      uri_regex(pattern).matches?(path)
    end

    private def uri_regex(pattern : String) : Regex
      # Crystal's split(String) keeps every part (empty ones included),
      # so the literal pieces + one quantifier per token reassemble the
      # pattern regardless of where the token sits.
      parts = pattern.split(URI_TOKEN).map { |part| Regex.escape(part) }
      Regex.new("\\A" + parts.join("([A-Za-z0-9_-]*)") + "\\z")
    end

    # ---- codec: check-in decode (implant -> server) --------------------------

    # Extract the raw check-in FRAME (header + TLV stream) from a shaped
    # request. *body* is the raw request body; *headers* maps lowercased
    # header names to values; *query* maps parameter names to values. Returns
    # the frame, or nil when the request does not match the profile's shape —
    # the caller then tries the legacy fixed contract. *header_key* is unused
    # here (the key rides in the frame as CI_KEY); the handler reads it
    # separately for the legacy path.
    def extract_checkin_frame(body : Bytes,
                              headers = {} of String => String,
                              query = {} of String => String) : Bytes?
      if (map = @mapping)
        extract_mapped_frame(map.checkin, body, headers, query)
      else
        extract_whole_frame(body)
      end
    end

    private def extract_whole_frame(body : Bytes) : Bytes?
      h = http_shape
      rest = strip_wrappers(body, h) || return nil
      frame =
        if crypt_enabled?
          ProfileCrypt.decrypt(crypt_mode, crypt_key, rest) || return nil
        else
          rest
        end
      # Validate the HLT magic + body length (a shaped-but-garbage body falls
      # back to the legacy path rather than 400ing).
      begin
        Wire.parse_frame(frame)
      rescue Wire::Error
        return nil
      end
      frame
    end

    private def extract_mapped_frame(checkin : Hash(String, ProfileCheckinSlot),
                                     body : Bytes,
                                     headers : Hash(String, String),
                                     query : Hash(String, String)) : Bytes?
      h = http_shape
      io = IO::Memory.new
      mapped_slot_order(checkin).each do |loc|
        slot = checkin.values.find { |s| s.slot == loc }.not_nil!
        wire = slot_wire_value(loc, body, headers, query, h)
        next if wire.nil? || wire.empty? # missing/empty slot -> no contribution
        plain = decode_slot(slot, wire) || return nil
        io.write plain
      end
      stream = io.to_slice
      return nil if stream.empty? # nothing arrived -> legacy fallback
      # The reassembled stream must be a clean TLV sequence; a malformed walk
      # means the shape did not line up, so fall back rather than 400.
      begin
        Wire::Reader.new(stream).each { }
      rescue Wire::Error
        return nil
      end
      Wire.frame(Wire::KIND_CHECKIN, stream)
    end

    # Slot locations in reassembly order: by the canonical index of the
    # first component mapped to each slot (identity < os_info < results <
    # uploads < relays). Tag dispatch makes the order semantically irrelevant;
    # it pins the implant-side packing determinism.
    private def mapped_slot_order(checkin : Hash(String, ProfileCheckinSlot)) : Array(String)
      min_index = {} of String => Int32
      CHECKIN_COMPONENTS.each_with_index do |component, canon|
        slot = checkin[component]? || next
        loc = slot.slot
        prev = min_index[loc]?
        min_index[loc] = canon if prev.nil? || canon < prev
      end
      min_index.to_a.sort_by { |_, idx| idx }.map { |loc, _| loc }
    end

    private def slot_wire_value(loc : String, body : Bytes,
                                headers : Hash(String, String),
                                query : Hash(String, String),
                                h : ProfileHttp) : String?
      if loc == "body"
        stripped = strip_wrappers(body, h) || return nil
        String.new(stripped)
      elsif loc.starts_with?("header:")
        headers[loc["header:".bytesize..].downcase]?
      elsif loc.starts_with?("parameter:")
        query[loc["parameter:".bytesize..]]?
      end
    end

    # Strip the prepend/append wrappers off a body; nil when either is set
    # but absent (a shape mismatch -> legacy fallback).
    private def strip_wrappers(body : Bytes, h : ProfileHttp) : Bytes?
      rest = body
      if (pre = h.prepend) && !pre.empty?
        pre_b = pre.to_slice
        return nil if rest.bytesize < pre_b.bytesize
        return nil unless rest[0, pre_b.bytesize] == pre_b
        rest = rest[pre_b.bytesize..]
      end
      if (app = h.append) && !app.empty?
        app_b = app.to_slice
        return nil if rest.bytesize < app_b.bytesize
        return nil unless rest[rest.bytesize - app_b.bytesize, app_b.bytesize] == app_b
        rest = rest[0, rest.bytesize - app_b.bytesize]
      end
      rest
    end

    # Reverse a slot's transform chain: encoding, then crypt (when the slot
    # opts in). *mode* resolves true -> the profile's global crypt.mode.
    private def decode_slot(slot : ProfileCheckinSlot, wire : String) : Bytes?
      bytes = ProfileEncoding.decode(slot.encoding, wire) || return nil
      if (mode = slot_crypt_mode(slot))
        bytes = ProfileCrypt.decrypt(mode, crypt_key, bytes) || return nil
      end
      bytes
    end

    # The slot's resolved crypt mode, or nil when the slot rides plaintext.
    private def slot_crypt_mode(slot : ProfileCheckinSlot) : String?
      c = slot.crypt
      if c.is_a?(String)
        c
      elsif c == true
        crypt_mode
      end
    end

    # ---- codec: check-in encode (server-side mirror, for specs) --------------

    # The encode direction of the decode path: split a complete check-in
    # frame into the profile's slots and return the shaped request pieces.
    # The implant does this natively from the generated pic_profile.h; specs
    # drive handler flows with it. Mapping absent => the whole frame (wrapped,
    # frame-level crypt when enabled) rides the body.
    def place_checkin_frame(frame : Bytes) : NamedTuple(body: Bytes, headers: Hash(String, String), query: Hash(String, String))
      h = http_shape
      headers = {} of String => String
      query = {} of String => String
      body_io = IO::Memory.new
      if (map = @mapping)
        kind, stream = Wire.parse_frame(frame)
        raise ArgumentError.new("expected a check-in frame") unless kind == Wire::KIND_CHECKIN
        parts = split_components(stream)
        mapped_slot_order(map.checkin).each do |loc|
          slot = map.checkin.values.find { |s| s.slot == loc }.not_nil!
          raw = IO::Memory.new
          # Components in canonical order share the slot's bytes.
          CHECKIN_COMPONENTS.each do |component|
            next unless map.checkin[component]?.try(&.slot) == loc
            next unless (bytes = parts[component]?)
            raw.write bytes
          end
          plain = raw.to_slice
          next if plain.empty?
          unit =
            if (mode = slot_crypt_mode(slot))
              ProfileCrypt.encrypt(mode, crypt_key, plain)
            else
              plain
            end
          encoded = ProfileEncoding.encode(slot.encoding, unit)
          place_slot_value(loc, encoded, body_io, headers, query, h)
        end
      else
        unit = crypt_enabled? ? ProfileCrypt.encrypt(crypt_mode, crypt_key, frame) : frame
        if (pre = h.prepend) && !pre.empty?
          body_io.write pre.to_slice
        end
        body_io.write unit
        if (app = h.append) && !app.empty?
          body_io.write app.to_slice
        end
      end
      {body: body_io.to_slice, headers: headers, query: query}
    end

    private def place_slot_value(loc : String, encoded : String,
                                 body_io : IO::Memory,
                                 headers : Hash(String, String),
                                 query : Hash(String, String),
                                 h : ProfileHttp) : Nil
      if loc == "body"
        if (pre = h.prepend) && !pre.empty? && !body_written?(body_io)
          body_io.write pre.to_slice
        end
        body_io.write encoded.to_slice
        if (app = h.append) && !app.empty?
          body_io.write app.to_slice
        end
      elsif loc.starts_with?("header:")
        headers[loc["header:".bytesize..]] = encoded
      elsif loc.starts_with?("parameter:")
        query[loc["parameter:".bytesize..]] = encoded
      end
    end

    private def body_written?(io : IO::Memory) : Bool
      io.bytesize > 0
    end

    # Split a check-in TLV stream into per-component byte runs (each
    # component's raw TLVs, in arrival order). Unknown tags have no slot in a
    # mapped profile and are dropped. Copies out of the source buffer so the
    # result outlives it.
    private def split_components(stream : Bytes) : Hash(String, Bytes)
      owner = {} of UInt8 => String
      CHECKIN_COMPONENTS.each do |component|
        self.class.component_tags(component).each { |tag| owner[tag] = component }
      end
      ios = {} of String => IO::Memory
      result = {} of String => Bytes
      Wire::Reader.new(stream).each do |tag, val|
        component = owner[tag]? || next
        io = ios[component]?
        io = ios[component] = IO::Memory.new if io.nil?
        io.write_byte tag
        io.write_bytes val.bytesize.to_u32, IO::ByteFormat::LittleEndian
        io.write val
      end
      ios.each { |component, io| result[component] = io.to_slice.dup }
      result
    end

    # ---- codec: DNS mapped-mode stream (label-allocation mapping) ----------

    # The encode mirror of #dns_rebuild_frame, for specs: the envelope
    # stream a mapped profile puts on the DNS wire for *frame* — the
    # components' TLV records concatenated in canonical order, WITHOUT
    # the frame header (each edge regenerates it). Unmapped => the frame
    # itself. The dns envelope codec and the profile crypt wrap this on
    # both sides (dns.cr / dns.c); neither applies here.
    def dns_checkin_stream(frame : Bytes) : Bytes
      return frame unless mapped?
      kind, stream = Wire.parse_frame(frame)
      raise ArgumentError.new("expected a check-in frame") unless kind == Wire::KIND_CHECKIN
      parts = split_components(stream)
      io = IO::Memory.new
      CHECKIN_COMPONENTS.each do |component|
        if (bytes = parts[component]?)
          io.write bytes
        end
      end
      io.to_slice
    end

    # The decode side: *unit* is the decoded (and decrypted) DNS envelope
    # stream. A mapped listener carries the components' TLV records with
    # NO frame header — validate the walk and re-wrap a fresh check-in
    # frame. A unit that already carries a frame header (an unmapped /
    # legacy payload against a mapped listener) or a malformed walk passes
    # through verbatim: the degrade-not-brick philosophy applies to the
    # envelope as it does to the name layout.
    def dns_rebuild_frame(unit : Bytes) : Bytes
      return unit unless mapped?
      begin
        Wire.parse_frame(unit)
        return unit # already a complete frame
      rescue Wire::Error
      end
      begin
        Wire::Reader.new(unit).each { }
      rescue Wire::Error
        return unit
      end
      Wire.frame(Wire::KIND_CHECKIN, unit)
    end

    # ---- codec: response placement (server -> implant) -----------------------

    # The placed response unit: *body* is what rides the HTTP body (empty
    # when the unit rides a header); *header* is {name, value} when
    # http.response places it in a header.
    struct PlacedResponse
      getter body : Bytes
      getter header : {String, String}?

      def initialize(@body : Bytes, @header : {String, String}? = nil); end
    end

    # Place the complete response frame as ONE unit: profile-level crypt
    # (when enabled) -> http.response.encoding -> data_jitter padding ->
    # placement. The frame is never split into components (rev-2 decision).
    def place_response(frame : Bytes) : PlacedResponse
      h = http_shape
      resp = h.response
      unit = crypt_enabled? ? ProfileCrypt.encrypt(crypt_mode, crypt_key, frame) : frame
      encoded = ProfileEncoding.encode(resp.encoding, unit)
      # data_jitter: random-length padding INSIDE the placed unit (before
      # any append wrapper, in the encoding's own alphabet so the strict
      # decoders stay happy). The implant trims the decoded frame back to
      # its declared body length, so the pad never reaches the parser.
      if (jitter = h.data_jitter) > 0
        encoded += ProfileEncoding.rand_pad(resp.encoding, Random.rand(jitter + 1))
      end
      if resp.from == "header"
        PlacedResponse.new(Bytes.empty, {resp.name.not_nil!, encoded})
      else
        # "body" (a "parameter" response is rejected at validation).
        io = IO::Memory.new
        if (pre = h.prepend) && !pre.empty?
          io.write pre.to_slice
        end
        io.write encoded.to_slice
        if (app = h.append) && !app.empty?
          io.write app.to_slice
        end
        PlacedResponse.new(io.to_slice)
      end
    end

    # ---- C header codegen ----------------------------------------------------

    # Emit $(BUILD)/gen/pic_profile.h (implant/src/profile.c consumes it): a
    # full scalar #define + array-initializer-macro set. A NULL payload
    # profile emits the all-defaults header (Builder writes Profile.default's
    # header when payloads.profile is NULL — one code path; the defaults ARE
    # today's wire).
    def to_c_header : String
      h = http_shape
      d = dns_shape
      io = IO::Memory.new
      io << "/* Generated by the Halite payload builder - do not edit. */\n"
      io << "#ifndef HALITE_GEN_PROFILE_H\n#define HALITE_GEN_PROFILE_H\n\n"
      io << "#define HALITE_PROFILE_PRESENT 1\n\n"

      # HTTP shaping
      io << "/* HTTP shaping. */\n"
      io << "#define HALITE_PROFILE_VERB #{c_string(h.verb)}\n"
      uris = all_uris
      io << "#define HALITE_PROFILE_URI_COUNT #{uris.size}\n"
      io << "#define HALITE_PROFILE_URIS #{c_string_array(uris)}\n"
      io << "#define HALITE_PROFILE_HOST_COUNT #{h.hosts.size}\n"
      io << "#define HALITE_PROFILE_HOSTS #{c_string_array(h.hosts)}\n"
      io << "#define HALITE_PROFILE_HOST_ROTATION #{host_rotation_index(h.host_rotation)}\n"
      io << "#define HALITE_PROFILE_HOST_HEADER #{c_string(h.host_header || "")}\n"
      io << "#define HALITE_PROFILE_USER_AGENT #{c_string(h.user_agent || "")}\n"
      io << "#define HALITE_PROFILE_HEADER_COUNT #{h.headers.size}\n"
      io << "#define HALITE_PROFILE_HEADER_NAMES #{c_string_array(h.headers.map(&.name))}\n"
      io << "#define HALITE_PROFILE_HEADER_VALUES #{c_string_array(h.headers.map(&.value))}\n"
      # Per-header send probability (0-100; null/absent = 100 = always).
      # The dummy entry keeps the initializer valid at COUNT 0.
      probs = h.headers.map { |header| header.probability || 100 }
      io << "#define HALITE_PROFILE_HEADER_PROBABILITY #{h.headers.empty? ? "{100}" : c_int_array(probs)}\n"
      io << "#define HALITE_PROFILE_PARAM_COUNT #{h.parameters.size}\n"
      io << "#define HALITE_PROFILE_PARAM_NAMES #{c_string_array(h.parameters.map(&.name))}\n"
      io << "#define HALITE_PROFILE_PARAM_VALUES #{c_string_array(h.parameters.map(&.value))}\n"
      io << "#define HALITE_PROFILE_PREPEND #{c_string(h.prepend || "")}\n"
      io << "#define HALITE_PROFILE_APPEND #{c_string(h.append || "")}\n"
      # Server-side response padding ceiling (0 = off); the implant trims
      # the response frame back to its declared length regardless.
      io << "#define HALITE_PROFILE_DATA_JITTER #{h.data_jitter}\n\n"

      # Beacon timing
      io << "/* Beacon timing. */\n"
      io << "#define HALITE_PROFILE_CHECKIN_DELAY #{@checkin_delay}\n\n"

      # Response placement
      io << "/* Response placement: from 0 body, 1 header, 2 parameter; encoding 0 raw, 1 base32, 2 base64url, 3 hex, 4 netbios, 5 netbiosu. */\n"
      io << "#define HALITE_PROFILE_RESPONSE_FROM #{response_from_index(resp_from(h))}\n"
      io << "#define HALITE_PROFILE_RESPONSE_HEADER #{c_string(h.response.name || "")}\n"
      io << "#define HALITE_PROFILE_RESPONSE_ENCODING #{encoding_index(h.response.encoding)}\n\n"

      # DNS shaping
      io << "/* DNS shaping. */\n"
      io << "#define HALITE_PROFILE_DNS_PRESENT #{@dns ? 1 : 0}\n"
      io << "#define HALITE_PROFILE_DNS_QTYPE #{c_string(d.qtype)}\n"
      io << "#define HALITE_PROFILE_DNS_RTYPE #{c_string(d.rtype)}\n"
      io << "#define HALITE_PROFILE_DNS_ENCODING #{encoding_index(d.encoding)}\n"
      io << "#define HALITE_PROFILE_DNS_LABEL_MAX #{d.label_max}\n"
      io << "#define HALITE_PROFILE_DNS_LABELS_PER_QUERY #{d.labels_per_query}\n"
      io << "#define HALITE_PROFILE_DNS_SID_CHARS #{d.sid_chars}\n"
      io << "#define HALITE_PROFILE_DNS_PREFIX_COUNT #{d.prefix_labels.size}\n"
      io << "#define HALITE_PROFILE_DNS_PREFIXES #{c_string_array(d.prefix_labels)}\n"
      # QTYPE fallback list (dnscat2-style): the implant advances through
      # it when a query keeps failing. Empty = the primary qtype only.
      io << "#define HALITE_PROFILE_DNS_QTYPE_COUNT #{d.qtypes.size}\n"
      io << "#define HALITE_PROFILE_DNS_QTYPES #{c_string_array(d.qtypes)}\n\n"

      # Mutual crypt
      io << "/* Mutual crypt: mode 0 xor, 1 rc4, 2 aes, 3 chacha20, 4 salsa20. */\n"
      crypt = @crypt
      io << "#define HALITE_PROFILE_CRYPT_PRESENT #{crypt_enabled? ? 1 : 0}\n"
      io << "#define HALITE_PROFILE_CRYPT_MODE #{crypt_mode_index(crypt_mode)}\n"
      io << "#define HALITE_PROFILE_CRYPT_KEY #{c_byte_array(crypt_enabled? ? crypt_key : Bytes.new(0))}\n\n"

      # Check-in mapping
      io << "/* Check-in mapping (0 = absent: whole frame). Slots carry {loc_kind, loc_name, encoding, crypt}; component -> slot index (-1 = unmapped). */\n"
      mapping = @mapping
      io << "#define HALITE_PROFILE_MAPPING_PRESENT #{mapping ? 1 : 0}\n"
      if mapping
        slots = mapped_slot_order(mapping.checkin)
        io << "#define HALITE_PROFILE_SLOT_COUNT #{slots.size}\n"
        io << "#define HALITE_PROFILE_SLOTS #{c_slot_array(slots, mapping.checkin)}\n"
        comp_indices = CHECKIN_COMPONENTS.map do |component|
          slot = mapping.checkin[component]?
          slot ? slots.index(slot.slot) || -1 : -1
        end
        io << "#define HALITE_PROFILE_COMPONENT_SLOT #{c_int_array(comp_indices)}\n"
      else
        io << "#define HALITE_PROFILE_SLOT_COUNT 0\n"
        io << "#define HALITE_PROFILE_SLOTS {{0, \"\", 0, 0}, {0, \"\", 0, 0}, {0, \"\", 0, 0}, {0, \"\", 0, 0}, {0, \"\", 0, 0}}\n"
        io << "#define HALITE_PROFILE_COMPONENT_SLOT {-1, -1, -1, -1, -1}\n"
      end

      io << "\n#endif /* HALITE_GEN_PROFILE_H */\n"
      io.to_s
    end

    # The default profile (every section absent) — today's wire. The builder
    # emits this header when a payload has no profile.
    def self.default : Profile
      Profile.new
    end

    # ---- parsing / validation ------------------------------------------------

    # Parse an operator-supplied profile value into a validated Profile.
    # *value* is the JSON object (or a string holding JSON — the raw-JSON
    # API path accepts text) or null. *kind* is the listener kind ("http",
    # "tcp", "dns", "doh"): the check-in mapping covers http (slot
    # placement) and the dns family (the one "data" stream). Raises
    # ArgumentError with an operator-readable message (the API turns that into
    # a 400). The crypt key is minted here when the crypt block is enabled and
    # no key was supplied, so the returned Profile (and its to_json) carries it.
    def self.parse(value : JSON::Any, kind : String) : Profile
      # Named-pipe pivots currently carry plaintext frames only. Accepting a
      # profile here would silently select HTTP shaping/crypt on a transport
      # for which no matching pipe-side codec exists.
      if kind == "smb"
        raise ArgumentError.new("smb listeners do not support profiles or crypt")
      end
      blob = value
      if (text = blob.as_s?)
        begin
          blob = JSON.parse(text)
        rescue JSON::ParseException
          raise ArgumentError.new("profile is not valid JSON")
        end
      end
      return Profile.default if blob.raw.nil?
      unless blob.as_h?
        raise ArgumentError.new("profile must be a JSON object or null")
      end
      canonical = normalize(blob.as_h)
      validate(canonical, kind)
      from_json(canonical.to_json)
    end

    # Lenient read for the DB column / YAML config: a stored profile is
    # canonical (normalize ran at create time), so this just re-parses;
    # any corruption yields nil (the listener then behaves as if
    # unprofiled). The rescue covers BOTH failure shapes of a corrupt
    # row: bad JSON (ParseException) and valid JSON of the wrong shape
    # (TypeCastError from the typed from_json) — the latter would
    # otherwise raise on every hot-path listener read.
    def self.from_stored(text : String?) : Profile?
      return nil unless text
      return nil if text.empty?
      from_json(text)
    rescue JSON::ParseException | TypeCastError
      nil
    end

    # CI tags owned by each check-in component (single source: wire.cr).
    # Public class method: called bare from the class-side normalizer and via
    # `self.class` from the instance-side split_components.
    def self.component_tags(component : String) : Array(UInt8)
      case component
      when "identity" then [Wire::CI_AGENT_ID, Wire::CI_KEY, Wire::CI_PAYLOAD_ID]
      when "os_info"  then [Wire::CI_OS_INFO]
      when "results"  then [Wire::CI_RESULT]
      when "uploads"  then [Wire::CI_UPLOAD]
      when "relays"   then [Wire::CI_RELAY]
      else [] of UInt8
      end
    end

    # Rewrite the accepted shorthand forms into the canonical schema and mint
    # a crypt key when needed. Operates on a plain Hash so the result can be
    # re-serialized and parsed into the typed structs.
    private def self.normalize(blob : Hash(String, JSON::Any)) : Hash(String, JSON::Any)
      out = blob.dup

      # mapping.checkin: component keys may be names or decimal CI tags;
      # values may be objects, "slot|encoding|crypt" strings or
      # [slot, encoding?, crypt?] lists — all collapse to the object form.
      if (map = out["mapping"]?) && map.as_h?
        checkin = map.as_h["checkin"]?
        unless checkin && checkin.as_h?
          raise ArgumentError.new("mapping.checkin is required when mapping is set")
        end
        normalized = {} of String => JSON::Any
        checkin.as_h.each do |key, value|
          component = component_from_key(key)
          raise ArgumentError.new("duplicate mapping for component #{component}") if normalized.has_key?(component)
          normalized[component] = normalize_slot(value, component)
        end
        rebuilt_map = {} of String => JSON::Any
        rebuilt_map["checkin"] = JSON::Any.new(normalized)
        out["mapping"] = JSON::Any.new(rebuilt_map)
      end

      # crypt.key: minted when the block is enabled and no key was supplied.
      if (c = out["crypt"]?) && c.as_h?
        ch = c.as_h.dup
        enabled = ch["enabled"]?.try &.as_bool? || false
        key = ch["key"]?
        if enabled && (key.nil? || key.as_s?.try(&.empty?))
          ch["key"] = JSON::Any.new(ProfileCrypt.random_key)
        end
        out["crypt"] = JSON::Any.new(ch)
      end

      out
    end

    private def self.component_from_key(key : String) : String
      return key if CHECKIN_COMPONENTS.includes?(key)
      # A decimal CI tag stands in for its component (16 -> uploads, ...).
      if (num = key.to_i?) && num >= 0 && num <= 255
        tag = num.to_u8
        CHECKIN_COMPONENTS.each do |component|
          return component if component_tags(component).includes?(tag)
        end
      end
      raise ArgumentError.new("unknown mapping component #{key.inspect}")
    end

    private def self.normalize_slot(value : JSON::Any, component : String) : JSON::Any
      slot : String? = nil
      encoding : String? = nil
      crypt : JSON::Any = JSON::Any.new(false)
      if value.as_h?
        oh = value.as_h
        slot = oh["slot"]?.try &.as_s?
        encoding = oh["encoding"]?.try &.as_s?
        crypt = normalize_crypt_value(oh["crypt"]?)
        unknown = oh.keys.reject { |k| {"slot", "encoding", "crypt"}.includes?(k) }
        raise ArgumentError.new("unknown mapping field #{unknown.join(", ")} for #{component}") unless unknown.empty?
      elsif value.as_s?
        parts = value.as_s.split('|')
        raise ArgumentError.new("bad mapping shorthand for #{component}") if parts.empty? || parts.size > 3 || parts.any?(&.empty?)
        slot = parts[0]?
        encoding = parts[1]?
        crypt = normalize_crypt_value(JSON::Any.new(parts[2].not_nil!)) if parts.size >= 3
      elsif value.as_a?
        arr = value.as_a
        raise ArgumentError.new("bad mapping list for #{component}") if arr.empty? || arr.size > 3
        slot = arr[0]?.try &.as_s?
        encoding = arr[1]?.try &.as_s? if arr.size >= 2
        crypt = normalize_crypt_value(arr[2]?) if arr.size >= 3
      else
        raise ArgumentError.new("mapping value for #{component} must be an object, string or list")
      end
      raise ArgumentError.new("mapping component #{component} needs a slot") unless slot && !slot.empty?
      # Canonicalize header slot names: HTTP header names are
      # case-insensitive, and "header:X" / "header:x" would otherwise be
      # two distinct slot identities that decode the SAME request header
      # (duplicate component bytes on reassembly). Validation already
      # treats them as one physical slot; the stored identity must agree.
      slot = slot.downcase if slot.starts_with?("header:")
      h = {} of String => JSON::Any
      h["slot"] = JSON::Any.new(slot)
      h["encoding"] = JSON::Any.new(encoding || "raw")
      h["crypt"] = crypt
      JSON::Any.new(h)
    end

    # crypt: false/null/absent -> false; true/"on" -> true; a mode name ->
    # that string. (The struct field is Bool | String.)
    private def self.normalize_crypt_value(value : JSON::Any?) : JSON::Any
      return JSON::Any.new(false) if value.nil?
      # NB: test the raw type, NOT `if (b = value.as_bool?)` — a JSON false
      # makes that assignment succeed but the condition falsy, and the
      # canonical form (to_json always emits explicit "crypt": false) would
      # fall through to the raise below and never re-parse.
      if value.raw.is_a?(Bool)
        return JSON::Any.new(value.as_bool)
      end
      if (s = value.as_s?)
        return JSON::Any.new(false) if s.empty? || s == "off" || s == "false"
        return JSON::Any.new(true) if s == "on" || s == "true"
        return JSON::Any.new(s)
      end
      raise ArgumentError.new("mapping crypt must be a boolean or mode name")
    end

    # Semantic validation of the canonical blob. Raises ArgumentError with an
    # operator-readable message.
    private def self.validate(blob : Hash(String, JSON::Any), kind : String) : Nil
      if (v = blob["version"]?) && v.as_i? != 1
        raise ArgumentError.new("profile version must be 1")
      end
      if (v = blob["checkin_delay"]?)
        delay = v.as_i? || raise ArgumentError.new("checkin_delay must be an integer")
        raise ArgumentError.new("checkin_delay must be 0-86400 seconds") unless (0..86400).includes?(delay)
      end
      if (v = blob["http"]?)
        validate_http(v)
      end
      if (v = blob["dns"]?)
        validate_dns(v)
      end
      if (v = blob["crypt"]?)
        validate_crypt(v)
      end
      validate_mapping(blob["mapping"]?, kind, blob["http"]?, blob["crypt"]?)
    end

    private def self.validate_http(blob : JSON::Any) : Nil
      h = blob.as_h? || raise ArgumentError.new("http must be an object")
      verb = h["verb"]?.try &.as_s? || "POST"
      raise ArgumentError.new("http.verb must be an HTTP token") unless verb.matches?(/\A[A-Za-z0-9!#$%&'*+\-.^_`|~]+\z/) && verb.size <= 16
      uri = h["uri"]?.try &.as_s? || "/api/v1/implant/checkin"
      check_uri(uri, "http.uri")
      uris = h["uris"]?.try &.as_a? || [] of JSON::Any
      raise ArgumentError.new("http.uris too many (max 64)") if uris.size > 64
      uris.each { |u| check_uri(u.as_s? || "", "http.uris") }
      hosts = h["hosts"]?.try &.as_a? || [] of JSON::Any
      raise ArgumentError.new("http.hosts too many (max 64)") if hosts.size > 64
      hosts.each do |host|
        name = host.as_s? || ""
        raise ArgumentError.new("http.hosts entries must be DNS hostnames") unless name.matches?(/\A[A-Za-z0-9.-]+\z/) && name.size <= 253
      end
      rotation = h["host_rotation"]?.try &.as_s? || "random"
      raise ArgumentError.new("http.host_rotation must be none, random or round-robin") unless {"none", "random", "round-robin"}.includes?(rotation)
      check_optional_string(h["host_header"]?, "http.host_header", 256)
      check_optional_string(h["user_agent"]?, "http.user_agent", 256)
      headers = h["headers"]?.try &.as_a? || [] of JSON::Any
      raise ArgumentError.new("http.headers too many (max 64)") if headers.size > 64
      headers.each do |header|
        hh = header.as_h? || raise ArgumentError.new("http.headers entries must be objects")
        name = hh["name"]?.try &.as_s? || ""
        raise ArgumentError.new("header names must be HTTP tokens") unless name.matches?(/\A[A-Za-z0-9!#$%&'*+\-.^_`|~]+\z/) && name.size <= 64
        check_optional_string(hh["value"]?, "header value", 1024)
        if (prob = hh["probability"]?) && !prob.raw.nil?
          p = prob.as_i? || raise ArgumentError.new("header probability must be an integer 0-100")
          raise ArgumentError.new("header probability must be 0-100") unless (0..100).includes?(p)
        end
      end
      params = h["parameters"]?.try &.as_a? || [] of JSON::Any
      raise ArgumentError.new("http.parameters too many (max 64)") if params.size > 64
      seen = Set(String).new
      params.each do |param|
        ph = param.as_h? || raise ArgumentError.new("http.parameters entries must be objects")
        name = ph["name"]?.try &.as_s? || ""
        raise ArgumentError.new("parameter names must be [A-Za-z0-9._-]") unless name.matches?(/\A[A-Za-z0-9._-]+\z/) && name.size <= 128
        raise ArgumentError.new("duplicate parameter name #{name}") unless seen.add?(name)
        check_optional_string(ph["value"]?, "parameter value", 1024)
      end
      check_optional_string(h["prepend"]?, "http.prepend", 256)
      check_optional_string(h["append"]?, "http.append", 256)
      if (v = h["data_jitter"]?)
        jitter = v.as_i? || raise ArgumentError.new("http.data_jitter must be an integer")
        raise ArgumentError.new("http.data_jitter must be 0-65535") unless (0..65535).includes?(jitter)
      end
      if (v = h["status"]?) && !v.raw.nil?
        status = v.as_i? || raise ArgumentError.new("http.status must be an integer")
        raise ArgumentError.new("http.status must be 100-599") unless (100..599).includes?(status)
      end
      # response
      resp = h["response"]?
      return unless resp
      rh = resp.as_h? || raise ArgumentError.new("http.response must be an object")
      from = rh["from"]?.try &.as_s? || "body"
      raise ArgumentError.new("http.response.from must be body, header or parameter") unless {"body", "header", "parameter"}.includes?(from)
      encoding = rh["encoding"]?.try &.as_s? || "raw"
      raise ArgumentError.new("http.response.encoding must be raw, base32, base64url or hex") unless ProfileEncoding::ENCODINGS.includes?(encoding)
      if from == "parameter"
        raise ArgumentError.new("response placement in a query parameter is not supported yet")
      end
      if from == "header"
        name = rh["name"]?.try &.as_s?
        raise ArgumentError.new("http.response.name is required for header placement") unless name && !name.empty?
        raise ArgumentError.new("header names must be HTTP tokens") unless name.matches?(/\A[A-Za-z0-9!#$%&'*+\-.^_`|~]+\z/) && name.size <= 64
        raise ArgumentError.new("header response placement requires a non-raw encoding") if encoding == "raw"
      end
    end

    private def self.check_uri(uri : String, field : String) : Nil
      raise ArgumentError.new("#{field} must start with '/'") unless uri.starts_with?('/')
      raise ArgumentError.new("#{field} must not contain '?' or '#'") if uri.includes?('?') || uri.includes?('#')
      # %{agent_id} is the only accepted template token; strip the exact
      # tokens first so a stray %{...} (unknown token) fails the charset.
      literal = uri.gsub(Profile::URI_TOKEN, "")
      raise ArgumentError.new("#{field} charset") unless literal.matches?(/\A[A-Za-z0-9\/._~%-]+\z/)
      raise ArgumentError.new("#{field} too long (max 2048)") if uri.size > 2048
    end

    private def self.check_optional_string(value : JSON::Any?, field : String, max : Int32) : Nil
      return if value.nil?
      s = value.as_s? || raise ArgumentError.new("#{field} must be a string")
      return if s.empty?
      raise ArgumentError.new("#{field} too long (max #{max})") if s.bytesize > max
      raise ArgumentError.new("#{field} must be printable ASCII") unless s.bytes.all? { |b| 0x20_u8 <= b <= 0x7E_u8 }
    end

    private def self.validate_dns(blob : JSON::Any) : Nil
      d = blob.as_h? || raise ArgumentError.new("dns must be an object")
      qtype = d["qtype"]?.try &.as_s? || "TXT"
      raise ArgumentError.new("dns.qtype must be A, AAAA, TXT, CNAME, MX or NULL") unless {"A", "AAAA", "TXT", "CNAME", "MX", "NULL"}.includes?(qtype)
      rtype = d["rtype"]?.try &.as_s? || "same"
      raise ArgumentError.new("dns.rtype must be same, A, AAAA, TXT, CNAME, MX or NULL") unless {"same", "A", "AAAA", "TXT", "CNAME", "MX", "NULL"}.includes?(rtype)
      encoding = d["encoding"]?.try &.as_s? || "base32"
      raise ArgumentError.new("dns.encoding must be one of #{ProfileEncoding::DNS_ENCODINGS.join(", ")}") unless ProfileEncoding::DNS_ENCODINGS.includes?(encoding)
      label_max = d["label_max"]?.try &.as_i? || 63
      raise ArgumentError.new("dns.label_max must be 1-63") unless (1..63).includes?(label_max)
      lpq = d["labels_per_query"]?.try &.as_i? || 3
      raise ArgumentError.new("dns.labels_per_query must be 1-16") unless (1..16).includes?(lpq)
      sid = d["sid_chars"]?.try &.as_i? || 4
      raise ArgumentError.new("dns.sid_chars must be 0-32") unless (0..32).includes?(sid)
      prefixes = d["prefix_labels"]?.try &.as_a? || [] of JSON::Any
      raise ArgumentError.new("dns.prefix_labels too many (max 8)") if prefixes.size > 8
      prefixes.each do |p|
        name = p.as_s? || ""
        raise ArgumentError.new("dns.prefix_labels entries must be DNS labels") unless name.matches?(/\A[A-Za-z0-9-]+\z/) && name.size <= 63
      end
      qtypes = d["qtypes"]?.try &.as_a? || [] of JSON::Any
      raise ArgumentError.new("dns.qtypes too many (max 8)") if qtypes.size > 8
      qtypes.each do |q|
        name = q.as_s? || ""
        raise ArgumentError.new("dns.qtypes entries must be A, AAAA, TXT, CNAME, MX or NULL") unless {"A", "AAAA", "TXT", "CNAME", "MX", "NULL"}.includes?(name)
      end
    end

    private def self.validate_crypt(blob : JSON::Any) : Nil
      c = blob.as_h? || raise ArgumentError.new("crypt must be an object")
      mode = c["mode"]?.try &.as_s? || "aes"
      raise ArgumentError.new("crypt.mode must be one of #{ProfileCrypt::MODES.join(", ")}") unless ProfileCrypt::MODES.includes?(mode)
      if (key = c["key"]?) && !key.raw.nil?
        # as_s? (not as_s.not_nil!) after the guard: a non-string key
        # ({"key": 5}) is a 400 here, not a TypeCastError 500.
        key_text = key.as_s? || raise ArgumentError.new("crypt key must be a string")
        unless key_text.empty?
          raise ArgumentError.new("crypt key must be 64 hex characters") unless key_text.matches?(/\A[0-9a-fA-F]{64}\z/)
        end
      end
    end

    # The DNS-family transports ("dns" UDP and "doh" RFC 8484) share the
    # one label-stream mapping: their check-in mapping slots are all
    # "data", ridden by the dns envelope codec.
    def self.dns_family?(kind : String) : Bool
      kind == "dns" || kind == "doh"
    end

    private def self.validate_mapping(blob : JSON::Any?, kind : String, http : JSON::Any?, crypt_blob : JSON::Any?) : Nil
      return unless blob
      raise ArgumentError.new("check-in mapping requires an http, dns or doh listener") unless {"http", "dns", "doh"}.includes?(kind)
      map = blob.as_h? || raise ArgumentError.new("mapping must be an object")
      checkin = map["checkin"]?.try &.as_h? || raise ArgumentError.new("mapping.checkin is required")
      missing = CHECKIN_COMPONENTS.reject { |c| checkin.has_key?(c) }
      raise ArgumentError.new("mapping.checkin must map all five components (missing: #{missing.join(", ")})") unless missing.empty?
      extra = checkin.keys.reject { |k| CHECKIN_COMPONENTS.includes?(k) }
      raise ArgumentError.new("unknown mapping component #{extra.join(", ")}") unless extra.empty?

      # Static header/param names a slot must not collide with.
      static_headers = Set(String).new
      static_params = Set(String).new
      if (hh = http.try &.as_h?)
        hh["headers"]?.try &.as_a?.try &.each do |header|
          next unless (h = header.as_h?)
          static_headers.add((h["name"]?.try &.as_s? || "").downcase)
        end
        hh["parameters"]?.try &.as_a?.try &.each do |param|
          next unless (p = param.as_h?)
          static_params.add(p["name"]?.try &.as_s? || "")
        end
      end

      # Per-slot consistency: distinct physical slots, no collision with
      # static names, and components sharing a slot agree on (encoding, crypt).
      slot_spec = {} of String => {String, String} # physical key -> {encoding, crypt}
      CHECKIN_COMPONENTS.each do |component|
        entry = checkin[component].as_h? || raise ArgumentError.new("mapping.#{component} must be an object")
        loc = entry["slot"]?.try &.as_s? || raise ArgumentError.new("mapping.#{component} needs a slot")
        encoding = entry["encoding"]?.try &.as_s? || "raw"
        crypt = entry["crypt"]? || JSON::Any.new(false)
        raise ArgumentError.new("mapping.#{component} encoding must be one of #{ProfileEncoding::ENCODINGS.join(", ")}") unless ProfileEncoding::ENCODINGS.includes?(encoding)
        phys = check_slot_grammar(loc, component, kind)
        # DNS-family mapped mode: every component rides the ONE label
        # stream, so the envelope codec (dns.encoding) and the
        # profile-level crypt own the transform chain — per-slot
        # encoding/crypt would be ambiguous.
        if dns_family?(kind)
          raise ArgumentError.new("dns mapping slots must use the raw encoding (the dns envelope codec owns the stream)") unless encoding == "raw"
          raise ArgumentError.new("dns mapping slots ride the profile-level crypt, not per-slot crypt") if canonical_crypt(crypt) != "false"
        end
        if (phys.starts_with?("header:") && static_headers.includes?(phys["header:".bytesize..])) ||
           (phys.starts_with?("parameter:") && static_params.includes?(phys["parameter:".bytesize..]))
          raise ArgumentError.new("mapping slot #{loc} collides with a static header/parameter")
        end
        # A string slot crypt names a crypt mode (true = the profile's
        # global mode): require a known mode. Codegen indexes
        # ProfileCrypt::MODES with it (`.not_nil!`) and the decode path
        # raises on an unknown mode, so a typo like "rc5" would
        # otherwise break EVERY payload build for the listener and every
        # shaped check-in — a persistent outage instead of a 400 here.
        if (mode = crypt.as_s?) && !ProfileCrypt::MODES.includes?(mode)
          raise ArgumentError.new("mapping.#{component} crypt mode must be one of #{ProfileCrypt::MODES.join(", ")}")
        end
        normalized_crypt = canonical_crypt(crypt)
        if normalized_crypt != "false" && !crypt_section_enabled(crypt_blob)
          raise ArgumentError.new("mapping.#{component} uses crypt but the profile crypt section is absent or disabled")
        end
        if (prev = slot_spec[phys]?)
          if prev[0] != encoding || prev[1] != normalized_crypt
            raise ArgumentError.new("components sharing slot #{loc} must have identical encoding and crypt")
          end
        else
          slot_spec[phys] = {encoding, normalized_crypt}
        end
      end
    end

    # The crypt section's enabled flag (absent section => disabled).
    private def self.crypt_section_enabled(crypt : JSON::Any?) : Bool
      return false unless (c = crypt.try &.as_h?)
      c["enabled"]?.try &.as_bool? || false
    end

    # Validate a slot location string and return its physical identity: a
    # case-normalized key ("body", "header:<name lowercased>",
    # "parameter:<name>", "data") used for collision + consistency checks.
    # DNS-family listeners only have the one stream slot.
    private def self.check_slot_grammar(loc : String, component : String, kind : String) : String
      if dns_family?(kind)
        raise ArgumentError.new("dns mapping.#{component} slot must be 'data' (the label stream)") unless loc == "data"
        "data"
      elsif loc == "body"
        "body"
      elsif loc.starts_with?("header:")
        name = loc["header:".bytesize..]
        raise ArgumentError.new("mapping.#{component} header name must be an HTTP token") unless name.matches?(/\A[A-Za-z0-9!#$%&'*+\-.^_`|~]+\z/) && name.size <= 64
        "header:#{name.downcase}"
      elsif loc.starts_with?("parameter:")
        name = loc["parameter:".bytesize..]
        raise ArgumentError.new("mapping.#{component} parameter name must be [A-Za-z0-9._-]") unless name.matches?(/\A[A-Za-z0-9._-]+\z/) && name.size <= 64
        "parameter:#{name}"
      else
        raise ArgumentError.new("mapping.#{component} slot must be 'body', 'header:<Name>' or 'parameter:<name>'")
      end
    end

    # A crypt value reduced to a comparable token (false / true / mode name).
    private def self.canonical_crypt(value : JSON::Any) : String
      if (b = value.as_bool?)
        b ? "true" : "false"
      elsif (s = value.as_s?)
        s
      else
        "false"
      end
    end

    # ---- C-header helpers ----------------------------------------------------

    private def c_string(value : String) : String
      String.build do |io|
        io << '"'
        value.each_char do |c|
          case c
          when '"'  then io << "\\\""
          when '\\' then io << "\\\\"
          else
            if c.ord < 0x20 || c.ord > 0x7E
              io << sprintf("\\%03o", c.ord) # octal: unambiguous in C strings
            else
              io << c
            end
          end
        end
        io << '"'
      end
    end

    private def c_string_array(items : Array(String)) : String
      return "{\"\"}" if items.empty? # one dummy; COUNT governs iteration
      "{" + items.join(", ") { |i| c_string(i) } + "}"
    end

    private def c_int_array(items : Array(Int32)) : String
      "{" + items.join(", ") { |i| i.to_s } + "}"
    end

    private def c_byte_array(bytes : Bytes) : String
      return "{0}" if bytes.empty?
      "{" + bytes.join(", ") { |b| sprintf("0x%02x", b) } + "}"
    end

    private def c_slot_array(slots : Array(String), checkin : Hash(String, ProfileCheckinSlot)) : String
      return "{{0, \"\", 0, 0}}" if slots.empty?
      "{" + slots.map { |loc|
        slot = checkin.values.find { |s| s.slot == loc }.not_nil!
        kind = loc == "body" ? 0 : (loc == "data" ? 3 : (loc.starts_with?("header:") ? 1 : 2))
        name = (loc == "body" || loc == "data") ? "" : (loc.includes?(':') ? loc[loc.index(':').not_nil! + 1..] : "")
        "{#{kind}, #{c_string(name)}, #{encoding_index(slot.encoding)}, #{slot_crypt_index(slot)}}"
      }.join(", ") + "}"
    end

    private def slot_crypt_index(slot : ProfileCheckinSlot) : Int32
      c = slot.crypt
      if c.is_a?(String)
        ProfileCrypt::MODES.index(c).not_nil! + 1
      elsif c == true
        -1 # "use the profile's global mode" — resolved by the implant
      else
        0
      end
    end

    private def host_rotation_index(rotation : String) : Int32
      case rotation
      when "none" then 0
      when "random" then 1
      when "round-robin" then 2
      else 1
      end
    end

    private def resp_from(h : ProfileHttp) : String
      h.response.from
    end

    private def response_from_index(from : String) : Int32
      case from
      when "body" then 0
      when "header" then 1
      when "parameter" then 2
      else 0
      end
    end

    private def encoding_index(encoding : String) : Int32
      ProfileEncoding::ENCODINGS.index(encoding) || 0
    end

    private def crypt_mode_index(mode : String) : Int32
      ProfileCrypt::MODES.index(mode) || 0
    end
  end
end