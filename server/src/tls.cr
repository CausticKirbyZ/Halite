require "openssl"

module Halite
  # libcrypto/libssl bindings for self-signed certificate generation.
  # Crystal 1.x's OpenSSL module carries no PKey/X509-signing surface
  # (only Cipher/Digest/SSL::Context), so the generation calls live here
  # against the same libraries the stdlib links (the link attributes
  # mirror LibCrypto/LibSSL's). The prototypes mirror
  # <openssl/x509.h>, <openssl/evp.h>, <openssl/pem.h> and
  # <openssl/bio.h>; types LibCrypto already declares are reused, the
  # rest are opaque pointers local to this block.
  # Pointer-level convention (the stdlib's): a C struct-pointer/HANDLE
  # (T*) is a bare alias (T = Void*), a C pointer-to-pointer (T**) is
  # the alias starred (T*). So `ppkey : EVP_PKEY*` below is C's
  # `EVP_PKEY **`, and a return of `X509` is C's `X509 *`.
  # Only the functions LibCrypto/LibSSL do not already bind live here
  # (a duplicate binding is a redefinition error); X509/X509_NAME/EVP_MD
  # handles are LibCrypto's, the ASN.1/PKEY/BIO handles are declared
  # locally. The prototypes mirror <openssl/x509.h>, <openssl/evp.h>,
  # <openssl/pem.h> and <openssl/bio.h>.
  # Pointer-level convention (the stdlib's): a C struct-pointer/HANDLE
  # (T*) is a bare alias (T = Void*), a C pointer-to-pointer (T**) is
  # the alias starred (T*). So `ppkey : EVP_PKEY*` below is C's
  # `EVP_PKEY **`, and a return of `ASN1_INTEGER` is C's `ASN1_INTEGER *`.
  @[Link("ssl")]
  @[Link("crypto")]
  lib TlsLib
    type ASN1_INTEGER = Void*
    type ASN1_TIME = Void*
    type BIO = Void*
    type EVP_PKEY = Void*
    type EVP_PKEY_CTX = Void*

    fun x509_set_version = X509_set_version(x : LibCrypto::X509, version : Int64) : Int32
    fun x509_get_serial_number = X509_get_serialNumber(x : LibCrypto::X509) : ASN1_INTEGER
    fun asn1_integer_set_uint64 = ASN1_INTEGER_set_uint64(a : ASN1_INTEGER, v : UInt64) : Int32
    fun x509_set_issuer_name = X509_set_issuer_name(x : LibCrypto::X509, name : LibCrypto::X509_NAME) : Int32
    # X509_time_adj_ex(NULL, days, 0, NULL) mints a fresh ASN1_TIME of
    # now+days. The day-based offset is the version-stable form: 4.x
    # redefined X509_gmtime_adj's offset as SECONDS (verified: 3650 gave
    # +3650s), while X509_time_adj_ex's signature has been stable since
    # 1.1.0.
    fun x509_time_adj_ex = X509_time_adj_ex(s : ASN1_TIME, offset_day : Int32,
                                            offset_sec : Int64,
                                            in_tm : Void*) : ASN1_TIME
    fun x509_set1_not_before = X509_set1_notBefore(x : LibCrypto::X509, tm : ASN1_TIME) : Int32
    fun x509_set1_not_after = X509_set1_notAfter(x : LibCrypto::X509, tm : ASN1_TIME) : Int32
    fun x509_set_pubkey = X509_set_pubkey(x : LibCrypto::X509, pkey : EVP_PKEY) : Int32
    fun x509_sign = X509_sign(x : LibCrypto::X509, pkey : EVP_PKEY, md : LibCrypto::EVP_MD) : Int32

    # EVP_PKEY keygen (RSA via the keygen context; EVP_PKEY_RSA is the
    # NID_rsaEncryption value, 6).
    fun evp_pkey_ctx_new_id = EVP_PKEY_CTX_new_id(id : Int32, engine : Void*) : EVP_PKEY_CTX
    fun evp_pkey_keygen_init = EVP_PKEY_keygen_init(ctx : EVP_PKEY_CTX) : Int32
    fun evp_pkey_ctx_set_rsa_keygen_bits = EVP_PKEY_CTX_set_rsa_keygen_bits(ctx : EVP_PKEY_CTX, bits : Int32) : Int32
    fun evp_pkey_keygen = EVP_PKEY_keygen(ctx : EVP_PKEY_CTX, ppkey : EVP_PKEY*) : Int32
    fun evp_pkey_ctx_free = EVP_PKEY_CTX_free(ctx : EVP_PKEY_CTX)
    fun evp_pkey_free = EVP_PKEY_free(pkey : EVP_PKEY)

    fun bio_new_file = BIO_new_file(filename : UInt8*, mode : UInt8*) : BIO
    fun bio_free_all = BIO_free_all(bio : BIO)
    fun pem_write_bio_x509 = PEM_write_bio_X509(bio : BIO, x : LibCrypto::X509) : Int32
    fun pem_write_bio_private_key = PEM_write_bio_PrivateKey(bio : BIO, pkey : EVP_PKEY,
                                  cipher : Void*, kstr : Void*, klen : Int32,
                                  cb : Void*, u : Void*) : Int32

    fun ssl_ctx_check_private_key = SSL_CTX_check_private_key(ctx : LibSSL::SSLContext) : Int32
  end

  # Self-signed certificate generation for HTTPS listeners (docs/protocol.md
  # "HTTPS listeners"). An http listener may carry a certificate instead of
  # plain HTTP; the operator either supplies paths (tls_cert/tls_key, the
  # same columns the doh https path uses) or has the server mint a pair on
  # the spot (.generate). Generated PEMs land in Config#tls_dir
  # (<db dir>/tls) under a random name and their paths are stored on the
  # listener row — from then on a generated pair IS an operator-supplied
  # pair as far as the bind path is concerned (ListenerManager just loads
  # whatever paths the row carries).
  #
  # Generated certs are CN=<listener host>, RSA-2048, self-signed, valid
  # ten years. They exist for ENCRYPTION, not authentication: the implant's
  # https check-in path skips chain validation (there is no chain — every
  # generated cert is its own root), so a MITM with a valid-looking cert
  # still decrypts. An operator who needs authentication supplies a real
  # chain; the implant side is the same code either way.
  module Tls
    RSA_BITS       = 2048
    VALIDITY_DAYS  = 3650 # ten years: a listener outlives most deployments
    NOT_BEFORE_PAD = 1    # a day of slack for clock skew on either side

    struct Pair
      getter cert : String
      getter key : String

      def initialize(@cert, @key)
      end
    end

    # Mints a self-signed RSA key pair + X509 certificate for *host* and
    # writes the PEM files into *dir* (created if missing). File names are
    # random (not listener-id derived): the id is minted inside
    # Store#create_listener, after the API has already resolved the TLS
    # fields, and a random name keeps re-seeding (config-file reapply) from
    # overwriting a pair another row still points at.
    def self.generate(host : String, dir : String) : Pair
      Dir.mkdir_p(dir)
      key = rsa_keygen
      cert = self_signed(host, key)
      cert_path = File.join(dir, "tls-#{Random::Secure.hex(16)}.crt")
      key_path = File.join(dir, "tls-#{Random::Secure.hex(16)}.key")
      begin
        write_pem(cert_path) { |bio| TlsLib.pem_write_bio_x509(bio, cert) }
        write_pem(key_path, secret: true) { |bio| TlsLib.pem_write_bio_private_key(bio, key, nil, nil, 0, nil, nil) }
      ensure
        LibCrypto.x509_free(cert)
        TlsLib.evp_pkey_free(key)
      end
      Pair.new(cert_path, key_path)
    end

    # Validates an operator-supplied cert/key pair the way the bind path
    # will use it: both files exist and are readable, and they load into a
    # server SSL context whose key matches the certificate (a mismatched
    # pair would otherwise only fail at handshake time, per connection).
    # Returns an error message, or nil when the pair is acceptable.
    def self.validate_pair(cert : String, key : String) : String?
      [{name: "tls_cert", path: cert}, {name: "tls_key", path: key}].each do |field|
        path = field[:path]
        unless File.exists?(path)
          return "#{field[:name]} not found: #{path}"
        end
        unless File::Info.readable?(path)
          return "#{field[:name]} not readable: #{path}"
        end
      end
      begin
        context = OpenSSL::SSL::Context::Server.new
        context.certificate_chain = cert
        context.private_key = key
        unless TlsLib.ssl_ctx_check_private_key(context.to_unsafe) == 1
          return "tls_key does not match tls_cert"
        end
      rescue OpenSSL::Error
        return "tls_cert/tls_key are not a valid certificate/key pair"
      end
      nil
    end

    # Best-effort removal of a listener's generated pair on delete: only
    # files that live under *dir* are touched (an operator-supplied path
    # belongs to the operator, wherever it points).
    def self.remove_generated(cert : String?, key : String?, dir : String) : Nil
      prefix = dir.ends_with?(File::SEPARATOR) ? dir : dir + File::SEPARATOR
      [cert, key].compact.each do |path|
        next unless path.starts_with?(prefix)
        begin
          File.delete(path) if File.exists?(path)
        rescue
          # best effort: the row is gone either way
        end
      end
    end

    private def self.rsa_keygen : TlsLib::EVP_PKEY
      ctx = TlsLib.evp_pkey_ctx_new_id(6, nil) # EVP_PKEY_RSA = NID_rsaEncryption
      raise OpenSSL::Error.new("EVP_PKEY_CTX_new_id") if ctx.null?
      begin
        raise OpenSSL::Error.new("EVP_PKEY_keygen_init") unless TlsLib.evp_pkey_keygen_init(ctx) == 1
        raise OpenSSL::Error.new("EVP_PKEY_CTX_set_rsa_keygen_bits") unless TlsLib.evp_pkey_ctx_set_rsa_keygen_bits(ctx, RSA_BITS) == 1
        # EVP_PKEY_keygen READS *ppkey before writing it (a non-NULL slot
        # takes OpenSSL's reuse-existing-key path), so the slot must start
        # out NULL: `uninitialized` plus an explicit clear, never a bare
        # declaration — a garbage stack slot derails the call into a
        # segfault inside libcrypto.
        pkey = uninitialized TlsLib::EVP_PKEY
        pointerof(pkey).clear
        generated = TlsLib.evp_pkey_keygen(ctx, pointerof(pkey))
        raise OpenSSL::Error.new("EVP_PKEY_keygen") unless generated == 1 && !pkey.null?
        pkey
      ensure
        TlsLib.evp_pkey_ctx_free(ctx)
      end
    end

    private def self.self_signed(host : String, key : TlsLib::EVP_PKEY) : LibCrypto::X509
      cert = LibCrypto.x509_new
      raise OpenSSL::Error.new("X509_new") if cert.null?
      # v3 certificate, random positive 63-bit serial.
      raise OpenSSL::Error.new("X509_set_version") unless TlsLib.x509_set_version(cert, 2_i64) == 1
      serial_bytes = Random::Secure.random_bytes(8)
      serial = IO::ByteFormat::LittleEndian.decode(UInt64, serial_bytes) & 0x7fff_ffff_ffff_ffff_u64
      serial_ptr = TlsLib.x509_get_serial_number(cert)
      raise OpenSSL::Error.new("ASN1_INTEGER_set") if serial_ptr.null? || TlsLib.asn1_integer_set_uint64(serial_ptr, serial) != 1
      # CN = the listener's bind host (validated charset: letters, digits,
      # dot, colon, bracket, dash, underscore — always ASCII). Self-signed:
      # issuer == subject. No SAN extension: generated certs are only ever
      # consumed by the implant's validation-skipping https path (see the
      # module comment), and a CN-only cert is still accepted by curl -k /
      # OpenSSL clients that fall back to CN.
      name = OpenSSL::X509::Name.new
      name.add_entry "CN", host
      raise OpenSSL::Error.new("X509_set_subject_name") unless LibCrypto.x509_set_subject_name(cert, name.to_unsafe) == 1
      raise OpenSSL::Error.new("X509_set_issuer_name") unless TlsLib.x509_set_issuer_name(cert, name.to_unsafe) == 1
      # Validity: yesterday through ten years out.
      not_before = TlsLib.x509_time_adj_ex(nil, -NOT_BEFORE_PAD, 0_i64, nil)
      not_after = TlsLib.x509_time_adj_ex(nil, VALIDITY_DAYS, 0_i64, nil)
      raise OpenSSL::Error.new("X509_time_adj_ex") if not_before.null? || not_after.null?
      raise OpenSSL::Error.new("X509_set1_notBefore") unless TlsLib.x509_set1_not_before(cert, not_before) == 1
      raise OpenSSL::Error.new("X509_set1_notAfter") unless TlsLib.x509_set1_not_after(cert, not_after) == 1
      raise OpenSSL::Error.new("X509_set_pubkey") unless TlsLib.x509_set_pubkey(cert, key) == 1
      # X509_sign returns 1 on the older trees but the signature SIZE on
      # 4.x — any positive return is success, zero is failure.
      raise OpenSSL::Error.new("X509_sign") unless TlsLib.x509_sign(cert, key, LibCrypto.evp_sha256) > 0
      cert
    end

    # Writes a PEM file through a fresh BIO (the writer block decides which
    # PEM record lands). The private key file is 0600 like every other
    # secret on disk.
    private def self.write_pem(path : String, secret : Bool = false, &)
      bio = TlsLib.bio_new_file(path.to_unsafe, "w".to_unsafe)
      raise OpenSSL::Error.new("BIO_new_file(#{path})") if bio.null?
      ok = yield bio
      TlsLib.bio_free_all(bio)
      raise OpenSSL::Error.new("PEM_write(#{path})") unless ok == 1
      File.chmod(path, 0o600) if secret
    end
  end
end