require "./spec_helper"

# KAT verification for the sleep-mask ciphers (implant/src/sleep_cipher.c),
# the method the mask axis ships under: the spec compiles the module
# natively together with the rig (implant/tools/ciphertest.c) and runs
# it - no Windows, no mingw, just the host cc.
#
# Every vector the rig pins comes from an INDEPENDENT source, never
# from this implementation:
#
#   AES-256 block      FIPS-197 example (key 000102...1f) + one
#                      different-key vector cross-checked against
#                      python cryptography (OpenSSL backend)
#   AES-256-CTR pass   the pass layout (12-byte zero nonce + BE32
#                      counter from 0) pinned against OpenSSL CTR with
#                      a 16-byte zero IV. Regenerate with:
#                        python3 -c 'from cryptography.hazmat.primitives \
#                          .iphers import Cipher, algorithms, modes; \
#                          c = Cipher(algorithms.AES(bytes(range(32))), \
#                          modes.CTR(bytes(16))).encryptor(); \
#                          print((c.update(bytes(128)) + c.finalize()).hex())'
#   ChaCha20           RFC 8439 section 2.3.2 block vector + the
#                      zero-nonce counter-0 pass keystream (also
#                      cross-checked against python cryptography)
#   Salsa20            ECRYPT verified vectors as carried by the Linux
#                      kernel (crypto/testmgr.h, "Set 3, vector 27");
#                      the kernel maps the IV to state[6..7] and keeps
#                      the counter in state[8..9] from 0 - the layout
#                      this module uses. Additionally diffed against
#                      the kernel's own salsa20_block over 10000
#                      randomized keys/nonces/counters (all identical).
#   pass behavior      mask-then-unmask identity over a range with an
#                      exclusion hole, for every mode, plus the exact
#                      single-byte XOR behavior.
SLEEP_CIPHER_SRC = File.expand_path(
  File.join(__DIR__, "..", "..", "implant", "src", "sleep_cipher.c"))
CIPHERTEST_SRC = File.expand_path(
  File.join(__DIR__, "..", "..", "implant", "tools", "ciphertest.c"))

describe "sleep cipher KATs" do
  it "compile and pass every known-answer vector" do
    File.file?(SLEEP_CIPHER_SRC).should be_true
    File.file?(CIPHERTEST_SRC).should be_true

    cc = Process.find_executable("cc")
    if cc.nil?
      pending! "no host cc for the native KAT rig"
    end

    # Build the rig into a unique temp path (core stdlib only - no
    # Dir.mktmpdir dependency); best-effort cleanup afterwards.
    bin = File.join(ENV["TMPDIR"]? || "/tmp",
                    "halite_ciphertest-#{Random::Secure.hex(8)}")
    begin
      # Process.run captures through IO (no :string form); memory buffers
      # give the same error/output strings the messages expect.
      compile_out = IO::Memory.new
      compile_err = IO::Memory.new
      compile_status = Process.run(cc, [
        "-std=c11", "-O1", "-Wall", "-Wextra",
        "-I" + File.dirname(SLEEP_CIPHER_SRC),
        CIPHERTEST_SRC, SLEEP_CIPHER_SRC, "-o", bin,
      ], output: compile_out, error: compile_err)
      fail "KAT rig failed to compile:\n#{compile_err}" unless compile_status.success?

      run_out = IO::Memory.new
      run_err = IO::Memory.new
      run_status = Process.run(bin, output: run_out, error: run_err)
      fail "KAT vectors failed (rig output):\n#{run_out}#{run_err}" unless run_status.success?
      run_out.to_s.should contain "ALL OK"
    ensure
      File.delete?(bin)
    end
  end

  it "keep the in-window cipher functions mask_-prefixed (exclusion invariant)" do
    # The PIC link sorts .text$* alphabetically (implant/tools/geode.ld),
    # so every function that runs WHILE the image is encrypted must carry
    # the mask_* prefix - sleep_cipher_exclusion's hole is built around
    # exactly those. Pin the invariant at the source level: every
    # noinline definition is mask_-prefixed, and the four in-window
    # functions are the pinned names.
    src = File.read(SLEEP_CIPHER_SRC)

    noinline = src.scan(/__attribute__\(\(noinline\)\)\s*\n\s*\w+/)
    noinline.should_not be_empty
    noinline.map { |d| d[0].lines.last.strip }.each do |name|
      name.starts_with?("mask_").should be_true
    end

    # The load-bearing helpers must be forced into their caller (no
    # section of their own, so nothing unprefixed can escape the hole).
    # (m = multiline: ^ anchors each line, not just the file start.)
    src.scan(/^static inline __attribute__\(\(always_inline\)\)/m).size.should eq 2

    %w[mask_cipher_pass mask_aes_block mask_chacha20_block mask_salsa20_block]
      .each do |name|
      src.should match(/noinline\)\)\s*\n\s*#{name}\(/)
    end
  end
end
