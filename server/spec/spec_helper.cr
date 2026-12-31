require "spec"
require "http/client"
require "../src/server"

module Halite
  TEST_PORT = 39_321
  # Ports the specs hand to listeners (dedicated sockets next to the main
  # one). Kept clear of TEST_PORT so a leaked socket can't collide.
  TEST_LISTENER_PORT  = 39_322
  TEST_LISTENER_PORT2 = 39_323
  # Dedicated ports for DNS-listener specs (UDP bind + rebind checks).
  TEST_DNS_PORT  = 39_324
  TEST_DNS_PORT2 = 39_325
  # Dedicated ports for the DoH listener specs (HTTP bind; the TLS variant
  # rebinds the second one with a generated self-signed cert).
  TEST_DOH_PORT  = 39_357
  TEST_DOH_PORT2 = 39_358
  # Dedicated ports for the HTTPS-listener specs (http listeners bound
  # with TLS: the generated-cert and the operator-supplied variants).
  TEST_HTTPS_PORT  = 39_366
  TEST_HTTPS_PORT2 = 39_367
  # Dedicated port for the raw-tcp listener spec (bare-frame socket).
  TEST_TCP_PORT = 39_326
  # Dedicated port for the pivot relay spec (same raw-tcp socket shape).
  TEST_TCP_PORT2 = 39_327
  # Dedicated ports for the malleable-profile spec (kept clear of the
  # dns_spec listener records, which occupy 39330-39339). The profile
  # specs bind real HTTP listener sockets here.
  TEST_PROFILE_PORT  = 39_340
  TEST_PROFILE_PORT2 = 39_341
  # Ports for the payload-hosting specs (the second HTTP surface): the
  # seeded/default one and the rebind target.
  TEST_HOSTING_PORT  = 39_328
  TEST_HOSTING_PORT2 = 39_329
  TEST_TOKEN = "test-token"
  # The users-section bootstrap account of the spec server (see
  # Settings#ensure_bootstrap). Credentials are fixed so login specs can
  # use them; the API key stays TEST_TOKEN (bootstrap reuses it).
  TEST_ADMIN_USER     = "admin"
  TEST_ADMIN_PASSWORD = "spec-admin-pass"

  # True when payload builds run against the stub "implant" tree instead of
  # the real one (no mingw toolchain on this machine). Specs branch on this
  # for artifact assertions.
  @@stub_implant = false

  def self.stub_implant? : Bool
    @@stub_implant
  end

  # Creates a uniquely-named empty directory under the system temp dir.
  # (File.tempname only generates the name; nothing exists on disk yet.)
  private def self.temp_dir(prefix : String) : String
    path = File.tempname(prefix)
    Dir.mkdir(path)
    path
  end

  # Agents appear when an implant first checks in with a server-built payload
  # (register_from_payload); specs that need a bare agent as setup go straight
  # to the store.
  def self.provision_agent(name : String, listener_id : String? = nil) : Agent
    store.create_agent(name, listener_id: listener_id)
  end

  # Picks the implant tree payload builds compile against: the REAL repo tree
  # when the mingw cross-toolchain is present (the server genuinely builds the
  # implant inside the specs, exactly like production), otherwise a stub tree
  # whose Makefile fabricates the artifact (recording the compiler it was
  # given) so specs still run without a toolchain.
  private def self.implant_tree_for_specs : String
    repo_implant = File.expand_path(File.join(__DIR__, "..", "..", "implant"))
    real = File.file?(File.join(repo_implant, "src", "main.c")) &&
           File.file?(File.join(repo_implant, "Makefile")) &&
           !Process.find_executable("make").nil? &&
           !Process.find_executable("x86_64-w64-mingw32-gcc").nil? &&
           !Process.find_executable("i686-w64-mingw32-gcc").nil?
    return repo_implant if real

    @@stub_implant = true
    implant_dir = temp_dir("halite_implant")
    # Stub Makefile: fabricates the artifact, recording the compiler it was
    # given so specs can assert the arch -> compiler wiring. Mirrors the real
    # tree's two targets: the default (exe) and `pic` (the bin blob).
    makefile = String.build do |io|
      io << "OUT ?= geode.exe\n"
      io << "PIC_OUT ?= geode.bin\n"
      io << "$(OUT):\n"
      io << "\tmkdir -p $(dir $(OUT))\n"
      io << "\tprintf '%s' \"$(CC)\" > $(OUT)\n"
      io << "pic: $(PIC_OUT)\n"
      io << "$(PIC_OUT):\n"
      io << "\tmkdir -p $(dir $(PIC_OUT))\n"
      io << "\tprintf '%s' \"$(CC)\" > $(PIC_OUT)\n"
    end
    File.write(File.join(implant_dir, "Makefile"), makefile)
    implant_dir
  end

  # Boots the full server (routes + middleware) on a loopback port with a
  # known token. Runs once per spec process.
  def self.test_boot
    config = Config.new(
      bind: "127.0.0.1",
      port: TEST_PORT,
      db_path: File.tempname("halite_spec"),
      api_token: TEST_TOKEN,
      admin_user: TEST_ADMIN_USER,
      admin_password: TEST_ADMIN_PASSWORD,
      checkin_task_limit: 4,
      implant_dir: implant_tree_for_specs,
      build_dir: temp_dir("halite_builds"),
      mcp: true,
      # The hosting settings row seeds from this on the first run, so the
      # specs get their own port instead of the production default.
      hosting_bind: "127.0.0.1",
      hosting_port: TEST_HOSTING_PORT,
    )
    setup(config)
    spawn do
      Kemal.run(nil, [] of String, false)
    end
    60.times do
      begin
        response = HTTP::Client.get("http://127.0.0.1:#{TEST_PORT}/api/v1/health")
        return if response.status_code == 200
      rescue IO::Error
        # not up yet
      end
      sleep 25.milliseconds
    end
    raise "test server did not come up on port #{TEST_PORT}"
  end
end

Halite.test_boot