require "crypto/subtle"
require "http/server"
require "log"
require "openssl"
require "./models"
require "./builder"
require "./settings"

module Halite
  # Constant-time comparison of two secret strings over fixed-length
  # SHA-256 digests: a remote timing analysis cannot walk the token byte
  # by byte (the raw compare short-circuits on the first difference).
  def self.constant_time_secret_equals?(a : String, b : String) : Bool
    digest_a = OpenSSL::Digest.new("SHA256").tap { |d| d.update(a.to_slice) }.hexfinal
    digest_b = OpenSSL::Digest.new("SHA256").tap { |d| d.update(b.to_slice) }.hexfinal
    Crypto::Subtle.constant_time_compare(digest_a, digest_b)
  end
  # Answers one GET on the payload-hosting socket (docs/protocol.md
  # "Payload hosting"):
  #
  #   GET http://<hosting bind>:<hosting port>/<path>?payload_id=<id>[&token=<t>]
  #
  # The response is the built artifact itself — the same bytes the GUI
  # downloads (shared helper write_payload_artifact, routes.cr). The
  # current path/token are read from the settings row on EVERY request,
  # so client edits apply without a rebind; only the bind address/port
  # need one (the socket is bound to them). Everything else 404s: this is
  # a one-route surface.
  class PayloadHostingHandler
    include HTTP::Handler

    def call(context : HTTP::Server::Context)
      request = context.request
      hosting = Halite.settings.hosting

      # Path gate first: anything off the configured path is a plain 404
      # (the hosting port has no other routes to enumerate).
      unless hosting && request.path == hosting.path
        respond_error(context, 404, "not found")
        return
      end

      unless request.method == "GET"
        respond_error(context, 405, "method not allowed")
        return
      end

      # Optional token gate: empty token = open; otherwise the request
      # must present the configured value as ?token= (constant-time
      # compare — see constant_time_secret_equals?).
      token = hosting.token
      unless token.empty?
        given = request.query_params["token"]?
        unless given && Halite.constant_time_secret_equals?(given, token)
          respond_error(context, 401, "unauthorized")
          return
        end
      end

      raw_id = request.query_params["payload_id"]?
      id = raw_id.to_i64? if raw_id
      unless id
        respond_error(context, 400, "payload_id is required")
        return
      end

      payload = Halite.store.payload(id)
      unless payload
        respond_error(context, 404, "payload not found")
        return
      end

      # Optional loader_id: render the loader template around the blob
      # instead of streaming the raw artifact (docs/protocol.md "Loaders"):
      #   GET ...?payload_id=1&loader_id=2
      if (raw_loader = request.query_params["loader_id"]?)
        loader_id = raw_loader.to_i64?
        unless loader_id
          respond_error(context, 400, "loader_id must be an integer")
          return
        end
        loader = Halite.store.loader(loader_id)
        unless loader
          respond_error(context, 404, "loader not found")
          return
        end
        if (err = Halite.write_rendered_loader(context, payload, loader))
          respond_error(context, err[0], err[1])
        end
        return
      end

      # Stream the artifact; the returned message is the 404 reason when
      # the file is missing (still building / failed / deleted).
      if (err = Halite.write_payload_artifact(context, payload))
        respond_error(context, 404, err)
      end
    end

    private def respond_error(context : HTTP::Server::Context, status : Int32, message : String) : Nil
      context.response.status_code = status
      context.response.content_type = "application/json"
      context.response.print(%({"error":) + message.to_json + '}')
    end
  end

  # Owns the payload-hosting socket next to the main (Kemal) port: one
  # HTTP::Server bound to the settings' address/port (independent of the
  # main bind), started/stopped by the settings API
  # (PATCH /api/v1/settings/hosting) and re-bound at startup when the
  # persisted settings say it was on. The lifecycle mirrors
  # ListenerManager: bind_tcp up front so a conflict raises
  # synchronously, the accept loop runs on its own fiber, and close()
  # wakes it; bind failures are recorded (bind_error) and surfaced
  # through the hosting API / WS event — they never abort anything.
  class PayloadHostingServer
    @mutex : Mutex
    # Serializes the start/stop/close-rebind lifecycles so concurrent
    # toggles cannot interleave (a transient bind error or wrong running
    # state otherwise). Always taken AROUND @mutex, never the reverse.
    @lifecycle : Mutex
    @bound : HTTP::Server?
    @bind_error : String?

    def initialize
      @mutex = Mutex.new
      @lifecycle = Mutex.new
      @bound = nil
      @bind_error = nil
    end

    # True while the socket is bound and accepting.
    def running? : Bool
      @mutex.synchronize { !@bound.nil? }
    end

    # Why the last start failed (nil when it succeeded, or nothing was
    # ever started).
    def bind_error : String?
      @mutex.synchronize { @bind_error }
    end

    # Binds *port* on *host* (replacing any previous socket) and starts
    # accepting. Returns false — recording the reason — when the bind
    # fails (port taken, etc.); the caller surfaces it, never an
    # exception.
    def start(host : String, port : Int32) : Bool
      # One atomic lifecycle: the close-replace-bind-register sequence
      # cannot interleave with a concurrent stop/rebind.
      @lifecycle.synchronize do
        close_bound
        server = HTTP::Server.new(PayloadHostingHandler.new)
        begin
          # TCPServer binding happens here, so a port conflict raises
          # synchronously (mirrors ListenerManager#bind_http).
          server.bind_tcp(host, port)
        rescue ex
          message = ex.message
          message = "bind failed" if message.nil? || message.empty?
          @mutex.synchronize { @bind_error = message }
          return false
        end
        spawn do
          begin
            server.listen
          rescue RuntimeError | IO::Error
            # Closed (stopped/rebound) while the accept loop started.
          end
        end
        @mutex.synchronize do
          @bound = server
          @bind_error = nil
        end
        true
      end
    end

    # Closes the socket (idempotent) and clears the bind error.
    def stop : Nil
      @lifecycle.synchronize do
        close_bound
        @mutex.synchronize { @bind_error = nil }
      end
    end

    # Starts the socket for *hosting* and logs the outcome — one line
    # naming the endpoint it bound (or tried to bind), shared by the
    # startup path and the settings API so every start/rebind leaves the
    # same greppable trail.
    def start_and_log(hosting : Settings::Hosting) : Bool
      if start(hosting.bind, hosting.port)
        Log.info { "payload hosting: http://#{hosting.bind}:#{hosting.port}#{hosting.path}" }
        true
      else
        Log.warn { "payload hosting bind failed (#{hosting.bind}:#{hosting.port}): #{bind_error}" }
        false
      end
    end

    private def close_bound : Nil
      bound = @mutex.synchronize do
        previous = @bound
        @bound = nil
        previous
      end
      return unless bound
      begin
        bound.close
      rescue
        # best effort: the socket is gone either way
      end
    end
  end
end
