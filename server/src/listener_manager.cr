require "http/server"
require "socket"
require "./models"

module Halite
  # Answers the implant check-in on a single HTTP listener's socket. The
  # implant speaks a fixed wire contract (POST /api/v1/implant/checkin with
  # an X-Agent-Key header), so no other route is needed here — everything
  # else 404s. Operator traffic lives on the main (Kemal) port.
  class ListenerHandler
    include HTTP::Handler

    def initialize(@listener_id : String)
    end

    def call(context : HTTP::Server::Context)
      request = context.request
      response = context.response

      if request.method == "POST" && request.path == "/api/v1/implant/checkin"
        body_io = request.body
        body = IO::Memory.new
        IO.copy(body_io, body) if body_io
        reply = Halite.process_checkin(request.headers["X-Agent-Key"]?,
          body.to_slice, @listener_id, Halite.client_ip(context))
        response.content_type = "application/octet-stream"
        response.status_code = reply.status
        # Pin the length: without it Crystal's ResponseWriter falls back to
        # chunked transfer encoding whenever the body crosses its 32 KiB
        # buffer (a big dispatched task — e.g. an inject carrying a whole
        # payload blob — does), and the implant's one-shot HTTP client only
        # understands Content-Length; the chunk framing would land in the
        # body and fail the HLT magic check ("malformed check-in response").
        response.content_length = reply.body.bytesize.to_i64
        response.write reply.body
      else
        response.content_type = "application/json"
        response.status_code = 404
        response.print(%({"error":"not found"}))
      end
      response.close
    end
  end

  # Answers the check-in on a raw TCP listener's socket (kind "tcp"): one
  # connection per exchange, the whole Halite frame sent verbatim — no HTTP
  # framing. There are no headers, so the agent key rides in the frame
  # (CI_KEY), exactly like the DNS path.
  class RawTcpHandler
    # Ceiling on a *declared* body length: generous headroom over the 4 MiB
    # upload/download payload caps, bounding allocation before any body
    # byte has arrived (a bogus length must not drive unbounded memory).
    MAX_BODY = 16 * 1024 * 1024

    def initialize(@listener_id : String)
    end

    # Serves one connection: read the frame, answer, let the caller close.
    # A half-written exchange raises IO::EOFError/IO::Error — the implant
    # retries the whole check-in, so dropping the connection is fine.
    def handle(socket : TCPSocket) : Nil
      header = Bytes.new(Wire::HEADER_LEN)
      socket.read_fully(header)
      decl = IO::ByteFormat::LittleEndian.decode(UInt32, header[5, 4])
      raise IO::Error.new("frame body too large") if decl > MAX_BODY
      frame = IO::Memory.new
      frame.write header
      if decl > 0
        body = Bytes.new(decl)
        socket.read_fully(body)
        frame.write body
      end
      remote = socket.remote_address
      ip = remote.is_a?(Socket::IPAddress) ? remote.address : nil
      reply = Halite.process_checkin(nil, frame.to_slice, @listener_id, ip)
      socket.write reply.body
    end
  end

  # One bound listener endpoint: an HTTP server (kind "http"), a raw TCP
  # accept loop (kind "tcp") or a UDP socket answering DNS check-in queries
  # (kind "dns"). The manager stores one per enabled listener and closes it
  # on disable/rebind/delete; closing wakes the accept/receive loops (their
  # blocked calls raise IO::Error).
  private class BoundListener
    def initialize(@server : HTTP::Server? = nil, @udp : UDPSocket? = nil,
                   @tcp : TCPServer? = nil)
    end

    def close : Nil
      if (server = @server) && !server.closed?
        begin
          server.close
        rescue
          # best effort: the socket is gone from the map either way
        end
      end
      if (udp = @udp)
        begin
          udp.close
        rescue
        end
      end
      if (tcp = @tcp)
        begin
          tcp.close
        rescue
        end
      end
    end
  end

  # Owns one socket per enabled listener, alongside the main Kemal port:
  # an HTTP::Server for "http" listeners, a raw TCPServer accept loop for
  # "tcp" ones, a UDPSocket read loop for "dns" ones (see dns.cr). CRUD
  # operations reconcile the sockets: create/enable binds, an
  # endpoint/kind change rebinds, disable/delete closes. Bind
  # failures (port in use, etc.) are recorded per listener and surfaced via
  # the list endpoint plus the on_bind_error callback (wired to the WS hub
  # in Halite.setup); they never abort startup or a CRUD request.
  class ListenerManager
    def initialize
      @mutex = Mutex.new
      @listeners = {} of String => BoundListener
      @bind_errors = {} of String => String
    end

    property on_bind_error : Proc(Listener, String, Nil)?

    # Binds every enabled listener at boot.
    def start_all : Nil
      Halite.store.list_listeners.each do |listener|
        bind(listener) if listener.enabled
      end
    end

    # Reconciles one listener after a CRUD operation: closes any existing
    # socket, then rebinds when the listener is enabled.
    def sync(listener : Listener) : Nil
      close_socket(listener.id)
      bind(listener) if listener.enabled
    end

    # Closes a listener's socket and forgets its bind error (disable/delete).
    def stop(id : String) : Nil
      close_socket(id)
      @mutex.synchronize { @bind_errors.delete(id) }
    end

    def stop_all : Nil
      @mutex.synchronize do
        @listeners.each_value(&.close)
        @listeners.clear
        @bind_errors.clear
      end
    end

    def listening?(id : String) : Bool
      @mutex.synchronize { @listeners.has_key?(id) }
    end

    def bind_error(id : String) : String?
      @mutex.synchronize { @bind_errors[id]? }
    end

    private def bind(listener : Listener) : Nil
      case listener.kind
      when "dns" then bind_dns(listener)
      when "tcp" then bind_tcp(listener)
      else            bind_http(listener)
      end
    end

    private def bind_http(listener : Listener) : Nil
      server = HTTP::Server.new(ListenerHandler.new(listener.id))
      begin
        # TCPServer binding happens here, so a port conflict raises
        # synchronously and can be recorded against the listener.
        server.bind_tcp(listener.host, listener.port)
      rescue ex
        record_bind_error(listener, ex)
        return
      end
      register(listener.id, BoundListener.new(server: server))
      spawn do
        begin
          server.listen
        rescue RuntimeError | IO::Error
          # Closed (disabled/deleted/rebound) while the accept loop started.
        end
      end
    end

    private def bind_tcp(listener : Listener) : Nil
      server = TCPServer.new(listener.host, listener.port)
      register(listener.id, BoundListener.new(tcp: server))
      spawn do
        handler = RawTcpHandler.new(listener.id)
        begin
          loop do
            socket = server.accept?
            break if socket.nil?
            spawn serve_tcp_connection(socket, handler)
          end
        rescue IO::Error
          # Socket closed (disabled/deleted/rebound) while accepting.
        end
      end
    end

    # One raw-TCP exchange on its own fiber: serve, then close. Exceptions
    # are swallowed — a dropped connection just costs the implant its retry.
    private def serve_tcp_connection(socket : TCPSocket, handler : RawTcpHandler) : Nil
      handler.handle(socket)
    rescue IO::Error | IO::EOFError
      # Half-open exchange or a bogus declared length: drop it.
    ensure
      begin
        socket.close
      rescue
      end
    end

    private def bind_dns(listener : Listener) : Nil
      udp = UDPSocket.new
      begin
        udp.bind(listener.host, listener.port)
      rescue ex
        record_bind_error(listener, ex)
        return
      end
      register(listener.id, BoundListener.new(udp: udp))
      spawn do
        # 1500 bytes covers a full-size query (sid + seq + 3*63 data chars +
        # zone) with room for the echoed question in the reply.
        buffer = Bytes.new(1500)
        begin
          loop do
            size, remote = udp.receive(buffer)
            next if size <= 0
            reply = Halite.handle_datagram(buffer[0, size], remote.address, listener.id)
            udp.send(reply, remote) if reply
          end
        rescue IO::Error
          # Socket closed (disabled/deleted/rebound) mid-loop.
        end
      end
    end

    private def register(id : String, bound : BoundListener) : Nil
      @mutex.synchronize do
        @bind_errors.delete(id)
        @listeners[id] = bound
      end
    end

    private def record_bind_error(listener : Listener, ex : Exception) : Nil
      message = ex.message
      message = "bind failed" if message.nil? || message.empty?
      @mutex.synchronize { @bind_errors[listener.id] = message }
      callback = on_bind_error
      spawn { callback.try &.call(listener, message) }
    end

    private def close_socket(id : String) : Nil
      bound = @mutex.synchronize { @listeners.delete(id) }
      bound.try &.close
    end
  end
end