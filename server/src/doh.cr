require "base64"
require "http/server"
require "uri"
require "./models"
require "./dns"

module Halite
  # RFC 8484 DNS-over-HTTPS listener transport (kind "doh"): the same
  # chunked DNS beacon exchange as the UDP dns transport, carried over
  # HTTP. Every DNS query and its DNS response form one HTTP exchange at
  # the listener's advertised doh_url path (default /dns-query):
  #
  #   POST  the raw DNS message as the request body with
  #         Content-Type: application/dns-message
  #   GET   the unpadded base64url DNS message in the ?dns= parameter
  #
  # Responses are always application/dns-message with
  # Cache-Control: no-store — Halite's chunked responses are stateful and
  # not globally cacheable. DNS messages are bounded at 65,535 bytes
  # (docs/protocol.md "DoH transport wire contract"); anything else gets
  # a strict HTTP error (400/404/405/413/415/503) — the implant retries
  # the whole exchange, so a dropped request is never fatal.
  #
  # Correlation must not depend on the TCP source port: the Halite
  # implant sends X-Halite-Exchange (random per exchange) on every
  # request belonging to one DNS exchange, and the session table keys
  # reassembly on (client ip, exchange id, sid) — so sid_chars:0 profiles
  # stay usable. A standards client without the header falls back to the
  # query's DNS ID (Halite.handle_doh). The exchange core — query
  # parsing, session reassembly, check-in, response chunking, task
  # budgeting, profiles — is dns.cr; this file is the HTTP mapping only.
  #
  # HTTPS is direct TLS on the listener socket (ListenerManager binds via
  # HTTP::Server#bind_tls with the listener's certificate/key); http://
  # is the lab/reverse-proxy mode using the same mapping.
  class DohHandler
    include HTTP::Handler

    # The RFC 8484 DNS message bound (docs/protocol.md).
    MAX_DNS_MESSAGE = 65_535
    # Bound on the base64url *form* of the maximum message (the GET
    # parameter is length-checked before decoding): 4 chars per 3 bytes,
    # rounded up, plus a few chars of slack.
    MAX_ENCODED = (MAX_DNS_MESSAGE * 4 // 3) + 8
    # The server's request-line cap for a DoH socket: the framework's
    # default (8 KiB) would 414 a maximum-size GET ?dns= parameter before
    # the handler could apply its own bounds. The encoded message plus
    # the path/headroom fit comfortably under 96 KiB.
    MAX_REQUEST_LINE = 96 * 1024
    DNS_MESSAGE_CONTENT_TYPE = "application/dns-message"

    def initialize(@listener_id : String)
    end

    def call(context : HTTP::Server::Context)
      request = context.request
      response = context.response
      # Stateful, non-cacheable by design: every reply (and error) carries
      # no-store, so no intermediary ever serves a stale chunk.
      response.headers["Cache-Control"] = "no-store"

      # Consume the request body FIRST (bounded copy — the ListenerHandler
      # pattern): every answer below, error paths included, then leaves the
      # request fully read. An unconsumed body forces the server to close
      # a keep-alive connection, which would otherwise break the NEXT
      # request on it (a standards client pipelines/reuses freely).
      body = IO::Memory.new
      if (body_io = request.body)
        buffer = Bytes.new(16 * 1024)
        while (n = body_io.read(buffer)) && n > 0
          body.write buffer[0, n]
          if body.bytesize > MAX_DNS_MESSAGE
            write_error(response, 413, "dns message too large")
            return
          end
        end
      end

      listener = Halite.store.listener(@listener_id)
      if listener.nil? || !listener.enabled
        # Kill switch: the retryable miss the other listener handlers use
        # (the implant retries the whole exchange on its next beacon).
        write_error(response, 503, "listener disabled")
        return
      end

      # Path gating: only the advertised doh_url path is the DoH endpoint
      # (the URL is snapshotted onto payload builds, so the implant posts
      # exactly here; anything else on the socket is not a DoH exchange).
      unless request.path == doh_path(listener)
        write_error(response, 404, "not found")
        return
      end

      message : Bytes? = nil
      case request.method
      when "GET"
        raw = request.query_params["dns"]?
        if raw.nil?
          write_error(response, 400, "missing dns query parameter")
          return
        end
        # Bound the encoded length BEFORE decoding (a huge parameter must
        # not drive allocation past the message cap).
        if raw.bytesize > MAX_ENCODED
          write_error(response, 400, "dns message too large")
          return
        end
        begin
          # Crystal's decoder takes both alphabets and tolerates the
          # unpadded form RFC 8484 mandates; it raises on bad bytes.
          message = Base64.decode(raw)
        rescue Base64::Error
          write_error(response, 400, "dns parameter is not valid base64url")
          return
        end
        if message.bytesize > MAX_DNS_MESSAGE
          write_error(response, 400, "dns message too large")
          return
        end
      when "POST"
        # The media type is checked on the bare type (parameters like
        # charset are tolerated; anything else is a 415).
        media_type = request.headers["Content-Type"]?.try &.split(';').first.strip.downcase
        unless media_type == DNS_MESSAGE_CONTENT_TYPE
          write_error(response, 415, "expected #{DNS_MESSAGE_CONTENT_TYPE}")
          return
        end
        if body.empty?
          write_error(response, 400, "empty dns message")
          return
        end
        message = body.to_slice
      else
        write_error(response, 405, "method not allowed")
        return
      end

      # The shared exchange core: session-keyed reassembly/check-in and
      # the chunked DNS response (dns.cr). nil = not a well-formed query
      # for the listener's zone.
      reply = Halite.handle_doh(message, Halite.client_ip(context), @listener_id,
        request.headers["X-Halite-Exchange"]?)
      if reply.nil?
        write_error(response, 400, "malformed dns query")
        return
      end

      response.content_type = DNS_MESSAGE_CONTENT_TYPE
      response.status_code = 200
      # Pin the length: without it Crystal's ResponseWriter falls back to
      # chunked transfer encoding once the body crosses its 32 KiB buffer
      # (an inject-sized response does), and standards clients plus the
      # implant's one-shot HTTP client expect Content-Length.
      response.content_length = reply.bytesize.to_i64
      response.write reply
    end

    # The advertised DoH path: the stored doh_url's path (resolved at
    # listener creation, default /dns-query). A row that somehow carries
    # no/odd URL falls back to the default rather than serving nothing.
    private def doh_path(listener : Listener) : String
      url = listener.doh_url
      return Halite::DoH::DEFAULT_PATH unless url
      uri = URI.parse(url)
      path = uri.path
      path.empty? || path == "/" ? Halite::DoH::DEFAULT_PATH : path
    rescue URI::Error
      Halite::DoH::DEFAULT_PATH
    end

    # Strict error reply: a JSON body — application/dns-message only fits
    # actual DNS responses, and RFC 8484 lets HTTP-level errors ride any
    # media type.
    private def write_error(response : HTTP::Server::Response, status : Int32,
                            message : String) : Nil
      response.content_type = "application/json"
      response.status_code = status
      response.print JSON.build { |b| b.object { b.field "error", message } }
    end
  end
end