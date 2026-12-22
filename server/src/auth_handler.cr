module Halite
  # The API key a request presented: `Authorization: Bearer <key>` header,
  # or the `?token=<key>` query fallback (WebSocket / MCP clients that
  # cannot set headers). Shared by AuthHandler and the MCP endpoint's
  # principal resolution.
  def self.request_api_key(request : HTTP::Request) : String?
    bearer_token(request) || request.query_params["token"]?
  end

  # HTTP::Headers joins duplicate headers with ",", so scan the parts and
  # use the first well-formed Bearer credential.
  private def self.bearer_token(request : HTTP::Request) : String?
    header = request.headers["Authorization"]?
    return nil unless header
    header.split(',').each do |part|
      part = part.strip
      next unless part.starts_with?("Bearer ")
      token = part["Bearer ".size..].strip
      return token unless token.empty?
    end
    nil
  end

  # Guards `/api/v1/*` with an operator API key (Settings users section, or
  # the legacy bootstrap token table). Accepted forms:
  # `Authorization: Bearer <key>` header, or `?token=<key>` query parameter
  # (fallback for WebSocket clients that cannot set headers). Implant
  # endpoints, `/api/v1/health` and the login endpoint are public.
  class AuthHandler
    include HTTP::Handler

    PUBLIC_PATH = "/api/v1/health"
    LOGIN_PATH  = "/api/v1/auth/login"

    def call(context : HTTP::Server::Context)
      path = context.request.path
      if path.starts_with?("/api/v1/") && !path.starts_with?("/api/v1/implant/") &&
         path != PUBLIC_PATH && path != LOGIN_PATH
        unless authorized?(context)
          context.response.status_code = 401
          context.response.content_type = "application/json"
          context.response.print(%({"error":"unauthorized"}))
          # Closing stops Kemal's route/websocket handlers from touching the
          # answered response.
          context.response.close
          return
        end
      end
      call_next(context)
    end

    private def authorized?(context : HTTP::Server::Context) : Bool
      token = Halite.request_api_key(context.request)
      Halite.settings.api_key_valid?(token) || Halite.store.valid_token?(token)
    end
  end
end