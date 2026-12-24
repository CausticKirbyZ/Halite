require "kemal"
require "./config"
require "./models"
require "./db"
require "./settings"
require "./hub"
require "./builder"
require "./webhook"
require "./loop_scheduler"
require "./wire"
require "./profile"
require "./dns"
require "./listener_manager"
require "./payload_hosting"

# Wires config, storage, event hub and HTTP surface together. `Halite.run`
# (entry point in halite.cr) sets everything up from the environment and
# starts Kemal; specs call .setup directly with a test config.
module Halite
  VERSION = "0.1.0"

  @@config : Config?
  @@store : Store?
  @@settings : Settings?
  @@hub : Hub?
  @@builder : Builder?
  @@listener_manager : ListenerManager?
  @@webhooks : WebhookDispatcher?
  @@loop_scheduler : LoopScheduler?
  @@payload_hosting : PayloadHostingServer?
  @@registered = false

  def self.config : Config
    @@config.not_nil!
  end

  def self.store : Store
    @@store.not_nil!
  end

  def self.settings : Settings
    @@settings.not_nil!
  end

  def self.hub : Hub
    @@hub.not_nil!
  end

  def self.builder : Builder
    @@builder.not_nil!
  end

  def self.listener_manager : ListenerManager
    @@listener_manager.not_nil!
  end

  def self.webhooks : WebhookDispatcher
    @@webhooks.not_nil!
  end

  def self.loop_scheduler : LoopScheduler
    @@loop_scheduler.not_nil!
  end

  def self.payload_hosting : PayloadHostingServer
    @@payload_hosting.not_nil!
  end

  def self.setup(config : Config) : Nil
    store = Store.new(config.db_path)
    @@config = config
    @@store = store
    @@settings = Settings.new(store.db)
    @@hub = Hub.new
    @@builder = Builder.new(config)
    @@webhooks = WebhookDispatcher.new(store)
    # TimeLoop scheduler: enqueues due loop iterations as ordinary tasks
    # (docs/protocol.md "TimeLoop"). Starts after the hub exists; its
    # fibers resolve the hub lazily at tick time.
    @@loop_scheduler = LoopScheduler.new(store)
    manager = ListenerManager.new
    @@listener_manager = manager
    @@payload_hosting = PayloadHostingServer.new
    store.ensure_token(config.api_token)
    # The optional config file seeds the database: operator accounts
    # (upsert), listeners (create or re-apply) and webhooks (upsert by
    # name). Runs before the listener manager binds, so re-applied
    # endpoints come up with their new values.
    seed_config_file(store, settings, config.config_file)
    # The users section bootstraps itself: first run creates the operator
    # account with the (possibly generated) API token as its key. Specs and
    # scripted setups pass explicit credentials via the config. A config
    # file that seeded users already counts as bootstrapped.
    user, created, password = settings.ensure_bootstrap(config.admin_user, config.admin_password, config.api_token)
    Log.info { "operator user: #{user.username} (password: #{password})" } if created
    Kemal.config.port = config.port
    Kemal.config.host_binding = config.bind
    # QWebSocket and other non-browser clients send no Origin header; the API
    # is already token-authenticated, so allow upgrades from anywhere.
    Kemal.config.websocket_allowed_origins = ["*"]
    register_once
    # Report listener bind failures on the event hub instead of aborting
    # startup; the row stays so the operator can fix it and retry.
    manager.on_bind_error = ->(listener : Listener, message : String) {
      hub.broadcast do |b|
        b.object do
          b.field "type", "listener_bind_error"
          b.field "listener_id", listener.id
          b.field "error", message
        end
      end
      webhooks.emit("listener_bind_error", subject: listener.name, detail: JSON::Any.new({
        "listener_id" => JSON::Any.new(listener.id),
        "error" => JSON::Any.new(message),
      }))
    }
    manager.start_all
    # Payload hosting: seed the settings row from the config on the first
    # run (afterwards the row is authoritative — the client edits it via
    # the API), then bind the socket when the persisted settings say it
    # was on. Bind failures are recorded, not fatal (same story as the
    # listeners): the operator sees them via listening/bind_error.
    unless settings.hosting
      settings.save_hosting(Settings::Hosting.new(
        enabled: false, bind: config.hosting_bind, port: config.hosting_port,
        path: Halite.normalize_hosting_path(config.hosting_path),
        token: config.hosting_token))
    end
    if (hosting = settings.hosting) && hosting.enabled
      payload_hosting.start_and_log(hosting)
    end
  end

  # Routes and middleware are global in Kemal; register them exactly once.
  private def self.register_once : Nil
    return if @@registered
    @@registered = true
    use AuthHandler.new
    # The MCP endpoint (config `mcp: true`, see mcp_tools.cr) lives under
    # /api/v1, so AuthHandler's operator API-key check guards it before the
    # MCP handler ever sees a request. allowed_hosts is wide for the same
    # reason the WebSocket origins are: the server is commonly bound to
    # 0.0.0.0 and reached by address, and every call still needs a key.
    if config.mcp
      use MCP::HTTPHandler.new(
        mcp_server,
        path: MCP_PATH,
        allowed_hosts: ["*"],
        # Identity for the tool context: the account whose API key the
        # request presented (AuthHandler already verified it).
        principal: ->(request : HTTP::Request) {
          key = Halite.request_api_key(request)
          key && Halite.settings.user_for_api_key(key).try(&.username)
        },
      )
    end
    register_routes
  end

  # Applies a config file to the database: each users entry is upserted
  # (new accounts created, existing ones re-passworded — see
  # Settings#upsert_user), each listeners entry is created or, when the
  # name already exists, re-applied onto the stored row, and each webhooks
  # entry is upserted by name (the file is authoritative — url/events/
  # template/enabled are re-applied exactly, see Store#upsert_webhook).
  # No-op without a file. Validation (ranges, kinds, duplicates) already
  # happened in Config.from_cli. Public so specs can drive it with a
  # standalone Store.
  def self.seed_config_file(store : Store, settings : Settings, file : ServerConfigFile?) : Nil
    return unless file

    file.users.each do |entry|
      settings.upsert_user(entry.username, entry.password, entry.api_key)
      Log.info { "config file user seeded: #{entry.username}" }
    end

    file.listeners.each do |entry|
      if (existing = store.listener_by_name(entry.name))
        store.update_listener(existing.id,
          host: entry.host, port: entry.port, sleep_sec: entry.sleep,
          jitter_pct: entry.jitter, enabled: entry.enabled, notes: entry.notes,
          kind: entry.kind, domain: entry.domain)
        Log.info { "config file listener re-applied: #{entry.name}" }
      else
        store.create_listener(entry.name, entry.host, entry.port,
          entry.sleep, entry.jitter, entry.notes,
          kind: entry.kind, domain: entry.domain)
        Log.info { "config file listener created: #{entry.name}" }
      end
    end

    file.webhooks.each do |entry|
      store.upsert_webhook(entry.name.strip, entry.url,
        events: entry.events, template: entry.template, enabled: entry.enabled)
      Log.info { "config file webhook seeded: #{entry.name.strip}" }
    end
  end
end

require "./auth_handler"
require "./routes"
require "./mcp_tools"