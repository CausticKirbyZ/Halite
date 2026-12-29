require "crypto/bcrypt/password"
require "json"

module Halite
  # Server settings, persisted in the `settings` table as JSON documents
  # under dotted keys. The first section is `users`: operator accounts,
  # each holding a username, a bcrypt password hash and an API key. The
  # API key is what the client presents (as a Bearer token) after logging
  # in through POST /api/v1/auth/login.
  class Settings
    BCRYPT_COST = 10

    # An operator account. The password is only ever seen as a bcrypt hash;
    # the wire format (User#to_json) never exposes it.
    struct User
      getter username : String
      getter password_hash : String
      getter api_key : String
      getter created_at : String

      def initialize(@username, @password_hash, @api_key, @created_at = "")
      end

      def authenticate(password : String) : Bool
        Crypto::Bcrypt::Password.new(password_hash).verify(password)
      rescue ArgumentError
        false
      end

      # Wire form — username, api key, timestamp. No hash.
      def to_json(b : JSON::Builder)
        b.object do
          b.field "username", username
          b.field "api_key", api_key
          b.field "created_at", created_at
        end
      end

      # The LISTING form: username + timestamp, NO API key. The create
      # response is the only place a key is exposed (one-time-exposure
      # contract); a listing carrying every persistent key multiplies the
      # exposure through logs, browser history, screenshots and
      # downstream clients.
      def summary_json(b : JSON::Builder)
        b.object do
          b.field "username", username
          b.field "created_at", created_at
        end
      end
    end

    getter db : DB::Database

    # Serializes the users-section read-modify-write cycles: the section
    # is ONE JSON document, so concurrent create/delete/update requests
    # would otherwise lose updates (the later write erases the earlier
    # successful change — and a create response could name an API key
    # that was never persisted). Single-process server: a mutex is
    # sufficient. The private *_locked methods carry the bodies; the
    # public methods only take the lock (upsert_user delegates to
    # add_user, and Mutex is not reentrant).
    @mutex = Mutex.new

    def initialize(@db)
    end

    # --------------------------------------------------------- users section

    def users : Array(User)
      raw = get("users")
      return [] of User unless raw
      JSON.parse(raw).as_a.map do |entry|
        User.new(
          username: entry["username"].as_s,
          password_hash: entry["password_hash"].as_s,
          api_key: entry["api_key"].as_s,
          created_at: entry["created_at"]?.try(&.as_s) || "",
        )
      end
    rescue JSON::ParseException | TypeCastError
      # Corrupt row (bad JSON OR valid JSON of the wrong shape): degrade
      # to an empty section rather than raising on every auth check.
      [] of User
    end

    def find_user(username : String) : User?
      users.find { |u| u.username == username }
    end

    # Creates an account and rewrites the section. *api_key* is generated
    # when not given. Raises ArgumentError on a duplicate username.
    def add_user(username : String, password : String, api_key : String? = nil) : User
      @mutex.synchronize { add_user_locked(username, password, api_key) }
    end

    private def add_user_locked(username : String, password : String, api_key : String?) : User
      raise ArgumentError.new("username must not be empty") if username.strip.empty?
      raise ArgumentError.new("password must not be empty") if password.empty?
      existing = users
      raise ArgumentError.new("user already exists: #{username}") if existing.any? { |u| u.username == username }
      user = User.new(
        username: username,
        password_hash: Crypto::Bcrypt::Password.create(password, cost: BCRYPT_COST).to_s,
        api_key: api_key || Random::Secure.hex(16),
        created_at: Time.utc.to_rfc3339,
      )
      existing << user
      put_section(existing)
      user
    end

    # Idempotent seed for config-file users: creates the account when the
    # username is new (like #add_user), and re-applies the password
    # (re-hashed) when it already exists. The API key is replaced only when
    # *api_key* is given — an existing user otherwise keeps its key, so
    # restarts don't invalidate logged-in clients.
    def upsert_user(username : String, password : String, api_key : String? = nil) : User
      @mutex.synchronize { upsert_user_locked(username, password, api_key) }
    end

    private def upsert_user_locked(username : String, password : String, api_key : String?) : User
      raise ArgumentError.new("username must not be empty") if username.strip.empty?
      raise ArgumentError.new("password must not be empty") if password.empty?
      existing = users
      unless existing.any? { |u| u.username == username }
        return add_user_locked(username, password, api_key)
      end
      updated = existing.map do |u|
        next u unless u.username == username
        User.new(
          username: u.username,
          password_hash: Crypto::Bcrypt::Password.create(password, cost: BCRYPT_COST).to_s,
          api_key: api_key || u.api_key,
          created_at: u.created_at,
        )
      end
      put_section(updated)
      updated.find { |u| u.username == username }.not_nil!
    end

    def remove_user(username : String) : Bool
      @mutex.synchronize { remove_user_locked(username) }
    end

    private def remove_user_locked(username : String) : Bool
      remaining = users.reject { |u| u.username == username }
      return false if remaining.size == users.size
      put_section(remaining)
      true
    end

    # Username/password check against the users section.
    def authenticate(username : String, password : String) : User?
      user = find_user(username)
      return nil unless user && user.authenticate(password)
      user
    end

    # The account whose API key is *key* (nil when no account holds it).
    def user_for_api_key(key : String?) : User?
      return nil unless key
      key = key.strip
      return nil if key.empty?
      users.find { |u| u.api_key == key }
    end

    # True when *key* is the API key of any account.
    def api_key_valid?(key : String?) : Bool
      !user_for_api_key(key).nil?
    end

    # Ensures the section has at least one operator account. On an empty
    # section, creates *username* with *api_key* as its key and *password*
    # as its password — a random one is generated (and returned) when
    # *password* is empty, so the bootstrap credential can always be
    # surfaced at startup. Returns the user, whether it was created now,
    # and the password in use.
    def ensure_bootstrap(username : String, password : String, api_key : String) : {User, Bool, String}
      @mutex.synchronize do
        existing = users
        return {existing.first, false, password} unless existing.empty?
        generated = password.empty?
        password = Random::Secure.hex(12) if generated
        user = add_user_locked(username, password, api_key)
        {user, true, password}
      end
    end

    # -------------------------------------------------------- hosting section

    # The payload-hosting settings (docs/protocol.md "Payload hosting"):
    # one JSON document under the `hosting` key. *enabled* survives
    # restarts (Halite.setup re-binds it); bind/port/path/token are the
    # live values the client edits. The server config seeds the row on the
    # first run (see Halite.setup) — afterwards the row is authoritative.
    struct Hosting
      include JSON::Serializable

      property enabled : Bool = false
      # Address the hosting socket binds to — independent of the main
      # server's bind. "127.0.0.1" (default) keeps it local; "0.0.0.0"
      # serves over the network.
      property bind : String = "127.0.0.1"
      property port : Int32 = 8080
      property path : String = "/payloads"
      # Empty = open (no ?token= required); otherwise the value requests
      # must present as ?token=.
      property token : String = ""

      def initialize(@enabled = false, @bind = "127.0.0.1", @port = 8080, @path = "/payloads", @token = "")
      end

      # The block runs inside the object, letting the API layer append
      # runtime fields (socket status) — the same shape Listener#to_json
      # uses. The macro's plain to_json still serializes the stored
      # fields for #save_hosting.
      def to_json(json : JSON::Builder, &)
        json.object do
          json.field "enabled", enabled
          json.field "bind", bind
          json.field "port", port
          json.field "path", path
          json.field "token", token
          yield
        end
      end
    end

    # The stored hosting settings, or nil when the row was never seeded
    # (or is corrupt — the caller falls back to the config defaults). The
    # rescue covers valid JSON of the wrong shape too (TypeCastError),
    # which would otherwise raise on every hosting read.
    def hosting : Hosting?
      raw = get("hosting")
      return nil unless raw
      Hosting.from_json(raw)
    rescue JSON::ParseException | TypeCastError
      nil
    end

    def save_hosting(hosting : Hosting) : Nil
      put("hosting", hosting.to_json)
    end

    # ------------------------------------------------------------- internals

    private def put_section(section : Array(User)) : Nil
      value = String.build do |io|
        JSON.build(io) do |b|
          b.array do
            section.each do |u|
              b.object do
                b.field "username", u.username
                b.field "password_hash", u.password_hash
                b.field "api_key", u.api_key
                b.field "created_at", u.created_at
              end
            end
          end
        end
      end
      put("users", value)
    end

    private def get(key : String) : String?
      db.query_one?("SELECT value FROM settings WHERE key = ? LIMIT 1", key, as: String)
    end

    private def put(key : String, value : String) : Nil
      db.exec(
        "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) " \
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        key, value, Time.utc.to_rfc3339,
      )
    end
  end
end