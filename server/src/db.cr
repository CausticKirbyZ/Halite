require "db"
require "sqlite3"
require "openssl" # create_bof: SHA256 of the stored object bytes
require "./models"
require "./builder" # dispatch_tasks: inject tasks size their payload artifact
require "./dotnet_metadata"
require "./loaders" # seed_loaders: the ps1/hta base template bodies

module Halite
  # SQLite-backed persistence: agents, tasks, results, events, API tokens,
  # settings (users section — see Settings).
  class Store
    getter db : DB::Database

    # DB::Serializable maps rows by column name (strict): computed columns
    # carry AS aliases matching the struct fields they feed.
    AGENT_COLUMNS    = "a.id, a.name, a.key, a.status, a.tags, a.notes, a.hostname, a.username, a.ip, a.os_info, a.first_seen, a.last_seen, a.sleep, a.jitter, a.listener_id, a.parent_agent_id, a.pivot_only, (SELECT COUNT(*) FROM tasks t WHERE t.agent_id = a.id AND t.status = 'queued') AS pending_tasks"
    TASK_COLUMNS     = "id, agent_id, type, args, status, created_at, dispatched_at, completed_at"
    LOOP_COLUMNS     = "id, agent_id, type, args, count, interval_sec, iteration, status, created_at, next_run_at"
    PAYLOAD_COLUMNS  = "id, agent_id, listener_id, artifact, arch, host, port, sleep, jitter, name, status, size, log, created_at, transport, dns_domain, doh_url, debug, kill_date, sleep_tech, sleep_mask, profile, pipe_path, tls"
    LISTENER_COLUMNS = "l.id, l.name, l.host, l.port, l.sleep, l.jitter, l.enabled, l.notes, l.created_at, l.kind, l.domain, l.profile, l.pipe_path, l.doh_url, l.tls_cert, l.tls_key, (SELECT COUNT(*) FROM agents a WHERE a.listener_id = l.id) AS agent_count, (SELECT COUNT(*) FROM payloads p WHERE p.listener_id = l.id) AS payload_count"
    WEBHOOK_COLUMNS  = "id, name, url, events, template, enabled, created_at"
    BOF_COLUMNS      = "id, name, sha256, size, created_at"
    DOTNET_COLUMNS   = "id, name, sha256, size, dotnet_version, created_at"
    LOADER_COLUMNS   = "id, name, kind, body, created_at, updated_at"
    DOWNLOAD_COLUMNS = "id, agent_id, task_id, path, filename, size, sha256, created_at"

    # The driver binds a zero-length slice's NULL pointer as SQL NULL,
    # which NOT NULL blob columns reject; a zero-size-but-not-null slice
    # binds the empty blob instead. One shared allocation for the
    # process's lifetime (the old per-call Pointer.malloc(0) was never
    # freed).
    EMPTY_BINDABLE = Bytes.new(1)[0, 0]

    private def bindable(bytes : Bytes) : Bytes
      bytes.empty? ? EMPTY_BINDABLE : bytes
    end

    def initialize(@db_path : String)
      @db_uri = "sqlite3://#{URI.encode_path(@db_path)}?foreign_keys=ON&journal_mode=WAL&busy_timeout=5000"
      @db = DB.open(@db_uri)
      migrate
    end

    def close : Nil
      db.close
    end

    # A DEDICATED connection for the schema-rebuild migrations: PRAGMA
    # foreign_keys is PER-CONNECTION and DB.open pools, so toggling it
    # around db.transaction could land the OFF on one pooled connection
    # and the transaction on another (FK still on: the DROP TABLE would
    # cascade the whole history away). One pinned connection runs the
    # entire OFF -> transaction -> ON sequence.
    private def with_pinned_connection
      DB.connect(@db_uri) { |conn| yield conn }
    end

    # crystal-sqlite3 prepares one statement at a time, so the multi-statement
    # schema script is split and executed statement by statement.
    private def migrate : Nil
      SCHEMA.split(/;\s*\n/).each do |statement|
        statement = statement.strip
        next if statement.empty?
        db.exec statement
      end
      migrate_columns
      migrate_agent_registration
      migrate_payload_agent
      seed_loaders
    end

    # Adds columns introduced after a table's first release. Databases created
    # before listeners existed get them here; fresh ones already have them
    # from the schema above, so the check makes this a no-op either way.
    private def migrate_columns : Nil
      unless table_has_column?("agents", "listener_id")
        db.exec "ALTER TABLE agents ADD COLUMN listener_id TEXT REFERENCES listeners(id) ON DELETE SET NULL"
      end
      unless table_has_column?("payloads", "listener_id")
        db.exec "ALTER TABLE payloads ADD COLUMN listener_id TEXT REFERENCES listeners(id) ON DELETE SET NULL"
      end
      # Transport layer: listeners pick http (HTTP over TCP), tcp (raw Halite
      # frames over TCP) or dns (UDP) transport; payloads snapshot their
      # listener's choice at build time.
      unless table_has_column?("listeners", "kind")
        db.exec "ALTER TABLE listeners ADD COLUMN kind TEXT NOT NULL DEFAULT 'http'"
      end
      unless table_has_column?("listeners", "domain")
        db.exec "ALTER TABLE listeners ADD COLUMN domain TEXT"
      end
      unless table_has_column?("payloads", "transport")
        db.exec "ALTER TABLE payloads ADD COLUMN transport TEXT NOT NULL DEFAULT 'http'"
      end
      unless table_has_column?("payloads", "dns_domain")
        db.exec "ALTER TABLE payloads ADD COLUMN dns_domain TEXT"
      end
      unless table_has_column?("payloads", "debug")
        db.exec "ALTER TABLE payloads ADD COLUMN debug INTEGER NOT NULL DEFAULT 0"
      end
      # Optional kill date (ISO YYYY-MM-DD): baked into the build as
      # -DHALITE_KILL_EPOCH; the implant exits cleanly on/after it.
      unless table_has_column?("payloads", "kill_date")
        db.exec "ALTER TABLE payloads ADD COLUMN kill_date TEXT"
      end
      # Sleep obfuscation: the wait primitive (-DHALITE_SLEEP_TECH:
      # win32/nt/sys/ekko/zilean/foliage) and the in-memory mask axis
      # (-DHALITE_SLEEP_MASK: none/xor/rc4/aes/chacha20/salsa20) baked
      # at build time.
      unless table_has_column?("payloads", "sleep_tech")
        db.exec "ALTER TABLE payloads ADD COLUMN sleep_tech TEXT NOT NULL DEFAULT 'win32'"
      end
      unless table_has_column?("payloads", "sleep_mask")
        db.exec "ALTER TABLE payloads ADD COLUMN sleep_mask TEXT NOT NULL DEFAULT 'none'"
      end
      # Beacon->beacon pivot attribution (docs/protocol.md "Pivoting"): the
      # agent that relayed this one's first check-in through its pivot
      # listener; NULL for direct connections.
      unless table_has_column?("agents", "parent_agent_id")
        db.exec "ALTER TABLE agents ADD COLUMN parent_agent_id TEXT"
      end
      # Malleable payload profile (docs/protocol.md "Malleable profiles"): a
      # normalized JSON snapshot, immutable once the listener exists. NULL ==
      # the default (today's fixed wire). Listeners own the canonical profile;
      # payloads snapshot their listener's at build time.
      unless table_has_column?("listeners", "profile")
        db.exec "ALTER TABLE listeners ADD COLUMN profile TEXT"
      end
      unless table_has_column?("payloads", "profile")
        db.exec "ALTER TABLE payloads ADD COLUMN profile TEXT"
      end
      db.exec "CREATE INDEX IF NOT EXISTS idx_agents_listener ON agents(listener_id)"
    end

    # first_seen/last_seen used to be stamped at agent creation; now the
    # agent record is *initialized on its first check-in* and both columns
    # stay NULL until then. SQLite cannot ALTER COLUMN nullability, so old
    # databases get a table rebuild (the 12-step procedure, simplified:
    # foreign keys off, copy, drop, rename). Runs after migrate_columns so
    # the listener_id column is guaranteed to exist for the copy.
    private def migrate_agent_registration : Nil
      return unless table_has_column?("agents", "first_seen")
      notnull = db.scalar(
        "SELECT \"notnull\" FROM pragma_table_info('agents') WHERE name = 'first_seen'",
      )
      return if notnull.is_a?(Int) && notnull == 0 # already nullable

      with_pinned_connection do |conn|
        conn.exec "PRAGMA foreign_keys=OFF"
        conn.transaction do
          conn.exec <<-SQL
            CREATE TABLE agents_rebuild (
              id          TEXT PRIMARY KEY,
              name        TEXT NOT NULL,
              key         TEXT NOT NULL,
              status      TEXT NOT NULL DEFAULT 'active',
              tags        TEXT NOT NULL DEFAULT '',
              notes       TEXT NOT NULL DEFAULT '',
              hostname    TEXT,
              username    TEXT,
              ip          TEXT,
              os_info     TEXT,
              first_seen  TEXT,
              last_seen   TEXT,
              sleep       INTEGER NOT NULL DEFAULT 30,
              jitter      INTEGER NOT NULL DEFAULT 20,
              listener_id TEXT REFERENCES listeners(id) ON DELETE SET NULL,
              parent_agent_id TEXT
            )
          SQL
          conn.exec <<-SQL
            INSERT INTO agents_rebuild
              (id, name, key, status, tags, notes, hostname, username, ip,
               os_info, first_seen, last_seen, sleep, jitter, listener_id,
               parent_agent_id)
            SELECT
              id, name, key, status, tags, notes, hostname, username, ip,
              os_info, first_seen, last_seen, sleep, jitter, listener_id,
              parent_agent_id
            FROM agents
          SQL
          conn.exec "DROP TABLE agents"
          conn.exec "ALTER TABLE agents_rebuild RENAME TO agents"
        end
        conn.exec "PRAGMA foreign_keys=ON"
        # The drop took idx_agents_listener with it.
        conn.exec "CREATE INDEX IF NOT EXISTS idx_agents_listener ON agents(listener_id)"
      end
    end

    # payloads.agent_id used to be NOT NULL ... ON DELETE CASCADE (the build
    # provisioned its agent up front). Builds now carry no identity — the
    # implant registers on its first check-in — so the column is nullable and
    # deleting an agent no longer deletes its payload's build history. SQLite
    # cannot ALTER COLUMN, so old databases get a table rebuild.
    private def migrate_payload_agent : Nil
      notnull = db.scalar(
        "SELECT \"notnull\" FROM pragma_table_info('payloads') WHERE name = 'agent_id'",
      )
      return if notnull.nil? || (notnull.is_a?(Int) && notnull == 0) # already nullable

      with_pinned_connection do |conn|
        conn.exec "PRAGMA foreign_keys=OFF"
        conn.transaction do
          # transport/dns_domain/debug/kill_date/sleep_tech/sleep_mask/profile
          # were added by migrate_columns (which runs first) — the rebuild has to
          # carry them over or they vanish.
          conn.exec <<-SQL
            CREATE TABLE payloads_rebuild (
              id          INTEGER PRIMARY KEY AUTOINCREMENT,
              agent_id    TEXT REFERENCES agents(id) ON DELETE SET NULL,
              listener_id TEXT REFERENCES listeners(id) ON DELETE SET NULL,
              artifact    TEXT NOT NULL DEFAULT 'exe',
              arch        TEXT NOT NULL DEFAULT 'x64',
              host        TEXT NOT NULL,
              port        INTEGER NOT NULL,
              sleep       INTEGER NOT NULL DEFAULT 30,
              jitter      INTEGER NOT NULL DEFAULT 20,
              name        TEXT NOT NULL,
              status      TEXT NOT NULL DEFAULT 'building',
              size        INTEGER NOT NULL DEFAULT 0,
              log         TEXT NOT NULL DEFAULT '',
              created_at  TEXT NOT NULL,
              transport   TEXT NOT NULL DEFAULT 'http',
              dns_domain  TEXT,
              debug       INTEGER NOT NULL DEFAULT 0,
              kill_date   TEXT,
              sleep_tech  TEXT NOT NULL DEFAULT 'win32',
              sleep_mask  TEXT NOT NULL DEFAULT 'none',
              profile     TEXT
            )
          SQL
          conn.exec <<-SQL
            INSERT INTO payloads_rebuild
              (id, agent_id, listener_id, artifact, arch, host, port, sleep,
               jitter, name, status, size, log, created_at, transport, dns_domain,
               debug, kill_date, sleep_tech, sleep_mask, profile)
            SELECT
              id, agent_id, listener_id, artifact, arch, host, port, sleep,
              jitter, name, status, size, log, created_at, transport, dns_domain,
              debug, kill_date, sleep_tech, sleep_mask, profile
            FROM payloads
          SQL
          conn.exec "DROP TABLE payloads"
          conn.exec "ALTER TABLE payloads_rebuild RENAME TO payloads"
        end
        conn.exec "PRAGMA foreign_keys=ON"
        # The drop took idx_payloads_agent with it.
        conn.exec "CREATE INDEX IF NOT EXISTS idx_payloads_agent ON payloads(agent_id, id)"
      end
    end

    private def table_has_column?(table : String, column : String) : Bool
      count = db.scalar("SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?", table, column)
      count.is_a?(Int64 | Int32) && count > 0
    end

    private def now : String
      Time.utc.to_rfc3339
    end

    SCHEMA = <<-SQL
      CREATE TABLE IF NOT EXISTS listeners (
        id         TEXT PRIMARY KEY,
        name       TEXT NOT NULL UNIQUE,
        host       TEXT NOT NULL,
        port       INTEGER NOT NULL,
        sleep      INTEGER NOT NULL DEFAULT 30,
        jitter     INTEGER NOT NULL DEFAULT 20,
        enabled    INTEGER NOT NULL DEFAULT 1,
        notes      TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        kind       TEXT NOT NULL DEFAULT 'http',
        domain     TEXT,
        profile    TEXT,
        pipe_path  TEXT,
        doh_url    TEXT,
        tls_cert   TEXT,
        tls_key    TEXT
      );

      CREATE TABLE IF NOT EXISTS agents (
        id          TEXT PRIMARY KEY,
        name        TEXT NOT NULL,
        key         TEXT NOT NULL,
        status      TEXT NOT NULL DEFAULT 'active',
        tags        TEXT NOT NULL DEFAULT '',
        notes       TEXT NOT NULL DEFAULT '',
        hostname    TEXT,
        username    TEXT,
        ip          TEXT,
        os_info     TEXT,
        first_seen  TEXT,
        last_seen   TEXT,
        sleep       INTEGER NOT NULL DEFAULT 30,
        jitter      INTEGER NOT NULL DEFAULT 20,
        listener_id TEXT REFERENCES listeners(id) ON DELETE SET NULL,
        parent_agent_id TEXT,
        pivot_only  INTEGER NOT NULL DEFAULT 0
      );

      CREATE TABLE IF NOT EXISTS tasks (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id      TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        type          TEXT NOT NULL,
        args          TEXT NOT NULL DEFAULT '{}',
        status        TEXT NOT NULL DEFAULT 'queued',
        created_at    TEXT NOT NULL,
        dispatched_at TEXT,
        completed_at  TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_tasks_agent ON tasks(agent_id, status, id);

      CREATE TABLE IF NOT EXISTS task_results (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        task_id    INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        agent_id   TEXT NOT NULL,
        exit_code  INTEGER,
        stdout     TEXT NOT NULL DEFAULT '',
        stderr     TEXT NOT NULL DEFAULT '',
        data_b64   TEXT,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_results_task ON task_results(task_id);

      CREATE TABLE IF NOT EXISTS payloads (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id    TEXT REFERENCES agents(id) ON DELETE SET NULL,
        listener_id TEXT REFERENCES listeners(id) ON DELETE SET NULL,
        artifact    TEXT NOT NULL DEFAULT 'exe',
        arch       TEXT NOT NULL DEFAULT 'x64',
        host       TEXT NOT NULL,
        port       INTEGER NOT NULL,
        sleep      INTEGER NOT NULL DEFAULT 30,
        jitter     INTEGER NOT NULL DEFAULT 20,
        name       TEXT NOT NULL,
        status     TEXT NOT NULL DEFAULT 'building',
        size       INTEGER NOT NULL DEFAULT 0,
        log        TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        transport  TEXT NOT NULL DEFAULT 'http',
        dns_domain TEXT,
        doh_url    TEXT,
        debug      INTEGER NOT NULL DEFAULT 0,
        kill_date  TEXT,
        sleep_tech TEXT NOT NULL DEFAULT 'win32',
        sleep_mask TEXT NOT NULL DEFAULT 'none',
        profile    TEXT,
        pipe_path  TEXT,
        /* HTTPS listener snapshot (docs/protocol.md "HTTPS listeners"):
           http builds whose listener carried a certificate at build time
           (-DHALITE_HTTPS). The cert/key paths stay server-side. */
        tls        INTEGER NOT NULL DEFAULT 0
      );
      CREATE INDEX IF NOT EXISTS idx_payloads_agent ON payloads(agent_id, id);

      CREATE TABLE IF NOT EXISTS events (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id   TEXT,
        kind       TEXT NOT NULL,
        payload    TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_events_agent ON events(agent_id, id);

      /* One chunked result upload in flight per agent (docs/protocol.md
       * "Chunked result uploads"): *data* accumulates the received slices
       * of the serialized result record (a binary RES_* TLV stream) until
       * it reaches *total* bytes. Rows written before the wire-protocol
       * switch may still hold TEXT; read(Bytes) accepts either. */
      CREATE TABLE IF NOT EXISTS uploads (
        agent_id TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
        task_id  INTEGER NOT NULL,
        total    INTEGER NOT NULL,
        data     BLOB NOT NULL DEFAULT x''
      );

      CREATE TABLE IF NOT EXISTS api_tokens (
        token      TEXT PRIMARY KEY,
        name       TEXT NOT NULL DEFAULT 'default',
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS settings (
        key        TEXT PRIMARY KEY,
        value      TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      /* Discord-style webhook delivery (docs/protocol.md "Webhooks"):
       *event kinds* is a comma-separated subscription list (NULL or empty =
       *every kind*); *template* is an optional JSON body template (NULL =
       *the Discord-compatible default). Rows are upserted by name from the
       * config file's webhooks: section on every startup. */
      CREATE TABLE IF NOT EXISTS webhooks (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        name       TEXT NOT NULL UNIQUE,
        url        TEXT NOT NULL,
        events     TEXT,
        template   TEXT,
        enabled    INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL
      );

      /* Stored COFF object files (BOFs) for in-memory execution (see
       * docs/protocol.md "BOFs"; the loader is implant/src/bof.c): *bytes*
       * is the raw object the client uploaded (1 MiB cap, enforced at the
       * REST layer), *sha256* computed server-side at insert. The API
       * lists metadata only (BOF_COLUMNS); bytes are read on demand at
       * task dispatch time. */
      CREATE TABLE IF NOT EXISTS bofs (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        name       TEXT NOT NULL UNIQUE,
        sha256     TEXT NOT NULL,
        size       INTEGER NOT NULL,
        bytes      BLOB NOT NULL,
        created_at TEXT NOT NULL
      );

      /* Stored .NET executables for the `dotnet` task (see
       * docs/protocol.md "Dotnet"; the implant-side executors are
       * implant/src/dotnet.c): *bytes* is the raw file the client
       * uploaded. No size cap is imposed (Framework exes are small,
       * self-contained single-file exes are large — the SQLite blob and
       * the REST JSON body simply scale with it); *sha256* is computed
       * server-side at insert. Identity is (name, parsed .NET version),
       * so the same tool may be stored once per runtime version; a null
       * version counts as one shared empty bucket. The API lists metadata
       * only (DOTNET_COLUMNS); bytes are read on demand at task dispatch. */
      CREATE TABLE IF NOT EXISTS dotnets (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        name       TEXT NOT NULL,
        sha256     TEXT NOT NULL,
        size       INTEGER NOT NULL,
        dotnet_version TEXT,
        bytes      BLOB NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE UNIQUE INDEX IF NOT EXISTS dotnets_name_version_idx ON dotnets (name, COALESCE(dotnet_version, ''));

      /* Stored loader templates (docs/protocol.md "Loaders"): editable
       * Crinja/Jinja text rendered around a bin payload at download or
       * hosting time. *kind* is the target script extension (ps1/hta/vba/
       * ...); *body* is the template source. Seeded with the ps1/hta bases
       * into an empty table by Store#seed_loaders (parameterized inserts,
       * because migrate() splits this script on semicolon-newline). */
      CREATE TABLE IF NOT EXISTS loaders (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        name       TEXT NOT NULL UNIQUE,
        kind       TEXT NOT NULL,
        body       TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      /* Persistent per-agent session state (docs/protocol.md "Session
       * state"): everything the operator client needs to rebuild an
       * implant's working view after a reload or a switch away and back.
       * Append-only rows keyed to the agent; the client replays them
       * oldest-first (newer rows overwrite older data — a re-listed
       * folder, a newer ps snapshot). */

      /* The working directory of the implant's session (cd tasks),
       * one row per agent. */
      CREATE TABLE IF NOT EXISTS agent_sessions (
        agent_id   TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
        cwd        TEXT,
        updated_at TEXT NOT NULL
      );

      /* The console transcript: one row per dispatch/result line, capped
       * at CONSOLE_MAX_LINES newest rows per agent (the client's own
       * buffer cap — older rows are pruned on write). */
      CREATE TABLE IF NOT EXISTS agent_console (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id   TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        level      INTEGER NOT NULL DEFAULT 1,
        text       TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_console_agent ON agent_console(agent_id, id);

      /* Process snapshots: one row per completed `ps` task, raw stdout.
       * Reconstruction just takes the newest row. */
      CREATE TABLE IF NOT EXISTS agent_processes (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id     TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        task_id      INTEGER NOT NULL,
        executed_at  TEXT NOT NULL,
        retrieved_at TEXT NOT NULL,
        stdout       TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_processes_agent ON agent_processes(agent_id, id);

      /* Directory listings: one row per completed `enum_dir` task.
       * *path* is the folder as the implant resolved it; the replay
       * applies rows oldest-first so a folder listed twice ends up with
       * the newest data. */
      CREATE TABLE IF NOT EXISTS agent_dir_listings (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id     TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        path         TEXT NOT NULL,
        task_id      INTEGER NOT NULL,
        executed_at  TEXT NOT NULL,
        retrieved_at TEXT NOT NULL,
        listing      TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_listings_agent ON agent_dir_listings(agent_id, id);

      /* Files pulled from implants with the `download` task: one row per
       * download task (UNIQUE task_id — a re-run refreshes the row instead
       * of duplicating it), *bytes* the raw file (the implant caps
       * download payloads at 4 MiB), *sha256* computed server-side at
       * insert (bofs precedent). The API lists metadata only; bytes ride
       * /api/v1/downloads/:id/download. */
      CREATE TABLE IF NOT EXISTS downloads (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id   TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        task_id    INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        path       TEXT NOT NULL,
        filename   TEXT NOT NULL,
        size       INTEGER NOT NULL,
        sha256     TEXT NOT NULL,
        bytes      BLOB NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE UNIQUE INDEX IF NOT EXISTS idx_downloads_task ON downloads(task_id);
      CREATE INDEX IF NOT EXISTS idx_downloads_agent ON downloads(agent_id, id);

      /* TimeLoops (docs/protocol.md "TimeLoop"): one row per repeated
       * command the operator started. The type and args columns are the
       * inner task to re-run, count the total iterations, interval_sec
       * the fixed cadence between them (0 = queue them all at once).
       * iteration counts the iterations already enqueued; next_run_at is
       * when the next one is due; status is active/done/stopped. A
       * background fiber (loop_scheduler.cr) enqueues due iterations as
       * ordinary task rows tagged args.loop = {id, iteration, total} —
       * the iterations themselves live in the tasks table, so everything
       * downstream (dispatch, results, Jobs table, webhooks) works
       * unchanged, and loops survive server restarts. */
      CREATE TABLE IF NOT EXISTS loops (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        agent_id     TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        type         TEXT NOT NULL,
        args         TEXT NOT NULL DEFAULT '{}',
        count        INTEGER NOT NULL,
        interval_sec INTEGER NOT NULL DEFAULT 0,
        iteration    INTEGER NOT NULL DEFAULT 0,
        status       TEXT NOT NULL DEFAULT 'active',
        created_at   TEXT NOT NULL,
        next_run_at  TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_loops_due ON loops(status, next_run_at);
    SQL

    # ---------------------------------------------------------------- tokens

    # Seeds the bootstrap token, REPLACING any superseded one of the same
    # name: repeated bootstraps (a changed HALITE_API_TOKEN) would
    # otherwise leave every old token valid forever. Returns true when
    # the token was newly inserted — the caller logs the secret only
    # then (a token re-seeded on every boot is a secret copy in the logs
    # forever).
    def ensure_token(token : String, name : String = "bootstrap") : Bool
      inserted = db.exec(
        "INSERT OR IGNORE INTO api_tokens (token, name, created_at) VALUES (?, ?, ?)",
        token, name, now,
      ).rows_affected > 0
      db.exec("DELETE FROM api_tokens WHERE name = ? AND token <> ?", name, token)
      inserted
    end

    def valid_token?(token : String?) : Bool
      return false if token.nil?
      token = token.strip
      return false if token.empty?
      begin
        !db.scalar("SELECT 1 FROM api_tokens WHERE token = ?", token).nil?
      rescue DB::NoResultsError
        false
      end
    end

    # ---------------------------------------------------------------- listeners

    def create_listener(name : String, host : String, port : Int32,
                        sleep_sec : Int32 = 30, jitter_pct : Int32 = 20,
                        notes : String = "", enabled : Bool = true,
                        kind : String = "http", domain : String? = nil,
                        profile : String? = nil, pipe_path : String? = nil,
                        doh_url : String? = nil, tls_cert : String? = nil,
                        tls_key : String? = nil) : Listener
      id = Random::Secure.hex(8)
      db.exec(
        "INSERT INTO listeners (id, name, host, port, sleep, jitter, enabled, notes, created_at, kind, domain, profile, pipe_path, doh_url, tls_cert, tls_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        id, name, host, port, sleep_sec, jitter_pct, enabled ? 1 : 0, notes, now, kind, domain, profile, pipe_path, doh_url, tls_cert, tls_key,
      )
      listener(id).not_nil!
    end

    def listener(id : String) : Listener?
      db.query_one?("SELECT #{LISTENER_COLUMNS} FROM listeners l WHERE l.id = ? LIMIT 1", id, as: Listener)
    end

    def listener_by_name(name : String) : Listener?
      db.query_one?("SELECT #{LISTENER_COLUMNS} FROM listeners l WHERE l.name = ? LIMIT 1", name, as: Listener)
    end

    def list_listeners : Array(Listener)
      db.query_all("SELECT #{LISTENER_COLUMNS} FROM listeners l ORDER BY l.name", as: Listener)
    end

    # Partial update; nil fields are left alone. *enabled* takes a Bool so
    # "set to false" is distinguishable from "not mentioned".
    def update_listener(id : String, name : String? = nil, host : String? = nil,
                        port : Int32? = nil, sleep_sec : Int32? = nil,
                        jitter_pct : Int32? = nil, enabled : Bool? = nil,
                        notes : String? = nil, kind : String? = nil,
                        domain : String? = nil,
                        profile : String? = nil, pipe_path : String? = nil,
                        doh_url : String? = nil, tls_cert : String? = nil,
                        tls_key : String? = nil) : Listener?
      sets = [] of String
      args = [] of DB::Any
      if name
        sets << "name = ?"
        args << name
      end
      if host
        sets << "host = ?"
        args << host
      end
      if port
        sets << "port = ?"
        args << port
      end
      if sleep_sec
        sets << "sleep = ?"
        args << sleep_sec
      end
      if jitter_pct
        sets << "jitter = ?"
        args << jitter_pct
      end
      unless enabled.nil?
        sets << "enabled = ?"
        args << (enabled ? 1 : 0)
      end
      if notes
        sets << "notes = ?"
        args << notes
      end
      if kind
        sets << "kind = ?"
        args << kind
      end
      if domain
        sets << "domain = ?"
        args << domain
      end
      if profile
        sets << "profile = ?"
        args << profile
      end
      if pipe_path
        sets << "pipe_path = ?"
        args << pipe_path
      end
      if doh_url
        sets << "doh_url = ?"
        args << doh_url
      end
      if tls_cert
        sets << "tls_cert = ?"
        args << tls_cert
      end
      if tls_key
        sets << "tls_key = ?"
        args << tls_key
      end
      return nil if sets.empty?
      args << id
      db.exec("UPDATE listeners SET #{sets.join(", ")} WHERE id = ?", args: args)
      listener(id)
    end

    # Config-file re-application: every field is re-applied EXACTLY (the
    # file is authoritative — the webhook upsert precedent), including
    # clearing *domain*/*profile* back to NULL when the entry omits them
    # (#update_listener's nil-fields-are-left-alone cannot express that,
    # so a stored row could keep a shape the file no longer declares).
    def reapply_listener(id : String, host : String, port : Int32,
                         sleep_sec : Int32, jitter_pct : Int32, enabled : Bool,
                         notes : String, kind : String,
                         domain : String?, profile : String?, pipe_path : String? = nil,
                         doh_url : String? = nil, tls_cert : String? = nil,
                         tls_key : String? = nil) : Listener?
      db.exec(
        "UPDATE listeners SET host = ?, port = ?, sleep = ?, jitter = ?, enabled = ?, " \
        "notes = ?, kind = ?, domain = ?, profile = ?, pipe_path = ?, doh_url = ?, tls_cert = ?, tls_key = ? WHERE id = ?",
        host, port, sleep_sec, jitter_pct, enabled ? 1 : 0, notes, kind, domain, profile, pipe_path, doh_url, tls_cert, tls_key, id,
      )
      listener(id)
    end

    # Returns the row about to be removed. agents.listener_id /
    # payloads.listener_id are nulled by their ON DELETE SET NULL foreign keys.
    def delete_listener(id : String) : Listener?
      removed = listener(id)
      db.exec("DELETE FROM listeners WHERE id = ?", id)
      removed
    end

    # ---------------------------------------------------------------- webhooks

    def create_webhook(name : String, url : String, events : String? = nil,
                       template : String? = nil, enabled : Bool = true) : Webhook
      result = db.exec(
        "INSERT INTO webhooks (name, url, events, template, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        name, url, events, template, enabled ? 1 : 0, now,
      )
      webhook(result.last_insert_id.to_i64).not_nil!
    end

    def webhook(id : Int64) : Webhook?
      db.query_one?("SELECT #{WEBHOOK_COLUMNS} FROM webhooks WHERE id = ? LIMIT 1", id, as: Webhook)
    end

    def webhook_by_name(name : String) : Webhook?
      db.query_one?("SELECT #{WEBHOOK_COLUMNS} FROM webhooks WHERE name = ? LIMIT 1", name, as: Webhook)
    end

    def list_webhooks : Array(Webhook)
      db.query_all("SELECT #{WEBHOOK_COLUMNS} FROM webhooks ORDER BY name", as: Webhook)
    end

    # Partial update; nil fields are left alone (same convention as
    # #update_listener — a column is only touched when the caller mentions
    # it). *enabled* takes a Bool so "set to false" is distinguishable from
    # "not mentioned". Config-file re-application uses #upsert_webhook
    # instead, which can also clear events/template back to NULL.
    def update_webhook(id : Int64, name : String? = nil, url : String? = nil,
                       events : String? = nil, template : String? = nil,
                       enabled : Bool? = nil) : Webhook?
      sets = [] of String
      args = [] of DB::Any
      if name
        sets << "name = ?"
        args << name
      end
      if url
        sets << "url = ?"
        args << url
      end
      if events
        sets << "events = ?"
        args << events
      end
      if template
        sets << "template = ?"
        args << template
      end
      unless enabled.nil?
        sets << "enabled = ?"
        args << (enabled ? 1 : 0)
      end
      return nil if sets.empty?
      args << id
      db.exec("UPDATE webhooks SET #{sets.join(", ")} WHERE id = ?", args: args)
      webhook(id)
    end

    # Idempotent seed for config-file webhooks: upserts on the unique name.
    # The file is authoritative — url/events/template/enabled are re-applied
    # exactly (including clearing events/template back to NULL when the file
    # omits them), while id and created_at stay.
    def upsert_webhook(name : String, url : String, events : String? = nil,
                       template : String? = nil, enabled : Bool = true) : Webhook
      db.exec(
        "INSERT INTO webhooks (name, url, events, template, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?) " \
        "ON CONFLICT(name) DO UPDATE SET url = excluded.url, events = excluded.events, " \
        "template = excluded.template, enabled = excluded.enabled",
        name, url, events, template, enabled ? 1 : 0, now,
      )
      webhook_by_name(name).not_nil!
    end

    def delete_webhook(id : Int64) : Webhook?
      removed = webhook(id)
      db.exec("DELETE FROM webhooks WHERE id = ?", id)
      removed
    end

    # ---------------------------------------------------------------- loaders

    # Stores an editable loader template (docs/protocol.md "Loaders"). Name,
    # kind and body were validated by the caller (api.cr); a duplicate name
    # raises SQLite3::Exception (UNIQUE).
    def create_loader(name : String, kind : String, body : String) : Loader
      result = db.exec(
        "INSERT INTO loaders (name, kind, body, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
        name, kind, body, now, now,
      )
      loader(result.last_insert_id.to_i64).not_nil!
    end

    def loader(id : Int64) : Loader?
      db.query_one?("SELECT #{LOADER_COLUMNS} FROM loaders WHERE id = ? LIMIT 1", id, as: Loader)
    end

    def list_loaders : Array(Loader)
      db.query_all("SELECT #{LOADER_COLUMNS} FROM loaders ORDER BY name", as: Loader)
    end

    def update_loader(id : Int64, name : String, kind : String, body : String) : Loader?
      return nil unless loader(id)
      db.exec(
        "UPDATE loaders SET name = ?, kind = ?, body = ?, updated_at = ? WHERE id = ?",
        name, kind, body, now, id,
      )
      loader(id)
    end

    def delete_loader(id : Int64) : Loader?
      removed = loader(id)
      db.exec("DELETE FROM loaders WHERE id = ?", id)
      removed
    end

    # Seeds the ps1/hta base templates into an EMPTY loaders table. Kept out
    # of SCHEMA on purpose: migrate() splits that script on ";\n", and the
    # template bodies contain semicolons followed by newlines all over, so
    # the seeds ride as parameterized inserts instead.
    private def seed_loaders : Nil
      return unless db.query_one("SELECT COUNT(*) FROM loaders", as: Int64) == 0
      [{"ps1", PS1_SEED}, {"hta", Halite.hta_seed}].each do |kind, body|
        db.exec(
          "INSERT INTO loaders (name, kind, body, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
          "base-#{kind}", kind, body, now, now,
        )
      end
    end

    # ---------------------------------------------------------------- bofs

    # Stores an uploaded COFF object (docs/protocol.md "BOFs"). Name and
    # size were validated by the caller (routes.cr); the sha256 is computed
    # here so the stored value always covers exactly the bytes the implant
    # will receive. A duplicate name raises SQLite3::Exception (UNIQUE).
    def create_bof(name : String, bytes : Bytes) : Bof
      digest = OpenSSL::Digest.new("SHA256")
      digest.update(bytes)
      result = db.exec(
        "INSERT INTO bofs (name, sha256, size, bytes, created_at) VALUES (?, ?, ?, ?, ?)",
        name, digest.hexfinal, bytes.size.to_i64, bytes, now,
      )
      bof(result.last_insert_id.to_i64).not_nil!
    end

    def bof(id : Int64) : Bof?
      db.query_one?("SELECT #{BOF_COLUMNS} FROM bofs WHERE id = ? LIMIT 1", id, as: Bof)
    end

    def bof_by_name(name : String) : Bof?
      db.query_one?("SELECT #{BOF_COLUMNS} FROM bofs WHERE name = ? LIMIT 1", name, as: Bof)
    end

    def list_bofs : Array(Bof)
      db.query_all("SELECT #{BOF_COLUMNS} FROM bofs ORDER BY name", as: Bof)
    end

    # Raw object bytes for wire dispatch: wire.cr task_record resolves a
    # bof task's bof_id to these and rides them as TK_DATA. nil when the
    # row is gone (the task then dispatches without data and the implant
    # fails it gracefully).
    def bof_bytes(id : Int64) : Bytes?
      bytes = nil
      db.query("SELECT bytes FROM bofs WHERE id = ? LIMIT 1", id) do |rs|
        rs.each do
          bytes = rs.read(Bytes)
          break
        end
      end
      bytes
    end

    def delete_bof(id : Int64) : Bof?
      removed = bof(id)
      db.exec("DELETE FROM bofs WHERE id = ?", id)
      removed
    end

    # ---------------------------------------------------------------- dotnets

    # Stores an uploaded .NET executable (docs/protocol.md "Dotnet"). Name
    # was validated by the caller (routes.cr); the sha256 is computed here so
    # the stored value always covers exactly the bytes the implant will
    # receive. Identity is (name, .NET version): a duplicate pair raises
    # SQLite3::Exception (UNIQUE), while the same name with a different
    # version is allowed.
    def create_dotnet(name : String, bytes : Bytes) : Dotnet
      digest = OpenSSL::Digest.new("SHA256")
      digest.update(bytes)
      result = db.exec(
        "INSERT INTO dotnets (name, sha256, size, dotnet_version, bytes, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        name, digest.hexfinal, bytes.size.to_i64, DotnetMetadata.version(bytes), bytes, now,
      )
      dotnet(result.last_insert_id.to_i64).not_nil!
    end

    def dotnet(id : Int64) : Dotnet?
      db.query_one?("SELECT #{DOTNET_COLUMNS} FROM dotnets WHERE id = ? LIMIT 1", id, as: Dotnet)
    end

    def dotnet_by_name(name : String) : Dotnet?
      db.query_one?("SELECT #{DOTNET_COLUMNS} FROM dotnets WHERE name = ? LIMIT 1", name, as: Dotnet)
    end

    def list_dotnets : Array(Dotnet)
      db.query_all("SELECT #{DOTNET_COLUMNS} FROM dotnets ORDER BY name, dotnet_version", as: Dotnet)
    end

    # Raw file bytes for wire dispatch: wire.cr task_record resolves a
    # dotnet task's dotnet_id to these and rides them as TK_DATA. nil when
    # the row is gone (the task then dispatches without data and the implant
    # fails it gracefully).
    def dotnet_bytes(id : Int64) : Bytes?
      bytes = nil
      db.query("SELECT bytes FROM dotnets WHERE id = ? LIMIT 1", id) do |rs|
        rs.each do
          bytes = rs.read(Bytes)
          break
        end
      end
      bytes
    end

    def delete_dotnet(id : Int64) : Dotnet?
      removed = dotnet(id)
      db.exec("DELETE FROM dotnets WHERE id = ?", id)
      removed
    end

    # ---------------------------------------------------------------- downloads

    # Records a file an implant pulled with the `download` task (routes.cr
    # session_record calls this at result ingestion). One row per task: a
    # re-run (or re-reported) result refreshes the row instead of adding a
    # duplicate — the UNIQUE task_id index plus upsert. *filename* is the
    # basename of *path* (save dialog / Content-Disposition); the sha256 is
    # computed here so the stored value always covers exactly the stored
    # bytes. An empty file is a valid download (size 0).
    def record_download(agent_id : String, task_id : Int64, path : String, bytes : Bytes) : Download
      # Basename of the remote path (Windows or POSIX separators) — the
      # save-dialog / Content-Disposition suggestion.
      last_sep = Math.max(path.rindex('/') || -1, path.rindex('\\') || -1)
      filename = last_sep >= 0 ? path[last_sep + 1..] : path
      filename = "result.bin" if filename.empty?
      digest = OpenSSL::Digest.new("SHA256")
      digest.update(bytes)
      db.exec(
        "INSERT INTO downloads (agent_id, task_id, path, filename, size, sha256, bytes, created_at) " \
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?) " \
        "ON CONFLICT(task_id) DO UPDATE SET agent_id = excluded.agent_id, path = excluded.path, " \
        "filename = excluded.filename, size = excluded.size, sha256 = excluded.sha256, " \
        "bytes = excluded.bytes, created_at = excluded.created_at",
        agent_id, task_id, path, filename, bytes.size.to_i64, digest.hexfinal, bindable(bytes), now,
      )
      download_by_task(task_id).not_nil!
    end

    def download(id : Int64) : Download?
      db.query_one?("SELECT #{DOWNLOAD_COLUMNS} FROM downloads WHERE id = ? LIMIT 1", id, as: Download)
    end

    def download_by_task(task_id : Int64) : Download?
      db.query_one?("SELECT #{DOWNLOAD_COLUMNS} FROM downloads WHERE task_id = ? LIMIT 1", task_id, as: Download)
    end

    # Every recorded download for one agent, newest first, metadata only
    # (the raw bytes ride /api/v1/downloads/:id/download).
    def list_downloads(agent_id : String, limit : Int32 = 200) : Array(Download)
      db.query_all("SELECT #{DOWNLOAD_COLUMNS} FROM downloads WHERE agent_id = ? ORDER BY id DESC LIMIT ?", agent_id, limit, as: Download)
    end

    # Raw file bytes for the /download endpoint. nil when the row is gone.
    def download_bytes(id : Int64) : Bytes?
      bytes = nil
      db.query("SELECT bytes FROM downloads WHERE id = ? LIMIT 1", id) do |rs|
        rs.each do
          bytes = rs.read(Bytes)
          break
        end
      end
      bytes
    end

    # ---------------------------------------------------------------- agents

    # Provisioning only (listener-first payload generation): the record has
    # no identity yet — first_seen/last_seen stay NULL until the implant's
    # first check-in initializes it (touch_agent). *parent_id* attributes a
    # registration that arrived relayed through another agent's pivot
    # listener (docs/protocol.md "Pivoting").
    def create_agent(name : String, sleep_sec : Int32 = 30, jitter_pct : Int32 = 20,
                     tags : String = "", listener_id : String? = nil,
                     parent_id : String? = nil, pivot_only : Bool = false) : Agent
      id = Random::Secure.hex(8)
      key = Random::Secure.hex(16)
      db.exec(
        "INSERT INTO agents (id, name, key, sleep, jitter, tags, listener_id, parent_agent_id, pivot_only) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        id, name, key, sleep_sec, jitter_pct, tags, listener_id, parent_id, pivot_only ? 1 : 0,
      )
      Agent.new(
        id: id, name: name, key: key, status: "active", tags: tags, notes: "",
        hostname: nil, username: nil, ip: nil, os_info: nil,
        first_seen: nil, last_seen: nil, sleep: sleep_sec, jitter: jitter_pct,
        listener_id: listener_id, parent_agent_id: parent_id, pivot_only: pivot_only,
      )
    end

    # Attributes an agent to the pivot relay that carried its check-in,
    # ONCE (docs/protocol.md "Pivoting"): the COALESCE-style guard keeps the
    # first attribution — a later direct (or differently relayed) check-in
    # never rewrites it.
    def set_agent_parent(id : String, parent_id : String) : Bool
      db.exec("UPDATE agents SET parent_agent_id = ? WHERE id = ? AND parent_agent_id IS NULL",
        parent_id, id
      ).rows_affected > 0
    end

    def agent(id : String) : Agent?
      db.query_one?("SELECT #{AGENT_COLUMNS} FROM agents a WHERE a.id = ? LIMIT 1", id, as: Agent)
    end

    def agent_by_key(key : String) : Agent?
      db.query_one?("SELECT #{AGENT_COLUMNS} FROM agents a WHERE a.key = ? LIMIT 1", key, as: Agent)
    end

    def list_agents : Array(Agent)
      db.query_all("SELECT #{AGENT_COLUMNS} FROM agents a ORDER BY a.last_seen DESC", as: Agent)
    end

    def update_agent(id : String, name : String? = nil, notes : String? = nil, tags : String? = nil,
                     sleep_sec : Int32? = nil, jitter_pct : Int32? = nil, status : String? = nil) : Agent?
      sets = [] of String
      args = [] of DB::Any
      if name
        sets << "name = ?"
        args << name
      end
      if notes
        sets << "notes = ?"
        args << notes
      end
      if tags
        sets << "tags = ?"
        args << tags
      end
      if sleep_sec
        sets << "sleep = ?"
        args << sleep_sec
      end
      if jitter_pct
        sets << "jitter = ?"
        args << jitter_pct
      end
      if status
        sets << "status = ?"
        args << status
      end
      return nil if sets.empty?
      args << id
      db.exec("UPDATE agents SET #{sets.join(", ")} WHERE id = ?", args: args)
      agent(id)
    end

    def delete_agent(id : String) : Bool
      # The events table carries no foreign key to agents (server-side
      # events have a NULL agent_id and pre-FK rows exist), so the
      # agent's events are cleaned up explicitly — otherwise a
      # long-running server accumulates orphan rows forever.
      db.exec("DELETE FROM events WHERE agent_id = ?", id)
      db.exec("DELETE FROM agents WHERE id = ?", id).rows_affected > 0
    end

    # Marks an agent seen — this *initializes* the record on the first
    # check-in (first_seen flips from NULL; hostname/username/os_info are
    # captured from the identity the implant sends) and bumps last_seen.
    def touch_agent(id : String, ip : String?, os_info : JSON::Any?) : Nil
      if os_info
        hostname = os_info["hostname"]?.try &.as_s?
        username = os_info["username"]?.try &.as_s?
        db.exec "UPDATE agents SET first_seen = COALESCE(first_seen, ?), last_seen = ?, ip = COALESCE(?, ip), os_info = ?, hostname = COALESCE(?, hostname), username = COALESCE(?, username) WHERE id = ?",
          now, now, ip, os_info.to_json, hostname, username, id
      else
        db.exec "UPDATE agents SET first_seen = COALESCE(first_seen, ?), last_seen = ?, ip = COALESCE(?, ip) WHERE id = ?",
          now, now, ip, id
      end
    end

    # ---------------------------------------------------------------- payloads

    # Registers a payload build — no agent yet: the implant that runs the
    # binary registers itself (by payload id) on its first check-in.
    def create_payload(artifact : String, arch : String, host : String,
                       port : Int32, sleep_sec : Int32, jitter_pct : Int32,
                       name : String, listener_id : String? = nil,
                       transport : String = "http",
                       dns_domain : String? = nil,
                       doh_url : String? = nil,
                       debug : Bool = false,
                       kill_date : String? = nil,
                       sleep_tech : String = "win32",
                       sleep_mask : String = "none",
                       profile : String? = nil, pipe_path : String? = nil,
                       tls : Bool = false) : Payload
      result = db.exec(
        "INSERT INTO payloads (listener_id, artifact, arch, host, port, sleep, jitter, name, created_at, transport, dns_domain, doh_url, debug, kill_date, sleep_tech, sleep_mask, profile, pipe_path, tls) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        listener_id, artifact, arch, host, port, sleep_sec, jitter_pct, name, now,
        transport, dns_domain, doh_url, debug ? 1 : 0, kill_date, sleep_tech, sleep_mask, profile, pipe_path, tls ? 1 : 0,
      )
      payload(result.last_insert_id.to_i64).not_nil!
    end

    # Records which agent registered a payload (set on that implant's first
    # check-in; the latest registrant wins).
    def set_payload_agent(payload_id : Int64, agent_id : String) : Nil
      db.exec("UPDATE payloads SET agent_id = ? WHERE id = ?", agent_id, payload_id)
    end

    def payload(id : Int64) : Payload?
      db.query_one?("SELECT #{PAYLOAD_COLUMNS} FROM payloads WHERE id = ? LIMIT 1", id, as: Payload)
    end

    def list_payloads(agent_id : String? = nil, limit : Int32 = 100) : Array(Payload)
      sql = "SELECT #{PAYLOAD_COLUMNS} FROM payloads"
      args = [] of DB::Any
      if agent_id
        sql += " WHERE agent_id = ?"
        args << agent_id
      end
      sql += " ORDER BY id DESC LIMIT ?"
      args << limit
      db.query_all(sql, args: args, as: Payload)
    end

    # Builder completion hook: records the outcome (and log/size) of a build.
    def update_payload(id : Int64, status : String, size : Int64, log : String) : Payload?
      db.exec("UPDATE payloads SET status = ?, size = ?, log = ? WHERE id = ?",
        status, size, log, id)
      payload(id)
    end

    # Returns the row about to be removed so callers can clean up its files.
    def delete_payload(id : Int64) : Payload?
      removed = payload(id)
      db.exec("DELETE FROM payloads WHERE id = ?", id)
      removed
    end

    # ---------------------------------------------------------------- tasks

    def create_task(agent_id : String, type : String, args : JSON::Any) : Task?
      return nil unless agent(agent_id)
      result = db.exec(
        "INSERT INTO tasks (agent_id, type, args, created_at) VALUES (?, ?, ?, ?)",
        agent_id, type, args.to_json, now,
      )
      task(result.last_insert_id.to_i64)
    end

    def task(id : Int64) : Task?
      db.query_one?("SELECT #{TASK_COLUMNS} FROM tasks WHERE id = ? LIMIT 1", id, as: Task)
    end

    def tasks_for_agent(agent_id : String, limit : Int32 = 100, status : String? = nil) : Array(Task)
      sql = "SELECT #{TASK_COLUMNS} FROM tasks WHERE agent_id = ?"
      args = [agent_id] of DB::Any
      if status
        sql += " AND status = ?"
        args << status
      end
      sql += " ORDER BY id DESC LIMIT ?"
      args << limit
      query_tasks(sql, args)
    end

    def list_tasks(agent_id : String? = nil, status : String? = nil, limit : Int32 = 100) : Array(Task)
      sql = "SELECT #{TASK_COLUMNS} FROM tasks"
      args = [] of DB::Any
      conditions = [] of String
      if agent_id
        conditions << "agent_id = ?"
        args << agent_id
      end
      if status
        conditions << "status = ?"
        args << status
      end
      sql += " WHERE #{conditions.join(" AND ")}" unless conditions.empty?
      sql += " ORDER BY id DESC LIMIT ?"
      args << limit
      query_tasks(sql, args)
    end

    # Staleness horizon for the 'dispatched' state: a task dispatched this
    # long ago with no recorded result and no upload in flight for it gets
    # requeued (see requeue_stale_dispatched). Generous on purpose: the
    # longest legitimate in-flight window is a 120s-timeout task plus one
    # beacon period for its result to ride back (chunked uploads exclude
    # themselves through their uploads row).
    STALE_DISPATCH = 5.minutes

    # Atomically hands up to *limit* queued tasks to an agent: marks them
    # dispatched and returns them. *task_byte_budget* (transports with a
    # fixed response cap, e.g. DNS) stops the walk before a task would push
    # the total past the budget — overflow tasks stay queued for the next
    # check-in. *task_max_bytes* caps a SINGLE task's resolved size (DNS:
    # the implant aborts an exchange whose response grows past its cap, so
    # a task that cannot fit one response stays queued instead of burning
    # the exchange + the stale-requeue cycle forever). The first task
    # always goes out regardless of the BUDGET (a huge task must not
    # starve forever) — within the hard cap.
    # Stale 'dispatched' rows for this agent are requeued first (a lost
    # response would otherwise strand them forever).
    def dispatch_tasks(agent_id : String, limit : Int32,
                       task_byte_budget : Int64? = nil,
                       task_max_bytes : Int64? = nil) : Array(Task)
      tasks = [] of Task
      db.transaction do |tx|
        conn = tx.connection
        requeue_stale_dispatched(conn, agent_id)
        ids = [] of Int64
        used = Int64.new(0)
        conn.query("SELECT id, type, args FROM tasks WHERE agent_id = ? AND status = 'queued' ORDER BY id LIMIT ?", agent_id, limit) do |rs|
          rs.each do
            id = rs.read(Int64)
            type = rs.read(String)
            args_text = rs.read(String)
            # Rough serialized size of the task JSON the response would
            # carry (id/type/status/timestamps + args); args dominates.
            task_size = Int64.new(160) + args_text.bytesize.to_i64
            if task_byte_budget || task_max_bytes
              # A task whose blob is resolved by REFERENCE (payload_id /
              # bof_id / dotnet_id) carries the stored artifact's size on
              # top of args — args alone underestimates it by the whole
              # blob. (Inline data_b64 args need no lookup: the base64
              # text already rides in args, covering the decoded bytes
              # with ~33% headroom.)
              task_size += referenced_blob_size(conn, type, args_text)
            end
            if max = task_max_bytes
              # Over the transport's hard per-response ceiling: stays
              # queued (it can never complete; see DNS_TASK_MAX).
              next if task_size > max
            end
            if budget = task_byte_budget
              break if !ids.empty? && used + task_size > budget
            end
            used += task_size
            ids << id
          end
        end
        next if ids.empty?
        ts = now
        ids.each do |id|
          conn.exec("UPDATE tasks SET status = 'dispatched', dispatched_at = ? WHERE id = ?", ts, id)
          tasks << fetch_task(conn, id).not_nil!
        end
      end
      tasks
    end

    # The on-wire size of a task's TK_DATA blob when args reference it by
    # id (wire.cr task_record resolves it at dispatch): inject reads the
    # payload's built 'bin' artifact, bof/dotnet read the stored rows.
    # Best-effort: a missing file/row contributes 0 (the task then
    # dispatches without data and the implant fails it gracefully).
    private def referenced_blob_size(conn : DB::Connection, type : String,
                                     args_text : String) : Int64
      args = Task.parse_args(args_text)
      h = args.as_h? || return Int64.new(0)
      case type
      when "inject"
        if (payload_id = h["payload_id"]?.try &.as_i64?)
          path = Builder.payload_file(payload_id, "bin")
          File.file?(path) ? File.size(path).to_i64 : Int64.new(0)
        else
          Int64.new(0)
        end
      when "bof"
        if (bof_id = h["bof_id"]?.try &.as_i64?)
          (conn.scalar("SELECT size FROM bofs WHERE id = ?", bof_id).as(Int64?) || Int64.new(0))
        else
          Int64.new(0)
        end
      when "dotnet"
        if (dotnet_id = h["dotnet_id"]?.try &.as_i64?)
          (conn.scalar("SELECT size FROM dotnets WHERE id = ?", dotnet_id).as(Int64?) || Int64.new(0))
        else
          Int64.new(0)
        end
      else
        Int64.new(0)
      end
    end

    # Requeues 'dispatched' tasks the implant never completed: a lost
    # check-in response (a DNS exchange aborted mid-fetch, a dropped TCP
    # connection, a crashed implant) leaves them dispatched forever, since
    # the dispatch walk only sees 'queued' rows. A task older than
    # STALE_DISPATCH with no recorded result and no upload in flight for it
    # was either never received or its result never landed — the implant
    # will happily run it again on its next check-in. (An implant that was
    # suspended mid-task and wakes much later may run the re-delivered copy
    # as well; a duplicate is harmless next to a stranded task.)
    private def requeue_stale_dispatched(conn : DB::Connection, agent_id : String) : Nil
      cutoff = (Time.utc - STALE_DISPATCH).to_rfc3339
      conn.exec(<<-SQL, agent_id, cutoff, agent_id, agent_id)
        UPDATE tasks SET status = 'queued', dispatched_at = NULL
        WHERE agent_id = ? AND status = 'dispatched' AND dispatched_at IS NOT NULL
          AND julianday(dispatched_at) < julianday(?)
          AND id NOT IN (SELECT task_id FROM task_results WHERE agent_id = ?)
          AND id NOT IN (SELECT task_id FROM uploads WHERE agent_id = ?)
      SQL
    end

    # Records a result reported by an implant. Returns the updated task and
    # its result, or nil when the task is unknown or already failed.
    # Results for a task that is already 'done' also land: the keylogger's
    # auto-flush reports incremental deltas against the id of the task
    # that STARTED capture, long after it completed. The task row stays
    # done; the new result row becomes the task's latest (fetch_result /
    # result_for_task read the newest by id).
    def record_result(task_id : Int64, agent_id : String, status : String, exit_code : Int32?,
                      stdout : String, stderr : String, data_b64 : String?) : {task: Task, result: TaskResult}?
      pair = nil
      db.transaction do |tx|
        conn = tx.connection
        res = conn.exec(
          "UPDATE tasks SET status = ?, completed_at = ? WHERE id = ? AND agent_id = ? AND status IN ('queued', 'dispatched', 'done')",
          status, now, task_id, agent_id,
        )
        next if res.rows_affected == 0
        conn.exec(
          "INSERT INTO task_results (task_id, agent_id, exit_code, stdout, stderr, data_b64, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
          task_id, agent_id, exit_code, stdout, stderr, data_b64, now,
        )
        pair = {task: fetch_task(conn, task_id).not_nil!, result: fetch_result(conn, task_id).not_nil!}
      end
      pair
    end

    def result_for_task(task_id : Int64) : TaskResult?
      db.query_one?("SELECT task_id, agent_id, exit_code, stdout, stderr, data_b64, created_at FROM task_results WHERE task_id = ? ORDER BY id DESC LIMIT 1", task_id, as: TaskResult)
    end

    # ---------------------------------------------------------------- loops

    # Starts a TimeLoop (docs/protocol.md "TimeLoop"): the FIRST iteration
    # is due immediately, later ones at a fixed *interval_sec* cadence
    # (fixed cadence, not completion-gated — iterations that come due while
    # the implant is offline simply accumulate in the queue). Returns nil
    # when the agent does not exist.
    def create_loop(agent_id : String, type : String, args : JSON::Any,
                    count : Int64, interval_sec : Int64) : Loop?
      return nil unless agent(agent_id)
      ts = now
      result = db.exec(
        "INSERT INTO loops (agent_id, type, args, count, interval_sec, iteration, status, created_at, next_run_at) " \
        "VALUES (?, ?, ?, ?, ?, 0, 'active', ?, ?)",
        agent_id, type, args.to_json, count, interval_sec, ts, ts,
      )
      loop_row(result.last_insert_id.to_i64)
    end

    def loop_row(id : Int64) : Loop?
      db.query_one?("SELECT #{LOOP_COLUMNS} FROM loops WHERE id = ? LIMIT 1", id, as: Loop)
    end

    def list_loops(agent_id : String? = nil, status : String? = nil, limit : Int32 = 100) : Array(Loop)
      sql = "SELECT #{LOOP_COLUMNS} FROM loops"
      args = [] of DB::Any
      conditions = [] of String
      if agent_id
        conditions << "agent_id = ?"
        args << agent_id
      end
      if status
        conditions << "status = ?"
        args << status
      end
      sql += " WHERE #{conditions.join(" AND ")}" unless conditions.empty?
      sql += " ORDER BY id DESC LIMIT ?"
      args << limit
      db.query_all(sql, args: args, as: Loop)
    end

    # Stops an active loop: no further iterations are enqueued. Iterations
    # already enqueued stay in the task queue and still run (they are
    # ordinary task rows by then — the loop row is only the scheduler's
    # bookkeeping). Returns the loop (unchanged when it was already
    # done/stopped), or nil when the id is unknown.
    def stop_loop(id : Int64) : Loop?
      db.exec("UPDATE loops SET status = 'stopped' WHERE id = ? AND status = 'active'", id)
      loop_row(id)
    end

    # Active loops whose next iteration is due (next_run_at <= *now*),
    # oldest-due first. The scheduler fiber feeds these to #tick_loop.
    def due_loops(now : Time, limit : Int32 = 32) : Array(Loop)
      db.query_all(
        "SELECT #{LOOP_COLUMNS} FROM loops WHERE status = 'active' " \
        "AND julianday(next_run_at) <= julianday(?) ORDER BY next_run_at LIMIT ?",
        now.to_rfc3339, limit, as: Loop,
      )
    end

    # Enqueues the iterations of one active loop that are due and advances
    # the loop row — atomically, so a tick that dies mid-way can't
    # double-enqueue. Iteration k (0-based) is due at created_at +
    # k*interval_sec (fixed cadence, not completion-gated); with
    # interval_sec 0 every remaining iteration is due at once. Each
    # enqueued iteration is an ordinary task row tagged
    # args.loop = {id, iteration (1-based), total} — the tag is invisible
    # to the implant (wire.cr task_record only writes the keys the task
    # type consumes). *max_enqueues* caps one tick's work: a loop that was
    # due many times while the server was down drains over successive
    # ticks instead of flooding the queue in one go. Returns the tasks
    # created (the scheduler broadcasts them).
    # A tick that lost the race (a concurrent tick or a stop moved the row
    # first): its task inserts roll back with the transaction.
    private class TickRace < Exception; end

    def tick_loop(id : Int64, max_enqueues : Int32 = 64, attempts : Int32 = 0) : Array(Task)
      tick_loop_once(id, max_enqueues)
    rescue TickRace
      # Another fiber ticked/stopped this loop first: its iterations are
      # already enqueued (and broadcast by whoever won); this tick has
      # nothing to add.
      [] of Task
    rescue ex
      # A concurrent writer moved the database under this tick (WAL
      # snapshot invalidation): retry a bounded number of times, then
      # give up (the next scheduler tick picks the loop up).
      raise ex if attempts >= 2
      tick_loop(id, max_enqueues, attempts + 1)
    end

    private def tick_loop_once(id : Int64, max_enqueues : Int32) : Array(Task)
      tasks = [] of Task
      db.transaction do |tx|
        conn = tx.connection
        row = conn.query_one?("SELECT #{LOOP_COLUMNS} FROM loops WHERE id = ? AND status = 'active' LIMIT 1", id, as: Loop)
        next unless row

        created = parse_time(row.created_at, Time.utc)
        ts = now
        moment = Time.utc
        iteration = row.iteration
        enqueued = 0
        while iteration < row.count && enqueued < max_enqueues
          due = row.interval_sec <= 0 ||
                created + (iteration * row.interval_sec).seconds <= moment
          break unless due

          # Copy the inner task's args and tag the iteration. The stored
          # loop args stay clean; only the task rows carry the tag.
          tagged = {} of String => JSON::Any
          if (src = row.args.as_h?)
            src.each { |k, v| tagged[k] = v }
          end
          tagged["loop"] = JSON::Any.new({
            "id"        => JSON::Any.new(row.id.to_i64),
            "iteration" => JSON::Any.new(iteration + 1),
            "total"     => JSON::Any.new(row.count),
          })

          res = conn.exec(
            "INSERT INTO tasks (agent_id, type, args, created_at) VALUES (?, ?, ?, ?)",
            row.agent_id, row.type, JSON::Any.new(tagged).to_json, ts,
          )
          tasks << fetch_task(conn, res.last_insert_id.to_i64).not_nil!
          iteration += 1
          enqueued += 1
        end

        done = iteration >= row.count
        # Next due time: the cadence anchor + the next iteration's offset,
        # or (done / burst-leftover) immediately so the next tick continues
        # or finishes the loop.
        next_run =
          if done || row.interval_sec <= 0
            ts
          else
            (created + (iteration * row.interval_sec).seconds).to_rfc3339
          end
        # Compare-and-swap: the row must STILL be active at the iteration
        # this tick read. Without the guard, two concurrent ticks (loop
        # creation ticks immediately while the scheduler also ticks) could
        # read the same iteration and double-enqueue, and a concurrent
        # stop_loop could be overwritten by the tick's unconditional
        # 'active' update (the loop would keep running). Zero rows
        # affected -> roll this tick's inserts back with the transaction.
        res = conn.exec(
          "UPDATE loops SET iteration = ?, status = ?, next_run_at = ? " \
          "WHERE id = ? AND status = 'active' AND iteration = ?",
          iteration, done ? "done" : "active", next_run, id, row.iteration,
        )
        raise TickRace.new unless res.rows_affected > 0
      end
      tasks
    end

    # Parses a timestamp column written by #now (RFC3339 without fraction
    # seconds; rows from older builds may carry one). Garbage falls back to
    # *fallback* rather than killing the scheduler tick.
    private def parse_time(raw : String, fallback : Time) : Time
      Time.parse(raw, "%Y-%m-%dT%H:%M:%S%:z", Time::Location::UTC)
    rescue ArgumentError
      begin
        Time.parse(raw, "%Y-%m-%dT%H:%M:%S.%N%:z", Time::Location::UTC)
      rescue ArgumentError
        fallback
      end
    end

    # ---------------------------------------------------------------- uploads

    # A chunked result upload in flight for one agent (docs/protocol.md
    # "Chunked result uploads"). One upload per agent at a time: the implant
    # slices the serialized result JSON across check-ins and *data* holds
    # everything received so far. Persisted, so a server restart mid-upload
    # resumes instead of losing the progress.
    struct UploadState
      include DB::Serializable

      property task_id : Int64
      property total : Int64
      property data : Bytes

      def initialize(@task_id, @total, @data)
      end

      def received : Int64
        @data.bytesize.to_i64
      end
    end

    def upload_state(agent_id : String) : UploadState?
      db.query_one?("SELECT task_id, total, data FROM uploads WHERE agent_id = ? LIMIT 1", agent_id, as: UploadState)
    end

    def upload_save(agent_id : String, task_id : Int64, total : Int64, data : Bytes) : Nil
      db.exec(
        "INSERT INTO uploads (agent_id, task_id, total, data) VALUES (?, ?, ?, ?) " \
        "ON CONFLICT(agent_id) DO UPDATE SET task_id = excluded.task_id, total = excluded.total, data = excluded.data",
        agent_id, task_id, total, bindable(data),
      )
    end

    # Upload metadata WITHOUT the accumulated blob: the per-slice path
    # only needs the progress counters (the full blob is read once, at
    # completion — the per-slice whole-buffer append/rewrite was
    # quadratic in the upload size).
    struct UploadProgress
      include DB::Serializable

      property task_id : Int64
      property total : Int64
      property received : Int64

      def initialize(@task_id, @total, @received)
      end
    end

    def upload_progress(agent_id : String) : UploadProgress?
      db.query_one?("SELECT task_id, total, length(data) AS received FROM uploads WHERE agent_id = ? LIMIT 1", agent_id, as: UploadProgress)
    end

    # Starts (or replaces) the upload session: the row's data becomes
    # *slice* (a restart at byte zero, or a different task for this
    # agent).
    def upload_reset(agent_id : String, task_id : Int64, total : Int64, slice : Bytes) : Nil
      db.exec(
        "INSERT INTO uploads (agent_id, task_id, total, data) VALUES (?, ?, ?, ?) " \
        "ON CONFLICT(agent_id) DO UPDATE SET task_id = excluded.task_id, total = excluded.total, data = excluded.data",
        agent_id, task_id, total, bindable(slice),
      )
    end

    # Appends one slice in SQL (no whole-blob round trip per slice) and
    # returns the new received count. NB: SQLite's `||` yields a TEXT
    # value even for BLOB operands, and text functions then break on the
    # NUL bytes binary result records carry (length() stops at them) —
    # the CAST back to BLOB keeps the accumulated value a blob.
    def upload_append(agent_id : String, slice : Bytes) : Int64
      db.exec("UPDATE uploads SET data = CAST(data || ? AS BLOB) WHERE agent_id = ?",
        bindable(slice), agent_id)
      (upload_progress(agent_id).try &.received.to_i64 || Int64.new(0))
    end

    def upload_drop(agent_id : String) : Nil
      db.exec "DELETE FROM uploads WHERE agent_id = ?", agent_id
    end

    # One gallery entry: a completed screenshot task with its capture.
    struct Screenshot
      include DB::Serializable

      getter task_id : Int64
      getter agent_id : String
      getter created_at : String
      getter completed_at : String?
      getter data_b64 : String

      def initialize(@task_id, @agent_id, @created_at, @completed_at, @data_b64)
      end
    end

    # Every completed screenshot task for an agent, newest first, each with
    # the capture (data_b64) taken from the task's LATEST result row — the
    # same row result_for_task would serve, so re-reported results never
    # duplicate a gallery entry.
    def list_screenshots(agent_id : String, limit : Int32 = 200) : Array(Screenshot)
      db.query_all(
        "SELECT t.id AS task_id, t.agent_id, t.created_at, t.completed_at, r.data_b64 " \
        "FROM tasks t " \
        "JOIN task_results r ON r.id = (SELECT MAX(id) FROM task_results WHERE task_id = t.id) " \
        "WHERE t.agent_id = ? AND t.type = 'screenshot' AND t.status = 'done' " \
        "AND r.data_b64 IS NOT NULL " \
        "ORDER BY t.id DESC LIMIT ?",
        agent_id, limit, as: Screenshot,
      )
    end

    private def fetch_task(conn : DB::Connection, id : Int64) : Task?
      conn.query_one?("SELECT #{TASK_COLUMNS} FROM tasks WHERE id = ? LIMIT 1", id, as: Task)
    end

    private def fetch_result(conn : DB::Connection, task_id : Int64) : TaskResult?
      conn.query_one?("SELECT task_id, agent_id, exit_code, stdout, stderr, data_b64, created_at FROM task_results WHERE task_id = ? ORDER BY id DESC LIMIT 1", task_id, as: TaskResult)
    end

    private def query_tasks(sql : String, args : Array(DB::Any)) : Array(Task)
      db.query_all(sql, args: args, as: Task)
    end

    # ---------------------------------------------------------------- events

    def log_event(agent_id : String?, kind : String, payload : JSON::Any) : Event?
      result = db.exec(
        "INSERT INTO events (agent_id, kind, payload, created_at) VALUES (?, ?, ?, ?)",
        agent_id, kind, payload.to_json, now,
      )
      event(result.last_insert_id.to_i64)
    end

    def event(id : Int64) : Event?
      db.query_one?("SELECT id, agent_id, kind, payload, created_at FROM events WHERE id = ? LIMIT 1", id, as: Event)
    end

    def list_events(agent_id : String? = nil, limit : Int32 = 100) : Array(Event)
      sql = "SELECT id, agent_id, kind, payload, created_at FROM events"
      args = [] of DB::Any
      if agent_id
        sql += " WHERE agent_id = ?"
        args << agent_id
      end
      sql += " ORDER BY id DESC LIMIT ?"
      args << limit
      db.query_all(sql, args: args, as: Event)
    end

    # ---------------------------------------------------------------- retention

    # Completed/failed task rows (and the results/downloads they cascade),
    # events, process snapshots, directory listings and console lines
    # older than RETENTION_DAYS are pruned periodically (server.cr spawns
    # the pruner), so a long-running server does not accumulate rows and
    # blobs indefinitely. Queued/dispatched tasks, the per-agent console
    # CAP and in-flight upload sessions are untouched; agent deletion
    # cleans its events explicitly (see #delete_agent).
    RETENTION_DAYS = 30_i64

    def prune_retention : Nil
      cutoff = (Time.utc - RETENTION_DAYS.days).to_rfc3339
      db.transaction do
        # Completed/failed tasks cascade their results and downloads
        # (ON DELETE CASCADE foreign keys).
        db.exec("DELETE FROM tasks WHERE status IN ('done', 'failed') AND completed_at IS NOT NULL AND julianday(completed_at) < julianday(?)", cutoff)
        db.exec("DELETE FROM events WHERE julianday(created_at) < julianday(?)", cutoff)
        db.exec("DELETE FROM agent_processes WHERE julianday(retrieved_at) < julianday(?)", cutoff)
        db.exec("DELETE FROM agent_dir_listings WHERE julianday(retrieved_at) < julianday(?)", cutoff)
        db.exec("DELETE FROM agent_console WHERE julianday(created_at) < julianday(?)", cutoff)
      end
    end

    # ---------------------------------------------------------------- session

    # Persistent per-agent session state (docs/protocol.md "Session state"):
    # append-only rows written at task dispatch / result ingestion, replayed
    # oldest-first by the operator client when it (re)selects the implant.

    # The console transcript keeps the newest CONSOLE_MAX_LINES rows per
    # agent — the same cap as the client's own buffer, so a replayed log
    # never outgrows what the live view could have shown.
    CONSOLE_MAX_LINES = 2000

    # Console transcript lines are capped: task output is already persisted
    # in full (task_results); the transcript only needs to be readable.
    SESSION_TEXT_MAX = 65_536

    private def session_truncate(text : String) : String
      # True UTF-8 boundary (the shared helper): a naive byte cut would
      # persist invalid UTF-8 into every console line and propagate it
      # through the session replay.
      Halite.truncate_utf8(text, SESSION_TEXT_MAX)
    end

    def session_log(agent_id : String, level : Int32, text : String) : Nil
      db.exec "INSERT INTO agent_console (agent_id, level, text, created_at) VALUES (?, ?, ?, ?)",
        agent_id, level, session_truncate(text), now
      db.exec <<-SQL, agent_id, agent_id, CONSOLE_MAX_LINES
        DELETE FROM agent_console
        WHERE agent_id = ? AND id NOT IN (
          SELECT id FROM agent_console WHERE agent_id = ? ORDER BY id DESC LIMIT ?
        )
      SQL
    end

    def session_log_process(agent_id : String, task_id : Int64, executed_at : String, stdout : String) : Nil
      db.exec "INSERT INTO agent_processes (agent_id, task_id, executed_at, retrieved_at, stdout) VALUES (?, ?, ?, ?, ?)",
        agent_id, task_id, executed_at, now, stdout
    end

    def session_log_listing(agent_id : String, path : String, task_id : Int64, executed_at : String, listing : String) : Nil
      db.exec "INSERT INTO agent_dir_listings (agent_id, path, task_id, executed_at, retrieved_at, listing) VALUES (?, ?, ?, ?, ?, ?)",
        agent_id, path, task_id, executed_at, now, listing
    end

    def session_set_cwd(agent_id : String, cwd : String) : Nil
      db.exec "INSERT INTO agent_sessions (agent_id, cwd, updated_at) VALUES (?, ?, ?) " \
        "ON CONFLICT(agent_id) DO UPDATE SET cwd = excluded.cwd, updated_at = excluded.updated_at",
        agent_id, cwd, now
    end

    # Everything the client needs to rebuild one implant's session view:
    # the console transcript (oldest first), the newest `ps` snapshot,
    # every directory listing (oldest first — the replay applies them in
    # order so newer data wins) and the working directory. Nil when the
    # agent is unknown.
    def session(agent_id : String) : AgentSession?
      return nil unless agent(agent_id)

      console = db.query_all("SELECT id, agent_id, level, text, created_at FROM agent_console WHERE agent_id = ? ORDER BY id", agent_id, as: ConsoleLine)

      process = db.query_one?("SELECT task_id, executed_at, retrieved_at, stdout FROM agent_processes WHERE agent_id = ? ORDER BY id DESC LIMIT 1", agent_id, as: ProcessSnapshot)

      listings = db.query_all("SELECT task_id, path, executed_at, retrieved_at, listing FROM agent_dir_listings WHERE agent_id = ? ORDER BY id", agent_id, as: DirListing)

      cwd = db.query_one?("SELECT cwd FROM agent_sessions WHERE agent_id = ? LIMIT 1", agent_id) { |rs| rs.read(String?) }

      AgentSession.new(agent_id: agent_id, cwd: cwd, console: console,
        process: process, listings: listings)
    end
  end
end
