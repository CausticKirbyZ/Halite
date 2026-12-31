# Halite server

Crystal + [Kemal](https://kemalcr.com) + SQLite3. Owns the agent registry,
task queue, result store, audit log, and the WebSocket event hub that the
operator client subscribes to.

The wire contract lives in [`../docs/protocol.md`](../docs/protocol.md).

## Run

```sh
shards install
crystal build src/halite.cr -o bin/halite
./bin/halite --help
```

Every setting can be given as a CLI flag, an environment variable, an entry
in a config file (`-c, --config`), or left to its default — flags win over
the environment, the environment wins over the config file, and the config
file wins over defaults:

| flag | env var | config file key | default | meaning |
|---|---|---|---|---|
| `-c, --config PATH` | `HALITE_CONFIG` | — | *(none)* | config file to load (JSON or YAML); see below |
| `-b, --bind HOST` | `HALITE_BIND` | `bind` | `127.0.0.1` | listen address |
| `-p, --port PORT` | `HALITE_PORT` | `port` | `3000` | listen port (1-65535) |
| `-d, --db PATH` | `HALITE_DB` | `db_path` | `halite.db` | SQLite file path |
| `-t, --token TOKEN` | `HALITE_API_TOKEN` | `api_token` | generated | API key of the bootstrap operator account; if empty, one is generated and logged to stdout |
| `-u, --user NAME` | `HALITE_USER` | — | `admin` | bootstrap operator username |
| `--password PASS` | `HALITE_PASSWORD` | — | generated | bootstrap operator password; empty generates one (logged) |
| `--task-limit N` | `HALITE_TASK_LIMIT` | `checkin_task_limit` | `16` | max tasks handed out per check-in |
| `--max-result N` | `HALITE_MAX_RESULT` | `max_result_bytes` | `1048576` | max result bytes before truncation |
| `--implant-dir DIR` | `HALITE_IMPLANT_DIR` | `implant_dir` | *(empty)* | implant source tree for payload builds; empty disables the feature |
| `--build-dir DIR` | `HALITE_BUILD_DIR` | `build_dir` | `<db dir>/payloads` | where built payload artifacts are stored |
| `--cc COMPILER` | `HALITE_CC` | `cc` | *(per-arch)* | overrides the mingw compiler (`x86_64-w64-mingw32-gcc` / `i686-w64-mingw32-gcc`) |

`-h/--help` prints usage, `-v/--version` prints the version, and
`--example-config [json|yaml]` prints a ready-to-edit example file (all exit
0). Bad input — unknown flags, non-integer or out-of-range values — exits 2
with a message on stderr.

The database schema is created/migrated automatically on startup.

### Config file

`--config PATH` (or `HALITE_CONFIG`) loads a JSON or YAML file — the
extension picks the format, anything else is tried as JSON first, then YAML.
Unknown keys are preserved, not rejected, so a file survives upgrades. On
top of the scalar keys above it carries three sections that are applied to
the database on every startup (the file is authoritative — existing rows are
updated, not just created):

```yaml
users:                # operator accounts; an existing username gets its
  - username: alice   # password re-applied (re-hashed); api_key is only
    password: pw      # replaced when given, so restarts keep old keys
listeners:            # created when the name is new, re-applied otherwise
  - name: main-http
    host: 0.0.0.0     # same constraints as the listeners API
    port: 4444
    sleep: 30         # seconds (default 30)
    jitter: 20        # percent (default 20)
    enabled: true
    kind: http        # http (default), tcp, dns, doh or smb
    domain: null      # dns/doh listeners require a domain
    doh_url: null     # doh: advertised HTTP(S) callback URL; omitted =
                      #   defaulted to http://<host>:<port>/dns-query
    tls_cert: null    # server certificate path: http listeners serving
    tls_key: null     #   TLS (see tls_generate below), https:// doh URLs
    tls_generate: false # http listeners: mint a self-signed pair instead
                      #   of supplying tls_cert/tls_key (mutually exclusive)
    pipe_path: null   # smb listeners require a local/remote pipe path
webhooks:             # event POST endpoints (Discord-style), upserted by
  - name: discord     # name; url/events/template/enabled re-applied exactly
    url: https://discord.com/api/webhooks/000000/xxxx
    events: agent_registered,task_complete   # csv; omitted = every kind
    template: null    # omitted = the Discord-compatible default body
    enabled: true
```

## Listeners

Alongside the main port (which always serves the API and check-ins as a
bypass), socket-backed listeners bind their own raw socket for implant
check-ins. An `http` listener may carry a certificate — a generated
self-signed pair (`tls_generate: true`) or operator-supplied paths
(`tls_cert`/`tls_key`) — and then binds direct TLS; payload builds snapshot
the boolean so their implants check in over TLS. DoH listeners run the DNS
tunnel behind an HTTP(S) server and use a separate advertised `doh_url`;
SMB listeners are pivot-only endpoint carriers and bind no socket, with
`pipe_path` configuring the parent/child named-pipe leg. Listener-first
payload generation: `POST /api/v1/listeners/:id/payloads`
creates the attributed agent and queues its build in one call. Disabled
listeners reject new payloads (409) and check-ins (403); bind failures are
reported on the event hub instead of aborting startup. Full rules in
[`../docs/protocol.md`](../docs/protocol.md#listeners).

## Payload builds

With `HALITE_IMPLANT_DIR` pointed at the implant tree (e.g. `../implant`) and
mingw-w64 on the server's `PATH`, `POST /api/v1/listeners/:id/payloads`
compiles the implant with the agent config baked in (`-DHALITE_HOST=…` etc.,
sourced from the listener). An optional `kill_date` (ISO `YYYY-MM-DD`) is
converted to UTC-midnight epoch seconds and baked in as
`-DHALITE_KILL_EPOCH=…`: the implant exits cleanly once the wall clock
reaches it. Builds run asynchronously, one at a time, and report back on the
WebSocket hub as `payload_ready` / `payload_failed`; artifacts are served
from `GET /api/v1/payloads/:id/download`. See
[`../docs/protocol.md`](../docs/protocol.md).

## Session state

Each implant's working state — console transcript, process snapshots
(`ps`), directory listings (`enum_dir`) and working directory (`cd`) — is
persisted server-side in dedicated tables (`agent_console`,
`agent_processes`, `agent_dir_listings`, `agent_sessions`; FK to the agent,
`executed_at`/`retrieved_at` metadata) as tasks dispatch and complete.
`GET /api/v1/agents/:id/session` serves it as one document; the operator
client replays it (oldest first, newest data winning) when it selects an
implant, so a reload or a switch away and back restores the session.
Screenshots reuse the existing result storage (`GET /api/v1/screenshots`).
Downloaded files get their own `downloads` table (one row per `download`
task, refreshed on re-runs): `GET /api/v1/downloads` serves the metadata
(path, filename, size, sha256) and `GET /api/v1/downloads/:id/download`
streams the raw bytes.
Full rules in [`../docs/protocol.md`](../docs/protocol.md#session-state).

## Test

```sh
crystal spec
```

The suite covers config/CLI parsing (precedence, validation, help/version)
and boots an in-process Kemal instance to exercise the full flow:
listener creation → agent/payload generation via listener → implant
check-in (main-port bypass and listener socket, including wrong-listener and
disabled-listener gating) → task dispatch → result ingestion → client REST
reads → WebSocket events → payload build → download → delete. Payload builds
compile the REAL implant tree with the mingw cross-toolchain when present;
without one they fall back to a stub tree whose Makefile fabricates the
artifact. `spec/wire_spec.cr` additionally pins the implant's `wire.{c,h}`
enum/tag copies against the server's `wire.cr` and round-trips frames, and
`spec/relay_spec.cr` exercises the beacon→beacon pivot relay pipeline
(relayed check-ins/registrations, attribution, gating, wrapped replies,
chunked uploads through a parent).

## Layout

```
src/halite.cr       entry point
src/config.cr       runtime configuration (CLI flags + env vars)
src/server.cr       Kemal wiring (routes, WS hub, CORS)
src/db.cr           SQLite store: schema, migrations, queries
src/settings.cr     settings store: users section (username/bcrypt hash/API key)
src/routes.cr       REST + implant endpoints (check-in path: binary Halite frames)
src/wire.cr         Halite binary codec + TLV↔JSON mappers (implant ↔ server only)
src/dns.cr          DNS transport: chunked TXT-query check-in/response exchange
src/doh.cr          DoH transport: the DNS exchange over RFC 8484 HTTP(S)
src/models.cr       JSON (de)serialization for Agent/Task/Result/Event/Payload/Listener/Webhook
src/listener_manager.cr  per-listener raw sockets (bind errors, enable/disable, stop)
src/builder.cr      async implant compilation for payload builds
src/webhook.cr      async webhook delivery queue (event POSTs, retry, templates)
src/auth_handler.cr Bearer-key guard for client routes (login path public)
src/hub.cr          WebSocket fan-out
```