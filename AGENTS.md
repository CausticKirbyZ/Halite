# AGENTS.md

Guidance for AI agents working in this repository.

## What this is

Halite — a small command-and-control stack in three pieces:

| Component | Stack | Role |
|---|---|---|
| `server/` | Crystal + Kemal + SQLite3 | Task queue, agent registry, audit log, WebSocket event hub |
| `implant/` | C (mingw-w64, Windows x64/x86) | Geode beacon |
| `client/` | C++ / Qt6 Widgets | Operator UI over REST + WebSocket |

`docs/protocol.md` is the **authoritative wire contract**: binary Halite TLV
frames on the implant↔server path, JSON over HTTP/1.1 + WebSocket under
`/api/v1` for operators. Read it before touching anything on the wire.

## Build & test

- Server: `cd server && shards install && crystal build src/halite.cr -o bin/halite`
  (or `make -C server`). Run: `HALITE_API_TOKEN=change-me ./bin/halite`.
- Server tests: `cd server && crystal spec` — `crystal spec` IS the test
  standard. Specs run the full REST + WebSocket flow against an in-process
  Kemal instance (including the payload-build pipeline; they compile the real
  implant tree when mingw-w64 is present, else a stub tree).
- Client: `cd client && cmake -B build && cmake --build build`.
- Implant: `cd implant && make` (needs x86_64- and i686-w64-mingw32-gcc).
  `make pic` builds the PIC blob. Compile-verified with
  `x86_64-w64-mingw32-gcc -Wall -Wextra`; no test framework.
- Root wrappers: `make all` (server+client), `make test`, `make implant`, `make clean`.

Specs bind fixed loopback ports (39321–39327, `spec/spec_helper.cr`) — don't
reassign them casually.

## Configuration & data classes

- **Never use environment variables (`.env`/`ENV`) directly in code where
  possible.** All server configuration items belong in `server/src/config.cr`;
  other code should access them through `Halite::Config` instead of scattering
  environment lookups throughout the server.
- When building Crystal data classes, use the native serialization includes
  where possible: `JSON::Serializable` for JSON and `YAML::Serializable` for
  YAML and `DB::Serializable` included for any classes that are stored within the database. 

## Testing policy

- Server behavior is verified with `crystal spec` only. Keep specs about
  contracts and behavior (wire parity, REST/WS flows, DB), not implementation
  trivia.
- **No long-term regression tests for individual bug fixes.** Verify a fix
  ad hoc while working on it; don't add a permanent spec per bug — those bugs
  aren't consistent and don't need ongoing verification.
- Implant (C): unit tests only if genuinely needed. Its wire format is covered
  by `server/spec/wire_spec.cr` (cross-language parity), and the payload-build
  specs compile the real tree.
- Client: built and exercised end-to-end against a live server; no Qt test
  suite.

## Tool-call discipline

- Don't spend shell commands or tool calls re-fetching simple information you
  can be expected to know (basic Crystal stdlib/API facts, repo layout, etc.).
  Prefer file tools (read/grep/glob) over broad shell probes.
- When something is genuinely unknown, **search the web first** (official
  docs, e.g. crystal-lang.org) rather than guessing or probing repeatedly.

## Languages & tooling

- Everything compiles with **Crystal** (server), **C** (implant), **C++/Qt6**
  (client). Nothing else.
- Python only where absolutely necessary — this is not a Python project.

## Database (SQLite)

- Halite databases are version-specific. Each Halite version uses a fresh
  database, and compatibility with databases created by other versions is
  intentionally unsupported.
- Make schema changes directly in the schema script (`server/src/db.cr`);
  do not add migrations or backward-compatibility paths for older databases.
- Legacy migration helpers may be removed when the schema is updated.

## Research notes: `ai-docs/`

Record research, techniques, and TTPs in `ai-docs/` so knowledge persists and
nothing gets forgotten. This covers both sides of the platform:

- **TTP / implant internals** — how the implant works and why: sleep
  obfuscation, syscalls, injection techniques, memory allocation, transport quirks, etc.
- **Comparisons & sources** — existing files show the style:
  `*-comparison.md` (Halite vs. other C2s, ✅/🟡/❌ tables) and
  `pic_sources.md` (annotated source lists with URLs).

Update existing notes rather than duplicating them; always include source URLs.

## Style

`.editorconfig` applies: 4-space indent, LF, trailing newline, UTF-8 for
Crystal. Match the surrounding code's comment style — this repo's comments
explain *why*, including gotchas.
