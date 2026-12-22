# Halite

A small command-and-control stack in three pieces:

| Component | Language / stack | Role |
|---|---|---|
| [`server/`](server/) | Crystal + Kemal + SQLite3 | Task queue, agent registry, audit log, WebSocket event hub |
| [`implant/`](implant/) | C (mingw-w64, Windows x64) | Geode beacon that polls the server and executes tasks |
| [`client/`](client/) | C++ / Qt6 Widgets | Operator UI over REST + WebSocket |

The wire contracts are documented in [`docs/protocol.md`](docs/protocol.md):
the operator API is JSON over HTTP/1.1 under `/api/v1`; the implant ↔ server
check-in path speaks a binary Halite TLV protocol (no JSON, no base64 on the
wire). An optional MCP endpoint (`mcp: true`, docs/protocol.md "MCP
endpoint") mirrors the operator API onto MCP tools at `/api/v1/mcp`,
authenticated by the same operator API keys.

## Quick start

```sh
# 1. server
cd server
shards install
mkdir -p bin
crystal build src/halite.cr -o bin/halite
HALITE_API_TOKEN=change-me ./bin/halite        # 127.0.0.1:3000 by default
# equivalently: ./bin/halite --token change-me [--bind HOST] [--port N]
#               [--user admin --password secret]   # bootstrap login account
# for server-side payload builds add: HALITE_IMPLANT_DIR=../implant
# (and mingw-w64 on PATH); see docs/protocol.md "Payload builds"

# 2. operator client (any machine that can reach the server)
cd client
cmake -B build && cmake --build build
./build/halite_client                           # login box: server URL,
# username and password — the server hands back an API key and the
# client connects with it

# 3. implant (cross-compiled Windows binary)
cd implant
make                                            # build/geode.exe
# or skip the manual build: the client's Payloads tab compiles it
# server-side (plain make, config baked in via -D defines — no environment
# variables) with the listener endpoint and the payload's own id
# on the Windows target:
#   geode.exe <host> <port> <agent_id> <agent_key> [payload_id]
```

Payload builds carry **no agent identity**: `POST
/api/v1/listeners/:id/payloads` (or the client's Payloads tab) queues a
build, and the *agent record appears when an implant first checks in with
the payload* — named after the implant's hostname, with a freshly minted
key returned once in that response and kept in memory by the implant.
There is no manual agent creation. Listeners (Listeners tab, or
`POST /api/v1/listeners`) are named callback endpoints, each with its own
server-side socket.

Alternatively, from the repo root, thin per-component Makefiles wrap all of
the above: `make all` (server + client), `make test` (server specs),
`make implant` (Windows cross-build), `make clean`.

## Layout

```
docs/protocol.md   authoritative wire contract (binary implant frames, REST, WebSocket)
server/            Crystal server (specs: crystal spec)
implant/           C implant  (build: make, mingw-w64 cross)
client/            Qt6 Widgets operator client (build: cmake)
```

## Testing

- Server: `cd server && crystal spec` (full REST + WebSocket flow against an
  in-process Kemal instance — including the payload build pipeline, which
  compiles the REAL implant tree with the mingw cross-toolchain when present
  and falls back to a stub tree otherwise).
- Implant: compile-verified with `x86_64-w64-mingw32-gcc -Wall -Wextra`
  (plain `make`, no cmake); its wire format is covered by the server's
  check-in/registration specs.
- Client: builds against Qt 6.12; its `ApiClient`/`WsClient` were exercised
  end-to-end against a live server (listener → payload generation → build →
  download → first check-in registers the agent and returns its key, then
  agent → task → check-in → result).

## License

MIT — see [LICENSE](LICENSE).