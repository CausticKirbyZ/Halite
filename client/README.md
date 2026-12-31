# Halite operator client

Qt6 Widgets desktop client for the Halite server. Talks REST for all
operations and subscribes to the server's WebSocket event hub for live
updates (agent check-ins, task dispatch/completion, listener changes).

## Build

Requires Qt 6 with Widgets, Network, WebSockets, Pdf, and PdfWidgets
(tested with 6.12), plus Qt Advanced Docking System (Arch package
`qt-advanced-docking-system`):

```sh
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/halite_client
```

An optional env-driven demo/headless verification driver (the manual
verification harness — see **Theme** below) builds as a second
executable when you opt in:

```sh
cmake -B build -DHALITE_CLIENT_HEADLESS=ON
cmake --build build -j
./build/halite_client_headless
```

## Usage

1. Log in: the startup dialog takes the server **URL**, a **username**
   and the **password** — the server exchanges them for an operator API
   key and the client connects (REST + event hub) right away. The last
   URL and username are remembered via QSettings.
2. The status bar carries the cached counts (**Listeners: # | Agents: # |
   BOFs: # | .NET: # | Payloads: #**) alongside the connection string
   (**user - host:port**) and, while payload hosting is serving,
   **PldSrv: On**. Transient messages share the line without hiding those
   labels. The connection is **green** while the event hub is connected and
   **red** once it drops (the WebSocket reconnects on its own with
   exponential backoff). File ▸ **Connect** re-runs the connection with the
   login credentials.
3. **Agents** tab (the first tab) — the implant list. Everything about an
   agent lives in its row: ID, name, status, hostname, user, IP, last
   seen, sleep, pending tasks. Select a row and the command bar appears
   at the bottom of the window: type commands (Cobalt Strike style — `help` lists
    them, up/down recalls history). Panes use Qt Advanced Docking System:
    drag a pane tab to snap it somewhere else, double-click it to float it,
    or drag it out of the main window. Closing a floating window re-docks its
    pane. Agent-scoped viewer panes show the selected implant's id — for
    example `[agentid]-console` or `[agentid]-files`. The **View** menu can
    hide/re-show any pane. The bar also has **File** (Connect, Exit), **Edit**
    (Clear log) and **Docs** (the built-in documentation — see below).
4. **Event log** tab (right beside Agents) — the server's own log plus
   the base/general client messages that used to have their own console
   buffer: beacon check-ins and first connections ("beacon connected"),
   the task lifecycle, listener and payload changes, operator logins
   (and failed attempts, in red), the client's connection state, and
   connection/hosting/upload notices. Rows carry Time / Event / Agent /
   User / Details; User is the operator username when the event carries
   one (`-` otherwise). The **Show** dropdown filters by
   category (Beacons / Tasks / Listeners / Payloads / Auth / System);
   **Clear** drops the buffer. On Connect the tab is seeded with the
   server's persisted audit history (logins, task completions); from
   there everything streams live over the WebSocket.
5. The bottom dock area is — **Console**, **Files**, **Processes**,
   **Screenshots**, **Downloads**.
   The Console tab is per-agent: with no implant selected it is empty;
   selecting an implant shows that implant's own log. It has a log-level
   dropdown beside it: **Info** (default) shows what you do and what came
   back — typed commands with timestamps and task results; **Debug**
   additionally shows implant telemetry (check-ins, task lifecycle pings).
   Base/general logs belong in the Event log above, not here.
   The Screenshots tab is a gallery of every capture the selected implant
   has taken: one thumbnail per completed `screenshot` task, newest
   first, captioned with the task id and completion time. It refreshes
   when you select the agent and live whenever a new capture completes
   (**Refresh** re-fetches on demand). Click a thumbnail to view the
   full-size image (with **Save...**).
   The Downloads tab lists every file the selected implant has pulled
   with the `download` task — one row per download, newest first, with
   the remote path, filename, size and SHA-256. The server records
   downloads in its `downloads` table (the raw bytes never ride the
    list). Selecting a row previews `.txt` files as plain text and `.pdf`
    files through Qt Pdf; other types keep the save action. The search
    field filters filenames by default, and **Search in files** also
    matches `.txt` contents (filename OR contents, case-insensitive).
    Double-clicking a row (or **Save...**) fetches the stored bytes and
    writes them to the chosen local path, the dialog prefilled with the
    remote filename. It refreshes when you select the agent, on
   **Refresh**, and live whenever a download completes.
    The server keeps a persistent session record per implant (console
    transcript, process snapshots, directory listings, working directory —
    `docs/protocol.md` "Session state"): the first time an implant is
    selected in a run, its record is fetched and replayed (oldest first,
    newest data winning), so a client restart restores the console log,
    process tree, browsed file structure and prompt working directory
    instead of starting blank.
6. Selecting an agent shows only its Console pane; right-clicking the agent
   row offers the quick actions that open the other per-agent panes:
   - **View process tree** — runs `ps` and renders the reply as an
     expandable tree in the Processes tab (name, PID, PPID, session,
     user, integrity, AppContainer sandbox, PPL protection; processes
     nest under their parent, orphans stay top-level).
   - **Capture screenshot** — runs `screenshot` on the implant; when the
     capture completes it appears in the Screenshots tab (which the
     action switches to).
   - **View downloads** — opens the Downloads tab and refreshes the
     implant's downloaded-file list.
   - **Browse files** — opens the Files tab and lists the implant's
     session cwd. The tab has two panes: a **directory browser** on the
     left — a dropdown tree of the file structure like the Processes
     tab: the top level is the drive root (`C:\`), expanding it lists
     its folders (`C:\Windows`, `C:\Program Files`, …) as sibling rows
     beneath, including the chain down to the current location; folders
     whose listing has not arrived yet are greyed out — nothing is known
     about them — and a **file list** on the right
     (name, size, modified, attrs — sortable by header) for the folder
     selected in the browser — files AND subfolders — with the search box
     directly above it. Double-clicking a folder row navigates into it
     (the same as selecting it in the tree); right-clicking a file offers
     **Download**, **Upload...**, **Delete** and **Cat** (print the file's
     content into the implant's console), right-clicking a folder offers
     **Open**.
     Browsing is lazy: expanding a folder (the dropdown) only reveals
     rows the client already knows — it never queues a task on its own.
     Clicking a folder's row (or navigating to it) issues exactly one
     `enum_dir` task for that folder: one folder per request, never the
     whole tree at once, and navigating — or the cwd probe — reveals the
     chain down to the target as greyed rows but lists only the target
     (one `enum_dir` per command, never one per level along the path).
     The path box builds the chain down to any typed/picked path
     (relative paths resolve against the session cwd) without clearing
     what is already on screen, **Refresh** re-lists the selected
     folder, and the search box filters the file list by name.
     Right-clicking a file offers **Download** (reads the file and sends
     it back — it lands in the Downloads tab and is saved from there),
     **Upload...** (a dialog
     picks the local file, with a *Make hidden* option), **Delete**
     (a `del` task; the row leaves the list when the implant confirms)
     and **Cat** (a `type` task; the content renders in the console like
     any other command's output).
   - **Adjust sleep** — sleep/jitter dialog prefilled from the agent's
     current values; dispatches `sleep`.
7. **Jobs** tab — the task history for the selected implant: every command
   becomes a task with a lifecycle (queued → dispatched → done/failed);
   click a row to see the structured result.
8. **Listeners** tab — **Add listener...** defines a callback endpoint
   (name, host/port, default sleep/jitter). The **Socket** column shows its
   live status; **Disable** is a kill switch (no new payloads, check-ins
   fall back to the main port).
9. **Payloads** tab — **Generate payload...** picks a listener and queues a
   server-side build. The binary carries no agent identity: the Agent column
   stays `-` until an implant first checks in with the payload, at which
   point the agent row appears in the Agents tab (named after the implant's
   hostname). Status changes arrive live over the WebSocket and the row
   flips to `ready`, then **Download** saves the artifact. This tab lists the
   `exe` and `bin` builds (`bin`, x64 only, is the raw position-independent
   blob for manual-map/reflective loaders — see `implant/README.md`
   ("PIC blob")).

   The **Loaders** tab next to it manages the **loader templates** — stored,
   editable Crinja/Jinja text, not per-payload builds: **New loader...** /
   **Edit...** / **Delete**, with a **Docs…** button and an on-demand
   **Variables** sidebar listing the payload variables a template can use
   (double-click inserts `{{ payload.base64 }}` at the cursor). The seeded
   `base-ps1`/`base-hta` templates execute the blob in the script host
   process; any template can be rendered around any bin payload. Right-click
   a payload row for **Download with loader...** to render and save one, or
   append `&loader_id=<id>` to a hosting URL (docs/protocol.md "Loaders").

10. **BOFs** tab — stored COFF object files (BOFs) for in-memory
    execution in an implant. **Upload...** picks a local `.obj`/`.o` and
    stores it server-side (unique name, 1 MiB cap); its SHA256 column shows the full digest. Right-click a row for **Info**, **Delete**, or **Run on implant...**
    The run dialog asks for the target agent id; **Info** opens a tabbed COFF viewer (summary, symbols, imports, sections, relocations). You can also type
    `bof <name-or-id> [args...]` in the command bar, with the object's
    argv as trailing tokens. Args are string fields by default; a token
    may carry a `i:`/`s:`/`Z:`/`b:`/`z:` prefix to pack it as an
    int32/short/wide/raw-blob datap field instead (the bof_pack schema
    for BOFs with typed arguments — nanodump's, e.g., is
    `bof nanodump i:<pid> "<dump path>" ...`; `--` escapes a value that
    starts with a prefix). The object's output renders in the agent's
    console like any other command's stdout. See `docs/protocol.md`
    ("BOFs" / "Typed arguments") for the authoring ABI and
    `implant/README.md` for the authoring/tooling quick start.

11. **Dotnet** tab — stored .NET executables. **Upload...** picks a local
    file (unique name + parsed .NET version, no size cap — the transport is the limit); the table's **.net version** column distinguishes several runtimes for the same tool; its SHA256 column shows the full digest. Right-click a row for **Info**, **Delete**, or **Run on implant...**. The
    right-click menu's **Run on implant...** dialog picks the explicit execution
    mode (`inline` hosts .NET Framework 4.x assemblies in the implant
    process via mscoree; `subproc` spawns the executable as a normal
    process — any launchable exe) and the target agent id. **Info** opens a tabbed PE viewer (summary, .NET metadata, imports, exports, sections, directories). The command bar equivalent is
    `dotnet inline|subproc <name[@version]-or-id> [args...]` (Tab completes modes
    and version-qualified stored names; a bare `dotnet <name>` shows usage — the mode is
    never guessed). Output renders in the agent's console. See
    `docs/protocol.md` ("Dotnet") and `implant/README.md` ("Dotnet") for
    the hosting mechanics.

12. **Graph** tab — the session visualization graph (Cobalt Strike pivot
    graph style): one node per implant (cyan border = active, red dashed =
    killed, gold shield badge = High/System token integrity — privileged,
    labelled with the hostname and connection IP), hexagonal nodes
    for the C2 listeners (name + kind:port), grey edges agent→listener and
    pink edges parent→child for beacon→beacon pivot chains. Layered
    right-to-left layout: the listener column sits at the far right, root
    agents beside it, chained agents fan outward by depth; the layout only
    moves when the structure changes, check-in ticks just repaint.
    Nodes are draggable — drag one to rearrange it (edges follow; the next
    structural change re-lays the graph out). Drag the canvas = pan,
    wheel or Ctrl+±/0 = zoom, **Reset view** fits the graph.
    Click a node to select that implant (the Agents table, command bar and
    bottom panels follow), double-click to open its console, right-click
    for the quick actions plus *Open console* / *Copy id*.

13. **Docs** menu — the built-in documentation dialog: a topic list on
    the left, the topic's **markdown** rendered on the right (Qt's
    native markdown reader — headings, tables, fenced code; no extra
    dependency). **Docs ▸ How Halite works...** opens the overview
    (what the three pieces are, how a command travels, where the wire
    contract lives); the other topics
    cover beacons & check-ins, listeners & transports, payloads &
    loaders, **pivot beacons** (the step-by-step relay how-to: `pivot
    <port>` on the parent, a tcp-transport payload pointed at its pivot
    port, operate the child like any implant) and working with
    implants. **Docs ▸ Command reference...** jumps straight to the
    command bar's full command table — rendered from the same text
    `help` prints, so the dialog and the command never drift.

Agents can't be created manually — they appear on their first check-in.

## Theme

The UI uses a dark "neon grid" stylesheet (`src/theme.cpp`, applied over the
Fusion style in `main.cpp`) — pink/cyan accents on near-black panels. Tweak
the QSS there; text/selection colors are chosen for high contrast.

The demo/headless verification driver (`src/headless.cpp`, built with
`-DHALITE_CLIENT_HEADLESS=ON` as `halite_client_headless`) reproduces the
UI and can screenshot it headlessly for quick checks:

```sh
HALITE_SHOT=/tmp/shot.png QT_QPA_PLATFORM=offscreen ./build/halite_client_headless
```

It keeps the project's manual-verification environment variables (the
plan §5.3 matrix): `HALITE_DEMO`, `HALITE_DEMO_CMD`,
`HALITE_DEMO_HOLD_MS`, `HALITE_LOGIN_SHOT` (with `HALITE_DEMO_URL` /
`HALITE_DEMO_LOGIN`), `HALITE_PERAGENT` (with `HALITE_PERAGENT_A` /
`HALITE_PERAGENT_B`), `HALITE_INJECT` (with `HALITE_INJECT_AGENT`),
`HALITE_FILESNAV` (with `HALITE_FILESNAV_AGENT`), `HALITE_SEENAGE`,
`HALITE_DETACH_SHOT`, `HALITE_TABTEST`, `HALITE_EVENTLOG_SHOT`,
`HALITE_GRAPH`, `HALITE_DOCS_SHOT`, `HALITE_SCREENSHOT_TAB`,
`HALITE_QUICKACTION` and `HALITE_QUICKACTION_WAIT_MS`. Each hook's
inputs are documented in the driver's header comment
(`src/headless.cpp`).

## Layout

```
src/main.cpp           application entry (normal startup only: login dialog, main window, event loop)
src/headless.cpp       optional demo/headless verification driver (separate halite_client_headless target, -DHALITE_CLIENT_HEADLESS=ON): env-driven hooks exercising the same public UI
src/mainwindow.*       operator UI: menu bar (File/Edit/View/Docs with per-pane toggles), Qt Advanced Docking System panes (Agents/Event log/Jobs/Listeners/Payloads/Loaders/BOFs/Dotnet/Graph and Console/Files/Processes/Screenshots/Downloads), command bar, agent quick actions, status-bar collection counts + connection/hosting indicators
src/filesbrowser.*     Files tab: lazy enum_dir directory browser (greyed unknown folders) + sortable file list + path box
src/processtree.*      Processes tab: ps output parsed into a nested process tree
src/screenshotsviewer.* Bottom Screenshots tab: thumbnail gallery of an agent's screenshot captures + full-size view
src/downloadsviewer.*  Bottom Downloads tab: per-agent list of pulled files (path, filename, size, SHA-256), TXT/PDF preview pane, filename/content search, save-to-disk
src/docsviewer.*       Docs menu's documentation dialog: topic list + markdown content pane (QTextBrowser + the native QTextDocument markdown reader; overview, beacons, listeners, payloads, pivot beacons, ...; the command-reference topic renders MainWindow::commandReferenceText, the same table `help` prints)
src/graphview.*        Graph tab: agents/listeners/pivot-chain topology graph (layered layout, pan/zoom, node interactions)
src/listenerdialog.*   create/edit dialog for listener callback endpoints
src/payloadgenerator.* listener-first build-options dialog for implant payload builds (exe/bin)
src/loadereditor.*     Loaders tab template editor: name/kind/body with Docs… and an on-demand payload-variable sidebar
src/theme.*            neon-grid QSS stylesheet
src/apiclient.*        async REST wrapper (QNetworkAccessManager + Bearer auth)
src/wsclient.*         event-hub WebSocket with automatic reconnect
```

The WebSocket authenticates via the `?token=` query parameter (documented
fallback in `../docs/protocol.md`), with exponential-backoff reconnect.