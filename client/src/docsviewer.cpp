#include "docsviewer.h"

#include "mainwindow.h"
#include "palette.h"
#include "windowframe.h"

#include <QHBoxLayout>
#include <QListWidget>
#include <QTextBlock>
#include <QTextBrowser>
#include <QTextDocument>

namespace {

// One entry per topic: the list's label and the topic's markdown. The
// command reference is rendered on demand (MainWindow's shared help
// table, fenced) rather than stored, so it stays identical to what the
// command bar's `help` prints.
struct Topic {
    const char *title;
    const char *text; // nullptr = rendered by commandReferenceText()
};

const Topic topics[] = {
    {"Overview", R"DOC(
# Halite — what this is

Halite is a small command-and-control stack in three pieces:

| piece | stack | role |
|---|---|---|
| `server/` | Crystal + Kemal + SQLite3 | task queue, agent registry, audit log, WebSocket event hub |
| `implant/` | C (Windows x64/x86, mingw-w64) | the "geode" beacon |
| `client/` | Qt6 Widgets | this operator UI |

## How a command travels

1. You type a command in the bar under the Agents tab (or use a
   right-click quick action). The client queues it as a **task** on the
   server over REST.
2. The implant beacons in on its schedule (sleep, plus jitter) and the
   server hands it the queued task in the check-in response.
3. The implant runs it and reports the result on a later check-in.
4. The server broadcasts the completion over the WebSocket; your
   console renders it and the Jobs tab keeps the task's lifecycle
   (`queued -> dispatched -> done/failed`).

Nothing about an agent is pre-configured: a payload carries only its
build id, and the agent record is created when the implant first
checks in — named after the host, attributed to the payload's
listener.

## Where the details live

- `docs/protocol.md` — the authoritative wire contract (frames, task
  types, pivoting, BOFs, .NET, profiles, the REST/WS API)
- `implant/README.md` — the implant's task support and PIC blob
- `client/README.md` — this UI, tab by tab
)DOC"},
    {"Beacons & check-ins", R"DOC(
# Beacons and check-ins

An implant is a **beacon**: it sleeps its sleep interval (plus up to
jitter percent of randomization), checks in, collects any tasks,
reports results, and sleeps again. The interval is per agent and
adjustable live — the `sleep` task or the right-click **Adjust
sleep...** action.

## First check-in (registration)

A server-built payload carries no agent identity — only its build id.
The first check-in sends that id; the server creates the agent record
right then, mints the agent's id and key (returned exactly once, in
that one response) and names the agent after the implant's hostname.
Every later check-in authenticates with that key.

So the flow is: generate a payload, run it, and the agent appears in
the Agents tab on its first check-in. The Payloads tab's Agent column
stays `-` until that moment.

## Task lifecycle

Every command becomes a task with a lifecycle:
`queued -> dispatched -> done | failed`. `dispatched` is the first
check-in that delivers it. The Jobs tab shows the history for the
selected implant; click a row for the structured result. A task that
could not run at all (a missing file, say) is `failed`; a command that
ran with a non-zero exit code is `done`.

## Session state

The server keeps a persistent record per implant: console transcript,
latest process snapshot, directory listings and the working directory.
The first time you select an implant in a client run, its record is
replayed, so the console, process tree and file browser come back
instead of starting blank.

## Killing

`kill` makes the implant exit; the Agents table and the Graph tab then
mark it killed (red). A kill date baked into a payload at build time
makes the implant exit cleanly once the wall clock passes it — no
farewell check-in.
)DOC"},
    {"Listeners & transports", R"DOC(
# Listeners and transports

A **listener** is a named callback endpoint: a host:port the implants
check into, plus the sleep/jitter defaults for payloads built from it.
Socket transports get their own server socket; an **SMB listener is only
a pivot-child pipe-path carrier and binds no server socket**. The Listeners
tab manages them, and socket status shows in the Socket column.

## Transports (baked in at build time)

| transport | how it rides the wire |
|---|---|
| `http` | the frame rides an HTTP POST to the listener (the default); TLS when the listener carries a certificate. A malleable profile can reshape the request — verb, URI rotation, callback hosts, static headers, body wrappers, encodings, optional encryption. |
| `tcp` | one raw TCP connection per check-in: the whole Halite frame verbatim, no HTTP. This is what pivot children use. |
| `dns` | chunked DNS queries under the listener's zone domain. |
| `doh` | the same chunked DNS messages carried by RFC 8484 HTTP POST/GET exchanges; HTTP or HTTPS, with a separate advertised callback URL. |
| `smb` | pivot-only Windows named-pipe connection to a parent implant; local or remote UNC path, no HTTP fallback. |

All five carry the same binary frames; only the framing differs. SMB listeners
do not support profiles or bind a server socket. The
profile shapes how the bytes ride the wire — it never changes the
frame format itself.

DoH listeners use their `domain` field exactly like DNS listeners, but the
payload dials the separate `doh_url` rather than the bind host:port. An
`https://` URL also requires server-side certificate/key paths; the Windows
implant uses normal WinHTTP certificate validation, so the issuing CA must be
trusted on the target.

An `http` listener may carry a certificate too: generate a self-signed pair
(`tls_generate`) or supply paths (`tls_cert`/`tls_key`), and the socket
binds TLS. Payloads built against it check in over TLS with chain
validation off (generated certs are self-signed per listener — the TLS
layer provides encryption, not authentication); the certificate paths
themselves stay server-side, only a boolean is snapshotted onto the build.

## Gating

Agents are attributed to the listener their payload was built from: a
check-in arriving on the wrong listener's socket is rejected. A
disabled listener closes its socket and blocks new payloads; its agents
fall back to the server's main port, which always stays open as a
bypass (any valid non-pivot-only key accepted, no gating). Deleting a listener
leaves its agents and payloads working through that same bypass. Pivot
children are the exception: SMB children require a relay parent for registration
and every later check-in, and their carrier listener is never a runtime socket
dependency — see the Pivot beacons topic.
)DOC"},
    {"Payloads & loaders", R"DOC(
# Payloads and loaders

**Generate payload...** (Payloads tab) queues a server-side build: the
server compiles the implant tree with the listener's endpoint, beacon
timing and transport baked in via compiler defines. Builds are async —
the row flips to `ready` (or `failed`) and the build record carries the
compiler log tail (right-click -> **Show full details**).

- `exe` — the normal Windows executable (x64 or x86)
- `bin` — the position-independent blob (x64 only): no CRT, no import
  table, manual-map ready — for reflective loaders and `inject`

Optional build settings: sleep/jitter override, a custom name, debug
logging (verbose implant stderr), and a kill date.

## Loaders

Loader templates are stored Jinja-style texts rendered **around** a
`bin` payload at download/hosting time (Loaders tab). The seeded ps1/hta
templates execute the blob in the script host; any template can be
rendered around any bin payload. Right-click a payload row ->
**Download with loader...** to produce one; the editor has a Docs
button and an on-demand variables sidebar.

## Hosting

The server can also serve built payloads over plain HTTP (Payloads tab
-> hosting settings): a hosting URL you can hand to a download cradle,
independent of the operator API. Appending `&loader_id=<id>` renders a
loader around the blob on the fly.
)DOC"},
    {"Pivot beacons", R"DOC(
# Pivot beacons (beacon -> beacon relay)

A **pivot** turns an implant into a relay: a SECOND implant's check-ins
ride through it to the server. Use it when a machine deeper in a
network can reach the parent implant but not the server itself — a
dual-homed box, a host behind a firewall that only allows the parent's
path, and so on. The child is a **stock payload**: no special build.

## Step by step

1. On the parent implant (already beaconing to the server), run in the
   command bar:

   ```
   pivot tcp <port> [bind]
   ```

   or, for a Windows named-pipe pivot:

   ```
   pivot smb <local-pipe> [--allow-all]
   ```

   TCP opens a listener on that host:port (default bind `127.0.0.1`). SMB
   creates the corresponding local `\\.\pipe\name`; remote children use
   `\\parent\pipe\name` and need SMB/445 plus suitable ACLs. Up to **4**
   concurrent child slots. The task result confirms the listener is active.

2. Create a **TCP-transport** listener for a TCP child, or an **SMB
   pivot-only carrier** with the child's local/remote `pipe_path`, and generate
   the child payload from it. The child must use the matching transport: the
   relay endpoint speaks raw Halite frames, not HTTP.

   This listener is only an **endpoint carrier**: the payload bakes in
   its host:port and transport, and that is all it decides. The child
   is attributed to the PARENT's check-in path (the listener the parent
   beacons on, or the main-port bypass), never to this row — a bind
   error on the carrier (its address is not the server's own) is
   harmless.

3. Run the child payload on the machine behind the parent. The child
   connects to the parent's pivot port and waits; its frame rides the
   parent's NEXT check-in, so the first exchange can take up to one
   parent sleep.

4. The child shows up as a normal agent attributed to the parent: its
   prompt reads `BEACON <name> [via <parent>]` and the Graph tab draws
   the pink pivot edge. If it appears WITHOUT `[via ...]`, the child
   reached a server socket directly instead of the parent's pivot —
   check the Notes below.

5. Operate the child exactly like a direct implant: select it in the
   Agents table (or click its graph node) and type commands. Its
   results ride back through the parent transparently — the server
   runs each nested frame through the same pipeline (same auth,
   gating, task dispatch, result ingestion), so a large child upload
   rides through the parent slice by slice.

## Notes and limits

- **Local testing**: when the parent runs on the SAME machine as the
  server, the endpoint carrier's socket contends with the parent's
  pivot port on `127.0.0.1` — the carrier may win, and the child then
  registers DIRECTLY (no `[via]`; the `pivot` task may report a bind
  failure). Fix: kill the stray child, disable the carrier listener,
  re-run `pivot`, and run the child payload again.
- **Latency**: a child's exchange completes on the PARENT's next
  check-in, so the chain's round trip is bounded by the parent's
  sleep. Shorten the parent's sleep if it feels laggy.
- Re-running `pivot` on the same endpoint is a no-op; a different endpoint
  replaces it and closes its slots. SMB children never fall back to direct
  HTTP: if the parent pipe is unavailable, they retry the parent.
- A fifth simultaneous child connection fails; the child simply
  retries on its next beacon.
- If the parent dies, the children stop checking in (stale/killed in
  the Graph).
- **Chains work**: run `pivot` on a child too and IT can relay
  grandchildren — the Graph tab fans chained agents out by depth.
- **Failure isolation**: a malformed child frame comes back as an
  error reply; the parent's own session carries on.
)DOC"},
    {"Working with implants", R"DOC(
# Working with implants

Select an implant in the Agents tab (or click its Graph node) and the
command bar appears below the console: type commands Cobalt Strike
style, Tab completes, up/down recalls history, `help` lists everything.
Results land in the Console tab; the Jobs tab keeps the task history.

## Right-click quick actions (Agents tab)

| action | what it does |
|---|---|
| View process tree | `ps` rendered as a nested tree (Processes tab) |
| Browse files | the Files tab: lazy directory browser plus a sortable file list — download, upload, delete and cat from the row menu |
| Capture screenshot | full virtual screen (Screenshots tab) |
| Adjust sleep | sleep/jitter dialog |
| Kill implant | terminate the beacon |

## In-memory execution and tooling

- `bof <name> [args]` — run a stored COFF object in the implant (BOFs
  tab stores them; `i:`/`s:`/`Z:`/`b:`/`z:` token prefixes pack typed
  `bof_pack` arguments)
- `dotnet inline|subproc` — run a stored .NET executable (Dotnet tab):
  `inline` hosts Framework 4.x assemblies in the implant process,
  `subproc` spawns the exe
- `inject <method> <pid>` — manual-map a `bin` blob into a process
  (`createremotethread` / `apc` / `processhollowing` / `threadhijack`)
- `token steal|...` — steal process tokens into a 16-slot vault and
  impersonate them on the beacon thread
- `keylog start|flush|stop` — keystroke capture
- plus `screenshot`, `ps`, `sysinfo`, `shell`, `powershell`, `exec`,
  `ls`, `cat`, `download`, `upload`, `del`, `cd`, `spawn`, `spawnas`,
  `sleep`, `kill`, `killproc` and `timeloop` (server-side loops)

The bottom pane's Downloads tab lists everything the selected implant
pulled with `download`, previews .txt/.pdf files beside the list, and
searches filenames (or, optionally, .txt file contents); the Event log
tab is the SERVER's own log (check-ins, task lifecycle,
listener/payload changes, logins) — kept apart from the per-implant
console on purpose.
)DOC"},
    {"Command reference", nullptr},
};

// The command reference topic: the shared help table inside a fenced
// code block — monospace keeps the two-column alignment, and the fence
// keeps the table's `<`/angle characters literal.
QString commandReferenceMarkdown()
{
    return QStringLiteral(
               "# Command reference\n\n"
               "The same table the command bar's `help` command prints:\n\n"
               "```\n") +
           MainWindow::commandReferenceText() + QStringLiteral("\n```\n");
}

// The markdown reader writes formatting DIRECTLY (bold + size-adjusted
// headings, monospace code — no HTML/CSS path), so defaultStyleSheet
// never sees the content. The accent colors ride this post-pass over
// the finished document instead: heading levels take the palette's
// heading roles (kLightCyan is the palette's designated heading
// colour), one accent per level so the outline reads at a glance.
void themeHeadings(QTextDocument *doc)
{
    for (QTextBlock block = doc->begin(); block != doc->end();
         block = block.next()) {
        const QTextBlockFormat blockFmt = block.blockFormat();
        if (!blockFmt.hasProperty(QTextFormat::HeadingLevel)) {
            continue;
        }
        const int level = blockFmt.headingLevel();
        QColor color = level <= 1   ? palette::kLightCyan
                       : level == 2 ? palette::kPinkSoft
                                    : palette::kCyan;
        QTextCursor cursor(block);
        cursor.select(QTextCursor::BlockUnderCursor);
        QTextCharFormat charFmt;
        charFmt.setForeground(color);
        // merge, not set: the heading's own bold/size adjustments come
        // from the reader and must survive.
        cursor.mergeCharFormat(charFmt);
    }
}

} // namespace

DocsDialog::DocsDialog(QWidget *parent, int topic)
    : QDialog(parent)
{
    frameDialog(this, QStringLiteral("Halite docs"));

    m_topicList = new QListWidget;
    m_topicList->setObjectName(QStringLiteral("docsTopics"));
    m_topicList->setFixedWidth(180);
    for (const auto &entry : topics) {
        m_topicList->addItem(QString::fromUtf8(entry.title));
    }

    m_content = new QTextBrowser;
    m_content->setObjectName(QStringLiteral("docsContent"));
    m_content->setReadOnly(true);
    // The command table is ~90 columns of monospace: give the dialog
    // the width to show it without wrapping mid-row.
    m_content->setOpenExternalLinks(true);

    auto *layout = new QHBoxLayout(this);
    layout->addWidget(m_topicList);
    layout->addWidget(m_content, 1);

    connect(m_topicList, &QListWidget::currentRowChanged, this,
            &DocsDialog::showTopic);

    resize(960, 600);
    showTopic(qBound(0, topic, kTopicCount - 1));
}

QStringList DocsDialog::topicTitles() const
{
    QStringList titles;
    for (const auto &entry : topics) {
        titles << QString::fromUtf8(entry.title);
    }
    return titles;
}

int DocsDialog::currentTopic() const
{
    return m_current;
}

QString DocsDialog::currentText() const
{
    return m_content->toPlainText();
}

void DocsDialog::showTopic(int index)
{
    if (index < 0 || index >= kTopicCount) {
        return;
    }
    m_current = index;
    m_topicList->setCurrentRow(index);
    const QString markdown =
        index == kCommandReference
            ? commandReferenceMarkdown()
            : QString::fromUtf8(topics[index].text).trimmed();
    // GitHub dialect explicitly (the QTextEdit convenience overload
    // hides the feature flags): the topic tables need it.
    m_content->document()->setMarkdown(markdown,
                                       QTextDocument::MarkdownDialectGitHub);
    themeHeadings(m_content->document());
}
