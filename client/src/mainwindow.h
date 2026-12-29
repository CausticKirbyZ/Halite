#pragma once

#include "apiclient.h"
#include "uicommon.h"
#include "wsclient.h"

#include <functional>

#include <QHash>
#include <QJsonArray>
#include <QList>
#include <QMainWindow>
#include <QJsonObject>
#include <QSet>
#include <QStringList>
#include <QUrl>

class FilesBrowser;
class DownloadsViewer;
class GraphView;
class ProcessTree;
class ScreenshotsViewer;
class QAction;
class QComboBox;
class QEvent;
class QLabel;
class QMenu;
class QLineEdit;
class QMouseEvent;
class QPlainTextEdit;
class QPoint;
class QResizeEvent;
class QPushButton;
class QTabWidget;
class QTableWidget;
class QTimer;
class QToolButton;
class QWidget;

class MainWindow : public QMainWindow
{
    Q_OBJECT
public:
    explicit MainWindow(QWidget *parent = nullptr);

    // Called right after a successful LoginDialog: stores the server URL
    // and the API key login handed out, points the status-bar connection
    // label at "user - server:port", then connects (REST + WebSocket).
    void applyLogin(const QUrl &url, const QString &username, const QString &apiKey);

    // Drag a tab out or use its context menu. Closing the window re-docks it.
    QWidget *detachTabAt(int index);

    // Parses and dispatches one command line for *agentId* (empty = the
    // currently selected implant). Quick actions and viewer signals pass
    // the implant they were invoked FOR explicitly, so a selection
    // change while a dialog is open cannot retarget the command (audit
    // §3.3). Every path through here records the command in the history
    // (audit §7.4: quick actions used to bypass it).
    void runCommandLine(const QString &line, const QString &agentId = QString());

    // The command bar's `help` table as plain text (syntax + description
    // columns) — shared by the help command and the Docs menu's Command
    // reference topic, so the two cannot drift.
    static QString commandReferenceText();

    // Agents-table right-click quick actions (public so the headless hooks
    // in main.cpp can drive them without synthesising a mouse event).
    void quickActionProcesses();   // "View process tree"
    void quickActionFiles();       // "Browse files"
    void quickActionScreenshot();  // "Capture screenshot"
    void quickActionSleep();       // "Adjust sleep…"
    void quickActionKill();        // "Kill implant"

    // Processes-tab right-click → "Inject" submenu: one dialog per
    // technique. prefillPid > 0 seeds the Target PID field from the row
    // the operator right-clicked (0 = no prefill). *agentId* is the
    // implant the process tree belongs to (the signal carries it, so the
    // action cannot land on whatever implant happens to be selected by
    // the time the dialog closes — audit §3.3).
    void quickActionInject(const QString &method, qint64 prefillPid = 0,
                           const QString &agentId = QString());
    // Processes-tab right-click → "Steal Token": duplicate the row's
    // process token into the implant's vault (token steal <pid>).
    void quickActionStealToken(qint64 pid, const QString &agentId = QString());
    // Processes-tab right-click → "Kill": terminate the row's process.
    void quickActionKillProcess(qint64 pid, const QString &agentId = QString());

    // Headless demo driver hook (plan §4.2): select an agent's row in
    // the agents table by id, through the same selection path every
    // surface funnels through (selectAgentRow — the table's current row
    // IS the app's selection). Returns false when no row carries the id,
    // so the driver can report a missing implant instead of silently
    // doing nothing.
    bool selectAgentById(const QString &agentId);

private slots:
    void connectToServer();
    // Routes a transient status message through the LEFT-ANCHORED message
    // label (a normal status-bar widget) instead of QStatusBar::showMessage,
    // whose temporary message hides every non-permanent widget on the left
    // while it is up. Same signature/semantics: timeout ms, empty = until
    // the next message. Pass the uicommon.h timeout tiers (kStatusGuardMs /
    // kStatusNoticeMs / kStatusErrorMs) instead of raw millisecond
    // literals, so a message's linger time follows its policy.
    void showStatusMessage(const QString &message, int timeoutMs = kStatusGuardMs);
    void refreshAgents();
    void onAgentsReceived(const QJsonArray &agents);
    void onAgentRowChanged(int row, int column);
    void onAgentDetail(const QJsonObject &agent, const QJsonArray &recentTasks);
    // Session replay: the server's persistent per-agent session record
    // (console transcript, newest ps snapshot, enum_dir listing history,
    // cwd) lands — fetched once per implant per client run so a reload
    // restores the working view instead of starting blank.
    void onAgentSession(const QString &agentId, const QJsonObject &session);
    void deleteAgent();
    void runCommand();
    void showAgentsMenu(const QPoint &pos); // right-click on the agents table
    void onFetchDir(const QString &agentId, const QString &path); // Files tab wants a listing
    void onFilesUpload(const QString &remoteDir, const QString &agentId = QString()); // Files tab "Upload…" action
    void onTaskRowChanged(int row, int column);
    void refreshListeners();
    void onListenersReceived(const QJsonArray &listeners);
    // Server-provided bind-address list (GET /api/v1/bind-addresses): the
    // bind dropdowns' source of truth. Fetched with the other
    // current-state lists (connect + resync); a failure rides the shared
    // apiError presentation (transient status + event log, no modal) and
    // the dialogs keep their static fallback until a list lands.
    void refreshBindAddresses();
    void onBindAddressesReceived(const QJsonArray &addresses);
    void onListenerRowChanged(int row, int column);
    void addListener();
    void editListener();
    void toggleListener();
    void deleteListener();
    void refreshPayloads();
    void onPayloadsReceived(const QJsonArray &payloads);
    void generatePayload(const QString &preselectListenerId);
    void downloadPayload();
    void deletePayload();
    // Loaders tab: stored, editable loader templates (Crinja/Jinja text
    // rendered around a bin payload at download/hosting time).
    void refreshLoaders();
    void onLoadersReceived(const QJsonArray &loaders);
    void onLoaderVariablesReceived(const QJsonArray &variables);
    void addLoader();
    void editLoader();
    void deleteLoader();
    void populateLoadersTable(const QJsonArray &loaders);
    QJsonObject chooseLoader();
    // Payloads tab context menu: render the selected bin payload through a
    // chosen loader template and save the result.
    void downloadPayloadWithLoader();
    // Downloads tab's Save… gesture: the viewer picked the row; ask for a
    // local path and stream the stored bytes into it (the row's recorded
    // size/sha256 verify the transfer before the commit — audit §5.3).
    void saveDownload(qint64 downloadId, const QString &suggestedName,
                      qint64 expectedSize, const QString &expectedSha256);
    void onPayloadRowChanged(int row, int column);
    // Right-click quick actions on the payloads table: "Show full details"
    // (the complete build record) plus Download/Delete on the row.
    void showPayloadsMenu(const QPoint &pos);
    // Payload hosting (docs/protocol.md "Payload hosting"): the settings
    // dialog for the second HTTP surface, the context menu's URL copy,
    // and the shared cache updater (the REST confirmation arrives via
    // the hostingReceived signal).
    void configureHosting();
    void copyHostingUrl();
    void onHostingUpdated(const QJsonObject &hosting);
    // BOFs / Dotnet tabs: refresh + received stay per resource (each
    // caches its own list for command resolution and updates the status
    // counts); the action slots delegate to the shared artifact-library
    // methods — plan §3.4 — via bofLibrary()/dotnetLibrary().
    void refreshBofs();
    void onBofsReceived(const QJsonArray &bofs);
    void uploadBof();
    void showBofsMenu(const QPoint &pos);
    void onBofInfoReceived(qint64 bofId, const QJsonObject &info);
    void showBofInfo(const QJsonObject &info);
    void runSelectedBof();
    void deleteBof();
    void onBofRowChanged(int row, int column);
    void refreshDotnets();
    void onDotnetsReceived(const QJsonArray &dotnets);
    void uploadDotnet();
    void showDotnetsMenu(const QPoint &pos);
    void onDotnetInfoReceived(qint64 dotnetId, const QJsonObject &info);
    void showDotnetInfo(const QJsonObject &info);
    void runSelectedDotnet();
    void deleteDotnet();
    void onDotnetRowChanged(int row, int column);
    void onEventsReceived(const QJsonArray &events);
    void onWsEvent(const QJsonObject &event);
    void onApiError(const QString &message);
    // Graph tab: node click drives the SAME selection as the Agents table,
    // double-click opens that implant's console, right-click gets the
    // per-agent quick actions (plus Open console / Copy id).
    void onGraphAgentSelected(const QString &agentId);
    void onGraphAgentOpen(const QString &agentId);
    void onGraphAgentMenu(const QString &agentId, const QPoint &globalPos);
    // level: kLogInfo (default) or kLogDebug — see the console buffer notes.
    void appendConsole(const QString &line, int level = kLogInfo);
    void appendAgentLog(const QString &agentId, const QString &line,
                        int level = kLogInfo);
    // Same, with an explicit display timestamp (session replay: the
    // record's own timestamp instead of "now").
    void appendAgentLogAt(const QString &agentId, const QString &stamp,
                          const QString &line, int level);
    void renderConsole();
    // Incremental append for the console buffer currently on screen (the
    // append paths' fast lane; renderConsole() stays for buffer swaps,
    // level changes and clears — audit §6.11).
    void appendConsoleLineVisible(int level, const QString &line,
                                  const QString &stamp);

private:
    // One buffered Event log row (see the event-log members further
    // down). Declared up here because the event-log method signatures
    // below reference it.
    struct EventEntry {
        QString time;     // display timestamp (local; date included when
                          // the event is not from today)
        QString category; // beacons/tasks/listeners/payloads/auth/system
        QString label;    // human-readable event name
        QString agentId;  // owning implant, empty when none
        QString details;  // the specifics
        bool bad = false; // failure-ish: rendered in the theme's red
        // Server/event identity for reconnect dedup (audit §1.4): the
        // normalized kind-specific key the history and live feeds build
        // for the SAME event ("task_complete|<id>|<status>", ...). Empty
        // = not dedupable (arrived without an identifying field).
        QString dedupKey;
    };

    void buildUi();
    // Menu bar (File/Edit/View) + the View menu's per-tab toggles: every
    // tab is closable (× on the tab), and the View menu re-opens the ones
    // that were closed (or re-docks floating panes).
    void buildMenuBar();
    void registerTabToggle(QWidget *page, const QString &title,
                           const QString &tip, bool bottom);
    QToolButton *makeTabCloseButton(QWidget *page);
    void hideTab(QWidget *page);
    void showTab(QWidget *page);
    void updateTabToggles();
    // Strip-aware tab drag handling: *tabs* is the strip whose bar got
    // the mouse event (both strips support detach + reorder, audit §6.8).
    void handleTabMouse(QMouseEvent *mouse, QTabWidget *tabs);
    QWidget *spawnDetachedWindow(QWidget *pane, const QString &title,
                                 std::function<void()> reattach);
    // The bottom strip's detach: same floating-window treatment as the
    // main strip (the README and the tab tooltips both promise every tab
    // can be dragged off — audit §6.8). *index* addresses the strip's
    // current tab order.
    QWidget *detachTabAt(int index, bool bottom);
    // Closes the floating window hosting *page* (its re-dock callback
    // runs, then the empty window dies) — used when a re-dock arrives
    // through the View menu while the pane is still floating, so no
    // empty window is left behind (audit §6.8).
    void closeDetachedWindowFor(QWidget *page);
    void populateAgentsTable(const QJsonArray &agents);
    // Picks an agent's row in the agents table by id — the one selection
    // path every surface funnels through (command bar, console, bottom
    // panels, graph highlight all follow the table's current row).
    // Returns false when no row carries the id (the graph's node handlers
    // abort their quick actions then, instead of acting on the PREVIOUS
    // selection — audit §3.3).
    bool selectAgentRow(const QString &agentId);
    // Numeric re-sort of the agents table's display-string columns
    // (PID / Last seen / Sleep / Pending): QTableWidget sorts by display
    // text, which orders "100" before "20" and "10s" before "9s"
    // (audit §7.4). The numeric values ride Qt::UserRole+1.
    void resortAgentsColumn(int column, Qt::SortOrder order);
    // Per-second ticker: refreshes the agents table's "Last seen" column,
    // which counts seconds since each implant's last check-in.
    void updateAgentsSeenAges();
    void populateTasksTable(const QJsonArray &tasks);
    void populateListenersTable(const QJsonArray &listeners);
    void populatePayloadsTable(const QJsonArray &payloads);
    void showTaskResult(const QJsonObject &task, const QJsonValue &result,
                        bool fromConsole);
    // The result block's display stamp: the task's own completion time
    // (local, dated when not today) when the server carries one, else
    // "now" (see showTaskResult / audit §6.6).
    QString resultStamp(const QJsonObject &task) const;
    // Event log tab: server-side events (beacon check-ins/connections,
    // task lifecycle, listener/payload changes, operator logins, the
    // client's own connection state) — the server's log, kept apart from
    // the per-implant console buffers.
    void recordServerEvent(const QJsonObject &event);
    void appendEventLog(const QString &time, const QString &category,
                        const QString &label, const QString &agentId,
                        const QString &details, bool bad = false,
                        const QString &dedupKey = QString());
    void setEventRow(int row, const EventEntry &entry);
    void renderEventLog();
    void clearEventLog();
    void updateCommandPrompt();
    // Parses and dispatches one command line (the typed-bar path; the
    // quick actions ride it too so history/echo/rendering stay identical).
    // *agentId* empty = the current selection (see the public overload).
    void runCommandLineImpl(const QString &line, const QString &agentId);
    // Maps one command line onto a task (type + args) — shared by
    // runCommandLine and the `timeloop` wrapper (its inner command rides
    // the same parser, so every task type works as a loop body). Usage
    // errors are said into *agentId*'s log and *type* stays empty (the
    // sentinel callers check); every branch that produces a task fills it.
    // TRANSACTIONAL (audit §2.1): the body builds the task in locals and
    // assigns the out-params only after the whole command validated, so
    // an error return can never leave a partial type/args behind for the
    // caller to dispatch.
    void parseCommand(const QString &line, const QString &agentId,
                      QString &type, QJsonObject &args);
    // The `timeloop` wrapper (docs/protocol.md "TimeLoop"): list/stop
    // subcommands plus the <count> <interval_seconds> <command...> form.
    void runTimeloop(const QString &rest, const QString &agentId);
    bool matchConsoleDispatch(const QJsonObject &task, bool consume);
    // TimeLoop iteration tag (docs/protocol.md "TimeLoop"): server-created
    // iteration tasks carry args.loop = {id, iteration, total}. Fills
    // *header* with the "[loop 3/12] <type> <args>" console prefix when
    // the tag is present; false for tasks without it.
    static bool loopIterationOf(const QJsonObject &task, QString *header);
    // One-line summary of a task's args for console headers: the primary
    // string arg when there is one, else the compact JSON minus the bulky
    // blob keys (data_b64) and the loop tag itself.
    static QString taskArgsSummary(const QJsonObject &args);
    static QStringList tokenizeArgs(const QString &text, bool *ok = nullptr);
    // Quotes one path/name for a generated command line (embedded
    // quotes/backslashes escaped the way tokenizeArgs reads them back).
    static QString quoteCommand(const QString &text);
    bool eventFilter(QObject *watched, QEvent *event) override;
    void resizeEvent(QResizeEvent *event) override;
    // Closing the main window closes every detached pane's floating
    // window first (re-docking them), so File → Exit actually quits even
    // with a pane floating (audit §6.8: the parentless top-level window
    // kept the application alive).
    void closeEvent(QCloseEvent *event) override;
    QString selectedAgentId() const;
    QString selectedTaskId() const;
    QString selectedListenerId() const;
    QJsonObject selectedListener() const;
    QJsonObject selectedPayload() const;
    // Modal dialog with the payload's complete build record (everything
    // the table's columns elide: sleep technique/mask, transport, debug,
    // kill date, build log, ...).
    void showPayloadDetails(const QJsonObject &payload);
    // The Docs menu's dialog (DocsDialog): *topic* addresses its topic
    // list (DocsDialog::Topic) — "How Halite works..." opens the
    // overview, "Command reference..." jumps straight to the table.
    void showDocs(int topic);
    // Hosting cache upkeep: applies one update (announce = say it in the
    // console; the ws echo skips that — the Event log row already
    // covers it) and refreshes the Payloads-tab status label.
    void applyHostingUpdate(const QJsonObject &hosting, bool announce);
    void updateStatusCounts();
    void updateStatusMessageLayout();
    // Binds the transient status label for the shared policy guards
    // (uicommon.h's requireConnection/requireSelection): the helpers take
    // the message + timeout as a callable so the standard wording and
    // tier live with the policy instead of drifting per call site.
    ShowStatusMessage statusMessageSink();
    // Named notification helpers (plan §3.1): each owns one notification's
    // channel composition — the persistent console line, the transient
    // status at its policy tier — so an equivalent notification cannot
    // drift onto an extra channel or a different timeout at a later call
    // site. (onApiError above already plays this role for API errors:
    // console + event log + status.)
    void notifySavedFile(const QString &path, const QString &consoleLine);
    void notifyHostingUrlCopied(const QString &url);
    void notifyHostingBindError(const QString &endpoint, int port,
                                const QString &bindError);
    void updateHostingStatusLabel();
    // One stored-artifact library (BOFs or Dotnet). Plan §3.4: the two
    // tabs run the SAME flow — populate, upload, run-selected, delete
    // confirmation, selection debug line — over different resources, so
    // the descriptor carries every per-resource difference (table,
    // wording, file filter, API calls, run-command syntax) and the
    // *Artifact methods below are the single implementation. Built by
    // bofLibrary()/dotnetLibrary() in mainwindow.cpp.
    struct ArtifactLibrary {
        QTableWidget *table = nullptr; // the library's records table
        QString displayName;  // "BOF" / ".NET" — confirmation titles/prose
        QString selectedWhat; // "a BOF" / "a .NET file" — guard noun phrase
        QString emptyFileMessage; // "object is empty" / "file is empty"
        QString dialogTitle;  // upload file-dialog caption
        QString fileFilter;   // upload file-dialog filter
        QString commandWord;  // "bof" / "dotnet" — selection debug prefix
        QString runHint;      // the debug line's run-with clause, %1 = id
        QString recordNoun;   // "object" / "file" — delete-confirmation prose
        qint64 maxBytes = 0;  // client-side upload cap, checked BEFORE the
                              // file is read+encoded (audit §5.2): the BOF
                              // cap mirrors the server's 1 MiB; .NET has no
                              // server cap, so the bound only keeps a
                              // gigantic pick from exhausting the client.
        std::function<void(const QString &, const QByteArray &)> upload;
        std::function<void(qint64)> remove;
        std::function<QString(const QJsonObject &)> runCommand;
    };
    ArtifactLibrary bofLibrary();
    ArtifactLibrary dotnetLibrary(const QString &mode = QStringLiteral("inline"));
    // Shared artifact-library flow (plan §3.4). populate/selected are
    // table-only helpers — BOFs show five columns and Dotnet adds its
    // .net version column — the rest drive the guards, dialogs and
    // console lines through the descriptor.
    void populateArtifactTable(QTableWidget *table,
                               const QJsonArray &records,
                               bool includeDotnetVersion = false);
    static QJsonObject selectedArtifactRecord(QTableWidget *table);
    void uploadArtifact(const ArtifactLibrary &lib);
    void runSelectedArtifact(const ArtifactLibrary &lib);
    void deleteArtifact(const ArtifactLibrary &lib);
    void onArtifactRowChanged(const ArtifactLibrary &lib, int row);
    void scheduleAgentRefresh();
    // Recolours the status-bar connection label from the event hub's live
    // state (green connected / red disconnected — the QSS keys off a
    // dynamic property, so the label is re-polished on every change).
    void updateConnectionState(bool connected);
    void scheduleTaskRefresh();
    void scheduleListenerRefresh();
    void schedulePayloadRefresh();
    void scheduleBofRefresh();
    void scheduleDotnetRefresh();
    // Deletion cleanup shared by both notification paths (plan §4.1):
    // the REST success callback and the ws broadcast handler for the
    // same resource type. The originating client receives BOTH
    // notifications (the hub fans out to every socket, including the
    // one whose REST call triggered the broadcast), so the cleanup
    // runs twice by design — both passes are idempotent and leave no
    // stale selection or cached state. The console/event-log
    // notifications stay with the callers: their wording and level
    // differ on purpose (see the definitions).
    void cleanupAgentDeletion(const QString &agentId);
    void cleanupListenerDeletion(const QString &listenerId);
    // Synchronous artifact-row cleanup shared by the payload/BOF/.NET
    // deletion handlers (audit §3.4): drops the cached record and clears
    // the table's selection when it pointed at the deleted row, so the
    // row actions cannot keep operating on a deleted record until the
    // scheduled refresh lands.
    void cleanupArtifactRow(QTableWidget *table, QJsonArray &cache,
                            qint64 recordId);
    // Compares a BOF/.NET upload confirmation's server-computed sha256
    // against the local bytes' digest recorded at upload time (audit
    // §5.3): a mismatch is a corrupt transfer and must not ride a
    // success line. *what* names the resource for the message.
    void verifyUploadHash(const QString &what, const QString &name,
                          const QString &serverSha256);
    // Drops every cached per-agent scrap for an implant that is gone
    // (console buffer, working directory, pending dispatch matches, and
    // the Files/Processes/Screenshots/Downloads tabs' per-agent state).
    void forgetAgent(const QString &agentId);
    // Reconnect reconciliation (audit §1.4): the hub has no replay
    // cursor, so every current-state resource is re-fetched when the
    // hub comes back after a drop; the audit history is re-seeded with
    // dedup (see EventEntry::dedupKey).
    void resyncAfterReconnect();
    // Fresh-session state for a login against a DIFFERENT server origin
    // (audit §1.4: caches and the rehydration set must not mix two
    // servers' state): every list cache, per-agent scrap, the console
    // buffers, the event log and the dispatch queue are cleared.
    void resetSessionState();
    // Recolours/rewrites the status-bar connection label from the live
    // hub state plus the last REST health (the old label only ever
    // showed the WebSocket's, so it stayed green while REST was
    // unauthorized — audit §6.9).
    void updateConnLabel();
    // One client-side Event log row (saves, upload validation
    // failures): the persistent record the console-only lines were
    // missing (audit §6.9). *bad* renders it in the theme's red.
    void recordClientEvent(const QString &label, const QString &details,
                           bool bad = false);

    // Status line (left-anchored, plain widgets): cached collection counts,
    // the connection string, payload-hosting state, plus the transient-message
    // label every showStatusMessage() call routes through (QStatusBar::showMessage
    // would hide the other labels while a message is up).
    QLabel *m_countsLabel = nullptr; // "Listeners: N | Agents: N | BOFs: N | .NET: N | Payloads: N"
    QLabel *m_connLabel = nullptr;
    QLabel *m_hostingServerLabel = nullptr; // "| PldSrv: On", shown while hosting serves
    QLabel *m_statusMessage = nullptr;    // transient messages, left-anchored
    QString m_statusMessageText;          // untruncated text for resize elision
    QTimer m_statusClearTimer;            // hides the message label after its timeout
    // The FULL normalized server origin (scheme + host + port + path
    // prefix — serverurl::parseServerUrl's output): the REST client and
    // the WebSocket are both built from it, so https stays https end to
    // end (audit §1.1). Empty until the first login.
    QUrl m_baseUrl;
    QString m_username;   // login account, for the connection label
    QString m_apiToken;   // key the login handed out
    bool m_restError = false; // last REST call failed auth/transport: the
                              // connection label says so even while the
                              // event hub is green (audit §6.9)
    bool m_hubWasConnected = false; // a hub-up happened since the last
                                    // drop (the red blip at the start of
                                    // a connect attempt must not arm the
                                    // reconnect resync)
    bool m_hubConnectedFlag = false; // the hub's live state, mirrored for
                                     // the connection label's colour
    bool m_resyncPending = false; // the hub dropped after a successful
                                  // connect: the next reconnect must
                                  // reconcile every current-state list
                                  // (audit §1.4)
    bool m_seedingEvents = false; // history fetch in flight: live events
                                  // queue behind it instead of racing the
                                  // seed (audit §1.4)
    QList<EventEntry> m_seededLiveEvents;

    // Agents tab (first tab; detachable like every other tab)
    QWidget *m_agentsPane = nullptr;
    QTableWidget *m_agentsTable = nullptr;
    QPushButton *m_refreshButton = nullptr;
    QPushButton *m_deleteButton = nullptr;

    // Event log tab (second tab): server-side events only — beacon
    // check-ins/connections, task lifecycle, listener/payload changes,
    // operator logins, connection state. The per-implant logs stay in the
    // bottom console; this is the server's own log. (EventEntry is
    // declared at the top of the private section.)
    QWidget *m_eventLogPane = nullptr;
    QTableWidget *m_eventLogTable = nullptr;
    QComboBox *m_eventFilterBox = nullptr;
    QPushButton *m_clearEventLogButton = nullptr;
    static constexpr int kEventLogEntries = 2000;
    QList<EventEntry> m_eventLog;
    // Server/event identities of the buffered rows (audit §1.4): a
    // reconnect's history re-seed skips rows the buffer already holds,
    // so repeated File -> Connect clicks cannot duplicate the log.
    // Evicted rows drop their key with them.
    QSet<QString> m_eventKeys;

    // Jobs tab + console
    QTableWidget *m_tasksTable = nullptr;
    QPlainTextEdit *m_console = nullptr;

    // bottom pane: Console tab + filesystem browser + process tree
    QTabWidget *m_bottomTabs = nullptr;
    QWidget *m_consolePage = nullptr; // the Console tab's page (graph opens it)
    FilesBrowser *m_filesBrowser = nullptr;
    ProcessTree *m_processTree = nullptr;

    // command bar (Cobalt Strike style; visible while an implant is selected)
    QWidget *m_commandBar = nullptr;
    QLabel *m_commandPrompt = nullptr;
    QLineEdit *m_commandEdit = nullptr;
    QString m_selectedAgentName;
    QJsonObject m_selectedAgentJson; // last agent detail (sleep/jitter prefill)
    QString m_commandCwd; // implant working directory, once known (cd task)
    // Per-agent working directories (cd task results), so the prompt
    // remembers each implant's cwd across selection switches.
    QHash<QString, QString> m_agentCwd;
    QStringList m_commandHistory; // newest first
    int m_historyPos = -1; // -1 = editing a fresh (not-from-history) line
    // Listener creation with "enabled" unchecked (audit §6.13): the
    // client remembers the intent and issues the disabling PATCH as soon
    // as the created record arrives — a safety net for an older server
    // whose create path lands the row enabled (the current one honours
    // the field and leaves a disabled listener UNBOUND). Empty = no
    // intent pending.
    bool m_pendingListenerDisabled = false;
    // sha256 of the bytes handed to a BOF/.NET upload, keyed by the
    // stored name: the upload confirmation's server-computed digest is
    // compared against it (audit §5.3 — a corrupt transfer used to ride
    // a success line).
    QHash<QString, QString> m_uploadHashes;

    // Commands typed into the bar, in flight: matched back to the
    // server's task events so their output renders in the console
    // without the task-table chrome. CORRELATION (audit §2.2): the
    // entry records the task id the creation reply handed out, and
    // completion matching prefers that exact id over the loose
    // (agent, type, args) comparison — two operators running the same
    // command on one implant (or a direct command and a TimeLoop body)
    // can no longer consume each other's entries. taskId stays 0 until
    // the creation reply/announcement identifies it; a failed creation
    // rolls the entry back (taskCreateFailed).
    struct ConsoleDispatch {
        QString agentId;
        QString type;
        QJsonObject args;
        qint64 taskId = 0;
    };
    QList<ConsoleDispatch> m_consoleDispatches;

    // listeners tab
    QTableWidget *m_listenersTable = nullptr;
    QPushButton *m_refreshListenersButton = nullptr;
    QPushButton *m_addListenerButton = nullptr;
    QPushButton *m_editListenerButton = nullptr;
    QPushButton *m_toggleListenerButton = nullptr;
    QPushButton *m_listenerPayloadButton = nullptr;
    QPushButton *m_deleteListenerButton = nullptr;

    QTabWidget *m_rightTabs = nullptr;
    QList<QWidget *> m_tabOrder; // Includes slots for floating pages.
    QWidget *m_pressedTab = nullptr;
    // Per-strip row-change tracking: a currentCellChanged that only
    // moved the COLUMN within the same row must not re-trigger the
    // row's detail fetch / console line (audit §7.4).
    QHash<QTableWidget *, int> m_lastRows;

    // View-menu toggles, one per tab (both strips). Everything needed to
    // re-dock a closed tab at its original slot lives here: the page, its
    // title/tooltip, and which strip it belongs to. The action's checked
    // state mirrors "docked in the strip" — closing a tab or floating it
    // in its own window unchecks it; re-opening re-docks and re-checks.
    struct TabToggle {
        QWidget *page = nullptr;
        QAction *action = nullptr;
        QString title;
        QString tip;
        bool bottom = false; // false: main strip, true: bottom strip
        QToolButton *closeButton = nullptr; // the page's ×, reused for life
    };
    QList<TabToggle> m_tabToggles;
    QMenu *m_viewMenu = nullptr;
    QList<QWidget *> m_bottomTabOrder; // dock order of the bottom strip

    // screenshots tab (agent-scoped gallery of captured screenshots)
    ScreenshotsViewer *m_screenshotsViewer = nullptr;

    // downloads tab (agent-scoped list of files pulled with `download`)
    DownloadsViewer *m_downloadsViewer = nullptr;

    // Graph tab (session visualization graph; right-side strip, detachable
    // like every other tab)
    QWidget *m_graphPane = nullptr;
    GraphView *m_graphView = nullptr;

    // payloads tab
    QTableWidget *m_payloadsTable = nullptr;
    QPushButton *m_refreshPayloadsButton = nullptr;
    QPushButton *m_generatePayloadButton = nullptr;
    QPushButton *m_downloadPayloadButton = nullptr;
    QPushButton *m_deletePayloadButton = nullptr;
    // loaders tab (stored, editable loader templates — Crinja/Jinja text
    // rendered around a bin payload at download/hosting time)
    QTableWidget *m_loadersTable = nullptr;
    QPushButton *m_refreshLoadersButton = nullptr;
    QPushButton *m_addLoaderButton = nullptr;
    QPushButton *m_editLoaderButton = nullptr;
    QPushButton *m_deleteLoaderButton = nullptr;
    QJsonArray m_loaders;         // cached template rows (metadata only)
    QJsonArray m_loaderVariables; // template variable docs for the editor
    // Payload hosting (docs/protocol.md "Payload hosting"): the settings
    // button + at-a-glance status label on the payloads tab, and the
    // cached settings object (enabled/port/path/token plus the live
    // listening/bind_error) the URL actions build from.
    QPushButton *m_hostingButton = nullptr;
    QLabel *m_hostingStatusLabel = nullptr;
    QJsonObject m_hosting;

    // bofs tab (stored COFF objects; row actions live in the right-click
    // menu — docs/protocol.md "BOFs")
    QTableWidget *m_bofsTable = nullptr;
    QPushButton *m_refreshBofsButton = nullptr;
    QPushButton *m_uploadBofButton = nullptr;

    // dotnet tab (stored .NET executables; row actions live in the
    // right-click menu — docs/protocol.md "Dotnet")
    QTableWidget *m_dotnetsTable = nullptr;
    QPushButton *m_refreshDotnetsButton = nullptr;
    QPushButton *m_uploadDotnetButton = nullptr;

    // Detached panes: floating window -> re-dock callback. Driven from
    // eventFilter's Close handling (WA_DeleteOnClose destroys the window
    // after the callback re-parented the pane back).
    QHash<QWidget *, std::function<void()>> m_detachedPanes;
    // Reverse index (floating window per pane): the View menu's re-dock
    // closes the pane's floating window first, so re-docking a floating
    // page never leaves an empty window whose later close would run the
    // reattach callback a second time (audit §6.8).
    QHash<QWidget *, QWidget *> m_detachedOwners;

    ApiClient m_api;
    WsClient m_ws;
    QTimer m_agentRefreshTimer;
    QTimer m_taskRefreshTimer;
    QTimer m_listenerRefreshTimer;
    QTimer m_payloadRefreshTimer;
    QTimer m_bofRefreshTimer;
    QTimer m_dotnetRefreshTimer;
    QTimer m_seenAgeTimer; // 1 s tick: the agents table's "Last seen" counter
    QString m_selectedAgentId;
    // Implants whose persistent session record has been replayed this run
    // (one fetch per selection; see onAgentSession).
    QSet<QString> m_rehydrated;
    QJsonArray m_agents;    // cached rows: Listener column name resolution
    QJsonArray m_listeners; // cached rows: generate dialog + agent detail names
    // Server-provided bind-address list (GET /api/v1/bind-addresses): the
    // ListenerDialog/HostingDialog bind dropdowns' source of truth. Empty
    // until it lands (the dialogs fall back to the static pair).
    QStringList m_bindAddresses;
    QString m_selectedListenerId;
    QJsonArray m_payloads; // cached rows: inject dialog's payload picker
    QJsonArray m_bofs;     // cached rows: `bof <name>` command resolution
    QJsonArray m_dotnets;  // cached rows: `dotnet <mode> <name>` resolution

    // Console buffers: the widget shows the selected implant's log, or the
    // general log (connection/listener/payload events) when no implant is
    // selected. Each buffer is capped so a chatty implant can't grow it
    // without bound.
    //
    // Verbosity: the dropdown beside the log switches levels. Info (the
    // default) shows what the operator does — typed commands, their
    // results, server confirmations, errors — each timestamped; Debug adds
    // the implant telemetry (check-ins, task lifecycle pings). Filtering
    // happens at render time, so lowering the level later still shows the
    // older debug lines.
    enum LogLevel : int { kLogDebug = 0, kLogInfo = 1 };
    struct LogEntry {
        int level;
        QString text; // timestamped line, ready to display
    };
    static constexpr int kConsoleBufferLines = 2000;
    int m_logLevel = kLogInfo;
    QComboBox *m_logLevelBox = nullptr;
    QList<LogEntry> m_generalLog;
    QHash<QString, QList<LogEntry>> m_agentLogs;
};