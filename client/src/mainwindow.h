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

    // Agents-table right-click quick actions (public so the headless hooks
    // in main.cpp can drive them without synthesising a mouse event).
    void quickActionProcesses();   // "View process tree"
    void quickActionFiles();       // "Browse files"
    void quickActionScreenshot();  // "Capture screenshot"
    void quickActionSleep();       // "Adjust sleep…"
    void quickActionKill();        // "Kill implant"

    // Processes-tab right-click → "Inject" submenu: one dialog per
    // technique. prefillPid > 0 seeds the Target PID field from the row
    // the operator right-clicked (0 = no prefill).
    void quickActionInject(const QString &method, qint64 prefillPid = 0);
    // Processes-tab right-click → "Steal Token": duplicate the row's
    // process token into the implant's vault (token steal <pid>).
    void quickActionStealToken(qint64 pid);
    // Processes-tab right-click → "Kill": terminate the row's process.
    void quickActionKillProcess(qint64 pid);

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
    void onFilesUpload(const QString &remoteDir); // Files tab "Upload…" action
    void onTaskRowChanged(int row, int column);
    void refreshListeners();
    void onListenersReceived(const QJsonArray &listeners);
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
    // Downloads tab's Save… gesture: the viewer picked the row; ask for a
    // local path and stream the stored bytes into it.
    void saveDownload(qint64 downloadId, const QString &suggestedName);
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

private:
    // One buffered Event log row (see the event-log members further
    // down). Declared up here because the event-log method signatures
    // below reference it.
    struct EventEntry {
        QString time;     // display timestamp (local, HH:mm:ss)
        QString category; // beacons/tasks/listeners/payloads/auth/system
        QString label;    // human-readable event name
        QString agentId;  // owning implant, empty when none
        QString details;  // the specifics
        bool bad = false; // failure-ish: rendered in the theme's red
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
    void handleTabMouse(QMouseEvent *mouse);
    QWidget *spawnDetachedWindow(QWidget *pane, const QString &title,
                                 std::function<void()> reattach);
    void populateAgentsTable(const QJsonArray &agents);
    // Picks an agent's row in the agents table by id — the one selection
    // path every surface funnels through (command bar, console, bottom
    // panels, graph highlight all follow the table's current row).
    void selectAgentRow(const QString &agentId);
    // Per-second ticker: refreshes the agents table's "Last seen" column,
    // which counts seconds since each implant's last check-in.
    void updateAgentsSeenAges();
    void populateTasksTable(const QJsonArray &tasks);
    void populateListenersTable(const QJsonArray &listeners);
    void populatePayloadsTable(const QJsonArray &payloads);
    void showTaskResult(const QJsonObject &task, const QJsonValue &result,
                        bool fromConsole);
    // Event log tab: server-side events (beacon check-ins/connections,
    // task lifecycle, listener/payload changes, operator logins, the
    // client's own connection state) — the server's log, kept apart from
    // the per-implant console buffers.
    void recordServerEvent(const QJsonObject &event);
    void appendEventLog(const QString &time, const QString &category,
                        const QString &label, const QString &agentId,
                        const QString &details, bool bad = false);
    void setEventRow(int row, const EventEntry &entry);
    void renderEventLog();
    void clearEventLog();
    void updateCommandPrompt();
    // Parses and dispatches one command line (the typed-bar path; the
    // quick actions ride it too so history/echo/rendering stay identical).
    void runCommandLine(const QString &line);
    // Maps one command line onto a task (type + args) — shared by
    // runCommandLine and the `timeloop` wrapper (its inner command rides
    // the same parser, so every task type works as a loop body). Usage
    // errors are said into *agentId*'s log and *type* stays empty (the
    // sentinel callers check); every branch that produces a task fills it.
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
    static QStringList tokenizeArgs(const QString &text);
    bool eventFilter(QObject *watched, QEvent *event) override;
    void resizeEvent(QResizeEvent *event) override;
    QString selectedAgentId() const;
    QString selectedTaskId() const;
    QString selectedListenerId() const;
    QJsonObject selectedListener() const;
    QJsonObject selectedPayload() const;
    // Modal dialog with the payload's complete build record (everything
    // the table's columns elide: sleep technique/mask, transport, debug,
    // kill date, build log, ...).
    void showPayloadDetails(const QJsonObject &payload);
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
    static void populateArtifactTable(QTableWidget *table,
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
    // Drops every cached per-agent scrap for an implant that is gone
    // (console buffer, working directory, pending dispatch matches, and
    // the Files/Processes/Screenshots/Downloads tabs' per-agent state).
    void forgetAgent(const QString &agentId);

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
    QString m_host; // login URL's host, empty until the first login
    int m_port = 0;
    QString m_apiToken; // key the login handed out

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

    // Commands typed into the bar, in flight: matched back to the server's
    // task events by (agent, type, args) so their output renders in the
    // console without the task-table chrome.
    struct ConsoleDispatch {
        QString agentId;
        QString type;
        QJsonObject args;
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