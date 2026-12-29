#pragma once

#include <QString>
#include <QStringList>

#include <functional>

class QDialog;
class QDialogButtonBox;
class QLabel;
class QTableWidget;
class QWidget;

/*
 * =====================================================================
 * Halite client presentation policy (plan: client-ui-audit-cleanup.md
 * §2.1). The client has four distinct presentation channels; they stay
 * separate on purpose. A message belongs to the channel that fits its
 * lifetime and audience — the policy makes their use deliberate, it
 * does not merge them.
 *
 * 1. TRANSIENT STATUS-BAR MESSAGE — MainWindow::showStatusMessage, the
 *    left-anchored message label plus clear timer (deliberately not
 *    QStatusBar::showMessage, which would hide the permanent counts/
 *    connection/hosting labels). For "what just happened" glance
 *    feedback; nothing here may be the ONLY record of a persistent
 *    fact — mirror those into the console or event log. Timeout tiers
 *    (the named constants below replace the scattered 3000/4000/5000/
 *    6000 literals in MainWindow):
 *      - kStatusGuardMs  (3000): missing-prerequisite guards —
 *        "connect first", "select a payload first".
 *      - kStatusNoticeMs (4000): in-flight and transient notices —
 *        "uploading %1...", "hosting URL copied", "could not read %1".
 *      - kStatusErrorMs  (6000): errors and completion messages that
 *        must linger — API errors, "hosting bind error: %1",
 *        "saved %1" (both save sites ride this tier).
 *
 * 2. CONSOLE — the bottom Console tab: a general buffer while no
 *    implant is selected, the per-implant buffer otherwise
 *    (appendConsole/appendAgentLog, capped at kConsoleBufferLines,
 *    "HH:mm:ss" stamps). The persistent record of what happened:
 *    command echoes and results, server confirmations, lifecycle
 *    notes. Same lowercase-fragment voice as the status bar, but it
 *    stays. Log levels stay as they are — kLogInfo (default) is
 *    operator interactions, their results, server confirmations and
 *    errors; kLogDebug adds implant telemetry (check-ins, task
 *    lifecycle). Rerouting a message must not change its level or
 *    overall verbosity.
 *
 * 3. EVENT LOG — the right-side "Event log" tab: the SERVER's log
 *    (beacon check-ins, task lifecycle, listener/payload changes,
 *    operator logins, the client's own connection state), never
 *    implant console output. Categorized (beacons/tasks/listeners/
 *    payloads/auth/system) for the filter box; failure-ish entries set
 *    the bad flag and render in the theme's red accent so they stand
 *    out in a wall of check-ins.
 *
 * 4. DIALOGS:
 *    - Field-level problems get inline presentation (LoginDialog's
 *      error label, QSS-styled). Modal QMessageBox::warning is for
 *      fatal/server failures — never for routine field validation.
 *    - Destructive confirmations go through confirmDestructive:
 *      question box, Yes|No, No the default button. Title
 *      "Delete <thing>"; the message names the record and what
 *      deleting it costs, as a full sentence with closing punctuation.
 *    - Standard button boxes come from makeOkCancelBox: OK is the
 *      default action (renamed to the dialog's primary verb, e.g.
 *      "Generate" or "Login"), Cancel rejects. No hand-rolled OK/
 *      Cancel rows.
 *
 * Terminology (codified from actual usage):
 *    - "agent" is the registered record and every UI element that
 *      addresses it (Agents tab, "no agent selected", guards,
 *      confirmations). "implant" is prose for the binary/session on
 *      the target (comments, tooltips, docs/protocol.md). The former
 *      "select an implant first" guards read "agent" now.
 *    - "BOF"/"BOFs" (acronym) in prose and labels — the tab is "BOFs",
 *      docs/protocol.md says "BOFs". Lowercase "bof" belongs to
 *      command syntax (`bof <id>`) and wire fields (bof_id); the
 *      guards/confirmations use the acronym now.
 *    - ".NET" in prose for the executable format; "Dotnet" is the
 *      tab/library label (matching the tab); lowercase "dotnet" is
 *      command syntax (`dotnet inline|subproc ...`) and wire fields.
 *      The status counts read ".NET:" now.
 *    - Ellipsis: ASCII three dots "..." in user-facing text — the
 *      majority form (toolbar buttons, transient messages; command
 *      syntax was always ASCII). The last single-character "…" spots
 *      ("Save...", "Browse...", "Adjust sleep...") are normalized;
 *      the only remaining "…" is the Files tree's in-flight folder
 *      placeholder glyph, which is data, not punctuation.
 *    - Em dash "—" with surrounding spaces separates clauses
 *      ("hosting: on — 1.2.3.4:8080/payloads", empty-state hints).
 *    - Voice: status bar, console and event log are lowercase
 *      fragments without closing punctuation; dialog text is full
 *      sentences with closing punctuation.
 *
 * Standard messages (helpers in uifmt.h and this file):
 *    - No selection: "no agent selected" — only when there is no agent
 *      id (noAgentSelectedText).
 *    - Empty data: "no <data> for <agent> yet — <next action>"
 *      (agentEmptyStateText); the agent handle is the display name
 *      when present, else the id (agentDisplayText).
 *    - Guards: "connect first" / "select a <thing> first"
 *      (requireConnection/requireSelection). "Log in first" — the one
 *      pre-login guard — rides the guard tier too.
 *    - Saves: "saved <path>" in the status bar plus a console line;
 *      failures surface the checked-write error text from
 *      savefilehelper.h in a modal warning — a failed save never
 *      passes as success.
 * =====================================================================
 */

// Transient status-bar timeout tiers (policy item 1). MainWindow's
// showStatusMessage takes an explicit timeout in milliseconds; these
// named constants replace the scattered literals of the same values.
inline constexpr int kStatusGuardMs = 3000;  // prerequisite guards
inline constexpr int kStatusNoticeMs = 4000; // in-flight/transient notices
inline constexpr int kStatusErrorMs = 6000;  // errors/completions that linger

// How a caller surfaces a transient status-bar message: binds to
// MainWindow::showStatusMessage. The guards below call it with the
// standard wording and tier so the messages cannot drift per action.
using ShowStatusMessage = std::function<void(const QString &message, int timeoutMs)>;

// Connection guard: returns *configured*; when false it shows the
// standard "connect first" message (kStatusGuardMs) through *show* and
// the caller bails. The check itself stays with the API client (the
// caller's *configured*, typically ApiClient::isConfigured()) — only
// the wording and tier are shared.
// Call sites: the !m_api.isConfigured() branches in MainWindow::
// addListener, generatePayload, configureHosting, uploadBof and
// uploadDotnet.
bool requireConnection(const ShowStatusMessage &show, bool configured);

// Selection guard: returns *selected*; when false it shows
// "select <what> first" (kStatusGuardMs) and the caller bails. *what*
// is the noun phrase as it reads in the message, article included
// ("a payload", "an agent", "a dotnet file").
// Call sites: the selected-record isEmpty branches in MainWindow's
// edit/toggle/delete/run actions (listener, payload, bof, dotnet,
// agent).
bool requireSelection(const ShowStatusMessage &show, bool selected,
                      const QString &what);

// Destructive confirmation: QMessageBox::question with Yes|No and No
// the default button, so a stray Enter/Escape never deletes. Returns
// true only on Yes. The title/message wording stays with the caller —
// only the box shape is standard.
// Call sites: MainWindow::deleteAgent, deleteListener, deletePayload,
// deleteBof and deleteDotnet, which all repeat the same
// question/Yes|No/default-No block today.
bool confirmDestructive(QWidget *parent, const QString &title,
                        const QString &message);

// The one data-table factory for the client's read-only record tables
// (plan §3.5): a fresh zero-row table whose columns are *headers*, with
// the shared presentation setup — whole-row selection, no editing, the
// last column stretched to fill the viewport, vertical header hidden.
// *sortable* enables header-click sorting; only the agents table wants
// it (the other record tables refresh whole and stay insertion-ordered).
// Everything a table genuinely varies on beyond that — sort indicator,
// column widths, icons, header tooltips, context menus — stays at the
// call site, so the factory cannot hide per-table behavior.
// Call sites: the seven record tables in MainWindow::buildUi (agents,
// event log, jobs, listeners, payloads, BOFs, Dotnet).
QTableWidget *makeDataTable(const QStringList &headers, bool sortable = false);

// Installs *text* as a table's only row: one spanning, centered,
// non-selectable hint. The table keeps its frame, columns and
// selection setup. The caller clears prior rows first (setRowCount(0))
// so a previous hint cannot linger over new rows. The text comes from
// agentEmptyStateText in uifmt.h.
// Call site: the empty branch of DownloadsViewer::rebuild.
void showTableEmptyState(QTableWidget *table, const QString &text);

// Installs a fresh stretch/hint/stretch layout on *widget* with *text*
// centered — the caller tears down the previous layout first, as
// ScreenshotsViewer::rebuild does before its empty branch. *objectName*
// is the hint label's object name so the theme QSS can style it.
// Returns the label. The text comes from agentEmptyStateText in
// uifmt.h.
// Call site: the empty branch of ScreenshotsViewer::rebuild.
QLabel *showCenteredEmptyState(QWidget *widget, const QString &text,
                               const QString &objectName);

// The standard Ok/Cancel button box for a dialog: OK is the default
// action (renamed to *okText* when the dialog names its primary verb,
// e.g. "Generate" or "Login"), and the box's rejected() signal (the
// Cancel button) is wired to the dialog's reject(). The accepted()
// wiring stays with the caller — simple dialogs connect it straight to
// accept(), validating dialogs connect their own handler that accepts
// once the fields check out — so dialog-specific behavior is not
// hidden. The caller adds the returned box to the dialog's root layout
// under its form contents.
// Call sites: the ListenerDialog, HostingDialog, LoginDialog and
// PayloadGeneratorDialog constructors, and MainWindow's inline dialogs
// (quickActionSleep, quickActionInject, onFilesUpload) — which replaced
// their former hand-rolled OK/Cancel rows and ad-hoc box wiring.
QDialogButtonBox *makeOkCancelBox(QDialog *dialog, const QString &okText = QString());

// The inline field-validation label for a dialog: hidden until the
// caller shows a message, word-wrapped, error red from the shared
// palette (the same constant the theme interpolates into the
// QLabel#loginError rule, so one definition drives both). Policy
// item 4: field-level problems get inline presentation — a modal
// QMessageBox is for fatal/server failures, never routine validation.
// The caller keeps the label and shows it (setText + setVisible)
// from its validating OK handler. LoginDialog's own label predates
// the helper and keeps its "loginError" object name — the demo
// harness in main.cpp looks it up by name.
// Call sites: ListenerDialog, HostingDialog and PayloadGeneratorDialog,
// whose modal QMessageBox::warning field validation became inline
// errors through this label.
QLabel *makeDialogErrorLabel(QWidget *parent);

// Minimal static fallback for the editable bind-address dialogs
// (ListenerDialog/HostingDialog): the wildcard and loopback — the two
// choices most operators need — offered while the server-provided list
// (GET /api/v1/bind-addresses, cached in MainWindow) has not loaded or
// failed. The server's list is the dropdown's source of truth; this is
// only the floor under it. Callers should still allow custom
// text/hostname entry; this is a convenience list, not a whitelist.
QStringList fallbackBindAddresses();
