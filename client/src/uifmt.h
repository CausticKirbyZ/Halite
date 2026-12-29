#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QJsonValue>
#include <QString>

/*
 * Shared user-facing formatters (plan: client-ui-audit-cleanup.md §2.2).
 * Pure text in / text out — no widgets, no wire records — so the wording
 * codified here can be checked on its own. The presentation channels
 * these strings feed (status bar, console, event log, dialogs) and the
 * terminology policy live in uicommon.h; read that block first.
 *
 * Every helper names the call site it serves; the viewers' file-local
 * copies were migrated onto these helpers in Phase 3.
 */

// The implant handle for labels and empty states: the display name when
// it has one, otherwise the id — an unnamed implant still needs a
// recognizable handle, never the "no agent selected" label.
// Call sites: the toolbar labels and empty states of the four
// agent-scoped viewers (Screenshots/Downloads/Files/Processes).
QString agentDisplayText(const QString &agentId, const QString &displayName);

// The standard no-selection label, shown only when there is no agent id.
// Call sites: the toolbar agent labels of the four agent-scoped viewers
// (Screenshots/Downloads/Files/Processes) and their empty states.
QString noAgentSelectedText();

// Empty-state text for an agent-scoped viewer: the no-selection label
// when no implant is selected, otherwise
// "no <dataNoun> for <agent> yet — <nextAction>". *dataNoun* is plural
// and lowercase ("screenshots", "downloads"); *nextAction* is the
// gesture that would produce data ("run the screenshot task on it").
// Call sites: the empty branches of all four viewers' rebuild paths;
// ProcessTree's centered hint hides the tree while it shows.
QString agentEmptyStateText(const QString &agentId, const QString &displayName,
                            const QString &dataNoun, const QString &nextAction);

// RFC3339 ("2026-12-11T16:29:33Z") -> "2026-12-11 16:29" in the
// operator's LOCAL time for captions and table rows (the server writes
// UTC; a naive left-truncation showed the UTC wall clock and silently
// truncated anything that was not a date). Text that does not parse as
// an ISO date is shown as-is — never chopped mid-word. The full record
// stays available in the row's tooltip.
// Call sites: ScreenshotsViewer gallery captions and DownloadsViewer's
// Captured column.
QString shortTimestamp(const QString &rfc3339);

// Integer-preserving record-ID read. QJsonValue stores every JSON
// number as a double, so an id beyond 2^53 loses precision at PARSE
// time no matter how it is read; going through toVariant().toLongLong()
// (rather than toDouble() + QString::number(double, 'f', 0)) at least
// keeps the qint64 identity exact for every id that survives the parse
// and avoids a second rounding on the display/API-path side.
// Call sites: every table populate, command resolution and API path
// that carries a server record id (tasks, payloads, BOFs, .NET files,
// downloads, screenshots, loops).
qint64 jsonId(const QJsonValue &value, qint64 defaultValue = 0);

// HTML-escapes a server-provided string for interpolation into the
// rich-text surfaces (tooltips, selectable QLabels). Names are not
// restricted to HTML-safe characters, so an unescaped "<b>" in an agent
// or listener name would render as formatting.
// Call sites: GraphView's node tooltips.
QString htmlEscape(const QString &text);

// Human-readable size ("12.3 KiB"); the exact byte count rides the
// row's tooltip (see exactBytesText).
// Call sites: the DownloadsViewer and FilesBrowser file-list Size
// columns and MainWindow::showPayloadDetails.
QString humanSize(qint64 bytes);

// The exact byte count for tooltips ("1258291 bytes") — the precise
// twin of humanSize, per the policy of keeping exact values available.
// Call sites: the DownloadsViewer Size-column and File-column
// tooltips, the FilesBrowser Size-column tooltip, and the
// showPayloadDetails Size field's "(... bytes)" parenthetical.
QString exactBytesText(qint64 bytes);

// A listener/payload callback endpoint as "host:port", with a literal
// IPv6 address bracketed ("[::1]:4444") so the text is a valid authority
// when pasted into a URL.
// Call sites: the callback label in PayloadGeneratorDialog::
// onListenerChanged, the Callback field in MainWindow::showPayloadDetails,
// and the host:port portion of the payload-hosting URLs (copyHostingUrl,
// updateHostingStatusLabel, the hosting event-log lines).
QString listenerEndpointText(const QString &host, int port);

// The canonical live-socket state of a listener record: "off" when the
// listener is disabled, "up" when enabled and listening, "bind error"
// when enabled but the socket failed to bind (*bindError* non-empty),
// "down" otherwise. Prose around the state (e.g. the payload generator's
// endpoint label) reuses these words — see the policy in uicommon.h.
// Call sites: the Socket column in MainWindow::populateListenersTable;
// PayloadGeneratorDialog::onListenerChanged renders the same
// enabled/listening/bind_error state machine in prose.
QString listenerSocketStatus(bool enabled, bool listening,
                             const QString &bindError);
