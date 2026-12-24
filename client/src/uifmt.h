#pragma once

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

// RFC3339 ("2026-12-11T16:29:33Z") -> "2026-12-11 16:29" for captions
// and table rows; anything shorter or oddly shaped is shown as-is. The
// full record stays available in the row's tooltip.
// Call sites: ScreenshotsViewer gallery captions and DownloadsViewer's
// Captured column.
QString shortTimestamp(const QString &rfc3339);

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

// A listener/payload callback endpoint as "host:port".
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
