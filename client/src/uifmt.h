#pragma once

#include <QString>

/*
 * Shared user-facing formatters (plan: client-ui-audit-cleanup.md §2.2).
 * Pure text in / text out — no widgets, no wire records — so the wording
 * codified here can be checked on its own. The presentation channels
 * these strings feed (status bar, console, event log, dialogs) and the
 * terminology policy live in uicommon.h; read that block first.
 *
 * Every helper names the call site it is meant for. Migration of the
 * existing copies happens in Phase 3; until then the file-local copies
 * in the viewers stay in place.
 */

// The implant handle for labels and empty states: the display name when
// it has one, otherwise the id — an unnamed implant still needs a
// recognizable handle, never the "no agent selected" label.
// Call sites: the identical agentNameOrId() copies in ScreenshotsViewer
// and DownloadsViewer, and the inline name/id ternaries in
// FilesBrowser::openAgent/setAgentName and ProcessTree::setAgent.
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
// Call sites: the empty branches of ScreenshotsViewer::rebuild and
// DownloadsViewer::rebuild. ProcessTree's missing empty state gets one
// from these in Phase 3 (plan §3.3).
QString agentEmptyStateText(const QString &agentId, const QString &displayName,
                            const QString &dataNoun, const QString &nextAction);

// RFC3339 ("2026-12-11T16:29:33Z") -> "2026-12-11 16:29" for captions
// and table rows; anything shorter or oddly shaped is shown as-is. The
// full record stays available in the row's tooltip.
// Call sites: the shortTimestamp() copies in ScreenshotsViewer (gallery
// captions) and DownloadsViewer (Captured column).
QString shortTimestamp(const QString &rfc3339);

// Human-readable size ("12.3 KiB"); the exact byte count rides the
// row's tooltip (see exactBytesText).
// Call sites: the humanSize() copy in DownloadsViewer (Size column) and
// the byte-identical lambda in MainWindow::showPayloadDetails.
QString humanSize(qint64 bytes);

// The exact byte count for tooltips ("1258291 bytes") — the precise
// twin of humanSize, per the policy of keeping exact values available.
// Call sites: the DownloadsViewer Size-column tooltip ("%1 bytes") and
// the showPayloadDetails Size field's "(... bytes)" parenthetical.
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
