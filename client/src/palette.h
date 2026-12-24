#pragma once

#include <QColor>

/*
 * =====================================================================
 * Shared "neon grid" palette (plan: client-ui-audit-cleanup.md §2.4).
 *
 * The single source for every semantic colour the client paints.
 * theme.cpp interpolates these constants into the app-wide QSS, and
 * the custom-painted surfaces read them directly: GraphView's nodes,
 * edges and canvas (graphview.cpp), and the event log's failure rows
 * (mainwindow.cpp). One definition drives both surfaces — changing a
 * constant here updates the styled widgets AND the painted graph.
 *
 * Roles are named for what they MEAN, not where they are used: a role
 * with several uses is one constant (kField serves text inputs, tables
 * and the graph's listener nodes), so the surfaces cannot drift apart.
 * Roles the graph alone needs (canvas grid, integrity gold, the two
 * edge colours) live here too, so no painted colour depends on a
 * locally copied palette.
 *
 * Reconciliation note (pre-§2.4 audit): graphview.cpp carried a copied
 * 14-colour palette "mirroring theme.cpp". Every shared role already
 * matched the QSS value exactly — its kBg was kConsole, kPanel was
 * kControl, kListenerPanel was kField, kBorder was kControlBorder, and
 * the text/accent colours were byte-identical — so no value moved,
 * only the definition. The four graph-only roles keep their values;
 * note kGraphGrid is deliberately fainter than the table gridline tone
 * (kSeparator): a canvas grid behind floating nodes reads differently
 * from lines between data rows.
 * =====================================================================
 */
namespace palette {

// ----- surfaces (the dark -> light ladder every panel sits on) -----
// The terminal surface: console text area, command-bar input and the
// graph canvas (GraphView paints it itself; the QSS frames the widget).
// Also the dark rim separating the graph's gold shield from its border.
inline const QColor kConsole(0x0a, 0x0a, 0x16);        // #0a0a16
// Window base: root widget, main window, status bar, scrollbar troughs,
// disabled input fields.
inline const QColor kBackground(0x0d, 0x0d, 0x1a);    // #0d0d1a
// Sunken field: line/plain-text edits, table & tree bodies, checkbox
// indicators, disabled buttons — and the graph's listener nodes.
inline const QColor kField(0x10, 0x10, 0x21);         // #101021
// Raised panel: dialogs, menus, the console/command-bar frames, the tab
// strip and the combo popup.
inline const QColor kPanel(0x12, 0x12, 0x1f);         // #12121f
// Alternating table row shade.
inline const QColor kAltRow(0x14, 0x14, 0x2a);        // #14142a
// Control fill: buttons, combos, spinboxes, table headers, tooltips,
// the title bar — and the graph's agent nodes.
inline const QColor kControl(0x16, 0x16, 0x2b);       // #16162b
// Row hover wash in tables and trees.
inline const QColor kItemHover(0x1b, 0x1b, 0x33);     // #1b1b33
// Hover fill for controls (button hover, spinbox buttons).
inline const QColor kControlHover(0x1c, 0x1c, 0x36);  // #1c1c36

// ----- lines -----
// The graph canvas grid — graph-only. Deliberately fainter than
// kSeparator (table gridlines); see the reconciliation note above.
inline const QColor kGraphGrid(0x15, 0x15, 0x2c);     // #15152c
// Hairline separators: table/tree gridlines, menu separators, the menu
// bar's bottom edge, splitter handles, the status bar's top edge.
inline const QColor kSeparator(0x23, 0x23, 0x3f);     // #23233f
// Panel borders (console pane, tables, inputs, tabs, graph frame) and
// hover fills (tab-close button, title-bar buttons).
inline const QColor kBorder(0x2c, 0x2c, 0x50);        // #2c2c50
// Control borders: buttons, checkbox indicators, the themed-window
// frame — and the graph's disabled-listener outline.
inline const QColor kControlBorder(0x3a, 0x3a, 0x63); // #3a3a63

// ----- text -----
inline const QColor kText(0xe6, 0xe8, 0xf5);          // #e6e8f5 body text
inline const QColor kWhite(0xff, 0xff, 0xff);         // #ffffff hovered/pressed labels
inline const QColor kDimText(0x8b, 0x90, 0xb3);       // #8b90b3 secondary text, hints, status bar
inline const QColor kDisabledText(0x66, 0x6b, 0x8d);  // #666b8d disabled widgets
inline const QColor kConsoleText(0x9f, 0xea, 0xf9);   // #9feaf9 pale-cyan terminal text
inline const QColor kSelectionText(0x08, 0x12, 0x1f); // #08121f dark navy on cyan selection
inline const QColor kTitleBarGlyph(0xc9, 0xcd, 0xf0); // #c9cdf0 title-bar button glyphs

// ----- accents -----
inline const QColor kCyan(0x00, 0xe5, 0xff);          // #00e5ff selection/focus/active
inline const QColor kLightCyan(0x7d, 0xf9, 0xff);     // #7df9ff listener accent, headings, arrows
inline const QColor kGreen(0x00, 0xe6, 0x76);         // #00e676 connected indicator
inline const QColor kPink(0xff, 0x2e, 0x88);          // #ff2e88 selection accent, checked state, node halos
inline const QColor kPinkSoft(0xff, 0x71, 0xce);      // #ff71ce light-pink text (prompt, checked, hover)
inline const QColor kPinkDeep(0xe0, 0x24, 0x5e);      // #e0245e pressed fill (buttons, window close)
inline const QColor kRed(0xe0, 0x55, 0x55);           // #e05555 error / killed sessions
inline const QColor kGold(0xff, 0xc2, 0x4d);          // #ffc24d integrity badge — graph-only

// ----- graph edges (graph-only) -----
inline const QColor kEgressEdge(0x4a, 0x4a, 0x80);    // #4a4a80 agent -> listener (C2 egress)
inline const QColor kPivotEdge(0xb0, 0x50, 0x8e);     // #b0508e parent -> child (pivot chain)

// ----- disabled control tones -----
inline const QColor kDisabledBorder(0x26, 0x26, 0x4a);       // #26264a
inline const QColor kDisabledButtonText(0x56, 0x5b, 0x7a);  // #565b7a

} // namespace palette
