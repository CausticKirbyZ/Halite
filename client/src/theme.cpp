#include "theme.h"

/*
 * Halite operator client — "neon grid" theme.
 *
 * Dark blue-black base with hot pink and cyan accents. Readability rules
 * applied here:
 *   - body/label text is #e6e8f5 on #0d0d1a/#12121f panels (~15:1 contrast)
 *   - neon colors are accents (borders, underlines, selection), never
 *     long-form text; the one exception is the console, which uses a pale
 *     cyan (~14:1) for a terminal feel
 *   - row selection is cyan with dark navy text (~13:1) so dense tables
 *     stay legible when highlighted
 */
QString cyberThemeQss()
{
    return QString::fromUtf8(R"QSS(
/* ---------- base ---------- */
QWidget {
    background-color: #0d0d1a;
    color: #e6e8f5;
    selection-background-color: #00e5ff;
    selection-color: #08121f;
}

QMainWindow {
    background-color: #0d0d1a;
}

/* Dialogs are raised panels, same as QMessageBox below. */
QDialog {
    background-color: #12121f;
}

/* ---------- structural panels ----------
 * Every region of the window chrome — the console, the command bar —
 * gets the same 1px border + rounded corners the tables and inputs use,
 * so the layout reads as one theme instead of flat colour patches. (The
 * tab pages are framed by the QTabWidget::pane border.) */
QWidget#consolePane, QWidget#commandBar {
    background-color: #12121f;
    border: 1px solid #2c2c50;
    border-radius: 4px;
}

QWidget:disabled {
    color: #666b8d;
}

/* ---------- labels ---------- */
QLabel {
    background: transparent;
}

/* Status-bar connection indicator: the "user - server:port" string on
 * the status bar's left-anchored line beside the collection counts, but
 * permanent so a transient message can't hide it. Green
 * while the event hub is connected, red once it drops — the colour rides
 * the dynamic "connected" property (mainwindow.cpp re-polishes the label
 * on every change). Grey = never connected yet. */
QLabel#connStatus {
    color: #666b8d;
    background: transparent;
    padding: 0;
}

QLabel#connStatus[connected="true"] {
    color: #00e676;
}

QLabel#connStatus[connected="false"] {
    color: #e05555;
}

/* Status-bar collection counts, kept on one line so the separators stay
 * aligned as each cached collection refreshes. */
QLabel#statusCounts {
    color: #e6e8f5;
    background: transparent;
    padding: 0;
}

/* Status-bar payload-hosting indicator, right next to the connection
 * label: "| PldSrv: On" while the second HTTP surface serves (hidden
 * when it's off — mainwindow.cpp). Cyan, the palette's primary accent:
 * one step off the connection label's green so the two read as siblings
 * without shouting. */
QLabel#hostingServer {
    color: #00e5ff;
    background: transparent;
    padding: 0;
}

/* Login failure text — the one red in the palette. */
QLabel#loginError {
    color: #e05555;
    background: transparent;
}

/* ---------- text inputs ---------- */
QLineEdit, QPlainTextEdit {
    background-color: #101021;
    border: 1px solid #2c2c50;
    border-radius: 4px;
    padding: 4px 6px;
    color: #e6e8f5;
}

QLineEdit:focus, QPlainTextEdit:focus {
    border-color: #00e5ff;
}

QLineEdit:disabled, QPlainTextEdit:disabled {
    background-color: #0d0d1a;
    color: #666b8d;
}

/* The console lives inside the consolePane panel, which provides the
 * border; the darker background alone sets it apart as a terminal. */
QPlainTextEdit#console {
    background-color: #0a0a16;
    border: none;
    font-family: "DejaVu Sans Mono", "Courier New", monospace;
    color: #9feaf9;
}

/* ---------- command bar (beacon-style prompt + input) ---------- */
QLabel#commandPrompt {
    color: #ff71ce;
    font-family: "DejaVu Sans Mono", "Courier New", monospace;
    font-weight: bold;
    background: transparent;
}

QLineEdit#commandEdit {
    font-family: "DejaVu Sans Mono", "Courier New", monospace;
    background-color: #0a0a16;
    color: #9feaf9;
}

/* ---------- buttons ---------- */
QPushButton {
    background-color: #16162b;
    border: 1px solid #3a3a63;
    border-radius: 4px;
    padding: 5px 14px;
    color: #e6e8f5;
}

QPushButton:hover {
    background-color: #1c1c36;
    border-color: #00e5ff;
    color: #ffffff;
}

QPushButton:pressed {
    background-color: #e0245e;
    border-color: #ff2e88;
    color: #ffffff;
}

QPushButton:checked {
    border-color: #ff2e88;
    color: #ff71ce;
}

QPushButton:disabled {
    background-color: #101021;
    border-color: #26264a;
    color: #565b7a;
}

/* ---------- tabs ---------- */
QTabWidget::pane {
    border: 1px solid #2c2c50;
    border-radius: 4px;
}

QTabBar::tab {
    background-color: #12121f;
    color: #8b90b3;
    border: 1px solid #2c2c50;
    border-bottom: none;
    border-top-left-radius: 4px;
    border-top-right-radius: 4px;
    padding: 6px 18px;
    margin-right: 3px;
}

QTabBar::tab:selected {
    background-color: #16162b;
    color: #ffffff;
    border-bottom: 2px solid #ff2e88;
}

QTabBar::tab:hover:!selected {
    color: #7df9ff;
}

/* The × on a closable tab — a themed QToolButton (the stock close button
 * paints a fixed grey glyph QSS can't recolour): the tab label's own
 * resting colour at rest, the app's pink close-hover under the cursor,
 * and the title bar's pressed red on click. */
QToolButton#tabCloseButton {
    background: transparent;
    border: none;
    border-radius: 3px;
    color: #8b90b3;
    font-size: 13px;
    font-weight: bold;
    padding: 0;
}

QToolButton#tabCloseButton:hover {
    background-color: #2c2c50;
    color: #ff71ce;
}

QToolButton#tabCloseButton:pressed {
    background-color: #e0245e;
    color: #ffffff;
}

/* ---------- menu bar ---------- */
QMenuBar {
    background-color: #12121f;
    border-bottom: 1px solid #23233f;
    color: #e6e8f5;
}

QMenuBar::item {
    background: transparent;
    padding: 4px 10px;
}

QMenuBar::item:selected {
    background-color: #2c2c50;
    color: #7df9ff;
}

QMenuBar::item:pressed {
    background-color: #23233f;
    color: #ff71ce;
}

QMenu {
    background-color: #12121f;
    border: 1px solid #2c2c50;
    color: #e6e8f5;
}

QMenu::item {
    padding: 4px 24px 4px 24px;
}

QMenu::item:selected {
    background-color: #00e5ff;
    color: #08121f;
}

QMenu::item:disabled {
    color: #666b8d;
}

QMenu::separator {
    height: 1px;
    background: #23233f;
    margin: 4px 8px;
}

/* ---------- tables ---------- */
QTableView, QTableWidget {
    background-color: #101021;
    alternate-background-color: #14142a;
    gridline-color: #23233f;
    border: 1px solid #2c2c50;
    border-radius: 4px;
    color: #e6e8f5;
    outline: none;
}

QTableView::item:hover, QTableWidget::item:hover {
    background-color: #1b1b33;
}

QTableView::item:selected, QTableWidget::item:selected {
    background-color: #00e5ff;
    color: #08121f;
}

QHeaderView {
    background-color: #16162b;
    border: none;
}

QHeaderView::section {
    background-color: #16162b;
    color: #7df9ff;
    padding: 5px 8px;
    border: none;
    border-right: 1px solid #23233f;
    border-bottom: 1px solid #2c2c50;
    font-weight: bold;
}

QTableCornerButton::section {
    background-color: #16162b;
    border: none;
}

/* Tree views (file browser, process tree) match the tables. */
QTreeView {
    background-color: #101021;
    alternate-background-color: #14142a;
    gridline-color: #23233f;
    border: 1px solid #2c2c50;
    border-radius: 4px;
    color: #e6e8f5;
    outline: none;
}

QTreeView::item:hover {
    background-color: #1b1b33;
}

QTreeView::item:selected {
    background-color: #00e5ff;
    color: #08121f;
}

/* Bottom pane: the consolePane panel rule already frames it, so the tab
   widget itself draws no pane border — one border, not two. */
QTabWidget#bottomTabs::pane {
    border: none;
    background: transparent;
}

/* ---------- session graph ---------- */
/* The GraphView paints its own dark canvas + faint grid (see graphview.cpp);
   the QSS frames the widget like the other panels and dims the hint strip
   beside its buttons. */
QGraphicsView#graphView {
    background-color: #0a0a16;
    border: 1px solid #2c2c50;
    border-radius: 4px;
}

QLabel#graphHint {
    color: #8b90b3;
    background: transparent;
}

/* ---------- combos & spinboxes ---------- */
QComboBox {
    background-color: #16162b;
    border: 1px solid #2c2c50;
    border-radius: 4px;
    padding: 4px 8px;
    color: #e6e8f5;
}

QComboBox:focus, QComboBox:on {
    border-color: #00e5ff;
}

QComboBox::drop-down {
    border: none;
    width: 22px;
}

QComboBox::down-arrow {
    image: none;
    width: 0;
    height: 0;
    border-left: 4px solid transparent;
    border-right: 4px solid transparent;
    border-top: 5px solid #7df9ff;
    margin-right: 8px;
}

QComboBox QAbstractItemView {
    background-color: #12121f;
    border: 1px solid #2c2c50;
    color: #e6e8f5;
    selection-background-color: #00e5ff;
    selection-color: #08121f;
    outline: none;
}

QSpinBox, QDoubleSpinBox {
    background-color: #16162b;
    border: 1px solid #2c2c50;
    border-radius: 4px;
    padding: 3px 4px;
    color: #e6e8f5;
}

QSpinBox:focus, QDoubleSpinBox:focus {
    border-color: #00e5ff;
}

QSpinBox::up-button, QSpinBox::down-button,
QDoubleSpinBox::up-button, QDoubleSpinBox::down-button {
    background-color: #1c1c36;
    border: 1px solid #2c2c50;
    width: 16px;
}

QSpinBox::up-button:hover, QSpinBox::down-button:hover,
QDoubleSpinBox::up-button:hover, QDoubleSpinBox::down-button:hover {
    border-color: #ff2e88;
}

QSpinBox::up-arrow, QDoubleSpinBox::up-arrow {
    image: none;
    width: 0;
    height: 0;
    border-left: 4px solid transparent;
    border-right: 4px solid transparent;
    border-bottom: 5px solid #7df9ff;
}

QSpinBox::down-arrow, QDoubleSpinBox::down-arrow {
    image: none;
    width: 0;
    height: 0;
    border-left: 4px solid transparent;
    border-right: 4px solid transparent;
    border-top: 5px solid #7df9ff;
}

/* ---------- checkboxes ---------- */
QCheckBox {
    background: transparent;
    spacing: 6px;
}

QCheckBox::indicator {
    width: 14px;
    height: 14px;
    border: 1px solid #3a3a63;
    border-radius: 3px;
    background-color: #101021;
}

QCheckBox::indicator:hover {
    border-color: #00e5ff;
}

QCheckBox::indicator:checked {
    background-color: #ff2e88;
    border-color: #ff2e88;
}

/* ---------- scrollbars ---------- */
QScrollBar:vertical {
    background: #0d0d1a;
    width: 10px;
    margin: 0;
    border: none;
}

QScrollBar::handle:vertical {
    background: #2c2c50;
    border-radius: 5px;
    min-height: 24px;
}

QScrollBar::handle:vertical:hover {
    background: #ff2e88;
}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0;
}

QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {
    background: none;
}

QScrollBar:horizontal {
    background: #0d0d1a;
    height: 10px;
    margin: 0;
    border: none;
}

QScrollBar::handle:horizontal {
    background: #2c2c50;
    border-radius: 5px;
    min-width: 24px;
}

QScrollBar::handle:horizontal:hover {
    background: #ff2e88;
}

QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
    width: 0;
}

QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {
    background: none;
}

/* ---------- status bar, tooltips, dialogs ---------- */
QSplitter::handle {
    background-color: #23233f;
}

QSplitter::handle:hover {
    background-color: #ff2e88;
}

QStatusBar {
    background-color: #0d0d1a;
    border-top: 1px solid #23233f;
    color: #8b90b3;
}

QStatusBar QLabel {
    color: #8b90b3;
    background: transparent;
}

QToolTip {
    background-color: #16162b;
    color: #e6e8f5;
    border: 1px solid #00e5ff;
    padding: 4px 6px;
}

QMessageBox {
    background-color: #12121f;
}

QMessageBox QLabel {
    color: #e6e8f5;
}

/* ---------- window frames ---------- */
QWidget[themedWindow="true"] {
    border: 1px solid #3a3a63;
}

QFrame#titleBar {
    background-color: #16162b;
    border: none;
    border-bottom: 2px solid #ff2e88;
}

QFrame#titleBar QToolButton {
    background: transparent;
    color: #c9cdf0;
    font-size: 18px;
    border: none;
    border-radius: 3px;
}

QFrame#titleBar QToolButton:hover {
    background-color: #2c2c50;
    color: #7df9ff;
}

QFrame#titleBar QToolButton#windowClose:hover, QFrame#titleBar QToolButton:pressed {
    background-color: #e0245e;
    color: #ffffff;
}

QLabel#windowTitle {
    color: #7df9ff;
    font-weight: bold;
    background: transparent;
}

QPushButton#detachDockButton {
    padding: 2px 10px;
}
)QSS");
}