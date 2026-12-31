#include "palette.h"
#include "theme.h"

/*
 * Halite operator client — "neon grid" theme.
 *
 * The stylesheet is generated from the shared palette (palette.h): every
 * colour in the QSS is an @role@ token resolved to one palette constant —
 * the same constants GraphView custom-paints with, so one definition
 * drives both surfaces. Dark blue-black base with hot pink and cyan
 * accents. Readability rules applied here:
 *   - body/label text is kText on the kBackground/kPanel surfaces
 *     (~15:1 contrast)
 *   - neon colours are accents (borders, underlines, selection), never
 *     long-form text; the one exception is the console, which uses the
 *     pale-cyan kConsoleText (~14:1) for a terminal feel
 *   - row selection is kCyan with the dark-navy kSelectionText (~13:1)
 *     so dense tables stay legible when highlighted
 */
namespace {

// The QSS template spells every colour as an @role@ token; this table
// resolves the tokens to the shared palette. The order mirrors the
// palette's grouping. A token missing from the table would render as a
// literal "@role@" in the UI — the Q_ASSERT in cyberThemeQss catches
// that. Table-only roles (kGraphGrid, kGold, the edge colours) are
// graph-painted and have no token here.
struct RoleToken {
    const char *token;
    const QColor *color;
};

constexpr RoleToken kRoleTokens[] = {
    {"@background@", &palette::kBackground},
    {"@panel@", &palette::kPanel},
    {"@field@", &palette::kField},
    {"@console@", &palette::kConsole},
    {"@control@", &palette::kControl},
    {"@controlHover@", &palette::kControlHover},
    {"@altRow@", &palette::kAltRow},
    {"@itemHover@", &palette::kItemHover},
    {"@separator@", &palette::kSeparator},
    {"@border@", &palette::kBorder},
    {"@controlBorder@", &palette::kControlBorder},
    {"@text@", &palette::kText},
    {"@white@", &palette::kWhite},
    {"@dimText@", &palette::kDimText},
    {"@disabledText@", &palette::kDisabledText},
    {"@disabledButtonText@", &palette::kDisabledButtonText},
    {"@disabledBorder@", &palette::kDisabledBorder},
    {"@consoleText@", &palette::kConsoleText},
    {"@selectionText@", &palette::kSelectionText},
    {"@titleBarGlyph@", &palette::kTitleBarGlyph},
    {"@cyan@", &palette::kCyan},
    {"@lightCyan@", &palette::kLightCyan},
    {"@green@", &palette::kGreen},
    {"@pink@", &palette::kPink},
    {"@pinkSoft@", &palette::kPinkSoft},
    {"@pinkDeep@", &palette::kPinkDeep},
    {"@red@", &palette::kRed},
};

} // namespace

QString cyberThemeQss()
{
    QString qss = QString::fromUtf8(R"QSS(
/* ---------- base ---------- */
QWidget {
    background-color: @background@;
    color: @text@;
    selection-background-color: @cyan@;
    selection-color: @selectionText@;
}

QMainWindow {
    background-color: @background@;
}

/* Dialogs are raised panels, same as QMessageBox below. */
QDialog {
    background-color: @panel@;
}

/* ---------- structural panels ----------
 * The command bar gets the same 1px border + rounded corners the tables
 * and inputs use, so the layout reads as one theme instead of flat colour
 * patches. Docked panes are framed by their own dock/tab chrome below. */
QWidget#commandBar {
    background-color: @panel@;
    border: 1px solid @border@;
    border-radius: 4px;
}

/* ---------- Qt Advanced Docking System ----------
 * The dock manager appends its own default stylesheet after the application
 * stylesheet, so these rules are repeated here and appended to the manager's
 * sheet. Later rules win, which keeps ADS's built-in icons while giving the
 * docks, tabs and splitters the Halite palette. */
ads--CDockContainerWidget,
ads--CDockAreaWidget {
    background-color: @background@;
}

ads--CDockSplitter::handle {
    background-color: @separator@;
}

ads--CDockAreaTitleBar {
    background-color: @panel@;
    border-bottom: 1px solid @separator@;
}

ads--CDockWidget {
    background-color: @panel@;
    color: @text@;
    border: none;
}

/* Inactive tabs sit slightly above the panel; the active tab keeps the
   panel colour and gets the pink accent outline so the current pane is
   obvious even in a crowded tab strip. */
ads--CDockWidgetTab {
    background-color: @control@;
    border: 1px solid @separator@;
    border-radius: 3px 3px 0 0;
    padding: 2px 4px;
}

ads--CDockWidgetTab[activeTab="true"] {
    background-color: @panel@;
    border: 1px solid @pink@;
}

ads--CDockWidgetTab QLabel {
    background: transparent;
    color: @lightCyan@;
}

ads--CDockWidgetTab[activeTab="true"] QLabel {
    color: @lightCyan@;
}

ads--CFloatingWidgetTitleBar {
    background-color: @panel@;
}

QWidget:disabled {
    color: @disabledText@;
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
    color: @disabledText@;
    background: transparent;
    padding: 0;
}

QLabel#connStatus[connected="true"] {
    color: @green@;
}

QLabel#connStatus[connected="false"] {
    color: @red@;
}

/* Status-bar collection counts, kept on one line so the separators stay
 * aligned as each cached collection refreshes. */
QLabel#statusCounts {
    color: @text@;
    background: transparent;
    padding: 0;
}

/* Status-bar payload-hosting indicator, right next to the connection
 * label: "| PldSrv: On" while the second HTTP surface serves (hidden
 * when it's off — mainwindow.cpp). Cyan, the palette's primary accent:
 * one step off the connection label's green so the two read as siblings
 * without shouting. */
QLabel#hostingServer {
    color: @cyan@;
    background: transparent;
    padding: 0;
}

/* Login failure text — the one red in the palette. */
QLabel#loginError {
    color: @red@;
    background: transparent;
}

/* ---------- text inputs ---------- */
QLineEdit, QPlainTextEdit {
    background-color: @field@;
    border: 1px solid @border@;
    border-radius: 4px;
    padding: 4px 6px;
    color: @text@;
}

QLineEdit:focus, QPlainTextEdit:focus {
    border-color: @cyan@;
}

QLineEdit:disabled, QPlainTextEdit:disabled {
    background-color: @background@;
    color: @disabledText@;
}

/* The docs dialog's markdown pane (docsviewer.cpp): the sunken-field
 * treatment like the other read-only panes. The rendered markdown's
 * own accents (heading colors, monospace code) live in the document,
 * not the QSS — see themeHeadings() in docsviewer.cpp. */
QTextBrowser#docsContent {
    background-color: @field@;
    border: 1px solid @border@;
    border-radius: 4px;
    padding: 6px 8px;
    color: @text@;
}

/* The console lives inside its dock window; the darker background alone
 * sets it apart as a terminal. */
QPlainTextEdit#console {
    background-color: @console@;
    border: none;
    font-family: "DejaVu Sans Mono", "Courier New", monospace;
    color: @consoleText@;
}

/* ---------- command bar (beacon-style prompt + input) ---------- */
QLabel#commandPrompt {
    color: @pinkSoft@;
    font-family: "DejaVu Sans Mono", "Courier New", monospace;
    font-weight: bold;
    background: transparent;
}

QLineEdit#commandEdit {
    font-family: "DejaVu Sans Mono", "Courier New", monospace;
    background-color: @console@;
    color: @consoleText@;
}

/* ---------- buttons ---------- */
QPushButton {
    background-color: @control@;
    border: 1px solid @controlBorder@;
    border-radius: 4px;
    padding: 5px 14px;
    color: @text@;
}

QPushButton:hover {
    background-color: @controlHover@;
    border-color: @cyan@;
    color: @white@;
}

QPushButton:pressed {
    background-color: @pinkDeep@;
    border-color: @pink@;
    color: @white@;
}

QPushButton:checked {
    border-color: @pink@;
    color: @pinkSoft@;
}

QPushButton:disabled {
    background-color: @field@;
    border-color: @disabledBorder@;
    color: @disabledButtonText@;
}

/* ---------- tabs ---------- */
QTabWidget::pane {
    border: 1px solid @border@;
    border-radius: 4px;
}

QTabBar::tab {
    background-color: @panel@;
    color: @dimText@;
    border: 1px solid @border@;
    border-bottom: none;
    border-top-left-radius: 4px;
    border-top-right-radius: 4px;
    padding: 6px 18px;
    margin-right: 3px;
}

QTabBar::tab:selected {
    background-color: @control@;
    color: @white@;
    border-bottom: 2px solid @pink@;
}

QTabBar::tab:hover:!selected {
    color: @lightCyan@;
}

/* ---------- menu bar ---------- */
QMenuBar {
    background-color: @panel@;
    border-bottom: 1px solid @separator@;
    color: @text@;
}

QMenuBar::item {
    background: transparent;
    padding: 4px 10px;
}

QMenuBar::item:selected {
    background-color: @border@;
    color: @lightCyan@;
}

QMenuBar::item:pressed {
    background-color: @separator@;
    color: @pinkSoft@;
}

QMenu {
    background-color: @panel@;
    border: 1px solid @border@;
    color: @text@;
}

QMenu::item {
    padding: 4px 24px 4px 24px;
}

QMenu::item:selected {
    background-color: @cyan@;
    color: @selectionText@;
}

QMenu::item:disabled {
    color: @disabledText@;
}

QMenu::separator {
    height: 1px;
    background: @separator@;
    margin: 4px 8px;
}

/* ---------- tables, trees & lists ----------
 * Tree views (file browser, process tree) and the docs dialog's topic
 * list share the table rules: one selector list, identical
 * declarations, one place to retune. */
QTableView, QTableWidget, QTreeView, QListWidget {
    background-color: @field@;
    alternate-background-color: @altRow@;
    gridline-color: @separator@;
    border: 1px solid @border@;
    border-radius: 4px;
    color: @text@;
    outline: none;
}

QTableView::item:hover, QTableWidget::item:hover, QTreeView::item:hover,
QListWidget::item:hover {
    background-color: @itemHover@;
}

QTableView::item:selected, QTableWidget::item:selected,
QTreeView::item:selected, QListWidget::item:selected {
    background-color: @cyan@;
    color: @selectionText@;
}

QHeaderView {
    background-color: @control@;
    border: none;
}

QHeaderView::section {
    background-color: @control@;
    color: @lightCyan@;
    padding: 5px 8px;
    border: none;
    border-right: 1px solid @separator@;
    border-bottom: 1px solid @border@;
    font-weight: bold;
}

QTableCornerButton::section {
    background-color: @control@;
    border: none;
}

/* ---------- session graph ---------- */
/* The GraphView paints its own dark canvas + faint grid (see
 * graphview.cpp / palette.h); the QSS frames the widget like the other
 * panels and dims the hint strip beside its buttons. */
QGraphicsView#graphView {
    background-color: @console@;
    border: 1px solid @border@;
    border-radius: 4px;
}

QLabel#graphHint {
    color: @dimText@;
    background: transparent;
}

/* ---------- combos & spinboxes ---------- */
QComboBox {
    background-color: @control@;
    border: 1px solid @border@;
    border-radius: 4px;
    padding: 4px 8px;
    color: @text@;
}

QComboBox:focus, QComboBox:on {
    border-color: @cyan@;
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
    border-top: 5px solid @lightCyan@;
    margin-right: 8px;
}

QComboBox QAbstractItemView {
    background-color: @panel@;
    border: 1px solid @border@;
    color: @text@;
    selection-background-color: @cyan@;
    selection-color: @selectionText@;
    outline: none;
}

QSpinBox, QDoubleSpinBox {
    background-color: @control@;
    /* The field itself stays flat: any style-level background artwork
       (e.g. a watermark arrow) belongs to the button subcontrols only. */
    background-image: none;
    border: 1px solid @border@;
    border-radius: 4px;
    padding: 3px 4px;
    color: @text@;
}

/* Disabled spin boxes (audit §7.4): the generic QWidget:disabled rule
 * only recolours TEXT, so a disabled spin box kept its enabled fill and
 * border and looked active. Give it the disabled surface + border the
 * other input controls already have. */
QSpinBox:disabled, QDoubleSpinBox:disabled {
    background-color: @panel@;
    border-color: @disabledBorder@;
    color: @disabledText@;
}

QSpinBox:disabled::up-button, QSpinBox:disabled::down-button,
QDoubleSpinBox:disabled::up-button, QDoubleSpinBox:disabled::down-button {
    background-color: @panel@;
    border-color: @disabledBorder@;
}

QSpinBox:focus, QDoubleSpinBox:focus {
    border-color: @cyan@;
}

QSpinBox::up-button, QDoubleSpinBox::up-button {
    background-color: @controlHover@;
    border: 1px solid @border@;
    width: 16px;
    /* Anchor the real button to the right edge. Without an explicit
       position some styles paint the arrow subcontrol in the field
       background instead of on the button. */
    subcontrol-origin: padding;
    subcontrol-position: right top;
    image: none;
}

QSpinBox::down-button, QDoubleSpinBox::down-button {
    background-color: @controlHover@;
    border: 1px solid @border@;
    width: 16px;
    subcontrol-origin: padding;
    subcontrol-position: right bottom;
    image: none;
}

QSpinBox::up-button:hover, QSpinBox::down-button:hover,
QDoubleSpinBox::up-button:hover, QDoubleSpinBox::down-button:hover {
    border-color: @pink@;
}

/* Real arrow images: a zero-sized QSS border triangle renders as a blank
   square in QSpinBox/QDoubleSpinBox, so the subcontrols get explicit SVGs
   instead. The enabled/disabled pseudo-states are on the subcontrol —
   putting :disabled on the widget leaked the dim asset onto enabled
   fields as a background arrow. */
QSpinBox::up-arrow:enabled, QDoubleSpinBox::up-arrow:enabled {
    image: url(:/assets/spin_arrow_up.svg);
    width: 10px;
    height: 10px;
}

QSpinBox::down-arrow:enabled, QDoubleSpinBox::down-arrow:enabled {
    image: url(:/assets/spin_arrow_down.svg);
    width: 10px;
    height: 10px;
}

QSpinBox::up-arrow:disabled, QDoubleSpinBox::up-arrow:disabled {
    image: url(:/assets/spin_arrow_up_disabled.svg);
}

QSpinBox::down-arrow:disabled, QDoubleSpinBox::down-arrow:disabled {
    image: url(:/assets/spin_arrow_down_disabled.svg);
}

/* ---------- checkboxes ---------- */
QCheckBox {
    background: transparent;
    spacing: 6px;
}

QCheckBox::indicator {
    width: 14px;
    height: 14px;
    border: 1px solid @controlBorder@;
    border-radius: 3px;
    background-color: @field@;
}

QCheckBox::indicator:hover {
    border-color: @cyan@;
}

QCheckBox::indicator:checked {
    background-color: @pink@;
    border-color: @pink@;
}

/* ---------- scrollbars ----------
 * Vertical and horizontal share every identical declaration; the merged
 * hover/no-page rules sit after the per-orientation base rules so the
 * shared background wins under either cascade ordering. Only the
 * thickness/min-size keys differ per orientation, so those stay
 * separate. */
QScrollBar:vertical {
    background: @background@;
    width: 10px;
    margin: 0;
    border: none;
}

QScrollBar::handle:vertical {
    background: @border@;
    border-radius: 5px;
    min-height: 24px;
}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0;
}

QScrollBar:horizontal {
    background: @background@;
    height: 10px;
    margin: 0;
    border: none;
}

QScrollBar::handle:horizontal {
    background: @border@;
    border-radius: 5px;
    min-width: 24px;
}

QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
    width: 0;
}

QScrollBar::handle:vertical:hover,
QScrollBar::handle:horizontal:hover {
    background: @pink@;
}

QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical,
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {
    background: none;
}

/* ---------- status bar, tooltips, dialogs ---------- */
QSplitter::handle {
    background-color: @separator@;
}

QSplitter::handle:hover {
    background-color: @pink@;
}

QStatusBar {
    background-color: @background@;
    border-top: 1px solid @separator@;
    color: @dimText@;
}

QStatusBar QLabel {
    color: @dimText@;
    background: transparent;
}

QToolTip {
    background-color: @control@;
    color: @text@;
    border: 1px solid @cyan@;
    padding: 4px 6px;
}

QMessageBox {
    background-color: @panel@;
}

QMessageBox QLabel {
    color: @text@;
}

/* ---------- window frames ---------- */
QWidget[themedWindow="true"] {
    border: 1px solid @controlBorder@;
}

QFrame#titleBar {
    background-color: @control@;
    border: none;
    border-bottom: 2px solid @pink@;
}

QFrame#titleBar QToolButton {
    background: transparent;
    color: @titleBarGlyph@;
    font-size: 18px;
    border: none;
    border-radius: 3px;
}

QFrame#titleBar QToolButton:hover {
    background-color: @border@;
    color: @lightCyan@;
}

QFrame#titleBar QToolButton#windowClose:hover, QFrame#titleBar QToolButton:pressed {
    background-color: @pinkDeep@;
    color: @white@;
}

QLabel#windowTitle {
    color: @lightCyan@;
    font-weight: bold;
    background: transparent;
}

)QSS");
    for (const RoleToken &role : kRoleTokens) {
        qss.replace(QLatin1String(role.token), role.color->name());
    }
    // A token left unresolved would render as a literal "@role@" —
    // fail loudly in debug builds instead.
    Q_ASSERT(!qss.contains(QLatin1Char('@')));
    return qss;
}
