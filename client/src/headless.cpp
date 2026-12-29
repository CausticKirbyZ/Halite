// Env-driven demo/headless verification driver for the operator client
// (cleanup plan §4.2) — the optional second executable built with
// -DHALITE_CLIENT_HEADLESS=ON (see CMakeLists.txt / README.md).
//
// The production entry point (src/main.cpp) keeps only the normal
// startup: QApplication chrome, the login dialog, MainWindow and the
// event loop. Everything environment-driven lives here and exercises
// the SAME public UI behavior: MainWindow's public APIs (applyLogin,
// selectAgentById, the quick actions, detachTabAt) plus findChild()
// lookups by the widgets' stable object names (agentsTable, console,
// commandEdit, filesTree, processTreeView, rightTabs, bottomTabs, ... —
// the same names the QSS keys off). Each HALITE_* variable keeps its
// original meaning, one hook per variable:
//
//   HALITE_SHOT=<png>             demo screenshot run; with
//                                 HALITE_DEMO=host:port:token it also
//                                 connects, selects the first agent,
//                                 types HALITE_DEMO_CMD (default
//                                 "help") and dumps the console at both
//                                 log levels (HALITE_DEMO_HOLD_MS = how
//                                 long the Debug phase waits for that
//                                 traffic). HALITE_SCREENSHOT_TAB,
//                                 HALITE_QUICKACTION and
//                                 HALITE_QUICKACTION_WAIT_MS steer the
//                                 post-shot checks.
//   HALITE_LOGIN_SHOT=<png>       drives the login dialog
//                                 (HALITE_DEMO_URL, HALITE_DEMO_LOGIN=
//                                 user:password), screenshots it and
//                                 dumps the outcome as text.
//   HALITE_PERAGENT=<png>         per-agent tab caching across a
//                                 selection round trip
//                                 (HALITE_PERAGENT_A / HALITE_PERAGENT_B
//                                 = agent ids).
//   HALITE_INJECT=<png>           Processes-tab right-click menu
//                                 (Inject submenu + Kill) against an
//                                 ingested fake ps snapshot
//                                 (HALITE_INJECT_AGENT = agent id).
//   HALITE_FILESNAV=<png>         Files-tab navigation: one enum_dir
//                                 per command, dropdown expansions
//                                 never queue one
//                                 (HALITE_FILESNAV_AGENT = agent id).
//   HALITE_SEENAGE=1              agents table "Last seen" counter tick.
//   HALITE_DETACH_SHOT=<prefix>   tab detach / re-dock floating panes.
//   HALITE_TABTEST=<prefix>       closeable tabs + View-menu toggles.
//   HALITE_EVENTLOG_SHOT=<pre>    Event log tab (with HALITE_DEMO).
//   HALITE_GRAPH=<png>            Graph tab selection sync (with
//                                 HALITE_DEMO; empty data without it).
//   HALITE_DOCS_SHOT=<png>        Docs dialog (no server needed): drives
//                                 the Docs menu's real action, dumps the
//                                 topic list, checks the markdown
//                                 rendering (fence residue, command-
//                                 reference table, heading accent) and
//                                 screenshots the Pivot topic.
//
// Runs want QT_QPA_PLATFORM=offscreen on a headless box, e.g.:
//   HALITE_SHOT=/tmp/shot.png QT_QPA_PLATFORM=offscreen \
//     ./build/halite_client_headless
// With no HALITE_* variable set, the driver falls back to the
// production login flow, so it is a drop-in for manual checks.

#include "docsviewer.h"
#include "filesbrowser.h"
#include "graphview.h"
#include "logindialog.h"
#include "mainwindow.h"
#include "processtree.h"
#include "theme.h"

#include <QAbstractButton>
#include <QAbstractItemModel>
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QColor>
#include <QComboBox>
#include <QContextMenuEvent>
#include <QDialog>
#include <QDir>
#include <QFile>
#include <QHeaderView>
#include <QIcon>
#include <QImage>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QMouseEvent>
#include <QPainter>
#include <QPlainTextEdit>
#include <QPoint>
#include <QPushButton>
#include <QRect>
#include <QScrollBar>
#include <QScrollArea>
#include <QSet>
#include <QSpinBox>
#include <QStyleFactory>
#include <QSplitter>
#include <QTabBar>
#include <QTabWidget>
#include <QTableWidget>
#include <QTableView>
#include <QTextBrowser>
#include <QTextDocument>
#include <QTimer>
#include <QToolButton>
#include <QTreeView>
#include <QUrl>
#include <QWidget>
#include <functional>

// ---------------------------------------------------------------------------
// HALITE_PERAGENT hook helpers (file scope so the timer chain can capture
// them by value — locals of the hook's block die before exec()).
// ---------------------------------------------------------------------------

// Pick an implant's row in the agents table by its id — through
// MainWindow's public selection API, so the hook drives the same
// selection path the graph node clicks and the table's own handlers
// funnel through (the id lookup itself lives in mainwindow.cpp).
static bool perAgentSelectRow(MainWindow &window, const QString &id)
{
    return window.selectAgentById(id);
}

// Process tree: total rows + marker/other-marker hit counts.
static void perAgentDumpProcesses(MainWindow &window, const char *phase,
                                  const QString &marker,
                                  const QString &other)
{
    auto *tree = window.findChild<QTreeView *>(
        QStringLiteral("processTreeView"));
    auto *model = tree ? tree->model() : nullptr;
    int total = 0;
    int hits = 0;
    int otherHits = 0;
    if (model) {
        std::function<void(const QModelIndex &)> walk =
            [&](const QModelIndex &parent) {
                for (int r = 0; r < model->rowCount(parent); ++r) {
                    const QModelIndex idx = model->index(r, 0, parent);
                    if (!idx.isValid()) {
                        continue;
                    }
                    ++total;
                    const QString name = model->data(idx).toString();
                    if (name.contains(marker)) {
                        ++hits;
                    }
                    if (name.contains(other)) {
                        ++otherHits;
                    }
                    walk(idx);
                }
            };
        walk(QModelIndex());
    }
    fprintf(stderr,
            "%s processTree: rows=%d '%s' hits=%d '%s' hits=%d\n", phase,
            total, marker.toUtf8().constData(), hits,
            other.toUtf8().constData(), otherHits);
}

// Files tree: root display name + loaded entries under it.
static void perAgentDumpFiles(MainWindow &window, const char *phase)
{
    auto *tree = window.findChild<QTreeView *>(
        QStringLiteral("filesTree"));
    auto *model = tree ? tree->model() : nullptr;
    QString rootName;
    int entries = 0;
    if (model && model->rowCount() > 0) {
        const QModelIndex rootIdx = model->index(0, 0);
        if (rootIdx.isValid()) {
            rootName = model->data(rootIdx).toString();
            entries = model->rowCount(rootIdx);
        }
    }
    fprintf(stderr, "%s filesTree: root='%s' entries=%d\n", phase,
            rootName.toUtf8().constData(), entries);
}

// fetchRequested signals fired on the agent's DirModel - every emission
// is one enum_dir dispatch. The HALITE_FILESNAV hook verifies the
// "one enum_dir per command" rule with it: dropdown expansions must not
// add to the count, only the cwd probe, navigation and row clicks
// (selection) may.
static int g_filesNavFetchCount = 0;

// Files-tab navigation dump: the fetch-dispatch count, the path combo's
// text, the folder label, the file list's rows and the directory
// browser's tree (name + path per row). Used by the HALITE_FILESNAV hook
// to verify that the path box tracks the folder on screen (background
// listings must not steal it), that clicking a subfolder shows its
// contents, and that only row clicks dispatch enum_dir tasks.
static void filesNavDump(MainWindow &window, const char *phase)
{
    fprintf(stderr, "%s fetchRequested=%d\n", phase, g_filesNavFetchCount);
    if (auto *combo = window.findChild<QComboBox *>(
            QStringLiteral("filesPathBox"))) {
        fprintf(stderr, "%s pathBox: '%s'\n", phase,
                combo->currentText().toUtf8().constData());
    } else {
        fprintf(stderr, "%s pathBox: not found\n", phase);
    }
    if (auto *label = window.findChild<QLabel *>(
            QStringLiteral("filesFolderLabel"))) {
        fprintf(stderr, "%s folderLabel: '%s'\n", phase,
                label->text().toUtf8().constData());
    }
    if (auto *view = window.findChild<QTableView *>(
            QStringLiteral("filesFileList"))) {
        auto *model = view->model();
        fprintf(stderr, "%s fileList rows=%d:", phase,
                model ? model->rowCount() : -1);
        for (int r = 0; model && r < model->rowCount(); ++r) {
            const QModelIndex idx = model->index(r, 0);
            fprintf(stderr, " '%s'",
                    idx.isValid()
                        ? model->data(idx).toString().toUtf8().constData()
                        : "?");
        }
        fprintf(stderr, "\n");
    }
    if (auto *tree = window.findChild<QTreeView *>(
            QStringLiteral("filesTree"))) {
        auto *model = tree->model();
        if (!model) {
            fprintf(stderr, "%s filesTree: no model\n", phase);
            return;
        }
        // Viewport-level truth: a row only reaches the operator's eyes
        // when the view RENDERS it (visualRect valid), not merely when
        // the model holds it and the expansion state says expanded.
        // The scrollbar's range spans every LAID-OUT row (below the
        // fold included), so it separates "not laid out" (range tiny)
        // from "laid out but scrolled out of view" (range large).
        QScrollBar *bar = tree->verticalScrollBar();
        fprintf(stderr,
                "%s tree viewport=%dx%d window=%dx%d rows laid out "
                "scrollMax=%d pageStep=%d currentIndex='%s'\n",
                phase, tree->viewport()->width(), tree->viewport()->height(),
                window.width(), window.height(), bar->maximum(),
                bar->pageStep(),
                tree->currentIndex().isValid()
                    ? model->data(tree->currentIndex())
                          .toString()
                          .toUtf8()
                          .constData()
                    : "(none)");
        std::function<void(const QModelIndex &, int)> walk =
            [&](const QModelIndex &parent, int depth) {
                for (int r = 0; r < model->rowCount(parent); ++r) {
                    const QModelIndex idx = model->index(r, 0, parent);
                    if (!idx.isValid()) {
                        continue;
                    }
                    const QRect rect = tree->visualRect(idx);
                    fprintf(stderr,
                            "%s tree%*s'%s' path='%s'%s rendered=%d y=%d\n",
                            phase, depth * 2, "",
                            model->data(idx).toString().toUtf8().constData(),
                            idx.data(Qt::UserRole)
                                .toString()
                                .toUtf8()
                                .constData(),
                            tree->isExpanded(idx) ? " [expanded]" : "",
                            rect.isValid() ? 1 : 0, rect.y());
                    walk(idx, depth + 1);
                }
            };
        walk(QModelIndex(), 0);
    }
}

// Click a chain of folder names in the directory browser (top-down, e.g.
// {"C:\\", "Users", "simuser"}): find the row and reveal the chain. With
// *selectRow* the target is then selected - the same code path a real row
// click takes (the selection handler fetches unknown folders and rebuilds
// the file list, i.e. ONE enum_dir). With *selectRow* false only the
// target's expansion is toggled - the dropdown-arrow path, which must NOT
// queue an enum_dir. Returns false when the tree or any level of the
// chain is missing.
static bool filesNavClickChain(MainWindow &window, const QStringList &chain,
                               bool selectRow = true)
{
    auto *tree = window.findChild<QTreeView *>(QStringLiteral("filesTree"));
    auto *model = tree ? tree->model() : nullptr;
    if (!tree || !model) {
        fprintf(stderr, "filesnav hook: filesTree not found\n");
        return false;
    }
    QModelIndex target;
    std::function<bool(const QModelIndex &, const QStringList &)> find =
        [&](const QModelIndex &parent,
            const QStringList &wanted) -> bool {
            for (int r = 0; r < model->rowCount(parent); ++r) {
                const QModelIndex idx = model->index(r, 0, parent);
                if (!idx.isValid()) {
                    continue;
                }
                if (model->data(idx).toString() != wanted.first()) {
                    continue;
                }
                if (wanted.size() == 1) {
                    target = idx;
                    return true;
                }
                if (find(idx, wanted.mid(1))) {
                    return true;
                }
            }
            return false;
        };
    if (!find(QModelIndex(), chain)) {
        fprintf(stderr, "filesnav hook: chain row not found: %s\n",
                chain.join('/').toUtf8().constData());
        return false;
    }
    // Reveal the chain (already-expanded levels are no-ops).
    for (QModelIndex ancestor = target.parent(); ancestor.isValid();
         ancestor = ancestor.parent()) {
        tree->expand(ancestor);
    }
    if (selectRow) {
        tree->setCurrentIndex(target); // the row click: lists the folder
    } else {
        // The dropdown-arrow path: expansion only, no selection - the
        // greyed stub must stay unlisted (no enum_dir).
        tree->setExpanded(target, !tree->isExpanded(target));
    }
    return true;
}

// Gallery thumbnails + console marker counts + tail.
static void perAgentDumpShotsConsole(MainWindow &window, const char *phase,
                                     const QString &marker,
                                     const QString &other)
{
    int thumbs = 0;
    if (auto *viewer = window.findChild<QWidget *>(
            QStringLiteral("screenshotsViewer"))) {
        for (auto *b : viewer->findChildren<QPushButton *>()) {
            if (b->objectName().startsWith(QLatin1String("shotThumb"))) {
                ++thumbs;
            }
        }
    }
    fprintf(stderr, "%s screenshots: %d thumbnail(s)\n", phase, thumbs);
    if (auto *console = window.findChild<QPlainTextEdit *>(
            QStringLiteral("console"))) {
        const QString text = console->toPlainText();
        fprintf(stderr, "%s console: '%s' hits=%d '%s' hits=%d\n", phase,
                marker.toUtf8().constData(),
                static_cast<int>(text.contains(marker)),
                other.toUtf8().constData(),
                static_cast<int>(text.contains(other)));
        const QStringList lines = text.split(QLatin1Char('\n'));
        fprintf(stderr, "%s console tail:\n", phase);
        for (int i = qMax(0, lines.size() - 30); i < lines.size(); ++i) {
            fprintf(stderr, "  | %s\n",
                    lines.at(i).toUtf8().constData());
        }
    }
    if (auto *prompt = window.findChild<QLabel *>(
            QStringLiteral("commandPrompt"))) {
        fprintf(stderr, "%s prompt: \"%s\"\n", phase,
                prompt->text().toUtf8().constData());
    }
}

// Hook-level failure counter (audit §7.5): screenshot saves and other
// hook failures used to be ignored, so an unwritable output path
// produced no image with a successful-looking exit. main() turns this
// into a non-zero exit status.
static int g_hookFailures = 0;

// Widget grab + checked save: reports (and counts) a failed write.
static bool saveImageGrab(QWidget *widget, const QString &path)
{
    if (widget->grab().save(path)) {
        return true;
    }
    fprintf(stderr, "headless: FAILED to save screenshot to %s\n",
            path.toUtf8().constData());
    ++g_hookFailures;
    return false;
}

// Demo connection: HALITE_DEMO=host:port:token drives the same path the
// login dialog takes — applyLogin stores the credentials, points the
// status-bar connection label at "user - server:port" and connects
// (REST + event hub). The hooks below use it instead of the old
// fill-the-connection-bar path (that bar is gone: login knows the
// server now).
//
// Parsing (audit §7.5): the OLD code split on EVERY colon and bailed
// silently unless there were exactly three parts, so a token containing
// a colon (or an IPv6 host) filled nothing and the run looked healthy.
// Now: a bracketed IPv6 host is scanned for its closing bracket, the
// port follows, and the TOKEN is everything after the second colon —
// colons included. Malformed input is reported, not swallowed.
static void demoConnect(MainWindow &window, const QString &demo)
{
    QString rest = demo.trimmed();
    if (rest.isEmpty()) {
        fprintf(stderr, "headless: HALITE_DEMO is empty\n");
        ++g_hookFailures;
        return;
    }
    QString host;
    if (rest.startsWith(QLatin1Char('['))) {
        const int close = rest.indexOf(QLatin1String("]:"));
        if (close < 0) {
            fprintf(stderr, "headless: HALITE_DEMO bracketed host is malformed: %s\n",
                    rest.toUtf8().constData());
            ++g_hookFailures;
            return;
        }
        host = rest.mid(1, close - 1); // inside the brackets
        rest = rest.mid(close + 2);    // after "]:"
    } else {
        const int colon = rest.indexOf(QLatin1Char(':'));
        if (colon < 0) {
            fprintf(stderr, "headless: HALITE_DEMO needs host:port:token, got: %s\n",
                    rest.toUtf8().constData());
            ++g_hookFailures;
            return;
        }
        host = rest.left(colon);
        rest = rest.mid(colon + 1);
    }
    const int portColon = rest.indexOf(QLatin1Char(':'));
    if (portColon < 0) {
        fprintf(stderr, "headless: HALITE_DEMO needs host:port:token, got: %s\n",
                demo.toUtf8().constData());
        ++g_hookFailures;
        return;
    }
    bool ok = false;
    const int port = rest.left(portColon).toInt(&ok);
    if (!ok || port < 1 || port > 65535) {
        fprintf(stderr, "headless: HALITE_DEMO port is invalid: %s\n",
                rest.left(portColon).toUtf8().constData());
        ++g_hookFailures;
        return;
    }
    // Everything after the second colon is the token — colons included.
    const QString token = rest.mid(portColon + 1);
    if (token.isEmpty()) {
        fprintf(stderr, "headless: HALITE_DEMO token is empty\n");
        ++g_hookFailures;
        return;
    }
    QUrl url;
    url.setScheme(QStringLiteral("http"));
    url.setHost(host);
    url.setPort(port);
    window.applyLogin(url, QStringLiteral("operator"), token);
}

// ---------------------------------------------------------------------------
// Login-dialog hook
// ---------------------------------------------------------------------------

// Headless verification of the login flow itself:
//   HALITE_LOGIN_SHOT=/tmp/login.png HALITE_DEMO_URL=http://host:port \
//     HALITE_DEMO_LOGIN=user:password QT_QPA_PLATFORM=offscreen \
//     ./halite_client_headless
// shows the dialog, fills it, clicks Login, screenshots the dialog
// and dumps the outcome as text.
//
// Lifecycle (audit §7.5): the OLD hook quit the app on a fixed 900 ms
// deadline — before a slow server's asynchronous login could even
// finish (a false negative), and unconditionally, so enabling it
// alongside HALITE_PERAGENT/HALITE_SHOT/... killed those longer hooks
// mid-run. Now the hook POLLS for the attempt to settle (accepted, an
// inline error, or a bounded 10 s timeout) and only quits when it is
// the ONLY hook armed (*quitWhenDone*).
static bool startLoginShotHook(QApplication &app, MainWindow &window,
                               bool quitWhenDone)
{
    const QString loginShot = qEnvironmentVariable("HALITE_LOGIN_SHOT");
    if (loginShot.isEmpty()) {
        return false;
    }
    // The dialog has to outlive this function (the timer lambdas below
    // reference it): parent it to the window so it is cleaned up with
    // it — the way the production main()'s stack dialog outlived the
    // hooks it drives.
    auto *login = new LoginDialog(&window);
    QObject::connect(login, &LoginDialog::loginSucceeded, &window,
                     [&window](const QUrl &url, const QString &user,
                               const QString &key) {
                         window.applyLogin(url, user, key);
                     });
    login->show();
    // Credentials: split on the FIRST colon only — a password may
    // contain colons (the real dialog accepts any nonempty password;
    // the old split-on-every-colon parser silently filled nothing for
    // "user:p:a:ss", audit §7.5).
    const QString creds = qEnvironmentVariable("HALITE_DEMO_LOGIN");
    QString demoUser;
    QString demoPass;
    if (!creds.isEmpty()) {
        const int colon = creds.indexOf(QLatin1Char(':'));
        if (colon < 0) {
            fprintf(stderr,
                    "headless: HALITE_DEMO_LOGIN needs user:password, got: %s\n",
                    creds.toUtf8().constData());
            ++g_hookFailures;
        } else {
            demoUser = creds.left(colon);
            demoPass = creds.mid(colon + 1);
        }
    }
    const QString demoUrl = qEnvironmentVariable("HALITE_DEMO_URL");
    QTimer::singleShot(200, [login, demoUser, demoPass, demoUrl] {
        if (!demoUrl.isEmpty()) {
            if (auto *edit = login->findChild<QLineEdit *>(
                    QStringLiteral("loginUrlEdit"))) {
                edit->setText(demoUrl);
            }
        }
        if (!demoUser.isEmpty()) {
            if (auto *edit = login->findChild<QLineEdit *>(
                    QStringLiteral("loginUserEdit"))) {
                edit->setText(demoUser);
            }
        }
        if (!demoPass.isEmpty()) {
            if (auto *edit = login->findChild<QLineEdit *>(
                    QStringLiteral("loginPassEdit"))) {
                edit->setText(demoPass);
            }
        }
        if (auto *button = login->findChild<QPushButton *>(
                QStringLiteral("loginButton"))) {
            button->click();
        }
    });
    // Poll for the attempt to settle instead of a fixed deadline: the
    // login request is asynchronous, and a slow server used to produce
    // a false negative at the old 900 ms mark. Bounded at 10 s.
    auto *pollTimer = new QTimer(login);
    pollTimer->setInterval(100);
    auto elapsed = std::make_shared<int>(0);
    QObject::connect(pollTimer, &QTimer::timeout, login,
                     [login, window = &window, app = &app, loginShot,
                      quitWhenDone, elapsed, pollTimer]() {
                         *elapsed += 100;
                         QLabel *errorLabel = login->findChild<QLabel *>(
                             QStringLiteral("loginError"));
                         const bool settled =
                             !login->isVisible() || // accepted: hidden
                             (errorLabel && errorLabel->isVisible());
                         if (!settled && *elapsed < 10000) {
                             return; // still waiting on the server
                         }
                         pollTimer->stop();
                         // The dialog may already be gone (a fast local
                         // login accepts it and hides it); grab whichever
                         // widget is on screen.
                         saveImageGrab(login->isVisible()
                                           ? static_cast<QWidget *>(login)
                                           : static_cast<QWidget *>(window),
                                       loginShot);
                         // fprintf, not qDebug: Release builds define
                         // QT_NO_DEBUG_OUTPUT.
                         fprintf(stderr, "login dialog result: %d (1 = accepted)\n",
                                 static_cast<int>(login->result()));
                         fprintf(stderr, "login dialog visible: %d\n",
                                 static_cast<int>(login->isVisible()));
                         if (errorLabel) {
                             fprintf(stderr, "loginError visible: %d text: %s\n",
                                     static_cast<int>(errorLabel->isVisible()),
                                     errorLabel->text().toUtf8().constData());
                             if (errorLabel->isVisible()) {
                                 ++g_hookFailures; // the login itself failed
                             }
                         } else {
                             fprintf(stderr, "loginError label not found\n");
                         }
                         if (quitWhenDone) {
                             app->quit();
                         }
                     });
    pollTimer->start();
    return true;
}

// ---------------------------------------------------------------------------
// Hook dispatch
// ---------------------------------------------------------------------------

// Arms the requested verification hook(s). Returns true when a hook took
// over startup (the caller skips its own login dialog); false when no
// HALITE_* variable is set and the caller should run the normal login
// flow instead.
static bool startHooks(QApplication &app, MainWindow &window)
{
    // Whether any of the OTHER hooks is armed decides whether the login
    // hook may quit the app when its attempt settles (audit §7.5: the
    // old unconditional 900 ms quit killed the longer hooks — per-agent,
    // screenshot, graph, ... — mid-run).
    const bool otherHooksArmed =
        !qEnvironmentVariable("HALITE_SHOT").isEmpty() ||
        !qEnvironmentVariable("HALITE_PERAGENT").isEmpty() ||
        !qEnvironmentVariable("HALITE_INJECT").isEmpty() ||
        !qEnvironmentVariable("HALITE_FILESNAV").isEmpty() ||
        qEnvironmentVariable("HALITE_SEENAGE") == QLatin1String("1") ||
        !qEnvironmentVariable("HALITE_DETACH_SHOT").isEmpty() ||
        !qEnvironmentVariable("HALITE_TABTEST").isEmpty() ||
        !qEnvironmentVariable("HALITE_EVENTLOG_SHOT").isEmpty() ||
        !qEnvironmentVariable("HALITE_GRAPH").isEmpty() ||
        !qEnvironmentVariable("HALITE_DOCS_SHOT").isEmpty();

    // The login hook is independent of the chain below — the old
    // combined main() armed it alongside them, so both can run in one
    // invocation.
    const bool loginHook = startLoginShotHook(app, window, !otherHooksArmed);

    // Verification hooks trigger destructive actions (kill, remote
    // delete); a headless run has no operator to answer
    // confirmDestructive's question boxes (audit §6.1 added the
    // confirmations after these hooks were written), so approve them
    // automatically while a hook is armed.
    auto *confirmer = new QTimer(&window);
    confirmer->setInterval(100);
    QObject::connect(confirmer, &QTimer::timeout, &window, []() {
        const QList<QWidget *> tops = QApplication::topLevelWidgets();
        for (QWidget *w : tops) {
            auto *box = qobject_cast<QMessageBox *>(w);
            if (!box || !box->isVisible()) {
                continue;
            }
            if (auto *yes = qobject_cast<QPushButton *>(
                    box->button(QMessageBox::Yes))) {
                yes->click();
            } else {
                box->accept();
            }
        }
    });
    confirmer->start();

    // Optional headless screenshot, handy for theme checks:
    //   HALITE_SHOT=/tmp/shot.png QT_QPA_PLATFORM=offscreen ./halite_client_headless
    //
    // HALITE_DEMO=host:port:token additionally drives the UI: fills the
    // connection bar, connects, selects the first agent (the command bar
    // pops up), types HALITE_DEMO_CMD (default "help") + Enter, then
    // screenshots and dumps the console twice: once at the default Info
    // log level, then with the log-level dropdown flipped to Debug
    // (telemetry like check-ins must only appear there). HALITE_DEMO_HOLD_MS
    // is how long the Debug phase waits for that traffic to arrive. Used
    // for headless verification of the command bar and the log levels.
    if (const QString shotPath = qEnvironmentVariable("HALITE_SHOT"); !shotPath.isEmpty()) {
        const QString demo = qEnvironmentVariable("HALITE_DEMO");
        const QString demoCmd = qEnvironmentVariable("HALITE_DEMO_CMD", "help");
        const int holdMs = qEnvironmentVariable("HALITE_DEMO_HOLD_MS").toInt();
        QTimer::singleShot(300, [&window, &app, path = shotPath, demo, demoCmd, holdMs] {
            if (!demo.isEmpty()) {
                demoConnect(window, demo);
            }
            QTimer::singleShot(900, [&window, &app, path, demo, demoCmd, holdMs] {
                if (!demo.isEmpty()) {
                    if (auto *table = window.findChild<QTableWidget *>(
                            QStringLiteral("agentsTable"));
                        table->rowCount() > 0) {
                        table->setCurrentCell(0, 0);
                    }
                    QTimer::singleShot(500, [&window, &app, path, demoCmd, holdMs] {
                        if (auto *edit = window.findChild<QLineEdit *>(
                                QStringLiteral("commandEdit"))) {
                            edit->setText(demoCmd);
                            QKeyEvent press(QEvent::KeyPress, Qt::Key_Return,
                                            Qt::NoModifier);
                            QApplication::sendEvent(edit, &press);
                        }
                        QTimer::singleShot(400, [&window, &app, path, holdMs] {
                            saveImageGrab(&window, path);
                            // Text evidence for headless verification: the
                            // command bar appeared for the selected implant.
                            // fprintf, not qDebug: Release builds compile
                            // qDebug out (see the login hook above).
                            if (auto *bar = window.findChild<QWidget *>(
                                    QStringLiteral("commandBar"))) {
                                fprintf(stderr, "commandBar visible: %d\n",
                                        static_cast<int>(bar->isVisible()));
                            }
                            if (auto *prompt = window.findChild<QLabel *>(
                                    QStringLiteral("commandPrompt"))) {
                                fprintf(stderr, "prompt: \"%s\"\n",
                                        prompt->text().toUtf8().constData());
                            }
                            auto dumpConsole = [&window](const char *level) {
                                if (auto *prompt = window.findChild<QLabel *>(
                                        QStringLiteral("commandPrompt"))) {
                                    fprintf(stderr, "prompt (final): \"%s\"\n",
                                            prompt->text().toUtf8().constData());
                                }
                                if (auto *console = window.findChild<
                                        QPlainTextEdit *>(QStringLiteral("console"))) {
                                    fprintf(stderr, "console tail (level=%s):\n%s\n",
                                            level,
                                            console->toPlainText().toUtf8().constData());
                                }
                            };
                            // Layout sanity: the agents table lives in the
                            // tab board (top), the console and command bar
                            // are the bottom strips.
                            auto ypos = [&window](const char *name) -> int {
                                auto *widget = window.findChild<QWidget *>(
                                    QString::fromLatin1(name));
                                return widget ? widget->mapTo(&window, QPoint()).y() : -1;
                            };
                            fprintf(stderr,
                                    "layout y-offsets — agentsTable: %d "
                                    "console: %d commandBar: %d\n",
                                    ypos("agentsTable"), ypos("console"),
                                    ypos("commandBar"));
                            // Connection-label evidence: the status-bar
                            // "user - server:port" string and its colour
                            // state (the dynamic "connected" property the
                            // QSS keys off).
                            if (auto *lbl = window.findChild<QLabel *>(
                                    QStringLiteral("connStatus"))) {
                                fprintf(stderr,
                                        "connStatus: text='%s' visible=%d "
                                        "geometry=(%d,%d %dx%d) connected=%s\n",
                                        lbl->text().toUtf8().constData(),
                                        static_cast<int>(lbl->isVisible()),
                                        lbl->x(), lbl->y(), lbl->width(),
                                        lbl->height(),
                                        lbl->property("connected").toBool()
                                            ? "true"
                                            : "false");
                            } else {
                                fprintf(stderr,
                                        "connStatus label not found\n");
                            }
                            // The border between the tab board and the
                            // console is a draggable QSplitter. Move it
                            // through the same setSizes path a mouse drag
                            // ends in, then re-measure: the console strip
                            // must have grown.
                            if (auto *split = window.findChild<QSplitter *>(
                                    QStringLiteral("layoutSplitter"))) {
                                const QList<int> before = split->sizes();
                                fprintf(stderr,
                                        "splitter (tabs|console) before: "
                                        "%d|%d\n",
                                        before.value(0), before.value(1));
                                split->setSizes(
                                    {qMax(150, before.value(0) / 3),
                                     before.value(1) * 2});
                                QApplication::processEvents();
                                const QList<int> after = split->sizes();
                                fprintf(stderr,
                                        "splitter (tabs|console) after: "
                                        "%d|%d\n",
                                        after.value(0), after.value(1));
                                fprintf(stderr,
                                        "layout y-offsets after move — "
                                        "agentsTable: %d console: %d "
                                        "commandBar: %d\n",
                                        ypos("agentsTable"), ypos("console"),
                                        ypos("commandBar"));
                            }
                            // Two-phase verbosity check: dump at the default
                            // Info level, then flip the log-level dropdown
                            // to Debug the same way a click would and dump
                            // again after the hold window — telemetry that
                            // was filtered out must now be visible.
                            dumpConsole("Info");
                            // Screenshots-tab verification
                            // (HALITE_SCREENSHOT_TAB=1): switch the bottom
                            // tab bar to the Screenshots gallery, give
                            // the fetch time to land, then dump the tab
                            // list + thumbnail inventory and quit.
                            const QString shotsTab =
                                qEnvironmentVariable("HALITE_SCREENSHOT_TAB");
                            if (!shotsTab.isEmpty()) {
                                const int waitMs = qEnvironmentVariable(
                                    "HALITE_QUICKACTION_WAIT_MS", "2500")
                                                       .toInt();
                                if (auto *tabs = window.findChild<
                                        QTabWidget *>(QStringLiteral(
                                    "bottomTabs"))) {
                                    if (auto *viewer = window.findChild<
                                            QWidget *>(QStringLiteral(
                                        "screenshotsViewer"))) {
                                        tabs->setCurrentWidget(viewer);
                                        fprintf(stderr,
                                                "shots hook: switched to "
                                                "Screenshots tab (index %d)\n",
                                                tabs->indexOf(viewer));
                                    } else {
                                        fprintf(stderr,
                                                "shots hook: viewer not "
                                                "found\n");
                                    }
                                } else {
                                    fprintf(stderr,
                                            "shots hook: bottomTabs not found\n");
                                }
                                QTimer::singleShot(
                                    waitMs, [&window, &app, path] {
                                        app.processEvents();
                                        // The demo's splitter test shrank
                                        // the bottom pane; give it a normal
                                        // height so the gallery (and its
                                        // captions) fit the viewport.
                                        if (auto *split = window.findChild<
                                                QSplitter *>(QStringLiteral(
                                            "layoutSplitter"))) {
                                            split->setSizes({320, 400});
                                            app.processEvents();
                                        }
                                        saveImageGrab(&window, 
                                            path + ".shots.png");
                                        // Definitive paint check: render
                                        // the gallery viewport straight
                                        // into a fresh image, bypassing
                                        // window composition.
                                        if (auto *scroll = window.findChild<
                                                QScrollArea *>(QStringLiteral(
                                            "screenshotsScroll"))) {
                                            scroll->viewport()->repaint();
                                            QImage img(
                                                scroll->viewport()->size(),
                                                QImage::Format_ARGB32);
                                            img.fill(QColor(QStringLiteral(
                                                "#101021")));
                                            QPainter painter(&img);
                                            scroll->viewport()->render(
                                                &painter);
                                            painter.end();
                                            const QString shotsVpPath =
                                                path + QLatin1String(".shotsvp.png");
                                            if (!img.save(shotsVpPath)) {
                                                // Unwritable output used to
                                                // look successful (audit §7.5).
                                                fprintf(stderr,
                                                        "headless: FAILED to save "
                                                        "gallery viewport to %s\n",
                                                        shotsVpPath.toUtf8().constData());
                                                ++g_hookFailures;
                                            }
                                            fprintf(stderr,
                                                    "gallery viewport saved "
                                                    "%dx%d\n",
                                                    scroll->viewport()
                                                        ->width(),
                                                    scroll->viewport()
                                                        ->height());
                                        }
                                        if (auto *tabs = window.findChild<
                                                QTabWidget *>(QStringLiteral(
                                            "rightTabs"))) {
                                            fprintf(stderr,
                                                    "rightTabs: %d tabs:",
                                                    tabs->count());
                                            for (int i = 0;
                                                 i < tabs->count(); ++i) {
                                                fprintf(stderr, " [%s]",
                                                        tabs->tabText(i)
                                                            .toUtf8()
                                                            .constData());
                                            }
                                            fprintf(stderr, "\n");
                                        }
                                        if (auto *tabs = window.findChild<
                                                QTabWidget *>(QStringLiteral(
                                            "bottomTabs"))) {
                                            fprintf(stderr,
                                                    "bottomTabs: %d tabs:",
                                                    tabs->count());
                                            for (int i = 0;
                                                 i < tabs->count(); ++i) {
                                                fprintf(stderr, " [%s]",
                                                        tabs->tabText(i)
                                                            .toUtf8()
                                                            .constData());
                                            }
                                            fprintf(stderr,
                                                    "\ncurrent: '%s'\n",
                                                    tabs->currentWidget()
                                                        ? tabs->currentWidget()
                                                              ->objectName()
                                                              .toUtf8()
                                                              .constData()
                                                        : "?");
                                        }
                                        if (auto *viewer = window.findChild<
                                                QWidget *>(QStringLiteral(
                                            "screenshotsViewer"))) {
                                            int thumbs = 0;
                                            const auto buttons = viewer->
                                                findChildren<
                                                    QPushButton *>();
                                            for (auto *b : buttons) {
                                                if (b->objectName().startsWith(
                                                        QLatin1String(
                                                            "shotThumb"))) {
                                                    ++thumbs;
                                                    const QPoint origin = b->
                                                        mapTo(&window,
                                                              QPoint());
                                                    fprintf(stderr,
                                                            "  thumb %s at "
                                                            "window(%d,%d) "
                                                            "size %dx%d\n",
                                                            b->objectName()
                                                                .toUtf8()
                                                                .constData(),
                                                            origin.x(),
                                                            origin.y(),
                                                            b->width(),
                                                            b->height());
                                                }
                                            }
                                            fprintf(stderr,
                                                    "screenshotsViewer: %d "
                                                    "thumbnail(s)\n",
                                                    thumbs);
                                            // Full-size dialog: click the
                                            // first thumbnail, then grab
                                            // the dialog window itself
                                            // (a separate top-level).
                                            for (auto *b : buttons) {
                                                if (b->objectName() ==
                                                    QLatin1String(
                                                        "shotThumb49")) {
                                                    b->click();
                                                    break;
                                                }
                                            }
                                            QTimer::singleShot(
                                                300, [&window, &app, path] {
                                                    app.processEvents();
                                                    const auto dialogs = window
                                                           .findChildren<
                                                               QDialog *>(
                                                                   QString(),
                                                                   Qt::FindChildrenRecursively);
                                                    for (auto *d : dialogs) {
                                                        if (d->isVisible()) {
                                                            saveImageGrab(d, 
                                                                path +
                                                                QLatin1String(
                                                                    ".dialog.png"));
                                                            fprintf(stderr,
                                                                    "dialog "
                                                                    "'%s' "
                                                                    "size "
                                                                    "%dx%d "
                                                                    "saved\n",
                                                                    d->windowTitle()
                                                                        .toUtf8()
                                                                        .constData(),
                                                                    d->width(),
                                                                    d->height());
                                                        }
                                                    }
                                                    app.quit();
                                                });
                                        }
                                    });
                                return; // skip the quick-action + verbosity paths
                            }
                            // Quick-action verification (HALITE_QUICKACTION=
                            // ps|files|sleep|kill): fire the agents-table
                            // action, give the simulated implant
                            // (feed_results.py) time to answer, then dump
                            // the viewer state and quit — the two-phase
                            // verbosity check below is for plain
                            // HALITE_SHOT runs.
                            const QString quickAction =
                                qEnvironmentVariable("HALITE_QUICKACTION");
                            if (!quickAction.isEmpty()) {
                                const int waitMs = qEnvironmentVariable(
                                    "HALITE_QUICKACTION_WAIT_MS", "2500")
                                                       .toInt();
                                if (quickAction == QLatin1String("ps")) {
                                    window.quickActionProcesses();
                                } else if (quickAction ==
                                               QLatin1String("files") ||
                                           quickAction ==
                                               QLatin1String("filesdel") ||
                                           quickAction ==
                                               QLatin1String("filesops")) {
                                    window.quickActionFiles();
                                } else if (quickAction ==
                                           QLatin1String("screenshot")) {
                                    window.quickActionScreenshot();
                                } else if (quickAction ==
                                           QLatin1String("sleep")) {
                                    // The dialog is modal: schedule the
                                    // fill+click before entering exec().
                                    QTimer::singleShot(250, [&window] {
                                        if (auto *spin = window.findChild<
                                                QSpinBox *>(QStringLiteral(
                                            "sleepSecondsSpin"))) {
                                            spin->setValue(45);
                                        }
                                        if (auto *spin = window.findChild<
                                                QSpinBox *>(QStringLiteral(
                                            "sleepJitterSpin"))) {
                                            spin->setValue(15);
                                        }
                                        if (auto *ok = window.findChild<
                                                QPushButton *>(QStringLiteral(
                                            "sleepOkButton"))) {
                                            ok->click();
                                        }
                                    });
                                    window.quickActionSleep();
                                } else if (quickAction ==
                                           QLatin1String("kill")) {
                                    window.quickActionKill();
                                }
                                auto dumpActionState = [&window, &app, path,
                                                        dumpConsole] {
                                    app.processEvents();
                                    saveImageGrab(&window, path + ".action.png");
                                    // Definitive paint check: render each
                                    // tree's viewport straight into a fresh
                                    // image, bypassing the window
                                    // composition path. If a row is missing
                                    // here too it is a real paint bug; if it
                                    // only goes missing in the window grab,
                                    // the offscreen composition is stale.
                                    const auto saveViewport =
                                        [&path](QTreeView *t,
                                                const char *tag) {
                                            if (!t) {
                                                return;
                                            }
                                            t->viewport()->repaint();
                                            QImage img(t->viewport()->size(),
                                                        QImage::Format_ARGB32);
                                            img.fill(
                                                QColor(QStringLiteral("#101021")));
                                            QPainter painter(&img);
                                            t->viewport()->render(&painter);
                                            painter.end();
                                            const QString viewportPath =
                                                path + QLatin1Char('.') +
                                                QLatin1String(tag) +
                                                QLatin1String(".png");
                                            if (!img.save(viewportPath)) {
                                                // Unwritable output used to
                                                // look successful (audit §7.5).
                                                fprintf(stderr,
                                                        "headless: FAILED to save "
                                                        "viewport %s to %s\n",
                                                        tag,
                                                        viewportPath.toUtf8().constData());
                                                ++g_hookFailures;
                                            }
                                            fprintf(stderr,
                                                    "viewport %s saved %dx%d\n",
                                                    tag,
                                                    t->viewport()->width(),
                                                    t->viewport()->height());
                                        };
                                    saveViewport(window.findChild<QTreeView *>(
                                                     QStringLiteral("filesTree")),
                                                 "filesviewport");
                                    saveViewport(window.findChild<QTreeView *>(
                                                     QStringLiteral(
                                                         "processTreeView")),
                                                 "psviewport");
                                    // Exact widget geometry around the tree:
                                    // where the header lives, where the
                                    // viewport starts, what widget owns each
                                    // screen row.
                                    if (auto *tree = window.findChild<
                                            QTreeView *>(QStringLiteral(
                                        "filesTree"))) {
                                        const QPoint origin =
                                            tree->mapTo(&window, QPoint());
                                        fprintf(stderr,
                                                "filesTree: widget at "
                                                "window(%d,%d) size %dx%d\n",
                                                origin.x(), origin.y(),
                                                tree->width(), tree->height());
                                        const QRect hg =
                                            tree->header()->geometry();
                                        const QRect vg =
                                            tree->viewport()->geometry();
                                        fprintf(stderr,
                                                "  header visible=%d h=%d "
                                                "geom=(%d,%d %dx%d)\n",
                                                tree->header()->isVisible()
                                                    ? 1
                                                    : 0,
                                                tree->header()->height(),
                                                hg.x(), hg.y(), hg.width(),
                                                hg.height());
                                        fprintf(stderr,
                                                "  viewport geom=(%d,%d "
                                                "%dx%d)\n",
                                                vg.x(), vg.y(), vg.width(),
                                                vg.height());
                                    }
                                    // Total rows in a tree model
                                    // (top level + every expansion).
                                    std::function<
                                        int(QAbstractItemModel *,
                                            const QModelIndex &)>
                                        countRows = [&](QAbstractItemModel
                                                            *model,
                                                        const QModelIndex
                                                            &parent) -> int {
                                        int total = 0;
                                        for (int i = 0;
                                             i < model->rowCount(parent);
                                             ++i) {
                                            total += 1 + countRows(
                                                             model,
                                                             model->index(
                                                                 i, 0,
                                                                 parent));
                                        }
                                        return total;
                                    };
                                    if (auto *tabs = window.findChild<
                                            QTabWidget *>(QStringLiteral(
                                        "bottomTabs"))) {
                                        fprintf(stderr,
                                                "bottomTabs: %d tabs, "
                                                "current '%s'\n",
                                                tabs->count(),
                                                tabs->currentWidget()
                                                    ? tabs->currentWidget()
                                                          ->objectName()
                                                          .toUtf8()
                                                          .constData()
                                                    : "?");
                                    }
                                    if (auto *tree = window.findChild<
                                            QTreeView *>(QStringLiteral(
                                        "filesTree"))) {
                                        auto *model = tree->model();
                                        const QModelIndex root =
                                            model->index(0, 0);
                                        fprintf(stderr,
                                                "filesTree: root '%s' "
                                                "rows-under-root: %d "
                                                "(total %d)\n",
                                                model->data(root)
                                                    .toString()
                                                    .toUtf8()
                                                    .constData(),
                                                countRows(model, root),
                                                countRows(model,
                                                          QModelIndex()));
                                    }
                                    // The right-hand file list of the
                                    // folder selected in the tree.
                                    if (auto *list = window.findChild<
                                            QTableView *>(QStringLiteral(
                                        "filesFileList"))) {
                                        auto *model = list->model();
                                        QString folder;
                                        if (auto *label = window.findChild<
                                                QLabel *>(QStringLiteral(
                                            "filesFolderLabel"))) {
                                            folder = label->text();
                                        }
                                        fprintf(stderr,
                                                "filesFileList: folder "
                                                "'%s' rows=%d\n",
                                                folder.toUtf8().constData(),
                                                model->rowCount());
                                        for (int i = 0;
                                             i < model->rowCount(); ++i) {
                                            QStringList cells;
                                            for (int c = 0;
                                                 c < model->columnCount();
                                                 ++c) {
                                                cells << model->index(i, c)
                                                              .data(Qt::DisplayRole)
                                                              .toString();
                                            }
                                            fprintf(stderr,
                                                    "  row %d: %s\n", i,
                                                    QStringList(cells)
                                                        .join(" | ")
                                                        .toUtf8()
                                                        .constData());
                                        }
                                    }
                                    if (auto *tree = window.findChild<
                                            QTreeView *>(QStringLiteral(
                                        "processTreeView"))) {
                                        auto *model = tree->model();
                                        fprintf(stderr,
                                                "processTree: total "
                                                "rows %d, top-level %d\n",
                                                countRows(model,
                                                          QModelIndex()),
                                                model->rowCount(
                                                    QModelIndex()));
                                        std::function<void(
                                            const QModelIndex &, int)>
                                            dumpNode =
                                                [&](const QModelIndex
                                                        &parent,
                                                    int depth) {
                                                    const int n =
                                                        model->rowCount(
                                                            parent);
                                                    for (int i = 0;
                                                         i < qMin(n, 30);
                                                         ++i) {
                                                        const QModelIndex
                                                            idx = model->index(
                                                                i, 0,
                                                                parent);
                                                        const QRect r =
                                                            tree->visualRect(
                                                                idx);
                                                        fprintf(stderr,
                                                                "%*s'%s' "
                                                                "integrity='%s' "
                                                                "container='%s' "
                                                                "expanded=%d "
                                                                "visualRect "
                                                                "y=%d h=%d\n",
                                                                depth * 2,
                                                                "",
                                                                model->data(
                                                                    idx)
                                                                    .toString()
                                                                    .toUtf8()
                                                                    .constData(),
                                                                model->index(
                                                                    i, 5,
                                                                    parent)
                                                                    .data(Qt::
                                                                            DisplayRole)
                                                                    .toString()
                                                                    .toUtf8()
                                                                    .constData(),
                                                                model->index(
                                                                    i, 6,
                                                                    parent)
                                                                    .data(Qt::
                                                                            DisplayRole)
                                                                    .toString()
                                                                    .toUtf8()
                                                                    .constData(),
                                                                tree->isExpanded(
                                                                    idx)
                                                                    ? 1
                                                                    : 0,
                                                                r.y(),
                                                                r.height());
                                                        dumpNode(idx,
                                                                 depth + 1);
                                                    }
                                                };
                                        dumpNode(QModelIndex(), 0);
                                    }
                                    if (auto *table = window.findChild<
                                            QTableWidget *>(QStringLiteral(
                                        "agentsTable"));
                                        table->rowCount() > 0) {
                                            // Find the Sleep column by header
                                            // text (its index has drifted as
                                            // columns were added/removed).
                                            int sleepCol = -1;
                                            for (int c = 0;
                                                 c < table->columnCount();
                                                 ++c) {
                                                auto *h =
                                                    table->horizontalHeaderItem(c);
                                                if (h &&
                                                    h->text() ==
                                                        QLatin1String("Sleep")) {
                                                    sleepCol = c;
                                                    break;
                                                }
                                            }
                                            if (auto *cell = sleepCol >= 0
                                                                 ? table->item(
                                                                       0, sleepCol)
                                                                 : nullptr) {
                                                fprintf(stderr,
                                                        "agentsTable row0 "
                                                        "Sleep cell: %s\n",
                                                        cell->text()
                                                            .toUtf8()
                                                            .constData());
                                            }
                                        }
                                    if (auto *tree = window.findChild<
                                            QTreeView *>(QStringLiteral(
                                        "filesTree"))) {
                                        auto *model = tree->model();
                                        fprintf(stderr,
                                                "filesTree: visible=%d "
                                                "viewport=%dx%d rows=%d\n",
                                                tree->isVisible() ? 1 : 0,
                                                tree->viewport()->width(),
                                                tree->viewport()->height(),
                                                model->rowCount());
                                        std::function<void(
                                            const QModelIndex &, int)>
                                            dumpNode =
                                                [&](const QModelIndex
                                                        &parent,
                                                    int depth) {
                                                    const int n =
                                                        model->rowCount(
                                                            parent);
                                                    for (int i = 0;
                                                         i < n; ++i) {
                                                        const QModelIndex
                                                            idx = model->index(
                                                                i, 0,
                                                                parent);
                                                        const QRect r =
                                                            tree->visualRect(
                                                                idx);
                                                        fprintf(stderr,
                                                                "%*s'%s' "
                                                                "expanded=%d "
                                                                "visualRect "
                                                                "y=%d h=%d\n",
                                                                depth * 2,
                                                                "",
                                                                model->data(
                                                                    idx)
                                                                    .toString()
                                                                    .toUtf8()
                                                                    .constData(),
                                                                tree->isExpanded(
                                                                    idx)
                                                                    ? 1
                                                                    : 0,
                                                                r.y(),
                                                                r.height());
                                                        dumpNode(idx,
                                                                 depth + 1);
                                                    }
                                                };
                                        dumpNode(QModelIndex(), 0);
                                    }
                                    if (auto *tree = window.findChild<
                                            QTreeView *>(QStringLiteral(
                                        "processTreeView"))) {
                                        auto *model = tree->model();
                                        fprintf(stderr,
                                                "processTree: visible=%d "
                                                "viewport=%dx%d rows=%d\n",
                                                tree->isVisible() ? 1 : 0,
                                                tree->viewport()->width(),
                                                tree->viewport()->height(),
                                                model->rowCount());
                                        for (int i = 0;
                                             i < qMin(model->rowCount(), 12);
                                             ++i) {
                                            const QModelIndex idx =
                                                model->index(i, 0);
                                            const QRect r =
                                                tree->visualRect(idx);
                                            // View columns: 6 = Integrity,
                                            // 7 = Container (the sandbox
                                            // column added with the
                                            // CONTAINER ps field).
                                            fprintf(stderr,
                                                    "  row %d '%s' "
                                                    "integrity='%s' "
                                                    "container='%s' "
                                                    "visualRect y=%d h=%d\n",
                                                    i,
                                                    model->data(idx)
                                                        .toString()
                                                        .toUtf8()
                                                        .constData(),
                                                    model->index(i, 6)
                                                        .data(Qt::DisplayRole)
                                                        .toString()
                                                        .toUtf8()
                                                        .constData(),
                                                    model->index(i, 7)
                                                        .data(Qt::DisplayRole)
                                                        .toString()
                                                        .toUtf8()
                                                        .constData(),
                                                    r.y(), r.height());
                                        }
                                    }
                                    // Screenshots gallery state (the
                                    // "Capture screenshot" quick action
                                    // ends with the capture landing here).
                                    if (auto *viewer = window.findChild<
                                            QWidget *>(QStringLiteral(
                                        "screenshotsViewer"))) {
                                        int thumbs = 0;
                                        for (auto *b :
                                             viewer->findChildren<
                                                 QPushButton *>()) {
                                            if (b->objectName().startsWith(
                                                    QLatin1String(
                                                        "shotThumb"))) {
                                                ++thumbs;
                                            }
                                        }
                                        fprintf(stderr,
                                                "screenshotsViewer: %d "
                                                "thumbnail(s)\n",
                                                thumbs);
                                    }
                                    dumpConsole("action");
                                };
                                if (quickAction == QLatin1String("files")) {
                                    // Phase 2: once the root listing has
                                    // landed (and been auto-expanded), take
                                    // the greyed "project" subfolder:
                                    // expanding it (the dropdown) must NOT
                                    // queue a listing - one enum_dir per
                                    // command, and only a row click
                                    // (selection) dispatches. Expand first
                                    // (silent: the stub stays greyed), then
                                    // click the row: exactly one enum_dir
                                    // for that path goes out and the browser
                                    // renders the reply.
                                    QTimer::singleShot(waitMs, [&window] {
                                        auto *tree = window.findChild<
                                            QTreeView *>(QStringLiteral(
                                            "filesTree"));
                                        if (!tree) {
                                            return;
                                        }
                                        auto *model = tree->model();
                                        const QModelIndex root =
                                            model->index(0, 0);
                                        for (int i = 0;
                                             i < model->rowCount(root);
                                             ++i) {
                                            const QModelIndex child =
                                                model->index(i, 0, root);
                                            if (child.data().toString() ==
                                                QLatin1String("project")) {
                                                fprintf(stderr,
                                                        "expanding then "
                                                        "clicking row "
                                                        "'%s'\n",
                                                        child.data()
                                                            .toString()
                                                            .toUtf8()
                                                            .constData());
                                                tree->expand(child);
                                                tree->setCurrentIndex(child);
                                                break;
                                            }
                                        }
                                    });
                                    QTimer::singleShot(
                                        2 * waitMs,
                                        [dumpActionState, &app] {
                                            dumpActionState();
                                            app.quit();
                                        });
                                } else if (quickAction ==
                                           QLatin1String("filesdel")) {
                                    // Phase 2: the file-list right-click
                                    // "Delete" path — emit the same signal
                                    // the context menu emits, let the del
                                    // task land, then dump again: the
                                    // deleted file's row must be gone from
                                    // the list (and the tree untouched).
                                    QTimer::singleShot(
                                        waitMs, [&window, &app, dumpActionState] {
                                            // Before-evidence: the full
                                            // 3-file listing.
                                            dumpActionState();
                                            auto *tree = window.findChild<
                                                QTreeView *>(QStringLiteral(
                                                "filesTree"));
                                        auto *browser = window.findChild<
                                            QWidget *>(QStringLiteral(
                                            "filesBrowser"));
                                        auto *model = tree
                                                           ? qobject_cast<
                                                                 DirModel *>(
                                                                 tree->model())
                                                           : nullptr;
                                        auto *fb = browser
                                                       ? qobject_cast<
                                                             FilesBrowser *>(
                                                             browser)
                                                       : nullptr;
                                        if (!tree || !fb || !model) {
                                            // Early return without a quit
                                            // used to hang the run instead
                                            // of reporting failure (audit
                                            // §7.5).
                                            fprintf(stderr,
                                                    "filesops hook: filesTree/"
                                                    "filesBrowser/DirModel not found\n");
                                            ++g_hookFailures;
                                            app.quit();
                                            return;
                                        }
                                        const QString victim = QStringLiteral(
                                            "C:\\Users\\op\\notes.txt");
                                        fprintf(stderr,
                                                "filesdel hook: emitting "
                                                "deleteFile('%s')\n",
                                                victim.toUtf8().constData());
                                        fb->deleteFile(model->agentId(),
                                                        victim);
                                    });
                                    QTimer::singleShot(
                                        2 * waitMs,
                                        [dumpActionState, &app] {
                                            dumpActionState();
                                            app.quit();
                                        });
                                } else if (quickAction ==
                                           QLatin1String("filesops")) {
                                    // Phase 2: all three file-list
                                    // right-click actions in one run —
                                    // del, download and upload (the
                                    // upload dialog is filled in
                                    // headlessly). Timeline: before-dump +
                                    // del + download at waitMs, the modal
                                    // upload dialog 300ms later, final
                                    // dump 3s after that.
                                    QTimer::singleShot(
                                        waitMs, [&window, dumpActionState] {
                                            dumpActionState(); // before
                                            auto *tree = window.findChild<
                                                QTreeView *>(QStringLiteral(
                                                "filesTree"));
                                            auto *browser = window.findChild<
                                                QWidget *>(QStringLiteral(
                                                "filesBrowser"));
                                            auto *model = tree
                                                               ? qobject_cast<
                                                                     DirModel *>(
                                                                     tree->model())
                                                               : nullptr;
                                            auto *fb = browser
                                                           ? qobject_cast<
                                                                 FilesBrowser *>(
                                                                 browser)
                                                           : nullptr;
                                            if (!tree || !fb || !model) {
                                                return;
                                            }
                                            const QString agent =
                                                model->agentId();
                                            // The menu's three actions,
                                            // emitted as the context menu
                                            // would.
                                            fb->deleteFile(
                                                agent, QStringLiteral(
                                                       "C:\\Users\\op\\notes.txt"));
                                            fb->downloadFile(
                                                agent, QStringLiteral(
                                                       "C:\\Users\\op\\backup.zip"));
                                            // The upload fixture (audit
                                            // §7.5): nothing in the repo
                                            // created or documented
                                            // /tmp/opencode/e2e/upload_test.txt,
                                            // so a clean machine rejected
                                            // the hook's upload as "not a
                                            // file". Create it here —
                                            // idempotent.
                                            {
                                                QDir().mkpath(QStringLiteral(
                                                    "/tmp/opencode/e2e"));
                                                QFile fixture(QStringLiteral(
                                                    "/tmp/opencode/e2e/upload_test.txt"));
                                                if (fixture.open(QIODevice::WriteOnly)) {
                                                    fixture.write(
                                                        "halite filesops hook fixture\n");
                                                    fixture.close();
                                                } else {
                                                    fprintf(stderr,
                                                            "filesops hook: could not "
                                                            "create upload fixture: %s\n",
                                                            fixture.errorString()
                                                                .toUtf8().constData());
                                                    ++g_hookFailures;
                                                }
                                            }
                                            // Schedule the dialog fill
                                            // BEFORE the modal opens:
                                            // exec() pumps the event loop,
                                            // so the timer fires inside it.
                                            QTimer::singleShot(300, [&window] {
                                                if (auto *edit = window.findChild<
                                                        QLineEdit *>(QStringLiteral(
                                                        "filesUploadPathEdit"))) {
                                                    edit->setText(QStringLiteral(
                                                        "/tmp/opencode/e2e/upload_test.txt"));
                                                }
                                                if (auto *hidden = window.findChild<
                                                        QCheckBox *>(QStringLiteral(
                                                        "filesUploadHiddenBox"))) {
                                                    hidden->setChecked(true);
                                                }
                                                if (auto *ok = window.findChild<
                                                        QAbstractButton *>(QStringLiteral(
                                                        "filesUploadOkButton"))) {
                                                    fprintf(stderr,
                                                            "filesops hook: "
                                                            "upload dialog OK\n");
                                                    ok->click();
                                                }
                                            });
                                            fb->uploadFile(agent,
                                                           QStringLiteral(
                                                               "C:\\Users\\op"));
                                        });
                                    QTimer::singleShot(
                                        waitMs + 3000,
                                        [dumpActionState, &app] {
                                            dumpActionState();
                                            app.quit();
                                        });
                                } else if (quickAction ==
                                           QLatin1String("ps")) {
                                    // Expand the top "System" root so the
                                    // nested hierarchy is actually painted
                                    // (pixel evidence), then dump + quit.
                                    QTimer::singleShot(
                                        waitMs, [&window] {
                                            auto *tree = window.findChild<
                                                QTreeView *>(QStringLiteral(
                                                "processTreeView"));
                                            if (!tree) {
                                                return;
                                            }
                                            auto *model = tree->model();
                                            if (model->rowCount() > 0) {
                                                const QModelIndex first =
                                                    model->index(0, 0);
                                                tree->expand(first);
                                                fprintf(stderr,
                                                        "ps hook: expanded "
                                                        "top row '%s'\n",
                                                        model->data(first)
                                                            .toString()
                                                            .toUtf8()
                                                            .constData());
                                            }
                                        });
                                    QTimer::singleShot(
                                        waitMs + 400,
                                        [dumpActionState, &app] {
                                            dumpActionState();
                                            app.quit();
                                        });
                                } else {
                                    QTimer::singleShot(
                                        waitMs,
                                        [dumpActionState, &app] {
                                            dumpActionState();
                                            app.quit();
                                        });
                                }
                                return; // skip the two-phase verbosity check
                            }
                            if (auto *box = window.findChild<QComboBox *>(
                                    QStringLiteral("logLevel"))) {
                                box->setCurrentIndex(1); // Debug
                                const int debugWait = holdMs > 0 ? holdMs : 1200;
                                QTimer::singleShot(
                                    debugWait,
                                    [&window, &app, path, dumpConsole] {
                                        saveImageGrab(&window, path + ".debug.png");
                                        dumpConsole("Debug");
                                        // Scroll behaviour: an append must
                                        // not yank the view back to the top.
                                        // Tailing at the bottom follows the
                                        // new line; parked mid-log (reading)
                                        // keeps its position. Both appends go
                                        // through the real command path.
                                        if (auto *console = window.findChild<
                                                QPlainTextEdit *>(
                                                QStringLiteral("console"))) {
                                            auto *edit = window.findChild<
                                                QLineEdit *>(
                                                QStringLiteral("commandEdit"));
                                            auto *bar = console->verticalScrollBar();
                                            // Shrink the console pane through
                                            // the splitter so the log is many
                                            // viewports tall and the scroll
                                            // positions below are meaningful.
                                            if (auto *split = window.findChild<
                                                    QSplitter *>(
                                                    QStringLiteral("layoutSplitter"))) {
                                                split->setSizes({900, 110});
                                                QApplication::processEvents();
                                            }
                                            auto state = [&]() {
                                                return QString("blocks=%1 max=%2 "
                                                               "value=%3")
                                                    .arg(console->document()->blockCount())
                                                    .arg(bar->maximum())
                                                    .arg(bar->value());
                                            };
                                            auto appendLine = [edit, state, bar]() {
                                                const QString before = state();
                                                edit->setText(
                                                    QStringLiteral("history"));
                                                QKeyEvent press(
                                                    QEvent::KeyPress,
                                                    Qt::Key_Return,
                                                    Qt::NoModifier);
                                                QApplication::sendEvent(edit, &press);
                                                QApplication::processEvents();
                                                fprintf(stderr, "  append: %s -> %s\n",
                                                        before.toUtf8().constData(),
                                                        state().toUtf8().constData());
                                            };
                                            if (auto *prompt = window.findChild<
                                                    QLabel *>(
                                                    QStringLiteral("commandPrompt"))) {
                                                fprintf(stderr, "scroll test prompt: \"%s\"\n",
                                                        prompt->text().toUtf8().constData());
                                            }
                                            bar->setValue(bar->maximum());
                                            appendLine();
                                            fprintf(stderr,
                                                    "scroll follow-tail: value=%d "
                                                    "max=%d (equal => followed "
                                                    "the append)\n",
                                                    bar->value(), bar->maximum());
                                            bar->setValue(bar->maximum() / 2);
                                            const int parked = bar->value();
                                            appendLine();
                                            fprintf(stderr,
                                                    "scroll parked mid-log: "
                                                    "before=%d after=%d (equal "
                                                    "=> no jump)\n",
                                                    parked, bar->value());
                                        }
                                        app.quit();
                                    });
                            } else {
                                fprintf(stderr, "logLevel combo not found\n");
                                app.quit();
                            }
                        });
                    });
                } else {
                    saveImageGrab(&window, path);
                    app.quit();
                }
            });
        });
    } else if (const QString perAgentShot = qEnvironmentVariable("HALITE_PERAGENT");
               !perAgentShot.isEmpty()) {
        // Per-agent tab verification: Console / Files / Processes /
        // Screenshots keep their data PER AGENT, so results landing for
        // an implant that is NOT on screen (or arriving after a switch)
        // cache for it instead of being lost.
        //   HALITE_PERAGENT=/tmp/out.png HALITE_DEMO=host:port:token \
        //     HALITE_PERAGENT_A=<agent id> HALITE_PERAGENT_B=<agent id> \
        //     QT_QPA_PLATFORM=offscreen ./halite_client_headless
        // Driven against a live server with two simulated implants:
        //   0.3s connect; 1.2s select A; 1.5s A runs ps + Browse files;
        //   2.3s switch to B (A's results are still in flight — they
        //   must land in A's caches); 2.6s B runs its own ps (the live
        //   path); 5.0s back to A (A's tree/listing must have survived);
        //   5.4s A captures a screenshot; 5.6s switch to B (the capture
        //   lands in the background); 8.0s back to A; 8.6s dump A's
        //   state; 9.2s re-check A's prompt (name resolution is async);
        //   9.6s switch to B; 10.2s dump B's state — each tab must
        //   hold ONLY its own implant's data.
        const QString demo = qEnvironmentVariable("HALITE_DEMO");
        const QString agentA = qEnvironmentVariable("HALITE_PERAGENT_A");
        const QString agentB = qEnvironmentVariable("HALITE_PERAGENT_B");
        const QString markerA = QStringLiteral("ALPHA_MARKER");
        const QString markerB = QStringLiteral("BETA_MARKER");

        // Flat schedule — absolute ms from startup, one singleShot per
        // step. Every step captures BY VALUE: this block's locals are
        // gone before app.exec() runs the timers.
        QTimer::singleShot(300, [&window, demo] {
            // Connect (the same path the login dialog takes).
            demoConnect(window, demo);
        });
        QTimer::singleShot(1200, [&window, &app, agentA, agentB] {
            // t=1.2s: implant A on screen.
            if (!perAgentSelectRow(window, agentA)) {
                fprintf(stderr,
                        "peragent hook: agent A row not found "
                        "(A='%s' B='%s')\n",
                        agentA.toUtf8().constData(),
                        agentB.toUtf8().constData());
                if (auto *table = window.findChild<QTableWidget *>(
                        QStringLiteral("agentsTable"))) {
                    fprintf(stderr, "  table rows=%d\n", table->rowCount());
                    for (int r = 0; r < table->rowCount(); ++r) {
                        auto *item = table->item(r, 0);
                        fprintf(stderr, "  row %d: '%s'\n", r,
                                item ? item->text().toUtf8().constData()
                                     : "?");
                    }
                } else {
                    fprintf(stderr, "  table not found\n");
                }
                app.quit();
                return;
            }
        });
        QTimer::singleShot(1500, [&window] {
            // t=1.5s: A runs ps + Browse files; both results land AFTER
            // the switch to B at 2.3s (in flight).
            window.quickActionProcesses();
            window.quickActionFiles();
        });
        QTimer::singleShot(2300, [&window, &app, agentB] {
            // t=2.3s: switch to B — A's listings are still in flight and
            // must cache for A.
            if (!perAgentSelectRow(window, agentB)) {
                fprintf(stderr, "peragent hook: agent B row not found\n");
                app.quit();
                return;
            }
        });
        QTimer::singleShot(2600, [&window] {
            // t=2.6s: B runs its own ps (the live per-agent path must
            // still work).
            window.quickActionProcesses();
        });
        QTimer::singleShot(5000, [&window, agentA] {
            // t=5.0s: back to A — A's ps tree and file listing must have
            // survived the round trip.
            perAgentSelectRow(window, agentA);
        });
        QTimer::singleShot(5400, [&window] {
            // t=5.4s: A captures a screenshot…
            window.quickActionScreenshot();
        });
        QTimer::singleShot(5600, [&window, agentB] {
            // …whose result lands while B is on screen.
            perAgentSelectRow(window, agentB);
        });
        QTimer::singleShot(8000, [&window, agentA] {
            // t=8.0s: back to A.
            perAgentSelectRow(window, agentA);
        });
        QTimer::singleShot(8600,
                           [&window, perAgentShot, markerA, markerB] {
                               // t=8.6s: A's state — everything above
                               // must be intact.
                               saveImageGrab(&window, perAgentShot);
                               perAgentDumpProcesses(window, "A(on-screen)",
                                                     markerA, markerB);
                               perAgentDumpFiles(window, "A(on-screen)");
                               perAgentDumpShotsConsole(window,
                                                        "A(on-screen)",
                                                        markerA, markerB);
                           });
        QTimer::singleShot(9200, [&window, markerA, markerB] {
            // t=9.2s: A still on screen — re-check the prompt label.
            // The detail fetch that carries the agent NAME is async; this
            // tells us apart from a name that never resolves.
            perAgentDumpShotsConsole(window, "A(prompt-recheck)", markerA,
                                     markerB);
        });
        QTimer::singleShot(9600, [&window, agentB] {
            // t=9.6s: switch to B — its tabs hold ONLY B's data.
            perAgentSelectRow(window, agentB);
        });
        QTimer::singleShot(10200, [&window, &app, markerA, markerB] {
            // t=10.2s: B's state.
            perAgentDumpProcesses(window, "B(on-screen)", markerB, markerA);
            perAgentDumpFiles(window, "B(on-screen)");
            perAgentDumpShotsConsole(window, "B(on-screen)", markerB,
                                     markerA);
            app.quit();
        });
    } else if (const QString injectShot = qEnvironmentVariable("HALITE_INJECT");
               !injectShot.isEmpty()) {
        // Processes-tab right-click menu verification (Inject structure +
        // Kill dispatch):
        //   HALITE_INJECT=/tmp/out.png HALITE_DEMO=host:port:token \
        //     HALITE_INJECT_AGENT=<agent id> QT_QPA_PLATFORM=offscreen \
        //     ./halite_client_headless
        // Ingests a fake ps snapshot (with a known process: PID 4321,
        // "winword.exe") into the selected implant's process tree, then
        // drives the tree's REAL right-click menu: a synthetic
        // context-menu event on that row opens it, the hook dumps the
        // menu structure (proving the "Inject" submenu is intact AND the
        // new "Kill" action is present), then triggers Kill. Evidence:
        // the menu/action dumps and the console echo + Jobs row for the
        // "killproc 4321" task it creates.
        const QString demo = qEnvironmentVariable("HALITE_DEMO");
        const QString agentId = qEnvironmentVariable("HALITE_INJECT_AGENT");
        constexpr qint64 kTargetPid = 4321;

        QTimer::singleShot(300, [&window, demo] {
            // Connect (the same path the login dialog takes).
            demoConnect(window, demo);
        });
        QTimer::singleShot(1200, [&window, &app, agentId] {
            // t=1.2s: the target implant on screen. Selecting its row
            // also scopes the process tree to it (onAgentRowChanged).
            if (!perAgentSelectRow(window, agentId)) {
                fprintf(stderr, "inject hook: agent row not found '%s'\n",
                        agentId.toUtf8().constData());
                app.quit();
                return;
            }
        });
        QTimer::singleShot(1500, [&window, &app, agentId] {
            // t=1.5s: give the bottom pane room for the tree (its
            // default 1/4 share leaves a ~37px viewport at this window
            // height — rows below the first would have no visualRect),
            // show the Processes tab, and give the selected implant a
            // ps snapshot containing the inject target. The rows are all
            // top-level (orphans of pid 4) so nothing needs expanding.
            for (QSplitter *splitter : window.findChildren<QSplitter *>()) {
                if (splitter->orientation() == Qt::Vertical) {
                    splitter->setSizes({240, 640});
                }
            }
            auto *treeWidget = window.findChild<ProcessTree *>(
                QStringLiteral("processTree"));
            if (!treeWidget) {
                fprintf(stderr, "inject hook: processTree not found\n");
                app.quit();
                return;
            }
            if (auto *tabs = window.findChild<QTabWidget *>(
                    QStringLiteral("bottomTabs"))) {
                tabs->setCurrentWidget(treeWidget);
            }
            const int parsed = treeWidget->ingestPs(
                agentId,
                // Tab-separated like a current implant's ps output, with
                // the enrichment columns filled in (including a PPL row,
                // a sandboxed UWP row with its container SID, and an x86
                // row to exercise the bitness column).
                QStringLiteral("PID\tPPID\tSESS\tUSER\tINTEGRITY\t"
                               "CONTAINER\tPROTECTION\tBITS\tNAME\n"
                               "4\t0\t0\tNT AUTHORITY\\SYSTEM\t-\t-\t-\tx64\t"
                               "System\n"
                               "632\t4\t0\tNT AUTHORITY\\SYSTEM\tSystem\t"
                               "-\t-\tx64\tsmss.exe\n"
                               "952\t4\t0\tNT AUTHORITY\\SYSTEM\tSystem\t"
                               "-\tantimalware-light\tx64\tMsMpEng.exe\n"
                               "1234\t4\t0\tDESKTOP-ABC123\\val\t"
                               "Medium\t-\t-\tx86\tnotepad.exe\n"
                               "4321\t4\t1\tDESKTOP-ABC123\\val\t"
                               "Medium\t-\t-\tx64\twinword.exe\n"
                               "5550\t1234\t1\tDESKTOP-ABC123\\val\t"
                               "Low\tAppContainer (S-1-16-20482)\t-\tx64\t"
                               "CalculatorApp.exe\n"));
            fprintf(stderr, "inject hook: ingested %d processes\n", parsed);
        });
        QTimer::singleShot(1800, [&window, &app, injectShot] {
            auto *tree = window.findChild<QTreeView *>(
                QStringLiteral("processTreeView"));
            auto *model = tree ? tree->model() : nullptr;
            if (!tree || !model) {
                fprintf(stderr, "inject hook: processTreeView not found\n");
                app.quit();
                return;
            }
            // Find the target row (pid data rides on the PID-column
            // item, Qt::UserRole+1) and dump what the tree shows.
            QModelIndex target;
            std::function<void(const QModelIndex &)> walk =
                [&](const QModelIndex &parent) {
                    for (int r = 0; r < model->rowCount(parent); ++r) {
                        const QModelIndex idx = model->index(r, 0, parent);
                        if (!idx.isValid()) {
                            continue;
                        }
                        const qint64 pid = idx.siblingAtColumn(1)
                                               .data(Qt::UserRole + 1)
                                               .toLongLong();
                        fprintf(stderr,
                                "  tree row: '%s' pid=%lld bits='%s' "
                                "user='%s' integrity='%s' protection='%s'\n",
                                model->data(idx).toString().toUtf8().constData(),
                                static_cast<long long>(pid),
                                idx.siblingAtColumn(4)
                                    .data()
                                    .toString()
                                    .toUtf8()
                                    .constData(),
                                idx.siblingAtColumn(5)
                                    .data()
                                    .toString()
                                    .toUtf8()
                                    .constData(),
                                idx.siblingAtColumn(6)
                                    .data()
                                    .toString()
                                    .toUtf8()
                                    .constData(),
                                idx.siblingAtColumn(8)
                                    .data()
                                    .toString()
                                    .toUtf8()
                                    .constData());
                        if (pid == kTargetPid && !target.isValid()) {
                            target = idx;
                        }
                        walk(idx);
                    }
                };
            walk(QModelIndex());
            if (!target.isValid()) {
                fprintf(stderr, "inject hook: target pid %lld not in tree\n",
                        static_cast<long long>(kTargetPid));
                app.quit();
                return;
            }
            // The model was populated (and the tab switched) in the
            // previous callback; the processes nest under their parents
            // (collapsed by default), so expand everything and flush the
            // pending layout/paint before reading real row geometry.
            tree->expandAll();
            QApplication::processEvents();
            const QRect rect = tree->visualRect(target);
            const QPoint pos(rect.center());
            const QModelIndex at = tree->indexAt(pos);
            fprintf(stderr,
                    "inject hook: target rect=(%d,%d %dx%d) pos=(%d,%d) "
                    "indexAt->name='%s' pid=%lld viewport=%dx%d\n",
                    rect.x(), rect.y(), rect.width(), rect.height(),
                    pos.x(), pos.y(),
                    at.isValid()
                        ? model->data(at).toString().toUtf8().constData()
                        : "<invalid>",
                    static_cast<long long>(at.siblingAtColumn(1)
                                               .data(Qt::UserRole + 1)
                                               .toLongLong()),
                    tree->viewport()->width(), tree->viewport()->height());

            // The manipulation timers fire inside the nested event loops
            // that menu.exec() (ProcessTree's context menu) and the
            // dialog's exec() run — the sendEvent at the bottom blocks
            // until the whole menu -> dialog chain unwinds.
            QTimer::singleShot(250, [&window, &app] {
                // t=2.05s: inside the popup menu. Dump its structure
                // (Inject submenu + the new Kill action) and trigger Kill.
                QMenu *popup = nullptr;
                for (QMenu *m : window.findChildren<QMenu *>()) {
                    if (m->isVisible()) {
                        popup = m;
                        break;
                    }
                }
                if (!popup) {
                    fprintf(stderr,
                            "inject hook: popup menu not found\n");
                    app.quit();
                    return;
                }
                fprintf(stderr, "menu:");
                for (QAction *a : popup->actions()) {
                    fprintf(stderr, " '%s'%s", a->text().toUtf8().constData(),
                            a->menu() ? " (submenu)" : "");
                }
                fprintf(stderr, "\n");
                // Regression: the Inject submenu must still be there with
                // all four techniques.
                QMenu *injectMenu = nullptr;
                for (QAction *a : popup->actions()) {
                    if (a->text() == QLatin1String("Inject")) {
                        injectMenu = a->menu();
                        break;
                    }
                }
                if (!injectMenu) {
                    fprintf(stderr,
                            "inject hook: Inject submenu not found\n");
                    app.quit();
                    return;
                }
                fprintf(stderr, "inject submenu:");
                for (QAction *a : injectMenu->actions()) {
                    fprintf(stderr, " '%s'", a->text().toUtf8().constData());
                }
                fprintf(stderr, "\n");
                // Trigger the top-level Kill action: it dispatches
                // "killproc 4321" (a killproc task) with no dialog.
                for (QAction *a : popup->actions()) {
                    if (a->text() == QLatin1String("Kill")) {
                        a->trigger();
                        return;
                    }
                }
                fprintf(stderr, "inject hook: Kill action not found\n");
                app.quit();
            });
            QTimer::singleShot(1300, [&window, &app, injectShot] {
                // t=3.1s: post-dispatch evidence.
                saveImageGrab(&window, injectShot);
                if (auto *console = window.findChild<QPlainTextEdit *>(
                        QStringLiteral("console"))) {
                    const QString text = console->toPlainText();
                    fprintf(stderr, "console echo line present: %d\n",
                            static_cast<int>(text.contains(
                                QLatin1String("> killproc 4321"))));
                    const QStringList lines =
                        text.split(QLatin1Char('\n'));
                    fprintf(stderr, "console tail:\n");
                    for (int i = qMax(0, lines.size() - 8);
                         i < lines.size(); ++i) {
                        fprintf(stderr, "  | %s\n",
                                lines.at(i).toUtf8().constData());
                    }
                }
                if (auto *jobs = window.findChild<QTableWidget *>(
                        QStringLiteral("tasksTable"))) {
                    fprintf(stderr, "jobs rows=%d\n", jobs->rowCount());
                    for (int r = 0; r < jobs->rowCount() && r < 3; ++r) {
                        QStringList cells;
                        for (int c = 0; c < jobs->columnCount(); ++c) {
                            auto *item = jobs->item(r, c);
                            cells << (item ? item->text() : QString());
                        }
                        fprintf(stderr, "  jobs row %d: %s\n", r,
                                cells.join(QStringLiteral(" | "))
                                    .toUtf8()
                                    .constData());
                    }
                }
                app.quit();
            });

            // Open the real context menu: ProcessTree's handler selects
            // the process under the cursor and blocks in menu.exec()
            // until the whole menu -> dialog chain completes.
            QContextMenuEvent ctx(QContextMenuEvent::Mouse, pos,
                                  tree->viewport()->mapToGlobal(pos));
            QApplication::sendEvent(tree->viewport(), &ctx);
        });
    } else if (const QString filesNav = qEnvironmentVariable("HALITE_FILESNAV");
               !filesNav.isEmpty()) {
        // Files-tab navigation verification (the "path clears back to
        // c:\" / "subdirs vanish" regression + one enum_dir per command,
        // dropdown expansions never queue one):
        //   HALITE_FILESNAV=1 HALITE_DEMO=host:port:token \
        //     HALITE_FILESNAV_AGENT=<agent id> QT_QPA_PLATFORM=offscreen \
        //     ./halite_client_headless
        // Drives the Files tab against a simulated implant (the same
        // canned C:\Users\simuser\Desktop tree as /tmp's sim.py). Every
        // dump prints the fetchRequested counter (each emission = one
        // enum_dir dispatch):
        //   0.3s connect; 1.0s select the agent; 1.3s Browse files (the
        //   cwd probe — the ONE dispatch so far); 4.2s dump — the
        //   probe landed, the path box must show the cwd and the file
        //   list its entries, counter 1; 6.8s dump again — nothing may
        //   have changed behind the scenes (the chain reveal is silent:
        //   the greyed levels above the cwd are NOT listed), counter 1;
        //   6.9s click the greyed "Sub2" DROPDOWN (expansion arrow only,
        //   no selection) — counter must STAY 1; 7.2s click the greyed
        //   "Sub1" subfolder ROW (the selection path a click takes) —
        //   counter 2; 9.8s dump — the path box must show Sub1 and the
        //   file list its contents, counter 2; 10.2s click the greyed
        //   "simuser" chain level ROW (a silently revealed stub must
        //   list on selection, again with no cascade) — counter 3;
        //   13.2s dump — the path box shows simuser and the file list
        //   its contents (the Desktop folder row), counter 3.
        // The DB's enum_dir task count must match the counter: 3 (the
        // probe, Sub1, simuser — never Sub2 from the dropdown, never a
        // per-ancestor fetch).
        const QString demo = qEnvironmentVariable("HALITE_DEMO");
        const QString agentId =
            qEnvironmentVariable("HALITE_FILESNAV_AGENT");

        // A big window: the off-screen default viewport is tiny (a few
        // rows), which would confound the rendered= checks with rows
        // simply below the fold.
        window.resize(1600, 1000);

        QTimer::singleShot(300, [&window, demo] {
            // Connect (the same path the login dialog takes).
            demoConnect(window, demo);
        });
        QTimer::singleShot(1000, [&window, &app, agentId] {
            // t=1.0s: the implant on screen.
            if (!perAgentSelectRow(window, agentId)) {
                fprintf(stderr,
                        "filesnav hook: agent row not found '%s'\n",
                        agentId.toUtf8().constData());
                app.quit();
                return;
            }
        });
        QTimer::singleShot(1300, [&window] {
            // t=1.3s: Browse files — the cwd probe goes out.
            // Arm the fetchRequested counter first: every emission is one
            // enum_dir dispatch (the rule under test).
            if (auto *tree = window.findChild<QTreeView *>(
                    QStringLiteral("filesTree"))) {
                if (auto *model = qobject_cast<DirModel *>(tree->model())) {
                    QObject::connect(model, &DirModel::fetchRequested, [] {
                        ++g_filesNavFetchCount;
                    });
                } else {
                    fprintf(stderr,
                            "filesnav hook: no DirModel on filesTree "
                            "at 1.3s\n");
                }
            }
            window.quickActionFiles();
        });
        QTimer::singleShot(4200, [&window] {
            filesNavDump(window, "filesnav[probe-landed]");
        });
        QTimer::singleShot(6800, [&window] {
            filesNavDump(window, "filesnav[background-landed]");
        });
        QTimer::singleShot(6900, [&window, &app] {
            // t=6.9s: click the greyed "Sub2" DROPDOWN —
            // expansion only, no selection. It must NOT queue an
            // enum_dir (the counter stays 1 through the next dumps; the
            // DB never sees Sub2).
            if (!filesNavClickChain(
                    window, {QStringLiteral("C:\\"), QStringLiteral("Users"),
                             QStringLiteral("simuser"),
                             QStringLiteral("Desktop"),
                             QStringLiteral("Sub2")},
                    /*selectRow=*/false)) {
                filesNavDump(window, "filesnav[no-sub2]");
                app.quit();
                return;
            }
            fprintf(stderr, "filesnav hook: clicked Sub2 dropdown\n");
        });
        QTimer::singleShot(7200, [&window, &app] {
            // t=7.2s: click the greyed "Sub1" subfolder in the directory
            // browser (the selection path a click takes).
            if (!filesNavClickChain(
                    window, {QStringLiteral("C:\\"), QStringLiteral("Users"),
                             QStringLiteral("simuser"),
                             QStringLiteral("Desktop"),
                             QStringLiteral("Sub1")})) {
                filesNavDump(window, "filesnav[no-sub1]");
                app.quit();
                return;
            }
            fprintf(stderr, "filesnav hook: clicked Sub1\n");
        });
        QTimer::singleShot(9800, [&window] {
            filesNavDump(window, "filesnav[subfolder-open]");
        });
        QTimer::singleShot(10200, [&window, &app] {
            // t=10.2s: click the greyed "simuser" chain level — a
            // silently revealed stub lists on selection (one enum_dir),
            // with no per-ancestor cascade.
            if (!filesNavClickChain(window, {QStringLiteral("C:\\"),
                                             QStringLiteral("Users"),
                                             QStringLiteral("simuser")})) {
                filesNavDump(window, "filesnav[no-simuser]");
                app.quit();
                return;
            }
            fprintf(stderr, "filesnav hook: clicked simuser\n");
        });
        QTimer::singleShot(13200, [&window, &app] {
            filesNavDump(window, "filesnav[marked-level-open]");
            app.quit();
        });
    } else if (!qEnvironmentVariableIsEmpty("HALITE_SEENAGE")) {
        // "Last seen" seconds-counter + "Last seen date" verification:
        //   HALITE_SEENAGE=1 HALITE_DEMO=host:port:token \
        //     QT_QPA_PLATFORM=offscreen ./halite_client_headless
        // Dumps the agents table's Listener (column 7), Last seen counter
        // (column 10) and Last seen date (column 11) twice, ~2.3s apart:
        // the counter must tick up between the dumps, the date must stay
        // put, and a never-checked-in agent must read "(pending)" / "-".
        // (The columns shifted when PID/Via landed — the old dump read
        // 6/8/9 and labeled them listener/lastseen/date.)
        const QString demo = qEnvironmentVariable("HALITE_DEMO");

        auto dumpSeen = [&window](const char *phase) {
            auto *table = window.findChild<QTableWidget *>(
                QStringLiteral("agentsTable"));
            if (!table) {
                fprintf(stderr, "%s: agentsTable not found\n", phase);
                return;
            }
            fprintf(stderr, "%s headers: col7='%s' col10='%s' col11='%s'\n",
                    phase,
                    table->horizontalHeaderItem(7)
                        ? table->horizontalHeaderItem(7)->text().toUtf8().constData()
                        : "?",
                    table->horizontalHeaderItem(10)
                        ? table->horizontalHeaderItem(10)->text().toUtf8().constData()
                        : "?",
                    table->horizontalHeaderItem(11)
                        ? table->horizontalHeaderItem(11)->text().toUtf8().constData()
                        : "?");
            for (int r = 0; r < table->rowCount(); ++r) {
                auto *idItem = table->item(r, 0);
                auto *listenerItem = table->item(r, 7);
                auto *ageItem = table->item(r, 10);
                auto *dateItem = table->item(r, 11);
                fprintf(stderr,
                        "%s row %d: id='%s' listener='%s' lastseen='%s' "
                        "date='%s'\n",
                        phase, r,
                        idItem ? idItem->text().toUtf8().constData() : "?",
                        listenerItem ? listenerItem->text().toUtf8().constData()
                                     : "?",
                        ageItem ? ageItem->text().toUtf8().constData() : "?",
                        dateItem ? dateItem->text().toUtf8().constData() : "?");
            }
            fflush(stderr);
        };

        QTimer::singleShot(300, [&window, demo] {
            demoConnect(window, demo);
        });
        QTimer::singleShot(1500, [&window, dumpSeen] {
            dumpSeen("t=1.5s");
        });
        QTimer::singleShot(3800, [&window, &app, dumpSeen] {
            dumpSeen("t=3.8s");
            app.quit();
        });
    } else if (const QString detachShot = qEnvironmentVariable("HALITE_DETACH_SHOT");
               !detachShot.isEmpty()) {
        // Detach/re-dock verification for the detachable tabs:
        //   HALITE_DETACH_SHOT=/tmp/detach QT_QPA_PLATFORM=offscreen \
        //     ./halite_client_headless
        // Detaches the Jobs tab and the Agents tab (index 0 since the
        // agents list moved into the tab bar), screenshots the main
        // window and every floating pane window, then closes the floating
        // windows (which re-docks the tabs) and screenshots again. Text
        // evidence: the tab list before/after.
        auto listTabs = [&window] {
            QStringList names;
            if (auto *tabs = window.findChild<QTabWidget *>()) {
                for (int i = 0; i < tabs->count(); ++i) {
                    names << tabs->tabText(i);
                }
            }
            return names;
        };
        QTimer::singleShot(200, [&window, listTabs] {
            window.detachTabAt(2); // Jobs (Event log sits at index 1)
            window.detachTabAt(0); // Agents
            fprintf(stderr, "tabs after detach: %s\n",
                    listTabs().join(", ").toUtf8().constData());
        });
        QTimer::singleShot(800, [&window, &app, path = detachShot] {
            saveImageGrab(&window, path + ".main-detached.png");
            for (QWidget *w : QApplication::topLevelWidgets()) {
                if (w != &window && w->isVisible()) {
                    saveImageGrab(w, 
                        path + "." + w->windowTitle() + "-detached.png");
                    // Widget-tree probe: a re-parented tab page can stay
                    // explicitly hidden (the tab stack hid it), which makes
                    // the floating window render an empty pane.
                    fprintf(stderr, "floating window '%s' size %dx%d\n",
                            w->windowTitle().toUtf8().constData(),
                            w->width(), w->height());
                    const auto kids = w->findChildren<QWidget *>();
                    for (QWidget *child : kids) {
                        if (child->parentWidget() != w) {
                            continue;
                        }
                        fprintf(stderr, "  pane '%s' (%s) vis:%d hidden:%d "
                                        "geo:%dx%d+%d+%d\n",
                                child->objectName().toUtf8().constData(),
                                child->metaObject()->className(),
                                static_cast<int>(child->isVisible()),
                                static_cast<int>(child->isHidden()),
                                child->width(), child->height(),
                                child->x(), child->y());
                    }
                }
            }
        });
        QTimer::singleShot(1400, [&window, &app, path = detachShot, listTabs] {
            for (QWidget *w : QApplication::topLevelWidgets()) {
                if (w != &window && w->isVisible()) {
                    // Click the floating window's actual × button (the
                    // path a user takes), not close() directly.
                    if (auto *closeButton = w->findChild<QToolButton *>(
                            QStringLiteral("windowClose"))) {
                        closeButton->click();
                    } else {
                        w->close();
                    }
                }
            }
            QTimer::singleShot(300, [&window, &app, path, listTabs] {
                saveImageGrab(&window, path + ".main-redocked.png");
                fprintf(stderr, "tabs after re-dock: %s\n",
                        listTabs().join(", ").toUtf8().constData());
                if (auto *table = window.findChild<QTableWidget *>(
                        QStringLiteral("agentsTable"))) {
                    fprintf(stderr, "agentsTable visible in main window: %d\n",
                            static_cast<int>(table->isVisible()));
                }
                // Re-docked tabs must carry their themed × again (the
                // parked button is re-attached, not a fresh/dangling one).
                if (auto *tabs = window.findChild<QTabWidget *>(
                        QStringLiteral("rightTabs"))) {
                    int themed = 0;
                    for (int i = 0; i < tabs->count(); ++i) {
                        auto *button = qobject_cast<QToolButton *>(
                            tabs->tabBar()->tabButton(i, QTabBar::RightSide));
                        if (button
                            && button->objectName()
                                   == QLatin1String("tabCloseButton")
                            && button->isVisible()) {
                            ++themed;
                        }
                    }
                    fprintf(stderr, "re-docked tabs with visible themed ×: "
                                    "%d/%d\n",
                            themed, tabs->count());
                }
                app.quit();
            });
        });
    } else if (const QString tabTest = qEnvironmentVariable("HALITE_TABTEST");
               !tabTest.isEmpty()) {
        // Closeable-tabs + View-menu verification:
        //   HALITE_TABTEST=/tmp/tabtest QT_QPA_PLATFORM=offscreen \
        //     ./halite_client_headless
        // Clicks the × on the Jobs (main strip) and Screenshots (bottom
        // strip) tabs through the tab bars' close buttons, checks both
        // left the strip and their View toggles unchecked, re-opens each
        // through its toggle, and checks the tab is back at its original
        // slot with the toggle checked again. Saves a window shot and the
        // open View menu for the checkmark/close-button look.
        auto listTabs = [&window](const char *objName) {
            QStringList names;
            if (auto *tabs =
                    window.findChild<QTabWidget *>(QString::fromLatin1(objName))) {
                for (int i = 0; i < tabs->count(); ++i) {
                    names << tabs->tabText(i);
                }
            }
            return names;
        };
        auto findAction = [&window](const QString &text) -> QAction * {
            for (QAction *action : window.menuBar()->findChildren<QAction *>()) {
                if (action->text() == text) {
                    return action;
                }
            }
            return nullptr;
        };
        auto clickClose = [&window](const char *objName, const QString &tabName) {
            auto *tabs =
                window.findChild<QTabWidget *>(QString::fromLatin1(objName));
            if (!tabs) {
                return false;
            }
            for (int i = 0; i < tabs->count(); ++i) {
                if (tabs->tabText(i) == tabName) {
                    if (auto *button = qobject_cast<QAbstractButton *>(
                            tabs->tabBar()->tabButton(i, QTabBar::RightSide))) {
                        button->click();
                        return true;
                    }
                    return false;
                }
            }
            return false;
        };
        // Every docked tab must carry the themed × button — not a stock
        // grey one. Closed tabs park their button hidden inside the bar
        // (reused on re-dock), so unattached buttons are only stray when
        // visible; the bar's scroll buttons are also QToolButtons, so
        // only buttons named tabCloseButton are counted.
        auto checkCloseButtons = [&window](const char *objName) {
            auto *tabs =
                window.findChild<QTabWidget *>(QString::fromLatin1(objName));
            if (!tabs) {
                return;
            }
            QSet<QToolButton *> attached;
            int themed = 0;
            for (int i = 0; i < tabs->count(); ++i) {
                auto *button = qobject_cast<QToolButton *>(
                    tabs->tabBar()->tabButton(i, QTabBar::RightSide));
                if (button
                    && button->objectName() == QLatin1String("tabCloseButton")) {
                    ++themed;
                    attached.insert(button);
                } else {
                    fprintf(stderr, "%s[%s] close button: MISSING/WRONG\n",
                            objName, tabs->tabText(i).toUtf8().constData());
                }
            }
            int parked = 0;
            int stray = 0;
            for (QToolButton *button
                 : tabs->tabBar()->findChildren<QToolButton *>()) {
                if (button->objectName() == QLatin1String("tabCloseButton")
                    && !attached.contains(button)) {
                    if (button->isVisible()) {
                        ++stray;
                        fprintf(stderr, "  stray: vis=1 geo=%dx%d@(%d,%d)\n",
                                button->width(), button->height(), button->x(),
                                button->y());
                    } else {
                        ++parked; // closed tab's button, waiting to be reused
                    }
                }
            }
            fprintf(stderr, "%s: %d/%d themed, %d parked, %d stray\n", objName,
                    themed, tabs->count(), parked, stray);
        };
        QTimer::singleShot(300,
                          [&window, &app, listTabs, clickClose, findAction,
                           checkCloseButtons, path = tabTest] {
            const auto dump = [&listTabs] {
                fprintf(stderr, "rightTabs: %s\n",
                        listTabs("rightTabs").join(", ").toUtf8().constData());
                fprintf(stderr, "bottomTabs: %s\n",
                        listTabs("bottomTabs").join(", ").toUtf8().constData());
            };
            fprintf(stderr, "menu bar:");
            for (QAction *action : window.menuBar()->actions()) {
                fprintf(stderr, " [%s]", action->text().toUtf8().constData());
            }
            fprintf(stderr, "\n");
            dump();

            // Close both tabs through their × buttons.
            const bool jobsClosed = clickClose("rightTabs", QStringLiteral("Jobs"));
            const bool shotsClosed =
                clickClose("bottomTabs", QStringLiteral("Screenshots"));
            fprintf(stderr, "close buttons fired: jobs=%d screenshots=%d\n",
                    static_cast<int>(jobsClosed), static_cast<int>(shotsClosed));
            dump();

            // Checkpoint right after the hide cycle: the closed tabs' ×
            // buttons must be parked (hidden), not stray (visible).
            QApplication::processEvents();
            fprintf(stderr, "-- after close --\n");
            checkCloseButtons("rightTabs");
            checkCloseButtons("bottomTabs");

            // The View toggles must be unchecked for the closed tabs...
            QAction *jobsAction = findAction(QStringLiteral("Jobs"));
            QAction *shotsAction = findAction(QStringLiteral("Screenshots"));
            const auto state = [](QAction *action) {
                return action ? static_cast<int>(action->isChecked()) : -1;
            };
            fprintf(stderr, "toggles after close: Jobs=%d Screenshots=%d "
                            "(expect 0 0)\n",
                    state(jobsAction), state(shotsAction));

            // ...and re-opening through the toggle restores the slot.
            if (jobsAction) {
                jobsAction->trigger();
            }
            if (shotsAction) {
                shotsAction->trigger();
            }
            QApplication::processEvents();
            dump();
            fprintf(stderr, "toggles after reopen: Jobs=%d Screenshots=%d "
                            "(expect 1 1)\n",
                    state(jobsAction), state(shotsAction));
            checkCloseButtons("rightTabs");
            checkCloseButtons("bottomTabs");

            // Visual evidence: the window, then the open View menu.
            saveImageGrab(&window, path + ".main.png");
            if (auto *viewAction = findAction(QStringLiteral("&View"))) {
                if (auto *menu = viewAction->menu()) {
                    menu->popup(window.mapToGlobal(QPoint(10, 10)));
                    QApplication::processEvents();
                    saveImageGrab(menu, path + ".viewmenu.png");
                    menu->close();
                }
            }
            app.quit();
        });
    } else if (const QString eventLogShot =
                   qEnvironmentVariable("HALITE_EVENTLOG_SHOT");
               !eventLogShot.isEmpty()) {
        // Event log tab verification against a live server:
        //   HALITE_EVENTLOG_SHOT=/tmp/eventlog HALITE_DEMO=127.0.0.1:3000:<token> \
        //     QT_QPA_PLATFORM=offscreen ./halite_client_headless
        // Connects (which seeds the tab from the server's persisted audit
        // history and attaches the event hub), switches the main strip to
        // the Event log tab, dumps the buffered rows and saves a shot.
        QTimer::singleShot(300, [&window, &app, path = eventLogShot] {
            const QString demo = qEnvironmentVariable("HALITE_DEMO");
            demoConnect(window, demo);
            // Give the history fetch and the hub attach time to land.
            QTimer::singleShot(1500, [&window, &app, path] {
                auto *tabs = window.findChild<QTabWidget *>(
                    QStringLiteral("rightTabs"));
                for (int i = 0; tabs && i < tabs->count(); ++i) {
                    if (tabs->tabText(i) == QLatin1String("Event log")) {
                        tabs->setCurrentIndex(i);
                        break;
                    }
                }
                QApplication::processEvents();
                auto *table = window.findChild<QTableWidget *>(
                    QStringLiteral("eventLogTable"));
                fprintf(stderr, "event log rows: %d\n",
                        table ? table->rowCount() : -1);
                if (table) {
                    for (int r = 0; r < table->rowCount(); ++r) {
                        QStringList cells;
                        for (int c = 0; c < table->columnCount(); ++c) {
                            auto *item = table->item(r, c);
                            cells << (item ? item->text() : QString());
                        }
                        fprintf(stderr, "  row %d: %s\n", r,
                                cells.join(QLatin1String(" | "))
                                    .toUtf8().constData());
                    }
                }
                saveImageGrab(&window, path + ".png");
                app.quit();
            });
        });
    } else if (const QString graphShot = qEnvironmentVariable("HALITE_GRAPH");
               !graphShot.isEmpty()) {
        // Session graph verification — empty state or against a live server:
        //   HALITE_GRAPH=/tmp/graph HALITE_DEMO=127.0.0.1:3000:<token> \
        //     QT_QPA_PLATFORM=offscreen ./halite_client_headless
        // Without HALITE_DEMO it runs against EMPTY data (no agents or
        // listeners): the graph must render its hint and not crash. With it,
        // connects, switches the main strip to the Graph tab, dumps the
        // node/edge counts, checks the table->graph selection sync, then
        // synthesises a click on a second agent's node and checks the
        // graph->table selection path (the click handler routes through
        // selectAgentRow, so the table's current row must move).
        const QString demo = qEnvironmentVariable("HALITE_DEMO");
        QTimer::singleShot(300, [&window, &app, path = graphShot, demo] {
            demoConnect(window, demo);
            // Give the REST fetches and the hub attach time to land.
            QTimer::singleShot(1500, [&window, &app, path] {
                auto *tabs =
                    window.findChild<QTabWidget *>(QStringLiteral("rightTabs"));
                for (int i = 0; tabs && i < tabs->count(); ++i) {
                    if (tabs->tabText(i) == QLatin1String("Graph")) {
                        tabs->setCurrentIndex(i);
                        break;
                    }
                }
                QApplication::processEvents();
                auto *graph =
                    window.findChild<GraphView *>(QStringLiteral("graphView"));
                if (!graph) {
                    fprintf(stderr, "graph: graphView not found\n");
                    app.quit();
                    return;
                }
                fprintf(stderr, "graph: agents=%d listeners=%d edges=%d\n",
                        graph->agentNodeCount(), graph->listenerNodeCount(),
                        graph->edgeCount());

                auto *table = window.findChild<QTableWidget *>(
                    QStringLiteral("agentsTable"));
                if (table && table->rowCount() > 0) {
                    // table -> graph: selecting a row must light the node up.
                    table->setCurrentCell(0, 0);
                    QApplication::processEvents();
                    auto *firstItem = table->item(0, 0);
                    const QString firstId =
                        firstItem ? firstItem->data(Qt::UserRole).toString()
                                  : QString();
                    fprintf(stderr,
                            "graph: table selected '%s' -> graph selected "
                            "'%s' (match: %d)\n",
                            firstId.toUtf8().constData(),
                            graph->selectedAgent().toUtf8().constData(),
                            static_cast<int>(graph->selectedAgent() == firstId));

                    // graph -> table: synthesise a click on another agent's
                    // node; the handler funnels through selectAgentRow, so
                    // the table's current row must move to that implant.
                    if (table->rowCount() > 1) {
                        auto *otherItem = table->item(1, 0);
                        const QString otherId = otherItem
                            ? otherItem->data(Qt::UserRole).toString()
                            : QString();
                        const QPoint viewPos =
                            graph->mapFromScene(graph->agentNodePos(otherId).toPoint());
                        const QPoint globalPos =
                            graph->viewport()->mapToGlobal(viewPos);
                        QMouseEvent press(QEvent::MouseButtonPress,
                                          QPointF(viewPos), globalPos,
                                          Qt::LeftButton, Qt::LeftButton,
                                          Qt::NoModifier);
                        QApplication::sendEvent(graph->viewport(), &press);
                        QMouseEvent release(QEvent::MouseButtonRelease,
                                            QPointF(viewPos), globalPos,
                                            Qt::LeftButton, Qt::NoButton,
                                            Qt::NoModifier);
                        QApplication::sendEvent(graph->viewport(), &release);
                        QApplication::processEvents();
                        const int currentRow = table->currentRow();
                        auto *currentItem =
                            currentRow >= 0 ? table->item(currentRow, 0) : nullptr;
                        const QString currentId =
                            currentItem
                                ? currentItem->data(Qt::UserRole).toString()
                                : QString();
                        fprintf(stderr,
                                "graph: clicked node '%s' -> table selected "
                                "'%s' (match: %d)\n",
                                otherId.toUtf8().constData(),
                                currentId.toUtf8().constData(),
                                static_cast<int>(currentId == otherId));
                    }
                }
                saveImageGrab(&window, path + ".png");
                app.quit();
            });
        });
    } else if (const QString docsShot = qEnvironmentVariable("HALITE_DOCS_SHOT");
               !docsShot.isEmpty()) {
        // Docs dialog verification (no server needed):
        //   HALITE_DOCS_SHOT=/tmp/docs QT_QPA_PLATFORM=offscreen \
        //     ./halite_client_headless
        // Drives the Docs menu's REAL "How Halite works..." action:
        // dumps the topic list, switches to the Pivot beacons topic
        // (proving the content pane follows the selection) and grabs
        // the dialog. The dialog is modal, so the inspect+grab+close
        // timer is armed BEFORE the action's exec() runs — it fires
        // inside the dialog's own event loop (the same shape as the
        // sleep quick-action hook).
        QTimer::singleShot(300, [&window, &app, path = docsShot] {
            QAction *howAction = nullptr;
            const auto actions = window.findChildren<QAction *>();
            for (QAction *action : actions) {
                if (action->text() ==
                    QLatin1String("How Halite works...")) {
                    howAction = action;
                    break;
                }
            }
            if (!howAction) {
                fprintf(stderr, "docs hook: menu action not found\n");
                app.quit();
                return;
            }
            QTimer::singleShot(400, [&app, path] {
                auto *dialog = qobject_cast<DocsDialog *>(
                    QApplication::activeModalWidget());
                if (!dialog) {
                    fprintf(stderr, "docs hook: no modal dialog up\n");
                    app.quit();
                    return;
                }
                const QStringList titles = dialog->topicTitles();
                fprintf(stderr, "docs hook: %d topics\n", titles.size());
                for (const QString &title : titles) {
                    fprintf(stderr, "  topic: %s\n",
                            title.toUtf8().constData());
                }
                // The pivot how-to is the headline topic: switching to
                // it must swap the pane's content.
                dialog->showTopic(DocsDialog::kPivot);
                QApplication::processEvents();
                const QString pivotText = dialog->currentText();
                fprintf(stderr,
                        "docs hook: pivot topic (%d chars) starts: %s\n",
                        pivotText.size(),
                        pivotText.section(QLatin1Char('\n'), 0, 0)
                            .toUtf8().constData());
                // Fenced code blocks must PARSE, not leak: no
                // triple-backtick residue in the rendered plain text
                // (the pivot topic's step 1 carries a fenced command).
                fprintf(stderr, "docs hook: pivot fence residue: %d\n",
                        pivotText.count(QLatin1String("```")));
                saveImageGrab(dialog, path + ".png");
                // The command reference topic wraps the shared help
                // table in a fenced block: it must render (the table's
                // pivot row present, no fence residue).
                dialog->showTopic(DocsDialog::kCommandReference);
                QApplication::processEvents();
                const QString commandsText = dialog->currentText();
                fprintf(stderr,
                        "docs hook: command reference (%d chars, "
                        "pivot row: %d, fence residue: %d)\n",
                        commandsText.size(),
                        static_cast<int>(commandsText.contains(
                            QLatin1String("pivot <port>"))),
                        commandsText.count(QLatin1String("```")));
                // The heading theme pass: the overview's H1 must carry
                // the palette's heading accent (kLightCyan #7df9ff).
                dialog->showTopic(DocsDialog::kOverview);
                QApplication::processEvents();
                // The heading theme pass merges the accent onto the
                // heading text's char format; the document's HTML
                // serialization is the readable proof (the layout's
                // override ranges do not expose it).
                if (auto *browser = dialog->findChild<QTextBrowser *>(
                        QStringLiteral("docsContent"))) {
                    const QString html = browser->document()->toHtml();
                    fprintf(stderr,
                            "docs hook: h1 accent (#7df9ff) in html: %d "
                            "(want 1)\n",
                            int(html.contains(QLatin1String("#7df9ff"))));
                }
                dialog->close();
            });
            howAction->trigger(); // blocks in exec() until the timer closes it
            // The dialog's exec() is a NESTED loop — close() only ends
            // that one. The hook is done: leave the main loop too (the
            // other hooks quit the same way from their timers).
            app.quit();
        });
    } else {
        return loginHook;
    }

    return true;
}

// The driver's entry point: the same chrome as the production client
// (src/main.cpp), then the requested verification hooks — or, with no
// HALITE_* variable set, the production login flow.
int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("Halite client"));
    QApplication::setOrganizationName(QStringLiteral("Halite"));

    // Fusion gives a consistent baseline for the neon stylesheet.
    QApplication::setStyle(QStyleFactory::create(QStringLiteral("Fusion")));
    app.setDesktopFileName(QStringLiteral("halite_client"));
    app.setWindowIcon(QIcon(QStringLiteral(":/assets/halite_client.svg")));
    app.setStyleSheet(cyberThemeQss());

    MainWindow window;
    // The hooks grab the window and read laid-out geometry (visualRect,
    // viewport sizes), so it is shown BEFORE they are armed; the
    // FILESNAV hook resizes it to what its rendered-row checks need.
    window.resize(1240, 760);
    window.show();
    if (!startHooks(app, window)) {
        // No verification hook requested: the production login flow.
        LoginDialog login;
        if (login.exec() != QDialog::Accepted) {
            return 0;
        }
        window.applyLogin(login.url(), login.username(), login.apiKey());
    }

    const int rc = app.exec();
    // Hook failures (failed screenshot saves, malformed HALITE_* input,
    // a failed login attempt) make the run's exit status non-zero
    // (audit §7.5: an empty or failed run used to look successful).
    if (g_hookFailures != 0) {
        fprintf(stderr, "headless: %d hook failure(s)\n", g_hookFailures);
        return rc != 0 ? rc : 1;
    }
    return rc;
}
