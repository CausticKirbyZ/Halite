#include "processtree.h"

#include "uifmt.h"

#include <QBitArray>
#include <QHash>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPalette>
#include <QPushButton>
#include <QStandardItem>
#include <QStandardItemModel>
#include <QTreeView>
#include <QVBoxLayout>

// The "Inject" submenu's techniques (mirrors INJECT_METHODS in the
// server's models.cr): display label + the method id the inject task
// carries.
static const struct {
    const char *label;
    const char *method;
} kInjectMethods[] = {
    {"CreateRemoteThread", "createremotethread"},
    {"APC", "apc"},
    {"Process hollowing", "processhollowing"},
    {"Thread hijack", "threadhijack"},
};

ProcessTree::ProcessTree(QWidget *parent) : QWidget(parent)
{
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(4);

    auto *toolbar = new QHBoxLayout;
    m_refreshButton = new QPushButton(QStringLiteral("Refresh"));
    m_refreshButton->setObjectName(QStringLiteral("processRefreshButton"));
    m_refreshButton->setToolTip(QStringLiteral(
        "Run `ps` on the selected implant and rebuild the tree"));
    m_refreshButton->setEnabled(false);
    m_expandButton = new QPushButton(QStringLiteral("Collapse All"));
    m_expandButton->setObjectName(QStringLiteral("processExpandButton"));
    // The tree starts fully expanded, so the button's label says what
    // clicking it will do next; it flips on every press.
    m_expandButton->setToolTip(QStringLiteral(
        "Expand or collapse every process row.\n"
        "The tree starts fully expanded; rebuilds (search, refresh, "
        "agent switch) keep this state."));
    m_searchBox = new QLineEdit;
    m_searchBox->setObjectName(QStringLiteral("processSearchBox"));
    m_searchBox->setPlaceholderText(
        QStringLiteral("Search name / pid / ppid"));
    m_searchBox->setClearButtonEnabled(true);
    m_searchBox->setMinimumWidth(200);
    m_searchBox->setToolTip(QStringLiteral(
        "Filter the tree by process name, pid or ppid (case-insensitive).\n"
        "Matches keep their place in the hierarchy; the parents above a "
        "match stay visible (dimmed) for context."));
    m_agentLabel = new QLabel(noAgentSelectedText());
    m_agentLabel->setObjectName(QStringLiteral("processAgentLabel"));
    // Implant names are not HTML-safe (audit §6.10): plain text only.
    m_agentLabel->setTextFormat(Qt::PlainText);
    toolbar->addWidget(m_refreshButton);
    toolbar->addWidget(m_expandButton);
    toolbar->addWidget(m_searchBox, 1);
    toolbar->addWidget(m_agentLabel);
    layout->addLayout(toolbar);

    m_model = new QStandardItemModel(0, 9, this);
    m_model->setHorizontalHeaderLabels({QStringLiteral("Name"),
                                        QStringLiteral("PID"),
                                        QStringLiteral("PPID"),
                                        QStringLiteral("Session"),
                                        QStringLiteral("Bits"),
                                        QStringLiteral("User"),
                                        QStringLiteral("Integrity"),
                                        QStringLiteral("Container"),
                                        QStringLiteral("Protection")});
    m_tree = new QTreeView;
    m_tree->setObjectName(QStringLiteral("processTreeView"));
    m_tree->setModel(m_model);
    m_tree->setSortingEnabled(true); // per level; implant order is lost but
                                     // the hierarchy is what matters here
    m_tree->setAlternatingRowColors(true);
    m_tree->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_tree->setContextMenuPolicy(Qt::CustomContextMenu);
    m_tree->header()->setStretchLastSection(true);
    m_tree->setColumnWidth(0, 320);
    m_tree->setColumnWidth(4, 60);  // Bits: "x86"/"x64" is short
    m_tree->setColumnWidth(5, 200); // User: DOMAIN\account names run long
    m_tree->setColumnWidth(7, 220); // Container: SIDs run long
    layout->addWidget(m_tree, 1);

    // The empty state takes the tree's slot (a QTreeView has no spanning
    // hint row, so the tree hides while the centered hint shows — the
    // Screenshots gallery's canvas gets the same treatment).
    m_emptyLabel = new QLabel;
    m_emptyLabel->setObjectName(QStringLiteral("processEmptyLabel"));
    m_emptyLabel->setAlignment(Qt::AlignCenter);
    layout->addWidget(m_emptyLabel, 1);

    connect(m_refreshButton, &QPushButton::clicked, this,
            &ProcessTree::refreshRequested);
    connect(m_expandButton, &QPushButton::clicked, this, [this]() {
        m_expandAll = !m_expandAll;
        if (m_expandAll) {
            m_tree->expandAll();
            m_expandButton->setText(QStringLiteral("Collapse All"));
        } else {
            m_tree->collapseAll();
            m_expandButton->setText(QStringLiteral("Expand All"));
        }
    });
    connect(m_searchBox, &QLineEdit::textChanged, this,
            &ProcessTree::onSearchChanged);
    connect(m_tree, &QTreeView::customContextMenuRequested, this,
            &ProcessTree::onTreeContextMenu);

    rebuildTree(); // empty-state hint until an agent is selected
}

void ProcessTree::setAgent(const QString &agentId, const QString &displayName)
{
    const bool switched = agentId != m_agentId;
    if (switched) {
        // Park the outgoing agent's search text, then restore this one's.
        if (!m_agentId.isEmpty()) {
            m_searches.insert(m_agentId, m_searchBox->text());
        }
        m_agentId = agentId;
        m_searchBox->blockSignals(true);
        m_searchBox->setText(m_searches.value(agentId));
        m_searchBox->blockSignals(false);
        // The cached snapshot (empty when the implant never ran ps).
        m_procs = m_snapshots.value(agentId);
    }
    // Assign the name BEFORE any rebuild: the empty state names the
    // implant, so rebuilding first would leak the previous agent's name
    // into the new one's hint.
    m_agentName = displayName;
    m_agentLabel->setText(agentId.isEmpty()
                              ? noAgentSelectedText()
                              : agentDisplayText(agentId, displayName));
    m_refreshButton->setEnabled(!agentId.isEmpty());
    // Rebuild when the selected implant changed, and while the empty
    // state is showing because it names the implant — that also covers a
    // display name arriving for the implant already on screen. A
    // populated tree ignores the name.
    if (switched || m_procs.isEmpty()) {
        rebuildTree();
    }
}

void ProcessTree::dropAgent(const QString &agentId)
{
    // Swap off first: setAgent parks the dying agent's search text, which
    // the removals below then drop with it.
    if (agentId == m_agentId) {
        setAgent(QString(), QString());
    }
    m_snapshots.remove(agentId);
    m_searches.remove(agentId);
}

void ProcessTree::onSearchChanged()
{
    if (!m_agentId.isEmpty()) {
        m_searches.insert(m_agentId, m_searchBox->text());
    }
    rebuildTree();
}

int ProcessTree::ingestPs(const QString &agentId, const QString &psText)
{
    if (qEnvironmentVariableIsSet("HALITE_TRACE_FETCH")) {
        fprintf(stderr, "TRACE ingestPs agent=%s text %d bytes, %d lines\n",
                agentId.toUtf8().constData(),
                static_cast<int>(psText.toUtf8().size()),
                psText.split(QLatin1Char('\n')).size());
    }
    QVector<PsProcess> procs;

    // Four row formats are accepted. Current implants emit a
    // tab-separated PID/PPID/SESS/USER/INTEGRITY/CONTAINER/PROTECTION/
    // BITS/NAME row — tab-delimited because USER ("NT AUTHORITY\SYSTEM")
    // and NAME can both contain spaces, which would make whitespace
    // tokens ambiguous. Older implants emit the same table without the
    // trailing BITS column (8 columns), or without CONTAINER and BITS
    // (7 columns); the column count tells them apart and their missing
    // columns degrade to "-". Oldest still emit the legacy whitespace-
    // padded PID/PPID/SESS/NAME table; there the name is the rest of the
    // line and the enrichment columns degrade to "-". A header or junk
    // line simply fails the numeric parse and is skipped.
    const QStringList lines = psText.split(QLatin1Char('\n'));
    for (const QString &rawLine : lines) {
        // Only the carriage return is stripped up front (audit §6.12):
        // trimmed() also removes the TRAILING TAB of a current-format row
        // whose NAME is empty, collapsing it to eight columns so the
        // parser read the BITS column as the process name.
        const QString line =
            rawLine.endsWith(QLatin1Char('\r')) ? rawLine.chopped(1) : rawLine;
        if (line.isEmpty()) {
            continue;
        }
        if (line.contains(QLatin1Char('\t'))) {
            const QStringList cols = line.split(QLatin1Char('\t'));
            if (cols.size() < 7) {
                continue;
            }
            // PID/PPID/SESS are u32 on the wire (the implant writes them
            // with "%lu"); a value outside the range is a malformed row,
            // not a pid the server would accept (audit §6.5 — the old
            // parser took any positive qint64 and the wire's to_u32!
            // wrapped it onto a different process).
            auto parseId = [](const QString &text) -> qint64 {
                bool ok = false;
                const qint64 value = text.toLongLong(&ok);
                if (!ok || value < 0 || value > 4294967295LL) {
                    return -1;
                }
                return value;
            };
            const qint64 pid = parseId(cols.at(0));
            if (pid < 0) {
                continue; // header or not a data row
            }
            const qint64 ppid = parseId(cols.at(1));
            if (ppid < 0) {
                continue;
            }
            const qint64 sess = parseId(cols.at(2));
            if (sess < 0) {
                continue;
            }
            // USER/INTEGRITY ride at columns 3/4 in every tab format; the
            // tail (CONTAINER/BITS/NAME) differs by column count.
            if (cols.size() >= 9) {
                // Current format: CONTAINER and BITS both present. An
                // empty NAME is a real (if rare) row, not a parse
                // failure — only a missing column is.
                const QString name = cols.at(8);
                procs.append(PsProcess{pid, ppid, sess, cols.at(7),
                                       cols.at(3), cols.at(4), cols.at(5),
                                       cols.at(6), name});
            } else if (cols.size() == 8) {
                // Previous format: no BITS column.
                const QString name = cols.at(7);
                procs.append(PsProcess{pid, ppid, sess, QStringLiteral("-"),
                                       cols.at(3), cols.at(4), cols.at(5),
                                       cols.at(6), name});
            } else {
                // Older 7-column format: no CONTAINER or BITS column.
                const QString name = cols.at(6);
                procs.append(PsProcess{pid, ppid, sess, QStringLiteral("-"),
                                       cols.at(3), cols.at(4),
                                       QStringLiteral("-"), cols.at(5),
                                       name});
            }
            continue;
        }
        // Legacy whitespace-padded format: trimming IS correct here (the
        // name is the rest of the line and leading/trailing spaces are
        // not significant).
        const QString trimmed = line.trimmed();
        if (trimmed.isEmpty()) {
            continue;
        }
        int pos = 0;
        auto token = [&trimmed, &pos]() -> QString {
            while (pos < trimmed.size() && trimmed.at(pos).isSpace()) {
                ++pos;
            }
            const int start = pos;
            while (pos < trimmed.size() && !trimmed.at(pos).isSpace()) {
                ++pos;
            }
            return trimmed.mid(start, pos - start);
        };
        bool ok = false;
        const qint64 pid = token().toLongLong(&ok);
        if (!ok || pid < 0 || pid > 4294967295LL) {
            continue; // header or not a data row
        }
        const qint64 ppid = token().toLongLong(&ok);
        if (!ok || ppid < 0 || ppid > 4294967295LL) {
            continue;
        }
        const qint64 sess = token().toLongLong(&ok);
        if (!ok || sess < 0 || sess > 4294967295LL) {
            continue;
        }
        // The name is the rest of the line (exe names may contain spaces).
        while (pos < trimmed.size() && trimmed.at(pos).isSpace()) {
            ++pos;
        }
        const QString name = trimmed.mid(pos);
        if (name.isEmpty()) {
            continue; // junk row: no name to show
        }
        // Legacy rows carry no bits/user/integrity/container/protection
        // data.
        procs.append(PsProcess{pid, ppid, sess, QStringLiteral("-"),
                               QStringLiteral("-"), QStringLiteral("-"),
                               QStringLiteral("-"), QStringLiteral("-"),
                               name});
    }

    // Cache under the owning agent; the view only rebuilds while that
    // implant is the one on screen (a background result waits in its
    // snapshot until the operator selects it again). An EMPTY parse over
    // a non-empty cached snapshot keeps the old one: a truncated/failed
    // ps must not replace the last good tree with zero rows (audit
    // §2.3/§6.12 — a genuinely empty process list on Windows is not a
    // real state).
    if (procs.isEmpty() && m_snapshots.contains(agentId) &&
        !m_snapshots.value(agentId).isEmpty()) {
        return 0;
    }
    m_snapshots.insert(agentId, procs);
    if (agentId == m_agentId) {
        m_procs = procs;
        rebuildTree();
    }
    return procs.size();
}

void ProcessTree::rebuildTree()
{
    m_model->removeRows(0, m_model->rowCount());
    if (m_procs.isEmpty()) {
        // The visible empty state in the tree's slot: the shared hint
        // (no-selection keys off the id alone; an implant without a
        // display name still gets its id, never "no agent selected").
        m_emptyLabel->setText(agentEmptyStateText(
            m_agentId, m_agentName, QStringLiteral("processes"),
            QStringLiteral("run the ps task on it")));
        m_tree->setVisible(false);
        m_emptyLabel->setVisible(true);
        return;
    }
    m_tree->setVisible(true);
    m_emptyLabel->setVisible(false);

    const QString filter = m_searchBox->text().trimmed();

    // pid -> first row with that pid (first snapshot wins).
    QHash<qint64, int> rowByPid;
    for (int i = 0; i < m_procs.size(); ++i) {
        if (!rowByPid.contains(m_procs.at(i).pid)) {
            rowByPid.insert(m_procs.at(i).pid, i);
        }
    }

    // Which rows to show: every match, plus the ancestor chain above it,
    // so a match keeps its place in the hierarchy (ancestors render
    // dimmed). The walk stops at an already-visible ancestor — its own
    // chain is marked too — and the step cap breaks pid-reuse cycles.
    QBitArray matched(m_procs.size());
    QBitArray visible(m_procs.size());
    for (int i = 0; i < m_procs.size(); ++i) {
        const PsProcess &proc = m_procs.at(i);
        matched.setBit(i, filter.isEmpty() ||
                              proc.name.contains(filter, Qt::CaseInsensitive) ||
                              QString::number(proc.pid).contains(filter) ||
                              QString::number(proc.ppid).contains(filter));
        if (!matched.testBit(i)) {
            continue;
        }
        int cur = i;
        int guard = 0;
        while (cur >= 0 && !visible.testBit(cur) && ++guard <= m_procs.size()) {
            visible.setBit(cur);
            const int parent = rowByPid.value(m_procs.at(cur).ppid, -1);
            cur = (parent >= 0 && parent != cur) ? parent : -1;
        }
    }

    // Build every shown row parentless first, nest the hierarchy, and only
    // finally append the top-level rows to the model. Re-parenting rows
    // that are already inside a QStandardItemModel does NOT move them on
    // Qt 6.12 — parentItem->appendRow() appends an empty duplicate instead
    // — so the tree has to exist before the model sees any of it.
    struct Row {
        QList<QStandardItem *> items; // the nine columns, in order
        QStandardItem *name;          // first column; the row's handle
        int procIndex;                // index into m_procs
    };
    QVector<Row> rows;
    QHash<qint64, int> rowByPidShown; // pid -> shown row index
    const QBrush dim(m_tree->palette().color(QPalette::PlaceholderText));
    for (int i = 0; i < m_procs.size(); ++i) {
        if (!visible.testBit(i)) {
            continue;
        }
        const PsProcess &proc = m_procs.at(i);
        auto *nameItem = new QStandardItem(proc.name);
        auto *pidItem = new QStandardItem(QString::number(proc.pid));
        auto *ppidItem = new QStandardItem(QString::number(proc.ppid));
        auto *sessItem = new QStandardItem(QString::number(proc.sess));
        auto *bitsItem = new QStandardItem(proc.bits);
        auto *userItem = new QStandardItem(proc.user);
        auto *integItem = new QStandardItem(proc.integrity);
        auto *contItem = new QStandardItem(proc.container);
        auto *protItem = new QStandardItem(proc.protection);
        pidItem->setData(proc.pid, Qt::UserRole + 1);
        if (!matched.testBit(i)) {
            // Shown only as the parent chain of a match: dim it.
            nameItem->setForeground(dim);
            pidItem->setForeground(dim);
            ppidItem->setForeground(dim);
            sessItem->setForeground(dim);
            bitsItem->setForeground(dim);
            userItem->setForeground(dim);
            integItem->setForeground(dim);
            contItem->setForeground(dim);
            protItem->setForeground(dim);
        }
        if (!rowByPidShown.contains(proc.pid)) {
            rowByPidShown.insert(proc.pid, rows.size());
        }
        rows.append({{nameItem, pidItem, ppidItem, sessItem, bitsItem,
                      userItem, integItem, contItem, protItem},
                     nameItem, i});
    }

    // Re-parent: every shown process whose parent is shown nests under it
    // (full row, all columns); the rest (orphans, pid 0) stay top level.
    for (int r = 0; r < rows.size(); ++r) {
        const PsProcess &proc = m_procs.at(rows.at(r).procIndex);
        if (proc.ppid == proc.pid) {
            continue;
        }
        const int parentIdx = rowByPidShown.value(proc.ppid, -1);
        if (parentIdx < 0 || parentIdx == r) {
            continue; // parent not shown: orphan, stays top level
        }
        bool cycle = false;
        for (QStandardItem *walk = rows.at(parentIdx).name; walk;
             walk = walk->parent()) {
            if (walk == rows.at(r).name) {
                cycle = true;
                break;
            }
        }
        if (!cycle) {
            rows.at(parentIdx).name->appendRow(rows.at(r).items);
        }
    }

    // Append the top-level rows; every nested row rides along with its
    // ancestor (QStandardItem subtrees move with the model append).
    for (int r = 0; r < rows.size(); ++r) {
        if (!rows.at(r).name->parent()) {
            m_model->appendRow(rows.at(r).items);
        }
    }
    // A fresh model starts fully collapsed; re-apply the operator's
    // global expand/collapse choice so the default (expanded) view —
    // and any Collapse All — survives searching and refreshing.
    if (m_expandAll) {
        m_tree->expandAll();
    }
    if (qEnvironmentVariableIsSet("HALITE_TRACE_FETCH")) {
        fprintf(stderr, "TRACE rebuildTree filter='%s' shown %d of %d procs\n",
                filter.toUtf8().constData(), rows.size(),
                static_cast<int>(m_procs.size()));
    }
}

void ProcessTree::onTreeContextMenu(const QPoint &pos)
{
    // Cobalt Strike style: the menu always applies to the process under
    // the cursor — select it first, then offer inject/steal-token/kill on
    // it. Empty space (or the header) has no pid: no menu.
    const QModelIndex idx = m_tree->indexAt(pos);
    if (!idx.isValid()) {
        return;
    }
    m_tree->setCurrentIndex(idx);
    // The pid rides on the row's PID-column item (rebuildTree stashes it
    // in Qt::UserRole+1); the click may have landed on any column.
    const qint64 pid =
        idx.siblingAtColumn(1).data(Qt::UserRole + 1).toLongLong();
    if (pid <= 0) {
        return;
    }

    QMenu menu(m_tree);
    // The implant the tree belongs to rides every action (audit §3.3):
    // the window routes inject/steal/kill to THIS implant even if the
    // selection moved while the menu/dialog was up.
    const QString agentId = m_agentId;
    auto *inject = menu.addMenu(QStringLiteral("Inject"));
    inject->setToolTip(QStringLiteral(
        "Inject a payload blob into PID %1 on this implant — pick the "
        "technique first").arg(pid));
    for (const auto &technique : kInjectMethods) {
        auto *action = inject->addAction(QString::fromUtf8(technique.label));
        connect(action, &QAction::triggered, this,
                [this, method = QString::fromUtf8(technique.method), pid,
                 agentId]() {
                    emit injectRequested(method, pid, agentId);
                });
    }
    // Steal the process's token into the implant's vault (token steal;
    // the vaulted token can then be impersonated or listed).
    auto *stealAction = menu.addAction(QStringLiteral("Steal Token"));
    stealAction->setToolTip(QStringLiteral(
        "Steal PID %1's token into the implant's token vault (token "
        "steal %1) — impersonate or list it afterwards").arg(pid));
    connect(stealAction, &QAction::triggered, this,
            [this, pid, agentId]() { emit stealTokenRequested(pid, agentId); });
    // Kill the process itself (force-terminate via the implant's shell).
    auto *killAction = menu.addAction(QStringLiteral("Kill"));
    killAction->setToolTip(QStringLiteral(
        "Terminate PID %1 on this implant (WinAPI TerminateProcess)").arg(pid));
    connect(killAction, &QAction::triggered, this,
            [this, pid, agentId]() { emit killRequested(pid, agentId); });
    menu.exec(m_tree->viewport()->mapToGlobal(pos));
}