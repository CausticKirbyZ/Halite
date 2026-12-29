#pragma once

#include <QHash>
#include <QPoint>
#include <QString>
#include <QVector>
#include <QWidget>

class QLineEdit;
class QStandardItemModel;
class QLabel;
class QPushButton;
class QTreeView;

/* One parsed `ps` row (see ProcessTree::ingestPs). The snapshot is kept
 * around so the search box can rebuild the tree without re-parsing.
 * bits/user/integrity/container/protection degrade to "-" when the
 * implant could not read them (older implants, or a process we could
 * not open). */
struct PsProcess {
    qint64 pid = 0;
    qint64 ppid = 0;
    qint64 sess = 0;
    QString bits;      // "x86"/"x64" process bitness (older implants: "-")
    QString user;      // "DOMAIN\account" of the process token
    QString integrity; // Untrusted/Low/Medium/High/System/...
    QString container; // "-" or "AppContainer (S-1-16-<rid>)" (sandboxed
                       // UWP/browser processes; older implants: "-")
    QString protection; // "-", antimalware-light, winTcb, ppl, protected
    QString name;
};

/*
 * Process hierarchy per implant (the "Processes" tab of the bottom pane).
 * Built from each implant's `ps` output — a tab-separated
 * PID/PPID/SESS/USER/INTEGRITY/CONTAINER/PROTECTION/BITS/NAME table (the
 * older column-count and whitespace-padded PID/PPID/SESS/NAME formats are
 * still accepted; their BITS/CONTAINER degrade to "-") — with
 * the PPID column reconstructed into a real tree (processes whose parent is
 * not in the snapshot, and pid 0, stay at the top level). State is kept
 * PER AGENT: switching implants swaps in that implant's last `ps` snapshot
 * (and its search text), and results completing for a background implant
 * are cached there until it is selected again. Refresh re-dispatches `ps`;
 * results are fed in through ingestPs as they complete. The search box
 * filters the tree by name/pid/ppid: matches keep their place in the
 * hierarchy, and the parents above a match stay visible (dimmed) for
 * context.
 */
class ProcessTree : public QWidget
{
    Q_OBJECT
public:
    explicit ProcessTree(QWidget *parent = nullptr);

    // Scope the tree to an implant: shows that implant's cached snapshot
    // (empty-state hint when it never ran `ps`) and restores its search
    // text. Calling it again with the same id only refreshes the label
    // and the empty-state hint (which names the implant), so the
    // agent-detail arrival can hand over the real name without dropping
    // the tree. Empty id = no agent selected.
    void setAgent(const QString &agentId, const QString &displayName);

    // The implant the tree is scoped to ("" = none): the window's Refresh
    // wiring dispatches `ps` to THIS implant, not to whatever happens to
    // be selected (audit §3.3).
    QString agentId() const { return m_agentId; }

    // Drop every scrap of state for an implant (agent deleted); resets
    // the view when it was the one on screen.
    void dropAgent(const QString &agentId);

    // Every implant with a cached snapshot (a session reset drops them
    // all).
    QStringList cachedAgents() const { return m_snapshots.keys(); }

    // Parse `ps` stdout belonging to *agentId* into its cache. Returns the
    // number of processes parsed (0 = nothing usable was found). The view
    // rebuilds only while that implant is the one on screen.
    int ingestPs(const QString &agentId, const QString &psText);

signals:
    void refreshRequested();
    // Right-click on a process row → "Inject" submenu: the operator picked
    // a technique; pid is the row's process id (the dialog prefills it).
    // *agentId* is the implant the tree belongs to — the window routes
    // the action to THAT implant even if the selection moved while the
    // dialog was open (audit §3.3).
    void injectRequested(const QString &method, qint64 pid,
                         const QString &agentId);
    // Right-click on a process row → "Steal Token": duplicate that
    // process's token into the implant's vault (token steal).
    void stealTokenRequested(qint64 pid, const QString &agentId);
    // Right-click on a process row → "Kill": terminate that process.
    void killRequested(qint64 pid, const QString &agentId);

private:
    // Rebuild the view from m_procs with the current search text applied.
    void rebuildTree();
    // Remember the search box text for the agent currently on screen.
    void onSearchChanged();
    // Right-click handler: "Inject" submenu + "Steal Token"/"Kill" over
    // the row under the cursor.
    void onTreeContextMenu(const QPoint &pos);

    QStandardItemModel *m_model;
    QTreeView *m_tree;
    QLabel *m_emptyLabel; // centered hint shown in the tree's slot while
                          // the snapshot is empty (the tree hides then)
    QPushButton *m_refreshButton;
    QPushButton *m_expandButton;
    QLineEdit *m_searchBox;
    QLabel *m_agentLabel;
    // Global expand/collapse state for the whole tree (the view starts
    // fully expanded; the toolbar button flips it). rebuildTree() wipes
    // the view's expansion state, so it re-applies this after every
    // rebuild — searching or refreshing keeps the operator's choice.
    bool m_expandAll = true;
    QString m_agentId;              // implant the view is scoped to
    QString m_agentName;            // its display name (label / empty state)
    QVector<PsProcess> m_procs;     // its snapshot (filtering re-reads it)
    // Per-agent state, kept across selection switches.
    QHash<QString, QVector<PsProcess>> m_snapshots;
    QHash<QString, QString> m_searches;
};