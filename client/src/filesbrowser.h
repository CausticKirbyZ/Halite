#pragma once

#include <QAbstractItemModel>
#include <QHash>
#include <QJsonObject>
#include <QSet>
#include <QVector>
#include <QWidget>

class QComboBox;
class DirNode;
class QLabel;
class QLineEdit;
class QPushButton;
class QSplitter;
class QTableView;
class QTreeView;

/* One folder/file entry of an enum_dir listing: folders get a row in the
 * directory-browser tree (left pane), files a row in the right-hand file
 * list of their folder. A folder whose listing has not arrived yet
 * (fetched == false) is a "stub": the browser keeps its row visible,
 * greyed out, until the listing lights it up. */
struct DirNode {
    QString name;        // display text
    QString path;        // absolute implant path ("" = the invisible
                         // container root every drive hangs under)
    QString requestedPath; // path sent for the in-flight listing ("" = cwd)
    bool isDir = false;
    bool fetched = false;  // listing arrived (folder "known"; not greyed)
    bool loading = false;  // listing in flight (placeholder row shown)
    bool truncated = false; // the listing hit the server's entry cap: the
                            // folder's contents are a PREFIX, not the whole
                            // directory (surfaced in the file list's folder
                            // label — audit §6.12)
    qint64 size = 0;
    QString modified;
    QString attrs;
    DirNode *parent = nullptr;
    QVector<DirNode *> children;
    ~DirNode() { qDeleteAll(children); }
};

/*
 * Tree model over DirNode nodes with lazy per-folder fetching - the
 * DIRECTORY BROWSER (left pane): files have no tree row at all, they live
 * in the right-hand file list (FileListModel) of the selected folder.
 *
 * The model's single top-level node is an INVISIBLE container root, so
 * the dropdown's top level is the chain of roots/drives browsed so far
 * ("C:\"): expanding a folder reveals its subfolders beneath it, exactly
 * like a file-structure dropdown - but expansion NEVER queues a listing
 * (a greyed stub stays greyed; the view has no fetchMore contract here).
 * The `enum_dir` task goes out when the operator clicks the folder row
 * (selection): startFetch() inserts the placeholder row and emits
 * fetchRequested(path). The window dispatches the task and the result
 * comes back through ingestListing(), which
 * MERGES it in: folder rows the fresh listing still holds are kept (with
 * everything browsed below them), files and vanished folders are
 * replaced. Folders are fetched once per listing (cached); refreshing
 * re-lists a folder through targeted row signals, never a model reset.
 *
 * ensureChain() is the navigation entry point: it finds (or builds) the
 * chain C:\ > Users > op > ... down to a target path, with greyed stub
 * rows for every level whose listing has not arrived. The tree
 * accumulates every branch the operator browsed - navigating never
 * wipes what is already on screen.
 *
 * One model exists per implant (the FilesBrowser keeps them in a hash and
 * attaches only the selected implant's to the view), so each tree keeps
 * its chains and in-flight fetches across selection switches.
 * The agent id travels with the model so a listing completing for a
 * background implant still lands in that implant's tree.
 */
class DirModel : public QAbstractItemModel
{
    Q_OBJECT
public:
    enum { ColumnCount = 1 }; // the directory browser shows names only
    // *agentId* names the implant this tree belongs to ("" = the
    // no-selection placeholder); it labels the model's fetch demand so
    // dispatches and listings route to the right implant.
    //
    // The model's single top-level node is an INVISIBLE container root
    // (the view's root index sits on it, so its children - the drive
    // rows like "C:\" - are the top level of the dropdown).
    explicit DirModel(const QString &agentId, QObject *parent = nullptr);
    ~DirModel() override;

    QString agentId() const { return m_agentId; }

    DirNode *root() const { return m_root; }

    // The resolved session-cwd path of the last cwd listing ("" until
    // one landed); relative path-box entries anchor against it.
    QString cwdPath() const { return m_cwdPath; }

    // Kick off the listing for *node* (placeholder + fetchRequested).
    // No-op when the node is not an unfetched directory.
    void startFetch(DirNode *node);

    // Probe the implant's session cwd (enum_dir with no path). The
    // listing comes back with the resolved absolute path; the entries
    // land under that path's chain in the tree, not under the invisible
    // container. No-op once the cwd has been listed.
    void startCwdFetch();

    // Records the task id a pending listing was dispatched as (the
    // window knows it from the creation reply / hub announcement): the
    // completion then correlates by task id instead of guessing from
    // path suffixes (audit §6.12 — the suffix match could attach a
    // cwd listing to an unrelated relative-path node).
    void noteTaskId(qint64 taskId, const QString &requestedPath);

    // A dispatched listing FAILED (task status != done): clears the
    // node's loading/pending state so Refresh can retry — the old code
    // left the placeholder stuck forever on a failed enumeration
    // (audit §2.3/§6.12).
    void failFetch(qint64 taskId, const QString &requestedPath);

    // The implant changed directory (a successful `cd`): the cached
    // resolved cwd is stale, so relative path-box entries and relative
    // deletes re-anchor at the next probe instead of the old location
    // (audit §6.12).
    void noteCwdChange(const QString &path);

    // Apply a completed enum_dir result's stdout JSON, correlated by
    // *taskId* when known (0 = no correlation: fall back to path
    // matching). Returns a console summary line (empty when the JSON
    // matched no pending fetch).
    QString ingestListing(qint64 taskId, const QString &stdoutJson);

    // Seed a RECORDED listing (session replay: no fetch is in flight for
    // it). The chain down to the resolved path is built and the listing
    // lands on its target as fetched — the same merge semantics as
    // ingestListing, so replays applied oldest-first end up with the
    // newest data winning. Returns the console summary line.
    QString seedListing(const QString &stdoutJson);

    // Re-list *node* (Refresh button): targeted removal of its rows plus
    // a fresh fetch - the rest of the tree (and the view's expanded
    // state) survives; never a model reset.
    void refreshNode(DirNode *node);

    // Find (or build) the chain of folder rows down to *path*: every
    // level whose listing has not arrived is a greyed stub row. Existing
    // listed/stub nodes are reused, so navigating back into an earlier
    // branch never duplicates or wipes it. Returns the target node
    // (never null).
    DirNode *ensureChain(const QString &path);

    // The folder whose file list is on screen (the tree's current
    // selection). When a merge or refresh deletes it (or an ancestor
    // being replaced takes it with it), trackedSelectionLost() lets the
    // browser drop the dangling selection instead of reading freed
    // memory.
    void setTracked(const DirNode *node);

    // Drop a cached node (a `del` task succeeded for it) and delete it.
    // Files carry no tree row, so no row signals fire; the caller
    // refreshes the file list. Returns false when the path matched
    // nothing (stale result).
    bool removeNode(DirNode *node);

    QModelIndex indexFromNode(const DirNode *node) const;
    DirNode *nodeFromIndex(const QModelIndex &index) const;

    // The cached node whose resolved path is *path* (case-insensitive;
    // the whole tree is searched, the invisible container root
    // included). Null when the path was never listed.
    DirNode *nodeForPath(const QString &path);

signals:
    // The view wants a listing for *path* ("" = the implant's session cwd).
    void fetchRequested(const QString &path);
    // A listing landed at *path* with *count* entries (toolbar history).
    void listingArrived(const QString &path, int count);
    // The tracked selection was deleted underneath the browser.
    void trackedSelectionLost();

private:
    // Drop *node* and every descendant from the in-flight map before
    // deleting them: a pending entry pointing at freed memory would
    // crash the next listing match.
    void forgetPending(DirNode *node);
    // True when *node* is *ancestor* itself or inside its subtree.
    static bool contains(const DirNode *ancestor, const DirNode *node);
    // Clear the tracked selection when it is being deleted as part of
    // *container*'s subtree (the browser then drops the dangling file
    // list instead of reading freed memory).
    void dropTrackedIfInside(const DirNode *container);
    // Replace *node*'s listing with the freshly built *incoming* child
    // nodes: folder rows the listing still holds are KEPT (with the
    // browsed subtree below them), files and vanished folders are
    // replaced, new folders join as greyed stubs. Targeted row signals
    // throughout - never a model reset.
    void applyListing(DirNode *node, const QVector<DirNode *> &incoming);
    // The shared landing of a parsed listing on *node* (relocation of a
    // relative stub, fetched marking, merge, console summary) — used by
    // both the live ingest (ingestListing) and the replay seed
    // (seedListing).
    QString landListing(DirNode *node, const QJsonObject &obj,
                        const QString &resolved);
    QModelIndex index(int row, int column,
                      const QModelIndex &parent) const override;
    QModelIndex parent(const QModelIndex &child) const override;
    int rowCount(const QModelIndex &parent) const override;
    int columnCount(const QModelIndex &parent) const override;
    QVariant data(const QModelIndex &index, int role) const override;
    QVariant headerData(int section, Qt::Orientation orientation,
                       int role) const override;
    Qt::ItemFlags flags(const QModelIndex &index) const override;
    bool hasChildren(const QModelIndex &parent) const override;

    DirNode *m_root = nullptr;   // invisible container root (owns everything)
    QHash<QString, DirNode *> m_pending; // requested path -> node awaiting
    // taskId -> node, for listings dispatched with a known task id
    // (noteTaskId); erased when the listing lands or fails.
    QHash<qint64, DirNode *> m_pendingByTask;
    QString m_agentId;           // owning implant ("" = placeholder)
    QString m_cwdPath;           // resolved session cwd ("" until listed)
    bool m_cwdPending = false;   // session-cwd probe in flight
    qint64 m_cwdTaskId = 0;      // the probe's task id, once known
    const DirNode *m_tracked = nullptr; // folder whose file list is shown
};

/*
 * The right-hand file list: the CONTENTS of one folder (the folder
 * selected in the tree) - files AND subfolders - as a flat table (name,
 * size, modified, attrs) in the implant's listing order. The search box
 * filters it by name; double-clicking a folder row navigates into it
 * (the browser's onFileListDoubleClicked). Subfolders the parent's
 * listing revealed but whose own listing has not arrived render GREYED
 * (the tree's "unknown" tone): known to exist, contents unknown. Rows
 * point into the owning DirModel's cached tree (they outlive the view:
 * listings are cached per agent); the browser resets the selection
 * whenever the tree it points into is replaced.
 */
class FileListModel : public QAbstractTableModel
{
    Q_OBJECT
public:
    enum { ColumnCount = 4 };
    explicit FileListModel(QObject *parent = nullptr)
        : QAbstractTableModel(parent)
    {
    }

    // Replace the list (already filtered by the caller; order preserved).
    void setFiles(const QVector<const DirNode *> &files);

    // The node a row shows (null for an out-of-range row): the view's
    // double-click/right-click handlers ask it whether the row is a
    // folder (navigate) or a file (act on it).
    const DirNode *node(int row) const
    {
        return (row >= 0 && row < m_files.size()) ? m_files.at(row) : nullptr;
    }

    int rowCount(const QModelIndex &parent = QModelIndex()) const override;
    int columnCount(const QModelIndex &parent = QModelIndex()) const override;
    QVariant data(const QModelIndex &index, int role) const override;
    QVariant headerData(int section, Qt::Orientation orientation,
                       int role) const override;
    // Header-click sorting (the view calls this when sortingEnabled);
    // setFiles re-applies the current spec so filtering keeps the order.
    void sort(int column, Qt::SortOrder order = Qt::AscendingOrder) override;

private:
    const DirNode *nodeAt(int row) const { return m_files.at(row); }
    void applySort(); // reorder m_files by the current sort spec
    QVector<const DirNode *> m_files;
    int m_sortColumn = -1; // -1: keep the implant's listing order
    Qt::SortOrder m_sortOrder = Qt::AscendingOrder;
};

/*
 * Filesystem browser with one tree PER implant (the "Files" tab of the
 * bottom pane) - two panes in a horizontal splitter:
 *
 *   LEFT: the DIRECTORY BROWSER - a dropdown tree of the file
 *     structure, like the Processes tab: the top level holds the
 *     roots/drives browsed so far ("C:\"), and expanding a folder
 *     lists its subfolders beneath it. Lazy (one `enum_dir` task per
 *     folder); folders whose listing has not arrived are greyed out
 *     ("unknown"); selecting/expanding one fetches it. A re-listing
 *     KEEPS the folder rows the fresh listing still holds, so a chain
 *     the operator navigated through never vanishes.
 *   RIGHT: the FILE LIST - the contents of the folder selected in the
 *     browser (files AND subfolders), as a sortable table (name, size,
 *     modified, attrs), with the search box (name filter) directly
 *     above it. Double-clicking a folder row navigates into it;
 *     right-clicking a file offers download / upload / delete / cat.
 *
 * The path box at the top jumps anywhere: the chain down to the typed
 * path is built (stub rows greyed where nothing is known yet) and the
 * target listed - the rest of the tree is kept, never reset.
 *
 * Switching implants swaps in that implant's tree (with its path
 * history, search text and expanded folders); a listing completing for
 * a background implant lands in its own tree.
 */
class FilesBrowser : public QWidget
{
    Q_OBJECT
public:
    explicit FilesBrowser(QWidget *parent = nullptr);

    // Scope the browser to an implant. The implant's cached tree is
    // swapped in (empty until its first listing arrives); *displayName*
    // labels the toolbar (an empty id falls back to the id itself).
    // autoOpen probes the implant's session cwd when it was never
    // listed — the "Browse files" quick action; without it the tree
    // stays as it was cached. Re-calling with the same id keeps the
    // tree and only refreshes the label (and probes an unlisted cwd).
    void openAgent(const QString &agentId, const QString &displayName,
                   bool autoOpen = false);

    // Toolbar label only (the agent detail arrives after the selection).
    void setAgentName(const QString &displayName);

    // Drop every scrap of state for an implant (agent deleted); resets
    // the view when it was the one on screen.
    void dropAgent(const QString &agentId);

    // Every implant with a cached tree (a session reset drops them all).
    QStringList cachedAgents() const { return m_models.keys(); }

    // Feed a completed enum_dir result's stdout JSON belonging to
    // *agentId* into that implant's tree (even when another implant is
    // on screen). *taskId* correlates the listing with the fetch it
    // answers (0 = no correlation). Returns the console summary line
    // (empty when nothing matched).
    QString ingestResult(const QString &agentId, qint64 taskId,
                         const QString &stdoutJson);

    // A dispatched enum_dir FAILED for *agentId*: clears the pending
    // fetch's loading state so the folder can be retried (audit §6.12).
    void failFetch(const QString &agentId, qint64 taskId,
                   const QString &requestedPath);

    // Records the task id a Files-tab listing was dispatched as, so the
    // completion correlates by id (audit §6.12).
    void noteEnumDirTask(const QString &agentId, qint64 taskId,
                         const QString &requestedPath);

    // A successful `cd` on *agentId*: the tree's cached session cwd is
    // stale; relative entries/deletes re-anchor at the next probe
    // (audit §6.12).
    void noteCwdChange(const QString &agentId, const QString &path);

    // Seed a RECORDED listing for *agentId* (session replay): routes into
    // that implant's cached tree, creating it when the implant was never
    // opened in this run. Oldest-first replay makes newer data win.
    QString seedListing(const QString &agentId, const QString &stdoutJson);

    // A `del` task for *path* finished (deleted = it succeeded): drop the
    // node from that implant's cached tree so the file list stops showing
    // it. No-op when the path is not cached.
    void applyRemoteDelete(const QString &agentId, const QString &path,
                           bool deleted);

signals:
    // Dispatch an enum_dir task for *path* on the implant *agentId* owns
    // ("" = the implant's session cwd).
    void fetchDir(const QString &agentId, const QString &path);
    // File-list right-click actions (the window dispatches the tasks and
    // renders the results; *remoteDir* is the shown folder's path, "" =
    // the implant's session cwd).
    void downloadFile(const QString &agentId, const QString &path);
    void uploadFile(const QString &agentId, const QString &remoteDir);
    void deleteFile(const QString &agentId, const QString &path);
    // "Cat" — print a file's content into the agent's console (the
    // window runs it as the `type` task through the command bar).
    void catFile(const QString &agentId, const QString &path);

private slots:
    void onRefresh();
    void onPathActivated();
    void onSearchChanged();
    void onTreeSelectionChanged();
    void onFileListContextMenu(const QPoint &pos);
    // Double-click on a folder row: navigate into it (the same path as
    // the tree's selection — the folder becomes the shown one).
    void onFileListDoubleClicked(const QModelIndex &index);
    void onListingArrived(const QString &agentId, const QString &path,
                          int count);

private:
    // The model for *agentId*, created (and signal-wired) on first use.
    // The "" key holds the no-selection placeholder model.
    DirModel *ensureModel(const QString &agentId);
    // Attach *model* to the tree (fresh selection model wired to the
    // file-list refresh) and reset the right pane to "no selection".
    void attachTreeModel(DirModel *model);
    // Navigate the tree to *path*: build/reuse the chain down to it
    // (greyed stubs where nothing is known), select and list the target
    // - the rest of the tree is kept.
    void navigateTo(const QString &path);
    // Reveal the chain above *index* in the view WITHOUT listing any of
    // its greyed levels: one enum_dir per command - the folder the
    // operator navigated to, not every level above it. Expansion never
    // queues a listing any more (the model has no fetchMore contract),
    // so expanding the ancestors is silent by construction; a greyed
    // level lists when the operator clicks its row.
    void revealChain(const QModelIndex &index);
    // Rebuild the file list for the folder selected in the tree (the
    // search box filters it; the folder-path label follows).
    void updateFileList();
    // Park the on-screen agent's view state (expanded folders) before a
    // model swap.
    void saveViewState();
    void collectExpanded(DirNode *node, QStringList &paths) const;
    // Re-expand the folders the agent had open when it was last on screen.
    void restoreViewState(const QString &agentId);
    void restoreExpandedChildren(DirNode *node, const QSet<QString> &wanted);
    // Rebuild the path combo from the agent's remembered history.
    void restorePathBox(const QString &agentId);
    // Record *path* in the agent's path history. *syncCombo* moves the
    // on-screen combo's text to it — only the folder actually being shown
    // (or the cwd probe selecting it) may; a background landing (the chain
    // lighting up behind the scenes) must not steal the combo from the
    // folder the operator is browsing.
    void rememberPath(const QString &agentId, const QString &path,
                      bool syncCombo);

    DirModel *m_model; // the model currently attached to the tree
    QTreeView *m_tree;
    QSplitter *m_splitter;
    FileListModel *m_fileModel; // one shared list model (rows are reset)
    QTableView *m_fileList;
    QLabel *m_folderLabel; // the folder the file list shows
    QComboBox *m_pathBox;
    QLineEdit *m_searchBox;
    QPushButton *m_refreshButton;
    QLabel *m_agentLabel;
    QString m_agentId;
    DirNode *m_selectedFolder; // folder the file list shows (tree-owned)
    // Per-agent state, kept across selection switches. Every collection
    // is bounded (audit §6.11): a long session that browses hundreds of
    // folders must not grow these without limit.
    QHash<QString, DirModel *> m_models;
    QHash<QString, QStringList> m_pathHistories; // capped: kPathHistoryMax
    QHash<QString, QString> m_searches;
    QHash<QString, QStringList> m_expandedPaths; // capped: kExpandedPathsMax
    static constexpr int kPathHistoryMax = 64;
    static constexpr int kExpandedPathsMax = 512;
};