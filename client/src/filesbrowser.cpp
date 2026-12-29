#include "filesbrowser.h"

#include "uifmt.h"

#include <QAbstractItemModel>
#include <QAction>
#include <QApplication>
#include <QComboBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPushButton>
#include <QSplitter>
#include <QTableView>
#include <QTreeView>
#include <QVBoxLayout>

#include <algorithm>

// A tree row exists for FOLDERS only, plus the in-flight listing
// placeholder ("…") a folder carries while its enum_dir is running.
// Files live in the right-hand file list, never in the tree. Folder rows
// whose listing has not arrived are greyed out (see DirModel::data's
// ForegroundRole) - the directory browser keeps every level of a
// navigated path visible, unknown ones included.
static bool hasTreeRow(const DirNode *node)
{
    return node->isDir || node->loading;
}

// Colour for a folder row whose listing has not arrived ("unknown"):
// the theme's placeholder/disabled text tone, with a plain grey floor so
// the row is always visibly dimmer than a listed folder.
static QColor unknownFolderColor()
{
    const QPalette pal = QApplication::palette();
    QColor dim = pal.color(QPalette::PlaceholderText);
    if (!dim.isValid()) {
        dim = pal.color(QPalette::Disabled, QPalette::Text);
    }
    if (!dim.isValid()) {
        dim = QColor(Qt::gray);
    }
    return dim;
}

// Windows paths are case-insensitive, and a path typed into the path box
// rarely matches the implant's exact casing - listings match pending
// fetches ignoring case.
static bool pathEquals(const QString &a, const QString &b)
{
    return a.compare(b, Qt::CaseInsensitive) == 0;
}

// True when *path* carries a drive, UNC share or leading separator (an
// absolute implant path); relative path-box entries anchor at the
// session cwd instead.
static bool isAbsolutePath(const QString &path)
{
    return path.startsWith(QLatin1Char('\\')) ||
           path.startsWith(QLatin1Char('/')) ||
           (path.size() >= 2 && path.at(1) == QLatin1Char(':') &&
            (path.size() == 2 || path.at(2) == QLatin1Char('\\') ||
             path.at(2) == QLatin1Char('/')));
}

// A JSON flag that reads true from either representation: a genuine
// boolean or a non-zero number. The implant writes is_dir as 0/1 (an
// integer, "%d"), and QJsonValue::toBool() accepts ONLY genuine booleans -
// a numeric flag would read false and every folder entry would land as a
// file, so the merge would drop the folder rows it is supposed to keep
// (the "subdirs vanish / selection cleared" bug).
static bool jsonTruthy(const QJsonValue &value)
{
    if (value.isBool()) {
        return value.toBool();
    }
    if (value.isDouble()) {
        return value.toDouble() != 0.0;
    }
    return false;
}

// True when *str* ends with *suffix* as a whole trailing segment (the
// separator before it, or the string starting with it).
static bool endsWithSegment(const QString &str, const QString &suffix)
{
    if (suffix.isEmpty() || str.length() < suffix.length()) {
        return false;
    }
    if (str.right(suffix.length()).compare(suffix, Qt::CaseInsensitive) != 0) {
        return false;
    }
    if (suffix.startsWith(QLatin1Char('\\')) ||
        suffix.startsWith(QLatin1Char('/'))) {
        return true; // the suffix's own leading separator is the boundary
    }
    return str.length() == suffix.length() ||
           str.at(str.length() - suffix.length() - 1) == QLatin1Char('\\') ||
           str.at(str.length() - suffix.length() - 1) == QLatin1Char('/');
}

// The child of *parent* whose resolved path is *path* (Windows paths
// are case-insensitive).
static DirNode *findChildByPath(DirNode *parent, const QString &path)
{
    for (DirNode *child : parent->children) {
        if (child->isDir && pathEquals(child->path, path)) {
            return child;
        }
    }
    return nullptr;
}

// Depth-first search for the cached node whose resolved path is *path*
// (Windows paths are case-insensitive); *node* may be the invisible
// container root.
static DirNode *findNodeByPath(DirNode *node, const QString &path)
{
    if (!node) {
        return nullptr;
    }
    if (!node->path.isEmpty() && pathEquals(node->path, path)) {
        return node;
    }
    for (DirNode *child : node->children) {
        if (DirNode *found = findNodeByPath(child, path)) {
            return found;
        }
    }
    return nullptr;
}

// ------------------------------------------------------------------ DirModel

DirModel::DirModel(const QString &agentId, QObject *parent)
    : QAbstractItemModel(parent), m_agentId(agentId)
{
    // The invisible container root: the view's root index sits on it,
    // so its children - the drive rows like "C:\" - are the top level
    // of the dropdown. Every chain the operator browses hangs under it.
    m_root = new DirNode;
    m_root->isDir = true; // hasChildren() bookkeeping; it owns no row
}

DirModel::~DirModel()
{
    delete m_root;
}

void DirModel::startCwdFetch()
{
    if (!m_cwdPath.isEmpty() || m_cwdPending) {
        return; // already listed (or a probe is in flight)
    }
    if (qEnvironmentVariableIsSet("HALITE_TRACE_FETCH")) {
        fprintf(stderr, "TRACE startCwdFetch agent=%s\n",
                m_agentId.toUtf8().constData());
    }
    m_cwdPending = true;
    // "" asks the implant for its session cwd; the listing comes back
    // with the resolved absolute path and lands on that path's chain.
    emit fetchRequested(QString());
}

DirNode *DirModel::nodeForPath(const QString &path)
{
    if (path.isEmpty()) {
        return nullptr;
    }
    return findNodeByPath(m_root, path);
}

void DirModel::setTracked(const DirNode *node)
{
    m_tracked = node;
}

bool DirModel::contains(const DirNode *ancestor, const DirNode *node)
{
    for (const DirNode *cur = node; cur; cur = cur->parent) {
        if (cur == ancestor) {
            return true;
        }
    }
    return false;
}

void DirModel::dropTrackedIfInside(const DirNode *container)
{
    if (m_tracked && contains(container, m_tracked)) {
        m_tracked = nullptr;
        emit trackedSelectionLost();
    }
}

QVariant DirModel::headerData(int section, Qt::Orientation orientation,
                              int role) const
{
    if (orientation == Qt::Horizontal && role == Qt::DisplayRole &&
        section == 0) {
        return QStringLiteral("Folders");
    }
    return QAbstractItemModel::headerData(section, orientation, role);
}

QModelIndex DirModel::indexFromNode(const DirNode *node) const
{
    if (!node) {
        return QModelIndex();
    }
    DirNode *plain = const_cast<DirNode *>(node);
    if (!plain->parent) {
        return QModelIndex(); // the container root: the view's root index
    }
    // The row is the node's position among its VISIBLE (folder/placeholder)
    // siblings - file siblings take no row.
    int row = 0;
    for (DirNode *sibling : plain->parent->children) {
        if (sibling == plain) {
            return createIndex(row, 0, plain);
        }
        if (hasTreeRow(sibling)) {
            ++row;
        }
    }
    return QModelIndex();
}

DirNode *DirModel::nodeFromIndex(const QModelIndex &index) const
{
    if (index.isValid()) {
        return static_cast<DirNode *>(index.internalPointer());
    }
    return m_root; // the invalid index addresses the root level
}

void DirModel::forgetPending(DirNode *node)
{
    if (!node) {
        return;
    }
    for (DirNode *child : node->children) {
        forgetPending(child);
    }
    const auto it = m_pending.find(node->path);
    if (it != m_pending.end() && it.value() == node) {
        m_pending.erase(it);
    }
}

QModelIndex DirModel::index(int row, int column,
                           const QModelIndex &parent) const
{
    if (column >= ColumnCount) {
        return QModelIndex();
    }
    // The invalid parent index addresses the container root, so the
    // top level of the view is its children: the drive rows.
    DirNode *parentNode = nodeFromIndex(parent);
    if (!parentNode) {
        return QModelIndex();
    }
    // Row addresses the row-th VISIBLE (folder/placeholder) child.
    int seen = 0;
    for (DirNode *child : parentNode->children) {
        if (!hasTreeRow(child)) {
            continue;
        }
        if (seen == row) {
            return createIndex(row, column, child);
        }
        ++seen;
    }
    return QModelIndex();
}

QModelIndex DirModel::parent(const QModelIndex &child) const
{
    DirNode *node = nodeFromIndex(child);
    if (!node || !node->parent) {
        return QModelIndex();
    }
    // A top-level row (child of the container root) has no visible
    // parent: indexFromNode(root) is the invalid root index.
    return indexFromNode(node->parent);
}

int DirModel::rowCount(const QModelIndex &parent) const
{
    // Invalid parent -> the container root: count its top-level rows.
    DirNode *node = nodeFromIndex(parent);
    if (!node) {
        return 0;
    }
    int count = 0;
    for (DirNode *child : node->children) {
        if (hasTreeRow(child)) {
            ++count;
        }
    }
    return count;
}

int DirModel::columnCount(const QModelIndex &) const { return ColumnCount; }

QVariant DirModel::data(const QModelIndex &index, int role) const
{
    DirNode *node = nodeFromIndex(index);
    if (!node) {
        return QVariant();
    }
    switch (role) {
    case Qt::DisplayRole:
        return index.column() == 0 ? QVariant::fromValue(node->name)
                                   : QVariant();
    case Qt::ForegroundRole:
        // The directory browser greys out every folder whose listing has
        // not arrived (chain stubs, unexplored subfolders, in-flight
        // placeholders): "nothing is known here yet". A listed folder
        // keeps the default text colour.
        if (node->isDir && !node->fetched) {
            return QBrush(unknownFolderColor());
        }
        return QVariant();
    case Qt::ToolTipRole:
        return node->path;
    case Qt::UserRole:
        return node->path; // handy for tests and future "copy path" actions
    }
    return QVariant();
}

Qt::ItemFlags DirModel::flags(const QModelIndex &index) const
{
    if (!index.isValid()) {
        return Qt::NoItemFlags;
    }
    return Qt::ItemIsEnabled | Qt::ItemIsSelectable;
}

bool DirModel::hasChildren(const QModelIndex &parent) const
{
    if (!parent.isValid()) {
        // Top level: the container root's drive rows decide.
        return rowCount(parent) > 0;
    }
    const DirNode *node = nodeFromIndex(parent);
    if (!node || !node->isDir) {
        return false;
    }
    if (node->loading) {
        return true; // placeholder row in flight
    }
    if (!node->fetched) {
        // Greyed stub: an arrow only when the model actually holds rows
        // under it (the next level of a revealed chain - a listing stub
        // with nothing known below it has none). The view LAYS OUT the
        // children of an expanded item only while hasChildren says so:
        // returning false here collapsed a revealed chain to its top
        // row (the "initial probe only shows C:\" bug). Expanding never
        // queues a listing - the model has no fetchMore contract - the
        // arrow just reveals the known rows; a row click is what lists.
        return rowCount(parent) > 0;
    }
    // An arrow only when the listing holds at least one subfolder.
    for (DirNode *child : node->children) {
        if (child->isDir) {
            return true;
        }
    }
    return false;
}

void DirModel::startFetch(DirNode *node)
{
    if (!node || !node->isDir || node->fetched || node->loading) {
        return;
    }
    if (qEnvironmentVariableIsSet("HALITE_TRACE_FETCH")) {
        fprintf(stderr, "TRACE startFetch path='%s' root=%d\n",
                node->path.toUtf8().constData(), node == m_root ? 1 : 0);
    }
    node->loading = true;
    node->requestedPath = node->path; // nodes always request their own path
    // The row the placeholder will occupy: the end of the folder's tree
    // rows (files occupy none, so the count skips them).
    int row = 0;
    for (DirNode *sibling : node->children) {
        if (hasTreeRow(sibling)) {
            ++row;
        }
    }
    const QModelIndex parentIndex = indexFromNode(node);
    // beginInsertRows BEFORE the model changes (audit §6.12): Qt's
    // contract is that the signal brackets the mutation, and the old
    // code appended the placeholder first — a view querying the model
    // mid-insert saw an inconsistent row count.
    beginInsertRows(parentIndex, row, row);
    // Placeholder row so the expansion has something to render in flight.
    auto *placeholder = new DirNode;
    placeholder->name = QStringLiteral("…");
    placeholder->loading = true;
    placeholder->parent = node;
    node->children.append(placeholder);
    m_pending.insert(node->path, node);
    endInsertRows();
    emit fetchRequested(node->requestedPath);
}

void DirModel::noteTaskId(qint64 taskId, const QString &requestedPath)
{
    if (taskId == 0) {
        return;
    }
    // The window knows the task id a pending listing was dispatched as
    // (the creation reply / hub announcement): remember it so the
    // completion correlates by id instead of guessing from path
    // suffixes (audit §6.12).
    DirNode *node = m_pending.value(requestedPath);
    if (node) {
        m_pendingByTask.insert(taskId, node);
    } else if (requestedPath.isEmpty() && m_cwdPending) {
        m_cwdTaskId = taskId; // the session-cwd probe
    }
}

void DirModel::failFetch(qint64 taskId, const QString &requestedPath)
{
    // A dispatched listing FAILED (task status != done): clear the
    // pending state so the folder can be retried — the old code left
    // the placeholder stuck forever on a failed enumeration (audit
    // §2.3/§6.12).
    DirNode *node = taskId != 0 ? m_pendingByTask.value(taskId) : nullptr;
    if (!node) {
        node = m_pending.value(requestedPath);
    }
    if (taskId != 0) {
        m_pendingByTask.remove(taskId);
    }
    if (taskId != 0 && taskId == m_cwdTaskId) {
        m_cwdTaskId = 0;
    }
    if (node) {
        node->loading = false;
        node->requestedPath.clear();
        m_pending.remove(node->path);
        // Drop the in-flight placeholder row.
        for (int i = node->children.size() - 1; i >= 0; --i) {
            DirNode *child = node->children.at(i);
            if (!child->isDir && child->loading) {
                int row = 0;
                for (int j = 0; j < i; ++j) {
                    if (hasTreeRow(node->children.at(j))) {
                        ++row;
                    }
                }
                const QModelIndex parentIndex = indexFromNode(node);
                beginRemoveRows(parentIndex, row, row);
                node->children.removeAt(i);
                child->parent = nullptr;
                delete child;
                endRemoveRows();
            }
        }
    } else if (requestedPath.isEmpty()) {
        m_cwdPending = false;
    }
}

void DirModel::noteCwdChange(const QString &path)
{
    // A successful `cd` moved the implant: the cached resolved cwd is
    // stale. Drop it so the next probe re-resolves (relative path-box
    // entries and relative deletes re-anchor instead of using the old
    // location — audit §6.12).
    Q_UNUSED(path);
    m_cwdPath.clear();
}

QString DirModel::ingestListing(qint64 taskId, const QString &stdoutJson)
{
    const QJsonDocument doc = QJsonDocument::fromJson(stdoutJson.toUtf8());
    if (!doc.isObject()) {
        // Parse failure on a known fetch: clear its pending state so the
        // folder can be retried (audit §6.12 — the old code returned
        // with loading/m_pending set and Refresh refused to retry).
        if (taskId != 0) {
            failFetch(taskId, QString());
        } else if (m_cwdPending) {
            m_cwdPending = false;
        }
        return QString();
    }
    const QJsonObject obj = doc.object();
    const QString resolved = obj.value(QStringLiteral("path")).toString();

    // Task-id correlation first (audit §6.12): the window registered
    // the id when the fetch was dispatched, so the listing lands on
    // exactly the node it answers.
    DirNode *node = nullptr;
    if (taskId != 0) {
        node = m_pendingByTask.take(taskId);
        if (taskId == m_cwdTaskId) {
            m_cwdTaskId = 0;
            m_cwdPending = false;
        }
    }
    if (!node && !resolved.isEmpty()) {
        // Fallback (no correlation available): match the pending fetch
        // by path — exact first (subfolders are always requested by
        // their absolute path, which is what comes back).
        for (DirNode *pending : m_pending) {
            if (pathEquals(pending->requestedPath, resolved) ||
                pathEquals(pending->path, resolved)) {
                node = pending;
                break;
            }
        }
    }
    if (!node && !resolved.isEmpty() && taskId == 0) {
        // Second pass: the path box accepts relative paths, and the
        // implant resolves them against the session cwd — a typed
        // "Documents" comes back as the absolute "C:\Users\op\Documents"
        // the client never requested by that name. Match the wanted
        // path as a full trailing segment so the listing still lands.
        // (Only without task correlation: with an id the suffix guess
        // could attach a cwd listing to an unrelated node — audit
        // §6.12.)
        for (DirNode *pending : m_pending) {
            const QString wanted = pending->requestedPath.isEmpty()
                                       ? pending->path
                                       : pending->requestedPath;
            if (endsWithSegment(resolved, wanted)) {
                node = pending;
                break;
            }
        }
    }
    // The session-cwd probe: requested with "" (no path), answered with
    // the resolved absolute path — no node existed when the fetch went
    // out, so build that path's chain here and land the listing on its
    // last level (the drive row at the top of the dropdown).
    if (!node && (m_cwdPending || (taskId != 0 && taskId == m_cwdTaskId)) &&
        !resolved.isEmpty()) {
        m_cwdPending = false;
        m_cwdPath = resolved;
        node = ensureChain(resolved);
    }
    if (!node) {
        return QString(); // stale result for a fetch already replaced
    }
    return landListing(node, obj, resolved);
}

// Seeds a RECORDED listing (session replay: the fetch completed in an
// earlier client run, so nothing is in flight for it): the chain down to
// the resolved path is built (greyed stubs where unknown) and the listing
// lands on its target — the same merge semantics as a live listing, so
// replays applied oldest-first end up with the newest data winning.
QString DirModel::seedListing(const QString &stdoutJson)
{
    const QJsonDocument doc = QJsonDocument::fromJson(stdoutJson.toUtf8());
    if (!doc.isObject()) {
        return QString();
    }
    const QJsonObject obj = doc.object();
    const QString resolved = obj.value(QStringLiteral("path")).toString();
    if (resolved.isEmpty()) {
        return QString();
    }
    DirNode *node = ensureChain(resolved);
    return landListing(node, obj, resolved);
}

// The shared landing of a listing on its folder node: relocates a relative
// stub onto its resolved chain, marks the node fetched, merges the
// children with targeted row signals (NEVER a model reset, which would
// collapse every expanded folder) and builds the console summary.
QString DirModel::landListing(DirNode *node, const QJsonObject &obj,
                              const QString &resolved)
{
    // A missing or wrong-typed "entries" is a MALFORMED listing, not an
    // empty directory (audit §6.12): the old toArray() default wiped the
    // folder's cached children as if the implant had listed an empty
    // dir. Reject it and keep the cache.
    const QJsonValue entriesValue = obj.value(QStringLiteral("entries"));
    if (!entriesValue.isArray()) {
        node->loading = false;
        node->requestedPath.clear();
        m_pending.remove(node->path);
        return QStringLiteral("enum_dir at %1: malformed listing (no entries array)")
            .arg(resolved.isEmpty() ? node->path : resolved);
    }
    const QJsonArray entries = entriesValue.toArray();
    const bool truncated = jsonTruthy(obj.value(QStringLiteral("truncated")));

    // A relative path-box entry typed BEFORE the session cwd was known
    // created its stub with the literal segments; the listing resolved
    // them against the implant's cwd. Move the stub onto its real chain
    // (C:\ > ... > target) so the tree stays a proper dropdown.
    if (!isAbsolutePath(node->path) && isAbsolutePath(resolved)) {
        DirNode *chained = ensureChain(resolved);
        if (chained != node) {
            removeNode(node); // the typed stub (tracked selection guarded)
            node = chained;
        }
    }

    m_pending.remove(node->path);
    node->requestedPath.clear();
    node->fetched = true;
    node->loading = false;
    node->truncated = truncated;
    if (!resolved.isEmpty()) {
        node->path = resolved;
    }

    // Build the incoming children (their paths hang off the resolved
    // node path); applyListing merges them into the tree with targeted
    // row signals - NEVER a full model reset, which would collapse
    // every expanded folder in the view.
    QVector<DirNode *> incoming;
    incoming.reserve(entries.size());
    for (const QJsonValue &value : entries) {
        const QJsonObject entry = value.toObject();
        auto *child = new DirNode;
        child->name = entry.value(QStringLiteral("name")).toString();
        child->isDir = jsonTruthy(entry.value(QStringLiteral("is_dir")));
        // Integer-preserving size read (audit §6.12: toDouble() turned a
        // missing/wrong-typed field into a plausible 0).
        child->size = jsonId(entry.value(QStringLiteral("size")));
        child->modified = entry.value(QStringLiteral("modified")).toString();
        child->attrs = entry.value(QStringLiteral("attrs")).toString();
        const QString sep =
            (node->path.endsWith(QLatin1Char('\\')) ||
             node->path.endsWith(QLatin1Char('/')))
                ? QString()
                : QStringLiteral("\\");
        child->path = node->path + sep + child->name;
        incoming.append(child);
    }
    applyListing(node, incoming);

    emit listingArrived(node->path, static_cast<int>(entries.size()));

    const QString truncatedNote = truncated
        ? QStringLiteral(" (truncated at %1 entries)").arg(4096)
        : QString();
    return QStringLiteral("enum_dir: %1 %2 at %3%4")
        .arg(entries.size())
        .arg(entries.size() == 1 ? QStringLiteral("entry")
                                 : QStringLiteral("entries"))
        .arg(node->path, truncatedNote);
}

// Replace *node*'s listing with the freshly built *incoming* children:
//
//   - folder rows the fresh listing still holds are KEPT exactly where
//     they are, with everything browsed below them intact - listing an
//     ancestor must not wipe the chain the operator navigated through
//     (the old "folders get cleared" bug);
//   - files and the in-flight placeholder are replaced wholesale;
//   - folders no longer present go with their whole subtree;
//   - folders the listing revealed for the first time join as greyed
//     stubs (listed when the operator clicks their row).
//
// Targeted row signals throughout, never a model reset.
void DirModel::applyListing(DirNode *node,
                            const QVector<DirNode *> &incoming)
{
    const QModelIndex parentIndex = indexFromNode(node);

    // Pass 1: drop what the fresh listing does not hold.
    for (int i = 0; i < node->children.size();) {
        DirNode *child = node->children.at(i);
        bool keep = false;
        if (child->isDir) {
            // A folder row survives when the listing still holds it -
            // even while ITS OWN fetch is in flight (the ancestor was
            // re-listed while a deeper level was loading): dropping it
            // would strand the pending listing. Placeholders (not
            // folders) and vanished folders go with their subtrees.
            for (DirNode *entry : incoming) {
                if (entry->isDir && pathEquals(child->path, entry->path)) {
                    keep = true;
                    break;
                }
            }
        }
        if (keep) {
            ++i;
            continue;
        }
        // The visible row this child occupies among its siblings (files
        // occupy none); recomputed per removal because the list shifts.
        int row = 0;
        for (int j = 0; j < i; ++j) {
            if (hasTreeRow(node->children.at(j))) {
                ++row;
            }
        }
        const bool announce = hasTreeRow(child);
        if (announce) {
            beginRemoveRows(parentIndex, row, row);
        }
        node->children.removeAt(i);
        child->parent = nullptr;
        dropTrackedIfInside(child);
        // The subtree is freed: purge in-flight entries first so a
        // pending pointer never dangles into the next listing match.
        forgetPending(child);
        delete child;
        if (announce) {
            endRemoveRows();
        }
        // No ++i: the next child shifted into this slot.
    }

    // Pass 2: adopt the listing's metadata on kept folders and append
    // everything new (folders as greyed stubs, files for the right-hand
    // list). Kept folders hold their old position; the implant lists
    // directories first, so the resulting order tracks the listing.
    //
    // The incoming list is deduped by path FIRST (audit §6.12): a
    // listing that carries the same folder twice used to be counted as
    // two new rows but appended once (the second copy matched the first
    // as "kept"), so views saw an inconsistent row count between
    // beginInsertRows and the actual children.
    QSet<QString> incomingSeen;
    QVector<DirNode *> unique;
    unique.reserve(incoming.size());
    for (DirNode *entry : incoming) {
        if (incomingSeen.contains(entry->path)) {
            delete entry;
            continue;
        }
        incomingSeen.insert(entry->path);
        unique.append(entry);
    }

    int keptRows = 0;
    for (DirNode *child : node->children) {
        if (hasTreeRow(child)) {
            ++keptRows;
        }
    }
    int newFolderRows = 0;
    for (DirNode *entry : unique) {
        if (entry->isDir && !findChildByPath(node, entry->path)) {
            ++newFolderRows;
        }
    }
    if (newFolderRows > 0) {
        beginInsertRows(parentIndex, keptRows, keptRows + newFolderRows - 1);
    }
    for (DirNode *entry : unique) {
        DirNode *kept = entry->isDir ? findChildByPath(node, entry->path)
                                     : nullptr;
        if (kept) {
            // Refresh the kept folder's metadata; its row and the
            // subtree below it stay put.
            kept->size = entry->size;
            kept->modified = entry->modified;
            kept->attrs = entry->attrs;
            delete entry; // the freshly built duplicate
            continue;
        }
        entry->parent = node;
        node->children.append(entry);
    }
    if (newFolderRows > 0) {
        endInsertRows();
    }
}

void DirModel::refreshNode(DirNode *node)
{
    if (!node || !node->isDir || node->loading) {
        return; // an in-flight listing lands by itself
    }
    node->fetched = false;
    m_pending.remove(node->path);
    // Re-list through targeted row signals, NOT a model reset: the rest
    // of the tree - and the view's expanded state - survives, so Refresh
    // re-lists one folder instead of collapsing (and visually "clearing")
    // the whole browser. The old listing stays on screen until the
    // fresh one arrives and merges in (folders it still holds survive
    // with their browsed subtrees).
    startFetch(node);
}

// Collapse "." segments and resolve ".." against the segments before it
// (audit §6.11): chains built from raw path segments left a
// "C:\a\..\b" stub unmatched against the server's resolved listing
// ("C:\b") and grew a disconnected duplicate chain. Dot segments are
// resolved HERE, before the chain is built or matched.
static QStringList normalizeSegments(const QStringList &segs)
{
    QStringList out;
    for (const QString &seg : segs) {
        if (seg == QLatin1String(".")) {
            continue;
        }
        if (seg == QLatin1String("..")) {
            if (!out.isEmpty()) {
                out.removeLast();
            }
            continue; // ".." above the root drops
        }
        out.append(seg);
    }
    return out;
}

// Split a path into its cumulative chain of folder paths from the top:
// "C:\Users\op" -> {"C:\\", "C:\\Users", "C:\\Users\\op"}; a leading
// "\\" starts a UNC share. Relative paths are anchored at the session
// cwd when known, and otherwise kept as typed (the listing resolves
// them; ingestListing moves the stub onto its real chain on arrival).
static QStringList chainSegments(const QString &cwdPath, const QString &raw)
{
    QString path = raw.trimmed();
    if (!isAbsolutePath(path) && !cwdPath.isEmpty()) {
        const QString sep =
            (cwdPath.endsWith(QLatin1Char('\\')) ||
             cwdPath.endsWith(QLatin1Char('/')))
                ? QString()
                : QStringLiteral("\\");
        path = cwdPath + sep + path;
    }
    path.replace(QLatin1Char('/'), QLatin1Char('\\'));
    QStringList parts;
    if (path.startsWith(QLatin1String("\\\\"))) {
        // UNC: \\server\share\...
        const QStringList segs =
            normalizeSegments(path.mid(2)
                                  .split(QLatin1Char('\\'),
                                         Qt::SkipEmptyParts));
        QString prefix;
        for (int i = 0; i < segs.size(); ++i) {
            prefix = i == 0
                         ? QStringLiteral("\\\\") + segs.at(i)
                         : prefix + QLatin1Char('\\') + segs.at(i);
            parts << prefix;
        }
    } else if (path.startsWith(QLatin1Char('\\'))) {
        // Rooted without a drive: \foo\bar
        const QStringList segs =
            normalizeSegments(path.mid(1)
                                  .split(QLatin1Char('\\'),
                                         Qt::SkipEmptyParts));
        QString prefix;
        for (int i = 0; i < segs.size(); ++i) {
            prefix = i == 0
                         ? QStringLiteral("\\") + segs.at(i)
                         : prefix + QLatin1Char('\\') + segs.at(i);
            parts << prefix;
        }
    } else if (path.size() >= 2 && path.at(1) == QLatin1Char(':')) {
        // Drive-relative or absolute: C:\ then each level below it.
        parts << path.left(2).toUpper() + QLatin1Char('\\');
        const QStringList segs =
            normalizeSegments(path.mid(2)
                                  .split(QLatin1Char('\\'),
                                         Qt::SkipEmptyParts));
        for (const QString &seg : segs) {
            // The drive part already ends with its separator: do not
            // add a second one ("C:\\" + "Windows" would double it).
            const QString last = parts.last();
            const QString sep = last.endsWith(QLatin1Char('\\'))
                                    ? QString()
                                    : QStringLiteral("\\");
            parts << last + sep + seg;
        }
    } else {
        // Unknown cwd + relative path: the literal segments as typed
        // (the listing resolves them; ingestListing moves the stub onto
        // its real chain on arrival).
        const QStringList segs =
            normalizeSegments(path.split(QLatin1Char('\\'),
                                         Qt::SkipEmptyParts));
        for (const QString &seg : segs) {
            parts << (parts.isEmpty()
                          ? seg
                          : parts.last() + QLatin1Char('\\') + seg);
        }
    }
    return parts;
}

// Find (or build) the chain of folder rows down to *path*, starting at
// the invisible container root: the top level of the dropdown is the
// drive/root row ("C:\"), every level below nests under its parent, and
// every level whose listing has not arrived is a greyed stub. Existing
// listed/stub nodes are reused, so navigating back into an earlier
// branch never duplicates or wipes it.
DirNode *DirModel::ensureChain(const QString &path)
{
    const QStringList parts = chainSegments(m_cwdPath, path);
    DirNode *current = m_root;
    for (const QString &segment : parts) {
        DirNode *child = findChildByPath(current, segment);
        if (!child) {
            // Grey stub: the level exists on the path but nothing is
            // known about it until its listing arrives.
            child = new DirNode;
            child->name = segment.section(QLatin1Char('\\'), -1);
            if (child->name.isEmpty()) {
                child->name = segment; // drive roots like "C:\"
            }
            child->path = segment;
            child->isDir = true;
            child->parent = current; // indexFromNode()/parent() rely on it
            const QModelIndex parentIndex = indexFromNode(current);
            int row = 0; // appended after the existing folder rows
            for (DirNode *sibling : current->children) {
                if (hasTreeRow(sibling)) {
                    ++row;
                }
            }
            beginInsertRows(parentIndex, row, row);
            current->children.append(child);
            endInsertRows();
        }
        current = child;
    }
    return current;
}

bool DirModel::removeNode(DirNode *node)
{
    if (!node || !node->parent) {
        return false; // the container root is never removed by a del
    }
    DirNode *parent = node->parent;
    // The tree only knows folder rows (plus in-flight placeholders): a
    // deleted FILE occupies no row, but a deleted folder does, so only
    // folders announce a removal.
    const QModelIndex parentIndex = indexFromNode(parent);
    const bool announce = node->isDir;
    int viewRow = 0;
    if (announce) {
        for (DirNode *sibling : parent->children) {
            if (sibling == node) {
                break;
            }
            if (hasTreeRow(sibling)) {
                ++viewRow;
            }
        }
        beginRemoveRows(parentIndex, viewRow, viewRow);
    }
    parent->children.removeOne(node);
    node->parent = nullptr;
    dropTrackedIfInside(node); // the shown folder may go with it
    forgetPending(node); // the node (and any in-flight subtree) is freed
    delete node;
    if (announce) {
        endRemoveRows();
    }
    return true;
}

// ------------------------------------------------------------- FileListModel

void FileListModel::setFiles(const QVector<const DirNode *> &files)
{
    beginResetModel();
    m_files = files;
    if (m_sortColumn >= 0) {
        applySort(); // filtering keeps the operator's current sort
    }
    endResetModel();
}

void FileListModel::sort(int column, Qt::SortOrder order)
{
    m_sortColumn = column;
    m_sortOrder = order;
    beginResetModel();
    applySort();
    endResetModel();
}

void FileListModel::applySort()
{
    std::stable_sort(m_files.begin(), m_files.end(),
                     [this](const DirNode *a, const DirNode *b) {
                         int cmp = 0;
                         switch (m_sortColumn) {
                         case 0:
                             cmp = QString::compare(a->name, b->name,
                                                    Qt::CaseInsensitive);
                             break;
                         case 1:
                             cmp = a->size < b->size
                                       ? -1
                                       : (a->size > b->size ? 1 : 0);
                             break;
                         case 2: // "YYYY-MM-DD HH:MM:SS": lexical == chrono
                             cmp = QString::compare(a->modified, b->modified);
                             break;
                         case 3:
                             cmp = QString::compare(a->attrs, b->attrs);
                             break;
                         }
                         return m_sortOrder == Qt::AscendingOrder ? cmp < 0
                                                                  : cmp > 0;
                     });
}

int FileListModel::rowCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : m_files.size();
}

int FileListModel::columnCount(const QModelIndex &) const { return ColumnCount; }

QVariant FileListModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.row() >= m_files.size()) {
        return QVariant();
    }
    const DirNode *node = nodeAt(index.row());
    switch (role) {
    case Qt::DisplayRole:
        switch (index.column()) {
        case 0:
            return node->name;
        case 1:
            // Human-readable like the Downloads Size column; the exact
            // byte count rides the tooltip (sorting compares the raw
            // node->size values in FileListModel::sort, not this text).
            return humanSize(node->size);
        case 2:
            return node->modified;
        case 3:
            return node->attrs;
        }
        return QVariant();
    case Qt::ForegroundRole:
        // Same "unknown" tone as the directory browser: a folder row the
        // parent's listing revealed but whose own listing has not arrived
        // (nothing is known about its contents yet) renders dimmer than a
        // listed entry. Double-click still navigates into it (and fetches
        // its listing on the way).
        if (node->isDir && !node->fetched) {
            return QBrush(unknownFolderColor());
        }
        return QVariant();
    case Qt::ToolTipRole:
        // The Size cell carries the exact byte count (the human-readable
        // display rounds); every other column keeps the full path.
        return index.column() == 1 ? exactBytesText(node->size)
                                   : node->path;
    case Qt::UserRole:
        return node->path;
    }
    return QVariant();
}

QVariant FileListModel::headerData(int section, Qt::Orientation orientation,
                                   int role) const
{
    if (orientation == Qt::Horizontal && role == Qt::DisplayRole) {
        switch (section) {
        case 0:
            return QStringLiteral("Name");
        case 1:
            return QStringLiteral("Size");
        case 2:
            return QStringLiteral("Modified");
        case 3:
            return QStringLiteral("Attrs");
        }
        return QVariant();
    }
    return QAbstractTableModel::headerData(section, orientation, role);
}

// -------------------------------------------------------------- FilesBrowser

FilesBrowser::FilesBrowser(QWidget *parent) : QWidget(parent)
{
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(4);

    // Top bar: the main path bar (and Refresh / agent label). The search
    // box lives above the file list in the right pane instead.
    auto *toolbar = new QHBoxLayout;
    m_refreshButton = new QPushButton(QStringLiteral("Refresh"));
    m_refreshButton->setObjectName(QStringLiteral("filesRefreshButton"));
    m_refreshButton->setToolTip(QStringLiteral(
        "Re-list the selected folder from the implant\n"
        "(the rest of the directory browser is kept)"));
    m_refreshButton->setEnabled(false);
    m_pathBox = new QComboBox;
    m_pathBox->setObjectName(QStringLiteral("filesPathBox"));
    m_pathBox->setEditable(true);
    m_pathBox->setMinimumWidth(320);
    m_pathBox->setToolTip(QStringLiteral(
        "Type or pick a path and press Enter to jump there\n"
        "(the chain down to it is built in the browser; greyed rows mean\n"
        "nothing is known about that folder yet)"));
    m_searchBox = new QLineEdit;
    m_searchBox->setObjectName(QStringLiteral("filesSearchBox"));
    m_searchBox->setPlaceholderText(QStringLiteral("Search files..."));
    m_searchBox->setClearButtonEnabled(true);
    m_searchBox->setMinimumWidth(200);
    m_searchBox->setToolTip(QStringLiteral(
        "Filter the file list of the selected folder by name\n"
        "(case-insensitive; clearing the box shows every file)"));
    m_agentLabel = new QLabel(noAgentSelectedText());
    m_agentLabel->setObjectName(QStringLiteral("filesAgentLabel"));
    // Implant names are not HTML-safe (audit §6.10): plain text only.
    m_agentLabel->setTextFormat(Qt::PlainText);
    toolbar->addWidget(m_refreshButton);
    toolbar->addWidget(m_pathBox, 1);
    toolbar->addWidget(m_agentLabel);
    layout->addLayout(toolbar);

    // Two panes in a horizontal splitter: the directory browser on the
    // left, the file list of the selected folder on the right.
    m_splitter = new QSplitter(Qt::Horizontal);
    m_splitter->setObjectName(QStringLiteral("filesSplitter"));

    m_model = ensureModel(QString()); // the no-selection placeholder model
    m_tree = new QTreeView;
    m_tree->setObjectName(QStringLiteral("filesTree"));
    m_tree->setRootIsDecorated(true);
    m_tree->setAlternatingRowColors(true);
    m_tree->setSortingEnabled(false); // keep the implant's order (dirs first)
    m_tree->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_tree->header()->setStretchLastSection(true);
    m_tree->setColumnWidth(0, 320);

    auto *rightPane = new QWidget;
    auto *rightLayout = new QVBoxLayout(rightPane);
    rightLayout->setContentsMargins(0, 0, 0, 0);
    rightLayout->setSpacing(2);
    m_folderLabel = new QLabel(QStringLiteral("no folder selected"));
    m_folderLabel->setObjectName(QStringLiteral("filesFolderLabel"));
    m_folderLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_folderLabel->setToolTip(QStringLiteral(
        "The folder whose files the list below shows"));
    m_fileModel = new FileListModel(this);
    m_fileList = new QTableView;
    m_fileList->setObjectName(QStringLiteral("filesFileList"));
    m_fileList->setModel(m_fileModel);
    m_fileList->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_fileList->setAlternatingRowColors(true);
    m_fileList->setSortingEnabled(true); // headers sort the file list
    // Qt's default sort indicator is section 0 DESCENDING, which
    // setSortingEnabled applies immediately; clear it so the list starts
    // in the implant's order (like the tree) until the operator clicks a
    // header.
    m_fileList->horizontalHeader()->setSortIndicator(-1, Qt::AscendingOrder);
    m_fileList->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_fileList->verticalHeader()->setVisible(false);
    m_fileList->horizontalHeader()->setStretchLastSection(true);
    m_fileList->setColumnWidth(0, 260);
    m_fileList->setColumnWidth(1, 90);
    m_fileList->setColumnWidth(2, 150);
    // Right-click on a file: download / upload / delete / cat; on a
    // folder: open (the window dispatches the tasks; see the
    // downloadFile/uploadFile/deleteFile/catFile signals).
    m_fileList->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_fileList, &QTableView::customContextMenuRequested, this,
            &FilesBrowser::onFileListContextMenu);
    // Double-click on a folder row: navigate into it.
    connect(m_fileList, &QTableView::doubleClicked, this,
            &FilesBrowser::onFileListDoubleClicked);
    // Search row directly above the file list: the folder the list shows
    // (left, selectable full path) and the name filter (right).
    auto *searchRow = new QHBoxLayout;
    searchRow->setContentsMargins(0, 0, 0, 0);
    searchRow->setSpacing(4);
    searchRow->addWidget(m_folderLabel, 1);
    searchRow->addWidget(m_searchBox);
    rightLayout->addLayout(searchRow);
    rightLayout->addWidget(m_fileList, 1);

    m_splitter->addWidget(m_tree);
    m_splitter->addWidget(rightPane);
    m_splitter->setStretchFactor(0, 0);
    m_splitter->setStretchFactor(1, 1);
    m_splitter->setSizes(QList<int>{320, 640});
    layout->addWidget(m_splitter, 1);

    attachTreeModel(m_model); // wires the tree's selection model too

    connect(m_refreshButton, &QPushButton::clicked, this,
            &FilesBrowser::onRefresh);
    connect(m_searchBox, &QLineEdit::textChanged, this,
            &FilesBrowser::onSearchChanged);
    connect(m_pathBox, &QComboBox::activated, this,
            &FilesBrowser::onPathActivated);
    // Editable combo: Enter in the text field navigates to the typed
    // path (this Qt's QComboBox has no returnPressed of its own).
    if (auto *edit = m_pathBox->lineEdit()) {
        connect(edit, &QLineEdit::returnPressed, this,
                &FilesBrowser::onPathActivated);
    }
    if (qEnvironmentVariableIsSet("HALITE_TRACE_FETCH")) {
        connect(m_tree, &QTreeView::expanded, this,
                [this](const QModelIndex &index) {
                    fprintf(stderr, "TRACE tree expanded: '%s'\n",
                            index.data(Qt::DisplayRole).toString().toUtf8().constData());
                });
        connect(m_tree, &QTreeView::collapsed, this,
                [this](const QModelIndex &index) {
                    fprintf(stderr, "TRACE tree collapsed: '%s'\n",
                            index.data(Qt::DisplayRole).toString().toUtf8().constData());
                });
    }
}

// The model for *agentId*, created (and signal-wired) on first use. The
// model's demands carry its own agent id, so a fetch or listing that
// lands after the operator moved on still routes to the right implant.
DirModel *FilesBrowser::ensureModel(const QString &agentId)
{
    auto it = m_models.find(agentId);
    if (it != m_models.end()) {
        return it.value();
    }
    auto *model = new DirModel(agentId, this);
    m_models.insert(agentId, model);
    // Forward the model's fetch demand as the widget-level signal; the
    // window dispatches the enum_dir task on the model's agent.
    connect(model, &DirModel::fetchRequested, this,
            [this, model](const QString &path) {
                emit fetchDir(model->agentId(), path);
            });
    connect(model, &DirModel::listingArrived, this,
            [this, model](const QString &path, int count) {
                onListingArrived(model->agentId(), path, count);
            });
    connect(model, &DirModel::trackedSelectionLost, this, [this, model]() {
        // The folder the file list shows was deleted underneath the
        // tree (a re-listing dropped it): show "no folder selected"
        // instead of reading freed memory. Only the on-screen model's
        // loss matters for the current file list.
        if (model == m_model) {
            m_selectedFolder = nullptr;
            updateFileList();
        }
    });
    return model;
}

// Attach *model* to the tree and reset the right pane. setModel replaces
// the selection model (the old one dies with the old model), so the
// selection-changed wiring happens here, per attach.
void FilesBrowser::attachTreeModel(DirModel *model)
{
    // Detach the outgoing selection model BEFORE setModel destroys it:
    // its teardown selection-changes must not run against the new model.
    if (QItemSelectionModel *old = m_tree->selectionModel()) {
        disconnect(old, nullptr, this, nullptr);
    }
    m_model = model;
    m_tree->setModel(model);
    if (QItemSelectionModel *selection = m_tree->selectionModel()) {
        connect(selection, &QItemSelectionModel::selectionChanged, this,
                &FilesBrowser::onTreeSelectionChanged);
    }
    model->setTracked(nullptr); // the view starts without a selection
    m_selectedFolder = nullptr;
    m_fileModel->setFiles(QVector<const DirNode *>());
    m_folderLabel->setText(QStringLiteral("no folder selected"));
}

void FilesBrowser::openAgent(const QString &agentId,
                             const QString &displayName, bool autoOpen)
{
    auto labelFor = [this, agentId, displayName]() {
        m_agentLabel->setText(agentId.isEmpty()
                                  ? noAgentSelectedText()
                                  : agentDisplayText(agentId, displayName));
    };

    if (agentId == m_agentId) {
        // Same implant (re-selection, the detail arrival handing over the
        // real name, or a quick action): the cached tree stays as it is;
        // autoOpen only probes a cwd that was never listed.
        m_refreshButton->setEnabled(!agentId.isEmpty());
        labelFor();
        if (autoOpen && m_model) {
            m_model->startCwdFetch();
        }
        return;
    }

    // Park the outgoing agent's view state before the model swap.
    saveViewState();

    m_agentId = agentId;
    attachTreeModel(ensureModel(agentId));

    // Restore this agent's search text (it filters the file list; the
    // list rebuilds when a folder gets selected or listed).
    m_searchBox->blockSignals(true);
    m_searchBox->setText(m_searches.value(agentId));
    m_searchBox->blockSignals(false);
    restorePathBox(agentId);
    m_refreshButton->setEnabled(!agentId.isEmpty());
    labelFor();

    if (autoOpen && !agentId.isEmpty()) {
        // Probe the implant's session cwd: the listing resolves the
        // absolute path, builds the chain down to it (the drive row
        // becomes the top level of the dropdown) and selects the folder.
        m_model->startCwdFetch();
    }
    restoreViewState(agentId);
}

void FilesBrowser::setAgentName(const QString &displayName)
{
    // One label policy across the four agent-scoped viewers: the display
    // name when there is one, otherwise the id — no "name (id)" suffix
    // (the other viewers show the bare handle).
    m_agentLabel->setText(m_agentId.isEmpty()
                              ? noAgentSelectedText()
                              : agentDisplayText(m_agentId, displayName));
}

void FilesBrowser::dropAgent(const QString &agentId)
{
    m_pathHistories.remove(agentId);
    m_searches.remove(agentId);
    m_expandedPaths.remove(agentId);
    auto it = m_models.find(agentId);
    if (it == m_models.end()) {
        return;
    }
    DirModel *model = it.value();
    m_models.erase(it);
    if (agentId == m_agentId) {
        // Fall back to the no-selection placeholder model.
        m_agentId.clear();
        attachTreeModel(ensureModel(QString()));
        m_searchBox->blockSignals(true);
        m_searchBox->clear();
        m_searchBox->blockSignals(false);
        m_pathBox->clear();
        m_refreshButton->setEnabled(false);
        m_agentLabel->setText(noAgentSelectedText());
    }
    model->deleteLater();
}

QString FilesBrowser::ingestResult(const QString &agentId, qint64 taskId,
                                   const QString &stdoutJson)
{
    // Route into the owning agent's tree — even when another implant is
    // on screen (the listing waits in that agent's cache).
    DirModel *model = m_models.value(agentId);
    if (!model) {
        return QString();
    }
    return model->ingestListing(taskId, stdoutJson);
}

void FilesBrowser::failFetch(const QString &agentId, qint64 taskId,
                             const QString &requestedPath)
{
    DirModel *model = m_models.value(agentId);
    if (!model) {
        return;
    }
    model->failFetch(taskId, requestedPath);
}

void FilesBrowser::noteEnumDirTask(const QString &agentId, qint64 taskId,
                                   const QString &requestedPath)
{
    // The tree is created on demand: a listing can be dispatched for an
    // implant the operator never opened in this run.
    ensureModel(agentId)->noteTaskId(taskId, requestedPath);
}

void FilesBrowser::noteCwdChange(const QString &agentId, const QString &path)
{
    DirModel *model = m_models.value(agentId);
    if (model) {
        model->noteCwdChange(path);
    }
}

QString FilesBrowser::seedListing(const QString &agentId,
                                  const QString &stdoutJson)
{
    // Session replay: the model is created on demand — the implant may
    // never have been opened in this run yet.
    if (agentId.isEmpty()) {
        return QString();
    }
    return ensureModel(agentId)->seedListing(stdoutJson);
}

void FilesBrowser::applyRemoteDelete(const QString &agentId,
                                     const QString &path, bool deleted)
{
    if (!deleted || path.isEmpty()) {
        return;
    }
    DirModel *model = m_models.value(agentId);
    if (!model) {
        return;
    }
    // A relative delete path resolves against the implant's session cwd
    // (audit §6.12): the raw task path is what the operator typed, and
    // looking it up unresolved misses the cached node (and leaves the
    // row on screen after a successful del).
    QString resolved = path;
    if (!isAbsolutePath(path) && !model->cwdPath().isEmpty()) {
        const QString sep =
            (model->cwdPath().endsWith(QLatin1Char('\\')) ||
             model->cwdPath().endsWith(QLatin1Char('/')))
                ? QString()
                : QStringLiteral("\\");
        resolved = model->cwdPath() + sep + path;
    }
    DirNode *node = model->nodeForPath(resolved);
    if (!node && resolved != path) {
        node = model->nodeForPath(path); // fall back to the raw path
    }
    if (!node) {
        return; // not cached: nothing to drop
    }
    const bool wasShown = node == m_selectedFolder;
    if (!model->removeNode(node)) {
        return; // the container root is never removed by a del
    }
    if (agentId != m_agentId) {
        return; // a background implant's tree; its view rebuilds on select
    }
    if (wasShown) {
        m_selectedFolder = nullptr; // the shown folder is gone
    }
    // The deleted row's DirNode is gone; rebuild the list from what the
    // tree still holds (the file list reset covers filter + order).
    updateFileList();
}

// Park the on-screen agent's expanded folders so the swap can restore
// them when the operator comes back.
void FilesBrowser::saveViewState()
{
    if (m_agentId.isEmpty() || !m_model || !m_model->root()) {
        return;
    }
    QStringList paths;
    collectExpanded(m_model->root(), paths);
    m_expandedPaths.insert(m_agentId, paths);
}

void FilesBrowser::collectExpanded(DirNode *node, QStringList &paths) const
{
    if (!node) {
        return;
    }
    // Bounded (audit §6.11): the remembered expansion set must not grow
    // without limit across a long session.
    if (paths.size() >= kExpandedPathsMax) {
        return;
    }
    const QModelIndex rootIndex = m_model->indexFromNode(node);
    if (rootIndex.isValid() && m_tree->isExpanded(rootIndex)) {
        paths.append(node->path);
    }
    for (DirNode *child : node->children) {
        if (child->isDir && !child->children.isEmpty()) {
            collectExpanded(child, paths);
        }
    }
}

void FilesBrowser::restoreViewState(const QString &agentId)
{
    const QStringList paths = m_expandedPaths.value(agentId);
    if (paths.isEmpty() || !m_model) {
        return;
    }
    const QSet<QString> wanted(paths.begin(), paths.end());
    // Best effort: only folders whose listing is already cached can be
    // re-expanded without firing a fresh enum_dir. The walk starts at
    // the invisible container root, so the remembered drive rows
    // ("C:\") are re-expanded like any other folder.
    restoreExpandedChildren(m_model->root(), wanted);
}

// Expand the remembered folders below *node*, then recurse into them.
void FilesBrowser::restoreExpandedChildren(DirNode *node,
                                           const QSet<QString> &wanted)
{
    if (!node) {
        return;
    }
    for (DirNode *child : node->children) {
        if (!child->isDir || child->children.isEmpty() ||
            !wanted.contains(child->path)) {
            continue;
        }
        const QModelIndex index = m_model->indexFromNode(child);
        if (index.isValid()) {
            m_tree->expand(index);
            restoreExpandedChildren(child, wanted);
        }
    }
}

// Rebuild the path combo from the agent's remembered history. The TEXT
// stays empty: attachTreeModel() clears the selection, so naming the
// newest historical path would show a folder that is not selected or
// shown (audit §6.11) — onTreeSelectionChanged moves the combo when the
// operator actually selects a folder.
void FilesBrowser::restorePathBox(const QString &agentId)
{
    m_pathBox->clear();
    const QStringList history = m_pathHistories.value(agentId);
    if (!history.isEmpty()) {
        m_pathBox->addItems(history);
    }
    m_pathBox->setCurrentText(QString());
}

void FilesBrowser::onRefresh()
{
    if (m_agentId.isEmpty() || !m_model) {
        return;
    }
    // Refresh re-lists the SELECTED folder through targeted row signals:
    // the rest of the directory browser - and the view's expanded state -
    // survives, and the arrival merges the fresh listing in (folders it
    // still holds survive with their browsed subtrees). With nothing
    // selected it re-lists the session cwd, or probes for it when the
    // cwd was never listed.
    DirNode *target = m_selectedFolder;
    if (!target && !m_model->cwdPath().isEmpty()) {
        target = m_model->nodeForPath(m_model->cwdPath());
    }
    if (!target) {
        m_model->startCwdFetch();
        return;
    }
    // The file list's rows pointed into the target's children, which the
    // re-listing replaces; the arrival repopulates (and re-expands) it.
    m_fileModel->setFiles(QVector<const DirNode *>());
    m_model->refreshNode(target);
}

void FilesBrowser::onPathActivated()
{
    const QString path = m_pathBox->currentText().trimmed();
    if (path.isEmpty() || m_agentId.isEmpty() || !m_model ||
        !m_model->root()) {
        return;
    }
    // The typed path is already the combo's text; recording it just feeds
    // the history (and the dropdown of every later visit).
    rememberPath(m_agentId, path, /*syncCombo=*/true);
    // Navigate: build/reuse the chain down to the typed path and list
    // the target - no model reset, so the browsed tree stays put.
    navigateTo(path);
}

// Jump the browser to *path*: find (or build) the chain of folder rows
// down to it - greyed stubs wherever nothing is known yet - reveal and
// select the target, and fetch its listing if it has never been listed.
void FilesBrowser::navigateTo(const QString &path)
{
    if (!m_model) {
        return; // no agent opened yet
    }
    DirNode *target = m_model->ensureChain(path);
    if (!target || target == m_model->root()) {
        return; // empty path: nothing to jump to
    }
    const QModelIndex index = m_model->indexFromNode(target);
    if (index.isValid()) {
        // Reveal the chain down to the target and select it (the
        // selection handler fetches unknown folders and refreshes the
        // file list; the explicit calls below cover the case where the
        // target was already selected). The reveal is SILENT: the greyed
        // levels above the target become visible but stay unlisted (one
        // enum_dir per command - see revealChain); the target itself is
        // the one folder listed.
        revealChain(index);
        m_tree->setCurrentIndex(index);
        m_tree->scrollTo(index, QAbstractItemView::PositionAtCenter);
    }
    m_selectedFolder = target;
    m_model->setTracked(target);
    updateFileList();
    if (target->isDir && !target->fetched && !target->loading) {
        m_model->startFetch(target);
    }
}

// Reveal the chain above *index* in the view without listing any of its
// greyed levels (one enum_dir per command - the folder navigated to, not
// every level above it). Expansion never queues a listing any more (the
// model has no fetchMore contract and greyed stubs carry no arrow), so
// expanding the ancestors is silent by construction; a greyed level
// lists when the operator clicks its row.
void FilesBrowser::revealChain(const QModelIndex &index)
{
    QModelIndexList ancestors;
    for (QModelIndex ancestor = index.parent(); ancestor.isValid();
         ancestor = ancestor.parent()) {
        ancestors.prepend(ancestor); // top-down: the drive row first
    }
    for (const QModelIndex &ancestor : ancestors) {
        m_tree->expand(ancestor);
    }
}

void FilesBrowser::onSearchChanged()
{
    const QString text = m_searchBox->text();
    if (!m_agentId.isEmpty()) {
        m_searches.insert(m_agentId, text);
    }
    updateFileList(); // the search filters the list's entries (files + folders)
}

// The tree's selection moved: the file list shows the selected folder's
// files. Selecting a folder that was never listed fetches it right away
// - its listing is exactly what the file list needs.
void FilesBrowser::onTreeSelectionChanged()
{
    if (!m_model || !m_tree->selectionModel()) {
        return;
    }
    const QModelIndexList rows =
        m_tree->selectionModel()->selectedRows();
    DirNode *node =
        rows.isEmpty() ? nullptr : m_model->nodeFromIndex(rows.first());
    // The tree holds folders plus the in-flight "…" placeholders: a click
    // on a placeholder addresses the folder being fetched, so the file
    // list keeps showing it instead of dropping to "no folder selected"
    // (rows shift under the cursor while background listings land, so a
    // stray placeholder click must not empty the pane).
    if (node && !node->isDir && node->parent) {
        node = node->parent;
    }
    m_selectedFolder = node && node->isDir ? node : nullptr;
    m_model->setTracked(m_selectedFolder);
    updateFileList();
    if (m_selectedFolder && !m_selectedFolder->path.isEmpty()) {
        // The path combo tells the truth about the folder on screen: it
        // follows the selection (a background listing no longer moves it,
        // see rememberPath). The folder label already does this.
        m_pathBox->setCurrentText(m_selectedFolder->path);
    }
    if (m_selectedFolder && !m_selectedFolder->fetched &&
        !m_selectedFolder->loading) {
        m_model->startFetch(m_selectedFolder);
    }
}

void FilesBrowser::updateFileList()
{
    QVector<const DirNode *> files;
    QString label = QStringLiteral("no folder selected");
    if (m_selectedFolder && m_model) {
        label = m_selectedFolder->path.isEmpty()
                    ? m_selectedFolder->name
                    : m_selectedFolder->path;
        // The truncation flag lives in the LIST itself (audit §6.12): a
        // folder whose listing hit the server's entry cap shows it here,
        // so a missing tail of files is not mistaken for a complete dir.
        if (m_selectedFolder->truncated) {
            label += QStringLiteral("  (truncated listing — some entries "
                                    "may be missing)");
        }
        const QString filter = m_searchBox->text().trimmed();
        for (DirNode *child : m_selectedFolder->children) {
            // Only the in-flight PLACEHOLDER is no entry (audit §6.12:
            // skipping every loading child made a real subfolder vanish
            // from its parent's list while its own fetch was running).
            if (child->loading && !child->isDir) {
                continue;
            }
            // Folders show up here too (double-click navigates into
            // them; the tree keeps its own branch for each).
            if (!filter.isEmpty() &&
                !child->name.contains(filter, Qt::CaseInsensitive)) {
                continue;
            }
            files.append(child);
        }
    }
    m_fileModel->setFiles(files);
    m_folderLabel->setText(label);
}

// Right-click on the file list: act on the entry under the cursor. Files
// offer download / upload / delete / cat; folders offer "Open" (the same
// navigation as a double-click). The menu is only offered when a row is
// actually under it (an empty area right-click stays the table's
// default).
void FilesBrowser::onFileListContextMenu(const QPoint &pos)
{
    const QModelIndex index = m_fileList->indexAt(pos);
    if (!index.isValid() || m_agentId.isEmpty()) {
        return;
    }
    const DirNode *node = m_fileModel->node(index.row());
    if (!node) {
        return;
    }
    const QString path = index.data(Qt::UserRole).toString();
    if (path.isEmpty()) {
        return; // unresolved root placeholder
    }
    QMenu menu(m_fileList);
    if (node->isDir) {
        QAction *open = menu.addAction(QStringLiteral("Open"));
        open->setToolTip("Navigate into this folder (same as double-click)");
        if (menu.exec(m_fileList->viewport()->mapToGlobal(pos)) == open) {
            navigateTo(path);
        }
        return;
    }
    QAction *download = menu.addAction(QStringLiteral("Download"));
    download->setToolTip("Read the file and send it back (base64); the "
                         "result offers a Save button");
    QAction *upload = menu.addAction(QStringLiteral("Upload..."));
    upload->setToolTip(QStringLiteral(
        "Place a local file in %1").arg(m_selectedFolder
                                            ? (m_selectedFolder->path.isEmpty()
                                                   ? m_selectedFolder->name
                                                   : m_selectedFolder->path)
                                            : QString()));
    QAction *del = menu.addAction(QStringLiteral("Delete"));
    del->setToolTip("Delete the file on the implant "
                    "(hidden/read-only attributes are cleared first)");
    QAction *cat = menu.addAction(QStringLiteral("Cat"));
    cat->setToolTip("Print the file's content into this implant's console "
                    "(the `type` task)");
    QAction *chosen = menu.exec(m_fileList->viewport()->mapToGlobal(pos));
    if (chosen == download) {
        emit downloadFile(m_agentId, path);
    } else if (chosen == upload) {
        emit uploadFile(m_agentId,
                        m_selectedFolder ? m_selectedFolder->path
                                         : QString());
    } else if (chosen == del) {
        emit deleteFile(m_agentId, path);
    } else if (chosen == cat) {
        emit catFile(m_agentId, path);
    }
}

// Double-click on a folder row: navigate into it — the folder becomes
// the shown one (selected in the tree, its contents listed on the
// right; an unlisted folder is fetched right away). File rows ignore
// the double-click.
void FilesBrowser::onFileListDoubleClicked(const QModelIndex &index)
{
    if (!index.isValid() || m_agentId.isEmpty() || !m_model) {
        return;
    }
    const DirNode *node = m_fileModel->node(index.row());
    if (!node || !node->isDir) {
        return;
    }
    const QString path = index.data(Qt::UserRole).toString();
    if (path.isEmpty()) {
        return;
    }
    navigateTo(path);
}

void FilesBrowser::onListingArrived(const QString &agentId,
                                    const QString &path, int)
{
    // Only the folder actually on screen (or the cwd probe about to
    // select it) moves the path combo: a background landing - the chain
    // lighting up behind the scenes, or another implant's listing -
    // joins the history but must not steal the combo from the folder the
    // operator is browsing (the "path clears back" bug).
    const bool onScreen = agentId == m_agentId && m_model;
    const bool shown = onScreen && m_selectedFolder &&
                       pathEquals(m_selectedFolder->path, path);
    const bool cwdProbe = onScreen && !m_selectedFolder &&
                          !path.isEmpty() &&
                          pathEquals(m_model->cwdPath(), path);
    rememberPath(agentId, path, shown || cwdProbe);
    // Only the on-screen tree touches the view; a background listing
    // just updates its own (detached) tree.
    if (!onScreen) {
        return;
    }
    // Refresh the file list when the arrival belongs to the folder it
    // shows (its children were just replaced - the old rows dangle).
    if (shown) {
        updateFileList();
        // The folder just lit up (or re-listed): reveal its subfolders
        // so a navigated-to folder opens into the directory browser.
        const QModelIndex index = m_model->indexFromNode(m_selectedFolder);
        if (index.isValid()) {
            m_tree->expand(index);
        }
    } else if (cwdProbe) {
        // The session cwd's listing landed (the "Browse files" quick
        // action, or a refresh while nothing was selected): reveal the
        // chain down to it and select the folder - its files are what
        // the operator came to see. The reveal is SILENT (one enum_dir
        // per command): the greyed levels above the cwd become visible
        // but stay unlisted until the operator expands one themselves.
        DirNode *node = m_model->nodeForPath(path);
        if (node) {
            const QModelIndex index = m_model->indexFromNode(node);
            if (index.isValid()) {
                // Silent reveal (one enum_dir per command): the greyed
                // levels above the cwd become visible but stay unlisted;
                // they list when the operator selects them.
                revealChain(index);
                m_tree->setCurrentIndex(index);
                m_tree->scrollTo(index, QAbstractItemView::PositionAtCenter);
                m_selectedFolder = node;
                m_model->setTracked(node);
                updateFileList();
                m_tree->expand(index);
            }
        }
    }
}

void FilesBrowser::rememberPath(const QString &agentId, const QString &path,
                                bool syncCombo)
{
    if (path.isEmpty()) {
        return;
    }
    QStringList &history = m_pathHistories[agentId];
    if (history.contains(path)) {
        return;
    }
    history.prepend(path);
    // Bounded history (audit §6.11): a long browsing session must not
    // grow the per-agent state without limit.
    while (history.size() > kPathHistoryMax) {
        history.removeLast();
    }
    if (agentId == m_agentId) {
        // Mirror into the visible combo (the off-screen agent's combo is
        // rebuilt from the history when it is selected). Only the folder
        // actually on screen moves the combo's text; a background landing
        // joins the dropdown history without stealing it.
        m_pathBox->insertItem(0, path);
        if (syncCombo) {
            m_pathBox->setCurrentText(path);
        }
    }
}