#include "downloadsviewer.h"

#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonObject>
#include <QLabel>
#include <QPushButton>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>

namespace {

// RFC3339 ("2026-12-11T16:29:33Z") -> "2026-12-11 16:29" for the table.
// Anything shorter or oddly shaped is shown as-is.
QString shortTimestamp(const QString &rfc3339)
{
    if (rfc3339.size() < 16) {
        return rfc3339;
    }
    QString out = rfc3339.left(16);
    out.replace(QLatin1Char('T'), QLatin1Char(' '));
    return out;
}

// Human-readable size ("12.3 KiB"); the exact byte count rides the row's
// tooltip.
QString humanSize(qint64 bytes)
{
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
}

// The implant handle for labels and empty states: the display name when
// it has one, otherwise the id — an unnamed implant still needs a
// recognizable handle, never the "no agent selected" label. Kept
// identical to the Screenshots viewer's copy until Phase 2 shares one.
QString agentNameOrId(const QString &agentId, const QString &displayName)
{
    return displayName.isEmpty() ? agentId : displayName;
}

} // namespace

DownloadsViewer::DownloadsViewer(QWidget *parent) : QWidget(parent)
{
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(4);

    auto *toolbar = new QHBoxLayout;
    m_refreshButton = new QPushButton(QStringLiteral("Refresh"));
    m_refreshButton->setObjectName(QStringLiteral("downloadsRefreshButton"));
    m_refreshButton->setToolTip(QStringLiteral(
        "Re-fetch every file the selected implant has downloaded"));
    m_refreshButton->setEnabled(false);
    m_saveButton = new QPushButton(QStringLiteral("Save…"));
    m_saveButton->setObjectName(QStringLiteral("downloadsSaveButton"));
    m_saveButton->setToolTip(QStringLiteral(
        "Write the selected download to a local file"));
    m_saveButton->setEnabled(false);
    m_agentLabel = new QLabel(QStringLiteral("no agent selected"));
    m_agentLabel->setObjectName(QStringLiteral("downloadsAgentLabel"));
    toolbar->addWidget(m_refreshButton);
    toolbar->addWidget(m_saveButton);
    toolbar->addStretch(1);
    toolbar->addWidget(m_agentLabel);
    layout->addLayout(toolbar);

    m_table = new QTableWidget(0, 5);
    m_table->setObjectName(QStringLiteral("downloadsTable"));
    m_table->setHorizontalHeaderLabels({QStringLiteral("File"),
                                        QStringLiteral("Remote path"),
                                        QStringLiteral("Size"),
                                        QStringLiteral("SHA256"),
                                        QStringLiteral("Captured")});
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->horizontalHeader()->setStretchLastSection(true);
    m_table->verticalHeader()->setVisible(false);
    layout->addWidget(m_table, 1);

    connect(m_refreshButton, &QPushButton::clicked, this,
            &DownloadsViewer::refreshRequested);
    connect(m_saveButton, &QPushButton::clicked, this, [this] {
        emitSaveFor(m_table->currentRow());
    });
    // Double-click is the other save gesture (a single click only
    // selects — the Save button follows the selection).
    connect(m_table, &QTableWidget::cellDoubleClicked, this,
            [this](int row, int) { emitSaveFor(row); });
    connect(m_table, &QTableWidget::itemSelectionChanged, this, [this] {
        m_saveButton->setEnabled(m_table->currentRow() >= 0);
    });

    rebuild(); // empty-state hint until an agent is selected
}

void DownloadsViewer::setAgent(const QString &agentId,
                               const QString &displayName)
{
    const bool switched = agentId != m_agentId;
    if (switched) {
        m_agentId = agentId;
        // Swap in the cached list (empty when the implant has no
        // downloads yet); the freshness refetch replaces it when it lands.
        m_entries = m_caches.value(agentId);
    }
    // Assign the name BEFORE any rebuild: the empty-state hint names the
    // implant, so rebuilding first would leak the previous agent's name
    // into the new one's hint.
    m_agentName = displayName;
    m_agentLabel->setText(agentId.isEmpty()
                              ? QStringLiteral("no agent selected")
                              : agentNameOrId(agentId, displayName));
    m_refreshButton->setEnabled(!agentId.isEmpty());
    // Rebuild when the selected implant changed, and while the hint is
    // showing because it names the implant — that also covers a display
    // name arriving for the implant already on screen.
    if (switched || m_entries.isEmpty()) {
        rebuild();
    }
}

void DownloadsViewer::dropAgent(const QString &agentId)
{
    m_caches.remove(agentId);
    if (agentId == m_agentId) {
        setAgent(QString(), QString());
    }
}

void DownloadsViewer::setDownloads(const QString &agentId,
                                   const QJsonArray &downloads)
{
    QVector<Entry> entries;
    entries.reserve(downloads.size());
    for (const QJsonValue &value : downloads) {
        const QJsonObject obj = value.toObject();
        Entry entry;
        entry.id =
            static_cast<qint64>(obj.value(QStringLiteral("id")).toDouble());
        entry.taskId =
            static_cast<qint64>(obj.value(QStringLiteral("task_id")).toDouble());
        entry.filename = obj.value(QStringLiteral("filename")).toString();
        entry.path = obj.value(QStringLiteral("path")).toString();
        entry.size =
            static_cast<qint64>(obj.value(QStringLiteral("size")).toDouble());
        entry.sha256 = obj.value(QStringLiteral("sha256")).toString();
        entry.createdAt =
            obj.value(QStringLiteral("created_at")).toString();
        if (entry.id == 0) {
            continue; // malformed entry: skip, keep the list honest
        }
        entries.append(entry);
    }
    m_caches.insert(agentId, entries);
    // Only the on-screen list rebuilds; a background implant's cache
    // update waits until the operator selects it.
    if (agentId == m_agentId) {
        m_entries = entries;
        rebuild();
    }
}

void DownloadsViewer::emitSaveFor(int row)
{
    if (row < 0 || row >= m_entries.size()) {
        return;
    }
    const Entry entry = m_entries.at(row); // copy: a refetch may land
    emit saveRequested(entry.id, entry.filename);
}

void DownloadsViewer::rebuild()
{
    const int columns = m_table->columnCount();
    // setRowCount(0) first: it wipes the rows AND any leftover spans, so
    // a previous rebuild's empty-state hint cannot linger over new rows.
    m_table->setRowCount(0);

    if (m_entries.isEmpty()) {
        // Empty-state hint as a single spanning row (the table keeps its
        // frame; the hint names the implant when one is selected).
        // No-selection keys off the id alone: an implant without a display
        // name still gets its id in the hint, never "no agent selected".
        auto *hint = new QTableWidgetItem(
            m_agentId.isEmpty()
                ? QStringLiteral("no agent selected")
                : QStringLiteral("no downloads for %1 yet — run the download "
                                 "task on it")
                      .arg(agentNameOrId(m_agentId, m_agentName)));
        hint->setFlags(Qt::ItemIsEnabled); // not selectable, not editable
        hint->setTextAlignment(Qt::AlignCenter);
        m_table->setRowCount(1);
        m_table->setItem(0, 0, hint);
        m_table->setSpan(0, 0, 1, columns);
        return;
    }

    m_table->setRowCount(m_entries.size());
    for (int row = 0; row < m_entries.size(); ++row) {
        const Entry &entry = m_entries.at(row);

        auto *fileItem = new QTableWidgetItem(entry.filename);
        fileItem->setData(Qt::UserRole, entry.id);
        fileItem->setToolTip(QStringLiteral("task #%1 — %2 bytes\n%3")
                                 .arg(entry.taskId)
                                 .arg(entry.size)
                                 .arg(entry.path));
        m_table->setItem(row, 0, fileItem);

        auto *pathItem = new QTableWidgetItem(entry.path);
        pathItem->setToolTip(entry.path);
        m_table->setItem(row, 1, pathItem);

        auto *sizeItem = new QTableWidgetItem(humanSize(entry.size));
        sizeItem->setToolTip(QStringLiteral("%1 bytes").arg(entry.size));
        m_table->setItem(row, 2, sizeItem);

        auto *shaItem = new QTableWidgetItem(entry.sha256);
        shaItem->setToolTip(entry.sha256);
        m_table->setItem(row, 3, shaItem);

        auto *timeItem = new QTableWidgetItem(shortTimestamp(entry.createdAt));
        timeItem->setToolTip(entry.createdAt);
        m_table->setItem(row, 4, timeItem);
    }
}
