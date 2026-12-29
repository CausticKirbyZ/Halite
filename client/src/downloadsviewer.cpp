#include "downloadsviewer.h"

#include "uicommon.h"
#include "uifmt.h"

#include <QBuffer>
#include <QCheckBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QPdfDocument>
#include <QPdfView>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSplitter>
#include <QStackedWidget>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>

namespace {

// A content search may have up to 200 candidates. Four concurrent fetches
// keep the server from seeing a burst while leaving enough parallelism for
// a slow link; the queue and pending set in DownloadsViewer bound the work,
// and cancelling a replaced query clears/aborts those fetches.
constexpr int kMaxContentFetches = 4;

QString pdfErrorText(QPdfDocument::Error error)
{
    switch (error) {
    case QPdfDocument::Error::InvalidFileFormat:
        return QStringLiteral("invalid PDF file");
    case QPdfDocument::Error::IncorrectPassword:
        return QStringLiteral("PDF password is incorrect");
    case QPdfDocument::Error::UnsupportedSecurityScheme:
        return QStringLiteral("unsupported PDF security scheme");
    case QPdfDocument::Error::FileNotFound:
        return QStringLiteral("PDF data not found");
    case QPdfDocument::Error::DataNotYetAvailable:
        return QStringLiteral("PDF data not loaded yet");
    case QPdfDocument::Error::None:
    case QPdfDocument::Error::Unknown:
        break;
    }
    return QStringLiteral("PDF could not be rendered");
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
    m_saveButton = new QPushButton(QStringLiteral("Save..."));
    m_saveButton->setObjectName(QStringLiteral("downloadsSaveButton"));
    m_saveButton->setToolTip(QStringLiteral(
        "Write the selected download to a local file"));
    m_saveButton->setEnabled(false);
    m_agentLabel = new QLabel(noAgentSelectedText());
    m_agentLabel->setObjectName(QStringLiteral("downloadsAgentLabel"));
    // Implant names are not HTML-safe (audit §6.10): plain text only.
    m_agentLabel->setTextFormat(Qt::PlainText);
    toolbar->addWidget(m_refreshButton);
    toolbar->addWidget(m_saveButton);
    toolbar->addStretch(1);
    toolbar->addWidget(m_agentLabel);
    layout->addLayout(toolbar);

    // Search row across the top of the tab. The checkbox is off by
    // default, so the common case stays a cheap filename-only filter.
    auto *searchRow = new QHBoxLayout;
    searchRow->setContentsMargins(0, 0, 0, 0);
    searchRow->setSpacing(4);
    m_search = new QLineEdit;
    m_search->setObjectName(QStringLiteral("downloadsSearch"));
    m_search->setPlaceholderText(QStringLiteral("Search filenames..."));
    m_search->setClearButtonEnabled(true);
    m_search->setMinimumWidth(220);
    m_search->setToolTip(QStringLiteral(
        "Filter downloads by filename (case-insensitive). Enable "
        "\"Search in files\" to also match .txt file contents."));
    m_searchInFiles = new QCheckBox(QStringLiteral("Search in files"));
    m_searchInFiles->setObjectName(QStringLiteral("downloadsSearchInFiles"));
    m_searchInFiles->setToolTip(QStringLiteral(
        "Also search the contents of .txt downloads. A download matches "
        "when its filename OR its text contents contain the query. "
        "PDFs are viewable but not content-searched yet."));
    m_searchStatus = new QLabel;
    m_searchStatus->setObjectName(QStringLiteral("downloadsSearchStatus"));
    m_searchStatus->setTextFormat(Qt::PlainText);
    searchRow->addWidget(m_search, 1);
    searchRow->addWidget(m_searchInFiles);
    searchRow->addWidget(m_searchStatus);
    layout->addLayout(searchRow);

    // Left: the existing metadata table. Right: the preview pane. The
    // splitter follows the Files tab's two-pane pattern; the list keeps
    // most of the space until the operator drags it otherwise.
    m_splitter = new QSplitter(Qt::Horizontal);
    m_splitter->setObjectName(QStringLiteral("downloadsSplitter"));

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

    auto *previewPane = new QWidget;
    auto *previewLayout = new QVBoxLayout(previewPane);
    previewLayout->setContentsMargins(4, 0, 0, 0);
    previewLayout->setSpacing(4);
    m_previewInfo = new QLabel;
    m_previewInfo->setObjectName(QStringLiteral("downloadsPreviewInfo"));
    m_previewInfo->setTextFormat(Qt::PlainText);
    m_previewInfo->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_previewStack = new QStackedWidget;
    m_previewStack->setObjectName(QStringLiteral("downloadsPreviewStack"));
    m_previewPlaceholder = new QLabel(QStringLiteral("select a download to preview"));
    m_previewPlaceholder->setObjectName(QStringLiteral("downloadsPreviewPlaceholder"));
    m_previewPlaceholder->setTextFormat(Qt::PlainText);
    m_previewPlaceholder->setAlignment(Qt::AlignCenter);
    m_previewPlaceholder->setWordWrap(true);
    m_textPreview = new QPlainTextEdit;
    m_textPreview->setObjectName(QStringLiteral("downloadsTextPreview"));
    m_textPreview->setReadOnly(true);
    m_textPreview->setLineWrapMode(QPlainTextEdit::WidgetWidth);
    m_pdfDocument = new QPdfDocument(this);
    m_pdfView = new QPdfView;
    m_pdfView->setObjectName(QStringLiteral("downloadsPdfView"));
    m_pdfView->setDocument(m_pdfDocument);
    m_pdfView->setZoomMode(QPdfView::ZoomMode::FitToWidth);
    m_pdfBuffer = new QBuffer(this);
    m_previewStack->addWidget(m_previewPlaceholder);
    m_previewStack->addWidget(m_textPreview);
    m_previewStack->addWidget(m_pdfView);
    previewLayout->addWidget(m_previewInfo);
    previewLayout->addWidget(m_previewStack, 1);

    m_splitter->addWidget(m_table);
    m_splitter->addWidget(previewPane);
    m_splitter->setStretchFactor(0, 1);
    m_splitter->setStretchFactor(1, 1);
    m_splitter->setSizes(QList<int>{640, 480});
    layout->addWidget(m_splitter, 1);

    connect(m_refreshButton, &QPushButton::clicked, this,
            &DownloadsViewer::refreshRequested);
    connect(m_saveButton, &QPushButton::clicked, this, [this] {
        emitSaveFor(m_table->currentRow());
    });
    // Double-click is the other save gesture (a single click selects and
    // previews — the Save button follows the selection).
    connect(m_table, &QTableWidget::cellDoubleClicked, this,
            [this](int row, int) { emitSaveFor(row); });
    connect(m_table, &QTableWidget::itemSelectionChanged, this, [this] {
        if (m_refreshingTable) {
            return;
        }
        m_saveButton->setEnabled(m_table->currentRow() >= 0);
        requestPreviewForRow(m_table->currentRow());
    });
    connect(m_search, &QLineEdit::textChanged, this, [this] {
        applySearch(/*reuseContentResults=*/false);
    });
    connect(m_searchInFiles, &QCheckBox::toggled, this, [this] {
        m_search->setPlaceholderText(m_searchInFiles->isChecked()
            ? QStringLiteral("Search filenames or TXT contents...")
            : QStringLiteral("Search filenames..."));
        applySearch(/*reuseContentResults=*/false);
    });
    connect(m_pdfDocument, &QPdfDocument::passwordRequired, this, [this] {
        if (m_previewIsPdf) {
            m_previewIsPdf = false;
            showPreviewMessage(QStringLiteral(
                "password-protected PDFs are not supported yet"));
        }
    });
    connect(m_pdfDocument, &QPdfDocument::statusChanged, this,
            [this](QPdfDocument::Status status) {
                if (status == QPdfDocument::Status::Error && m_previewIsPdf) {
                    m_previewIsPdf = false;
                    showPreviewMessage(pdfErrorText(m_pdfDocument->error()));
                }
            });

    refreshTable(); // empty-state hint until an agent is selected
}

void DownloadsViewer::setAgent(const QString &agentId,
                               const QString &displayName)
{
    const bool switched = agentId != m_agentId;
    if (switched) {
        m_agentId = agentId;
        // Swap in the cached list (empty when the implant has no
        // downloads yet). Content results belong to the old list, so a
        // switched implant starts with a clean filename filter; its saved
        // query is restored and re-applied below.
        m_entries = m_caches.value(agentId);
        resetPreview();
        cancelContentSearch();
        m_contentResults.clear();
        m_search->blockSignals(true);
        m_search->setText(m_searches.value(agentId));
        m_search->blockSignals(false);
    }
    // Assign the name BEFORE any rebuild: the empty-state hint names the
    // implant, so rebuilding first would leak the previous agent's name
    // into the new one's hint.
    m_agentName = displayName;
    m_agentLabel->setText(agentId.isEmpty()
                              ? noAgentSelectedText()
                              : agentDisplayText(agentId, displayName));
    m_refreshButton->setEnabled(!agentId.isEmpty());
    // Rebuild when the selected implant changed, and while the hint is
    // showing because it names the implant — that also covers a display
    // name arriving for the implant already on screen.
    if (switched || m_entries.isEmpty()) {
        applySearch(/*reuseContentResults=*/false);
    }
}

void DownloadsViewer::dropAgent(const QString &agentId)
{
    m_caches.remove(agentId);
    m_searches.remove(agentId);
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
        // Integer-preserving reads (audit §6.3/§6.12): toDouble() turned
        // a missing/wrong-typed id into a plausible 0 (and rounded big
        // ids through a double).
        entry.id = jsonId(obj.value(QStringLiteral("id")));
        entry.taskId = jsonId(obj.value(QStringLiteral("task_id")));
        entry.filename = obj.value(QStringLiteral("filename")).toString();
        entry.path = obj.value(QStringLiteral("path")).toString();
        entry.size = jsonId(obj.value(QStringLiteral("size")));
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
    // update waits until the operator selects it. A content search in
    // progress keeps its completed results and queues only new/changed
    // .txt candidates.
    if (agentId == m_agentId) {
        m_entries = entries;
        applySearch(/*reuseContentResults=*/true);
    }
}

void DownloadsViewer::setDownloadBytes(qint64 downloadId,
                                       const QByteArray &bytes)
{
    if (m_contentPending.contains(downloadId)) {
        const QString expectedSha = m_contentPendingSha.take(downloadId);
        m_contentPending.remove(downloadId);
        const bool matched = decodeText(bytes).contains(
            m_contentQuery, Qt::CaseInsensitive);
        m_contentResults.insert(downloadId,
                                ContentResult{expectedSha, matched});
        updateVisibleEntries();
        startNextContentFetch();
    }

    if (downloadId != m_previewId) {
        return; // a background content-search result, not the preview
    }
    const Entry *entry = nullptr;
    for (const Entry &candidate : m_visibleEntries) {
        if (candidate.id == downloadId) {
            entry = &candidate;
            break;
        }
    }
    if (!entry) {
        for (const Entry &candidate : m_entries) {
            if (candidate.id == downloadId) {
                entry = &candidate;
                break;
            }
        }
    }
    if (!entry) {
        return;
    }

    m_previewBytes = bytes;
    const QString filename = entry->filename;
    if (isTextFile(filename)) {
        showTextPreview(*entry, bytes);
    } else if (filename.endsWith(QLatin1String(".pdf"), Qt::CaseInsensitive)) {
        showPdfPreview(*entry, bytes);
    } else {
        showPreviewMessage(QStringLiteral(
            "no preview for this file type — use Save…"));
    }
}

void DownloadsViewer::setDownloadBytesFailed(qint64 downloadId,
                                             const QString &message)
{
    if (m_contentPending.contains(downloadId)) {
        m_contentPending.remove(downloadId);
        m_contentPendingSha.remove(downloadId);
        // A failed fetch is not cached as a miss: repeating the search can
        // retry it. The current query simply does not show that row.
        startNextContentFetch();
    }
    if (downloadId == m_previewId) {
        showPreviewMessage(message);
    }
}

void DownloadsViewer::applySearch(bool reuseContentResults)
{
    if (!m_agentId.isEmpty()) {
        m_searches.insert(m_agentId, m_search->text());
    }
    const QString query = m_search->text().trimmed();

    if (query.isEmpty() || !m_searchInFiles->isChecked()) {
        cancelContentSearch();
        m_contentResults.clear();
        updateVisibleEntries();
        refreshTable();
        return;
    }

    if (!reuseContentResults) {
        startContentSearch();
    } else {
        // A refresh can add downloads or change a stored file's sha256.
        // Keep completed results for unchanged bytes, queue only what is
        // new or stale, and leave the current generation untouched.
        queueContentCandidates();
        if (!m_contentQueue.isEmpty() || !m_contentPending.isEmpty()) {
            m_contentSearchActive = true;
            updateContentStatus();
            startNextContentFetch();
        }
    }
    updateVisibleEntries();
    refreshTable();
}

void DownloadsViewer::startContentSearch()
{
    cancelContentSearch();
    m_contentQuery = m_search->text().trimmed();
    queueContentCandidates();
    m_contentSearchActive = !m_contentQueue.isEmpty();
    updateContentStatus();
    startNextContentFetch();
}

void DownloadsViewer::cancelContentSearch()
{
    m_contentQueue.clear();
    m_contentPending.clear();
    m_contentPendingSha.clear();
    m_contentResults.clear();
    m_contentSearchActive = false;
    m_searchStatus->clear();
    emit cancelContentSearchRequested();
}

void DownloadsViewer::queueContentCandidates()
{
    const QString query = m_search->text().trimmed();
    if (query.isEmpty() || !m_searchInFiles->isChecked()) {
        return;
    }
    for (const Entry &entry : m_entries) {
        if (filenameMatches(entry, query) || !isTextFile(entry.filename)) {
            continue; // filename OR contents; only text needs a fetch
        }
        if (m_contentPending.contains(entry.id) ||
            m_contentQueue.contains(entry.id)) {
            continue;
        }
        const auto cached = m_contentResults.constFind(entry.id);
        if (cached != m_contentResults.constEnd() &&
            cached->sha256 == entry.sha256) {
            continue; // already searched (match or miss) for these bytes
        }
        m_contentQueue.append(entry.id);
        m_contentPendingSha.insert(entry.id, entry.sha256);
    }
}

void DownloadsViewer::startNextContentFetch()
{
    while (m_contentPending.size() < kMaxContentFetches &&
           !m_contentQueue.isEmpty()) {
        const qint64 id = m_contentQueue.takeFirst();
        m_contentPending.insert(id);
        const Entry *entry = nullptr;
        for (const Entry &candidate : m_entries) {
            if (candidate.id == id) {
                entry = &candidate;
                break;
            }
        }
        if (!entry) {
            m_contentPending.remove(id);
            m_contentPendingSha.remove(id);
            continue;
        }
        // A refresh may have changed the bytes while this candidate was
        // queued; verify against the entry's current hash when it starts.
        m_contentPendingSha[id] = entry->sha256;
        emit contentSearchRequested(entry->id, entry->size, entry->sha256);
    }
    updateContentStatus();
    if (m_contentPending.isEmpty() && m_contentQueue.isEmpty()) {
        finishContentSearch();
    }
}

void DownloadsViewer::finishContentSearch()
{
    if (!m_contentSearchActive) {
        return;
    }
    m_contentSearchActive = false;
    int matches = 0;
    for (auto it = m_contentResults.cbegin(); it != m_contentResults.cend(); ++it) {
        if (it->matched) {
            ++matches;
        }
    }
    m_searchStatus->setText(matches == 0
        ? QStringLiteral("no TXT content matches")
        : QStringLiteral("%1 TXT content match%2").arg(matches)
              .arg(matches == 1 ? QString() : QLatin1String("es")));
    updateVisibleEntries();
    refreshTable();
}

void DownloadsViewer::updateVisibleEntries()
{
    m_visibleEntries.clear();
    const QString query = m_search->text().trimmed();
    const bool searchContents = m_searchInFiles->isChecked() &&
                                !query.isEmpty();
    m_visibleEntries.reserve(m_entries.size());
    for (const Entry &entry : m_entries) {
        if (filenameMatches(entry, query)) {
            m_visibleEntries.append(entry);
            continue;
        }
        if (!searchContents) {
            continue;
        }
        const auto result = m_contentResults.constFind(entry.id);
        if (result != m_contentResults.constEnd() &&
            result->sha256 == entry.sha256 && result->matched) {
            m_visibleEntries.append(entry);
        }
    }
}

void DownloadsViewer::updateContentStatus()
{
    if (!m_contentSearchActive) {
        return;
    }
    const int remaining = m_contentQueue.size() + m_contentPending.size();
    m_searchStatus->setText(QStringLiteral(
        "searching TXT contents (%1 remaining)").arg(remaining));
}

bool DownloadsViewer::filenameMatches(const Entry &entry,
                                      const QString &query) const
{
    return query.isEmpty() ||
           entry.filename.contains(query, Qt::CaseInsensitive);
}

bool DownloadsViewer::isTextFile(const QString &filename) const
{
    return filename.endsWith(QLatin1String(".txt"), Qt::CaseInsensitive);
}

QString DownloadsViewer::decodeText(const QByteArray &bytes)
{
    QString text = QString::fromUtf8(bytes);
    if (text.startsWith(QChar(0xFEFF))) {
        text.remove(0, 1); // UTF-8 BOM
    }
    return text;
}

void DownloadsViewer::resetPreview()
{
    m_previewId = 0;
    m_previewIsPdf = false;
    m_previewBytes.clear();
    m_previewInfo->clear();
    const QString placeholder = m_agentId.isEmpty()
        ? QStringLiteral("select a download to preview")
        : QStringLiteral("no download selected");
    m_previewPlaceholder->setText(placeholder);
    m_previewStack->setCurrentWidget(m_previewPlaceholder);
}

void DownloadsViewer::showPreviewMessage(const QString &message)
{
    m_previewPlaceholder->setText(message);
    m_previewStack->setCurrentWidget(m_previewPlaceholder);
}

void DownloadsViewer::showTextPreview(const Entry &entry,
                                      const QByteArray &bytes)
{
    m_previewIsPdf = false;
    m_previewInfo->setText(QStringLiteral("%1 — %2")
                               .arg(entry.filename, humanSize(entry.size)));
    m_textPreview->setPlainText(decodeText(bytes));
    m_previewStack->setCurrentWidget(m_textPreview);
}

void DownloadsViewer::showPdfPreview(const Entry &entry,
                                     const QByteArray &bytes)
{
    m_previewIsPdf = true;
    m_previewInfo->setText(QStringLiteral("%1 — %2")
                               .arg(entry.filename, humanSize(entry.size)));
    // QPdfDocument reads from the device, so the buffer must stay alive
    // while the load runs. Close the previous document before replacing
    // its bytes. Show the view before load(): an invalid or passworded
    // PDF can emit its error/password signal synchronously, and those
    // handlers need the preview flag already set to replace this page.
    m_pdfDocument->close();
    // QBuffer must be closed when its data is replaced; QPdfDocument
    // reads an already-open device, so reopening before load() matters.
    m_pdfBuffer->close();
    m_pdfBuffer->setData(bytes);
    m_pdfBuffer->open(QIODevice::ReadOnly);
    m_pdfBuffer->seek(0);
    m_previewStack->setCurrentWidget(m_pdfView);
    m_pdfDocument->load(m_pdfBuffer);
}

void DownloadsViewer::requestPreviewForRow(int row)
{
    const Entry *entry = entryForRow(row);
    if (!entry) {
        resetPreview();
        return;
    }
    m_previewId = entry->id;
    m_previewIsPdf = false;
    m_previewBytes.clear();
    m_previewInfo->setText(QStringLiteral("%1 — %2")
                               .arg(entry->filename, humanSize(entry->size)));
    showPreviewMessage(QStringLiteral("loading..."));
    emit previewRequested(entry->id, entry->size, entry->sha256);
}

void DownloadsViewer::refreshTable()
{
    m_refreshingTable = true;
    qint64 selectedId = 0;
    if (const QTableWidgetItem *item = m_table->item(m_table->currentRow(), 0)) {
        selectedId = item->data(Qt::UserRole).toLongLong();
    }

    // setRowCount(0) first: it wipes the rows AND any leftover spans, so
    // a previous rebuild's empty-state hint cannot linger over new rows.
    m_table->setRowCount(0);

    if (m_visibleEntries.isEmpty()) {
        if (m_entries.isEmpty()) {
            // Empty-state hint as a single spanning row (the table keeps
            // its frame; the shared hint names the implant when one is
            // selected, keyed off the id alone — an implant without a
            // display name still gets its id, never "no agent selected").
            showTableEmptyState(
                m_table,
                agentEmptyStateText(m_agentId, m_agentName,
                                    QStringLiteral("downloads"),
                                    QStringLiteral("run the download task on "
                                                   "it")));
        } else {
            showTableEmptyState(
                m_table,
                QStringLiteral("no downloads match \"%1\"")
                    .arg(m_search->text().trimmed()));
        }
    } else {
        m_table->setRowCount(m_visibleEntries.size());
        for (int row = 0; row < m_visibleEntries.size(); ++row) {
            const Entry &entry = m_visibleEntries.at(row);

            auto *fileItem = new QTableWidgetItem(entry.filename);
            fileItem->setData(Qt::UserRole, QVariant(entry.id));
            fileItem->setToolTip(QStringLiteral("task #%1 — %2\n%3")
                                     .arg(entry.taskId)
                                     .arg(exactBytesText(entry.size))
                                     .arg(entry.path));
            m_table->setItem(row, 0, fileItem);

            auto *pathItem = new QTableWidgetItem(entry.path);
            pathItem->setToolTip(entry.path);
            m_table->setItem(row, 1, pathItem);

            auto *sizeItem = new QTableWidgetItem(humanSize(entry.size));
            sizeItem->setToolTip(exactBytesText(entry.size));
            m_table->setItem(row, 2, sizeItem);

            auto *shaItem = new QTableWidgetItem(entry.sha256);
            shaItem->setToolTip(entry.sha256);
            m_table->setItem(row, 3, shaItem);

            auto *timeItem = new QTableWidgetItem(shortTimestamp(entry.createdAt));
            timeItem->setToolTip(entry.createdAt);
            m_table->setItem(row, 4, timeItem);
        }
    }

    int selectedRow = -1;
    if (selectedId != 0) {
        for (int row = 0; row < m_visibleEntries.size(); ++row) {
            if (m_visibleEntries.at(row).id == selectedId) {
                selectedRow = row;
                break;
            }
        }
    }
    if (selectedRow >= 0) {
        m_table->selectRow(selectedRow);
    }
    m_refreshingTable = false;
    m_saveButton->setEnabled(m_table->currentRow() >= 0);
    if (selectedRow < 0 && m_previewId != 0) {
        resetPreview();
    } else if (selectedRow >= 0 &&
               m_visibleEntries.at(selectedRow).id != m_previewId) {
        requestPreviewForRow(selectedRow);
    }
}

void DownloadsViewer::emitSaveFor(int row)
{
    const Entry *entry = entryForRow(row);
    if (!entry) {
        return;
    }
    const Entry copy = *entry; // a refetch may land
    // The recorded size/sha256 ride along so the transfer is verified
    // before the commit (audit §5.3).
    emit saveRequested(copy.id, copy.filename, copy.size, copy.sha256);
}

const DownloadsViewer::Entry *DownloadsViewer::entryForRow(int row) const
{
    if (row < 0 || row >= m_visibleEntries.size()) {
        return nullptr;
    }
    return &m_visibleEntries.at(row);
}