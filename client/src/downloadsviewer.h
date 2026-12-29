#pragma once

#include <QByteArray>
#include <QHash>
#include <QJsonArray>
#include <QSet>
#include <QStringList>
#include <QVector>
#include <QWidget>

class QBuffer;
class QCheckBox;
class QLabel;
class QLineEdit;
class QPdfDocument;
class QPdfView;
class QPlainTextEdit;
class QPushButton;
class QSplitter;
class QStackedWidget;
class QTableWidget;

/*
 * Downloads tab: every file the selected implant has pulled with the
 * `download` task — one row per completed download, newest first. Caches
 * are cached PER AGENT: switching implants swaps in that implant's cached
 * list (a background refresh keeps it fresh), and downloads landing for a
 * background implant update its cache too.
 *
 * The tab is split: the metadata table stays on the left, while the right
 * pane previews the selected download. TXT files render as plain text;
 * PDFs render through Qt Pdf. Other types keep their Save… action but show
 * a short "not previewable" hint instead of dumping binary bytes.
 *
 * The search field filters the list by filename by default. The optional
 * "Search in files" checkbox broadens that to a case-insensitive search
 * inside `.txt` downloads: a row matches when its filename OR its decoded
 * contents contain the query. Content searches are asynchronous, bounded
 * and cancellable; PDFs remain viewable but are not content-searched yet.
 */
class DownloadsViewer : public QWidget
{
    Q_OBJECT
public:
    explicit DownloadsViewer(QWidget *parent = nullptr);

    // Scope the list to an implant: shows that implant's cached list
    // (empty state when it has no downloads yet). Calling it again with
    // the same id only refreshes the label and the empty-state hint
    // (which names the implant), so the agent-detail arrival can hand
    // over the real name without dropping the list. Empty id = no agent
    // selected.
    void setAgent(const QString &agentId, const QString &displayName);

    // Drop every scrap of state for an implant (agent deleted); resets
    // the view when it was the one on screen.
    void dropAgent(const QString &agentId);

    // Every implant with a cached list (a session reset drops them all).
    QStringList cachedAgents() const { return m_caches.keys(); }

    // Cache *downloads* (the server's downloads array, newest first)
    // under its owning agent; each entry carries {id, task_id, path,
    // filename, size, sha256, created_at}. The view rebuilds only while
    // that implant is the one on screen.
    void setDownloads(const QString &agentId, const QJsonArray &downloads);

    // Feed one ApiClient::fetchDownloadBytes() result back into the view.
    // The id routes it to the current preview and/or the active content
    // search; stale results are dropped.
    void setDownloadBytes(qint64 downloadId, const QByteArray &bytes);
    void setDownloadBytesFailed(qint64 downloadId, const QString &message);

    // List sizes (headless verification hooks dump these).
    int downloadCount() const { return m_entries.size(); }
    int visibleDownloadCount() const { return m_visibleEntries.size(); }

signals:
    void refreshRequested();
    // The operator asked to write the download to disk (double-click or
    // the Save… button): MainWindow picks the path and fetches the bytes.
    // The row's recorded size/sha256 ride along so the transfer is
    // verified before the commit (audit §5.3).
    void saveRequested(qint64 downloadId, const QString &suggestedName,
                       qint64 expectedSize, const QString &expectedSha256);
    // The selected row needs its bytes for preview, or the content search
    // needs a candidate's bytes. MainWindow forwards both to the same
    // ApiClient fetch; *contentSearch* keeps their request families apart.
    void previewRequested(qint64 downloadId, qint64 expectedSize,
                          const QString &expectedSha256);
    void contentSearchRequested(qint64 downloadId, qint64 expectedSize,
                                const QString &expectedSha256);
    // A new/unchecked search supersedes the old one: MainWindow cancels
    // every in-flight "download-search:" fetch.
    void cancelContentSearchRequested();

private:
    struct Entry {
        qint64 id = 0;
        qint64 taskId = 0;
        QString filename;
        QString path;
        qint64 size = 0;
        QString sha256;
        QString createdAt; // RFC3339, shown short in the table
    };

    // One completed (or failed) content-search result. The sha256 makes a
    // cached miss/reuse safe across list refreshes: a refreshed download
    // with different bytes is fetched again.
    struct ContentResult {
        QString sha256;
        bool matched = false;
    };

    void refreshTable();
    void resetPreview();
    void updateVisibleEntries();
    void applySearch(bool reuseContentResults);
    void startContentSearch();
    void cancelContentSearch();
    void queueContentCandidates();
    void startNextContentFetch();
    void finishContentSearch();
    void updateContentStatus();
    bool filenameMatches(const Entry &entry, const QString &query) const;
    bool isTextFile(const QString &filename) const;
    static QString decodeText(const QByteArray &bytes);
    void showPreviewMessage(const QString &message);
    void showTextPreview(const Entry &entry, const QByteArray &bytes);
    void showPdfPreview(const Entry &entry, const QByteArray &bytes);
    void requestPreviewForRow(int row);
    void emitSaveFor(int row);
    const Entry *entryForRow(int row) const;

    // The unfiltered on-screen list (newest first) and the per-agent
    // caches behind it. Metadata only — the bytes stay on the server
    // until a preview, content search or save asks for them.
    QVector<Entry> m_entries;
    QHash<QString, QVector<Entry>> m_caches;
    QString m_agentId;  // implant the view is scoped to
    QString m_agentName; // its display name (label / empty state)

    // m_visibleEntries is what the table shows after filtering; row
    // handlers must map through it (or the download id stored on the row)
    // rather than indexing m_entries directly.
    QVector<Entry> m_visibleEntries;
    QLineEdit *m_search = nullptr;
    QCheckBox *m_searchInFiles = nullptr;
    QLabel *m_searchStatus = nullptr;
    QHash<QString, QString> m_searches; // per-agent filename query

    // Bounded, cancellable `.txt` content search. Cancelling clears the
    // queue/pending sets and aborts the fetches, so a replaced query's
    // replies cannot land in the new result set.
    QString m_contentQuery;
    QVector<qint64> m_contentQueue;
    QSet<qint64> m_contentPending;
    QHash<qint64, QString> m_contentPendingSha;
    QHash<qint64, ContentResult> m_contentResults;
    bool m_contentSearchActive = false;

    qint64 m_previewId = 0;
    bool m_previewIsPdf = false;
    QByteArray m_previewBytes;
    QSplitter *m_splitter = nullptr;
    QPushButton *m_refreshButton = nullptr;
    QPushButton *m_saveButton = nullptr;
    QLabel *m_agentLabel = nullptr;
    QTableWidget *m_table = nullptr;
    QLabel *m_previewInfo = nullptr;
    QStackedWidget *m_previewStack = nullptr;
    QLabel *m_previewPlaceholder = nullptr;
    QPlainTextEdit *m_textPreview = nullptr;
    QPdfDocument *m_pdfDocument = nullptr;
    QPdfView *m_pdfView = nullptr;
    QBuffer *m_pdfBuffer = nullptr;
    bool m_refreshingTable = false;
};