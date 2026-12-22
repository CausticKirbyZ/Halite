#pragma once

#include <QHash>
#include <QJsonArray>
#include <QVector>
#include <QWidget>

class QLabel;
class QPushButton;
class QTableWidget;

/*
 * Downloads tab: every file the selected implant has pulled with the
 * `download` task — one row per completed download, newest first. Caches
 * are cached PER AGENT: switching implants swaps in that implant's cached
 * list (a background refresh keeps it fresh), and downloads landing for a
 * background implant update its cache too. Double-clicking a row (or the
 * Save… button) fetches the stored bytes from the server and writes them
 * to the chosen path. Refresh re-fetches the list from the server; new
 * downloads also arrive live via the websocket.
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

    // Cache *downloads* (the server's downloads array, newest first)
    // under its owning agent; each entry carries {id, task_id, path,
    // filename, size, sha256, created_at}. The view rebuilds only while
    // that implant is the one on screen.
    void setDownloads(const QString &agentId, const QJsonArray &downloads);

    // List size (headless verification hooks dump this).
    int downloadCount() const { return m_entries.size(); }

signals:
    void refreshRequested();
    // The operator asked to write the download to disk (double-click or
    // the Save… button): MainWindow picks the path and fetches the bytes.
    void saveRequested(qint64 downloadId, const QString &suggestedName);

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

    void rebuild();
    void emitSaveFor(int row);

    // The on-screen list (newest first) and the per-agent caches behind
    // it. Metadata only — the bytes stay on the server until a save.
    QVector<Entry> m_entries;
    QHash<QString, QVector<Entry>> m_caches;
    QString m_agentId;  // implant the view is scoped to
    QString m_agentName; // its display name (label / empty state)
    QPushButton *m_refreshButton = nullptr;
    QPushButton *m_saveButton = nullptr;
    QLabel *m_agentLabel = nullptr;
    QTableWidget *m_table = nullptr;
};
