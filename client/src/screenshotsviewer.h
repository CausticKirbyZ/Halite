#pragma once

#include <QHash>
#include <QImage>
#include <QJsonArray>
#include <QJsonObject>
#include <QVector>
#include <QWidget>

class QLabel;
class QPushButton;
class QScrollArea;

/*
 * Screenshots tab: a gallery of every screenshot each implant has taken —
 * one thumbnail per completed `screenshot` task, newest first. Galleries
 * are cached PER AGENT: switching implants swaps in that implant's cached
 * gallery (a background refresh keeps it fresh), and captures landing for
 * a background implant update its cache too. Thumbnails wrap in a grid
 * inside a scroll area; clicking one opens the full-size capture (with a
 * save button). Refresh re-fetches the gallery from the server; new
 * captures also arrive live via the websocket.
 */
class ScreenshotsViewer : public QWidget
{
    Q_OBJECT
public:
    explicit ScreenshotsViewer(QWidget *parent = nullptr);

    // Scope the gallery to an implant: shows that implant's cached
    // gallery (empty state when it has no captures yet). Calling it again
    // with the same id only refreshes the label and the empty-state hint
    // (which names the implant), so the agent-detail arrival can hand
    // over the real name without dropping the gallery. Empty id = no
    // agent selected.
    void setAgent(const QString &agentId, const QString &displayName);

    // Drop every scrap of state for an implant (agent deleted); resets
    // the view when it was the one on screen.
    void dropAgent(const QString &agentId);

    // Every implant with a cached gallery (a session reset drops them
    // all).
    QStringList cachedAgents() const { return m_galleries.keys(); }

    // Cache *shots* (the server's screenshots array, newest first) under
    // its owning agent; each entry carries {task_id, completed_at,
    // data_b64}. Returns the number of entries whose image would not
    // decode (the caller surfaces them — silently skipping data loss is
    // what the old code did, audit §5.1). The view rebuilds only while
    // that implant is the one on screen.
    int setShots(const QString &agentId, const QJsonArray &shots);

    // Incremental gallery insert (audit §5.1): one completed capture
    // from a task_complete event, no network refetch. Same decode/budget
    // rules as setShots; returns the number of entries skipped
    // (0 or 1). Newest-first order is preserved (the insert goes to the
    // front).
    int addShot(const QString &agentId, qint64 taskId,
                const QString &completedAt, const QString &dataB64);

    // Gallery size (headless verification hooks dump this).
    int shotCount() const { return m_shots.size(); }

signals:
    void refreshRequested();

protected:
    void resizeEvent(QResizeEvent *event) override;

private:
    struct Shot {
        qint64 taskId = 0;
        QString completedAt; // RFC3339, shown short in the caption
        QByteArray raw;      // the encoded capture (the save path writes
                             // THESE bytes, not a re-encode)
        QImage thumb;        // decoded, scaled to the grid cell — the
                             // grid never touches the full image
        bool decoded = false; // raw loadFromData succeeded
        bool jpeg = false;   // source encoding (the save dialog picks
                             // the extension)
    };

    // Grid columns that fit *width* pixels of viewport.
    int columnsForWidth(int width) const;
    void rebuild();
    void openFullSize(int index);
    // Decodes *raw* into the shot's thumbnail (once, at insert time);
    // false when the bytes are not a decodable image.
    static bool decodeThumb(Shot &shot);
    // Total raw bytes of a cached gallery (the global budget's account).
    static qint64 galleryBytes(const QVector<Shot> &gallery);
    // Global memory budget upkeep (audit §5.1): decoded captures are
    // memory-heavy, so the total raw bytes across every cached gallery
    // is capped; over budget, the oldest-touched gallery is evicted
    // wholesale (the on-screen one last).
    void enforceByteBudget(const QString &touchedAgent);

    // Decoded captures kept per agent (newest first). The per-agent
    // count bound keeps one implant's gallery sane; the global byte
    // budget (kGalleryByteBudget) bounds the TOTAL across implants —
    // the old code had a count bound only, so every cached agent could
    // hold fifty full-size QImages at once.
    static constexpr int kCachedShotsPerAgent = 50;
    static constexpr qint64 kGalleryByteBudget = 128LL * 1024 * 1024;

    QVector<Shot> m_shots;         // the on-screen gallery
    QHash<QString, QVector<Shot>> m_galleries; // per-agent caches
    // Gallery touch order, oldest first (the budget evicts from here).
    QStringList m_galleryOrder;
    qint64 m_cachedBytes = 0;      // total raw bytes across m_galleries
    QString m_agentId;             // implant the view is scoped to
    QString m_agentName;           // its display name (label / empty state)
    int m_columns = 1; // column count of the grid as last built
    QPushButton *m_refreshButton = nullptr;
    QLabel *m_agentLabel = nullptr;
    QScrollArea *m_scroll = nullptr;
    QWidget *m_canvas = nullptr; // grid host; rebuilt wholesale
};