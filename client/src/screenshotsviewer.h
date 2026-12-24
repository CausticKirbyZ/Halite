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

    // Cache *shots* (the server's screenshots array, newest first) under
    // its owning agent; each entry carries {task_id, completed_at,
    // data_b64}. Entries whose image will not decode are skipped. The
    // view rebuilds only while that implant is the one on screen.
    void setShots(const QString &agentId, const QJsonArray &shots);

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
        QImage image;        // decoded capture, full size
        bool jpeg = false;   // source encoding (Qt6 images carry no format
                             // hint; the save dialog picks the extension)
    };

    // Grid columns that fit *width* pixels of viewport.
    int columnsForWidth(int width) const;
    void rebuild();
    void openFullSize(int index);

    // Decoded captures kept per agent (newest first). Decoded images are
    // memory-heavy, so a per-agent cache bound keeps the total sane; the
    // Refresh button re-fetches whatever the server still holds.
    static constexpr int kCachedShotsPerAgent = 50;

    QVector<Shot> m_shots;         // the on-screen gallery
    QHash<QString, QVector<Shot>> m_galleries; // per-agent caches
    QString m_agentId;             // implant the view is scoped to
    QString m_agentName;           // its display name (label / empty state)
    int m_columns = 1; // column count of the grid as last built
    QPushButton *m_refreshButton = nullptr;
    QLabel *m_agentLabel = nullptr;
    QScrollArea *m_scroll = nullptr;
    QWidget *m_canvas = nullptr; // grid host; rebuilt wholesale
};