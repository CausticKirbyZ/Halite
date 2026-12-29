#include "screenshotsviewer.h"
#include "savefilehelper.h"
#include "uicommon.h"
#include "uifmt.h"
#include "windowframe.h"

#include <QByteArray>
#include <QBuffer>
#include <QDialog>
#include <QFileDialog>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QResizeEvent>
#include <QScrollArea>
#include <QVBoxLayout>

namespace {

// Thumbnail box the gallery scales captures into (aspect preserved).
constexpr int kThumbWidth = 180;
constexpr int kThumbHeight = 135;
// Cell padding around the thumbnail button.
constexpr int kCellMargin = 12;
// Horizontal gap between grid cells.
constexpr int kCellSpacing = 10;

} // namespace

ScreenshotsViewer::ScreenshotsViewer(QWidget *parent) : QWidget(parent)
{
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(4);

    auto *toolbar = new QHBoxLayout;
    m_refreshButton = new QPushButton(QStringLiteral("Refresh"));
    m_refreshButton->setObjectName(QStringLiteral("screenshotsRefreshButton"));
    m_refreshButton->setToolTip(QStringLiteral(
        "Re-fetch every screenshot the selected implant has taken"));
    m_refreshButton->setEnabled(false);
    m_agentLabel = new QLabel(noAgentSelectedText());
    m_agentLabel->setObjectName(QStringLiteral("screenshotsAgentLabel"));
    // Implant names are not HTML-safe (audit §6.10): plain text only.
    m_agentLabel->setTextFormat(Qt::PlainText);
    toolbar->addWidget(m_refreshButton);
    toolbar->addStretch(1);
    toolbar->addWidget(m_agentLabel);
    layout->addLayout(toolbar);

    m_scroll = new QScrollArea;
    m_scroll->setObjectName(QStringLiteral("screenshotsScroll"));
    m_scroll->setWidgetResizable(true);
    m_scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_scroll->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
    m_scroll->setFrameShape(QFrame::NoFrame);
    m_canvas = new QWidget;
    m_canvas->setObjectName(QStringLiteral("screenshotsCanvas"));
    m_scroll->setWidget(m_canvas);
    layout->addWidget(m_scroll, 1);

    connect(m_refreshButton, &QPushButton::clicked, this,
            &ScreenshotsViewer::refreshRequested);

    rebuild(); // empty-state label until an agent is selected
}

void ScreenshotsViewer::setAgent(const QString &agentId,
                                 const QString &displayName)
{
    const bool switched = agentId != m_agentId;
    if (switched) {
        m_agentId = agentId;
        // Swap in the cached gallery (empty when the implant has no
        // captures yet); the freshness refetch replaces it when it lands.
        m_shots = m_galleries.value(agentId);
    }
    // Assign the name BEFORE any rebuild: the empty state names the
    // implant, so rebuilding first would leak the previous agent's name
    // into the new one's hint.
    m_agentName = displayName;
    m_agentLabel->setText(agentId.isEmpty()
                              ? noAgentSelectedText()
                              : agentDisplayText(agentId, displayName));
    m_refreshButton->setEnabled(!agentId.isEmpty());
    // Rebuild when the selected implant changed (the grid itself, or its
    // empty state), and while the empty state is showing because its text
    // names the implant — that also covers a display name arriving for
    // the implant already on screen. A populated grid ignores the name.
    if (switched || m_shots.isEmpty()) {
        rebuild();
    }
}

void ScreenshotsViewer::dropAgent(const QString &agentId)
{
    m_cachedBytes -= galleryBytes(m_galleries.value(agentId));
    m_galleries.remove(agentId);
    m_galleryOrder.removeAll(agentId);
    if (agentId == m_agentId) {
        setAgent(QString(), QString());
    }
}

// Total raw bytes of a cached gallery (the global budget's account).
qint64 ScreenshotsViewer::galleryBytes(const QVector<Shot> &gallery)
{
    qint64 bytes = 0;
    for (const Shot &shot : gallery) {
        bytes += shot.raw.size();
    }
    return bytes;
}

// Decodes *raw* into the shot's grid thumbnail (once, at insert time —
// the grid never touches the full-size image again, audit §5.1). The
// full-size bytes stay encoded in shot.raw for the viewer dialog and the
// save path (which writes the ORIGINAL bytes, no re-encode).
bool ScreenshotsViewer::decodeThumb(Shot &shot)
{
    QImage full;
    if (!full.loadFromData(shot.raw)) {
        return false;
    }
    shot.thumb = QPixmap::fromImage(full)
                    .scaled(kThumbWidth, kThumbHeight, Qt::KeepAspectRatio,
                            Qt::SmoothTransformation)
                    .toImage();
    return true;
}

// Global memory budget upkeep (audit §5.1): the total raw bytes across
// every cached gallery is capped; over budget, the oldest-touched
// gallery is evicted wholesale (the one just touched is kept).
void ScreenshotsViewer::enforceByteBudget(const QString &touchedAgent)
{
    while (m_cachedBytes > kGalleryByteBudget && m_galleryOrder.size() > 1) {
        bool evicted = false;
        for (int i = 0; i < m_galleryOrder.size(); ++i) {
            const QString &candidate = m_galleryOrder.at(i);
            if (candidate == touchedAgent) {
                continue;
            }
            m_cachedBytes -= galleryBytes(m_galleries.value(candidate));
            m_galleries.remove(candidate);
            m_galleryOrder.removeAt(i);
            evicted = true;
            break;
        }
        if (!evicted) {
            break; // only the touched gallery left
        }
    }
}

int ScreenshotsViewer::setShots(const QString &agentId,
                                const QJsonArray &shots)
{
    QVector<Shot> gallery;
    gallery.reserve(qMin(shots.size(), kCachedShotsPerAgent));
    int skipped = 0;
    qint64 bytes = 0;
    for (const QJsonValue &value : shots) {
        const QJsonObject obj = value.toObject();
        Shot shot;
        shot.taskId = jsonId(obj.value(QStringLiteral("task_id")));
        shot.completedAt =
            obj.value(QStringLiteral("completed_at")).toString();
        shot.raw =
            QByteArray::fromBase64(obj.value(QStringLiteral("data_b64"))
                                       .toString()
                                       .toLatin1());
        if (shot.taskId == 0 || !decodeThumb(shot)) {
            // Undecodable (or id-less) capture: counted and surfaced by
            // the caller — silently skipping data loss is what the old
            // code did (audit §5.1).
            ++skipped;
            continue;
        }
        // JPEG magic (FF D8) — QImage no longer reports the source format.
        shot.jpeg = shot.raw.size() >= 2 &&
                    static_cast<uchar>(shot.raw.at(0)) == 0xFF &&
                    static_cast<uchar>(shot.raw.at(1)) == 0xD8;
        shot.decoded = true;
        bytes += shot.raw.size();
        gallery.append(shot);
        if (gallery.size() >= kCachedShotsPerAgent) {
            break; // newest-first order: the rest is older than the cache
        }
    }
    m_cachedBytes -= galleryBytes(m_galleries.value(agentId));
    m_galleries.insert(agentId, gallery);
    m_cachedBytes += bytes;
    m_galleryOrder.removeAll(agentId);
    m_galleryOrder.append(agentId); // most recently touched
    enforceByteBudget(agentId);
    // Only the on-screen gallery rebuilds; a background implant's cache
    // update waits until the operator selects it.
    if (agentId == m_agentId) {
        m_shots = m_galleries.value(agentId);
        rebuild();
    }
    return skipped;
}

int ScreenshotsViewer::addShot(const QString &agentId, qint64 taskId,
                               const QString &completedAt,
                               const QString &dataB64)
{
    // Incremental insert (audit §5.1): one completed capture from a
    // task_complete event — no network refetch, no full-gallery rebuild
    // from the server. Newest-first order is preserved (front insert).
    if (agentId.isEmpty() || taskId == 0) {
        return 1;
    }
    QVector<Shot> gallery = m_galleries.value(agentId);
    // Already cached (a refetch landed first): no duplicate.
    for (const Shot &shot : gallery) {
        if (shot.taskId == taskId) {
            return 0;
        }
    }
    Shot shot;
    shot.taskId = taskId;
    shot.completedAt = completedAt;
    shot.raw = QByteArray::fromBase64(dataB64.toLatin1());
    if (!decodeThumb(shot)) {
        return 1;
    }
    shot.jpeg = shot.raw.size() >= 2 &&
                static_cast<uchar>(shot.raw.at(0)) == 0xFF &&
                static_cast<uchar>(shot.raw.at(1)) == 0xD8;
    shot.decoded = true;
    gallery.prepend(shot);
    while (gallery.size() > kCachedShotsPerAgent) {
        gallery.removeLast();
    }
    m_cachedBytes -= galleryBytes(m_galleries.value(agentId));
    m_galleries.insert(agentId, gallery);
    m_cachedBytes += shot.raw.size();
    m_galleryOrder.removeAll(agentId);
    m_galleryOrder.append(agentId);
    enforceByteBudget(agentId);
    if (agentId == m_agentId) {
        m_shots = gallery;
        rebuild();
    }
    return 0;
}

int ScreenshotsViewer::columnsForWidth(int width) const
{
    const int cell = kThumbWidth + kCellMargin + kCellSpacing;
    return qMax(1, (width + kCellSpacing) / cell);
}

void ScreenshotsViewer::resizeEvent(QResizeEvent *event)
{
    QWidget::resizeEvent(event);
    // The grid is column-packed; a resize that changes how many cells fit
    // has to rewrap. Small resizes within the same column count are free.
    if (!m_shots.isEmpty()) {
        const int columns = columnsForWidth(m_scroll->viewport()->width());
        if (columns != m_columns) {
            rebuild();
        }
    }
}

void ScreenshotsViewer::rebuild()
{
    // Tear the old grid down wholesale (the canvas layout owns every cell).
    if (QLayout *old = m_canvas->layout()) {
        QLayoutItem *item;
        while ((item = old->takeAt(0)) != nullptr) {
            if (QWidget *w = item->widget()) {
                w->deleteLater();
            }
            delete item;
        }
        delete old;
    }

    const int columns = columnsForWidth(m_scroll->viewport()->width());
    m_columns = columns;

    if (m_shots.isEmpty()) {
        // The shared hint: no-selection keys off the id alone, and an
        // implant without a display name still gets its id in the hint,
        // never "no agent selected".
        showCenteredEmptyState(
            m_canvas,
            agentEmptyStateText(m_agentId, m_agentName,
                                QStringLiteral("screenshots"),
                                QStringLiteral("run the screenshot task on "
                                               "it")),
            QStringLiteral("screenshotsEmptyLabel"));
        return;
    }

    auto *grid = new QGridLayout(m_canvas);
    grid->setContentsMargins(0, 0, 0, 0);
    grid->setSpacing(kCellSpacing);
    grid->setAlignment(Qt::AlignTop | Qt::AlignLeft);

    for (int i = 0; i < m_shots.size(); ++i) {
        const Shot &shot = m_shots.at(i);
        auto *cell = new QWidget;
        auto *cellLayout = new QVBoxLayout(cell);
        cellLayout->setContentsMargins(kCellMargin / 2, kCellMargin / 2,
                                       kCellMargin / 2, kCellMargin / 2);
        cellLayout->setSpacing(2);

        // The grid uses the PRE-SCALED thumbnail decoded at insert time
        // (audit §5.1): rebuilding no longer converts every full-size
        // image to a pixmap and scales it again.
        const QImage &thumb = shot.thumb;
        auto *button = new QPushButton;
        button->setObjectName(QStringLiteral("shotThumb%1").arg(shot.taskId));
        button->setIcon(QIcon(QPixmap::fromImage(thumb)));
        button->setIconSize(thumb.size());
        button->setFixedSize(thumb.size() + QSize(kCellMargin, kCellMargin));
        button->setToolTip(QStringLiteral(
            "Task %1 — click to view full size").arg(shot.taskId));
        button->setCursor(Qt::PointingHandCursor);
        connect(button, &QPushButton::clicked, this,
                [this, i] { openFullSize(i); });

        QString caption = QStringLiteral("#%1").arg(shot.taskId);
        if (!shot.completedAt.isEmpty()) {
            caption += QStringLiteral(" · ") + shortTimestamp(shot.completedAt);
        }
        auto *captionLabel = new QLabel(caption);
        captionLabel->setAlignment(Qt::AlignCenter);

        cellLayout->addWidget(button, 0, Qt::AlignCenter);
        cellLayout->addWidget(captionLabel);
        grid->addWidget(cell, i / columns, i % columns);
    }
}

void ScreenshotsViewer::openFullSize(int index)
{
    if (index < 0 || index >= m_shots.size()) {
        return;
    }
    const Shot shot = m_shots.at(index); // copy: the gallery may rebuild

    // Lazy full-size decode (audit §5.1): the grid keeps only the
    // pre-scaled thumbnails; the full image is decoded HERE, when the
    // dialog opens — not retained per cached shot.
    QImage full = QImage::fromData(shot.raw);
    if (full.isNull()) {
        full = shot.thumb; // last resort: the cached thumbnail
    }

    auto *dialog = new QDialog(this);
    dialog->setAttribute(Qt::WA_DeleteOnClose);

    // Save... rides in the title bar's action slot; the title bar's × is
    // the close affordance, so the old bottom Save/Close row is gone —
    // nothing is lost (the dialog is fire-and-forget: nobody reads its
    // result, and WA_DeleteOnClose reaps it either way).
    auto *saveButton = new QPushButton(QStringLiteral("Save..."));
    saveButton->setObjectName(QStringLiteral("shotSaveButton"));
    frameDialog(dialog, QStringLiteral("Screenshot — task %1").arg(shot.taskId),
                saveButton);

    auto *layout = new QVBoxLayout(dialog);
    auto *scroll = new QScrollArea;
    scroll->setWidgetResizable(false);
    auto *label = new QLabel;
    label->setObjectName(QStringLiteral("shotFullImage"));
    label->setPixmap(QPixmap::fromImage(full));
    label->setAlignment(Qt::AlignCenter);
    scroll->setWidget(label);
    layout->addWidget(scroll, 1);

    connect(saveButton, &QPushButton::clicked, dialog, [dialog, shot] {
        const QString ext = shot.jpeg ? QStringLiteral("jpg")
                                      : QStringLiteral("png");
        const QString path = QFileDialog::getSaveFileName(
            dialog, QStringLiteral("Save screenshot"),
            QStringLiteral("screenshot-%1.%2")
                .arg(shot.taskId)
                .arg(ext));
        if (path.isEmpty()) {
            return;
        }
        // The ORIGINAL encoded bytes go to disk (no re-encode: the old
        // path decoded to a QImage and re-encoded, losing quality and
        // burning a full-size buffer per save). Written through the same
        // checked QSaveFile helper the raw downloads use: a failed save
        // never passes as success, and the atomic rename keeps the
        // target file intact.
        QString error;
        if (!saveBytesToFile(path, shot.raw, &error)) {
            QMessageBox::warning(dialog, QStringLiteral("Save screenshot"), error);
        }
    });

    // Fit the capture where it fits; scroll beyond that.
    const QSize natural = full.size();
    dialog->resize(qMin(natural.width() + 32, 1280),
                   qMin(natural.height() + 80, 860));
    dialog->show();
}