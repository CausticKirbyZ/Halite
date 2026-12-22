#include "screenshotsviewer.h"
#include "savefilehelper.h"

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

// RFC3339 ("2026-12-11T16:29:33Z") -> "2026-12-11 16:29" for the caption.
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

// The implant handle for labels and empty states: the display name when
// it has one, otherwise the id — an unnamed implant still needs a
// recognizable handle, never the "no agent selected" label. Kept
// identical to the Downloads viewer's copy until Phase 2 shares one.
QString agentNameOrId(const QString &agentId, const QString &displayName)
{
    return displayName.isEmpty() ? agentId : displayName;
}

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
    m_agentLabel = new QLabel(QStringLiteral("no agent selected"));
    m_agentLabel->setObjectName(QStringLiteral("screenshotsAgentLabel"));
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
                              ? QStringLiteral("no agent selected")
                              : agentNameOrId(agentId, displayName));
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
    m_galleries.remove(agentId);
    if (agentId == m_agentId) {
        setAgent(QString(), QString());
    }
}

void ScreenshotsViewer::setShots(const QString &agentId,
                                 const QJsonArray &shots)
{
    QVector<Shot> gallery;
    gallery.reserve(qMin(shots.size(), kCachedShotsPerAgent));
    for (const QJsonValue &value : shots) {
        const QJsonObject obj = value.toObject();
        Shot shot;
        shot.taskId = static_cast<qint64>(
            obj.value(QStringLiteral("task_id")).toDouble());
        shot.completedAt =
            obj.value(QStringLiteral("completed_at")).toString();
        const QByteArray raw =
            QByteArray::fromBase64(obj.value(QStringLiteral("data_b64"))
                                       .toString()
                                       .toLatin1());
        if (!shot.image.loadFromData(raw)) {
            continue; // undecodable capture: skip, keep the gallery honest
        }
        // JPEG magic (FF D8) — QImage no longer reports the source format.
        shot.jpeg = raw.size() >= 2 &&
                    static_cast<uchar>(raw.at(0)) == 0xFF &&
                    static_cast<uchar>(raw.at(1)) == 0xD8;
        gallery.append(shot);
        if (gallery.size() >= kCachedShotsPerAgent) {
            break; // newest-first order: the rest is older than the cache
        }
    }
    m_galleries.insert(agentId, gallery);
    // Only the on-screen gallery rebuilds; a background implant's cache
    // update waits until the operator selects it.
    if (agentId == m_agentId) {
        m_shots = gallery;
        rebuild();
    }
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
        // No-selection keys off the id alone: an implant without a display
        // name still gets its id in the hint, never "no agent selected".
        auto *empty = new QLabel(
            m_agentId.isEmpty()
                ? QStringLiteral("no agent selected")
                : QStringLiteral("no screenshots for %1 yet — "
                                 "run the screenshot task on it")
                      .arg(agentNameOrId(m_agentId, m_agentName)));
        empty->setAlignment(Qt::AlignCenter);
        empty->setObjectName(QStringLiteral("screenshotsEmptyLabel"));
        auto *layout = new QVBoxLayout(m_canvas);
        layout->addStretch(1);
        layout->addWidget(empty, 0, Qt::AlignCenter);
        layout->addStretch(1);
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

        const QPixmap thumb =
            QPixmap::fromImage(shot.image).scaled(
                kThumbWidth, kThumbHeight, Qt::KeepAspectRatio,
                Qt::SmoothTransformation);
        auto *button = new QPushButton;
        button->setObjectName(QStringLiteral("shotThumb%1").arg(shot.taskId));
        button->setIcon(QIcon(thumb));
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

    auto *dialog = new QDialog(this);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setWindowTitle(QStringLiteral("Screenshot — task %1").arg(
        shot.taskId));

    auto *layout = new QVBoxLayout(dialog);
    auto *scroll = new QScrollArea;
    scroll->setWidgetResizable(false);
    auto *label = new QLabel;
    label->setObjectName(QStringLiteral("shotFullImage"));
    label->setPixmap(QPixmap::fromImage(shot.image));
    label->setAlignment(Qt::AlignCenter);
    scroll->setWidget(label);
    layout->addWidget(scroll, 1);

    auto *buttons = new QHBoxLayout;
    auto *saveButton = new QPushButton(QStringLiteral("Save…"));
    saveButton->setObjectName(QStringLiteral("shotSaveButton"));
    auto *closeButton = new QPushButton(QStringLiteral("Close"));
    closeButton->setObjectName(QStringLiteral("shotCloseButton"));
    buttons->addStretch(1);
    buttons->addWidget(saveButton);
    buttons->addWidget(closeButton);
    layout->addLayout(buttons);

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
        // Encode first, then write through the same checked QSaveFile
        // helper the raw downloads use: a failed save must never pass as
        // success, and the atomic rename keeps the target file intact.
        QByteArray bytes;
        QBuffer buffer{&bytes};
        buffer.open(QIODevice::WriteOnly);
        if (!shot.image.save(&buffer, shot.jpeg ? "JPG" : "PNG")) {
            QMessageBox::warning(dialog, QStringLiteral("Save screenshot"),
                                 QStringLiteral("could not encode screenshot "
                                                "for task %1")
                                     .arg(shot.taskId));
            return;
        }
        QString error;
        if (!saveBytesToFile(path, bytes, &error)) {
            QMessageBox::warning(dialog, QStringLiteral("Save screenshot"), error);
        }
    });
    connect(closeButton, &QPushButton::clicked, dialog, &QDialog::accept);

    // Fit the capture where it fits; scroll beyond that.
    const QSize natural = shot.image.size();
    dialog->resize(qMin(natural.width() + 32, 1280),
                   qMin(natural.height() + 80, 860));
    dialog->show();
}