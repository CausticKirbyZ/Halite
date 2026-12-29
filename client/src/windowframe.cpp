#include "windowframe.h"

#include <QDialog>
#include <QFrame>
#include <QHBoxLayout>
#include <QHoverEvent>
#include <QLabel>
#include <QMouseEvent>
#include <QToolButton>
#include <QWindow>

namespace {

// Reserve a narrow margin outside the content layout for compositor resizing.
constexpr int grip = 5;

class TitleBar final : public QFrame
{
public:
    TitleBar(QWidget *host, QWidget *action)
        : QFrame(host)
    {
        setObjectName(QStringLiteral("titleBar"));
        auto *row = new QHBoxLayout(this);
        row->setContentsMargins(7, 2, 0, 4);
        row->setSpacing(2);

        auto *icon = new QLabel;
        icon->setPixmap(host->windowIcon().pixmap(QSize(24, 24)));
        row->addWidget(icon);
        row->addSpacing(6);
        auto *title = new QLabel(host->windowTitle());
        title->setObjectName(QStringLiteral("windowTitle"));
        title->setTextFormat(Qt::PlainText);
        connect(host, &QWidget::windowTitleChanged, title, &QLabel::setText);
        row->addWidget(title, 1);

        if (action) {
            row->addWidget(action);
            row->addSpacing(8);
        }
        if (host->windowFlags().testFlag(Qt::WindowMinimizeButtonHint)) {
            auto *minimize = button(row, QStringLiteral("−"), tr("Minimize"));
            connect(minimize, &QToolButton::clicked, host, &QWidget::showMinimized);
        }
        if (host->windowFlags().testFlag(Qt::WindowMaximizeButtonHint)) {
            maximize = button(row, QStringLiteral("□"), tr("Maximize"));
            connect(maximize, &QToolButton::clicked, this, &TitleBar::toggleMaximized);
        }
        auto *closeButton = button(row, QStringLiteral("×"), tr("Close"));
        closeButton->setObjectName(QStringLiteral("windowClose"));
        connect(closeButton, &QToolButton::clicked, host, &QWidget::close);

        host->setWindowFlag(Qt::FramelessWindowHint);
        host->setProperty("themedWindow", true);
        host->setAttribute(Qt::WA_StyledBackground);
        host->setAttribute(Qt::WA_Hover);
        host->setMinimumWidth(qMax(320, minimumSizeHint().width() + 2 * grip));
        host->installEventFilter(this);
        updateFrame();
    }

private:
    QToolButton *maximize = nullptr;

    static QToolButton *button(QHBoxLayout *row, const QString &symbol, const QString &name)
    {
        auto *control = new QToolButton;
        // Tab-reachable (audit §7.4): the old Qt::NoFocus kept keyboard
        // users from tabbing to minimize/maximize/close on frameless
        // windows. The buttons still do not steal INITIAL focus from a
        // form (that is the focus chain's job, and these sit last in
        // tab order only where the frame puts them).
        control->setFocusPolicy(Qt::StrongFocus);
        control->setText(symbol);
        control->setAccessibleName(name);
        control->setToolTip(name);
        control->setFixedSize(38, 28);
        row->addWidget(control);
        return control;
    }

    void toggleMaximized()
    {
        if (window()->isMaximized())
            window()->showNormal();
        else
            window()->showMaximized();
    }

    void updateFrame()
    {
        QWidget *host = window();
        const bool full = host->isFullScreen();
        const bool max = host->isMaximized();
        const int edge = max || full ? 0 : grip;
        const int height = full ? 0 : sizeHint().height();
        setVisible(!full);
        setGeometry(edge, edge, host->width() - 2 * edge, height);
        host->setContentsMargins(edge, edge + height, edge, edge);
        if (maximize) {
            maximize->setText(max ? QStringLiteral("❐") : QStringLiteral("□"));
            maximize->setToolTip(max ? tr("Restore") : tr("Maximize"));
            maximize->setAccessibleName(maximize->toolTip());
        }
    }

    Qt::Edges edgesAt(const QPoint &pos) const
    {
        QWidget *host = window();
        Qt::Edges edges;
        if (host->isMaximized() || host->isFullScreen())
            return edges;
        if (pos.x() < grip)
            edges |= Qt::LeftEdge;
        else if (pos.x() >= host->width() - grip)
            edges |= Qt::RightEdge;
        if (pos.y() < grip)
            edges |= Qt::TopEdge;
        else if (pos.y() >= host->height() - grip)
            edges |= Qt::BottomEdge;
        return edges;
    }

    bool eventFilter(QObject *, QEvent *event) override
    {
        switch (event->type()) {
        case QEvent::Resize:
        case QEvent::WindowStateChange:
            updateFrame();
            break;
        case QEvent::HoverMove: {
            const auto edges = edgesAt(static_cast<QHoverEvent *>(event)->position().toPoint());
            if (!edges)
                window()->unsetCursor();
            else if (edges == (Qt::TopEdge | Qt::LeftEdge)
                     || edges == (Qt::BottomEdge | Qt::RightEdge))
                window()->setCursor(Qt::SizeFDiagCursor);
            else if (edges == (Qt::TopEdge | Qt::RightEdge)
                     || edges == (Qt::BottomEdge | Qt::LeftEdge))
                window()->setCursor(Qt::SizeBDiagCursor);
            else if (edges & (Qt::TopEdge | Qt::BottomEdge))
                window()->setCursor(Qt::SizeVerCursor);
            else
                window()->setCursor(Qt::SizeHorCursor);
            break;
        }
        case QEvent::MouseButtonPress: {
            auto *mouse = static_cast<QMouseEvent *>(event);
            const auto edges = edgesAt(mouse->position().toPoint());
            if (mouse->button() == Qt::LeftButton && edges)
                return window()->windowHandle()->startSystemResize(edges);
            break;
        }
        default:
            break;
        }
        return false;
    }

    void mousePressEvent(QMouseEvent *event) override
    {
        if (event->button() == Qt::LeftButton)
            window()->windowHandle()->startSystemMove();
    }

    void mouseDoubleClickEvent(QMouseEvent *event) override
    {
        if (maximize && event->button() == Qt::LeftButton)
            toggleMaximized();
    }
};

} // namespace

void applyWindowFrame(QWidget *window, QWidget *action)
{
    new TitleBar(window, action);
}

void frameDialog(QDialog *dialog, const QString &title, QWidget *action)
{
    dialog->setWindowTitle(title);
    applyWindowFrame(dialog, action);
}
