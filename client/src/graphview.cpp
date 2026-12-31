#include "graphview.h"
#include "palette.h"
#include "uifmt.h"

#include <QApplication>
#include <QGraphicsItem>
#include <QGraphicsScene>
#include <QGraphicsSceneContextMenuEvent>
#include <QGraphicsSceneMouseEvent>
#include <QKeyEvent>
#include <QPainter>
#include <QPainterPath>
#include <QQueue>
#include <QStringList>
#include <QtMath>
#include <QScrollBar>
#include <QShowEvent>
#include <QTimer>
#include <QWheelEvent>
#include <algorithm>

// ---------------------------------------------------------------------------
// Painting colours come from the shared "neon grid" palette
// (palette.h) — the same constants theme.cpp interpolates into the
// QSS, so the graph and the styled widgets cannot drift apart. The node
// roles map onto shared surfaces and accents (agent nodes paint with
// kControl, listener nodes with kField, killed sessions with kRed,
// disabled listeners with kControlBorder); kGraphGrid, kGold and the
// two edge colours are graph-only roles that live in the palette too.
// ---------------------------------------------------------------------------
using namespace palette;

namespace {

constexpr qreal kAgentW = 168;
constexpr qreal kAgentH = 58;
constexpr qreal kListenerW = 180;
constexpr qreal kListenerH = 58;
constexpr qreal kColWidth = 280; // layered-layout column spacing
constexpr qreal kRowHeight = 92; // within-column row spacing

} // namespace

// ---------------------------------------------------------------------------
// Shared drag behaviour: a left-press grabs the node, moving drags it (the
// view rebuilds the edges via nodeMoved so they follow), and a release that
// barely moved counts as a click (handleClick hook — the agent node turns
// it into agentClicked, the listener node ignores it).
// ---------------------------------------------------------------------------

class DraggableNode : public QGraphicsItem
{
public:
    explicit DraggableNode(GraphView *view)
        : m_view(view)
    {
    }

protected:
    void mousePressEvent(QGraphicsSceneMouseEvent *event) override
    {
        if (event->button() == Qt::LeftButton) {
            m_pressing = true;
            m_pressScenePos = event->scenePos();
            m_pressItemPos = pos();
            event->accept();
        }
    }

    void mouseMoveEvent(QGraphicsSceneMouseEvent *event) override
    {
        if (m_pressing && (event->buttons() & Qt::LeftButton)) {
            setPos(m_pressItemPos + (event->scenePos() - m_pressScenePos));
            m_view->nodeMoved(); // edges + scene rect follow the node
            event->accept();
        }
    }

    void mouseReleaseEvent(QGraphicsSceneMouseEvent *event) override
    {
        if (event->button() == Qt::LeftButton && m_pressing) {
            m_pressing = false;
            event->accept();
            // A click, not the tail of a drag: fire the click hook only
            // when the pointer barely moved.
            if ((event->scenePos() - m_pressScenePos).manhattanLength()
                <= QApplication::startDragDistance()) {
                handleClick();
            }
        }
    }

    // Click semantics of the concrete node (empty by default).
    virtual void handleClick() {}

    GraphView *m_view;

private:
    bool m_pressing = false;
    QPointF m_pressScenePos;
    QPointF m_pressItemPos;
};

// ---------------------------------------------------------------------------
// Agent node: rounded rectangle tinted by status (cyan = active, red dashed
// = killed), hostname on top, IP underneath, selection halo in pink, gold
// shield badge in the top-left corner for high-integrity ("privileged")
// implants. Draggable.
// ---------------------------------------------------------------------------

class AgentNode : public DraggableNode
{
public:
    explicit AgentNode(GraphView *view)
        : DraggableNode(view)
    {
        setZValue(1); // nodes ride above edges
    }

    void setInfo(const QString &id, const QString &label, const QString &sub,
                 const QString &tooltip, bool killed, bool privileged,
                 bool selected)
    {
        const bool changed = m_id != id || m_label != label || m_sub != sub
                             || m_tooltip != tooltip || m_killed != killed
                             || m_privileged != privileged
                             || m_selected != selected;
        m_id = id;
        m_label = label;
        m_sub = sub;
        m_tooltip = tooltip;
        m_killed = killed;
        m_privileged = privileged;
        m_selected = selected;
        if (changed) {
            setToolTip(tooltip);
            update();
        }
    }

    QRectF boundingRect() const override
    {
        // halo + pen width beyond the body; the privileged shield badge
        // overhangs the top-left corner a little further
        return QRectF(-kAgentW / 2.0, -kAgentH / 2.0, kAgentW, kAgentH)
            .adjusted(-10, -12, 8, 8);
    }

    void paint(QPainter *painter, const QStyleOptionGraphicsItem *,
               QWidget *) override
    {
        painter->setRenderHint(QPainter::Antialiasing);
        const QColor border = m_killed ? kRed : kCyan;
        const QRectF body(-kAgentW / 2.0, -kAgentH / 2.0, kAgentW, kAgentH);

        if (m_selected) {
            QPainterPath halo;
            halo.addRoundedRect(body.adjusted(-4, -4, 4, 4), 12, 12);
            painter->setPen(QPen(kPink, 3));
            painter->setBrush(Qt::NoBrush);
            painter->drawPath(halo);
        }

        QPainterPath path;
        path.addRoundedRect(body, 9, 9);
        QPen pen(border, 2);
        if (m_killed) {
            pen.setStyle(Qt::DashLine); // a dead session reads differently
        }
        painter->setPen(pen);
        painter->setBrush(kControl);
        painter->drawPath(path);

        // status dot, top-right corner
        painter->setPen(Qt::NoPen);
        painter->setBrush(border);
        painter->drawEllipse(QPointF(body.right() - 13, body.top() + 13), 4.5, 4.5);

        // labels: hostname (elided) over the IP
        const QFont font = painter->font();
        QFontMetrics metrics(font);
        painter->setPen(m_killed ? kDimText : kText);
        painter->drawText(
            QRectF(body.left() + 10, body.top() + 6, body.width() - 20, 22),
            Qt::AlignCenter,
            metrics.elidedText(m_label, Qt::ElideRight, int(body.width() - 26)));
        painter->setPen(kDimText);
        painter->drawText(
            QRectF(body.left() + 10, body.top() + 30, body.width() - 20, 20),
            Qt::AlignCenter,
            metrics.elidedText(m_sub, Qt::ElideRight, int(body.width() - 26)));

        if (m_privileged) {
            // Gold shield straddling the top-left corner: the implant runs
            // at High/System integrity. Drawn over the border so it reads
            // as a rank insignia rather than competing with the label.
            const QPointF c(body.left(), body.top());
            QPainterPath shield;
            shield.moveTo(c + QPointF(-8, -9));
            shield.lineTo(c + QPointF(8, -9));
            shield.lineTo(c + QPointF(8, -1));
            shield.quadTo(c + QPointF(8, 5.5), c + QPointF(0, 9));
            shield.quadTo(c + QPointF(-8, 5.5), c + QPointF(-8, -1));
            shield.closeSubpath();
            painter->setPen(QPen(kConsole, 2)); // dark rim: separates it from the border
            painter->setBrush(kGold);
            painter->drawPath(shield);
            QPainterPath check;
            check.moveTo(c + QPointF(-3.5, -1.5));
            check.lineTo(c + QPointF(-1, 1.5));
            check.lineTo(c + QPointF(4, -4));
            painter->setPen(QPen(kConsole, 2.2, Qt::SolidLine, Qt::RoundCap,
                                 Qt::RoundJoin));
            painter->setBrush(Qt::NoBrush);
            painter->drawPath(check);
        }
    }

    void mouseDoubleClickEvent(QGraphicsSceneMouseEvent *event) override
    {
        if (event->button() == Qt::LeftButton) {
            event->accept();
            emit m_view->agentDoubleClicked(m_id);
        }
    }

    void contextMenuEvent(QGraphicsSceneContextMenuEvent *event) override
    {
        event->accept();
        // mapToGlobal expects VIEWPORT coordinates; the scene position
        // only coincides with them at zoom 1 / no pan, so a panned or
        // zoomed graph used to open the menu at the wrong screen spot
        // (audit §6.11).
        const QPoint viewPos = m_view->mapFromScene(event->scenePos());
        emit m_view->agentContextMenu(m_id, m_view->mapToGlobal(viewPos));
    }

protected:
    void handleClick() override { emit m_view->agentClicked(m_id); }

private:
    QString m_id;
    QString m_label;
    QString m_sub;
    QString m_tooltip;
    bool m_killed = false;
    bool m_privileged = false;
    bool m_selected = false;
};

// ---------------------------------------------------------------------------
// Listener node: hexagon (deliberately a different shape from the agent
// rectangles — it is the egress point, not a session), name over
// "kind :port". Disabled listeners dim to the neutral border colour.
// Draggable like the agent nodes (no click semantics — selecting a
// listener is not a thing).
// ---------------------------------------------------------------------------

class ListenerNode : public DraggableNode
{
public:
    explicit ListenerNode(GraphView *view)
        : DraggableNode(view)
    {
        setZValue(1);
    }

    void setInfo(const QString &id, const QString &name, const QString &sub,
                 const QString &tooltip, bool enabled, bool selected)
    {
        const bool changed = m_id != id || m_name != name || m_sub != sub
                             || m_tooltip != tooltip || m_enabled != enabled
                             || m_selected != selected;
        m_id = id;
        m_name = name;
        m_sub = sub;
        m_tooltip = tooltip;
        m_enabled = enabled;
        m_selected = selected;
        if (changed) {
            setToolTip(tooltip);
            update();
        }
    }

    QRectF boundingRect() const override
    {
        return QRectF(-kListenerW / 2.0, -kListenerH / 2.0, kListenerW, kListenerH)
            .adjusted(-8, -8, 8, 8);
    }

    void paint(QPainter *painter, const QStyleOptionGraphicsItem *,
               QWidget *) override
    {
        painter->setRenderHint(QPainter::Antialiasing);
        const QPolygonF hex = hexagon(0);

        if (m_selected) {
            painter->setPen(QPen(kPink, 3));
            painter->setBrush(Qt::NoBrush);
            painter->drawPolygon(hexagon(5));
        }

        painter->setPen(QPen(m_enabled ? kLightCyan : kControlBorder, 2));
        painter->setBrush(kField);
        painter->drawPolygon(hex);

        const QFont font = painter->font();
        QFontMetrics metrics(font);
        painter->setPen(m_enabled ? kText : kDimText);
        painter->drawText(
            QRectF(-kListenerW / 2.0 + 14, -kListenerH / 2.0 + 6,
                   kListenerW - 28, 22),
            Qt::AlignCenter,
            metrics.elidedText(m_name, Qt::ElideRight, int(kListenerW - 34)));
        painter->setPen(m_enabled ? kLightCyan : kDimText);
        painter->drawText(
            QRectF(-kListenerW / 2.0 + 14, -kListenerH / 2.0 + 30,
                   kListenerW - 28, 20),
            Qt::AlignCenter,
            metrics.elidedText(m_sub, Qt::ElideRight, int(kListenerW - 34)));
    }

private:
    // The hexagon outline, optionally grown by `grow` px for the selection
    // halo (drawn behind the body).
    QPolygonF hexagon(qreal grow) const
    {
        const qreal w = kListenerW + grow * 2;
        const qreal h = kListenerH + grow * 2;
        const qreal tip = 22 + grow;
        QPolygonF hex;
        hex << QPointF(-w / 2, 0)
            << QPointF(-w / 2 + tip, -h / 2)
            << QPointF(w / 2 - tip, -h / 2)
            << QPointF(w / 2, 0)
            << QPointF(w / 2 - tip, h / 2)
            << QPointF(-w / 2 + tip, h / 2);
        return hex;
    }

    QString m_id;
    QString m_name;
    QString m_sub;
    QString m_tooltip;
    bool m_enabled = true;
    bool m_selected = false;
};

// ---------------------------------------------------------------------------
// Edge: a cubic bezier between two node anchors with an arrowhead at the
// target end. Both control points sit on their endpoint's y, so the curve's
// end tangent is horizontal and the head always points along x. Grey =
// agent -> listener (C2 egress), pink = parent -> child (pivot chain).
// ---------------------------------------------------------------------------

class EdgeItem : public QGraphicsItem
{
public:
    EdgeItem(const QPointF &from, const QPointF &to, bool pivot)
        : m_from(from)
        , m_to(to)
        , m_pivot(pivot)
    {
        setZValue(0); // edges ride below nodes
    }

    // Queue a repaint of the region this edge currently occupies — called
    // before the edge is rebuilt (node dragged), so the vacated pixels get
    // repainted instead of leaving a stale line behind.
    void invalidate()
    {
        prepareGeometryChange();
        update();
    }

    QRectF boundingRect() const override
    {
        // the bezier stays inside the endpoints' box (the control points
        // share their endpoint's y and lie between the endpoint x's)
        return QRectF(qMin(m_from.x(), m_to.x()) - 8,
                      qMin(m_from.y(), m_to.y()) - 8,
                      qAbs(m_to.x() - m_from.x()) + 16,
                      qAbs(m_to.y() - m_from.y()) + 16);
    }

    void paint(QPainter *painter, const QStyleOptionGraphicsItem *,
               QWidget *) override
    {
        painter->setRenderHint(QPainter::Antialiasing);
        const QColor color = m_pivot ? kPivotEdge : kEgressEdge;
        const qreal dx = m_to.x() - m_from.x();
        QPainterPath path(m_from);
        path.cubicTo(m_from + QPointF(dx * 0.45, 0),
                     m_to - QPointF(dx * 0.45, 0), m_to);
        painter->setPen(QPen(color, 1.6));
        painter->setBrush(Qt::NoBrush);
        painter->drawPath(path);

        const qreal dir = dx >= 0 ? 1.0 : -1.0;
        QPolygonF head;
        head << m_to << m_to + QPointF(-dir * 10, -5) << m_to + QPointF(-dir * 10, 5);
        painter->setPen(Qt::NoPen);
        painter->setBrush(color);
        painter->drawPolygon(head);
    }

private:
    QPointF m_from;
    QPointF m_to;
    bool m_pivot;
};

// ---------------------------------------------------------------------------
// GraphView
// ---------------------------------------------------------------------------

GraphView::GraphView(QWidget *parent)
    : QGraphicsView(parent)
{
    m_scene = new QGraphicsScene(this);
    setScene(m_scene);
    setDragMode(QGraphicsView::ScrollHandDrag); // grab anywhere to pan
    setRenderHint(QPainter::Antialiasing);
    setRenderHint(QPainter::TextAntialiasing);
    setMinimumSize(320, 220);
    // Empty-state canvas: the hint text in drawBackground centres on it.
    m_scene->setSceneRect(QRectF(-420, -300, 840, 600));
}

void GraphView::showEvent(QShowEvent *event)
{
    QGraphicsView::showEvent(event);
    // A tab opened or re-docked while the operator had not panned/zoomed:
    // frame the graph again (a structural change may have arrived while
    // the tab was hidden, leaving the camera pointing at nothing).
    if (!m_viewTouched && !m_scene->items().isEmpty()) {
        fitInView(m_scene->sceneRect(), Qt::KeepAspectRatio);
    }
}

void GraphView::setAgents(const QJsonArray &agents)
{
    m_agentRows.clear();
    for (const QJsonValue &value : agents) {
        const QJsonObject agent = value.toObject();
        const QString id = agent.value(QStringLiteral("id")).toString();
        if (!id.isEmpty()) {
            m_agentRows.insert(id, agent);
        }
    }
    refresh();
}

void GraphView::setListeners(const QJsonArray &listeners)
{
    m_listenerRows.clear();
    for (const QJsonValue &value : listeners) {
        const QJsonObject listener = value.toObject();
        const QString id = listener.value(QStringLiteral("id")).toString();
        if (!id.isEmpty()) {
            m_listenerRows.insert(id, listener);
        }
    }
    refresh();
}

void GraphView::applyEvent(const QJsonObject &event)
{
    const QString type = event.value(QStringLiteral("type")).toString();
    if (type == QLatin1String("agent_created") ||
        type == QLatin1String("agent_updated")) {
        const QJsonObject agent = event.value(QStringLiteral("agent")).toObject();
        const QString id = agent.value(QStringLiteral("id")).toString();
        if (id.isEmpty()) {
            return;
        }
        m_agentRows.insert(id, agent);
    } else if (type == QLatin1String("agent_deleted")) {
        m_agentRows.remove(event.value(QStringLiteral("agent_id")).toString());
    } else if (type == QLatin1String("listener_created") ||
               type == QLatin1String("listener_updated")) {
        const QJsonObject listener = event.value(QStringLiteral("listener")).toObject();
        const QString id = listener.value(QStringLiteral("id")).toString();
        if (id.isEmpty()) {
            return;
        }
        // The event carries the persisted record only; the graph renders no
        // runtime (socket) fields, so merging it over the REST row is safe.
        m_listenerRows.insert(id, listener);
    } else if (type == QLatin1String("listener_deleted")) {
        m_listenerRows.remove(event.value(QStringLiteral("listener_id")).toString());
    } else if (type == QLatin1String("agent_checkin")) {
        // Check-ins carry the CURRENT listener attribution. Folding it in
        // keeps egress edges live between REST refreshes; a check-in that
        // changes nothing relevant is a no-op (no layout, no repaint).
        const QString id = event.value(QStringLiteral("agent_id")).toString();
        auto it = m_agentRows.find(id);
        if (it == m_agentRows.end()) {
            return;
        }
        const QJsonValue via = event.value(QStringLiteral("listener_id"));
        const QString viaStr =
            via.isNull() || via.isUndefined() ? QString() : via.toString();
        if (it.value().value(QStringLiteral("listener_id")).toString() == viaStr) {
            return;
        }
        QJsonObject agent = it.value();
        if (viaStr.isEmpty()) {
            agent.insert(QStringLiteral("listener_id"), QJsonValue{});
        } else {
            agent.insert(QStringLiteral("listener_id"), viaStr);
        }
        it.value() = agent;
    } else {
        return; // every other hub event is irrelevant to the graph
    }
    refresh();
}

void GraphView::setSelectedAgent(const QString &agentId)
{
    if (m_selectedAgentId == agentId) {
        return;
    }
    m_selectedAgentId = agentId;
    updateNodeLooks(); // repaints the two nodes whose highlight changed
}

QPointF GraphView::agentNodePos(const QString &agentId) const
{
    auto *node = m_agentNodes.value(agentId);
    return node ? node->pos() : QPointF();
}

void GraphView::resetView()
{
    if (!m_scene->items().isEmpty()) {
        fitInView(m_scene->sceneRect(), Qt::KeepAspectRatio);
    }
}

// ------------------------------------------------------------------ refresh

void GraphView::refresh()
{
    syncNodes();
    updateNodeLooks();
    const LayoutInfo info = computeLayout();
    if (info.signature == m_signature) {
        return; // cosmetic-only change: nodes repainted, positions kept
    }
    m_signature = info.signature;
    layoutNodes(info);
    rebuildEdges();
    updateSceneRect();
    // Auto-frame only until the operator takes the camera (pan/zoom); after
    // that, structural changes move nodes but never yank the view.
    if (!m_viewTouched && viewport()->width() > 0 && viewport()->height() > 0) {
        fitInView(m_scene->sceneRect(), Qt::KeepAspectRatio);
    }
}

// Node items match the cached rows exactly: rows without a node get one,
// nodes whose row is gone are removed.
void GraphView::syncNodes()
{
    for (auto it = m_agentNodes.begin(); it != m_agentNodes.end();) {
        if (!m_agentRows.contains(it.key())) {
            m_scene->removeItem(it.value());
            delete it.value();
            it = m_agentNodes.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = m_listenerNodes.begin(); it != m_listenerNodes.end();) {
        if (!m_listenerRows.contains(it.key())) {
            m_scene->removeItem(it.value());
            delete it.value();
            it = m_listenerNodes.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = m_agentRows.constBegin(); it != m_agentRows.constEnd(); ++it) {
        if (!m_agentNodes.contains(it.key())) {
            auto *node = new AgentNode(this);
            m_scene->addItem(node);
            m_agentNodes.insert(it.key(), node);
        }
    }
    for (auto it = m_listenerRows.constBegin(); it != m_listenerRows.constEnd(); ++it) {
        if (!m_listenerNodes.contains(it.key())) {
            auto *node = new ListenerNode(this);
            m_scene->addItem(node);
            m_listenerNodes.insert(it.key(), node);
        }
    }
}

// Cosmetic fields only — labels, status tint, selection halo, tooltips.
// Runs on every feed (check-in ticks included); the items repaint only the
// nodes whose fields actually changed.
void GraphView::updateNodeLooks()
{
    for (auto it = m_agentRows.constBegin(); it != m_agentRows.constEnd(); ++it) {
        auto *node = m_agentNodes.value(it.key());
        if (!node) {
            continue;
        }
        const QJsonObject agent = it.value();
        const QString id = it.key();
        const QString name = agent.value(QStringLiteral("name")).toString();
        const QString hostname = agent.value(QStringLiteral("hostname")).toString();
        const QString user = agent.value(QStringLiteral("username")).toString();
        const QString ip = agent.value(QStringLiteral("ip")).toString();
        const QString status =
            agent.value(QStringLiteral("status")).toString(QStringLiteral("active"));
        const bool killed = status == QLatin1String("killed");

        // Token integrity of the implant's process (os_info.integrity,
        // reported from the first check-in onward; absent on older
        // implants). High/System reads as "privileged" — the node gets a
        // gold shield badge for it.
        const QString integrity = agent.value(QStringLiteral("os_info")).toObject()
                                      .value(QStringLiteral("integrity"))
                                      .toString();
        const bool privileged =
            integrity.compare(QLatin1String("High"), Qt::CaseInsensitive) == 0 ||
            integrity.compare(QLatin1String("System"), Qt::CaseInsensitive) == 0;

        // Tooltip: the same story the Agents table row tells, incl. the
        // listener / pivot-parent resolution (stale ids fall back to raw).
        // Every server-provided value is HTML-escaped (audit §6.10):
        // names are not restricted to HTML-safe characters, and an
        // unescaped "<b>" would render as formatting (rich-text
        // tooltips even load local resources for markup-like text).
        QString tip =
            QStringLiteral("<b>%1</b>").arg(htmlEscape(name.isEmpty() ? id : name));
        tip += QStringLiteral("<br/>id: %1").arg(htmlEscape(id));
        tip += QStringLiteral("<br/>status: %1").arg(htmlEscape(status));
        if (!hostname.isEmpty()) {
            tip += QStringLiteral("<br/>host: %1").arg(htmlEscape(hostname));
        }
        if (!user.isEmpty()) {
            tip += QStringLiteral("<br/>user: %1").arg(htmlEscape(user));
        }
        if (!integrity.isEmpty() && integrity != QLatin1String("-")) {
            tip += QStringLiteral("<br/>integrity: %1%2")
                       .arg(htmlEscape(integrity),
                            privileged ? QStringLiteral(" (privileged)")
                                       : QString());
        }
        if (!ip.isEmpty()) {
            tip += QStringLiteral("<br/>ip: %1").arg(htmlEscape(ip));
        }
        const QString listenerId = agent.value(QStringLiteral("listener_id")).toString();
        if (listenerId.isEmpty()) {
            tip += QStringLiteral("<br/>listener: none (main port)");
        } else {
            QString listenerName;
            auto listenerIt = m_listenerRows.constFind(listenerId);
            if (listenerIt != m_listenerRows.constEnd()) {
                listenerName = listenerIt.value().value(QStringLiteral("name")).toString();
            }
            tip += QStringLiteral("<br/>listener: %1")
                       .arg(htmlEscape(listenerName.isEmpty() ? listenerId
                                                              : listenerName));
        }
        const QString parentId = agent.value(QStringLiteral("parent_agent_id")).toString();
        if (parentId.isEmpty()) {
            tip += QStringLiteral("<br/>direct connection");
        } else {
            QString parentLabel = parentId;
            if (parentId != id && m_agentRows.contains(parentId)) {
                const QJsonObject parent = m_agentRows.value(parentId);
                const QString parentHost = parent.value(QStringLiteral("hostname")).toString();
                parentLabel = parentHost.isEmpty()
                                  ? parent.value(QStringLiteral("name")).toString()
                                  : parentHost;
            }
            tip += QStringLiteral("<br/>via %1").arg(htmlEscape(parentLabel));
        }

        node->setInfo(id,
                      hostname.isEmpty() ? id.left(8) : hostname,
                      ip.isEmpty() ? QStringLiteral("(no ip)") : ip,
                      tip, killed, privileged, id == m_selectedAgentId);
    }

    for (auto it = m_listenerRows.constBegin(); it != m_listenerRows.constEnd(); ++it) {
        auto *node = m_listenerNodes.value(it.key());
        if (!node) {
            continue;
        }
        const QJsonObject listener = it.value();
        const QString id = it.key();
        const QString name = listener.value(QStringLiteral("name")).toString();
        const QString kind =
            listener.value(QStringLiteral("kind")).toString(QStringLiteral("http"));
        const int port = listener.value(QStringLiteral("port")).toInt();
        const bool enabled = listener.value(QStringLiteral("enabled")).toBool();

        // Escaped like the agent tooltip (audit §6.10).
        QString tip =
            QStringLiteral("<b>%1</b>").arg(htmlEscape(name.isEmpty() ? id : name));
        tip += QStringLiteral("<br/>id: %1").arg(htmlEscape(id));
        tip += QStringLiteral("<br/>kind: %1").arg(htmlEscape(kind));
        const QString dohUrl = listener.value(QStringLiteral("doh_url")).toString();
        tip += kind == QLatin1String("doh") && !dohUrl.isEmpty()
                   ? QStringLiteral("<br/>endpoint: %1").arg(htmlEscape(dohUrl))
                   : QStringLiteral("<br/>endpoint: %1:%2")
                         .arg(htmlEscape(listener.value(QStringLiteral("host")).toString()))
                         .arg(port);
        const QString domain = listener.value(QStringLiteral("domain")).toString();
        if (!domain.isEmpty()) {
            tip += QStringLiteral("<br/>zone: %1").arg(htmlEscape(domain));
        }
        tip += enabled ? QStringLiteral("<br/>enabled")
                       : QStringLiteral("<br/>disabled");
        tip += QStringLiteral("<br/>agents: %1")
                   .arg(listener.value(QStringLiteral("agent_count")).toInt());

        node->setInfo(id,
                      name.isEmpty() ? id.left(8) : name,
                      QStringLiteral("%1 :%2").arg(kind).arg(port),
                      tip, enabled, false);
    }
}

// Layered layout + the structure signature. Column 0 holds the deepest
// agents; depth 0 (roots) sits directly left of the listener column
// (maxDepth + 1) — CS-style right-to-left chain flow. Rows inside a column
// are ordered by agent id, which keeps every position a pure function of
// the structure: identical structure => identical layout, no thrash.
GraphView::LayoutInfo GraphView::computeLayout() const
{
    LayoutInfo info;
    QStringList agentIds;
    agentIds.reserve(m_agentRows.size());
    for (auto it = m_agentRows.constBegin(); it != m_agentRows.constEnd(); ++it) {
        agentIds << it.key();
    }
    agentIds.sort();

    // A parent link counts only when the parent is itself a known agent;
    // a deleted/unknown parent leaves the child rooted, like a null one.
    QHash<QString, QList<QString>> children;
    QList<QString> roots;
    for (const QString &id : agentIds) {
        const QString parent =
            m_agentRows.value(id).value(QStringLiteral("parent_agent_id")).toString();
        if (!parent.isEmpty() && parent != id && m_agentRows.contains(parent)) {
            children[parent].append(id);
        } else {
            roots.append(id);
        }
    }

    // BFS depth from the roots. A cycle (the server sets parent_agent_id
    // once and never rewrites it, so this is theoretical) would never be
    // reached; the leftover pass re-roots those agents so every node lands.
    QQueue<QString> queue;
    auto bfsFrom = [&](const QString &start) {
        queue.enqueue(start);
        while (!queue.isEmpty()) {
            const QString id = queue.dequeue();
            const int depth = info.depth.value(id);
            for (const QString &child : children.value(id)) {
                if (info.depth.contains(child)) {
                    continue;
                }
                info.depth.insert(child, depth + 1);
                queue.enqueue(child);
            }
        }
    };
    for (const QString &root : roots) {
        info.depth.insert(root, 0);
        bfsFrom(root);
    }
    while (true) {
        QString leftover;
        for (const QString &id : agentIds) {
            if (!info.depth.contains(id)) {
                leftover = id;
                break;
            }
        }
        if (leftover.isEmpty()) {
            break;
        }
        info.depth.insert(leftover, 0);
        bfsFrom(leftover);
    }
    for (auto it = info.depth.constBegin(); it != info.depth.constEnd(); ++it) {
        info.maxDepth = qMax(info.maxDepth, it.value());
    }

    QHash<int, QStringList> columns;
    for (const QString &id : agentIds) {
        columns[info.maxDepth - info.depth.value(id)].append(id);
    }
    QList<int> columnIndices = columns.keys();
    std::sort(columnIndices.begin(), columnIndices.end());
    for (int column : columnIndices) {
        int row = 0;
        for (const QString &id : columns.value(column)) {
            info.row.insert(id, row++);
        }
    }

    QStringList listenerIds;
    for (auto it = m_listenerRows.constBegin(); it != m_listenerRows.constEnd(); ++it) {
        listenerIds << it.key();
    }
    listenerIds.sort();
    int row = 0;
    for (const QString &id : listenerIds) {
        info.listenerRow.insert(id, row++);
    }

    // Structure signature: node set + depths + listener set + every edge.
    // Cosmetic fields (status tint, ip, last_seen) are deliberately NOT in
    // it, so check-in ticks never move the layout.
    QStringList signature;
    for (const QString &id : agentIds) {
        signature << QStringLiteral("A%1:%2").arg(id).arg(info.depth.value(id));
    }
    for (const QString &id : listenerIds) {
        signature << QStringLiteral("L%1").arg(id);
    }
    for (const QString &id : agentIds) {
        const QJsonObject agent = m_agentRows.value(id);
        const QString listener = agent.value(QStringLiteral("listener_id")).toString();
        if (!listener.isEmpty() && m_listenerRows.contains(listener)) {
            signature << QStringLiteral("E%1>%2").arg(id, listener);
        }
        const QString parent = agent.value(QStringLiteral("parent_agent_id")).toString();
        if (!parent.isEmpty() && parent != id && m_agentRows.contains(parent)) {
            signature << QStringLiteral("P%1>%2").arg(parent, id);
        }
    }
    signature.sort();
    info.signature = signature.join(QLatin1Char('\n'));
    return info;
}

void GraphView::layoutNodes(const LayoutInfo &info)
{
    for (auto it = m_agentNodes.constBegin(); it != m_agentNodes.constEnd(); ++it) {
        const int depth = info.depth.value(it.key(), 0);
        it.value()->setPos((info.maxDepth - depth) * kColWidth,
                           info.row.value(it.key(), 0) * kRowHeight);
    }
    const qreal listenerX = (info.maxDepth + 1) * kColWidth;
    for (auto it = m_listenerNodes.constBegin(); it != m_listenerNodes.constEnd(); ++it) {
        it.value()->setPos(listenerX, info.listenerRow.value(it.key(), 0) * kRowHeight);
    }
}

// Edges are rebuilt wholesale on every structural change (they depend on
// nothing cosmetic, so a cosmetic tick never touches them).
void GraphView::rebuildEdges()
{
    qDeleteAll(m_edges);
    m_edges.clear();

    // C2 egress: agent -> its listener. Agents whose listener is unknown
    // or deleted get no edge (drawn unlinked/rooted).
    for (auto it = m_agentRows.constBegin(); it != m_agentRows.constEnd(); ++it) {
        auto *agentNode = m_agentNodes.value(it.key());
        const QString listenerId = it.value().value(QStringLiteral("listener_id")).toString();
        auto *listenerNode = m_listenerNodes.value(listenerId);
        if (!agentNode || !listenerNode) {
            continue;
        }
        const QPointF from = agentNode->pos() + QPointF(kAgentW / 2.0, 0);
        const QPointF to = listenerNode->pos() - QPointF(kListenerW / 2.0, 0);
        auto *edge = new EdgeItem(from, to, /*pivot=*/false);
        m_scene->addItem(edge);
        m_edges.append(edge);
    }

    // Pivot chain: parent -> child (parent_agent_id, feature #4's data).
    for (auto it = m_agentRows.constBegin(); it != m_agentRows.constEnd(); ++it) {
        const QString parentId = it.value().value(QStringLiteral("parent_agent_id")).toString();
        if (parentId.isEmpty() || parentId == it.key()) {
            continue;
        }
        auto *parentNode = m_agentNodes.value(parentId);
        auto *childNode = m_agentNodes.value(it.key());
        if (!parentNode || !childNode) {
            continue;
        }
        const QPointF from = parentNode->pos() - QPointF(kAgentW / 2.0, 0);
        const QPointF to = childNode->pos() + QPointF(kAgentW / 2.0, 0);
        auto *edge = new EdgeItem(from, to, /*pivot=*/true);
        m_scene->addItem(edge);
        m_edges.append(edge);
    }
}

// The operator dragged a node: invalidate the edges' OLD regions first
// (their bounding rects still reflect the pre-drag endpoints here, so the
// vacated pixels repaint), then rebuild them from the nodes' new
// positions. The scene rect follows so a node dragged to the edge of the
// graph is never clipped — but through a coalesced zero-delay timer, NOT
// synchronously: setSceneRect() re-enters the view (sceneRectChanged ->
// recalculateContentSize -> scrollbar setValue -> scrollContentsBy ->
// replayLastMouseEvent), and the replayed move drags the node again,
// which updates the scene rect again ... a synchronous call inside the
// mouse-event stack recurses until the stack overflows whenever the
// replayed node position keeps nudging the scrollbar clamp (dragging a
// node off the edge of the graph). Queued outside the event stack, each
// pass sees the settled state, the chain drains and the bounds still
// catch up before the next repaint.
void GraphView::nodeMoved()
{
    for (EdgeItem *edge : m_edges) {
        edge->invalidate();
    }
    rebuildEdges();
    scheduleSceneRectUpdate();
}

// Queue at most one pending scene-rect update (the latest bounds win;
// earlier requests are subsumed by the pass that runs).
void GraphView::scheduleSceneRectUpdate()
{
    if (m_sceneRectUpdateQueued) {
        return;
    }
    m_sceneRectUpdateQueued = true;
    QTimer::singleShot(0, this, [this] {
        m_sceneRectUpdateQueued = false;
        updateSceneRect();
    });
}

void GraphView::updateSceneRect()
{
    QRectF bounds;
    const QList<QGraphicsItem *> items = m_scene->items();
    for (QGraphicsItem *item : items) {
        const QRectF itemBounds = item->sceneBoundingRect();
        bounds = bounds.isNull() ? itemBounds : bounds.united(itemBounds);
    }
    if (bounds.isNull()) {
        m_scene->setSceneRect(QRectF(-420, -300, 840, 600)); // empty state
        return;
    }
    m_scene->setSceneRect(bounds.adjusted(-80, -80, 80, 80));
}

// ---------------------------------------------------------------- interaction

void GraphView::wheelEvent(QWheelEvent *event)
{
    const int delta = event->angleDelta().y();
    if (delta != 0) {
        event->accept();
        zoomAtViewPoint(event->position().toPoint(), qPow(1.0025, delta));
    }
}

void GraphView::keyPressEvent(QKeyEvent *event)
{
    if (event->modifiers() & Qt::ControlModifier) {
        switch (event->key()) {
        case Qt::Key_Plus:
        case Qt::Key_Equal:
            event->accept();
            zoomAtViewPoint(viewport()->rect().center(), 1.25);
            return;
        case Qt::Key_Minus:
            event->accept();
            zoomAtViewPoint(viewport()->rect().center(), 1.0 / 1.25);
            return;
        case Qt::Key_0:
            event->accept();
            resetView();
            return;
        default:
            break;
        }
    }
    QGraphicsView::keyPressEvent(event);
}

// Zoom keeping the scene point under `viewPos` (viewport coordinates) fixed.
void GraphView::zoomAtViewPoint(const QPoint &viewPos, double factor)
{
    const double current = transform().m11();
    if (current * factor < 0.15 || current * factor > 8.0) {
        return; // sane zoom range
    }
    const QPointF before = mapToScene(viewPos);
    scale(factor, factor);
    // After the scale, the anchored scene point maps somewhere else;
    // translate by the scene-coordinate difference to bring it back
    // under the cursor (audit §6.12: the old code added the difference
    // to the PIXEL-based scrollbars, which jumps off-center and
    // truncates the fractional correction).
    const QPointF after = mapToScene(viewPos);
    translate(after.x() - before.x(), after.y() - before.y());
    m_viewTouched = true;
}

void GraphView::drawBackground(QPainter *painter, const QRectF &rect)
{
    painter->fillRect(rect, kConsole);

    // The faint grid the theme is named after.
    painter->setPen(QPen(kGraphGrid, 1));
    constexpr qreal kGridStep = 48;
    const qreal left = qFloor(rect.left() / kGridStep) * kGridStep;
    const qreal top = qFloor(rect.top() / kGridStep) * kGridStep;
    QPainterPath grid;
    for (qreal x = left; x <= rect.right(); x += kGridStep) {
        grid.moveTo(x, rect.top());
        grid.lineTo(x, rect.bottom());
    }
    for (qreal y = top; y <= rect.bottom(); y += kGridStep) {
        grid.moveTo(rect.left(), y);
        grid.lineTo(rect.right(), y);
    }
    painter->drawPath(grid);

    if (m_agentRows.isEmpty() && m_listenerRows.isEmpty()) {
        painter->setPen(kDimText);
        painter->drawText(m_scene->sceneRect(), Qt::AlignCenter,
                          QStringLiteral("no sessions yet\n"
                                         "agents and listeners appear here as they check in"));
    }
}