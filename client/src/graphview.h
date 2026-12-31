#pragma once

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QGraphicsView>
#include <QList>
#include <QPoint>
#include <QString>

class AgentNode;
class EdgeItem;
class ListenerNode;
class QPainter;
class QShowEvent;
class QGraphicsScene;

/*
 * Session visualization graph — a Cobalt Strike "Pivot Graph" style view
 * of the session topology:
 *
 *   - one node per agent, tinted by status (cyan border = active, red =
 *     killed), labelled with the hostname (agent-id prefix as fallback)
 *     and the connection IP underneath; a gold shield badge marks agents
 *     running at High/System token integrity ("privileged");
 *   - one hexagonal node per C2 listener (the egress point), labelled
 *     with its name and kind (http/tcp/dns/doh/smb);
 *   - two edge kinds: agent -> listener (C2 egress, grey) and
 *     parent -> child (beacon->beacon pivot chain, pink — built from
 *     AgentSummary.parent_agent_id). Agents whose listener is unknown or
 *     deleted get no egress edge (drawn unlinked/rooted).
 *
 * Layout is layered and CS-style, right-to-left: the listener column sits
 * at the far right, root agents (parent_agent_id null) in the column next
 * to it, chained agents fanning outward to the left by BFS depth. The
 * layout is recomputed only when the graph STRUCTURE changes (node set,
 * parent links, listener attribution, resulting depths) — per-second
 * last_seen ticks and other cosmetic updates repaint nodes in place.
 * Nodes are draggable: the operator can rearrange them by hand (edges
 * follow); the next structural change re-lays the graph out.
 *
 * Data flows in from the existing REST lists (setAgents / setListeners,
 * GET /api/v1/agents + /api/v1/listeners) and the existing WebSocket hub
 * (applyEvent: agent_created/updated/deleted, listener_*, agent_checkin).
 * No new polling.
 */
class GraphView : public QGraphicsView
{
    Q_OBJECT
public:
    explicit GraphView(QWidget *parent = nullptr);

    // Bulk feeds from the REST lists (a full re-sync; the layout only
    // moves when the structure actually changed).
    void setAgents(const QJsonArray &agents);
    void setListeners(const QJsonArray &listeners);

    // Incremental feed from one hub event. Handles agent_created /
    // agent_updated / agent_deleted, listener_created / listener_updated /
    // listener_deleted and agent_checkin (which carries the CURRENT
    // listener attribution — an egress-edge change between REST
    // refreshes). Other event types are ignored.
    void applyEvent(const QJsonObject &event);

    // Selection highlight driven from the Agents table (no signal is
    // emitted back, so table <-> graph stays loop-free).
    void setSelectedAgent(const QString &agentId);
    QString selectedAgent() const { return m_selectedAgentId; }

    // Called by the node items while the operator drags one: edges are
    // rebuilt from the nodes' new positions, and the scene rect follows so
    // a dragged node is never clipped — coalesced through a zero-delay
    // timer, because a synchronous setSceneRect() inside the mouse-event
    // stack re-enters the view's scroll replay and recurses (see
    // nodeMoved in graphview.cpp). Public because the node classes live
    // in graphview.cpp and have no friend relationship.
    void nodeMoved();

    // Counts for the headless smoke hook (HALITE_GRAPH in main.cpp).
    int agentNodeCount() const { return m_agentNodes.size(); }
    int listenerNodeCount() const { return m_listenerNodes.size(); }
    int edgeCount() const { return m_edges.size(); }
    // Scene position of an agent node (null QPointF when absent) — lets
    // the smoke hook aim synthetic clicks at a node.
    QPointF agentNodePos(const QString &agentId) const;

public slots:
    // Ctrl+0 / "Reset view": fit the whole graph into the view.
    void resetView();

signals:
    void agentClicked(const QString &agentId);       // single click = table selection
    void agentDoubleClicked(const QString &agentId); // double click = open console
    void agentContextMenu(const QString &agentId, const QPoint &globalPos);

protected:
    void showEvent(QShowEvent *event) override;
    void wheelEvent(QWheelEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;
    void drawBackground(QPainter *painter, const QRectF &rect) override;

private:
    struct LayoutInfo {
        QHash<QString, int> depth; // agent id -> BFS depth (0 = root)
        QHash<QString, int> row;   // agent id -> row within its column
        QHash<QString, int> listenerRow; // listener id -> row in its column
        int maxDepth = 0;
        QString signature; // structure fingerprint (see computeLayout)
    };

    void refresh();
    void syncNodes();       // node items match the cached rows exactly
    void updateNodeLooks(); // cosmetic fields (labels, status, selection)
    LayoutInfo computeLayout() const;
    void layoutNodes(const LayoutInfo &info);
    void rebuildEdges();
    void updateSceneRect();
    void scheduleSceneRectUpdate(); // coalesced, off the mouse-event stack
    void zoomAtViewPoint(const QPoint &viewPos, double factor);

    QHash<QString, QJsonObject> m_agentRows;    // id -> AgentSummary row
    QHash<QString, QJsonObject> m_listenerRows; // id -> Listener row
    QHash<QString, AgentNode *> m_agentNodes;
    QHash<QString, ListenerNode *> m_listenerNodes;
    QList<EdgeItem *> m_edges;
    QGraphicsScene *m_scene = nullptr;
    QString m_signature; // last laid-out structure
    QString m_selectedAgentId;
    bool m_viewTouched = false; // operator panned/zoomed: stop auto-fitting
    bool m_sceneRectUpdateQueued = false; // a scene-rect pass is pending
};