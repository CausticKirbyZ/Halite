#include "wsclient.h"

#include <QJsonDocument>
#include <QJsonParseError>
#include <QUrlQuery>

WsClient::WsClient(QObject *parent)
    : QObject(parent)
{
    connect(&m_socket, &QWebSocket::connected, this, &WsClient::onConnected);
    connect(&m_socket, &QWebSocket::disconnected, this, &WsClient::onDisconnected);
    connect(&m_socket, &QWebSocket::textFrameReceived, this, &WsClient::onTextFrame);
    connect(&m_socket, &QWebSocket::errorOccurred, this, &WsClient::onErrorOccurred);
    m_reconnectTimer.setSingleShot(true);
    connect(&m_reconnectTimer, &QTimer::timeout, this, &WsClient::openSocket);
}

void WsClient::start(const QString &host, int port, const QString &token)
{
    QString bare = host;
    QString scheme = QStringLiteral("ws");
    if (bare.startsWith(QLatin1String("https://"))) {
        bare = bare.mid(8);
        scheme = QStringLiteral("wss");
    } else if (bare.startsWith(QLatin1String("http://"))) {
        bare = bare.mid(7);
    } else if (bare.startsWith(QLatin1String("wss://"))) {
        bare = bare.mid(6);
        scheme = QStringLiteral("wss");
    } else if (bare.startsWith(QLatin1String("ws://"))) {
        bare = bare.mid(5);
    }
    bare.remove(QLatin1Char('/'));

    QUrl url;
    url.setScheme(scheme);
    url.setHost(bare);
    url.setPort(port);
    url.setPath(QStringLiteral("/api/v1/ws"));
    QUrlQuery query;
    query.addQueryItem(QStringLiteral("token"), token);
    url.setQuery(query);
    m_url = url;

    m_wanted = true;
    m_reconnectDelayMs = 500;
    openSocket();
}

void WsClient::stop()
{
    m_wanted = false;
    m_reconnectTimer.stop();
    m_socket.close();
    emit connectionStatus(QStringLiteral("websocket stopped"));
    emit connectionChanged(false);
}

bool WsClient::isConnected() const
{
    return m_socket.state() == QAbstractSocket::ConnectedState;
}

void WsClient::openSocket()
{
    if (!m_wanted) {
        return;
    }
    if (m_socket.state() == QAbstractSocket::ConnectedState) {
        m_socket.close();
    }
    emit connectionStatus(QStringLiteral("connecting to event hub..."));
    // A connect attempt (fresh or reconnect) starts disconnected; the
    // status-bar label goes red until the hub answers.
    emit connectionChanged(false);
    m_socket.open(m_url);
}

void WsClient::onConnected()
{
    m_reconnectDelayMs = 500;
    emit connectionStatus(QStringLiteral("event hub connected"));
    emit connectionChanged(true);
}

void WsClient::onDisconnected()
{
    if (!m_wanted) {
        return;
    }
    emit connectionStatus(
        QStringLiteral("event hub disconnected, retrying in %1s")
            .arg(m_reconnectDelayMs / 1000.0, 0, 'g', 1));
    emit connectionChanged(false);
    scheduleReconnect();
}

void WsClient::onErrorOccurred(int error)
{
    Q_UNUSED(error);
    // A failed open surfaces as disconnected; reconnect is scheduled there.
    if (m_socket.state() != QAbstractSocket::ConnectedState && m_wanted) {
        scheduleReconnect();
    }
}

void WsClient::onTextFrame(const QString &frame)
{
    QJsonParseError parseError;
    const QJsonDocument doc = QJsonDocument::fromJson(frame.toUtf8(), &parseError);
    if (doc.isObject()) {
        emit eventReceived(doc.object());
    }
}

void WsClient::scheduleReconnect()
{
    if (!m_wanted || m_reconnectTimer.isActive()) {
        return;
    }
    m_reconnectTimer.start(m_reconnectDelayMs);
    m_reconnectDelayMs = qMin(m_reconnectDelayMs * 2, 8000);
}