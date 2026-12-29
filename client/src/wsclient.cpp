#include "wsclient.h"

#include "serverurl.h"

#include <QJsonDocument>
#include <QJsonParseError>
#include <QNetworkRequest>

namespace {

// A connect that neither completes nor fails within this window is
// treated as transient (the socket is aborted and the backoff runs) —
// the old code had no bound at all (audit §1.5).
constexpr int kConnectTimeoutMs = 10000;

} // namespace

WsClient::WsClient(QObject *parent)
    : QObject(parent)
{
    connect(&m_socket, &QWebSocket::connected, this, &WsClient::onConnected);
    connect(&m_socket, &QWebSocket::disconnected, this, &WsClient::onDisconnected);
    // textMessageReceived (not textFrameReceived): Qt reassembles
    // fragmented messages, so a JSON event split across frames parses
    // as one document instead of being dropped as two partial ones.
    connect(&m_socket, &QWebSocket::textMessageReceived, this,
            &WsClient::onTextMessage);
    connect(&m_socket, &QWebSocket::errorOccurred, this,
            &WsClient::onErrorOccurred);
    m_reconnectTimer.setSingleShot(true);
    connect(&m_reconnectTimer, &QTimer::timeout, this, &WsClient::openSocket);
    m_connectTimer.setSingleShot(true);
    connect(&m_connectTimer, &QTimer::timeout, this, &WsClient::onConnectTimeout);
}

void WsClient::start(const QUrl &base, const QString &token)
{
    // Derive the hub URL from the normalized origin: http -> ws,
    // https -> wss, path prefix preserved (a reverse proxy under
    // /halite keeps the hub with it). The old hand-rolled parser only
    // looked at a lowercase "https://" prefix and stripped every slash.
    QString scheme = base.scheme() == QLatin1String("https")
                         ? QStringLiteral("wss")
                         : QStringLiteral("ws");
    QUrl url = serverurl::resolvePath(base, QStringLiteral("/api/v1/ws"));
    url.setScheme(scheme);
    m_url = url;
    m_token = token;

    m_wanted = true;
    m_gaveUp = false;
    m_reconnectDelayMs = 500;
    // Cancel any pending reconnect from a previous start(): the stale
    // timer used to be able to close a healthy new connection (audit §1.5).
    m_reconnectTimer.stop();
    openSocket();
}

void WsClient::stop()
{
    m_wanted = false;
    m_gaveUp = false;
    m_reconnectTimer.stop();
    m_connectTimer.stop();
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
    if (!m_wanted || m_gaveUp) {
        return;
    }
    // A (re)connect always cancels the pending reconnect timer first:
    // the old code left it running, so it could fire mid-connect and
    // close the healthy new socket (audit §1.5).
    m_reconnectTimer.stop();
    m_connectTimer.stop();
    if (m_socket.state() == QAbstractSocket::ConnectedState) {
        m_socket.close();
    }
    emit connectionStatus(QStringLiteral("connecting to event hub..."));
    // A connect attempt (fresh or reconnect) starts disconnected; the
    // status-bar label goes red until the hub answers.
    emit connectionChanged(false);

    // Bearer header instead of ?token= in the URL (audit §1.6): the
    // server's auth handler accepts both; the header keeps the key out
    // of access logs, proxies and crash diagnostics.
    QNetworkRequest request(m_url);
    if (!m_token.isEmpty()) {
        request.setRawHeader("Authorization", "Bearer " + m_token.toUtf8());
    }
    // No transfer timeout on the request itself: for a WebSocket it
    // would bound the WHOLE connection's idle time, not just the
    // handshake. m_connectTimer bounds the connect instead.
    m_socket.open(request);
    m_connectTimer.start(kConnectTimeoutMs);
}

void WsClient::onConnected()
{
    m_connectTimer.stop();
    m_reconnectDelayMs = 500;
    m_gaveUp = false;
    emit connectionStatus(QStringLiteral("event hub connected"));
    emit connectionChanged(true);
}

void WsClient::onDisconnected()
{
    m_connectTimer.stop();
    if (!m_wanted || m_gaveUp) {
        return;
    }
    emit connectionStatus(
        QStringLiteral("event hub disconnected, retrying in %1s")
            .arg(m_reconnectDelayMs / 1000.0, 0, 'g', 1));
    emit connectionChanged(false);
    scheduleReconnect();
}

void WsClient::onTextMessage(const QString &message)
{
    if (!m_wanted) {
        return; // late frame from a socket we stopped
    }
    QJsonParseError parseError;
    const QJsonDocument doc = QJsonDocument::fromJson(message.toUtf8(), &parseError);
    if (doc.isObject()) {
        emit eventReceived(doc.object());
    } else {
        // Surface malformed frames instead of dropping them silently
        // (audit §1.5): the hub speaks one JSON object per message.
        emit connectionStatus(
            QStringLiteral("event hub: dropped malformed frame (%1)")
                .arg(parseError.errorString()));
    }
}

void WsClient::onErrorOccurred(QAbstractSocket::SocketError error)
{
    if (!m_wanted || m_gaveUp) {
        return;
    }
    switch (error) {
    case QAbstractSocket::SslHandshakeFailedError:
    case QAbstractSocket::ProxyAuthenticationRequiredError:
        // Permanent-class failures (a revoked key, a bad certificate):
        // retrying forever just spams the log. Surface the actual error
        // once and stop; File -> Connect (start()) rearms.
        m_gaveUp = true;
        m_reconnectTimer.stop();
        m_connectTimer.stop();
        emit connectionStatus(QStringLiteral("event hub: %1 (giving up — "
                                             "reconnect via File -> Connect)")
                                  .arg(m_socket.errorString()));
        emit connectionChanged(false);
        break;
    default:
        // Transient (refused, reset, DNS, timeout): the disconnect path
        // schedules the retry; this only covers errors that arrive
        // without one.
        if (m_socket.state() != QAbstractSocket::ConnectedState) {
            scheduleReconnect();
        }
        break;
    }
}

void WsClient::onConnectTimeout()
{
    if (!m_wanted || m_gaveUp || isConnected()) {
        return;
    }
    // Abort the half-open socket; the error/disconnect path runs the
    // normal backoff retry.
    m_socket.abort();
}

void WsClient::scheduleReconnect()
{
    if (!m_wanted || m_gaveUp || m_reconnectTimer.isActive()) {
        return;
    }
    m_reconnectTimer.start(m_reconnectDelayMs);
    m_reconnectDelayMs = qMin(m_reconnectDelayMs * 2, 8000);
}
