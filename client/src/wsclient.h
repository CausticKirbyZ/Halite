#pragma once

#include <QJsonObject>
#include <QObject>
#include <QTimer>
#include <QUrl>
#include <QtWebSockets/QWebSocket>

/*
 * Event-hub WebSocket client with automatic reconnect.
 *
 * The URL is built from the SAME normalized origin the REST client uses
 * (serverurl::parseServerUrl's output): https stays wss, http stays ws,
 * and a reverse-proxy path prefix is preserved. Auth rides the
 * Authorization: Bearer upgrade header (the server accepts it —
 * auth_handler.cr), so the API key no longer leaks into proxy/access
 * logs via a ?token= query parameter (audit §1.6).
 *
 * Lifecycle (audit §1.5): start()/stop()/openSocket() cancel any
 * pending reconnect timer, so a stale timer can never close a healthy
 * new connection. Failed opens classify auth/TLS errors (surfaced once,
 * no infinite retry on a revoked token or a broken certificate) apart
 * from transient network errors (which keep the exponential backoff),
 * and a connect timeout bounds the "accepted but never answers" case.
 * Fragmented messages are reassembled by Qt's textMessageReceived (the
 * old code read raw textFrameReceived and dropped every partial frame).
 */
class WsClient : public QObject
{
    Q_OBJECT
public:
    explicit WsClient(QObject *parent = nullptr);

    // *base* is the normalized http(s) origin (scheme included); the
    // hub URL is derived from it (ws/wss, path prefix preserved).
    void start(const QUrl &base, const QString &token);
    void stop();
    bool isConnected() const;

signals:
    void eventReceived(const QJsonObject &event);
    void connectionStatus(const QString &text);
    // Live connected/disconnected state (the status bar's connection
    // label colours itself from this: green up, red down). Emitted false
    // whenever a connect attempt starts, true once the hub answers.
    void connectionChanged(bool connected);

private slots:
    void onConnected();
    void onDisconnected();
    void onTextMessage(const QString &message);
    void onErrorOccurred(QAbstractSocket::SocketError error);

private:
    void openSocket();
    void scheduleReconnect();
    void onConnectTimeout();

    QWebSocket m_socket;
    QTimer m_reconnectTimer;
    QTimer m_connectTimer; // bounds a connect that never completes
    QUrl m_url;
    QString m_token;
    bool m_wanted = false;
    bool m_gaveUp = false; // permanent error surfaced; no more retries
    int m_reconnectDelayMs = 500;
};
