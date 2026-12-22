#pragma once

#include <QJsonObject>
#include <QObject>
#include <QTimer>
#include <QUrl>
#include <QtWebSockets/QWebSocket>

/*
 * Event-hub WebSocket client with automatic reconnect.
 * Auth rides in the ?token= query parameter (the server's documented
 * fallback for clients that cannot set upgrade headers).
 */
class WsClient : public QObject
{
    Q_OBJECT
public:
    explicit WsClient(QObject *parent = nullptr);

    void start(const QString &host, int port, const QString &token);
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
    void onTextFrame(const QString &frame);
    void onErrorOccurred(int error);

private:
    void openSocket();
    void scheduleReconnect();

    QWebSocket m_socket;
    QTimer m_reconnectTimer;
    QUrl m_url;
    bool m_wanted = false;
    int m_reconnectDelayMs = 500;
};