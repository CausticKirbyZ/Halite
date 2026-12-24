#pragma once

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QObject>
#include <QString>

#include <functional>

class QNetworkReply;

/*
 * Thin async REST wrapper around the server's /api/v1 client API.
 * Every call is fire-and-forget; results arrive via signals. Bearer token
 * auth on every request.
 */
class ApiClient : public QObject
{
    Q_OBJECT
public:
    explicit ApiClient(QObject *parent = nullptr);

    void setEndpoint(const QString &host, int port, const QString &token);
    bool isConfigured() const { return !m_base.isEmpty(); }

    void listAgents();
    void getAgent(const QString &agentId);
    // The implant's persistent session record (console transcript, newest
    // ps snapshot, enum_dir listing history, cwd) — fetched once per
    // selection to rehydrate the view after a client restart.
    void fetchAgentSession(const QString &agentId);
    void patchAgent(const QString &agentId, const QJsonObject &fields);
    void deleteAgent(const QString &agentId);
    void listAgentTasks(const QString &agentId, int limit = 50,
                        const QString &status = QString());
    void listScreenshots(const QString &agentId, int limit = 200);
    // Files pulled with the `download` task (the Downloads tab): metadata
    // list only — the bytes ride downloadFile().
    void listDownloads(const QString &agentId, int limit = 200);
    void createTask(const QString &agentId, const QString &type,
                    const QJsonObject &args);
    void getTask(qint64 taskId);
    // TimeLoops (docs/protocol.md "TimeLoop"): start a repeated command,
    // list the loops (all agents, or one), stop one (already-enqueued
    // iterations still run).
    void createLoop(const QString &agentId, const QString &type,
                    const QJsonObject &args, int count, int intervalSec);
    void listLoops(const QString &agentId = QString());
    void deleteLoop(qint64 loopId);
    void listEvents(const QString &agentId, int limit = 50);
    void listListeners();
    void createListener(const QJsonObject &fields);
    void patchListener(const QString &listenerId, const QJsonObject &fields);
    void deleteListener(const QString &listenerId);
    void listPayloads(const QString &agentId = QString());
    void generatePayload(const QString &listenerId, const QJsonObject &options);
    void getPayload(qint64 payloadId);
    void deletePayload(qint64 payloadId);
    void downloadPayload(qint64 payloadId, const QString &savePath);
    // Writes one recorded download's stored bytes to *savePath* (the
    // Downloads tab's Save… gesture; the server streams them raw).
    void downloadFile(qint64 downloadId, const QString &savePath);
    void listBofs();
    // Uploads a raw COFF object (base64-encoded here); the server caps
    // the decoded size at 1 MiB and rejects duplicate names with 409.
    void uploadBof(const QString &name, const QByteArray &raw);
    // Parsed COFF info for the BOFs tab's info dialog (header, sections,
    // symbols, undefined-extern imports and relocations; computed server-side
    // on read).
    void getBofInfo(qint64 bofId);
    void deleteBof(qint64 bofId);
    void listDotnets();
    // Uploads a raw .NET executable (base64-encoded here); no size cap
    // (docs/protocol.md "Dotnet"). Identity is name + .NET version, so a
    // duplicate pair still 409s but different versions of one name are fine.
    void uploadDotnet(const QString &name, const QByteArray &raw);
    // Parsed PE info for the Dotnet tab's info dialog (headers, sections,
    // imports, exports and CLI metadata; computed server-side on read).
    void getDotnetInfo(qint64 dotnetId);
    void deleteDotnet(qint64 dotnetId);
    // Payload hosting (docs/protocol.md "Payload hosting"): the second
    // HTTP surface that serves built payloads by id. Fetch reads the
    // persisted settings + live socket state; update applies only the
    // mentioned fields (PATCH semantics) and re-binds the socket when
    // the kill switch flips or the bind address/port moves.
    void fetchHosting();
    void updateHosting(const QJsonObject &fields);

signals:
    void agentsReceived(const QJsonArray &agents);
    void agentReceived(const QJsonObject &agent, const QJsonArray &recentTasks);
    void sessionReceived(const QString &agentId, const QJsonObject &session);
    void agentUpdated(const QJsonObject &agent);
    void agentDeleted(const QString &agentId);
    void agentTasksReceived(const QString &agentId, const QJsonArray &tasks);
    void screenshotsReceived(const QString &agentId, const QJsonArray &shots);
    void downloadsReceived(const QString &agentId, const QJsonArray &downloads);
    void taskCreated(const QJsonObject &task);
    void taskDetailReceived(const QJsonObject &task, const QJsonValue &result);
    void loopCreated(const QJsonObject &loop);
    void loopsReceived(const QJsonArray &loops);
    void loopDeleted(qint64 loopId);
    void eventsReceived(const QJsonArray &events);
    void listenersReceived(const QJsonArray &listeners);
    void listenerCreated(const QJsonObject &listener);
    void listenerUpdated(const QJsonObject &listener);
    void listenerDeleted(const QString &listenerId);
    void payloadsReceived(const QJsonArray &payloads);
    // Listener-first generation: one call queues the build. The binary
    // carries no agent identity — the agent record appears when an implant
    // first checks in with the payload.
    void payloadGenerated(const QJsonObject &payload);
    void payloadReceived(const QJsonObject &payload);
    void payloadDeleted(qint64 payloadId);
    void payloadDownloaded(const QString &savePath);
    // A downloadFile() write landed (the Downloads tab's Save… result).
    void fileSaved(const QString &savePath);
    void bofsReceived(const QJsonArray &bofs);
    void bofUploaded(const QJsonObject &bof);
    void bofInfoReceived(qint64 bofId, const QJsonObject &info);
    void bofDeleted(qint64 bofId);
    void dotnetsReceived(const QJsonArray &dotnets);
    void dotnetUploaded(const QJsonObject &dotnet);
    void dotnetInfoReceived(qint64 dotnetId, const QJsonObject &info);
    void dotnetDeleted(qint64 dotnetId);
    // The hosting settings object (enabled/bind/port/path/token + the
    // live listening/bind_error), from fetchHosting(), updateHosting()
    // and the hosting_updated WebSocket event.
    void hostingReceived(const QJsonObject &hosting);
    void apiError(const QString &message);

private:
    using ReplyHandler =
        std::function<void(int status, const QJsonDocument &doc, const QByteArray &raw)>;

    QNetworkReply *send(const QString &method, const QString &path,
                        const QJsonDocument &body = {});
    void handle(QNetworkReply *reply, ReplyHandler handler);

    QNetworkAccessManager m_nam;
    QString m_base; // e.g. http://127.0.0.1:3000
    QString m_token;
};