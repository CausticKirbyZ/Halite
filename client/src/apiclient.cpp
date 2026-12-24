#include "apiclient.h"
#include "savefilehelper.h"

#include <QNetworkReply>
#include <QNetworkRequest>
#include <QUrl>

ApiClient::ApiClient(QObject *parent)
    : QObject(parent)
{
}

void ApiClient::setEndpoint(const QString &host, int port, const QString &token)
{
    QString scheme = host.startsWith(QLatin1String("https://")) ? QStringLiteral("https")
                                                                : QStringLiteral("http");
    QString bare = host;
    if (bare.startsWith(QLatin1String("https://"))) {
        bare = bare.mid(8);
    } else if (bare.startsWith(QLatin1String("http://"))) {
        bare = bare.mid(7);
        scheme = QStringLiteral("http");
    }
    bare.remove(QLatin1Char('/'));
    m_base = scheme + QLatin1String("://") + bare + QStringLiteral(":%1").arg(port);
    m_token = token;
}

QNetworkReply *ApiClient::send(const QString &method, const QString &path,
                               const QJsonDocument &body)
{
    QNetworkRequest request{QUrl(m_base + path)};
    request.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    if (!m_token.isEmpty()) {
        request.setRawHeader("Authorization", "Bearer " + m_token.toUtf8());
    }

    QByteArray payload;
    if (body.isObject() && !body.isEmpty()) {
        payload = body.toJson(QJsonDocument::Compact);
    }

    if (method == QLatin1String("GET")) {
        return m_nam.get(request);
    }
    return m_nam.sendCustomRequest(request, method.toUtf8(), payload);
}

void ApiClient::handle(QNetworkReply *reply, ReplyHandler handler)
{
    connect(reply, &QNetworkReply::finished, this,
            [this, reply, handler = std::move(handler)]() {
                const int status =
                    reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
                const QByteArray raw = reply->readAll();
                const QString errorString = reply->errorString();
                reply->deleteLater();

                if (status == 0) {
                    emit apiError(errorString);
                    return;
                }
                QJsonParseError parseError;
                QJsonDocument doc = QJsonDocument::fromJson(raw, &parseError);
                handler(status, doc, raw);
            });
}

/* Pulls the server's {"error": "..."} shape, falling back to the status. */
static QString describeFailure(int status, const QJsonDocument &doc)
{
    if (doc.isObject()) {
        const QJsonValue error = doc.object().value(QStringLiteral("error"));
        if (error.isString()) {
            return QStringLiteral("HTTP %1: %2").arg(status).arg(error.toString());
        }
    }
    return QStringLiteral("HTTP %1").arg(status);
}

void ApiClient::listAgents()
{
    QNetworkReply *reply = send(QStringLiteral("GET"), QStringLiteral("/api/v1/agents"));
    handle(reply, [this](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit agentsReceived(doc.object().value(QStringLiteral("agents")).toArray());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::getAgent(const QString &agentId)
{
    QNetworkReply *reply =
        send(QStringLiteral("GET"), QStringLiteral("/api/v1/agents/%1").arg(agentId));
    handle(reply, [this](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            const QJsonObject obj = doc.object();
            emit agentReceived(obj.value(QStringLiteral("agent")).toObject(),
                               obj.value(QStringLiteral("recent_tasks")).toArray());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::fetchAgentSession(const QString &agentId)
{
    QNetworkReply *reply = send(QStringLiteral("GET"),
                                QStringLiteral("/api/v1/agents/%1/session").arg(agentId));
    handle(reply, [this, agentId](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit sessionReceived(agentId, doc.object());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::patchAgent(const QString &agentId, const QJsonObject &fields)
{
    QJsonDocument doc{fields};
    QNetworkReply *reply =
        send(QStringLiteral("PATCH"), QStringLiteral("/api/v1/agents/%1").arg(agentId), doc);
    handle(reply, [this](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit agentUpdated(doc.object().value(QStringLiteral("agent")).toObject());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::deleteAgent(const QString &agentId)
{
    QNetworkReply *reply =
        send(QStringLiteral("DELETE"), QStringLiteral("/api/v1/agents/%1").arg(agentId));
    handle(reply, [this, agentId](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2) {
            emit agentDeleted(agentId);
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::listAgentTasks(const QString &agentId, int limit, const QString &status)
{
    QString path = QStringLiteral("/api/v1/agents/%1/tasks?limit=%2")
                       .arg(agentId)
                       .arg(limit);
    if (!status.isEmpty()) {
        path += QLatin1String("&status=") + QUrl::toPercentEncoding(status);
    }
    QNetworkReply *reply = send(QStringLiteral("GET"), path);
    handle(reply, [this, agentId](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit agentTasksReceived(agentId,
                                    doc.object().value(QStringLiteral("tasks")).toArray());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::listScreenshots(const QString &agentId, int limit)
{
    QString path = QStringLiteral("/api/v1/screenshots?agent_id=%1&limit=%2")
                       .arg(agentId)
                       .arg(limit);
    QNetworkReply *reply = send(QStringLiteral("GET"), path);
    handle(reply, [this, agentId](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit screenshotsReceived(agentId,
                                     doc.object().value(QStringLiteral("screenshots")).toArray());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::listDownloads(const QString &agentId, int limit)
{
    QString path = QStringLiteral("/api/v1/downloads?agent_id=%1&limit=%2")
                       .arg(agentId)
                       .arg(limit);
    QNetworkReply *reply = send(QStringLiteral("GET"), path);
    handle(reply, [this, agentId](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit downloadsReceived(agentId,
                                   doc.object().value(QStringLiteral("downloads")).toArray());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::createTask(const QString &agentId, const QString &type,
                           const QJsonObject &args)
{
    QJsonObject body;
    body.insert(QStringLiteral("type"), type);
    body.insert(QStringLiteral("args"), args);
    QJsonDocument doc{body};
    QNetworkReply *reply =
        send(QStringLiteral("POST"), QStringLiteral("/api/v1/agents/%1/tasks").arg(agentId), doc);
    handle(reply, [this](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit taskCreated(doc.object().value(QStringLiteral("task")).toObject());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::getTask(qint64 taskId)
{
    QNetworkReply *reply = send(QStringLiteral("GET"),
                                QStringLiteral("/api/v1/tasks/%1").arg(taskId));
    handle(reply, [this](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            const QJsonObject obj = doc.object();
            emit taskDetailReceived(obj.value(QStringLiteral("task")).toObject(),
                                    obj.value(QStringLiteral("result")));
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::createLoop(const QString &agentId, const QString &type,
                           const QJsonObject &args, int count, int intervalSec)
{
    QJsonObject body;
    body.insert(QStringLiteral("type"), type);
    body.insert(QStringLiteral("args"), args);
    body.insert(QStringLiteral("count"), count);
    body.insert(QStringLiteral("interval_sec"), intervalSec);
    QJsonDocument doc{body};
    QNetworkReply *reply =
        send(QStringLiteral("POST"), QStringLiteral("/api/v1/agents/%1/loops").arg(agentId), doc);
    handle(reply, [this](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit loopCreated(doc.object().value(QStringLiteral("loop")).toObject());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::listLoops(const QString &agentId)
{
    QString path = QStringLiteral("/api/v1/loops?limit=100");
    if (!agentId.isEmpty()) {
        path = QStringLiteral("/api/v1/loops?agent_id=%1&limit=100")
                   .arg(QUrl::toPercentEncoding(agentId));
    }
    QNetworkReply *reply = send(QStringLiteral("GET"), path);
    handle(reply, [this](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit loopsReceived(doc.object().value(QStringLiteral("loops")).toArray());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::deleteLoop(qint64 loopId)
{
    QNetworkReply *reply =
        send(QStringLiteral("DELETE"), QStringLiteral("/api/v1/loops/%1").arg(loopId));
    handle(reply, [this, loopId](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2) {
            emit loopDeleted(loopId);
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::listEvents(const QString &agentId, int limit)
{
    QString path = QStringLiteral("/api/v1/events?limit=%1").arg(limit);
    if (!agentId.isEmpty()) {
        path = QStringLiteral("/api/v1/events?agent_id=%1&limit=%2")
                   .arg(QUrl::toPercentEncoding(agentId))
                   .arg(limit);
    }
    QNetworkReply *reply = send(QStringLiteral("GET"), path);
    handle(reply, [this](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit eventsReceived(doc.object().value(QStringLiteral("events")).toArray());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::listListeners()
{
    QNetworkReply *reply = send(QStringLiteral("GET"), QStringLiteral("/api/v1/listeners"));
    handle(reply, [this](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit listenersReceived(doc.object().value(QStringLiteral("listeners")).toArray());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::createListener(const QJsonObject &fields)
{
    QJsonDocument doc{fields};
    QNetworkReply *reply = send(QStringLiteral("POST"), QStringLiteral("/api/v1/listeners"), doc);
    handle(reply, [this](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit listenerCreated(doc.object().value(QStringLiteral("listener")).toObject());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::patchListener(const QString &listenerId, const QJsonObject &fields)
{
    QJsonDocument doc{fields};
    QNetworkReply *reply =
        send(QStringLiteral("PATCH"), QStringLiteral("/api/v1/listeners/%1").arg(listenerId), doc);
    handle(reply, [this](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit listenerUpdated(doc.object().value(QStringLiteral("listener")).toObject());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::deleteListener(const QString &listenerId)
{
    QNetworkReply *reply =
        send(QStringLiteral("DELETE"), QStringLiteral("/api/v1/listeners/%1").arg(listenerId));
    handle(reply, [this, listenerId](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2) {
            emit listenerDeleted(listenerId);
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::listPayloads(const QString &agentId)
{
    QString path = QStringLiteral("/api/v1/payloads?limit=100");
    if (!agentId.isEmpty()) {
        path = QStringLiteral("/api/v1/payloads?agent_id=%1&limit=100")
                   .arg(QUrl::toPercentEncoding(agentId));
    }
    QNetworkReply *reply = send(QStringLiteral("GET"), path);
    handle(reply, [this](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit payloadsReceived(doc.object().value(QStringLiteral("payloads")).toArray());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::generatePayload(const QString &listenerId, const QJsonObject &options)
{
    QJsonDocument doc{options};
    QNetworkReply *reply =
        send(QStringLiteral("POST"),
             QStringLiteral("/api/v1/listeners/%1/payloads").arg(listenerId), doc);
    handle(reply, [this](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit payloadGenerated(doc.object().value(QStringLiteral("payload")).toObject());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::getPayload(qint64 payloadId)
{
    QNetworkReply *reply =
        send(QStringLiteral("GET"), QStringLiteral("/api/v1/payloads/%1").arg(payloadId));
    handle(reply, [this](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit payloadReceived(doc.object().value(QStringLiteral("payload")).toObject());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::deletePayload(qint64 payloadId)
{
    QNetworkReply *reply =
        send(QStringLiteral("DELETE"), QStringLiteral("/api/v1/payloads/%1").arg(payloadId));
    handle(reply, [this, payloadId](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2) {
            emit payloadDeleted(payloadId);
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::downloadPayload(qint64 payloadId, const QString &savePath)
{
    QNetworkReply *reply = send(
        QStringLiteral("GET"), QStringLiteral("/api/v1/payloads/%1/download").arg(payloadId));
    // The reply body is the raw artifact; the shared handler's JSON parse
    // simply yields an empty document for it, and `raw` carries the bytes.
    handle(reply, [this, savePath](int status, const QJsonDocument &doc, const QByteArray &raw) {
        if (status / 100 != 2) {
            emit apiError(describeFailure(status, doc));
            return;
        }
        // One checked write for every raw artifact (savefilehelper.h):
        // the helper names the failing step, so a partial file never
        // rides a success signal.
        QString error;
        if (!saveBytesToFile(savePath, raw, &error)) {
            emit apiError(error);
            return;
        }
        emit payloadDownloaded(savePath);
    });
}

void ApiClient::downloadFile(qint64 downloadId, const QString &savePath)
{
    QNetworkReply *reply = send(
        QStringLiteral("GET"), QStringLiteral("/api/v1/downloads/%1/download").arg(downloadId));
    // The reply body is the raw file; the shared handler's JSON parse
    // simply yields an empty document for it, and `raw` carries the bytes.
    handle(reply, [this, savePath](int status, const QJsonDocument &doc, const QByteArray &raw) {
        if (status / 100 != 2) {
            emit apiError(describeFailure(status, doc));
            return;
        }
        // Same checked write as downloadPayload() — see savefilehelper.h.
        QString error;
        if (!saveBytesToFile(savePath, raw, &error)) {
            emit apiError(error);
            return;
        }
        emit fileSaved(savePath);
    });
}

void ApiClient::listBofs()
{
    QNetworkReply *reply = send(QStringLiteral("GET"), QStringLiteral("/api/v1/bofs"));
    handle(reply, [this](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit bofsReceived(doc.object().value(QStringLiteral("bofs")).toArray());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::uploadBof(const QString &name, const QByteArray &raw)
{
    QJsonObject body;
    body.insert(QStringLiteral("name"), name);
    body.insert(QStringLiteral("data_b64"), QString::fromLatin1(raw.toBase64()));
    QJsonDocument doc{body};
    QNetworkReply *reply = send(QStringLiteral("POST"), QStringLiteral("/api/v1/bofs"), doc);
    handle(reply, [this](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit bofUploaded(doc.object().value(QStringLiteral("bof")).toObject());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::getBofInfo(qint64 bofId)
{
    QNetworkReply *reply = send(
        QStringLiteral("GET"), QStringLiteral("/api/v1/bofs/%1/info").arg(bofId));
    handle(reply, [this, bofId](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit bofInfoReceived(bofId, doc.object());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::deleteBof(qint64 bofId)
{
    QNetworkReply *reply =
        send(QStringLiteral("DELETE"), QStringLiteral("/api/v1/bofs/%1").arg(bofId));
    handle(reply, [this, bofId](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2) {
            emit bofDeleted(bofId);
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::listDotnets()
{
    QNetworkReply *reply =
        send(QStringLiteral("GET"), QStringLiteral("/api/v1/dotnets"));
    handle(reply, [this](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit dotnetsReceived(doc.object().value(QStringLiteral("dotnets")).toArray());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::uploadDotnet(const QString &name, const QByteArray &raw)
{
    QJsonObject body;
    body.insert(QStringLiteral("name"), name);
    body.insert(QStringLiteral("data_b64"), QString::fromLatin1(raw.toBase64()));
    QJsonDocument doc{body};
    QNetworkReply *reply =
        send(QStringLiteral("POST"), QStringLiteral("/api/v1/dotnets"), doc);
    handle(reply, [this](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit dotnetUploaded(doc.object().value(QStringLiteral("dotnet")).toObject());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::getDotnetInfo(qint64 dotnetId)
{
    QNetworkReply *reply = send(
        QStringLiteral("GET"), QStringLiteral("/api/v1/dotnets/%1/info").arg(dotnetId));
    handle(reply, [this, dotnetId](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit dotnetInfoReceived(dotnetId, doc.object());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::deleteDotnet(qint64 dotnetId)
{
    QNetworkReply *reply =
        send(QStringLiteral("DELETE"), QStringLiteral("/api/v1/dotnets/%1").arg(dotnetId));
    handle(reply, [this, dotnetId](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2) {
            emit dotnetDeleted(dotnetId);
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::fetchHosting()
{
    QNetworkReply *reply =
        send(QStringLiteral("GET"), QStringLiteral("/api/v1/settings/hosting"));
    handle(reply, [this](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit hostingReceived(doc.object().value(QStringLiteral("hosting")).toObject());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}

void ApiClient::updateHosting(const QJsonObject &fields)
{
    QJsonDocument doc{fields};
    QNetworkReply *reply =
        send(QStringLiteral("PATCH"), QStringLiteral("/api/v1/settings/hosting"), doc);
    handle(reply, [this](int status, const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit hostingReceived(doc.object().value(QStringLiteral("hosting")).toObject());
        } else {
            emit apiError(describeFailure(status, doc));
        }
    });
}