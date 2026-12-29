#include "apiclient.h"

#include "savefilehelper.h"
#include "serverurl.h"
#include "uifmt.h"

#include <QCryptographicHash>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QSaveFile>
#include <QUrl>
#include <QUrlQuery>

namespace {

// Transfer timeouts (audit §1.3): a server that accepts the connection
// and never responds used to hang the login button / pile up background
// requests forever. JSON API calls get a generous-but-finite budget;
// raw artifact downloads get a longer one (multi-MB bodies on slow
// links are legitimate).
constexpr int kRequestTimeoutMs = 30000;
constexpr int kDownloadTimeoutMs = 300000;

// The BOF cap the server enforces (docs/protocol.md "BOFs": 1 MiB
// decoded), checked BEFORE the caller reads+base64-encodes the file.
constexpr qint64 kBoFMaxBytes = 1024 * 1024;

} // namespace

ApiClient::ApiClient(QObject *parent)
    : QObject(parent)
{
}

void ApiClient::setEndpoint(const QUrl &base, const QString &token)
{
    // The FULL origin — scheme included. The old hand-rolled parser kept
    // only host+port and rebuilt everything as plaintext http/ws after
    // an https login (audit §1.1).
    m_base = base;
    m_token = token;
    // Every in-flight reply belongs to the previous endpoint: bump the
    // generation so their handlers drop as stale when they land.
    ++m_generation;
    m_familyGen.clear();
    const QList<QNetworkReply *> replies = m_pending.keys();
    for (QNetworkReply *reply : replies) {
        reply->abort();
    }
    m_pending.clear();
    m_familyReply.clear();
}

QNetworkReply *ApiClient::send(const QString &family, const QString &method,
                              const QString &path, const QJsonDocument &body,
                              int timeoutMs)
{
    // The path may carry its own query ("?limit=100"); resolvePath keeps
    // the base's path prefix and appends the resource path.
    const int query = path.indexOf(QLatin1Char('?'));
    const QString barePath = query >= 0 ? path.left(query) : path;
    const QString queryString = query >= 0 ? path.mid(query + 1) : QString();
    QUrl url = serverurl::resolvePath(m_base, barePath);
    if (!queryString.isEmpty()) {
        QUrlQuery existing(url.query());
        for (const QString &pair : queryString.split(QLatin1Char('&'),
                                                     Qt::SkipEmptyParts)) {
            const int eq = pair.indexOf(QLatin1Char('='));
            if (eq >= 0) {
                existing.addQueryItem(QUrl::fromPercentEncoding(pair.left(eq).toLatin1()),
                                      QUrl::fromPercentEncoding(pair.mid(eq + 1).toLatin1()));
            } else {
                existing.addQueryItem(QUrl::fromPercentEncoding(pair.toLatin1()), QString());
            }
        }
        url.setQuery(existing);
    }

    QNetworkRequest request{url};
    request.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    request.setTransferTimeout(timeoutMs);
    if (!m_token.isEmpty()) {
        request.setRawHeader("Authorization", "Bearer " + m_token.toUtf8());
    }

    QByteArray payload;
    if (body.isObject() && !body.isEmpty()) {
        payload = body.toJson(QJsonDocument::Compact);
    }

    // Family bookkeeping: a newer request in the same family supersedes
    // the older one — abort its reply so a late list response cannot
    // resurrect deleted records or overwrite newer state (audit §3.4).
    // Creation calls pass a unique family (m_uniqueSeq) so concurrent
    // creates all report instead of cancelling each other.
    QString effectiveFamily = family;
    if (family.startsWith(QLatin1String("unique:"))) {
        effectiveFamily += QString::number(++m_uniqueSeq);
    }
    // Bump the generation BEFORE cancelling the superseded reply:
    // abort() can deliver finished() synchronously, and the old
    // reply's handler must already see a newer generation so it drops
    // itself instead of reporting its own cancellation as an apiError.
    const quint64 familyGen = ++m_familyGen[effectiveFamily];
    if (QNetworkReply *old = m_familyReply.take(effectiveFamily)) {
        old->abort();
    }

    QNetworkReply *reply = nullptr;
    if (method == QLatin1String("GET")) {
        reply = m_nam.get(request);
    } else {
        reply = m_nam.sendCustomRequest(request, method.toUtf8(), payload);
    }

    PendingMeta meta;
    meta.endpointGen = m_generation;
    meta.family = effectiveFamily;
    meta.familyGen = familyGen;
    meta.context = QStringLiteral("%1 %2").arg(method, barePath);
    m_pending.insert(reply, meta);
    m_familyReply.insert(effectiveFamily, reply);
    return reply;
}

bool ApiClient::isCurrent(QNetworkReply *reply)
{
    auto it = m_pending.find(reply);
    if (it == m_pending.end()) {
        return false;
    }
    const PendingMeta meta = it.value();
    m_pending.erase(it);
    if (meta.endpointGen != m_generation) {
        return false; // endpoint switched under this request
    }
    if (m_familyGen.value(meta.family) != meta.familyGen) {
        return false; // a newer request in the same family superseded it
    }
    if (m_familyReply.value(meta.family) == reply) {
        m_familyReply.remove(meta.family);
    }
    return true;
}

void ApiClient::handle(QNetworkReply *reply, ReplyHandler handler,
                       bool expectJson)
{
    connect(reply, &QNetworkReply::finished, this,
            [this, reply, handler = std::move(handler), expectJson]() {
                const PendingMeta metaIt = m_pending.value(reply);
                const QString context = metaIt.context;
                const bool current = isCurrent(reply);
                // Read everything BEFORE deleteLater; transport error
                // and body are checked before any success handler runs
                // (audit §1.3: the old code only checked status == 0 and
                // ignored reply->error() and the JSON parse error).
                const int status =
                    reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
                const QNetworkReply::NetworkError netError = reply->error();
                const QString errorString = reply->errorString();
                const QByteArray raw = reply->readAll();
                reply->deleteLater();

                if (!current) {
                    return; // superseded or stale endpoint: drop silently
                }
                if (netError != QNetworkReply::NoError) {
                    emit apiError(QStringLiteral("%1: %2").arg(context, errorString));
                    return;
                }
                QJsonDocument doc;
                if (expectJson) {
                    QJsonParseError parseError;
                    doc = QJsonDocument::fromJson(raw, &parseError);
                    if (parseError.error != QJsonParseError::NoError) {
                        emit apiError(QStringLiteral("%1: malformed JSON response (%2)")
                                          .arg(context, parseError.errorString()));
                        return;
                    }
                }
                handler(context, status, doc, raw);
            });
}

/* Pulls the server's {"error": "..."} shape, falling back to the status.
 * The request's context prefixes it so concurrent background requests
 * stay distinguishable (audit §6.9). */
static QString describeFailure(const QString &context, int status,
                               const QJsonDocument &doc)
{
    QString detail;
    if (doc.isObject()) {
        const QJsonValue error = doc.object().value(QStringLiteral("error"));
        if (error.isString()) {
            detail = QStringLiteral(": %1").arg(error.toString());
        }
    }
    if (status == 0) {
        return QStringLiteral("%1: no HTTP response").arg(context);
    }
    return QStringLiteral("%1: HTTP %2%3").arg(context).arg(status).arg(detail);
}

bool ApiClient::checkArray(int status, const QJsonDocument &doc,
                          const QString &key, const QString &context,
                          QJsonArray *out)
{
    if (status / 100 != 2) {
        emit apiError(describeFailure(context, status, doc));
        return false;
    }
    if (!doc.isObject()) {
        emit apiError(QStringLiteral("%1: malformed response (not a JSON object)")
                          .arg(context));
        return false;
    }
    const QJsonValue value = doc.object().value(key);
    if (!value.isArray()) {
        // A valid-but-empty {} used to read as a successful empty list
        // and erase good UI state (audit §1.3).
        emit apiError(QStringLiteral("%1: malformed response (missing \"%2\" array)")
                          .arg(context, key));
        return false;
    }
    *out = value.toArray();
    return true;
}

bool ApiClient::checkObject(int status, const QJsonDocument &doc,
                           const QString &key, const QString &context,
                           QJsonObject *out)
{
    if (status / 100 != 2) {
        emit apiError(describeFailure(context, status, doc));
        return false;
    }
    if (!doc.isObject()) {
        emit apiError(QStringLiteral("%1: malformed response (not a JSON object)")
                          .arg(context));
        return false;
    }
    const QJsonValue value = doc.object().value(key);
    if (!value.isObject()) {
        emit apiError(QStringLiteral("%1: malformed response (missing \"%2\" object)")
                          .arg(context, key));
        return false;
    }
    *out = value.toObject();
    return true;
}

bool ApiClient::checkOk(int status, const QJsonDocument &doc,
                        const QString &context)
{
    // The DELETE contract is {"ok": true} — any 2xx used to pass
    // (audit §1.3).
    if (status / 100 != 2) {
        emit apiError(describeFailure(context, status, doc));
        return false;
    }
    if (!doc.isObject() ||
        !doc.object().value(QStringLiteral("ok")).toBool(false)) {
        emit apiError(QStringLiteral("%1: malformed response (missing \"ok\": true)")
                          .arg(context));
        return false;
    }
    return true;
}

void ApiClient::listAgents()
{
    QNetworkReply *reply = send(QStringLiteral("agents"),
                                QStringLiteral("GET"),
                                QStringLiteral("/api/v1/agents"));
    handle(reply, [this](const QString &context, int status,
                         const QJsonDocument &doc, const QByteArray &) {
        QJsonArray agents;
        if (checkArray(status, doc, QStringLiteral("agents"), context, &agents)) {
            emit agentsReceived(agents);
        }
    });
}

void ApiClient::getAgent(const QString &agentId)
{
    QNetworkReply *reply = send(QStringLiteral("agent:%1").arg(agentId),
                                QStringLiteral("GET"),
                                QStringLiteral("/api/v1/agents/%1").arg(agentId));
    handle(reply, [this](const QString &context, int status,
                         const QJsonDocument &doc, const QByteArray &) {
        QJsonObject agent;
        if (!checkObject(status, doc, QStringLiteral("agent"), context, &agent)) {
            return;
        }
        QJsonArray recentTasks;
        const QJsonValue tasks = doc.object().value(QStringLiteral("recent_tasks"));
        if (tasks.isArray()) {
            recentTasks = tasks.toArray();
        }
        emit agentReceived(agent, recentTasks);
    });
}

void ApiClient::fetchAgentSession(const QString &agentId)
{
    QNetworkReply *reply = send(QStringLiteral("session:%1").arg(agentId),
                                QStringLiteral("GET"),
                                QStringLiteral("/api/v1/agents/%1/session").arg(agentId));
    handle(reply, [this, agentId](const QString &context, int status,
                                  const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit sessionReceived(agentId, doc.object());
        } else {
            // The caller retries the rehydration on the next selection
            // (audit §3.1: a transient failure used to lock it out).
            emit sessionFailed(agentId);
        }
    });
}

void ApiClient::patchAgent(const QString &agentId, const QJsonObject &fields)
{
    QJsonDocument doc{fields};
    QNetworkReply *reply =
        send(QStringLiteral("agent:%1").arg(agentId),
             QStringLiteral("PATCH"),
             QStringLiteral("/api/v1/agents/%1").arg(agentId), doc);
    handle(reply, [this](const QString &context, int status,
                         const QJsonDocument &doc, const QByteArray &) {
        QJsonObject agent;
        if (checkObject(status, doc, QStringLiteral("agent"), context, &agent)) {
            emit agentUpdated(agent);
        }
    });
}

void ApiClient::deleteAgent(const QString &agentId)
{
    QNetworkReply *reply =
        send(QStringLiteral("agent:%1").arg(agentId),
             QStringLiteral("DELETE"),
             QStringLiteral("/api/v1/agents/%1").arg(agentId));
    handle(reply, [this, agentId](const QString &context, int status,
                                  const QJsonDocument &doc, const QByteArray &) {
        if (checkOk(status, doc, context)) {
            emit agentDeleted(agentId);
        }
    });
}

void ApiClient::listAgentTasks(const QString &agentId, int limit,
                              const QString &status)
{
    QString path = QStringLiteral("/api/v1/agents/%1/tasks?limit=%2")
                       .arg(agentId)
                       .arg(limit);
    if (!status.isEmpty()) {
        path += QLatin1String("&status=") + QUrl::toPercentEncoding(status);
    }
    QNetworkReply *reply = send(QStringLiteral("tasks:%1").arg(agentId),
                                QStringLiteral("GET"), path);
    handle(reply, [this, agentId](const QString &context, int status,
                                  const QJsonDocument &doc, const QByteArray &) {
        QJsonArray tasks;
        if (checkArray(status, doc, QStringLiteral("tasks"), context, &tasks)) {
            emit agentTasksReceived(agentId, tasks);
        }
    });
}

void ApiClient::listScreenshots(const QString &agentId, int limit)
{
    QString path = QStringLiteral("/api/v1/screenshots?agent_id=%1&limit=%2")
                       .arg(QUrl::toPercentEncoding(agentId))
                       .arg(limit);
    QNetworkReply *reply = send(QStringLiteral("shots:%1").arg(agentId),
                                QStringLiteral("GET"), path);
    handle(reply, [this, agentId](const QString &context, int status,
                                  const QJsonDocument &doc, const QByteArray &) {
        QJsonArray shots;
        if (checkArray(status, doc, QStringLiteral("screenshots"), context, &shots)) {
            emit screenshotsReceived(agentId, shots);
        }
    });
}

void ApiClient::listDownloads(const QString &agentId, int limit)
{
    QString path = QStringLiteral("/api/v1/downloads?agent_id=%1&limit=%2")
                       .arg(QUrl::toPercentEncoding(agentId))
                       .arg(limit);
    QNetworkReply *reply = send(QStringLiteral("downloads:%1").arg(agentId),
                                QStringLiteral("GET"), path);
    handle(reply, [this, agentId](const QString &context, int status,
                                  const QJsonDocument &doc, const QByteArray &) {
        QJsonArray downloads;
        if (checkArray(status, doc, QStringLiteral("downloads"), context,
                       &downloads)) {
            emit downloadsReceived(agentId, downloads);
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
    // Unique family: concurrent task creations must all report.
    QNetworkReply *reply =
        send(QStringLiteral("unique:create-task"),
             QStringLiteral("POST"),
             QStringLiteral("/api/v1/agents/%1/tasks").arg(agentId), doc);
    handle(reply, [this, agentId, type, args](const QString &context, int status,
                                              const QJsonDocument &doc,
                                              const QByteArray &) {
        QJsonObject task;
        if (checkObject(status, doc, QStringLiteral("task"), context, &task)) {
            emit taskCreated(task);
        } else {
            emit taskCreateFailed(agentId, type, args);
        }
    });
}

void ApiClient::getTask(qint64 taskId)
{
    QNetworkReply *reply = send(QStringLiteral("task:%1").arg(taskId),
                                QStringLiteral("GET"),
                                QStringLiteral("/api/v1/tasks/%1").arg(taskId));
    handle(reply, [this](const QString &context, int status,
                         const QJsonDocument &doc, const QByteArray &) {
        QJsonObject task;
        if (!checkObject(status, doc, QStringLiteral("task"), context, &task)) {
            return;
        }
        emit taskDetailReceived(task, doc.object().value(QStringLiteral("result")));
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
        send(QStringLiteral("unique:create-loop"),
             QStringLiteral("POST"),
             QStringLiteral("/api/v1/agents/%1/loops").arg(agentId), doc);
    handle(reply, [this](const QString &context, int status,
                         const QJsonDocument &doc, const QByteArray &) {
        QJsonObject loop;
        if (checkObject(status, doc, QStringLiteral("loop"), context, &loop)) {
            emit loopCreated(loop);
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
    QNetworkReply *reply = send(QStringLiteral("loops"),
                                QStringLiteral("GET"), path);
    handle(reply, [this, agentId](const QString &context, int status,
                                  const QJsonDocument &doc, const QByteArray &) {
        QJsonArray loops;
        if (checkArray(status, doc, QStringLiteral("loops"), context, &loops)) {
            // The originating agent rides along so the "(no loops)"
            // confirmation lands in the right console (audit §7.4).
            emit loopsReceived(agentId, loops);
        }
    });
}

void ApiClient::deleteLoop(qint64 loopId, const QString &agentId)
{
    QNetworkReply *reply =
        send(QStringLiteral("loop:%1").arg(loopId),
             QStringLiteral("DELETE"),
             QStringLiteral("/api/v1/loops/%1").arg(loopId));
    handle(reply, [this, loopId, agentId](const QString &context, int status,
                                          const QJsonDocument &doc,
                                          const QByteArray &) {
        if (checkOk(status, doc, context)) {
            emit loopDeleted(loopId, agentId);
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
    QNetworkReply *reply = send(QStringLiteral("events"),
                                QStringLiteral("GET"), path);
    handle(reply, [this](const QString &context, int status,
                         const QJsonDocument &doc, const QByteArray &) {
        QJsonArray events;
        if (checkArray(status, doc, QStringLiteral("events"), context, &events)) {
            emit eventsReceived(events);
        }
    });
}

void ApiClient::listListeners()
{
    QNetworkReply *reply = send(QStringLiteral("listeners"),
                                QStringLiteral("GET"),
                                QStringLiteral("/api/v1/listeners"));
    handle(reply, [this](const QString &context, int status,
                         const QJsonDocument &doc, const QByteArray &) {
        QJsonArray listeners;
        if (checkArray(status, doc, QStringLiteral("listeners"), context,
                       &listeners)) {
            emit listenersReceived(listeners);
        }
    });
}

void ApiClient::createListener(const QJsonObject &fields)
{
    QJsonDocument doc{fields};
    QNetworkReply *reply = send(QStringLiteral("unique:create-listener"),
                                QStringLiteral("POST"),
                                QStringLiteral("/api/v1/listeners"), doc);
    handle(reply, [this](const QString &context, int status,
                         const QJsonDocument &doc, const QByteArray &) {
        QJsonObject listener;
        if (checkObject(status, doc, QStringLiteral("listener"), context, &listener)) {
            emit listenerCreated(listener);
        }
    });
}

void ApiClient::patchListener(const QString &listenerId,
                              const QJsonObject &fields)
{
    QJsonDocument doc{fields};
    QNetworkReply *reply =
        send(QStringLiteral("listener:%1").arg(listenerId),
             QStringLiteral("PATCH"),
             QStringLiteral("/api/v1/listeners/%1").arg(listenerId), doc);
    handle(reply, [this](const QString &context, int status,
                         const QJsonDocument &doc, const QByteArray &) {
        QJsonObject listener;
        if (checkObject(status, doc, QStringLiteral("listener"), context, &listener)) {
            emit listenerUpdated(listener);
        }
    });
}

void ApiClient::deleteListener(const QString &listenerId)
{
    QNetworkReply *reply =
        send(QStringLiteral("listener:%1").arg(listenerId),
             QStringLiteral("DELETE"),
             QStringLiteral("/api/v1/listeners/%1").arg(listenerId));
    handle(reply, [this, listenerId](const QString &context, int status,
                                     const QJsonDocument &doc,
                                     const QByteArray &) {
        if (checkOk(status, doc, context)) {
            emit listenerDeleted(listenerId);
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
    QNetworkReply *reply = send(QStringLiteral("payloads"),
                                QStringLiteral("GET"), path);
    handle(reply, [this](const QString &context, int status,
                         const QJsonDocument &doc, const QByteArray &) {
        QJsonArray payloads;
        if (checkArray(status, doc, QStringLiteral("payloads"), context, &payloads)) {
            emit payloadsReceived(payloads);
        }
    });
}

void ApiClient::generatePayload(const QString &listenerId,
                                const QJsonObject &options)
{
    QJsonDocument doc{options};
    QNetworkReply *reply =
        send(QStringLiteral("unique:generate-payload"),
             QStringLiteral("POST"),
             QStringLiteral("/api/v1/listeners/%1/payloads").arg(listenerId), doc);
    handle(reply, [this](const QString &context, int status,
                         const QJsonDocument &doc, const QByteArray &) {
        QJsonObject payload;
        if (checkObject(status, doc, QStringLiteral("payload"), context, &payload)) {
            emit payloadGenerated(payload);
        }
    });
}

void ApiClient::getPayload(qint64 payloadId)
{
    QNetworkReply *reply =
        send(QStringLiteral("payload:%1").arg(payloadId),
             QStringLiteral("GET"),
             QStringLiteral("/api/v1/payloads/%1").arg(payloadId));
    handle(reply, [this](const QString &context, int status,
                         const QJsonDocument &doc, const QByteArray &) {
        QJsonObject payload;
        if (checkObject(status, doc, QStringLiteral("payload"), context, &payload)) {
            emit payloadReceived(payload);
        }
    });
}

void ApiClient::deletePayload(qint64 payloadId)
{
    QNetworkReply *reply =
        send(QStringLiteral("payload:%1").arg(payloadId),
             QStringLiteral("DELETE"),
             QStringLiteral("/api/v1/payloads/%1").arg(payloadId));
    handle(reply, [this, payloadId](const QString &context, int status,
                                    const QJsonDocument &doc, const QByteArray &) {
        if (checkOk(status, doc, context)) {
            emit payloadDeleted(payloadId);
        }
    });
}

// The raw-artifact download shared by downloadPayload()/downloadFile():
// the body streams to a QSaveFile in chunks (no whole-file RAM buffer —
// audit §5.2), optionally verified against the metadata's size and
// SHA-256 before the atomic commit (audit §5.3). A mismatch or a short
// read reports the failure and leaves any existing file intact (the
// QSaveFile only renames on commit).
void ApiClient::streamDownload(const QString &family, const QString &path,
                               const QString &savePath, qint64 expectedSize,
                               const QString &expectedSha256,
                               std::function<void(const QString &, bool)> done)
{
    struct StreamState {
        QSaveFile file{savePath};
        QString savePath;
        QCryptographicHash hash{QCryptographicHash::Sha256};
        qint64 received = 0;
        qint64 expectedSize = 0;
        QString expectedSha256;
        bool failed = false;
        QString error;
    };
    auto *state = new StreamState;
    state->expectedSize = expectedSize;
    state->expectedSha256 = expectedSha256;

    QNetworkReply *reply = send(family, QStringLiteral("GET"), path, {},
                                kDownloadTimeoutMs);

    connect(reply, &QNetworkReply::readyRead, this, [this, reply, state]() {
        const QByteArray chunk = reply->readAll();
        if (chunk.isEmpty()) {
            return;
        }
        state->received += chunk.size();
        state->hash.addData(chunk);
        if (state->file.write(chunk) != chunk.size()) {
            state->failed = true;
            state->error = QStringLiteral("could not write %1: %2")
                               .arg(state->savePath, state->file.errorString());
            reply->abort();
        }
        if (state->expectedSize > 0 && state->received > state->expectedSize) {
            state->failed = true;
            state->error = QStringLiteral("%1 exceeds the recorded size (%2 > %3 bytes)")
                               .arg(state->savePath)
                               .arg(state->received)
                               .arg(state->expectedSize);
            reply->abort();
        }
    });

    connect(reply, &QNetworkReply::finished, this,
            [this, reply, state, done = std::move(done)]() {
                const bool current = isCurrent(reply);
                const int status =
                    reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
                const QNetworkReply::NetworkError netError = reply->error();
                const QString errorString = reply->errorString();
                reply->deleteLater();

                if (!current) {
                    state->file.cancelWriting();
                    delete state;
                    return;
                }
                if (state->failed) {
                    state->file.cancelWriting();
                    emit apiError(state->error);
                    done(state->savePath, false);
                    delete state;
                    return;
                }
                if (netError != QNetworkReply::NoError) {
                    state->file.cancelWriting();
                    emit apiError(QStringLiteral("GET %1: %2")
                                      .arg(state->savePath, errorString));
                    done(state->savePath, false);
                    delete state;
                    return;
                }
                if (status / 100 != 2) {
                    state->file.cancelWriting();
                    // The body of a failed download is an error JSON, not
                    // the artifact: never save it (audit §1.3).
                    emit apiError(QStringLiteral("GET %1: HTTP %2")
                                      .arg(state->savePath)
                                      .arg(status));
                    done(state->savePath, false);
                    delete state;
                    return;
                }
                if (state->received == 0) {
                    state->file.cancelWriting();
                    emit apiError(QStringLiteral("%1: empty response body").arg(state->savePath));
                    done(state->savePath, false);
                    delete state;
                    return;
                }
                if (state->expectedSize > 0 && state->received != state->expectedSize) {
                    state->file.cancelWriting();
                    emit apiError(QStringLiteral("%1: truncated transfer (%2 of %3 bytes)")
                                      .arg(state->savePath)
                                      .arg(state->received)
                                      .arg(state->expectedSize));
                    done(state->savePath, false);
                    delete state;
                    return;
                }
                if (!state->expectedSha256.isEmpty()) {
                    const QString actual =
                        QString::fromLatin1(state->hash.result().toHex());
                    if (actual.compare(state->expectedSha256, Qt::CaseInsensitive) != 0) {
                        state->file.cancelWriting();
                        emit apiError(QStringLiteral("%1: sha256 mismatch (got %2, expected %3)")
                                          .arg(state->savePath, actual,
                                               state->expectedSha256));
                        done(state->savePath, false);
                        delete state;
                        return;
                    }
                }
                if (!state->file.commit()) {
                    state->file.cancelWriting();
                    emit apiError(QStringLiteral("could not write %1: %2")
                                      .arg(state->savePath, state->file.errorString()));
                    done(state->savePath, false);
                    delete state;
                    return;
                }
                done(state->savePath, true);
                delete state;
            });
}

void ApiClient::downloadPayload(qint64 payloadId, const QString &savePath,
                                qint64 expectedSize)
{
    streamDownload(QStringLiteral("payload-dl:%1").arg(payloadId),
                   QStringLiteral("/api/v1/payloads/%1/download").arg(payloadId),
                   savePath, expectedSize, QString(),
                   [this](const QString &path, bool ok) {
                       if (ok) {
                           emit payloadDownloaded(path);
                       }
                   });
}

void ApiClient::downloadFile(qint64 downloadId, const QString &savePath,
                             qint64 expectedSize, const QString &expectedSha256)
{
    streamDownload(QStringLiteral("download-dl:%1").arg(downloadId),
                   QStringLiteral("/api/v1/downloads/%1/download").arg(downloadId),
                   savePath, expectedSize, expectedSha256,
                   [this](const QString &path, bool ok) {
                       if (ok) {
                           emit fileSaved(path);
                       }
                   });
}

// In-memory counterpart of downloadFile() for the Downloads tab's preview
// and TXT content search. Downloaded files are small enough (the implant
// caps `download` at 4 MiB; the server's result ceiling leaves PNG/BOF
// headroom), so the whole reply is buffered here; size and SHA-256 are
// checked against the list metadata before the bytes are published.
void ApiClient::fetchDownloadBytes(qint64 downloadId, qint64 expectedSize,
                                   const QString &expectedSha256,
                                   bool contentSearch)
{
    const QString family = contentSearch
        ? QStringLiteral("download-search:%1").arg(downloadId)
        : QStringLiteral("download-preview:%1").arg(downloadId);
    QNetworkReply *reply = send(family, QStringLiteral("GET"),
                                QStringLiteral("/api/v1/downloads/%1/download")
                                    .arg(downloadId),
                                {}, kDownloadTimeoutMs);
    connect(reply, &QNetworkReply::finished, this,
            [this, reply, downloadId, expectedSize, expectedSha256]() {
                const PendingMeta meta = m_pending.value(reply);
                const QString context = meta.context;
                const bool current = isCurrent(reply);
                const int status =
                    reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
                const QNetworkReply::NetworkError netError = reply->error();
                const QString errorString = reply->errorString();
                const QByteArray raw = reply->readAll();
                reply->deleteLater();

                if (!current) {
                    return; // superseded by a newer fetch or endpoint switch
                }
                if (netError == QNetworkReply::OperationCanceledError) {
                    return; // intentional cancellation: not an operator error
                }
                auto fail = [this, downloadId](const QString &message) {
                    emit apiError(message);
                    emit downloadBytesFailed(downloadId, message);
                };
                if (netError != QNetworkReply::NoError) {
                    fail(QStringLiteral("%1: %2").arg(context, errorString));
                    return;
                }
                if (status / 100 != 2) {
                    fail(describeFailure(context, status, QJsonDocument{}));
                    return;
                }
                if (expectedSize > 0 && raw.size() != expectedSize) {
                    fail(QStringLiteral("%1: truncated transfer (%2 of %3 bytes)")
                             .arg(context)
                             .arg(raw.size())
                             .arg(expectedSize));
                    return;
                }
                if (!expectedSha256.isEmpty()) {
                    const QString actual = QString::fromLatin1(
                        QCryptographicHash::hash(raw, QCryptographicHash::Sha256).toHex());
                    if (actual.compare(expectedSha256, Qt::CaseInsensitive) != 0) {
                        fail(QStringLiteral("%1: sha256 mismatch (got %2, expected %3)")
                                 .arg(context, actual, expectedSha256));
                        return;
                    }
                }
                emit downloadBytesReceived(downloadId, raw);
            });
}

void ApiClient::cancelDownloadFetches(const QString &familyPrefix)
{
    // Copy first: abort() can deliver finished() synchronously, and that
    // handler removes the reply from m_familyReply while we iterate it.
    const QStringList families = m_familyReply.keys();
    for (const QString &family : families) {
        if (family.startsWith(familyPrefix)) {
            if (QNetworkReply *reply = m_familyReply.take(family)) {
                reply->abort();
            }
        }
    }
}

void ApiClient::listLoaders()
{
    QNetworkReply *reply = send(QStringLiteral("loaders"),
                                QStringLiteral("GET"),
                                QStringLiteral("/api/v1/loaders"));
    handle(reply, [this](const QString &context, int status,
                         const QJsonDocument &doc, const QByteArray &) {
        QJsonArray loaders;
        if (checkArray(status, doc, QStringLiteral("loaders"), context, &loaders)) {
            emit loadersReceived(loaders);
        }
    });
}

void ApiClient::getLoader(qint64 loaderId)
{
    // The list is metadata-only; the editor needs the template body.
    QNetworkReply *reply = send(QStringLiteral("loader:%1").arg(loaderId),
                                QStringLiteral("GET"),
                                QStringLiteral("/api/v1/loaders/%1").arg(loaderId));
    handle(reply, [this](const QString &context, int status,
                         const QJsonDocument &doc, const QByteArray &) {
        QJsonObject loader;
        if (checkObject(status, doc, QStringLiteral("loader"), context, &loader)) {
            emit loaderReceived(loader);
        }
    });
}

void ApiClient::createLoader(const QJsonObject &fields)
{
    QJsonDocument doc{fields};
    QNetworkReply *reply = send(QStringLiteral("unique:create-loader"),
                                QStringLiteral("POST"),
                                QStringLiteral("/api/v1/loaders"), doc);
    handle(reply, [this](const QString &context, int status,
                         const QJsonDocument &doc, const QByteArray &) {
        QJsonObject loader;
        if (checkObject(status, doc, QStringLiteral("loader"), context, &loader)) {
            emit loaderSaved(loader.value(QStringLiteral("id")).toVariant().toLongLong());
        }
    });
}

void ApiClient::updateLoader(qint64 loaderId, const QJsonObject &fields)
{
    QJsonDocument doc{fields};
    QNetworkReply *reply = send(QStringLiteral("loader:%1").arg(loaderId),
                                QStringLiteral("PUT"),
                                QStringLiteral("/api/v1/loaders/%1").arg(loaderId), doc);
    handle(reply, [this, loaderId](const QString &context, int status,
                                   const QJsonDocument &doc, const QByteArray &) {
        QJsonObject loader;
        if (checkObject(status, doc, QStringLiteral("loader"), context, &loader)) {
            emit loaderSaved(loaderId);
        }
    });
}

void ApiClient::deleteLoader(qint64 loaderId)
{
    QNetworkReply *reply = send(QStringLiteral("loader:%1").arg(loaderId),
                                QStringLiteral("DELETE"),
                                QStringLiteral("/api/v1/loaders/%1").arg(loaderId));
    handle(reply, [this, loaderId](const QString &context, int status,
                                   const QJsonDocument &doc, const QByteArray &) {
        if (checkOk(status, doc, context)) {
            emit loaderDeleted(loaderId);
        }
    });
}

void ApiClient::loaderVariables()
{
    QNetworkReply *reply = send(QStringLiteral("loader-variables"),
                                QStringLiteral("GET"),
                                QStringLiteral("/api/v1/loaders/variables"));
    handle(reply, [this](const QString &context, int status,
                         const QJsonDocument &doc, const QByteArray &) {
        QJsonArray variables;
        if (checkArray(status, doc, QStringLiteral("variables"), context, &variables)) {
            emit loaderVariablesReceived(variables);
        }
    });
}

void ApiClient::downloadPayloadWithLoader(qint64 payloadId, qint64 loaderId,
                                          const QString &savePath)
{
    // The rendered size is not recorded anywhere, so expectedSize stays 0
    // (no audit §5.3 size check); the server renders on demand.
    streamDownload(QStringLiteral("payload-loader-dl:%1:%2").arg(payloadId).arg(loaderId),
                   QStringLiteral("/api/v1/payloads/%1/download?loader_id=%2")
                       .arg(payloadId)
                       .arg(loaderId),
                   savePath, 0, QString(),
                   [this](const QString &path, bool ok) {
                       if (ok) {
                           emit payloadDownloaded(path);
                       }
                   });
}

void ApiClient::listBofs()
{
    QNetworkReply *reply = send(QStringLiteral("bofs"),
                                QStringLiteral("GET"),
                                QStringLiteral("/api/v1/bofs"));
    handle(reply, [this](const QString &context, int status,
                         const QJsonDocument &doc, const QByteArray &) {
        QJsonArray bofs;
        if (checkArray(status, doc, QStringLiteral("bofs"), context, &bofs)) {
            emit bofsReceived(bofs);
        }
    });
}

void ApiClient::uploadBof(const QString &name, const QByteArray &raw)
{
    // Enforce the server's 1 MiB cap client-side BEFORE the caller's
    // read+base64 copy (audit §5.2).
    if (raw.size() > kBoFMaxBytes) {
        emit apiError(QStringLiteral("POST /api/v1/bofs: %1 is %2 bytes "
                                     "(BOF cap is 1048576)")
                          .arg(name)
                          .arg(raw.size()));
        return;
    }
    QJsonObject body;
    body.insert(QStringLiteral("name"), name);
    body.insert(QStringLiteral("data_b64"), QString::fromLatin1(raw.toBase64()));
    QJsonDocument doc{body};
    QNetworkReply *reply = send(QStringLiteral("unique:create-bof"),
                                QStringLiteral("POST"),
                                QStringLiteral("/api/v1/bofs"), doc);
    handle(reply, [this](const QString &context, int status,
                         const QJsonDocument &doc, const QByteArray &) {
        QJsonObject bof;
        if (checkObject(status, doc, QStringLiteral("bof"), context, &bof)) {
            emit bofUploaded(bof);
        }
    });
}

void ApiClient::getBofInfo(qint64 bofId)
{
    QNetworkReply *reply = send(QStringLiteral("bof:%1").arg(bofId),
                                QStringLiteral("GET"),
                                QStringLiteral("/api/v1/bofs/%1/info").arg(bofId));
    handle(reply, [this, bofId](const QString &context, int status,
                                const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit bofInfoReceived(bofId, doc.object());
        } else {
            emit apiError(describeFailure(context, status, doc));
        }
    });
}

void ApiClient::deleteBof(qint64 bofId)
{
    QNetworkReply *reply =
        send(QStringLiteral("bof:%1").arg(bofId),
             QStringLiteral("DELETE"),
             QStringLiteral("/api/v1/bofs/%1").arg(bofId));
    handle(reply, [this, bofId](const QString &context, int status,
                                const QJsonDocument &doc, const QByteArray &) {
        if (checkOk(status, doc, context)) {
            emit bofDeleted(bofId);
        }
    });
}

void ApiClient::listDotnets()
{
    QNetworkReply *reply = send(QStringLiteral("dotnets"),
                                QStringLiteral("GET"),
                                QStringLiteral("/api/v1/dotnets"));
    handle(reply, [this](const QString &context, int status,
                         const QJsonDocument &doc, const QByteArray &) {
        QJsonArray dotnets;
        if (checkArray(status, doc, QStringLiteral("dotnets"), context, &dotnets)) {
            emit dotnetsReceived(dotnets);
        }
    });
}

void ApiClient::uploadDotnet(const QString &name, const QByteArray &raw)
{
    QJsonObject body;
    body.insert(QStringLiteral("name"), name);
    body.insert(QStringLiteral("data_b64"), QString::fromLatin1(raw.toBase64()));
    QJsonDocument doc{body};
    QNetworkReply *reply = send(QStringLiteral("unique:create-dotnet"),
                                QStringLiteral("POST"),
                                QStringLiteral("/api/v1/dotnets"), doc);
    handle(reply, [this](const QString &context, int status,
                         const QJsonDocument &doc, const QByteArray &) {
        QJsonObject dotnet;
        if (checkObject(status, doc, QStringLiteral("dotnet"), context, &dotnet)) {
            emit dotnetUploaded(dotnet);
        }
    });
}

void ApiClient::getDotnetInfo(qint64 dotnetId)
{
    QNetworkReply *reply = send(QStringLiteral("dotnet:%1").arg(dotnetId),
                                QStringLiteral("GET"),
                                QStringLiteral("/api/v1/dotnets/%1/info").arg(dotnetId));
    handle(reply, [this, dotnetId](const QString &context, int status,
                                   const QJsonDocument &doc, const QByteArray &) {
        if (status / 100 == 2 && doc.isObject()) {
            emit dotnetInfoReceived(dotnetId, doc.object());
        } else {
            emit apiError(describeFailure(context, status, doc));
        }
    });
}

void ApiClient::deleteDotnet(qint64 dotnetId)
{
    QNetworkReply *reply =
        send(QStringLiteral("dotnet:%1").arg(dotnetId),
             QStringLiteral("DELETE"),
             QStringLiteral("/api/v1/dotnets/%1").arg(dotnetId));
    handle(reply, [this, dotnetId](const QString &context, int status,
                                   const QJsonDocument &doc, const QByteArray &) {
        if (checkOk(status, doc, context)) {
            emit dotnetDeleted(dotnetId);
        }
    });
}

void ApiClient::listBindAddresses()
{
    QNetworkReply *reply = send(QStringLiteral("bind-addresses"),
                                QStringLiteral("GET"),
                                QStringLiteral("/api/v1/bind-addresses"));
    handle(reply, [this](const QString &context, int status,
                         const QJsonDocument &doc, const QByteArray &) {
        QJsonArray addresses;
        if (checkArray(status, doc, QStringLiteral("addresses"), context,
                       &addresses)) {
            emit bindAddressesReceived(addresses);
        }
    });
}

void ApiClient::fetchHosting()
{
    QNetworkReply *reply = send(QStringLiteral("hosting"),
                                QStringLiteral("GET"),
                                QStringLiteral("/api/v1/settings/hosting"));
    handle(reply, [this](const QString &context, int status,
                         const QJsonDocument &doc, const QByteArray &) {
        QJsonObject hosting;
        if (checkObject(status, doc, QStringLiteral("hosting"), context, &hosting)) {
            emit hostingReceived(hosting);
        }
    });
}

void ApiClient::updateHosting(const QJsonObject &fields)
{
    QJsonDocument doc{fields};
    QNetworkReply *reply =
        send(QStringLiteral("hosting"),
             QStringLiteral("PATCH"),
             QStringLiteral("/api/v1/settings/hosting"), doc);
    handle(reply, [this](const QString &context, int status,
                         const QJsonDocument &doc, const QByteArray &) {
        QJsonObject hosting;
        if (checkObject(status, doc, QStringLiteral("hosting"), context, &hosting)) {
            emit hostingReceived(hosting);
        }
    });
}
