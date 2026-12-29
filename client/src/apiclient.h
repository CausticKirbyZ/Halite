#pragma once

#include <QByteArray>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QHash>
#include <QNetworkAccessManager>
#include <QObject>
#include <QString>
#include <QUrl>

#include <functional>

class QNetworkReply;
class QSaveFile;

/*
 * Thin async REST wrapper around the server's /api/v1 client API.
 * Results arrive via signals. Bearer token auth on every request.
 *
 * Request lifecycle (audit §1.3/§3.4):
 *  - setEndpoint() stores the FULL normalized origin (scheme included —
 *    https stays https for every later call) and bumps an endpoint
 *    generation: replies still in flight from the previous endpoint are
 *    dropped when they land, so a stale server's state can never
 *    overwrite the new one's;
 *  - every request belongs to a resource family (agents, listeners,
 *    tasks:<id>, ...). A newer request in the same family supersedes
 *    the older one (its reply is aborted and its response dropped), so
 *    late list responses cannot resurrect deleted records or overwrite
 *    newer state; creation calls get a unique family each so concurrent
 *    creates all report;
 *  - every request carries a transfer timeout and its reply's transport
 *    error and JSON parse error are checked BEFORE any success handler
 *    runs; responses are validated against the documented envelope
 *    ({"agents": [...]} etc. — a valid-but-empty {} is a malformed
 *    response, not an empty list; DELETEs must carry {"ok": true}).
 */
class ApiClient : public QObject
{
    Q_OBJECT
public:
    explicit ApiClient(QObject *parent = nullptr);

    // *base* is the normalized server origin from serverurl::parseServerUrl
    // (scheme + host + port + optional path prefix). Any in-flight
    // responses from a previous endpoint are invalidated.
    void setEndpoint(const QUrl &base, const QString &token);
    bool isConfigured() const { return m_base.isValid(); }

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
    // iterations still run). *agentId* rides the signals so the
    // confirmation lands in the console of the implant the command was
    // issued for, not whoever happens to be selected when the reply
    // arrives (audit §7.4).
    void createLoop(const QString &agentId, const QString &type,
                    const QJsonObject &args, int count, int intervalSec);
    void listLoops(const QString &agentId = QString());
    void deleteLoop(qint64 loopId, const QString &agentId = QString());
    void listEvents(const QString &agentId, int limit = 50);
    // The server-provided bind-address list: the source of truth for the
    // ListenerDialog/HostingDialog bind dropdowns. Strict {"addresses":
    // [...]} envelope — a missing/malformed array rides apiError (the
    // dialogs keep their static fallback until a list lands, so a failed
    // fetch is a transient status, never a modal).
    void listBindAddresses();
    void listListeners();
    void createListener(const QJsonObject &fields);
    void patchListener(const QString &listenerId, const QJsonObject &fields);
    void deleteListener(const QString &listenerId);
    void listPayloads(const QString &agentId = QString());
    void generatePayload(const QString &listenerId, const QJsonObject &options);
    void getPayload(qint64 payloadId);
    void deletePayload(qint64 payloadId);
    void downloadPayload(qint64 payloadId, const QString &savePath,
                         qint64 expectedSize = 0);
    // Writes one recorded download's stored bytes to *savePath*, streamed
    // to disk in chunks (no whole-file buffer) and — when *expectedSize*
    // is positive / *expectedSha256* is non-empty — verified against the
    // Downloads tab's metadata BEFORE the atomic commit (audit §5.3): a
    // truncated or corrupted transfer reports the mismatch and leaves
    // any existing file at the path intact.
    void downloadFile(qint64 downloadId, const QString &savePath,
                      qint64 expectedSize = 0,
                      const QString &expectedSha256 = QString());
    // Fetches one recorded download's bytes into memory for the Downloads
    // tab's preview/content search. *contentSearch* selects a separate
    // request family so a preview and a background content scan for the
    // same download do not cancel each other. The reply carries
    // downloadBytesReceived()/downloadBytesFailed(); failures also ride
    // apiError, while the id lets the viewer update only the right state.
    void fetchDownloadBytes(qint64 downloadId, qint64 expectedSize = 0,
                            const QString &expectedSha256 = QString(),
                            bool contentSearch = false);
    // Aborts every in-flight raw download fetch whose family starts with
    // *familyPrefix* (e.g. "download-search:"). Cancellation is deliberate,
    // so the finished handlers drop those replies without an apiError.
    void cancelDownloadFetches(const QString &familyPrefix);
    // Loader templates (docs/protocol.md "Loaders"): stored Crinja/Jinja
    // text rendered around a bin payload at download/hosting time.
    void listLoaders();
    void getLoader(qint64 loaderId);
    void createLoader(const QJsonObject &fields);
    void updateLoader(qint64 loaderId, const QJsonObject &fields);
    void deleteLoader(qint64 loaderId);
    void loaderVariables();
    // Renders a loader template around the payload's blob and streams the
    // result to savePath (no recorded size to verify against).
    void downloadPayloadWithLoader(qint64 payloadId, qint64 loaderId,
                                   const QString &savePath);
    void listBofs();
    // Uploads a raw COFF object (base64-encoded here); the server caps
    // the decoded size at 1 MiB and rejects duplicate names with 409.
    // The cap is enforced here too, before the file is read+encoded.
    void uploadBof(const QString &name, const QByteArray &raw);
    // Parsed COFF info for the BOFs tab's info dialog (header, sections,
    // symbols, undefined-extern imports and relocations; computed
    // server-side on read).
    void getBofInfo(qint64 bofId);
    void deleteBof(qint64 bofId);
    void listDotnets();
    // Uploads a raw .NET executable (base64-encoded here); no server-side
    // size cap (docs/protocol.md "Dotnet"). Identity is name + .NET
    // version, so a duplicate pair still 409s but different versions of
    // one name are fine.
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
    // The session fetch failed (404/transport): the caller retries on the
    // next selection instead of treating the attempt as done.
    void sessionFailed(const QString &agentId);
    void agentUpdated(const QJsonObject &agent);
    void agentDeleted(const QString &agentId);
    void agentTasksReceived(const QString &agentId, const QJsonArray &tasks);
    void screenshotsReceived(const QString &agentId, const QJsonArray &shots);
    void downloadsReceived(const QString &agentId, const QJsonArray &downloads);
    // One fetchDownloadBytes() result, keyed by the download id. A failure
    // is also reported through apiError, but the id lets the Downloads
    // viewer clear only the preview/search state it belongs to.
    void downloadBytesReceived(qint64 downloadId, const QByteArray &bytes);
    void downloadBytesFailed(qint64 downloadId, const QString &message);
    void taskCreated(const QJsonObject &task);
    // A failed task creation rolls the pending console-dispatch entry
    // back (audit §2.2): the signal carries the failed creation's
    // (agent, type, args) so the right entry is removed.
    void taskCreateFailed(const QString &agentId, const QString &type,
                          const QJsonObject &args);
    void taskDetailReceived(const QJsonObject &task, const QJsonValue &result);
    void loopCreated(const QJsonObject &loop);
    void loopsReceived(const QString &agentId, const QJsonArray &loops);
    void loopDeleted(qint64 loopId, const QString &agentId);
    void eventsReceived(const QJsonArray &events);
    void listenersReceived(const QJsonArray &listeners);
    void listenerCreated(const QJsonObject &listener);
    void listenerUpdated(const QJsonObject &listener);
    void listenerDeleted(const QString &listenerId);
    void payloadsReceived(const QJsonArray &payloads);
    // Listener-first generation: one call queues the build. The binary
    // carries no agent identity — the agent record appears when an
    // implant first checks in with the payload.
    void payloadGenerated(const QJsonObject &payload);
    void payloadReceived(const QJsonObject &payload);
    void payloadDeleted(qint64 payloadId);
    void payloadDownloaded(const QString &savePath);
    // A downloadFile() write landed (the Downloads tab's Save… result).
    void fileSaved(const QString &savePath);
    void loadersReceived(const QJsonArray &loaders);
    void loaderReceived(const QJsonObject &loader);
    void loaderVariablesReceived(const QJsonArray &variables);
    void loaderSaved(qint64 loaderId);
    void loaderDeleted(qint64 loaderId);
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
    // The server's bind-address list (listBindAddresses): strict
    // {"addresses": [...]} — checkArray rejects a missing/malformed
    // array with an apiError instead of reading it as an empty list.
    void bindAddressesReceived(const QJsonArray &addresses);
    // *message* carries the failing request's context ("GET
    // /api/v1/agents: HTTP 404: ...") so concurrent background requests
    // stay distinguishable (audit §6.9).
    void apiError(const QString &message);

private:
    using ReplyHandler = std::function<void(const QString &context, int status,
                                            const QJsonDocument &doc,
                                            const QByteArray &raw)>;

    // Per-request bookkeeping: the endpoint generation and family
    // sequence a reply was issued under, plus its human-readable
    // context for error messages.
    struct PendingMeta {
        quint64 endpointGen = 0;
        QString family;
        quint64 familyGen = 0;
        QString context;
    };

    QNetworkReply *send(const QString &family, const QString &method,
                        const QString &path, const QJsonDocument &body = {},
                        int timeoutMs = 30000);
    // Streaming raw-artifact download (see downloadFile's docs): chunks
    // stream to a QSaveFile, optional size/SHA-256 verification, atomic
    // commit. *done* fires with the save path and the success flag once
    // the reply is settled (the failure text already went out via
    // apiError).
    void streamDownload(const QString &family, const QString &path,
                        const QString &savePath, qint64 expectedSize,
                        const QString &expectedSha256,
                        std::function<void(const QString &, bool)> done);
    // True (and consumes the meta) when the reply is still the current
    // one for its endpoint generation AND family; false when a newer
    // request superseded it or the endpoint changed.
    bool isCurrent(QNetworkReply *reply);
    void handle(QNetworkReply *reply, ReplyHandler handler,
                bool expectJson = true);

    // Strict envelope validation. Each returns false (and emits
    // apiError with the request's context) unless the response is a
    // 2xx JSON object carrying *key* in the documented shape.
    bool checkArray(int status, const QJsonDocument &doc, const QString &key,
                    const QString &context, QJsonArray *out);
    bool checkObject(int status, const QJsonDocument &doc, const QString &key,
                     const QString &context, QJsonObject *out);
    // DELETE contract: {"ok": true} (api.cr's delete_* operations).
    bool checkOk(int status, const QJsonDocument &doc, const QString &context);

    QNetworkAccessManager m_nam;
    QUrl m_base; // normalized origin, e.g. https://host:3000 (path prefix included)
    QString m_token;
    quint64 m_generation = 0;        // bumped by setEndpoint
    quint64 m_uniqueSeq = 0;         // unique families for create calls
    QHash<QString, quint64> m_familyGen;       // family -> latest sequence
    QHash<QString, QNetworkReply *> m_familyReply; // family -> in-flight reply
    QHash<QNetworkReply *, PendingMeta> m_pending; // reply -> its metadata
};
