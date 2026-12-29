#include "serverurl.h"

#include <QRegularExpression>

namespace serverurl {

namespace {

// The server's default port (docs/protocol.md: the client talks to the
// main API port; a bare host means this one).
constexpr int kDefaultPort = 3000;

bool hasSchemePrefix(const QString &text)
{
    // Case-insensitive "scheme://" detection — URL schemes are
    // case-insensitive, the old hand-rolled startsWith checks were not.
    static const QRegularExpression scheme(
        QStringLiteral("^[A-Za-z][A-Za-z0-9+.-]*://"));
    return scheme.match(text).hasMatch();
}

} // namespace

bool parseServerUrl(const QString &text, QUrl *out, QString *error)
{
    auto fail = [error](const QString &message) {
        if (error) {
            *error = message;
        }
        return false;
    };

    QString input = text.trimmed();
    if (input.isEmpty()) {
        return fail(QStringLiteral("URL is empty."));
    }
    // The pre-prefix text: the bare-IPv6 retry below brackets the
    // ORIGINAL (the prepended "http://" must not end up inside the
    // brackets).
    const QString original = input;

    // Scheme optional: a bare "host" / "host:port" / "[v6]:port" is an
    // http origin (the login dialog's documented default).
    if (!hasSchemePrefix(input)) {
        input.prepend(QStringLiteral("http://"));
    }

    QUrl url(input, QUrl::TolerantMode);
    if (!url.isValid() && !hasSchemePrefix(original)) {
        // Schemeless text that does not parse (a bare IPv6 literal is
        // the common case): retry with the whole text bracketed.
        QUrl bracketed(QStringLiteral("http://[%1]").arg(original),
                       QUrl::TolerantMode);
        if (bracketed.isValid()) {
            url = bracketed;
        }
    } else if (!url.isValid()) {
        // Scheme-ful text whose authority does not parse (an
        // unbracketed IPv6 literal): bracket the authority and retry.
        const int schemeEnd = original.indexOf(QStringLiteral("://")) + 3;
        QString rest = original.mid(schemeEnd);
        int end = rest.size();
        for (const QChar stop : {QLatin1Char('/'), QLatin1Char('?'),
                                 QLatin1Char('#')}) {
            const int at = rest.indexOf(stop);
            if (at >= 0) {
                end = qMin(end, at);
            }
        }
        const QString authority = rest.left(end);
        const QString tail = rest.mid(end);
        if (!authority.startsWith(QLatin1Char('[')) &&
            authority.contains(QLatin1Char(':'))) {
            QUrl bracketed(QStringLiteral("%1://[%2]%3")
                               .arg(original.left(schemeEnd - 3), authority,
                                    tail),
                           QUrl::TolerantMode);
            if (bracketed.isValid()) {
                url = bracketed;
            }
        }
    }
    if (!url.isValid()) {
        return fail(QStringLiteral("Invalid URL: %1").arg(text));
    }
    const QString scheme = url.scheme().toLower();
    if (scheme != QLatin1String("http") && scheme != QLatin1String("https")) {
        return fail(QStringLiteral("URL scheme must be http or https (got \"%1\").")
                        .arg(url.scheme()));
    }

    // A bare IPv6 literal can also "parse" with an empty host and the
    // address landing in the path; retry bracketed in that shape too.
    QString host = url.host();
    if (host.isEmpty() && !url.path().isEmpty()) {
        QUrl bracketed(QStringLiteral("http://[%1]").arg(original),
                       QUrl::TolerantMode);
        if (bracketed.isValid() && !bracketed.host().isEmpty()) {
            url = bracketed;
            host = url.host();
        }
    }
    if (host.isEmpty()) {
        return fail(QStringLiteral("URL has no host."));
    }

    // An explicitly typed port must be a number in range. QUrl reports
    // -1 for a missing OR malformed port; a malformed one that Qt
    // swallowed (":abc") would silently become the default, so check
    // the authority text too.
    int port = url.port(-1);
    if (port == -1) {
        // Distinguish "no port typed" from "a bad port typed": look at
        // the authority (scheme:// up to the first / ? or #).
        const int schemeEnd = input.indexOf(QStringLiteral("://")) + 3;
        QString authority = input.mid(schemeEnd);
        const int cut = authority.indexOf(QLatin1Char('/'));
        if (cut >= 0) {
            authority.truncate(cut);
        }
        const int q = authority.indexOf(QLatin1Char('?'));
        if (q >= 0) {
            authority.truncate(q);
        }
        const int hash = authority.indexOf(QLatin1Char('#'));
        if (hash >= 0) {
            authority.truncate(hash);
        }
        const int colon = authority.lastIndexOf(QLatin1Char(':'));
        if (colon >= 0 && !authority.endsWith(QLatin1Char(']'))) {
            const QString portText = authority.mid(colon + 1);
            bool ok = false;
            portText.toInt(&ok);
            if (!ok) {
                return fail(QStringLiteral("Invalid port in URL: \"%1\".")
                                .arg(portText));
            }
        }
        port = kDefaultPort;
    }
    if (port < 1 || port > 65535) {
        return fail(QStringLiteral("Port must be between 1 and 65535 (got %1).")
                        .arg(port));
    }

    // Normalize: lowercase scheme, parsed host (QUrl re-brackets IPv6
    // literals on toString()), explicit port, path prefix preserved,
    // query/fragment dropped (they are not part of the server origin —
    // the old parser folded "?foo=bar" into the host).
    QUrl normalized;
    normalized.setScheme(scheme);
    normalized.setHost(host);
    normalized.setPort(port);
    QString path = url.path();
    if (path.isEmpty()) {
        path = QStringLiteral("/");
    }
    normalized.setPath(path);
    if (out) {
        *out = normalized;
    }
    if (error) {
        error->clear();
    }
    return true;
}

QString displayHostPort(const QUrl &url)
{
    QString host = url.host();
    if (host.contains(QLatin1Char(':')) && !host.startsWith(QLatin1Char('['))) {
        host = QLatin1Char('[') + host + QLatin1Char(']');
    }
    return QStringLiteral("%1:%2").arg(host).arg(url.port(kDefaultPort));
}

QUrl resolvePath(const QUrl &base, const QString &path)
{
    QUrl url = base;
    QString basePath = url.path();
    if (basePath.isEmpty()) {
        basePath = QStringLiteral("/");
    }
    if (!basePath.endsWith(QLatin1Char('/'))) {
        basePath += QLatin1Char('/');
    }
    // The path's own leading slashes are redundant once the base ends
    // with one ("/prefix" + "/api/v1/..." would double the separator;
    // a bare "/" base already ends with it).
    QString suffix = path;
    while (suffix.startsWith(QLatin1Char('/'))) {
        suffix.remove(0, 1);
    }
    url.setPath(basePath + suffix);
    return url;
}

} // namespace serverurl
