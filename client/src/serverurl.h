#pragma once

#include <QUrl>

/*
 * One validated server-URL parser for the whole client (audit §1.2):
 * the login dialog, ApiClient, WsClient and the hosting URLs all used to
 * hand-parse the authority, which mis-split bracketed IPv6 literals,
 * swallowed query/fragment components into the host, rejected valid
 * ports and lost the scheme after login. Everything goes through
 * parseServerUrl() instead, and the normalized QUrl it returns is the
 * single source of truth the REST base and the WebSocket URL are built
 * from (scheme included — https stays https, http stays http).
 */
namespace serverurl {

// Parses a user-typed (or env-provided) server URL into *out*:
//   - the scheme is optional (bare "host" / "host:port" defaults to
//     http) and case-insensitive ("HTTPS://host" is accepted);
//   - an explicit port must be a valid 1-65535 number, otherwise the
//     default (3000 — the server's) applies;
//   - a path prefix is PRESERVED (a deployment behind a reverse proxy
//     under /halite keeps working); query and fragment components are
//     dropped (they belong to the login form, not the server origin);
//   - bracketed IPv6 literals ("[::1]:3000") parse correctly; a bare
//     "::1" is accepted too and re-normalized with brackets.
// Returns false with a human-readable reason in *error* when the text
// is not a usable server URL (empty, bad port, missing host, a scheme
// other than http/https).
bool parseServerUrl(const QString &text, QUrl *out, QString *error);

// The normalized "host:port" display form of a parsed URL (IPv6
// bracketed), for the status bar's connection label and log lines.
QString displayHostPort(const QUrl &url);

// Appends *path* (" /api/v1/..." style) to a parsed base URL's path
// prefix, keeping exactly one separator between them. The result is a
// complete, ready-to-request QUrl (query untouched).
QUrl resolvePath(const QUrl &base, const QString &path);

} // namespace serverurl
