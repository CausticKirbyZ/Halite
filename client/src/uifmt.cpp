#include "uifmt.h"

#include <QDateTime>

QString agentDisplayText(const QString &agentId, const QString &displayName)
{
    return displayName.isEmpty() ? agentId : displayName;
}

QString noAgentSelectedText()
{
    return QStringLiteral("no agent selected");
}

QString agentEmptyStateText(const QString &agentId, const QString &displayName,
                            const QString &dataNoun, const QString &nextAction)
{
    // No-selection keys off the id alone: an implant without a display
    // name still gets its handle in the hint, never "no agent selected".
    if (agentId.isEmpty()) {
        return noAgentSelectedText();
    }
    return QStringLiteral("no %1 for %2 yet — %3")
        .arg(dataNoun, agentDisplayText(agentId, displayName), nextAction);
}

QString shortTimestamp(const QString &rfc3339)
{
    // Parse the actual timestamp and convert to local time: the server
    // writes UTC ("...Z" or an explicit offset), so a left-truncation
    // showed the UTC wall clock on every non-UTC workstation. Text that
    // does not parse as an ISO date-time is shown as-is — chopping
    // arbitrary strings at 16 characters turned a long non-date into
    // plausible-looking garbage.
    const QDateTime when = QDateTime::fromString(rfc3339, Qt::ISODate);
    if (!when.isValid()) {
        return rfc3339;
    }
    return when.toLocalTime().toString(QStringLiteral("yyyy-MM-dd HH:mm"));
}

qint64 jsonId(const QJsonValue &value, qint64 defaultValue)
{
    // See the header: QVariant::toLongLong keeps the integer identity
    // that the toDouble()+QString::number(display) path rounded away.
    bool ok = false;
    const qint64 parsed = value.toVariant().toLongLong(&ok);
    return ok ? parsed : defaultValue;
}

QString htmlEscape(const QString &text)
{
    return text.toHtmlEscaped();
}

QString humanSize(qint64 bytes)
{
    if (bytes < 1024) {
        return QStringLiteral("%1 B").arg(bytes);
    }
    double value = double(bytes);
    static const char *const units[] = {"KiB", "MiB", "GiB", "TiB"};
    int unit = -1;
    while (value >= 1024.0 && unit < 3) {
        value /= 1024.0;
        ++unit;
    }
    return QStringLiteral("%1 %2")
        .arg(value, 0, 'f', 1)
        .arg(QLatin1String(units[unit]));
}

QString exactBytesText(qint64 bytes)
{
    return QStringLiteral("%1 bytes").arg(bytes);
}

QString listenerEndpointText(const QString &host, int port)
{
    // A literal IPv6 address must be bracketed to stay a valid URL
    // authority ("[::1]:4444", not "::1:4444").
    const QString authority =
        host.contains(QLatin1Char(':')) && !host.startsWith(QLatin1Char('['))
            ? QLatin1Char('[') + host + QLatin1Char(']')
            : host;
    return QStringLiteral("%1:%2").arg(authority).arg(port);
}

QString listenerSocketStatus(bool enabled, bool listening,
                             const QString &bindError)
{
    if (!enabled) {
        return QStringLiteral("off");
    }
    if (listening) {
        return QStringLiteral("up");
    }
    return bindError.isEmpty() ? QStringLiteral("down")
                               : QStringLiteral("bind error");
}
