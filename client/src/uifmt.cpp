#include "uifmt.h"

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
    if (rfc3339.size() < 16) {
        return rfc3339;
    }
    QString out = rfc3339.left(16);
    out.replace(QLatin1Char('T'), QLatin1Char(' '));
    return out;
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
    return QStringLiteral("%1:%2").arg(host).arg(port);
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
