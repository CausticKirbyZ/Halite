#include "savefilehelper.h"

#include <QSaveFile>

bool saveBytesToFile(const QString &path, const QByteArray &bytes, QString *error)
{
    QSaveFile file{path};
    // Each step fails on its own terms (unwritable directory, full disk,
    // a rename that loses its race), so name the failing step; callers
    // surface *error* verbatim.
    if (!file.open(QIODevice::WriteOnly)) {
        *error = QStringLiteral("could not write %1: %2").arg(path, file.errorString());
        return false;
    }
    const qint64 written = file.write(bytes);
    if (written != bytes.size()) {
        // Name the underlying write error too (audit §5.3: a bare
        // "short write" hid why — full disk, quota, …).
        *error = QStringLiteral("could not write %1: short write (%2 of %3 bytes: %4)")
                     .arg(path)
                     .arg(written)
                     .arg(bytes.size())
                     .arg(file.errorString());
        return false;
    }
    if (!file.commit()) {
        *error = QStringLiteral("could not write %1: %2").arg(path, file.errorString());
        return false;
    }
    return true;
}
