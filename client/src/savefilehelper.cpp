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
    if (file.write(bytes) != bytes.size()) {
        *error = QStringLiteral("could not write %1: short write").arg(path);
        return false;
    }
    if (!file.commit()) {
        *error = QStringLiteral("could not write %1: %2").arg(path, file.errorString());
        return false;
    }
    return true;
}
