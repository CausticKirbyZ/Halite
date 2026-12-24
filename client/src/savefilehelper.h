#pragma once

#include <QByteArray>
#include <QString>

/*
 * One checked write of *bytes* to *path*: open, write and commit are each
 * verified, and *error* (required) receives the reason when the file does
 * not land. QSaveFile writes a temporary file and renames it into place,
 * so a failed save never leaves a half-written target behind. Shared by
 * the raw-download saves (ApiClient) and the screenshot dialog so both
 * report write failures through one policy.
 */
bool saveBytesToFile(const QString &path, const QByteArray &bytes, QString *error);
