/****************************************************************************
** Meta object code from reading C++ file 'apiclient.h'
**
** Created by: The Qt Meta Object Compiler version 69 (Qt 6.12.1)
**
** WARNING! All changes made in this file will be lost!
*****************************************************************************/

#include "../../../src/apiclient.h"
#include <QtNetwork/QSslError>
#include <QtCore/qmetatype.h>

#include <QtCore/qtmochelpers.h>

#include <memory>


#include <QtCore/qxptype_traits.h>
#if !defined(Q_MOC_OUTPUT_REVISION)
#error "The header file 'apiclient.h' doesn't include <QObject>."
#elif Q_MOC_OUTPUT_REVISION != 69
#error "This file was generated using the moc from 6.12.1. It"
#error "cannot be used with the include files from this version of Qt."
#error "(The moc has changed too much.)"
#endif

#ifndef Q_CONSTINIT
#define Q_CONSTINIT
#endif

QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
QT_WARNING_DISABLE_GCC("-Wuseless-cast")
namespace {
struct qt_meta_tag_ZN9ApiClientE_t {};
} // unnamed namespace

template <> constexpr inline auto ApiClient::qt_create_metaobjectdata<qt_meta_tag_ZN9ApiClientE_t>()
{
    namespace QMC = QtMocConstants;
    QtMocHelpers::StringRefStorage qt_stringData {
        "ApiClient",
        "agentsReceived",
        "",
        "QJsonArray",
        "agents",
        "agentReceived",
        "QJsonObject",
        "agent",
        "recentTasks",
        "sessionReceived",
        "agentId",
        "session",
        "sessionFailed",
        "agentUpdated",
        "agentDeleted",
        "agentTasksReceived",
        "tasks",
        "screenshotsReceived",
        "shots",
        "downloadsReceived",
        "downloads",
        "downloadBytesReceived",
        "downloadId",
        "bytes",
        "downloadBytesFailed",
        "message",
        "taskCreated",
        "task",
        "taskCreateFailed",
        "type",
        "args",
        "taskDetailReceived",
        "QJsonValue",
        "result",
        "loopCreated",
        "loop",
        "loopsReceived",
        "loops",
        "loopDeleted",
        "loopId",
        "eventsReceived",
        "events",
        "listenersReceived",
        "listeners",
        "listenerCreated",
        "listener",
        "listenerUpdated",
        "listenerDeleted",
        "listenerId",
        "payloadsReceived",
        "payloads",
        "payloadGenerated",
        "payload",
        "payloadReceived",
        "payloadDeleted",
        "payloadId",
        "payloadDownloaded",
        "savePath",
        "fileSaved",
        "loadersReceived",
        "loaders",
        "loaderReceived",
        "loader",
        "loaderVariablesReceived",
        "variables",
        "loaderSaved",
        "loaderId",
        "loaderDeleted",
        "bofsReceived",
        "bofs",
        "bofUploaded",
        "bof",
        "bofInfoReceived",
        "bofId",
        "info",
        "bofDeleted",
        "dotnetsReceived",
        "dotnets",
        "dotnetUploaded",
        "dotnet",
        "dotnetInfoReceived",
        "dotnetId",
        "dotnetDeleted",
        "hostingReceived",
        "hosting",
        "bindAddressesReceived",
        "addresses",
        "apiError"
    };

    QtMocHelpers::UintData qt_methods {
        // Signal 'agentsReceived'
        QtMocHelpers::SignalData<void(const QJsonArray &)>(1, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 3, 4 },
        }}),
        // Signal 'agentReceived'
        QtMocHelpers::SignalData<void(const QJsonObject &, const QJsonArray &)>(5, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 6, 7 }, { 0x80000000 | 3, 8 },
        }}),
        // Signal 'sessionReceived'
        QtMocHelpers::SignalData<void(const QString &, const QJsonObject &)>(9, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::QString, 10 }, { 0x80000000 | 6, 11 },
        }}),
        // Signal 'sessionFailed'
        QtMocHelpers::SignalData<void(const QString &)>(12, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::QString, 10 },
        }}),
        // Signal 'agentUpdated'
        QtMocHelpers::SignalData<void(const QJsonObject &)>(13, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 6, 7 },
        }}),
        // Signal 'agentDeleted'
        QtMocHelpers::SignalData<void(const QString &)>(14, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::QString, 10 },
        }}),
        // Signal 'agentTasksReceived'
        QtMocHelpers::SignalData<void(const QString &, const QJsonArray &)>(15, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::QString, 10 }, { 0x80000000 | 3, 16 },
        }}),
        // Signal 'screenshotsReceived'
        QtMocHelpers::SignalData<void(const QString &, const QJsonArray &)>(17, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::QString, 10 }, { 0x80000000 | 3, 18 },
        }}),
        // Signal 'downloadsReceived'
        QtMocHelpers::SignalData<void(const QString &, const QJsonArray &)>(19, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::QString, 10 }, { 0x80000000 | 3, 20 },
        }}),
        // Signal 'downloadBytesReceived'
        QtMocHelpers::SignalData<void(qint64, const QByteArray &)>(21, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::LongLong, 22 }, { QMetaType::QByteArray, 23 },
        }}),
        // Signal 'downloadBytesFailed'
        QtMocHelpers::SignalData<void(qint64, const QString &)>(24, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::LongLong, 22 }, { QMetaType::QString, 25 },
        }}),
        // Signal 'taskCreated'
        QtMocHelpers::SignalData<void(const QJsonObject &)>(26, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 6, 27 },
        }}),
        // Signal 'taskCreateFailed'
        QtMocHelpers::SignalData<void(const QString &, const QString &, const QJsonObject &)>(28, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::QString, 10 }, { QMetaType::QString, 29 }, { 0x80000000 | 6, 30 },
        }}),
        // Signal 'taskDetailReceived'
        QtMocHelpers::SignalData<void(const QJsonObject &, const QJsonValue &)>(31, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 6, 27 }, { 0x80000000 | 32, 33 },
        }}),
        // Signal 'loopCreated'
        QtMocHelpers::SignalData<void(const QJsonObject &)>(34, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 6, 35 },
        }}),
        // Signal 'loopsReceived'
        QtMocHelpers::SignalData<void(const QString &, const QJsonArray &)>(36, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::QString, 10 }, { 0x80000000 | 3, 37 },
        }}),
        // Signal 'loopDeleted'
        QtMocHelpers::SignalData<void(qint64, const QString &)>(38, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::LongLong, 39 }, { QMetaType::QString, 10 },
        }}),
        // Signal 'eventsReceived'
        QtMocHelpers::SignalData<void(const QJsonArray &)>(40, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 3, 41 },
        }}),
        // Signal 'listenersReceived'
        QtMocHelpers::SignalData<void(const QJsonArray &)>(42, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 3, 43 },
        }}),
        // Signal 'listenerCreated'
        QtMocHelpers::SignalData<void(const QJsonObject &)>(44, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 6, 45 },
        }}),
        // Signal 'listenerUpdated'
        QtMocHelpers::SignalData<void(const QJsonObject &)>(46, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 6, 45 },
        }}),
        // Signal 'listenerDeleted'
        QtMocHelpers::SignalData<void(const QString &)>(47, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::QString, 48 },
        }}),
        // Signal 'payloadsReceived'
        QtMocHelpers::SignalData<void(const QJsonArray &)>(49, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 3, 50 },
        }}),
        // Signal 'payloadGenerated'
        QtMocHelpers::SignalData<void(const QJsonObject &)>(51, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 6, 52 },
        }}),
        // Signal 'payloadReceived'
        QtMocHelpers::SignalData<void(const QJsonObject &)>(53, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 6, 52 },
        }}),
        // Signal 'payloadDeleted'
        QtMocHelpers::SignalData<void(qint64)>(54, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::LongLong, 55 },
        }}),
        // Signal 'payloadDownloaded'
        QtMocHelpers::SignalData<void(const QString &)>(56, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::QString, 57 },
        }}),
        // Signal 'fileSaved'
        QtMocHelpers::SignalData<void(const QString &)>(58, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::QString, 57 },
        }}),
        // Signal 'loadersReceived'
        QtMocHelpers::SignalData<void(const QJsonArray &)>(59, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 3, 60 },
        }}),
        // Signal 'loaderReceived'
        QtMocHelpers::SignalData<void(const QJsonObject &)>(61, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 6, 62 },
        }}),
        // Signal 'loaderVariablesReceived'
        QtMocHelpers::SignalData<void(const QJsonArray &)>(63, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 3, 64 },
        }}),
        // Signal 'loaderSaved'
        QtMocHelpers::SignalData<void(qint64)>(65, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::LongLong, 66 },
        }}),
        // Signal 'loaderDeleted'
        QtMocHelpers::SignalData<void(qint64)>(67, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::LongLong, 66 },
        }}),
        // Signal 'bofsReceived'
        QtMocHelpers::SignalData<void(const QJsonArray &)>(68, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 3, 69 },
        }}),
        // Signal 'bofUploaded'
        QtMocHelpers::SignalData<void(const QJsonObject &)>(70, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 6, 71 },
        }}),
        // Signal 'bofInfoReceived'
        QtMocHelpers::SignalData<void(qint64, const QJsonObject &)>(72, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::LongLong, 73 }, { 0x80000000 | 6, 74 },
        }}),
        // Signal 'bofDeleted'
        QtMocHelpers::SignalData<void(qint64)>(75, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::LongLong, 73 },
        }}),
        // Signal 'dotnetsReceived'
        QtMocHelpers::SignalData<void(const QJsonArray &)>(76, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 3, 77 },
        }}),
        // Signal 'dotnetUploaded'
        QtMocHelpers::SignalData<void(const QJsonObject &)>(78, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 6, 79 },
        }}),
        // Signal 'dotnetInfoReceived'
        QtMocHelpers::SignalData<void(qint64, const QJsonObject &)>(80, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::LongLong, 81 }, { 0x80000000 | 6, 74 },
        }}),
        // Signal 'dotnetDeleted'
        QtMocHelpers::SignalData<void(qint64)>(82, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::LongLong, 81 },
        }}),
        // Signal 'hostingReceived'
        QtMocHelpers::SignalData<void(const QJsonObject &)>(83, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 6, 84 },
        }}),
        // Signal 'bindAddressesReceived'
        QtMocHelpers::SignalData<void(const QJsonArray &)>(85, 2, QMC::AccessPublic, QMetaType::Void, {{
            { 0x80000000 | 3, 86 },
        }}),
        // Signal 'apiError'
        QtMocHelpers::SignalData<void(const QString &)>(87, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::QString, 25 },
        }}),
    };
    QtMocHelpers::UintData qt_properties {
    };
    QtMocHelpers::UintData qt_enums {
    };
    return QtMocHelpers::metaObjectData<ApiClient, qt_meta_tag_ZN9ApiClientE_t>(QMC::MetaObjectFlag{}, qt_stringData,
            qt_methods, qt_properties, qt_enums);
}
Q_CONSTINIT const QMetaObject ApiClient::staticMetaObject = { {
    QMetaObject::SuperData::link<QObject::staticMetaObject>(),
    qt_staticMetaObjectStaticContent<qt_meta_tag_ZN9ApiClientE_t>.stringdata,
    qt_staticMetaObjectStaticContent<qt_meta_tag_ZN9ApiClientE_t>.data,
    qt_static_metacall,
    nullptr,
    qt_staticMetaObjectRelocatingContent<qt_meta_tag_ZN9ApiClientE_t>.metaTypes,
    nullptr
} };

void ApiClient::qt_static_metacall(QObject *_o, QMetaObject::Call _c, int _id, void **_a)
{
    auto *_t = static_cast<ApiClient *>(_o);
    if (_c == QMetaObject::InvokeMetaMethod) {
        switch (_id) {
        case 0: _t->agentsReceived((*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[1]))); break;
        case 1: _t->agentReceived((*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[2]))); break;
        case 2: _t->sessionReceived((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[2]))); break;
        case 3: _t->sessionFailed((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1]))); break;
        case 4: _t->agentUpdated((*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[1]))); break;
        case 5: _t->agentDeleted((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1]))); break;
        case 6: _t->agentTasksReceived((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[2]))); break;
        case 7: _t->screenshotsReceived((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[2]))); break;
        case 8: _t->downloadsReceived((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[2]))); break;
        case 9: _t->downloadBytesReceived((*reinterpret_cast<std::add_pointer_t<qint64>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QByteArray>>(_a[2]))); break;
        case 10: _t->downloadBytesFailed((*reinterpret_cast<std::add_pointer_t<qint64>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QString>>(_a[2]))); break;
        case 11: _t->taskCreated((*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[1]))); break;
        case 12: _t->taskCreateFailed((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QString>>(_a[2])),(*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[3]))); break;
        case 13: _t->taskDetailReceived((*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QJsonValue>>(_a[2]))); break;
        case 14: _t->loopCreated((*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[1]))); break;
        case 15: _t->loopsReceived((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[2]))); break;
        case 16: _t->loopDeleted((*reinterpret_cast<std::add_pointer_t<qint64>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QString>>(_a[2]))); break;
        case 17: _t->eventsReceived((*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[1]))); break;
        case 18: _t->listenersReceived((*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[1]))); break;
        case 19: _t->listenerCreated((*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[1]))); break;
        case 20: _t->listenerUpdated((*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[1]))); break;
        case 21: _t->listenerDeleted((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1]))); break;
        case 22: _t->payloadsReceived((*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[1]))); break;
        case 23: _t->payloadGenerated((*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[1]))); break;
        case 24: _t->payloadReceived((*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[1]))); break;
        case 25: _t->payloadDeleted((*reinterpret_cast<std::add_pointer_t<qint64>>(_a[1]))); break;
        case 26: _t->payloadDownloaded((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1]))); break;
        case 27: _t->fileSaved((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1]))); break;
        case 28: _t->loadersReceived((*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[1]))); break;
        case 29: _t->loaderReceived((*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[1]))); break;
        case 30: _t->loaderVariablesReceived((*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[1]))); break;
        case 31: _t->loaderSaved((*reinterpret_cast<std::add_pointer_t<qint64>>(_a[1]))); break;
        case 32: _t->loaderDeleted((*reinterpret_cast<std::add_pointer_t<qint64>>(_a[1]))); break;
        case 33: _t->bofsReceived((*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[1]))); break;
        case 34: _t->bofUploaded((*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[1]))); break;
        case 35: _t->bofInfoReceived((*reinterpret_cast<std::add_pointer_t<qint64>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[2]))); break;
        case 36: _t->bofDeleted((*reinterpret_cast<std::add_pointer_t<qint64>>(_a[1]))); break;
        case 37: _t->dotnetsReceived((*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[1]))); break;
        case 38: _t->dotnetUploaded((*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[1]))); break;
        case 39: _t->dotnetInfoReceived((*reinterpret_cast<std::add_pointer_t<qint64>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[2]))); break;
        case 40: _t->dotnetDeleted((*reinterpret_cast<std::add_pointer_t<qint64>>(_a[1]))); break;
        case 41: _t->hostingReceived((*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[1]))); break;
        case 42: _t->bindAddressesReceived((*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[1]))); break;
        case 43: _t->apiError((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1]))); break;
        default: ;
        }
    }
    if (_c == QMetaObject::IndexOfMethod) {
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QJsonArray & )>(_a, &ApiClient::agentsReceived, 0))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QJsonObject & , const QJsonArray & )>(_a, &ApiClient::agentReceived, 1))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QString & , const QJsonObject & )>(_a, &ApiClient::sessionReceived, 2))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QString & )>(_a, &ApiClient::sessionFailed, 3))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QJsonObject & )>(_a, &ApiClient::agentUpdated, 4))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QString & )>(_a, &ApiClient::agentDeleted, 5))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QString & , const QJsonArray & )>(_a, &ApiClient::agentTasksReceived, 6))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QString & , const QJsonArray & )>(_a, &ApiClient::screenshotsReceived, 7))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QString & , const QJsonArray & )>(_a, &ApiClient::downloadsReceived, 8))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(qint64 , const QByteArray & )>(_a, &ApiClient::downloadBytesReceived, 9))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(qint64 , const QString & )>(_a, &ApiClient::downloadBytesFailed, 10))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QJsonObject & )>(_a, &ApiClient::taskCreated, 11))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QString & , const QString & , const QJsonObject & )>(_a, &ApiClient::taskCreateFailed, 12))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QJsonObject & , const QJsonValue & )>(_a, &ApiClient::taskDetailReceived, 13))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QJsonObject & )>(_a, &ApiClient::loopCreated, 14))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QString & , const QJsonArray & )>(_a, &ApiClient::loopsReceived, 15))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(qint64 , const QString & )>(_a, &ApiClient::loopDeleted, 16))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QJsonArray & )>(_a, &ApiClient::eventsReceived, 17))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QJsonArray & )>(_a, &ApiClient::listenersReceived, 18))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QJsonObject & )>(_a, &ApiClient::listenerCreated, 19))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QJsonObject & )>(_a, &ApiClient::listenerUpdated, 20))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QString & )>(_a, &ApiClient::listenerDeleted, 21))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QJsonArray & )>(_a, &ApiClient::payloadsReceived, 22))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QJsonObject & )>(_a, &ApiClient::payloadGenerated, 23))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QJsonObject & )>(_a, &ApiClient::payloadReceived, 24))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(qint64 )>(_a, &ApiClient::payloadDeleted, 25))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QString & )>(_a, &ApiClient::payloadDownloaded, 26))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QString & )>(_a, &ApiClient::fileSaved, 27))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QJsonArray & )>(_a, &ApiClient::loadersReceived, 28))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QJsonObject & )>(_a, &ApiClient::loaderReceived, 29))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QJsonArray & )>(_a, &ApiClient::loaderVariablesReceived, 30))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(qint64 )>(_a, &ApiClient::loaderSaved, 31))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(qint64 )>(_a, &ApiClient::loaderDeleted, 32))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QJsonArray & )>(_a, &ApiClient::bofsReceived, 33))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QJsonObject & )>(_a, &ApiClient::bofUploaded, 34))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(qint64 , const QJsonObject & )>(_a, &ApiClient::bofInfoReceived, 35))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(qint64 )>(_a, &ApiClient::bofDeleted, 36))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QJsonArray & )>(_a, &ApiClient::dotnetsReceived, 37))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QJsonObject & )>(_a, &ApiClient::dotnetUploaded, 38))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(qint64 , const QJsonObject & )>(_a, &ApiClient::dotnetInfoReceived, 39))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(qint64 )>(_a, &ApiClient::dotnetDeleted, 40))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QJsonObject & )>(_a, &ApiClient::hostingReceived, 41))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QJsonArray & )>(_a, &ApiClient::bindAddressesReceived, 42))
            return;
        if (QtMocHelpers::indexOfMethod<void (ApiClient::*)(const QString & )>(_a, &ApiClient::apiError, 43))
            return;
    }
}

const QMetaObject *ApiClient::metaObject() const
{
    return QObject::d_ptr->metaObject ? QObject::d_ptr->dynamicMetaObject() : &staticMetaObject;
}

void *ApiClient::qt_metacast(const char *_clname)
{
    if (!_clname) return nullptr;
    if (!strcmp(_clname, qt_staticMetaObjectStaticContent<qt_meta_tag_ZN9ApiClientE_t>.strings))
        return static_cast<void*>(this);
    return QObject::qt_metacast(_clname);
}

int ApiClient::qt_metacall(QMetaObject::Call _c, int _id, void **_a)
{
    _id = QObject::qt_metacall(_c, _id, _a);
    if (_id < 0)
        return _id;
    if (_c == QMetaObject::InvokeMetaMethod) {
        if (_id < 44)
            qt_static_metacall(this, _c, _id, _a);
        _id -= 44;
    }
    if (_c == QMetaObject::RegisterMethodArgumentMetaType) {
        if (_id < 44)
            *reinterpret_cast<QMetaType *>(_a[0]) = QMetaType();
        _id -= 44;
    }
    return _id;
}

// SIGNAL 0
void ApiClient::agentsReceived(const QJsonArray & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 0, nullptr, _t1);
}

// SIGNAL 1
void ApiClient::agentReceived(const QJsonObject & _t1, const QJsonArray & _t2)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 1, nullptr, _t1, _t2);
}

// SIGNAL 2
void ApiClient::sessionReceived(const QString & _t1, const QJsonObject & _t2)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 2, nullptr, _t1, _t2);
}

// SIGNAL 3
void ApiClient::sessionFailed(const QString & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 3, nullptr, _t1);
}

// SIGNAL 4
void ApiClient::agentUpdated(const QJsonObject & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 4, nullptr, _t1);
}

// SIGNAL 5
void ApiClient::agentDeleted(const QString & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 5, nullptr, _t1);
}

// SIGNAL 6
void ApiClient::agentTasksReceived(const QString & _t1, const QJsonArray & _t2)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 6, nullptr, _t1, _t2);
}

// SIGNAL 7
void ApiClient::screenshotsReceived(const QString & _t1, const QJsonArray & _t2)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 7, nullptr, _t1, _t2);
}

// SIGNAL 8
void ApiClient::downloadsReceived(const QString & _t1, const QJsonArray & _t2)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 8, nullptr, _t1, _t2);
}

// SIGNAL 9
void ApiClient::downloadBytesReceived(qint64 _t1, const QByteArray & _t2)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 9, nullptr, _t1, _t2);
}

// SIGNAL 10
void ApiClient::downloadBytesFailed(qint64 _t1, const QString & _t2)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 10, nullptr, _t1, _t2);
}

// SIGNAL 11
void ApiClient::taskCreated(const QJsonObject & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 11, nullptr, _t1);
}

// SIGNAL 12
void ApiClient::taskCreateFailed(const QString & _t1, const QString & _t2, const QJsonObject & _t3)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 12, nullptr, _t1, _t2, _t3);
}

// SIGNAL 13
void ApiClient::taskDetailReceived(const QJsonObject & _t1, const QJsonValue & _t2)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 13, nullptr, _t1, _t2);
}

// SIGNAL 14
void ApiClient::loopCreated(const QJsonObject & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 14, nullptr, _t1);
}

// SIGNAL 15
void ApiClient::loopsReceived(const QString & _t1, const QJsonArray & _t2)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 15, nullptr, _t1, _t2);
}

// SIGNAL 16
void ApiClient::loopDeleted(qint64 _t1, const QString & _t2)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 16, nullptr, _t1, _t2);
}

// SIGNAL 17
void ApiClient::eventsReceived(const QJsonArray & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 17, nullptr, _t1);
}

// SIGNAL 18
void ApiClient::listenersReceived(const QJsonArray & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 18, nullptr, _t1);
}

// SIGNAL 19
void ApiClient::listenerCreated(const QJsonObject & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 19, nullptr, _t1);
}

// SIGNAL 20
void ApiClient::listenerUpdated(const QJsonObject & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 20, nullptr, _t1);
}

// SIGNAL 21
void ApiClient::listenerDeleted(const QString & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 21, nullptr, _t1);
}

// SIGNAL 22
void ApiClient::payloadsReceived(const QJsonArray & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 22, nullptr, _t1);
}

// SIGNAL 23
void ApiClient::payloadGenerated(const QJsonObject & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 23, nullptr, _t1);
}

// SIGNAL 24
void ApiClient::payloadReceived(const QJsonObject & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 24, nullptr, _t1);
}

// SIGNAL 25
void ApiClient::payloadDeleted(qint64 _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 25, nullptr, _t1);
}

// SIGNAL 26
void ApiClient::payloadDownloaded(const QString & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 26, nullptr, _t1);
}

// SIGNAL 27
void ApiClient::fileSaved(const QString & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 27, nullptr, _t1);
}

// SIGNAL 28
void ApiClient::loadersReceived(const QJsonArray & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 28, nullptr, _t1);
}

// SIGNAL 29
void ApiClient::loaderReceived(const QJsonObject & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 29, nullptr, _t1);
}

// SIGNAL 30
void ApiClient::loaderVariablesReceived(const QJsonArray & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 30, nullptr, _t1);
}

// SIGNAL 31
void ApiClient::loaderSaved(qint64 _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 31, nullptr, _t1);
}

// SIGNAL 32
void ApiClient::loaderDeleted(qint64 _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 32, nullptr, _t1);
}

// SIGNAL 33
void ApiClient::bofsReceived(const QJsonArray & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 33, nullptr, _t1);
}

// SIGNAL 34
void ApiClient::bofUploaded(const QJsonObject & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 34, nullptr, _t1);
}

// SIGNAL 35
void ApiClient::bofInfoReceived(qint64 _t1, const QJsonObject & _t2)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 35, nullptr, _t1, _t2);
}

// SIGNAL 36
void ApiClient::bofDeleted(qint64 _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 36, nullptr, _t1);
}

// SIGNAL 37
void ApiClient::dotnetsReceived(const QJsonArray & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 37, nullptr, _t1);
}

// SIGNAL 38
void ApiClient::dotnetUploaded(const QJsonObject & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 38, nullptr, _t1);
}

// SIGNAL 39
void ApiClient::dotnetInfoReceived(qint64 _t1, const QJsonObject & _t2)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 39, nullptr, _t1, _t2);
}

// SIGNAL 40
void ApiClient::dotnetDeleted(qint64 _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 40, nullptr, _t1);
}

// SIGNAL 41
void ApiClient::hostingReceived(const QJsonObject & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 41, nullptr, _t1);
}

// SIGNAL 42
void ApiClient::bindAddressesReceived(const QJsonArray & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 42, nullptr, _t1);
}

// SIGNAL 43
void ApiClient::apiError(const QString & _t1)
{
    QMetaObject::activate<void>(this, &staticMetaObject, 43, nullptr, _t1);
}
QT_WARNING_POP
