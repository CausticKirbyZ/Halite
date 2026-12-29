/****************************************************************************
** Meta object code from reading C++ file 'mainwindow.h'
**
** Created by: The Qt Meta Object Compiler version 69 (Qt 6.12.1)
**
** WARNING! All changes made in this file will be lost!
*****************************************************************************/

#include "../../../src/mainwindow.h"
#include <QtNetwork/QSslError>
#include <QtCore/qmetatype.h>

#include <QtCore/qtmochelpers.h>

#include <memory>


#include <QtCore/qxptype_traits.h>
#if !defined(Q_MOC_OUTPUT_REVISION)
#error "The header file 'mainwindow.h' doesn't include <QObject>."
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
struct qt_meta_tag_ZN10MainWindowE_t {};
} // unnamed namespace

template <> constexpr inline auto MainWindow::qt_create_metaobjectdata<qt_meta_tag_ZN10MainWindowE_t>()
{
    namespace QMC = QtMocConstants;
    QtMocHelpers::StringRefStorage qt_stringData {
        "MainWindow",
        "connectToServer",
        "",
        "showStatusMessage",
        "message",
        "timeoutMs",
        "refreshAgents",
        "onAgentsReceived",
        "QJsonArray",
        "agents",
        "onAgentRowChanged",
        "row",
        "column",
        "onAgentDetail",
        "QJsonObject",
        "agent",
        "recentTasks",
        "onAgentSession",
        "agentId",
        "session",
        "deleteAgent",
        "runCommand",
        "showAgentsMenu",
        "QPoint",
        "pos",
        "onFetchDir",
        "path",
        "onFilesUpload",
        "remoteDir",
        "onTaskRowChanged",
        "refreshListeners",
        "onListenersReceived",
        "listeners",
        "refreshBindAddresses",
        "onBindAddressesReceived",
        "addresses",
        "onListenerRowChanged",
        "addListener",
        "editListener",
        "toggleListener",
        "deleteListener",
        "refreshPayloads",
        "onPayloadsReceived",
        "payloads",
        "generatePayload",
        "preselectListenerId",
        "downloadPayload",
        "deletePayload",
        "refreshLoaders",
        "onLoadersReceived",
        "loaders",
        "onLoaderVariablesReceived",
        "variables",
        "addLoader",
        "editLoader",
        "deleteLoader",
        "populateLoadersTable",
        "chooseLoader",
        "downloadPayloadWithLoader",
        "saveDownload",
        "downloadId",
        "suggestedName",
        "expectedSize",
        "expectedSha256",
        "onPayloadRowChanged",
        "showPayloadsMenu",
        "configureHosting",
        "copyHostingUrl",
        "onHostingUpdated",
        "hosting",
        "refreshBofs",
        "onBofsReceived",
        "bofs",
        "uploadBof",
        "showBofsMenu",
        "onBofInfoReceived",
        "bofId",
        "info",
        "showBofInfo",
        "runSelectedBof",
        "deleteBof",
        "onBofRowChanged",
        "refreshDotnets",
        "onDotnetsReceived",
        "dotnets",
        "uploadDotnet",
        "showDotnetsMenu",
        "onDotnetInfoReceived",
        "dotnetId",
        "showDotnetInfo",
        "runSelectedDotnet",
        "deleteDotnet",
        "onDotnetRowChanged",
        "onEventsReceived",
        "events",
        "onWsEvent",
        "event",
        "onApiError",
        "onGraphAgentSelected",
        "onGraphAgentOpen",
        "onGraphAgentMenu",
        "globalPos",
        "appendConsole",
        "line",
        "level",
        "appendAgentLog",
        "appendAgentLogAt",
        "stamp",
        "renderConsole",
        "appendConsoleLineVisible"
    };

    QtMocHelpers::UintData qt_methods {
        // Slot 'connectToServer'
        QtMocHelpers::SlotData<void()>(1, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'showStatusMessage'
        QtMocHelpers::SlotData<void(const QString &, int)>(3, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { QMetaType::QString, 4 }, { QMetaType::Int, 5 },
        }}),
        // Slot 'showStatusMessage'
        QtMocHelpers::SlotData<void(const QString &)>(3, 2, QMC::AccessPrivate | QMC::MethodCloned, QMetaType::Void, {{
            { QMetaType::QString, 4 },
        }}),
        // Slot 'refreshAgents'
        QtMocHelpers::SlotData<void()>(6, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'onAgentsReceived'
        QtMocHelpers::SlotData<void(const QJsonArray &)>(7, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { 0x80000000 | 8, 9 },
        }}),
        // Slot 'onAgentRowChanged'
        QtMocHelpers::SlotData<void(int, int)>(10, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { QMetaType::Int, 11 }, { QMetaType::Int, 12 },
        }}),
        // Slot 'onAgentDetail'
        QtMocHelpers::SlotData<void(const QJsonObject &, const QJsonArray &)>(13, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { 0x80000000 | 14, 15 }, { 0x80000000 | 8, 16 },
        }}),
        // Slot 'onAgentSession'
        QtMocHelpers::SlotData<void(const QString &, const QJsonObject &)>(17, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { QMetaType::QString, 18 }, { 0x80000000 | 14, 19 },
        }}),
        // Slot 'deleteAgent'
        QtMocHelpers::SlotData<void()>(20, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'runCommand'
        QtMocHelpers::SlotData<void()>(21, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'showAgentsMenu'
        QtMocHelpers::SlotData<void(const QPoint &)>(22, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { 0x80000000 | 23, 24 },
        }}),
        // Slot 'onFetchDir'
        QtMocHelpers::SlotData<void(const QString &, const QString &)>(25, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { QMetaType::QString, 18 }, { QMetaType::QString, 26 },
        }}),
        // Slot 'onFilesUpload'
        QtMocHelpers::SlotData<void(const QString &, const QString &)>(27, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { QMetaType::QString, 28 }, { QMetaType::QString, 18 },
        }}),
        // Slot 'onFilesUpload'
        QtMocHelpers::SlotData<void(const QString &)>(27, 2, QMC::AccessPrivate | QMC::MethodCloned, QMetaType::Void, {{
            { QMetaType::QString, 28 },
        }}),
        // Slot 'onTaskRowChanged'
        QtMocHelpers::SlotData<void(int, int)>(29, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { QMetaType::Int, 11 }, { QMetaType::Int, 12 },
        }}),
        // Slot 'refreshListeners'
        QtMocHelpers::SlotData<void()>(30, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'onListenersReceived'
        QtMocHelpers::SlotData<void(const QJsonArray &)>(31, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { 0x80000000 | 8, 32 },
        }}),
        // Slot 'refreshBindAddresses'
        QtMocHelpers::SlotData<void()>(33, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'onBindAddressesReceived'
        QtMocHelpers::SlotData<void(const QJsonArray &)>(34, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { 0x80000000 | 8, 35 },
        }}),
        // Slot 'onListenerRowChanged'
        QtMocHelpers::SlotData<void(int, int)>(36, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { QMetaType::Int, 11 }, { QMetaType::Int, 12 },
        }}),
        // Slot 'addListener'
        QtMocHelpers::SlotData<void()>(37, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'editListener'
        QtMocHelpers::SlotData<void()>(38, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'toggleListener'
        QtMocHelpers::SlotData<void()>(39, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'deleteListener'
        QtMocHelpers::SlotData<void()>(40, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'refreshPayloads'
        QtMocHelpers::SlotData<void()>(41, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'onPayloadsReceived'
        QtMocHelpers::SlotData<void(const QJsonArray &)>(42, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { 0x80000000 | 8, 43 },
        }}),
        // Slot 'generatePayload'
        QtMocHelpers::SlotData<void(const QString &)>(44, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { QMetaType::QString, 45 },
        }}),
        // Slot 'downloadPayload'
        QtMocHelpers::SlotData<void()>(46, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'deletePayload'
        QtMocHelpers::SlotData<void()>(47, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'refreshLoaders'
        QtMocHelpers::SlotData<void()>(48, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'onLoadersReceived'
        QtMocHelpers::SlotData<void(const QJsonArray &)>(49, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { 0x80000000 | 8, 50 },
        }}),
        // Slot 'onLoaderVariablesReceived'
        QtMocHelpers::SlotData<void(const QJsonArray &)>(51, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { 0x80000000 | 8, 52 },
        }}),
        // Slot 'addLoader'
        QtMocHelpers::SlotData<void()>(53, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'editLoader'
        QtMocHelpers::SlotData<void()>(54, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'deleteLoader'
        QtMocHelpers::SlotData<void()>(55, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'populateLoadersTable'
        QtMocHelpers::SlotData<void(const QJsonArray &)>(56, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { 0x80000000 | 8, 50 },
        }}),
        // Slot 'chooseLoader'
        QtMocHelpers::SlotData<QJsonObject()>(57, 2, QMC::AccessPrivate, 0x80000000 | 14),
        // Slot 'downloadPayloadWithLoader'
        QtMocHelpers::SlotData<void()>(58, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'saveDownload'
        QtMocHelpers::SlotData<void(qint64, const QString &, qint64, const QString &)>(59, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { QMetaType::LongLong, 60 }, { QMetaType::QString, 61 }, { QMetaType::LongLong, 62 }, { QMetaType::QString, 63 },
        }}),
        // Slot 'onPayloadRowChanged'
        QtMocHelpers::SlotData<void(int, int)>(64, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { QMetaType::Int, 11 }, { QMetaType::Int, 12 },
        }}),
        // Slot 'showPayloadsMenu'
        QtMocHelpers::SlotData<void(const QPoint &)>(65, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { 0x80000000 | 23, 24 },
        }}),
        // Slot 'configureHosting'
        QtMocHelpers::SlotData<void()>(66, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'copyHostingUrl'
        QtMocHelpers::SlotData<void()>(67, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'onHostingUpdated'
        QtMocHelpers::SlotData<void(const QJsonObject &)>(68, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { 0x80000000 | 14, 69 },
        }}),
        // Slot 'refreshBofs'
        QtMocHelpers::SlotData<void()>(70, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'onBofsReceived'
        QtMocHelpers::SlotData<void(const QJsonArray &)>(71, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { 0x80000000 | 8, 72 },
        }}),
        // Slot 'uploadBof'
        QtMocHelpers::SlotData<void()>(73, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'showBofsMenu'
        QtMocHelpers::SlotData<void(const QPoint &)>(74, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { 0x80000000 | 23, 24 },
        }}),
        // Slot 'onBofInfoReceived'
        QtMocHelpers::SlotData<void(qint64, const QJsonObject &)>(75, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { QMetaType::LongLong, 76 }, { 0x80000000 | 14, 77 },
        }}),
        // Slot 'showBofInfo'
        QtMocHelpers::SlotData<void(const QJsonObject &)>(78, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { 0x80000000 | 14, 77 },
        }}),
        // Slot 'runSelectedBof'
        QtMocHelpers::SlotData<void()>(79, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'deleteBof'
        QtMocHelpers::SlotData<void()>(80, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'onBofRowChanged'
        QtMocHelpers::SlotData<void(int, int)>(81, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { QMetaType::Int, 11 }, { QMetaType::Int, 12 },
        }}),
        // Slot 'refreshDotnets'
        QtMocHelpers::SlotData<void()>(82, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'onDotnetsReceived'
        QtMocHelpers::SlotData<void(const QJsonArray &)>(83, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { 0x80000000 | 8, 84 },
        }}),
        // Slot 'uploadDotnet'
        QtMocHelpers::SlotData<void()>(85, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'showDotnetsMenu'
        QtMocHelpers::SlotData<void(const QPoint &)>(86, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { 0x80000000 | 23, 24 },
        }}),
        // Slot 'onDotnetInfoReceived'
        QtMocHelpers::SlotData<void(qint64, const QJsonObject &)>(87, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { QMetaType::LongLong, 88 }, { 0x80000000 | 14, 77 },
        }}),
        // Slot 'showDotnetInfo'
        QtMocHelpers::SlotData<void(const QJsonObject &)>(89, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { 0x80000000 | 14, 77 },
        }}),
        // Slot 'runSelectedDotnet'
        QtMocHelpers::SlotData<void()>(90, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'deleteDotnet'
        QtMocHelpers::SlotData<void()>(91, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'onDotnetRowChanged'
        QtMocHelpers::SlotData<void(int, int)>(92, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { QMetaType::Int, 11 }, { QMetaType::Int, 12 },
        }}),
        // Slot 'onEventsReceived'
        QtMocHelpers::SlotData<void(const QJsonArray &)>(93, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { 0x80000000 | 8, 94 },
        }}),
        // Slot 'onWsEvent'
        QtMocHelpers::SlotData<void(const QJsonObject &)>(95, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { 0x80000000 | 14, 96 },
        }}),
        // Slot 'onApiError'
        QtMocHelpers::SlotData<void(const QString &)>(97, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { QMetaType::QString, 4 },
        }}),
        // Slot 'onGraphAgentSelected'
        QtMocHelpers::SlotData<void(const QString &)>(98, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { QMetaType::QString, 18 },
        }}),
        // Slot 'onGraphAgentOpen'
        QtMocHelpers::SlotData<void(const QString &)>(99, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { QMetaType::QString, 18 },
        }}),
        // Slot 'onGraphAgentMenu'
        QtMocHelpers::SlotData<void(const QString &, const QPoint &)>(100, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { QMetaType::QString, 18 }, { 0x80000000 | 23, 101 },
        }}),
        // Slot 'appendConsole'
        QtMocHelpers::SlotData<void(const QString &, int)>(102, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { QMetaType::QString, 103 }, { QMetaType::Int, 104 },
        }}),
        // Slot 'appendConsole'
        QtMocHelpers::SlotData<void(const QString &)>(102, 2, QMC::AccessPrivate | QMC::MethodCloned, QMetaType::Void, {{
            { QMetaType::QString, 103 },
        }}),
        // Slot 'appendAgentLog'
        QtMocHelpers::SlotData<void(const QString &, const QString &, int)>(105, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { QMetaType::QString, 18 }, { QMetaType::QString, 103 }, { QMetaType::Int, 104 },
        }}),
        // Slot 'appendAgentLog'
        QtMocHelpers::SlotData<void(const QString &, const QString &)>(105, 2, QMC::AccessPrivate | QMC::MethodCloned, QMetaType::Void, {{
            { QMetaType::QString, 18 }, { QMetaType::QString, 103 },
        }}),
        // Slot 'appendAgentLogAt'
        QtMocHelpers::SlotData<void(const QString &, const QString &, const QString &, int)>(106, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { QMetaType::QString, 18 }, { QMetaType::QString, 107 }, { QMetaType::QString, 103 }, { QMetaType::Int, 104 },
        }}),
        // Slot 'renderConsole'
        QtMocHelpers::SlotData<void()>(108, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'appendConsoleLineVisible'
        QtMocHelpers::SlotData<void(int, const QString &, const QString &)>(109, 2, QMC::AccessPrivate, QMetaType::Void, {{
            { QMetaType::Int, 104 }, { QMetaType::QString, 103 }, { QMetaType::QString, 107 },
        }}),
    };
    QtMocHelpers::UintData qt_properties {
    };
    QtMocHelpers::UintData qt_enums {
    };
    return QtMocHelpers::metaObjectData<MainWindow, qt_meta_tag_ZN10MainWindowE_t>(QMC::MetaObjectFlag{}, qt_stringData,
            qt_methods, qt_properties, qt_enums);
}
Q_CONSTINIT const QMetaObject MainWindow::staticMetaObject = { {
    QMetaObject::SuperData::link<QMainWindow::staticMetaObject>(),
    qt_staticMetaObjectStaticContent<qt_meta_tag_ZN10MainWindowE_t>.stringdata,
    qt_staticMetaObjectStaticContent<qt_meta_tag_ZN10MainWindowE_t>.data,
    qt_static_metacall,
    nullptr,
    qt_staticMetaObjectRelocatingContent<qt_meta_tag_ZN10MainWindowE_t>.metaTypes,
    nullptr
} };

void MainWindow::qt_static_metacall(QObject *_o, QMetaObject::Call _c, int _id, void **_a)
{
    auto *_t = static_cast<MainWindow *>(_o);
    if (_c == QMetaObject::InvokeMetaMethod) {
        switch (_id) {
        case 0: _t->connectToServer(); break;
        case 1: _t->showStatusMessage((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<int>>(_a[2]))); break;
        case 2: _t->showStatusMessage((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1]))); break;
        case 3: _t->refreshAgents(); break;
        case 4: _t->onAgentsReceived((*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[1]))); break;
        case 5: _t->onAgentRowChanged((*reinterpret_cast<std::add_pointer_t<int>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<int>>(_a[2]))); break;
        case 6: _t->onAgentDetail((*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[2]))); break;
        case 7: _t->onAgentSession((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[2]))); break;
        case 8: _t->deleteAgent(); break;
        case 9: _t->runCommand(); break;
        case 10: _t->showAgentsMenu((*reinterpret_cast<std::add_pointer_t<QPoint>>(_a[1]))); break;
        case 11: _t->onFetchDir((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QString>>(_a[2]))); break;
        case 12: _t->onFilesUpload((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QString>>(_a[2]))); break;
        case 13: _t->onFilesUpload((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1]))); break;
        case 14: _t->onTaskRowChanged((*reinterpret_cast<std::add_pointer_t<int>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<int>>(_a[2]))); break;
        case 15: _t->refreshListeners(); break;
        case 16: _t->onListenersReceived((*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[1]))); break;
        case 17: _t->refreshBindAddresses(); break;
        case 18: _t->onBindAddressesReceived((*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[1]))); break;
        case 19: _t->onListenerRowChanged((*reinterpret_cast<std::add_pointer_t<int>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<int>>(_a[2]))); break;
        case 20: _t->addListener(); break;
        case 21: _t->editListener(); break;
        case 22: _t->toggleListener(); break;
        case 23: _t->deleteListener(); break;
        case 24: _t->refreshPayloads(); break;
        case 25: _t->onPayloadsReceived((*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[1]))); break;
        case 26: _t->generatePayload((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1]))); break;
        case 27: _t->downloadPayload(); break;
        case 28: _t->deletePayload(); break;
        case 29: _t->refreshLoaders(); break;
        case 30: _t->onLoadersReceived((*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[1]))); break;
        case 31: _t->onLoaderVariablesReceived((*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[1]))); break;
        case 32: _t->addLoader(); break;
        case 33: _t->editLoader(); break;
        case 34: _t->deleteLoader(); break;
        case 35: _t->populateLoadersTable((*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[1]))); break;
        case 36: { QJsonObject _r = _t->chooseLoader();
            if (_a[0]) *reinterpret_cast<QJsonObject*>(_a[0]) = std::move(_r); }  break;
        case 37: _t->downloadPayloadWithLoader(); break;
        case 38: _t->saveDownload((*reinterpret_cast<std::add_pointer_t<qint64>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QString>>(_a[2])),(*reinterpret_cast<std::add_pointer_t<qint64>>(_a[3])),(*reinterpret_cast<std::add_pointer_t<QString>>(_a[4]))); break;
        case 39: _t->onPayloadRowChanged((*reinterpret_cast<std::add_pointer_t<int>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<int>>(_a[2]))); break;
        case 40: _t->showPayloadsMenu((*reinterpret_cast<std::add_pointer_t<QPoint>>(_a[1]))); break;
        case 41: _t->configureHosting(); break;
        case 42: _t->copyHostingUrl(); break;
        case 43: _t->onHostingUpdated((*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[1]))); break;
        case 44: _t->refreshBofs(); break;
        case 45: _t->onBofsReceived((*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[1]))); break;
        case 46: _t->uploadBof(); break;
        case 47: _t->showBofsMenu((*reinterpret_cast<std::add_pointer_t<QPoint>>(_a[1]))); break;
        case 48: _t->onBofInfoReceived((*reinterpret_cast<std::add_pointer_t<qint64>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[2]))); break;
        case 49: _t->showBofInfo((*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[1]))); break;
        case 50: _t->runSelectedBof(); break;
        case 51: _t->deleteBof(); break;
        case 52: _t->onBofRowChanged((*reinterpret_cast<std::add_pointer_t<int>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<int>>(_a[2]))); break;
        case 53: _t->refreshDotnets(); break;
        case 54: _t->onDotnetsReceived((*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[1]))); break;
        case 55: _t->uploadDotnet(); break;
        case 56: _t->showDotnetsMenu((*reinterpret_cast<std::add_pointer_t<QPoint>>(_a[1]))); break;
        case 57: _t->onDotnetInfoReceived((*reinterpret_cast<std::add_pointer_t<qint64>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[2]))); break;
        case 58: _t->showDotnetInfo((*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[1]))); break;
        case 59: _t->runSelectedDotnet(); break;
        case 60: _t->deleteDotnet(); break;
        case 61: _t->onDotnetRowChanged((*reinterpret_cast<std::add_pointer_t<int>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<int>>(_a[2]))); break;
        case 62: _t->onEventsReceived((*reinterpret_cast<std::add_pointer_t<QJsonArray>>(_a[1]))); break;
        case 63: _t->onWsEvent((*reinterpret_cast<std::add_pointer_t<QJsonObject>>(_a[1]))); break;
        case 64: _t->onApiError((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1]))); break;
        case 65: _t->onGraphAgentSelected((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1]))); break;
        case 66: _t->onGraphAgentOpen((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1]))); break;
        case 67: _t->onGraphAgentMenu((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QPoint>>(_a[2]))); break;
        case 68: _t->appendConsole((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<int>>(_a[2]))); break;
        case 69: _t->appendConsole((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1]))); break;
        case 70: _t->appendAgentLog((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QString>>(_a[2])),(*reinterpret_cast<std::add_pointer_t<int>>(_a[3]))); break;
        case 71: _t->appendAgentLog((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QString>>(_a[2]))); break;
        case 72: _t->appendAgentLogAt((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QString>>(_a[2])),(*reinterpret_cast<std::add_pointer_t<QString>>(_a[3])),(*reinterpret_cast<std::add_pointer_t<int>>(_a[4]))); break;
        case 73: _t->renderConsole(); break;
        case 74: _t->appendConsoleLineVisible((*reinterpret_cast<std::add_pointer_t<int>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<QString>>(_a[2])),(*reinterpret_cast<std::add_pointer_t<QString>>(_a[3]))); break;
        default: ;
        }
    }
}

const QMetaObject *MainWindow::metaObject() const
{
    return QObject::d_ptr->metaObject ? QObject::d_ptr->dynamicMetaObject() : &staticMetaObject;
}

void *MainWindow::qt_metacast(const char *_clname)
{
    if (!_clname) return nullptr;
    if (!strcmp(_clname, qt_staticMetaObjectStaticContent<qt_meta_tag_ZN10MainWindowE_t>.strings))
        return static_cast<void*>(this);
    return QMainWindow::qt_metacast(_clname);
}

int MainWindow::qt_metacall(QMetaObject::Call _c, int _id, void **_a)
{
    _id = QMainWindow::qt_metacall(_c, _id, _a);
    if (_id < 0)
        return _id;
    if (_c == QMetaObject::InvokeMetaMethod) {
        if (_id < 75)
            qt_static_metacall(this, _c, _id, _a);
        _id -= 75;
    }
    if (_c == QMetaObject::RegisterMethodArgumentMetaType) {
        if (_id < 75)
            *reinterpret_cast<QMetaType *>(_a[0]) = QMetaType();
        _id -= 75;
    }
    return _id;
}
QT_WARNING_POP
