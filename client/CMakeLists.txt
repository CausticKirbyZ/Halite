cmake_minimum_required(VERSION 3.19)
project(halite_client LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)

find_package(Qt6 REQUIRED COMPONENTS Widgets Network WebSockets Pdf PdfWidgets)
# Docking system for the operator panes. The Arch package is
# qt-advanced-docking-system; its CMake target links Qt6::Widgets/xcb too.
find_package(qtadvanceddocking-qt6 REQUIRED CONFIG)

# Everything except the entry point, shared by the production client and
# the optional headless driver below (both link the same UI).
set(HALITE_CLIENT_SOURCES
    src/apiclient.cpp
    src/apiclient.h
    src/filesbrowser.cpp
    src/filesbrowser.h
    src/serverurl.cpp
    src/serverurl.h
    src/graphview.cpp
    src/graphview.h
    src/hostingdialog.cpp
    src/hostingdialog.h
    src/wsclient.cpp
    src/wsclient.h
    src/listenerdialog.cpp
    src/listenerdialog.h
    src/hostlanghighlighter.cpp
    src/hostlanghighlighter.h
    src/jinjahighlighter.cpp
    src/jinjahighlighter.h
    src/loadereditor.cpp
    src/loadereditor.h
    src/logindialog.cpp
    src/logindialog.h
    src/mainwindow.cpp
    src/mainwindow.h
    src/downloadsviewer.cpp
    src/downloadsviewer.h
    src/docsviewer.cpp
    src/docsviewer.h
    src/payloadgenerator.cpp
    src/payloadgenerator.h
    src/profileeditor.cpp
    src/profileeditor.h
    src/processtree.cpp
    src/processtree.h
    src/screenshotsviewer.cpp
    src/screenshotsviewer.h
    src/windowframe.cpp
    src/windowframe.h
    src/theme.cpp
    src/theme.h
    src/palette.h
    src/savefilehelper.cpp
    src/savefilehelper.h
    src/uicommon.cpp
    src/uicommon.h
    src/uifmt.cpp
    src/uifmt.h
)

qt_add_executable(halite_client
    src/main.cpp
    ${HALITE_CLIENT_SOURCES}
)

qt_add_resources(halite_client icons
    PREFIX "/"
    FILES assets/halite_client.svg
          assets/beacon_computer.svg
          assets/beacon_computer_privileged.svg
          assets/spin_arrow_up.svg
          assets/spin_arrow_down.svg
          assets/spin_arrow_up_disabled.svg
          assets/spin_arrow_down_disabled.svg
)

# Optional env-driven demo/headless verification driver (plan §4.2): the
# same UI exercised through MainWindow's public APIs and the HALITE_*
# verification variables, as a SECOND executable so a normal client
# build stays a single target. Default OFF — a plain configure/build
# keeps producing just halite_client; the manual-verification harness
# (plan §5.3) opts in. With no HALITE_* variable set the driver falls
# back to the production login flow, so it is a drop-in for manual
# checks too.
option(HALITE_CLIENT_HEADLESS
    "Build halite_client_headless, the env-driven demo/headless verification driver"
    OFF)
if(HALITE_CLIENT_HEADLESS)
    qt_add_executable(halite_client_headless
        src/headless.cpp
        ${HALITE_CLIENT_SOURCES}
    )

    # Same icon resources as the production client (the agents table's
    # beacon icons ride the screenshot runs). The resource NAME differs
    # from the production target's on purpose: qt_add_resources derives
    # the generated .qrc / qrc_*.cpp file names from it, and two
    # executables in one binary directory sharing the name "icons"
    # registered the same custom-command output twice (duplicate-output
    # errors / races with -DHALITE_CLIENT_HEADLESS=ON). The runtime
    # resource paths (:/assets/...) are identical either way.
    qt_add_resources(halite_client_headless icons_headless
        PREFIX "/"
        FILES assets/halite_client.svg
              assets/beacon_computer.svg
              assets/beacon_computer_privileged.svg
              assets/spin_arrow_up.svg
              assets/spin_arrow_down.svg
              assets/spin_arrow_up_disabled.svg
              assets/spin_arrow_down_disabled.svg
    )

    target_link_libraries(halite_client_headless PRIVATE
        Qt6::Widgets
        Qt6::Network
        Qt6::WebSockets
        Qt6::Pdf
        Qt6::PdfWidgets
        ads::qtadvanceddocking-qt6
    )
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    include(GNUInstallDirs)
    install(TARGETS halite_client RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    install(FILES assets/halite_client.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
    install(FILES assets/halite_client.svg DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps)
endif()

target_link_libraries(halite_client PRIVATE
    Qt6::Widgets
    Qt6::Network
    Qt6::WebSockets
    Qt6::Pdf
    Qt6::PdfWidgets
    ads::qtadvanceddocking-qt6
)
