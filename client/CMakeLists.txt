cmake_minimum_required(VERSION 3.19)
project(new_c2_client LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)

find_package(Qt6 REQUIRED COMPONENTS Widgets Network WebSockets)

qt_add_executable(new_c2_client
    src/main.cpp
    src/apiclient.cpp
    src/apiclient.h
    src/filesbrowser.cpp
    src/filesbrowser.h
    src/graphview.cpp
    src/graphview.h
    src/wsclient.cpp
    src/wsclient.h
    src/listenerdialog.cpp
    src/listenerdialog.h
    src/logindialog.cpp
    src/logindialog.h
    src/mainwindow.cpp
    src/mainwindow.h
    src/downloadsviewer.cpp
    src/downloadsviewer.h
    src/payloadgenerator.cpp
    src/payloadgenerator.h
    src/processtree.cpp
    src/processtree.h
    src/screenshotsviewer.cpp
    src/screenshotsviewer.h
    src/windowframe.cpp
    src/theme.cpp
    src/theme.h
)

qt_add_resources(new_c2_client icons
    PREFIX "/"
    FILES assets/new_c2_client.svg
          assets/beacon_computer.svg
          assets/beacon_computer_privileged.svg
)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    include(GNUInstallDirs)
    install(TARGETS new_c2_client RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    install(FILES assets/new_c2_client.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
    install(FILES assets/new_c2_client.svg DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps)
endif()

target_link_libraries(new_c2_client PRIVATE
    Qt6::Widgets
    Qt6::Network
    Qt6::WebSockets
)