#include "logindialog.h"
#include "mainwindow.h"
#include "theme.h"

#include <QApplication>
#include <QDialog>
#include <QIcon>
#include <QStyleFactory>

// Production entry point: the normal startup only (cleanup plan §4.2).
// The env-driven demo/headless verification hooks live in the optional
// headless driver (src/headless.cpp, built with
// -DHALITE_CLIENT_HEADLESS=ON) — same UI, same public APIs.
int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("Halite client"));
    QApplication::setOrganizationName(QStringLiteral("Halite"));

    // Fusion gives a consistent baseline for the neon stylesheet.
    QApplication::setStyle(QStyleFactory::create(QStringLiteral("Fusion")));
    app.setDesktopFileName(QStringLiteral("halite_client"));
    app.setWindowIcon(QIcon(QStringLiteral(":/assets/halite_client.svg")));
    app.setStyleSheet(cyberThemeQss());

    MainWindow window;

    // First thing at startup: the login box (URL / username / password).
    // A successful login hands out the operator API key and connects
    // (REST + event hub) via applyLogin.
    LoginDialog login;
    if (login.exec() != QDialog::Accepted) {
        return 0;
    }
    window.applyLogin(login.url(), login.username(), login.apiKey());

    window.resize(1240, 760);
    window.show();

    return app.exec();
}
