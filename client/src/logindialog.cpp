#include "logindialog.h"
#include "uicommon.h"
#include "windowframe.h"

#include <QDialogButtonBox>
#include <QFormLayout>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPushButton>
#include <QSettings>
#include <QVBoxLayout>

LoginDialog::LoginDialog(QWidget *parent)
    : QDialog(parent)
{
    setModal(true);
    frameDialog(this, QStringLiteral("Halite login"));

    auto *form = new QFormLayout;

    QSettings settings;
    m_urlEdit = new QLineEdit(
        settings.value(QStringLiteral("connection/lastUrl"),
                       QStringLiteral("http://127.0.0.1:3000"))
            .toString());
    m_urlEdit->setObjectName(QStringLiteral("loginUrlEdit"));
    m_urlEdit->setToolTip(QStringLiteral(
        "Server URL, e.g. http://192.168.1.111:3000\n"
        "A bare host defaults to port 3000."));
    form->addRow(QStringLiteral("URL"), m_urlEdit);

    m_userEdit = new QLineEdit(
        settings.value(QStringLiteral("connection/lastUser"),
                       QStringLiteral("admin"))
            .toString());
    m_userEdit->setObjectName(QStringLiteral("loginUserEdit"));
    form->addRow(QStringLiteral("Username"), m_userEdit);

    m_passEdit = new QLineEdit;
    m_passEdit->setObjectName(QStringLiteral("loginPassEdit"));
    m_passEdit->setEchoMode(QLineEdit::Password);
    form->addRow(QStringLiteral("Password"), m_passEdit);

    m_errorLabel = new QLabel;
    m_errorLabel->setObjectName(QStringLiteral("loginError"));
    m_errorLabel->setWordWrap(true);
    // Error red lives in the theme (QLabel#loginError), like every other
    // colour in the app.
    m_errorLabel->setVisible(false);

    // The standard box: "Login" is the dialog's primary verb, so the OK
    // button carries it (and is the default action). The object name
    // stays put — the demo harness in main.cpp clicks it by name.
    auto *box = makeOkCancelBox(this, QStringLiteral("Login"));
    m_loginButton = qobject_cast<QPushButton *>(box->button(QDialogButtonBox::Ok));
    m_loginButton->setObjectName(QStringLiteral("loginButton"));

    auto *root = new QVBoxLayout(this);
    root->addLayout(form);
    root->addWidget(m_errorLabel);
    root->addWidget(box);

    // The factory leaves accepted() wiring to the dialog: the attempt is
    // the accept path (the reply handler accepts on success). Enter in
    // the password field keeps its explicit path, exactly as with the
    // hand-rolled button row this replaces.
    connect(box, &QDialogButtonBox::accepted, this, &LoginDialog::attemptLogin);
    connect(m_passEdit, &QLineEdit::returnPressed, this, &LoginDialog::attemptLogin);
}

void LoginDialog::attemptLogin()
{
    const QString user = m_userEdit->text().trimmed();
    const QString pass = m_passEdit->text();
    QString urlText = m_urlEdit->text().trimmed();
    if (urlText.isEmpty() || user.isEmpty() || pass.isEmpty()) {
        showError(QStringLiteral("URL, username and password are all required."));
        return;
    }

    // Parse the URL by hand: scheme optional, port optional (3000 is the
    // server's default), trailing path dropped.
    QString scheme = QStringLiteral("http");
    if (urlText.startsWith(QLatin1String("https://"))) {
        scheme = QStringLiteral("https");
        urlText = urlText.mid(8);
    } else if (urlText.startsWith(QLatin1String("http://"))) {
        urlText = urlText.mid(7);
    }
    const int slash = urlText.indexOf(QLatin1Char('/'));
    if (slash >= 0) {
        urlText = urlText.left(slash);
    }
    QString host = urlText;
    int port = 3000;
    const int colon = host.lastIndexOf(QLatin1Char(':'));
    if (colon >= 0) {
        const QString portText = host.mid(colon + 1);
        host = host.left(colon);
        bool ok = false;
        port = portText.toInt(&ok);
        if (!ok || port <= 0 || port > 65535) {
            showError(QStringLiteral("Invalid port in URL."));
            return;
        }
    }
    if (host.isEmpty()) {
        showError(QStringLiteral("Invalid URL."));
        return;
    }

    const QUrl base(scheme + QLatin1String("://") + host + QLatin1Char(':')
                     + QString::number(port));

    m_errorLabel->setVisible(false);
    m_loginButton->setEnabled(false);

    QNetworkRequest request{QUrl(base.toString() + QStringLiteral("/api/v1/auth/login"))};
    request.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    QJsonObject body;
    body.insert(QStringLiteral("username"), user);
    body.insert(QStringLiteral("password"), pass);
    QNetworkReply *reply =
        m_nam.post(request, QJsonDocument(body).toJson(QJsonDocument::Compact));

    connect(reply, &QNetworkReply::finished, this,
            [this, reply, base, user]() {
                const int status =
                    reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
                const QByteArray raw = reply->readAll();
                const QString transportError = reply->errorString();
                reply->deleteLater();
                m_loginButton->setEnabled(true);

                if (status == 200) {
                    const QJsonDocument doc = QJsonDocument::fromJson(raw);
                    const QString apiKey =
                        doc.object().value(QStringLiteral("api_key")).toString();
                    if (!apiKey.isEmpty()) {
                        QSettings settings;
                        settings.setValue(QStringLiteral("connection/lastUrl"),
                                           base.toString());
                        settings.setValue(QStringLiteral("connection/lastUser"), user);
                        m_url = base;
                        m_username = user;
                        m_apiKey = apiKey;
                        emit loginSucceeded(m_url, m_username, m_apiKey);
                        accept();
                        return;
                    }
                }

                QString message = status == 401
                                      ? QStringLiteral("Invalid username or password.")
                                      : QStringLiteral("Login failed (HTTP %1).").arg(status);
                if (status == 0) {
                    message = transportError;
                } else {
                    const QJsonDocument doc = QJsonDocument::fromJson(raw);
                    const QJsonValue error = doc.object().value(QStringLiteral("error"));
                    if (error.isString()) {
                        message = error.toString();
                    }
                }
                showError(message);
            });
}

void LoginDialog::showError(const QString &message)
{
    m_errorLabel->setText(message);
    m_errorLabel->setVisible(true);
}