#include "logindialog.h"
#include "serverurl.h"
#include "uicommon.h"
#include "windowframe.h"

#include <QDialogButtonBox>
#include <QFormLayout>
#include <QJsonDocument>
#include <QJsonParseError>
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
        "Server URL, e.g. http://192.168.1.111:3000 or https://halite.example.com\n"
        "A bare host defaults to port 3000; https keeps TLS for every "
        "later REST and WebSocket call."));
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
    // One attempt in flight at a time (audit §1.3): the button AND the
    // password field's Return both funnel here, and the old code let a
    // second attempt race the first — two replies, two success signals,
    // stale credentials accepted. The generation is bumped BEFORE the
    // previous reply is cancelled (abort() can deliver finished()
    // synchronously), so the stale reply's handler drops itself.
    const int generation = ++m_generation;
    if (m_reply) {
        m_reply->abort();
        m_reply->deleteLater();
        m_reply = nullptr;
    }

    const QString user = m_userEdit->text();
    const QString pass = m_passEdit->text();
    const QString urlText = m_urlEdit->text().trimmed();
    // The username is NOT trimmed on the wire: config-seeded accounts
    // with boundary whitespace are valid server-side (audit §7.4) — the
    // empty check trims, the request carries the raw text.
    if (urlText.isEmpty() || user.trimmed().isEmpty() || pass.isEmpty()) {
        showError(QStringLiteral("URL, username and password are all required."));
        return;
    }

    // One validated parser for the whole client (audit §1.2): scheme
    // case-insensitive, bracketed IPv6, path prefix preserved, query/
    // fragment dropped, port validated. The normalized origin is what
    // the REST client and the WebSocket keep — https stays https
    // end to end (audit §1.1).
    QUrl base;
    QString urlError;
    if (!serverurl::parseServerUrl(urlText, &base, &urlError)) {
        showError(urlError);
        return;
    }

    m_errorLabel->setVisible(false);
    m_loginButton->setEnabled(false);

    QNetworkRequest request{serverurl::resolvePath(base,
                                                   QStringLiteral("/api/v1/auth/login"))};
    request.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    // Bounded attempt: a server that accepts and never responds used to
    // leave the button disabled indefinitely.
    request.setTransferTimeout(30000);
    QJsonObject body;
    body.insert(QStringLiteral("username"), user);
    body.insert(QStringLiteral("password"), pass);
    m_reply = m_nam.post(request, QJsonDocument(body).toJson(QJsonDocument::Compact));

    connect(m_reply, &QNetworkReply::finished, this,
            [this, generation, base, user]() {
                if (generation != m_generation) {
                    return; // superseded by a newer attempt
                }
                QNetworkReply *reply = m_reply;
                if (!reply) {
                    return;
                }
                m_reply = nullptr;
                const int status =
                    reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
                const QByteArray raw = reply->readAll();
                const QNetworkReply::NetworkError netError = reply->error();
                const QString transportError = reply->errorString();
                reply->deleteLater();

                if (generation != m_generation) {
                    return; // a newer attempt owns the dialog now
                }
                m_loginButton->setEnabled(true);

                if (netError != QNetworkReply::NoError && status == 0) {
                    showError(transportError);
                    return;
                }
                if (status == 200) {
                    QJsonParseError parseError;
                    const QJsonDocument doc =
                        QJsonDocument::fromJson(raw, &parseError);
                    const QString apiKey =
                        doc.object().value(QStringLiteral("api_key")).toString();
                    if (parseError.error == QJsonParseError::NoError &&
                        !apiKey.isEmpty()) {
                        QSettings settings;
                        // Sanitized origin only (no query/fragment — a
                        // malformed URL used to retain query-supplied
                        // secrets in the settings file, audit §1.6).
                        settings.setValue(QStringLiteral("connection/lastUrl"),
                                           base.toString());
                        settings.setValue(QStringLiteral("connection/lastUser"), user);
                        m_url = base;
                        m_username = user;
                        m_apiKey = apiKey;
                        // The password's lifetime ends with the attempt
                        // (audit §1.6): clear the field so the dialog
                        // (which stays in scope for the whole event loop)
                        // does not keep it around.
                        m_passEdit->clear();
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
                    QJsonParseError parseError;
                    const QJsonDocument doc =
                        QJsonDocument::fromJson(raw, &parseError);
                    const QJsonValue error = doc.object().value(QStringLiteral("error"));
                    if (parseError.error == QJsonParseError::NoError && error.isString()) {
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
