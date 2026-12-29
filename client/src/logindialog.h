#pragma once

#include <QDialog>
#include <QNetworkAccessManager>
#include <QUrl>

class QLabel;
class QLineEdit;
class QPushButton;
class QNetworkReply;

/*
 * First-run login dialog: URL + username + password. Exchanges the
 * credentials for an operator API key via POST /api/v1/auth/login; the
 * key then authenticates every REST call and the WebSocket upgrade.
 * Remembers the last URL and username via QSettings.
 *
 * The URL goes through serverurl::parseServerUrl (the one validated
 * parser shared with ApiClient/WsClient — audit §1.2), the normalized
 * origin is what applyLogin()/the clients keep (scheme included, §1.1),
 * and the attempt is generation-guarded with a transfer timeout so a
 * hung server cannot leave the button disabled forever or let two
 * attempts race (§1.3).
 */
class LoginDialog : public QDialog
{
    Q_OBJECT
public:
    explicit LoginDialog(QWidget *parent = nullptr);

    QUrl url() const { return m_url; }
    QString username() const { return m_username; }
    QString apiKey() const { return m_apiKey; }

signals:
    void loginSucceeded(const QUrl &url, const QString &username,
                        const QString &apiKey);

private slots:
    void attemptLogin();

private:
    void showError(const QString &message);

    QNetworkAccessManager m_nam;
    QLineEdit *m_urlEdit = nullptr;
    QLineEdit *m_userEdit = nullptr;
    QLineEdit *m_passEdit = nullptr;
    QPushButton *m_loginButton = nullptr;
    QLabel *m_errorLabel = nullptr;

    QNetworkReply *m_reply = nullptr; // the in-flight attempt (cancelable)
    int m_generation = 0;             // invalidates late replies

    QUrl m_url;
    QString m_username;
    QString m_apiKey;
};
