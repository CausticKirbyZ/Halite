#pragma once

#include <QDialog>
#include <QNetworkAccessManager>
#include <QUrl>

class QLabel;
class QLineEdit;
class QPushButton;

/*
 * First-run login dialog: URL + username + password. Exchanges the
 * credentials for an operator API key via POST /api/v1/auth/login; the
 * key then authenticates every REST call and the WebSocket upgrade.
 * Remembers the last URL and username via QSettings.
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

    QUrl m_url;
    QString m_username;
    QString m_apiKey;
};