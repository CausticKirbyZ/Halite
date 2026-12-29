#pragma once

#include <QDialog>
#include <QJsonObject>
#include <QString>
#include <QStringList>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QSpinBox;

/*
 * Modal dialog for the payload-hosting settings (docs/protocol.md
 * "Payload hosting"): the second HTTP surface that serves built payload
 * artifacts by id. setHosting prefills from the current settings object
 * (previewHost is the host this client is connected to, used for the
 * read-only URL preview); fields() returns the PATCH body for
 * /api/v1/settings/hosting.
 *
 * *bindAddresses* is the server-provided bind-address list (GET
 * /api/v1/bind-addresses, cached in MainWindow) — the Bind dropdown's
 * source of truth. Empty (not loaded / fetch failed) falls back to the
 * minimal static pair; either way the field stays editable, so a custom
 * address or hostname can still be typed.
 */
class HostingDialog : public QDialog
{
    Q_OBJECT
public:
    explicit HostingDialog(QWidget *parent = nullptr,
                           const QStringList &bindAddresses = QStringList());

    void setHosting(const QJsonObject &hosting, const QString &previewHost);
    QJsonObject fields() const;

private slots:
    void onOkClicked();

private:
    // Rebuilds the read-only example URL from the current fields.
    void updateUrlPreview();

    // Shows *message* in the inline field-validation label (created by
    // makeDialogErrorLabel) — the presentation the policy in uicommon.h
    // requires for field-level problems.
    void showError(const QString &message);

    // The host shown in the preview: the literal bind address, including
    // wildcard binds. An empty bind falls back to the connected host.
    QString reachableHost() const;

    QCheckBox *m_enabledCheck = nullptr;
    QComboBox *m_bindCombo = nullptr;
    QSpinBox *m_portSpin = nullptr;
    QLineEdit *m_pathEdit = nullptr;
    QLineEdit *m_tokenEdit = nullptr;
    QLineEdit *m_urlPreview = nullptr;
    QLabel *m_errorLabel = nullptr;
    QString m_previewHost;
};