#pragma once

#include <QDialog>
#include <QJsonObject>
#include <QString>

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
 */
class HostingDialog : public QDialog
{
    Q_OBJECT
public:
    explicit HostingDialog(QWidget *parent = nullptr);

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

    // The host the preview URL uses: a concrete bind address is
    // reachable as-is; a wildcard (0.0.0.0 / ::) or empty falls back
    // to the host this client connected to.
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