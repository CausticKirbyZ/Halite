#pragma once

#include <QDialog>
#include <QJsonObject>
#include <QStringList>

class ProfileEditor;
class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QSpinBox;
class QFormLayout;

/*
 * Modal dialog for creating or editing a listener — the named callback
 * endpoint implants check into. DoH listeners additionally expose their
 * advertised callback URL; http and doh listeners carry the optional
 * server-side TLS certificate (a supplied cert/key pair, or a generated
 * self-signed one for http — docs/protocol.md "HTTPS listeners"). Create
 * mode starts from sensible defaults; edit mode (setListener) prefills from
 * the existing record. fields() returns the JSON body for POST
 * /api/v1/listeners or PATCH /api/v1/listeners/:id.
 *
 * *bindAddresses* is the server-provided bind-address list (GET
 * /api/v1/bind-addresses, cached in MainWindow) — the Host dropdown's
 * source of truth. Empty (not loaded / fetch failed) falls back to the
 * minimal static pair; either way the field stays editable, so a custom
 * address or hostname can still be typed.
 *
 * Listeners are immutable after creation (docs/protocol.md "Malleable
 * profiles"): in edit mode every field but the enabled kill switch is
 * read-only, and fields() returns just {"enabled": ...} — a new shape means
 * a new listener.
 */
class ListenerDialog : public QDialog
{
    Q_OBJECT
public:
    explicit ListenerDialog(QWidget *parent = nullptr,
                            const QStringList &bindAddresses = QStringList());

    void setListener(const QJsonObject &listener);
    QJsonObject fields() const;

private slots:
    void onOkClicked();

private:
    // Shows *message* in the inline field-validation label (created by
    // makeDialogErrorLabel) — the presentation the policy in uicommon.h
    // requires for field-level problems.
    void showError(const QString &message);
    void updateKindControls();
    void updateTlsControls();

    QFormLayout *m_form = nullptr;
    QLineEdit *m_nameEdit = nullptr;
    QComboBox *m_kindCombo = nullptr;
    QComboBox *m_hostCombo = nullptr;
    QSpinBox *m_portSpin = nullptr;
    QLineEdit *m_domainEdit = nullptr;
    QLineEdit *m_dohUrlEdit = nullptr;
    QCheckBox *m_tlsGenerateCheck = nullptr;
    QLineEdit *m_certEdit = nullptr;
    QLineEdit *m_keyEdit = nullptr;
    QLineEdit *m_pipeEdit = nullptr;
    QSpinBox *m_sleepSpin = nullptr;
    QSpinBox *m_jitterSpin = nullptr;
    QCheckBox *m_enabledCheck = nullptr;
    QPlainTextEdit *m_notesEdit = nullptr;
    ProfileEditor *m_profileEditor = nullptr;
    QLabel *m_errorLabel = nullptr;
    bool m_editMode = false;
};