#include "listenerdialog.h"
#include "profileeditor.h"
#include "uicommon.h"
#include "windowframe.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QRegularExpression>
#include <QSpinBox>
#include <QVBoxLayout>
#include <QWidget>

ListenerDialog::ListenerDialog(QWidget *parent, const QStringList &bindAddresses)
    : QDialog(parent)
{
    setModal(true);
    frameDialog(this, QStringLiteral("Listener"));

    auto *form = new QFormLayout;
    m_form = form;

    m_nameEdit = new QLineEdit;
    m_nameEdit->setPlaceholderText(QStringLiteral("unique name"));
    form->addRow(QStringLiteral("Name"), m_nameEdit);

    m_kindCombo = new QComboBox;
    m_kindCombo->addItem(QStringLiteral("http"), QStringLiteral("http"));
    m_kindCombo->addItem(QStringLiteral("tcp — raw socket, no HTTP"), QStringLiteral("tcp"));
    m_kindCombo->addItem(QStringLiteral("dns — TXT-query beacon"), QStringLiteral("dns"));
    m_kindCombo->addItem(QStringLiteral("smb — named-pipe pivot child"), QStringLiteral("smb"));
    m_kindCombo->setToolTip(QStringLiteral(
        "http: implants check in over HTTP(S) on the port below.\n"
        "tcp:  implants check in over a raw TCP socket — bare Halite frames,\n"
        "no HTTP parsing (lower overhead, same binary wire).\n"
        "dns:  implants beacon with chunked DNS TXT queries (UDP); a\n"
        "zone domain is required and baked into the payload.\n"
        "smb:  pivot-only child using a local or remote named pipe; there is\n"
        "no HTTP fallback and host/port/profile are not applicable."));
    form->addRow(QStringLiteral("Transport"), m_kindCombo);

    m_hostCombo = new QComboBox;
    m_hostCombo->setEditable(true);
    // The server-provided list is the dropdown's source of truth; the
    // static fallback covers a not-yet-loaded or failed fetch. The field
    // stays editable either way — the list is a convenience, not a
    // whitelist.
    m_hostCombo->addItems(bindAddresses.isEmpty() ? fallbackBindAddresses()
                                                  : bindAddresses);
    m_hostCombo->setCurrentText(QStringLiteral("0.0.0.0"));
    m_hostCombo->setToolTip(QStringLiteral(
        "Callback address implants connect to (baked into the payload AND\n"
        "bound by the server's socket — one field, both roles). For dns\n"
        "listeners this is the nameserver address. The dropdown lists the\n"
        "bind addresses the server reports (fetched on connect); a\n"
        "hostname or other valid address can still be typed.\n"
        "NOTE: 0.0.0.0 is a BIND wildcard — a payload built with it dials\n"
        "0.0.0.0, which is not a reachable host. Set the server's actual\n"
        "address for remote targets."));
    form->addRow(QStringLiteral("Host"), m_hostCombo);

    m_portSpin = new QSpinBox;
    m_portSpin->setRange(1, 65535);
    m_portSpin->setValue(4444);
    form->addRow(QStringLiteral("Port"), m_portSpin);

    m_domainEdit = new QLineEdit;
    m_domainEdit->setPlaceholderText(QStringLiteral("zone, e.g. cdn.example.com"));
    m_domainEdit->setToolTip(QStringLiteral(
        "DNS zone the check-in queries are encoded under (dns transport\n"
        "only). Letters, digits, dot and dash, up to 127 characters."));
    m_domainEdit->setEnabled(false);
    form->addRow(QStringLiteral("Domain"), m_domainEdit);

    m_pipeEdit = new QLineEdit;
    m_pipeEdit->setPlaceholderText(QStringLiteral("name or \\\\.\\pipe\\name"));
    m_pipeEdit->setToolTip(QStringLiteral(
        "Local pipe name for the parent pivot, or the remote child path\n"
        "\\\\host\\pipe\\name. SMB listeners are pivot-only."));
    form->addRow(QStringLiteral("Pipe path"), m_pipeEdit);
    connect(m_kindCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this,
            [this](int) { updateKindControls(); });

    // PayloadGeneratorDialog validates its free-text timing fields against
    // these same bounds; keep the two dialogs in sync.
    m_sleepSpin = new QSpinBox;
    m_sleepSpin->setRange(1, 86400);
    m_sleepSpin->setValue(30);
    m_sleepSpin->setToolTip(QStringLiteral("default beacon interval, seconds"));
    form->addRow(QStringLiteral("Sleep (s)"), m_sleepSpin);

    m_jitterSpin = new QSpinBox;
    m_jitterSpin->setRange(0, 100);
    m_jitterSpin->setValue(20);
    m_jitterSpin->setToolTip(QStringLiteral("default jitter percent"));
    form->addRow(QStringLiteral("Jitter (%)"), m_jitterSpin);

    m_enabledCheck = new QCheckBox(QStringLiteral("enabled"));
    m_enabledCheck->setChecked(true);
    m_enabledCheck->setToolTip(QStringLiteral(
        "Disabled listeners reject new payloads and check-ins (kill switch)."));
    form->addRow(QString(), m_enabledCheck);

    m_notesEdit = new QPlainTextEdit;
    m_notesEdit->setMaximumHeight(70);
    form->addRow(QStringLiteral("Notes"), m_notesEdit);

    // Malleable traffic-shaping profile (docs/protocol.md "Malleable
    // profiles"). setTransport() keeps the sections limited to what the
    // selected listener kind can use; the editor keeps the structured
    // form and the JSON tab in sync and omits default values, so an
    // untouched form ships no profile at all — today's fixed wire. The
    // server validates and normalizes whatever remains.
    m_profileEditor = new ProfileEditor;
    m_profileEditor->setMinimumSize(480, 340);
    m_profileEditor->setTransport(m_kindCombo->currentData().toString());
    m_profileEditor->setToolTip(QStringLiteral(
        "Malleable profile: traffic shaping and optional crypt, plus\n"
        "per-component placement where the selected transport supports it.\n"
        "Immutable once the listener is created — a new shape means a new\n"
        "listener."));
    form->addRow(QStringLiteral("Profile"), m_profileEditor);
    updateKindControls();

    // Field-level validation errors render inline between the form and
    // the buttons (policy in uicommon.h), never in a modal box.
    m_errorLabel = makeDialogErrorLabel(this);

    auto *box = makeOkCancelBox(this);

    auto *root = new QVBoxLayout(this);
    root->addLayout(form);
    root->addWidget(m_errorLabel);
    root->addWidget(box);

    // The factory leaves accepted() wiring to the dialog: OK validates
    // the fields and accepts only once they check out.
    connect(box, &QDialogButtonBox::accepted, this, &ListenerDialog::onOkClicked);
}

void ListenerDialog::updateKindControls()
{
    const QString kind = m_kindCombo->currentData().toString();
    const bool smb = kind == QLatin1String("smb");
    m_domainEdit->setEnabled(!smb && kind == QLatin1String("dns"));
    if (m_profileEditor) {
        m_profileEditor->setTransport(kind);
    }

    QWidget *socketFields[] = {
        m_hostCombo, m_portSpin, m_domainEdit, m_profileEditor,
    };
    for (QWidget *field : socketFields) {
        if (!field) {
            continue;
        }
        field->setVisible(!smb);
        if (m_form) {
            QWidget *label = m_form->labelForField(field);
            if (label) {
                label->setVisible(!smb);
            }
        }
    }
    if (m_pipeEdit) {
        m_pipeEdit->setVisible(smb);
        if (m_form) {
            QWidget *label = m_form->labelForField(m_pipeEdit);
            if (label) {
                label->setVisible(smb);
            }
        }
    }
}

void ListenerDialog::setListener(const QJsonObject &listener)
{
    m_editMode = true;
    setWindowTitle(QStringLiteral("Edit listener (immutable)"));
    m_nameEdit->setText(listener.value(QStringLiteral("name")).toString());
    const QString kind = listener.value(QStringLiteral("kind")).toString(QStringLiteral("http"));
    const int kindIndex = m_kindCombo->findData(kind);
    m_kindCombo->setCurrentIndex(kindIndex >= 0 ? kindIndex : 0);
    // Keep the profile editor on the stored listener kind even when the
    // combo was already on that index (or an unknown kind fell back).
    m_profileEditor->setTransport(m_kindCombo->currentData().toString());
    m_domainEdit->setText(listener.value(QStringLiteral("domain")).toString());
    m_pipeEdit->setText(listener.value(QStringLiteral("pipe_path")).toString());
    m_hostCombo->setCurrentText(listener.value(QStringLiteral("host")).toString());
    m_portSpin->setValue(listener.value(QStringLiteral("port")).toInt(4444));
    m_sleepSpin->setValue(listener.value(QStringLiteral("sleep")).toInt(30));
    m_jitterSpin->setValue(listener.value(QStringLiteral("jitter")).toInt(20));
    m_enabledCheck->setChecked(listener.value(QStringLiteral("enabled")).toBool());
    m_notesEdit->setPlainText(listener.value(QStringLiteral("notes")).toString());
    updateKindControls();

    // Everything but the kill switch is immutable: show the stored shape
    // for reference, read-only (null/absent == default wire). setTransport()
    // above already hid the sections this listener kind cannot use; the
    // editor's own read-only mode keeps the remaining tabs live so they
    // stay browsable — disabling the whole widget would freeze it on HTTP.
    const QJsonValue profileValue = listener.value(QStringLiteral("profile"));
    m_profileEditor->setProfile(profileValue.isObject() ? profileValue.toObject()
                                                        : QJsonObject{});
    m_profileEditor->setReadOnly(true);
    QWidget *const readonly[] = {
        m_nameEdit, m_kindCombo, m_hostCombo, m_portSpin, m_domainEdit,
        m_pipeEdit, m_sleepSpin, m_jitterSpin, m_notesEdit,
    };
    for (QWidget *w : readonly) {
        w->setEnabled(false);
    }
}

void ListenerDialog::onOkClicked()
{
    if (m_editMode) {
        // Only the kill switch is mutable; nothing left to validate.
        accept();
        return;
    }
    if (m_nameEdit->text().trimmed().isEmpty()) {
        showError(QStringLiteral("Name is required."));
        return;
    }
    const QString kind = m_kindCombo->currentData().toString();
    if (kind == QLatin1String("smb")) {
        const QString pipe = m_pipeEdit->text().trimmed();
        if (pipe.isEmpty() || pipe.size() > 256 ||
            pipe.contains(QChar('\n')) || pipe.contains(QChar('\r'))) {
            showError(QStringLiteral("SMB listeners require a pipe path of at "
                                     "most 256 characters and no line breaks."));
            return;
        }
    }
    const QString host = m_hostCombo->currentText().trimmed();
    if (kind != QLatin1String("smb") &&
        !QRegularExpression(QStringLiteral("^[A-Za-z0-9._:\\[\\]-]+$"))
             .match(host)
             .hasMatch()) {
        showError(QStringLiteral("Host may only contain letters, digits, dot, "
                                 "colon, bracket, dash, or underscore."));
        return;
    }
    if (m_kindCombo->currentData().toString() == QStringLiteral("dns")) {
        const QString domain = m_domainEdit->text().trimmed();
        if (domain.isEmpty() || domain.size() > 127 ||
            !QRegularExpression(QStringLiteral("^[A-Za-z0-9.-]+$"))
                 .match(domain)
                 .hasMatch()) {
            showError(QStringLiteral("DNS listeners require a domain (letters, "
                                     "digits, dot and dash, up to 127 "
                                     "characters)."));
            return;
        }
    }
    // A wildcard host is a bind address, not a callback address: the
    // payload bakes it in and dials 0.0.0.0 / :: on the target (audit
    // §6.2 — the server has no separate advertised-host field, so the
    // warning is the client-side guard). Confirm explicitly.
    if (kind != QLatin1String("smb") &&
        (host == QLatin1String("0.0.0.0") || host == QLatin1String("::"))) {
        if (!confirmDestructive(
                this, QStringLiteral("Wildcard callback host"),
                QStringLiteral("Host \"%1\" is a bind wildcard: payloads "
                               "built for this listener will call back to "
                               "\"%1\", which is not a reachable address on "
                               "a target. Create it anyway?")
                    .arg(host))) {
            return;
        }
    }
    // The editor keeps the form and the JSON tab in sync; the only
    // dialog-level check left is unapplied JSON-tab edits, which would
    // otherwise drop on OK. Apply them now — text that is not a JSON
    // object surfaces inline (policy in uicommon.h). The server validates
    // and normalizes the shipped object (ranges, mapping shorthand,
    // crypt-key minting), so nothing else is checked client-side.
    QString jsonError;
    if (kind != QLatin1String("smb") && m_profileEditor->jsonTabDirty() &&
        !m_profileEditor->applyJsonTab(&jsonError)) {
        showError(jsonError);
        return;
    }
    accept();
}

void ListenerDialog::showError(const QString &message)
{
    // Inline, not modal: field-level problems belong in the form (the
    // policy in uicommon.h). That also fixes the edit-mode drift the
    // old modal boxes had — a QMessageBox titled "Listener" kept that
    // hard-coded title even when the dialog itself read "Edit
    // listener"; an inline label sits inside whichever title the
    // dialog already carries.
    m_errorLabel->setText(message);
    m_errorLabel->setVisible(true);
}

QJsonObject ListenerDialog::fields() const
{
    QJsonObject fields;
    if (m_editMode) {
        // PATCH contract: listeners are immutable, enabled is the only
        // mutable field.
        fields.insert(QStringLiteral("enabled"), m_enabledCheck->isChecked());
        return fields;
    }
    fields.insert(QStringLiteral("name"), m_nameEdit->text().trimmed());
    const QString kind = m_kindCombo->currentData().toString();
    fields.insert(QStringLiteral("kind"), kind);
    if (kind == QLatin1String("smb")) {
        fields.insert(QStringLiteral("pipe_path"), m_pipeEdit->text().trimmed());
    } else {
        fields.insert(QStringLiteral("host"), m_hostCombo->currentText().trimmed());
        fields.insert(QStringLiteral("port"), m_portSpin->value());
    }
    if (kind == QStringLiteral("dns")) {
        // Only dns listeners carry a zone; http rows keep whatever is
        // stored (PATCH ignores absent fields).
        fields.insert(QStringLiteral("domain"), m_domainEdit->text().trimmed());
    }
    fields.insert(QStringLiteral("sleep"), m_sleepSpin->value());
    fields.insert(QStringLiteral("jitter"), m_jitterSpin->value());
    fields.insert(QStringLiteral("enabled"), m_enabledCheck->isChecked());
    fields.insert(QStringLiteral("notes"), m_notesEdit->toPlainText());
    const QJsonObject profile = kind == QLatin1String("smb")
        ? QJsonObject{} : m_profileEditor->profileObject();
    if (!profile.isEmpty()) {
        // Empty == the default wire: omit the field entirely so the
        // created listener carries no profile at all. The editor already
        // drops every default value, so what ships stays minimal.
        fields.insert(QStringLiteral("profile"), profile);
    }
    return fields;
}