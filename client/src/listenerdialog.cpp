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
#include <QUrl>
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
    m_kindCombo->addItem(QStringLiteral("doh — DNS-over-HTTP(S) beacon"), QStringLiteral("doh"));
    m_kindCombo->addItem(QStringLiteral("smb — named-pipe pivot child"), QStringLiteral("smb"));
    m_kindCombo->setToolTip(QStringLiteral(
        "http: implants check in over HTTP(S) on the port below — an\n"
        "optional server certificate turns the socket into HTTPS.\n"
        "tcp:  implants check in over a raw TCP socket — bare Halite frames,\n"
        "no HTTP parsing (lower overhead, same binary wire).\n"
        "dns:  implants beacon with chunked DNS TXT queries (UDP); a\n"
        "zone domain is required and baked into the payload.\n"
        "doh:  implants beacon with chunked RFC 8484 DNS messages over HTTP\n"
        "or HTTPS; a callback URL, zone domain, and (for HTTPS) a trusted\n"
        "server certificate are required.\n"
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

    m_dohUrlEdit = new QLineEdit;
    m_dohUrlEdit->setPlaceholderText(QStringLiteral("https://callback.example:8443/dns-query"));
    m_dohUrlEdit->setToolTip(QStringLiteral(
        "Advertised DoH callback URL baked into the payload. It is separate\n"
        "from the bind host/port below. Use http:// for lab HTTP or https://\n"
        "for TLS; the path defaults to /dns-query on the server."));
    m_dohUrlEdit->setEnabled(false);
    form->addRow(QStringLiteral("DoH URL"), m_dohUrlEdit);

    m_tlsGenerateCheck = new QCheckBox(QStringLiteral("generate self-signed certificate"));
    m_tlsGenerateCheck->setToolTip(QStringLiteral(
        "http listeners: the server mints a self-signed certificate for\n"
        "this listener (stored under its data directory) and serves HTTPS\n"
        "on the port above. Mutually exclusive with the certificate/key\n"
        "paths below. The implant skips chain validation on this path —\n"
        "TLS provides encryption, not authentication."));
    m_tlsGenerateCheck->setEnabled(false);
    form->addRow(QString(), m_tlsGenerateCheck);

    m_certEdit = new QLineEdit;
    m_certEdit->setPlaceholderText(QStringLiteral("/path/to/certificate.pem"));
    m_certEdit->setToolTip(QStringLiteral(
        "Server certificate for HTTPS: an http listener serving TLS on its\n"
        "port, or an https:// DoH URL (the target must then trust the\n"
        "issuing CA). Paths are server-side only."));
    m_certEdit->setEnabled(false);
    form->addRow(QStringLiteral("TLS certificate"), m_certEdit);

    m_keyEdit = new QLineEdit;
    m_keyEdit->setPlaceholderText(QStringLiteral("/path/to/private.key"));
    m_keyEdit->setToolTip(QStringLiteral(
        "Server private key for the HTTPS certificate. Required together\n"
        "with the certificate; the key is never baked into payloads."));
    m_keyEdit->setEnabled(false);
    form->addRow(QStringLiteral("TLS key"), m_keyEdit);
    connect(m_dohUrlEdit, &QLineEdit::textChanged, this,
            [this](const QString &) { updateTlsControls(); });
    connect(m_tlsGenerateCheck, &QCheckBox::toggled, this, [this](bool checked) {
        // Checking generation clears the (hidden) path fields: they are
        // mutually exclusive, and stale text would otherwise trip the
        // validation error on a form the user cannot see.
        if (checked) {
            m_certEdit->clear();
            m_keyEdit->clear();
        }
        updateTlsControls();
    });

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
    const bool doh = kind == QLatin1String("doh");
    m_domainEdit->setEnabled(!smb && (kind == QLatin1String("dns") || doh));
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
    updateTlsControls();
}

void ListenerDialog::updateTlsControls()
{
    const QString kind = m_kindCombo->currentData().toString();
    const bool doh = kind == QLatin1String("doh");
    const bool http = kind == QLatin1String("http");
    const bool smb = kind == QLatin1String("smb");
    // DoH carries TLS only for an https:// advertised URL; an http
    // listener carries it always-or-never (the generate checkbox or the
    // cert/key pair - mutually exclusive, docs/protocol.md "HTTPS
    // listeners").
    const bool dohTls =
        doh && m_dohUrlEdit->text().trimmed().startsWith(
                   QStringLiteral("https://"), Qt::CaseInsensitive);
    const bool generating = http && m_tlsGenerateCheck->isChecked();
    const bool pathsVisible = (doh && dohTls) || (http && !generating);

    auto setFieldVisible = [this, smb](QWidget *field, bool visible) {
        field->setVisible(visible && !smb);
        if (m_form) {
            QWidget *label = m_form->labelForField(field);
            if (label) {
                label->setVisible(visible && !smb);
            }
        }
    };
    setFieldVisible(m_dohUrlEdit, doh);
    setFieldVisible(m_tlsGenerateCheck, http);
    setFieldVisible(m_certEdit, pathsVisible);
    setFieldVisible(m_keyEdit, pathsVisible);
    m_dohUrlEdit->setEnabled(doh);
    m_tlsGenerateCheck->setEnabled(http);
    m_certEdit->setEnabled(pathsVisible);
    m_keyEdit->setEnabled(pathsVisible);
    if (!doh && !http) {
        m_tlsGenerateCheck->setChecked(false);
        m_certEdit->clear();
        m_keyEdit->clear();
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
    m_dohUrlEdit->setText(listener.value(QStringLiteral("doh_url")).toString());
    m_certEdit->setText(listener.value(QStringLiteral("tls_cert")).toString());
    m_keyEdit->setText(listener.value(QStringLiteral("tls_key")).toString());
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
        m_dohUrlEdit, m_tlsGenerateCheck, m_certEdit, m_keyEdit, m_pipeEdit,
        m_sleepSpin, m_jitterSpin, m_notesEdit,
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
    if (kind == QLatin1String("dns") || kind == QLatin1String("doh")) {
        const QString domain = m_domainEdit->text().trimmed();
        if (domain.isEmpty() || domain.size() > 127 ||
            !QRegularExpression(QStringLiteral("^[A-Za-z0-9.-]+$"))
                 .match(domain)
                 .hasMatch()) {
            showError(QStringLiteral("DNS and DoH listeners require a domain "
                                     "(letters, digits, dot and dash, up to "
                                     "127 characters)."));
            return;
        }
    }
    if (kind == QLatin1String("doh")) {
        const QString urlText = m_dohUrlEdit->text().trimmed();
        const QUrl url(urlText);
        if (urlText.isEmpty() || !url.isValid() || url.host().isEmpty() ||
            url.hasQuery() || url.hasFragment() || !url.userInfo().isEmpty()) {
            showError(QStringLiteral("DoH URL must be an absolute http:// or "
                                     "https:// URL without userinfo, a query "
                                     "or a fragment."));
            return;
        }
        if (url.scheme() != QLatin1String("http") &&
            url.scheme() != QLatin1String("https")) {
            showError(QStringLiteral("DoH URL scheme must be http or https."));
            return;
        }
        const QString cert = m_certEdit->text().trimmed();
        const QString key = m_keyEdit->text().trimmed();
        if (url.scheme() == QLatin1String("https")) {
            if (cert.isEmpty() || key.isEmpty()) {
                showError(QStringLiteral("https:// DoH URLs require both a "
                                         "server certificate and private key."));
                return;
            }
        } else if (!cert.isEmpty() || !key.isEmpty()) {
            showError(QStringLiteral("http:// DoH URLs do not accept a TLS "
                                     "certificate or key."));
            return;
        }
    }
    if (kind == QLatin1String("http")) {
        // HTTPS is all-or-nothing per listener: generate a self-signed
        // pair, supply a cert/key pair, or stay plain (docs/protocol.md
        // "HTTPS listeners"). The server validates the pair itself.
        const bool generating = m_tlsGenerateCheck->isChecked();
        const QString cert = m_certEdit->text().trimmed();
        const QString key = m_keyEdit->text().trimmed();
        if (generating && (!cert.isEmpty() || !key.isEmpty())) {
            showError(QStringLiteral("Certificate generation and explicit "
                                     "certificate/key paths are mutually "
                                     "exclusive."));
            return;
        }
        if (!generating && cert.isEmpty() != key.isEmpty()) {
            showError(QStringLiteral("HTTPS needs both a server certificate "
                                     "and private key (or generation)."));
            return;
        }
    }
    // A wildcard host is a bind address, not a callback address: the
    // payload bakes it in and dials 0.0.0.0 / :: on the target (audit
    // §6.2). DoH is the exception — its separate doh_url is the advertised
    // callback endpoint. Confirm explicitly for the transports that do not
    // have one.
    if (kind != QLatin1String("smb") && kind != QLatin1String("doh") &&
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
    if (kind == QStringLiteral("dns") || kind == QStringLiteral("doh")) {
        // Only dns/doh listeners carry a zone; other rows keep whatever is
        // stored (PATCH ignores absent fields).
        fields.insert(QStringLiteral("domain"), m_domainEdit->text().trimmed());
    }
    if (kind == QLatin1String("doh")) {
        fields.insert(QStringLiteral("doh_url"), m_dohUrlEdit->text().trimmed());
        // Empty strings explicitly clear stale TLS fields when an existing
        // row's kind was somehow changed through the config-file path.
        fields.insert(QStringLiteral("tls_cert"), m_certEdit->text().trimmed());
        fields.insert(QStringLiteral("tls_key"), m_keyEdit->text().trimmed());
    }
    if (kind == QLatin1String("http")) {
        if (m_tlsGenerateCheck->isChecked()) {
            fields.insert(QStringLiteral("tls_generate"), true);
        } else {
            // Empty strings ride as absent: the API treats them as "no
            // TLS" (plain HTTP), so an untouched form stays minimal.
            fields.insert(QStringLiteral("tls_cert"), m_certEdit->text().trimmed());
            fields.insert(QStringLiteral("tls_key"), m_keyEdit->text().trimmed());
        }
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