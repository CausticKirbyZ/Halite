#include "hostingdialog.h"
#include "uicommon.h"
#include "windowframe.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QRegularExpression>
#include <QSpinBox>
#include <QVBoxLayout>

HostingDialog::HostingDialog(QWidget *parent, const QStringList &bindAddresses)
    : QDialog(parent)
{
    setModal(true);
    frameDialog(this, QStringLiteral("Payload hosting"));

    auto *form = new QFormLayout;

    m_enabledCheck = new QCheckBox(QStringLiteral("serve payloads over HTTP"));
    m_enabledCheck->setToolTip(QStringLiteral(
        "Bind the payload-hosting socket on its own address/port. Toggling\n"
        "this — or changing the bind address or port — rebinds it; the\n"
        "state persists across server restarts."));
    form->addRow(QString(), m_enabledCheck);

    m_bindCombo = new QComboBox;
    m_bindCombo->setEditable(true);
    // The server-provided list is the dropdown's source of truth; the
    // static fallback covers a not-yet-loaded or failed fetch. The field
    // stays editable either way — the list is a convenience, not a
    // whitelist.
    m_bindCombo->addItems(bindAddresses.isEmpty() ? fallbackBindAddresses()
                                                  : bindAddresses);
    m_bindCombo->setCurrentText(QStringLiteral("127.0.0.1"));
    m_bindCombo->setToolTip(QStringLiteral(
        "Address the hosting socket binds to (independent of the main\n"
        "server's bind). The dropdown lists the bind addresses\n"
        "the server reports (fetched on connect); a hostname or other\n"
        "bind address can still be typed. Changing it rebinds the socket."));
    form->addRow(QStringLiteral("Bind"), m_bindCombo);

    m_portSpin = new QSpinBox;
    m_portSpin->setRange(1, 65535);
    m_portSpin->setValue(8080);
    m_portSpin->setToolTip(QStringLiteral(
        "Port the hosting socket binds to. Changing it while serving\n"
        "rebinds onto the new port."));
    form->addRow(QStringLiteral("Port"), m_portSpin);

    m_pathEdit = new QLineEdit(QStringLiteral("/payloads"));
    m_pathEdit->setPlaceholderText(QStringLiteral("/payloads"));
    m_pathEdit->setToolTip(QStringLiteral(
        "URL path requests must hit. Letters, digits, dot, slash, dash and\n"
        "underscore, up to 128 characters. Changing it needs no rebind."));
    form->addRow(QStringLiteral("URL path"), m_pathEdit);

    m_tokenEdit = new QLineEdit;
    m_tokenEdit->setPlaceholderText(QStringLiteral("empty = open access"));
    m_tokenEdit->setToolTip(QStringLiteral(
        "When set, requests must present this value as ?token= (401\n"
        "otherwise). Empty leaves the surface open to anyone who can\n"
        "reach the port. Changing it needs no rebind."));
    form->addRow(QStringLiteral("Token"), m_tokenEdit);

    m_urlPreview = new QLineEdit;
    m_urlPreview->setReadOnly(true);
    m_urlPreview->setToolTip(QStringLiteral(
        "Example download URL for a payload — the same bytes the Payloads\n"
        "tab's Download action serves."));
    form->addRow(QStringLiteral("URL"), m_urlPreview);

    // Every field edit refreshes the preview. An editable combo fires
    // editTextChanged for typed text and currentTextChanged for
    // selection changes; both feed the preview (idempotent).
    connect(m_portSpin, QOverload<int>::of(&QSpinBox::valueChanged), this,
            &HostingDialog::updateUrlPreview);
    connect(m_bindCombo, QOverload<const QString &>::of(&QComboBox::currentTextChanged), this,
            &HostingDialog::updateUrlPreview);
    connect(m_bindCombo, &QComboBox::editTextChanged, this,
            &HostingDialog::updateUrlPreview);
    connect(m_pathEdit, &QLineEdit::textChanged, this,
            &HostingDialog::updateUrlPreview);
    connect(m_tokenEdit, &QLineEdit::textChanged, this,
            &HostingDialog::updateUrlPreview);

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
    connect(box, &QDialogButtonBox::accepted, this, &HostingDialog::onOkClicked);

    // The example URL is longer than the other fields. Start wide enough
    // that the read-only preview is usable without a manual resize.
    resize(720, sizeHint().height());
}

void HostingDialog::setHosting(const QJsonObject &hosting, const QString &previewHost)
{
    m_previewHost = previewHost.isEmpty() ? QStringLiteral("server") : previewHost;
    m_enabledCheck->setChecked(hosting.value(QStringLiteral("enabled")).toBool());
    m_bindCombo->setCurrentText(
        hosting.value(QStringLiteral("bind")).toString(QStringLiteral("127.0.0.1")));
    m_portSpin->setValue(hosting.value(QStringLiteral("port")).toInt(8080));
    m_pathEdit->setText(
        hosting.value(QStringLiteral("path")).toString(QStringLiteral("/payloads")));
    m_tokenEdit->setText(hosting.value(QStringLiteral("token")).toString());
    updateUrlPreview();
}

void HostingDialog::updateUrlPreview()
{
    // The preview shows EXACTLY what fields() will save (audit §6.13):
    // the same trailing-slash normalization, and the token's raw bytes
    // (the old preview trimmed it, so a credential with boundary
    // whitespace previewed differently from what got stored).
    QString path = m_pathEdit->text();
    while (path.size() > 1 && path.endsWith(QLatin1Char('/'))) {
        path.chop(1);
    }
    QString host = reachableHost();
    if (host.contains(QLatin1Char(':')) && !host.startsWith(QLatin1Char('['))) {
        host = QStringLiteral("[%1]").arg(host);
    }
    QString url = QStringLiteral("http://%1:%2%3?payload_id=<id>")
                      .arg(host)
                      .arg(m_portSpin->value())
                      .arg(path);
    const QString token = m_tokenEdit->text();
    if (!token.isEmpty()) {
        url += QLatin1Char('&') + QStringLiteral("token=") + token;
    }
    m_urlPreview->setText(url);
}

QString HostingDialog::reachableHost() const
{
    const QString bind = m_bindCombo->currentText().trimmed();
    // Show the address the operator actually configured, including
    // wildcard binds. The connected host is only a fallback for an empty
    // field; substituting it for 0.0.0.0 made the preview appear stale.
    return bind.isEmpty() ? m_previewHost : bind;
}

void HostingDialog::onOkClicked()
{
    if (m_bindCombo->currentText().trimmed().isEmpty()) {
        showError(QStringLiteral("Bind address must not be empty."));
        return;
    }
    const QString path = m_pathEdit->text();
    if (path.isEmpty() || !path.startsWith(QLatin1Char('/')) || path.size() > 128 ||
        !QRegularExpression(QStringLiteral("^[A-Za-z0-9._/-]+$"))
              .match(path)
              .hasMatch()) {
        showError(QStringLiteral("URL path must start with / and may only "
                                 "contain letters, digits, dot, slash, dash, "
                                 "underscore (max 128 characters)."));
        return;
    }
    // A wildcard bind with no token exposes the surface to everyone who
    // can reach the port (audit §6.13): the server accepts the
    // combination, so make the operator confirm it explicitly.
    const QString bind = m_bindCombo->currentText().trimmed();
    if ((bind == QLatin1String("0.0.0.0") || bind == QLatin1String("::")) &&
        m_tokenEdit->text().isEmpty() &&
        !confirmDestructive(
            this, QStringLiteral("Open payload hosting"),
            QStringLiteral("Bind on %1 with an EMPTY token: anyone who can "
                           "reach the port can download the built payloads. "
                           "Continue?")
                .arg(bind))) {
        return;
    }
    accept();
}

void HostingDialog::showError(const QString &message)
{
    // Inline, not modal: field-level problems belong in the form (the
    // policy in uicommon.h).
    m_errorLabel->setText(message);
    m_errorLabel->setVisible(true);
}

QJsonObject HostingDialog::fields() const
{
    QJsonObject fields;
    fields.insert(QStringLiteral("enabled"), m_enabledCheck->isChecked());
    fields.insert(QStringLiteral("bind"), m_bindCombo->currentText().trimmed());
    fields.insert(QStringLiteral("port"), m_portSpin->value());
    // Mirror the server's normalization: trailing slashes are dropped
    // (the leading "/" stays), so the cached settings match what the
    // handler matches against. The preview applies the SAME
    // normalization (audit §6.13: the old preview showed the raw
    // entered path, so "/drop/" previewed a URL that 404'd after save).
    QString path = m_pathEdit->text();
    while (path.size() > 1 && path.endsWith(QLatin1Char('/'))) {
        path.chop(1);
    }
    fields.insert(QStringLiteral("path"), path);
    // The token's BYTES ride unchanged (audit §6.13): the server does
    // not trim it and treats only the empty string as open access, so
    // trimming here turned a whitespace-bounded credential into a
    // different one — or, whitespace-only, into open access.
    fields.insert(QStringLiteral("token"), m_tokenEdit->text());
    return fields;
}