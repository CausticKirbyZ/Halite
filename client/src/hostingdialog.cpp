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

HostingDialog::HostingDialog(QWidget *parent)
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
    m_bindCombo->addItems({QStringLiteral("127.0.0.1"), QStringLiteral("0.0.0.0")});
    m_bindCombo->setCurrentText(QStringLiteral("127.0.0.1"));
    m_bindCombo->setToolTip(QStringLiteral(
        "Address the hosting socket binds to (independent of the main\n"
        "server's bind). 127.0.0.1 = this machine only; 0.0.0.0 = all\n"
        "interfaces, to serve over the network. Any other address the\n"
        "server can bind can be typed in. Changing it rebinds the socket."));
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
    QString path = m_pathEdit->text().trimmed();
    if (path.isEmpty()) {
        path = QStringLiteral("/payloads");
    }
    QString url = QStringLiteral("http://%1:%2%3?payload_id=<id>")
                      .arg(reachableHost())
                      .arg(m_portSpin->value())
                      .arg(path);
    const QString token = m_tokenEdit->text().trimmed();
    if (!token.isEmpty()) {
        url += QStringLiteral("&token=") + token;
    }
    m_urlPreview->setText(url);
}

QString HostingDialog::reachableHost() const
{
    const QString bind = m_bindCombo->currentText().trimmed();
    if (bind.isEmpty() || bind == QLatin1String("0.0.0.0") || bind == QLatin1String("::")) {
        return m_previewHost;
    }
    return bind;
}

void HostingDialog::onOkClicked()
{
    if (m_bindCombo->currentText().trimmed().isEmpty()) {
        showError(QStringLiteral("Bind address must not be empty."));
        return;
    }
    const QString path = m_pathEdit->text().trimmed();
    if (path.isEmpty() || !path.startsWith(QLatin1Char('/')) || path.size() > 128 ||
        !QRegularExpression(QStringLiteral("^[A-Za-z0-9._/-]+$"))
              .match(path)
              .hasMatch()) {
        showError(QStringLiteral("URL path must start with / and may only "
                                 "contain letters, digits, dot, slash, dash, "
                                 "underscore (max 128 characters)."));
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
    // handler matches against.
    QString path = m_pathEdit->text().trimmed();
    while (path.size() > 1 && path.endsWith(QLatin1Char('/'))) {
        path.chop(1);
    }
    fields.insert(QStringLiteral("path"), path);
    fields.insert(QStringLiteral("token"), m_tokenEdit->text().trimmed());
    return fields;
}