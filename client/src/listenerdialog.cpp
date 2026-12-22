#include "listenerdialog.h"
#include "theme.h"

#include <QCheckBox>
#include <QComboBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QSpinBox>
#include <QVBoxLayout>

ListenerDialog::ListenerDialog(QWidget *parent)
    : QDialog(parent)
{
    setWindowTitle(QStringLiteral("Listener"));
    setModal(true);
    applyWindowFrame(this);

    auto *form = new QFormLayout;

    m_nameEdit = new QLineEdit;
    m_nameEdit->setPlaceholderText(QStringLiteral("unique name"));
    form->addRow(QStringLiteral("Name"), m_nameEdit);

    m_kindCombo = new QComboBox;
    m_kindCombo->addItem(QStringLiteral("http"), QStringLiteral("http"));
    m_kindCombo->addItem(QStringLiteral("tcp — raw socket, no HTTP"), QStringLiteral("tcp"));
    m_kindCombo->addItem(QStringLiteral("dns — TXT-query beacon"), QStringLiteral("dns"));
    m_kindCombo->setToolTip(QStringLiteral(
        "http: implants check in over HTTP(S) on the port below.\n"
        "tcp:  implants check in over a raw TCP socket — bare Halite frames,\n"
        "no HTTP parsing (lower overhead, same binary wire).\n"
        "dns:  implants beacon with chunked DNS TXT queries (UDP); a\n"
        "zone domain is required and baked into the payload."));
    form->addRow(QStringLiteral("Transport"), m_kindCombo);

    m_hostEdit = new QLineEdit(QStringLiteral("0.0.0.0"));
    m_hostEdit->setToolTip(QStringLiteral(
        "Callback address implants connect to (baked into the payload).\n"
        "For dns listeners this is the nameserver address. Letters, digits,\n"
        "dot, dash and underscore only."));
    form->addRow(QStringLiteral("Host"), m_hostEdit);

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
    connect(m_kindCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this,
            [this](int) {
                m_domainEdit->setEnabled(m_kindCombo->currentData().toString() ==
                                         QStringLiteral("dns"));
            });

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

    auto *buttons = new QHBoxLayout;
    buttons->addStretch(1);
    auto *okButton = new QPushButton(QStringLiteral("OK"));
    okButton->setDefault(true);
    buttons->addWidget(okButton);
    auto *cancelButton = new QPushButton(QStringLiteral("Cancel"));
    buttons->addWidget(cancelButton);

    auto *root = new QVBoxLayout(this);
    root->addLayout(form);
    root->addLayout(buttons);

    connect(okButton, &QPushButton::clicked, this, &ListenerDialog::onOkClicked);
    connect(cancelButton, &QPushButton::clicked, this, &QDialog::reject);
}

void ListenerDialog::setListener(const QJsonObject &listener)
{
    setWindowTitle(QStringLiteral("Edit listener"));
    m_nameEdit->setText(listener.value(QStringLiteral("name")).toString());
    const QString kind = listener.value(QStringLiteral("kind")).toString(QStringLiteral("http"));
    const int kindIndex = m_kindCombo->findData(kind);
    m_kindCombo->setCurrentIndex(kindIndex >= 0 ? kindIndex : 0);
    m_domainEdit->setText(listener.value(QStringLiteral("domain")).toString());
    m_hostEdit->setText(listener.value(QStringLiteral("host")).toString());
    m_portSpin->setValue(listener.value(QStringLiteral("port")).toInt(4444));
    m_sleepSpin->setValue(listener.value(QStringLiteral("sleep")).toInt(30));
    m_jitterSpin->setValue(listener.value(QStringLiteral("jitter")).toInt(20));
    m_enabledCheck->setChecked(listener.value(QStringLiteral("enabled")).toBool());
    m_notesEdit->setPlainText(listener.value(QStringLiteral("notes")).toString());
}

void ListenerDialog::onOkClicked()
{
    if (m_nameEdit->text().trimmed().isEmpty()) {
        QMessageBox::warning(this, QStringLiteral("Listener"),
                             QStringLiteral("Name is required."));
        return;
    }
    const QString host = m_hostEdit->text().trimmed();
    if (!QRegularExpression(QStringLiteral("^[A-Za-z0-9._-]+$"))
             .match(host)
             .hasMatch()) {
        QMessageBox::warning(
            this, QStringLiteral("Listener"),
            QStringLiteral("Host may only contain letters, digits, dot, dash, "
                           "underscore."));
        return;
    }
    if (m_kindCombo->currentData().toString() == QStringLiteral("dns")) {
        const QString domain = m_domainEdit->text().trimmed();
        if (domain.isEmpty() || domain.size() > 127 ||
            !QRegularExpression(QStringLiteral("^[A-Za-z0-9.-]+$"))
                 .match(domain)
                 .hasMatch()) {
            QMessageBox::warning(
                this, QStringLiteral("Listener"),
                QStringLiteral("DNS listeners require a domain (letters, digits, "
                               "dot and dash, up to 127 characters)."));
            return;
        }
    }
    accept();
}

QJsonObject ListenerDialog::fields() const
{
    QJsonObject fields;
    fields.insert(QStringLiteral("name"), m_nameEdit->text().trimmed());
    const QString kind = m_kindCombo->currentData().toString();
    fields.insert(QStringLiteral("kind"), kind);
    fields.insert(QStringLiteral("host"), m_hostEdit->text().trimmed());
    fields.insert(QStringLiteral("port"), m_portSpin->value());
    if (kind == QStringLiteral("dns")) {
        // Only dns listeners carry a zone; http rows keep whatever is
        // stored (PATCH ignores absent fields).
        fields.insert(QStringLiteral("domain"), m_domainEdit->text().trimmed());
    }
    fields.insert(QStringLiteral("sleep"), m_sleepSpin->value());
    fields.insert(QStringLiteral("jitter"), m_jitterSpin->value());
    fields.insert(QStringLiteral("enabled"), m_enabledCheck->isChecked());
    fields.insert(QStringLiteral("notes"), m_notesEdit->toPlainText());
    return fields;
}