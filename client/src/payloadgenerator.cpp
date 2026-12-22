#include "payloadgenerator.h"
#include "theme.h"

#include <QCheckBox>
#include <QComboBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QRegularExpression>
#include <QVariant>
#include <QVBoxLayout>

PayloadGeneratorDialog::PayloadGeneratorDialog(const QJsonArray &listeners,
                                               const QString &preselectListenerId,
                                               QWidget *parent)
    : QDialog(parent)
{
    setWindowTitle(QStringLiteral("Generate payload"));
    setModal(true);
    applyWindowFrame(this);

    auto *form = new QFormLayout;

    m_listenerCombo = new QComboBox;
    for (const QJsonValue &value : listeners) {
        const QJsonObject listener = value.toObject();
        QString label = QStringLiteral("%1 — %2:%3")
                            .arg(listener.value(QStringLiteral("name")).toString())
                            .arg(listener.value(QStringLiteral("host")).toString())
                            .arg(listener.value(QStringLiteral("port")).toInt());
        if (!listener.value(QStringLiteral("enabled")).toBool()) {
            label += QStringLiteral(" [disabled]");
        }
        // The whole record rides as item data: endpoint label, sleep/jitter
        // prefill and the enabled check all read from it.
        m_listenerCombo->addItem(label, QVariant::fromValue(listener));
    }
    form->addRow(QStringLiteral("Listener"), m_listenerCombo);

    m_endpointLabel = new QLabel;
    m_endpointLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_endpointLabel->setWordWrap(true);
    form->addRow(QString(), m_endpointLabel);

    m_archCombo = new QComboBox;
    m_archCombo->addItem(QStringLiteral("x64"), QStringLiteral("x64"));
    m_archCombo->addItem(QStringLiteral("x86"), QStringLiteral("x86"));
    form->addRow(QStringLiteral("Architecture"), m_archCombo);

    m_artifactCombo = new QComboBox;
    m_artifactCombo->addItem(QStringLiteral("exe — implant binary"),
                             QStringLiteral("exe"));
    m_artifactCombo->addItem(QStringLiteral("ps1 — PowerShell dropper (exe embedded)"),
                             QStringLiteral("ps1"));
    m_artifactCombo->addItem(QStringLiteral("bin — raw PIC blob (x64 only)"),
                             QStringLiteral("bin"));
    m_artifactCombo->setToolTip(QStringLiteral(
        "exe and ps1 build the same implant binary; the ps1 option wraps it\n"
        "in a self-contained PowerShell dropper script (base64-embedded)\n"
        "that decodes and runs the implant on the target. bin is the raw\n"
        "position-independent blob for manual-map / reflective loaders\n"
        "(x64 only - the server rejects other combinations)."));
    form->addRow(QStringLiteral("Artifact"), m_artifactCombo);

    m_sleepEdit = new QLineEdit;
    m_sleepEdit->setToolTip(QStringLiteral("beacon interval in seconds, 1-86400"));
    form->addRow(QStringLiteral("Sleep (s)"), m_sleepEdit);

    m_jitterEdit = new QLineEdit;
    m_jitterEdit->setToolTip(QStringLiteral("jitter percent, 0-100"));
    form->addRow(QStringLiteral("Jitter (%)"), m_jitterEdit);

    m_sleepTechCombo = new QComboBox;
    m_sleepTechCombo->addItem(QStringLiteral("win32 — Sleep()"),
                              QStringLiteral("win32"));
    m_sleepTechCombo->addItem(QStringLiteral("nt — NtDelayExecution (ntdll)"),
                              QStringLiteral("nt"));
    m_sleepTechCombo->addItem(QStringLiteral("sys — RtlGenSystemSleep (advapi32)"),
                              QStringLiteral("sys"));
    m_sleepTechCombo->addItem(QStringLiteral("ekko — ROP on a timer queue (x64)"),
                              QStringLiteral("ekko"));
    m_sleepTechCombo->addItem(QStringLiteral("zilean — ROP on registered waits (x64)"),
                              QStringLiteral("zilean"));
    m_sleepTechCombo->addItem(QStringLiteral("foliage — ROP on queued APCs (x64)"),
                              QStringLiteral("foliage"));
    m_sleepTechCombo->setToolTip(QStringLiteral(
        "Windows primitive the beacon sleeps through.\n"
        "win32/nt/sys are direct waits; ekko/zilean/foliage move the wait\n"
        "onto a delivery thread and run it through forged ROP chains that\n"
        "optionally encrypt the image while it waits (x64 only - x86 falls\n"
        "back to win32). Every technique degrades to Sleep() if its\n"
        "primitives are unavailable."));
    form->addRow(QStringLiteral("Sleep technique"), m_sleepTechCombo);

    m_sleepMaskCombo = new QComboBox;
    m_sleepMaskCombo->addItem(QStringLiteral("none — image stays readable"),
                              QStringLiteral("none"));
    m_sleepMaskCombo->addItem(QStringLiteral("xor — single-byte XOR"),
                              QStringLiteral("xor"));
    m_sleepMaskCombo->addItem(QStringLiteral("rc4 — SystemFunction032, fresh key per sleep"),
                              QStringLiteral("rc4"));
    m_sleepMaskCombo->addItem(QStringLiteral("aes — AES-256-CTR, fresh key per sleep"),
                              QStringLiteral("aes"));
    m_sleepMaskCombo->addItem(QStringLiteral("chacha20 — RFC 8439 stream, fresh key per sleep"),
                              QStringLiteral("chacha20"));
    m_sleepMaskCombo->addItem(QStringLiteral("salsa20 — 256-bit key stream, fresh key per sleep"),
                              QStringLiteral("salsa20"));
    m_sleepMaskCombo->setToolTip(QStringLiteral(
        "Encrypts the implant image in memory while it sleeps, so a memory\n"
        "dump taken mid-sleep shows an opaque blob (Havoc-style). The ROP\n"
        "techniques carry their own in-chain cipher of the same mode\n"
        "(rc4 runs the external SystemFunction032; the rest run an\n"
        "in-image cipher pass). Masking is skipped while a pivot listener\n"
        "or keylog session is running."));
    form->addRow(QStringLiteral("Sleep mask"), m_sleepMaskCombo);

    m_nameEdit = new QLineEdit;
    m_nameEdit->setPlaceholderText(
        QStringLiteral("empty = geode.exe / geode.ps1 (download file name)"));
    form->addRow(QStringLiteral("File name"), m_nameEdit);

    m_killDateEdit = new QLineEdit;
    m_killDateEdit->setPlaceholderText(
        QStringLiteral("YYYY-MM-DD (empty = no kill date)"));
    m_killDateEdit->setToolTip(
        QStringLiteral("The implant exits cleanly on/after this date\n"
                       "(UTC midnight, year 2000-2100) - no farewell "
                       "check-in,\nmatching Cobalt Strike's kill date."));
    form->addRow(QStringLiteral("Kill date"), m_killDateEdit);

    m_debugCheck = new QCheckBox;
    m_debugCheck->setToolTip(
        QStringLiteral("Bakes verbose stderr logging into the implant\n"
                       "(one line per protocol step: queries, retries, "
                       "task execution)."));
    form->addRow(QStringLiteral("Debug build"), m_debugCheck);

    auto *hint = new QLabel(QStringLiteral(
        "Queues the server-side build. The binary carries no agent identity: "
        "the agent record appears in the Agents tab when an implant first "
        "checks in with this payload."));
    hint->setWordWrap(true);
    form->addRow(hint);

    auto *buttons = new QHBoxLayout;
    buttons->addStretch(1);
    auto *generateButton = new QPushButton(QStringLiteral("Generate"));
    generateButton->setDefault(true);
    buttons->addWidget(generateButton);
    auto *cancelButton = new QPushButton(QStringLiteral("Cancel"));
    buttons->addWidget(cancelButton);

    auto *root = new QVBoxLayout(this);
    root->addLayout(form);
    root->addLayout(buttons);

    connect(m_listenerCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, &PayloadGeneratorDialog::onListenerChanged);
    connect(m_artifactCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, &PayloadGeneratorDialog::onArtifactChanged);
    connect(generateButton, &QPushButton::clicked, this,
            &PayloadGeneratorDialog::onGenerateClicked);
    connect(cancelButton, &QPushButton::clicked, this, &QDialog::reject);

    if (!preselectListenerId.isEmpty()) {
        for (int i = 0; i < m_listenerCombo->count(); i++) {
            const QJsonObject listener = m_listenerCombo->itemData(i).toJsonObject();
            if (listener.value(QStringLiteral("id")).toString() == preselectListenerId) {
                m_listenerCombo->setCurrentIndex(i);
                break;
            }
        }
    }
    onListenerChanged(m_listenerCombo->currentIndex());
}

void PayloadGeneratorDialog::onListenerChanged(int index)
{
    const QJsonObject listener = m_listenerCombo->itemData(index).toJsonObject();
    if (listener.isEmpty()) {
        m_endpointLabel->clear();
        return;
    }
    QString status;
    if (!listener.value(QStringLiteral("enabled")).toBool()) {
        status = QStringLiteral("disabled — re-enable it to generate");
    } else if (listener.contains(QStringLiteral("listening"))) {
        status =
            listener.value(QStringLiteral("listening")).toBool()
                ? QStringLiteral("socket up")
                : QStringLiteral("socket down");
    }
    m_endpointLabel->setText(
        QStringLiteral("callback: %1:%2%3")
            .arg(listener.value(QStringLiteral("host")).toString())
            .arg(listener.value(QStringLiteral("port")).toInt())
            .arg(status.isEmpty() ? QString() : QStringLiteral(" (%1)").arg(status)));
    // Prefill from the listener; empty fields would inherit the same values
    // server-side, but showing them makes the effective config visible.
    m_sleepEdit->setText(QString::number(listener.value(QStringLiteral("sleep")).toInt(30)));
    m_jitterEdit->setText(QString::number(listener.value(QStringLiteral("jitter")).toInt(20)));
}

void PayloadGeneratorDialog::onArtifactChanged(int index)
{
    Q_UNUSED(index);
    const bool bin =
        m_artifactCombo->currentData().toString() == QLatin1String("bin");
    // The PIC blob pipeline is x64-only (the binify step refuses non-PE32+
    // images), and the server rejects bin+x86 - mirror that here instead of
    // letting the user pick a combination the build would fail on. Qt's
    // QComboBox has no per-item enable API, so x86 is removed/restored.
    const int x86Index = m_archCombo->findData(QLatin1String("x86"));
    if (bin) {
        if (m_archCombo->currentData().toString() != QLatin1String("x64")) {
            m_archCombo->setCurrentIndex(0); // x64
        }
        if (x86Index >= 0) {
            m_archCombo->removeItem(x86Index);
        }
    } else if (x86Index < 0) {
        m_archCombo->addItem(QStringLiteral("x86"), QStringLiteral("x86"));
    }
    m_nameEdit->setPlaceholderText(bin
        ? QStringLiteral("empty = geode.bin (download file name)")
        : QStringLiteral("empty = geode.exe / geode.ps1 (download file name)"));
}

void PayloadGeneratorDialog::onGenerateClicked()
{
    const QJsonObject listener = m_listenerCombo->currentData().toJsonObject();
    if (listener.isEmpty() || !listener.value(QStringLiteral("enabled")).toBool()) {
        QMessageBox::warning(this, QStringLiteral("Generate payload"),
                             QStringLiteral("Select an enabled listener."));
        return;
    }

    // Optional timing overrides: an empty field inherits the listener's
    // value server-side. Non-empty input must parse and fall inside the
    // ranges ListenerDialog's spin boxes enforce (the server only requires
    // sleep > 0); keep the two dialogs in sync.
    const QString sleepText = m_sleepEdit->text().trimmed();
    if (!sleepText.isEmpty()) {
        bool ok = false;
        const int sleep = sleepText.toInt(&ok);
        if (!ok) {
            QMessageBox::warning(this, QStringLiteral("Generate payload"),
                                 QStringLiteral("Sleep must be a whole number."));
            return;
        }
        if (sleep < 1 || sleep > 86400) {
            QMessageBox::warning(this, QStringLiteral("Generate payload"),
                                 QStringLiteral(
                                     "Sleep must be between 1 and 86400 seconds."));
            return;
        }
    }

    const QString jitterText = m_jitterEdit->text().trimmed();
    if (!jitterText.isEmpty()) {
        bool ok = false;
        const int jitter = jitterText.toInt(&ok);
        if (!ok) {
            QMessageBox::warning(this, QStringLiteral("Generate payload"),
                                 QStringLiteral("Jitter must be a whole number."));
            return;
        }
        if (jitter < 0 || jitter > 100) {
            QMessageBox::warning(this, QStringLiteral("Generate payload"),
                                 QStringLiteral("Jitter must be 0-100."));
            return;
        }
    }

    // Mirror the server's kill-date validation (format + year range; the
    // server additionally rejects impossible calendar dates like Feb 30).
    const QString killDate = m_killDateEdit->text().trimmed();
    if (!killDate.isEmpty()) {
        static const QRegularExpression isoDate(
            QStringLiteral("^\\d{4}-\\d{2}-\\d{2}$"));
        if (!isoDate.match(killDate).hasMatch()) {
            QMessageBox::warning(this, QStringLiteral("Generate payload"),
                                 QStringLiteral("Kill date must be an ISO date (YYYY-MM-DD)."));
            return;
        }
        const int year = killDate.left(4).toInt();
        if (year < 2000 || year > 2100) {
            QMessageBox::warning(this, QStringLiteral("Generate payload"),
                                 QStringLiteral("Kill date year must be between 2000 and 2100."));
            return;
        }
    }

    accept();
}

QString PayloadGeneratorDialog::selectedListenerId() const
{
    return m_listenerCombo->currentData().toJsonObject()
        .value(QStringLiteral("id"))
        .toString();
}

QJsonObject PayloadGeneratorDialog::options() const
{
    QJsonObject options;
    options.insert(QStringLiteral("artifact"), m_artifactCombo->currentData().toString());
    options.insert(QStringLiteral("arch"), m_archCombo->currentData().toString());

    const QString sleep = m_sleepEdit->text().trimmed();
    if (!sleep.isEmpty()) {
        options.insert(QStringLiteral("sleep"), sleep.toInt());
    }
    const QString jitter = m_jitterEdit->text().trimmed();
    if (!jitter.isEmpty()) {
        options.insert(QStringLiteral("jitter"), jitter.toInt());
    }
    const QString name = m_nameEdit->text().trimmed();
    if (!name.isEmpty()) {
        options.insert(QStringLiteral("name"), name);
    }
    const QString killDate = m_killDateEdit->text().trimmed();
    if (!killDate.isEmpty()) {
        options.insert(QStringLiteral("kill_date"), killDate);
    }
    const QString sleepTech = m_sleepTechCombo->currentData().toString();
    if (sleepTech != QLatin1String("win32")) {
        options.insert(QStringLiteral("sleep_tech"), sleepTech);
    }
    const QString sleepMask = m_sleepMaskCombo->currentData().toString();
    if (sleepMask != QLatin1String("none")) {
        options.insert(QStringLiteral("sleep_mask"), sleepMask);
    }
    if (m_debugCheck->isChecked()) {
        options.insert(QStringLiteral("debug"), true);
    }
    return options;
}