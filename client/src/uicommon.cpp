#include "uicommon.h"
#include "palette.h"

#include <QDialog>
#include <QDialogButtonBox>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>

bool requireConnection(const ShowStatusMessage &show, bool configured)
{
    if (!configured) {
        show(QStringLiteral("connect first"), kStatusGuardMs);
    }
    return configured;
}

bool requireSelection(const ShowStatusMessage &show, bool selected,
                      const QString &what)
{
    if (!selected) {
        show(QStringLiteral("select %1 first").arg(what), kStatusGuardMs);
    }
    return selected;
}

bool confirmDestructive(QWidget *parent, const QString &title,
                        const QString &message)
{
    return QMessageBox::question(parent, title, message,
                                 QMessageBox::Yes | QMessageBox::No,
                                 QMessageBox::No) == QMessageBox::Yes;
}

void showTableEmptyState(QTableWidget *table, const QString &text)
{
    auto *hint = new QTableWidgetItem(text);
    hint->setFlags(Qt::ItemIsEnabled); // not selectable, not editable
    hint->setTextAlignment(Qt::AlignCenter);
    table->setRowCount(1);
    table->setItem(0, 0, hint);
    table->setSpan(0, 0, 1, table->columnCount());
}

QLabel *showCenteredEmptyState(QWidget *widget, const QString &text,
                               const QString &objectName)
{
    auto *hint = new QLabel(text);
    hint->setAlignment(Qt::AlignCenter);
    hint->setObjectName(objectName);
    auto *layout = new QVBoxLayout(widget);
    layout->addStretch(1);
    layout->addWidget(hint, 0, Qt::AlignCenter);
    layout->addStretch(1);
    return hint;
}

QDialogButtonBox *makeOkCancelBox(QDialog *dialog, const QString &okText)
{
    auto *box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel,
                                     dialog);
    QPushButton *ok = box->button(QDialogButtonBox::Ok);
    if (!okText.isEmpty()) {
        ok->setText(okText);
    }
    ok->setDefault(true);
    // Cancel (the box's reject role) closes the dialog; the accepted()
    // wiring is deliberately left to the caller — see the header.
    QObject::connect(box, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
    return box;
}

QLabel *makeDialogErrorLabel(QWidget *parent)
{
    auto *label = new QLabel(parent);
    label->setObjectName(QStringLiteral("dialogError"));
    label->setWordWrap(true);
    label->setVisible(false);
    // The red rides the shared palette — the same constant the theme
    // interpolates into QLabel#loginError — so an inline dialog error
    // matches the login dialog's styling from one source without a
    // second QSS rule.
    label->setStyleSheet(QStringLiteral("color: %1;").arg(palette::kRed.name()));
    return label;
}
