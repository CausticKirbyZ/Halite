#pragma once

#include <QDialog>
#include <QJsonObject>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QSpinBox;

/*
 * Modal dialog for creating or editing a listener — the named callback
 * endpoint implants check into. Create mode starts from sensible defaults;
 * edit mode (setListener) prefills from the existing record. fields()
 * returns the JSON body for POST /api/v1/listeners or
 * PATCH /api/v1/listeners/:id.
 */
class ListenerDialog : public QDialog
{
    Q_OBJECT
public:
    explicit ListenerDialog(QWidget *parent = nullptr);

    void setListener(const QJsonObject &listener);
    QJsonObject fields() const;

private slots:
    void onOkClicked();

private:
    // Shows *message* in the inline field-validation label (created by
    // makeDialogErrorLabel) — the presentation the policy in uicommon.h
    // requires for field-level problems.
    void showError(const QString &message);

    QLineEdit *m_nameEdit = nullptr;
    QComboBox *m_kindCombo = nullptr;
    QLineEdit *m_hostEdit = nullptr;
    QSpinBox *m_portSpin = nullptr;
    QLineEdit *m_domainEdit = nullptr;
    QSpinBox *m_sleepSpin = nullptr;
    QSpinBox *m_jitterSpin = nullptr;
    QCheckBox *m_enabledCheck = nullptr;
    QPlainTextEdit *m_notesEdit = nullptr;
    QLabel *m_errorLabel = nullptr;
};