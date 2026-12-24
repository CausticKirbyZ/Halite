#pragma once

#include <QJsonArray>
#include <QDialog>
#include <QJsonObject>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;

/*
 * Modal dialog for the listener-first payload flow: pick the listener whose
 * endpoint the implant calls back to, then optionally override the beacon
 * timing and naming. Host/port are inherited from the listener (the server
 * snapshots them onto the payload record). The build carries no agent
 * identity — the agent record appears when an implant first checks in with
 * the payload.
 */
class PayloadGeneratorDialog : public QDialog
{
    Q_OBJECT
public:
    PayloadGeneratorDialog(const QJsonArray &listeners,
                           const QString &preselectListenerId = QString(),
                           QWidget *parent = nullptr);

    QString selectedListenerId() const;
    // JSON body for POST /api/v1/listeners/:id/payloads — only set fields.
    QJsonObject options() const;

private slots:
    void onListenerChanged(int index);
    void onArtifactChanged(int index);
    void onGenerateClicked();

private:
    // Shows *message* in the inline field-validation label (created by
    // makeDialogErrorLabel) — the presentation the policy in uicommon.h
    // requires for field-level problems.
    void showError(const QString &message);

    QComboBox *m_listenerCombo = nullptr;
    QLabel *m_endpointLabel = nullptr;
    QComboBox *m_archCombo = nullptr;
    QComboBox *m_artifactCombo = nullptr;
    QLineEdit *m_sleepEdit = nullptr;
    QLineEdit *m_jitterEdit = nullptr;
    QComboBox *m_sleepTechCombo = nullptr;
    QComboBox *m_sleepMaskCombo = nullptr;
    QLineEdit *m_nameEdit = nullptr;
    QLineEdit *m_killDateEdit = nullptr;
    QCheckBox *m_debugCheck = nullptr;
    QLabel *m_errorLabel = nullptr;
};