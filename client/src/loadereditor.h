#pragma once

#include <QDialog>
#include <QJsonArray>
#include <QJsonObject>

class QLineEdit;
class QPlainTextEdit;
class QListWidget;
class QListWidgetItem;
class QLabel;
class HostLangHighlighter;

/*
 * Modal editor for a stored loader template (docs/protocol.md "Loaders"):
 * name + kind + the Crinja/Jinja body. The Docs button shows the template
 * language notes; the Variables button reveals an on-demand sidebar listing
 * the payload variables the server exposes — double-click one to insert it
 * at the cursor.
 */
class LoaderEditorDialog : public QDialog
{
    Q_OBJECT
public:
    LoaderEditorDialog(const QJsonArray &variables,
                       const QString &name = QString(),
                       const QString &kind = QString(),
                       const QString &body = QString(),
                       QWidget *parent = nullptr);

    // JSON body for POST/PUT /api/v1/loaders.
    QJsonObject fields() const;

private slots:
    void onSaveClicked();
    void showDocs();
    void toggleVariables();
    void insertVariable(QListWidgetItem *item);

private:
    // Inline, not modal: field-level problems belong in the form (the
    // policy in uicommon.h).
    void showError(const QString &message);

    QLineEdit *m_nameEdit = nullptr;
    QLineEdit *m_kindEdit = nullptr;
    QPlainTextEdit *m_bodyEdit = nullptr;
    QListWidget *m_variablesList = nullptr;
    QLabel *m_errorLabel = nullptr;
    // Host-language layer under the Jinja one, follows the Kind field.
    HostLangHighlighter *m_langHighlighter = nullptr;
};
