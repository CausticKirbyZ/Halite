#include "hostlanghighlighter.h"
#include "jinjahighlighter.h"
#include "loadereditor.h"
#include "uicommon.h"
#include "windowframe.h"

#include <QDialogButtonBox>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QVBoxLayout>
#include <QHBoxLayout>

LoaderEditorDialog::LoaderEditorDialog(const QJsonArray &variables,
                                       const QString &name,
                                       const QString &kind,
                                       const QString &body,
                                       QWidget *parent)
    : QDialog(parent)
{
    setModal(true);
    frameDialog(this, name.isEmpty() ? QStringLiteral("New loader template")
                                     : QStringLiteral("Edit loader template"));
    resize(900, 600);

    auto *form = new QFormLayout;
    m_nameEdit = new QLineEdit;
    m_nameEdit->setText(name);
    m_nameEdit->setPlaceholderText(QStringLiteral("template name"));
    // Docs/Variables ride on the name row itself: the separate buttons row
    // cost vertical space the body editor needs more.
    auto *nameRow = new QHBoxLayout;
    nameRow->addWidget(m_nameEdit, 1);
    auto *docsButton = new QPushButton(QStringLiteral("Docs…"));
    docsButton->setToolTip(QStringLiteral("Template language notes and variables"));
    auto *variablesButton = new QPushButton(QStringLiteral("Variables"));
    variablesButton->setToolTip(QStringLiteral("Show/hide the payload variable sidebar"));
    nameRow->addWidget(docsButton);
    nameRow->addWidget(variablesButton);
    form->addRow(QStringLiteral("Name"), nameRow);

    m_kindEdit = new QLineEdit;
    m_kindEdit->setText(kind);
    m_kindEdit->setPlaceholderText(QStringLiteral("ps1"));
    m_kindEdit->setToolTip(QStringLiteral(
        "Target script extension (1-10 lowercase letters/digits): the "
        "rendered download's file name ends in .<kind>. ps1, hta, vba, ... "
        "need no code change."));
    form->addRow(QStringLiteral("Kind"), m_kindEdit);

    auto *root = new QVBoxLayout(this);
    root->addLayout(form);

    // Body editor + the on-demand variable sidebar beside it.
    auto *editRow = new QHBoxLayout;
    m_bodyEdit = new QPlainTextEdit;
    m_bodyEdit->setPlainText(body);
    m_bodyEdit->setPlaceholderText(QStringLiteral(
        "Crinja/Jinja template. {{ payload.base64 }} embeds the blob; "
        "see Docs and Variables."));
    // Two highlighting layers on the template body (tied to the document's
    // lifetime): the host language first, then Crinja/Jinja on top so its
    // spans win wherever they overlap. The language layer follows Kind.
    m_langHighlighter = new HostLangHighlighter(m_bodyEdit->document());
    new CrinjaHighlighter(m_bodyEdit->document());
    m_langHighlighter->setHostLang(HostLangHighlighter::forKind(kind));
    connect(m_kindEdit, &QLineEdit::textChanged, this, [this](const QString &text) {
        m_langHighlighter->setHostLang(HostLangHighlighter::forKind(text));
    });
    editRow->addWidget(m_bodyEdit, 1);

    m_variablesList = new QListWidget;
    m_variablesList->setToolTip(QStringLiteral(
        "Payload variables the server exposes to templates. "
        "Double-click to insert at the cursor."));
    m_variablesList->setVisible(false); // on demand, per the editor policy
    for (const QJsonValue &value : variables) {
        const QJsonObject variable = value.toObject();
        auto *item = new QListWidgetItem(variable.value(QStringLiteral("name")).toString());
        item->setToolTip(variable.value(QStringLiteral("description")).toString());
        m_variablesList->addItem(item);
    }
    editRow->addWidget(m_variablesList);
    root->addLayout(editRow, 1);

    connect(m_variablesList, &QListWidget::itemDoubleClicked,
            this, &LoaderEditorDialog::insertVariable);

    connect(docsButton, &QPushButton::clicked, this, &LoaderEditorDialog::showDocs);
    connect(variablesButton, &QPushButton::clicked, this, &LoaderEditorDialog::toggleVariables);

    // Field-level validation errors render inline (policy in uicommon.h).
    m_errorLabel = makeDialogErrorLabel(this);
    root->addWidget(m_errorLabel);

    auto *box = makeOkCancelBox(this, QStringLiteral("Save"));
    root->addWidget(box);
    connect(box, &QDialogButtonBox::accepted, this, &LoaderEditorDialog::onSaveClicked);
}

void LoaderEditorDialog::toggleVariables()
{
    m_variablesList->setVisible(!m_variablesList->isVisible());
}

void LoaderEditorDialog::insertVariable(QListWidgetItem *item)
{
    if (!item) {
        return;
    }
    m_bodyEdit->insertPlainText(QStringLiteral("{{ %1 }}").arg(item->text()));
    m_bodyEdit->setFocus();
}

void LoaderEditorDialog::showDocs()
{
    const QString notes = QStringLiteral(
        "Loader templates render with Crinja (Jinja2 syntax) around a bin\n"
        "payload's PIC blob.\n\n"
        "Syntax quick reference:\n"
        "  {{ payload.base64 }}        print a variable\n"
        "  {% if payload.size > 1000 %}...{% endif %}\n"
        "  {% for x in items %}...{% endfor %}\n"
        "  {{ value | upper }}         filters\n\n"
        "Notes:\n"
        "  - Only bin payloads render; exe payloads stay direct-execution.\n"
        "  - Rendered output uses CRLF line endings for Windows script hosts.\n"
        "  - Hosting: GET /payloads?payload_id=<id>&loader_id=<loader id>\n"
        "  - Download API: /api/v1/payloads/<id>/download?loader_id=<loader id>\n\n"
        "Variables available to the template (also in the Variables sidebar):\n");

    QDialog docs(this);
    frameDialog(&docs, QStringLiteral("Loader template docs"));
    auto *text = new QPlainTextEdit;
    text->setReadOnly(true);
    QString content = notes;
    // The variable list rides from the server (single source of truth); the
    // sidebar shows the same rows with their descriptions.
    const auto variables = m_variablesList->count();
    for (int i = 0; i < variables; ++i) {
        const auto *item = m_variablesList->item(i);
        content += QStringLiteral("  %1 — %2\n")
                       .arg(item->text(), item->toolTip());
    }
    text->setPlainText(content);
    auto *layout = new QVBoxLayout(&docs);
    layout->addWidget(text);
    docs.resize(640, 480);
    docs.exec();
}

QJsonObject LoaderEditorDialog::fields() const
{
    QJsonObject fields;
    fields.insert(QStringLiteral("name"), m_nameEdit->text().trimmed());
    fields.insert(QStringLiteral("kind"), m_kindEdit->text().trimmed());
    fields.insert(QStringLiteral("body"), m_bodyEdit->toPlainText());
    return fields;
}

void LoaderEditorDialog::onSaveClicked()
{
    if (m_nameEdit->text().trimmed().isEmpty()) {
        showError(QStringLiteral("Name is required."));
        return;
    }
    const QString kind = m_kindEdit->text().trimmed();
    static const QRegularExpression kindRe(
        QStringLiteral("^[a-z0-9]{1,10}$"));
    if (!kindRe.match(kind).hasMatch()) {
        showError(QStringLiteral(
            "Kind must be 1-10 lowercase letters/digits (the file extension)."));
        return;
    }
    if (m_bodyEdit->toPlainText().isEmpty()) {
        showError(QStringLiteral("Template body is required."));
        return;
    }
    accept();
}

void LoaderEditorDialog::showError(const QString &message)
{
    m_errorLabel->setText(message);
    m_errorLabel->setVisible(true);
}
