#include "profileeditor.h"

#include "uicommon.h"

#include <QCheckBox>
#include <QComboBox>
#include <QFormLayout>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRandomGenerator>
#include <QScrollArea>
#include <QSpinBox>
#include <QTabWidget>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>
#include <QWidget>

namespace
{

// The five check-in components in canonical order (docs/protocol.md
// "Mapped check-ins vs. whole-frame mode") — the order shared slots
// pack into, and the order the editor emits them.
const QStringList kMappingComponents = {
    QStringLiteral("identity"), QStringLiteral("os_info"),
    QStringLiteral("results"),  QStringLiteral("uploads"),
    QStringLiteral("relays"),
};

// The decimal CI tags each component key may ALSO be written as
// (docs/protocol.md: "component keys may be names or decimal CI tags
// (`"16"` -> uploads)"). The editor only looked the canonical names up,
// so a valid tag-keyed mapping collapsed to default body/raw/false rows
// on re-emission (audit §4.1). Parallel to kMappingComponents.
const QStringList kMappingComponentTags[] = {
    {QStringLiteral("1"), QStringLiteral("2"), QStringLiteral("3")}, // identity
    {QStringLiteral("4")},                                          // os_info
    {QStringLiteral("32")},                                         // results
    {QStringLiteral("16")},                                         // uploads
    {QStringLiteral("64")},                                         // relays
};

// The component's mapping entry under its name OR any of its decimal CI
// tags. Undefined when neither is present.
static QJsonValue mappingComponentValue(const QJsonObject &checkin,
                                        const QString &name,
                                        const QStringList &tags)
{
    QJsonValue value = checkin.value(name);
    if (!value.isUndefined() && !value.isNull()) {
        return value;
    }
    for (const QString &tag : tags) {
        value = checkin.value(tag);
        if (!value.isUndefined() && !value.isNull()) {
            return value;
        }
    }
    return QJsonValue{};
}

// Selects the combo item whose data matches *value*; when nothing
// matches (a hand-edited JSON value the server would reject anyway),
// falls back to the item at *fallbackIndex*.
void selectComboData(QComboBox *combo, const QString &value, int fallbackIndex)
{
    const int index = combo->findData(value);
    combo->setCurrentIndex(index >= 0 ? index : fallbackIndex);
}

// Replaces *list*'s contents with the string entries of *array*, capped
// at the schema's per-list limit (audit §4.3: an unbounded paste used to
// allocate one widget per entry before the server could reject it).
void fillList(QListWidget *list, const QJsonArray &array, int maxRows = 64)
{
    list->clear();
    int added = 0;
    for (const QJsonValue &value : array) {
        const QString text = value.toString();
        if (!text.isEmpty()) {
            list->addItem(text);
            if (++added >= maxRows) {
                break;
            }
        }
    }
}

// The list's entries as a JSON array, BYTES PRESERVED (audit §4.3): the
// server permits printable ASCII spaces in list values and the trim here
// changed the wire bytes on round trip. Whitespace-only entries still
// drop (they carry nothing).
QJsonArray listItems(QListWidget *list)
{
    QJsonArray array;
    for (int i = 0; i < list->count(); ++i) {
        const QString text = list->item(i)->text();
        if (!text.trimmed().isEmpty()) {
            array.append(text);
        }
    }
    return array;
}

// The raw text of a table cell (empty when the cell has no item). NOT
// trimmed (audit §4.3): header/parameter values and body wrappers are
// compared as exact bytes server-side, and trimming changed them on
// emission. Callers skip rows whose name is whitespace-only.
QString cellText(const QTableWidget *table, int row, int column)
{
    const QTableWidgetItem *item = table->item(row, column);
    return item ? item->text() : QString();
}

// The six slot/response encodings (docs/protocol.md "Transform
// chain"). The dns section uses the same set minus raw — raw bytes
// could carry label separators.
void fillEncodingCombo(QComboBox *combo)
{
    combo->addItem(QStringLiteral("raw — bytes verbatim"), QStringLiteral("raw"));
    combo->addItem(QStringLiteral("base32"), QStringLiteral("base32"));
    combo->addItem(QStringLiteral("base64url"), QStringLiteral("base64url"));
    combo->addItem(QStringLiteral("hex"), QStringLiteral("hex"));
    combo->addItem(QStringLiteral("netbios — lowercase hex"), QStringLiteral("netbios"));
    combo->addItem(QStringLiteral("netbiosu — uppercase hex"), QStringLiteral("netbiosu"));
}

// One mapping.checkin entry as the UI wants it: the slot kind
// ("body"/"header"/"parameter"/"data") plus name, and encoding/crypt
// as combo data strings ("false"/"true"/a mode name).
struct SlotEntry
{
    QString kind = QStringLiteral("body");
    QString name;
    QString encoding = QStringLiteral("raw");
    QString crypt = QStringLiteral("false");
};

// Reads one mapping.checkin value in any of the forms the server
// accepts (docs/protocol.md "Schema"): the object form, a
// "slot|encoding|crypt" string, or a [slot, encoding?, crypt?] list.
// The editor always re-emits the object form.
SlotEntry readSlotEntry(const QJsonValue &value)
{
    SlotEntry entry;
    QString slot;
    QString encoding = QStringLiteral("raw");
    QString crypt = QStringLiteral("false");
    if (value.isObject()) {
        const QJsonObject object = value.toObject();
        slot = object.value(QStringLiteral("slot")).toString();
        encoding = object.value(QStringLiteral("encoding")).toString(QStringLiteral("raw"));
        const QJsonValue cryptValue = object.value(QStringLiteral("crypt"));
        if (cryptValue.isBool()) {
            crypt = cryptValue.toBool() ? QStringLiteral("true") : QStringLiteral("false");
        } else if (cryptValue.isString()) {
            // Mirror the server's normalize_crypt_value spellings here
            // too: "on"/"off"/"" are valid object-form shorthands, and
            // the combo only knows true/false — keeping "on" made
            // selectComboData fall back to index 0 (false), silently
            // un-crypting the slot (audit §4.1).
            const QString text = cryptValue.toString();
            if (text == QLatin1String("on")) {
                crypt = QStringLiteral("true");
            } else if (text.isEmpty() || text == QLatin1String("off") ||
                       text == QLatin1String("false")) {
                crypt = QStringLiteral("false");
            } else if (text == QLatin1String("true")) {
                crypt = QStringLiteral("true");
            } else {
                crypt = text;
            }
        }
    } else {
        // Shorthand: split the "slot|encoding|crypt" string, or take
        // the list form's positional entries.
        QJsonArray parts;
        if (value.isString()) {
            parts = QJsonArray::fromStringList(value.toString().split(QLatin1Char('|')));
        } else if (value.isArray()) {
            parts = value.toArray();
        }
        if (!parts.isEmpty()) {
            slot = parts.at(0).toString();
            if (parts.size() >= 2) {
                encoding = parts.at(1).toString(QStringLiteral("raw"));
            }
            if (parts.size() >= 3) {
                const QJsonValue &cryptValue = parts.at(2);
                // Mirror the server's normalize_crypt_value spellings —
                // including the BOOLEAN array form (["body","hex",true]
                // is valid): toString() on a bool yielded "" -> false,
                // silently un-crypting the slot (audit §4.1).
                if (cryptValue.isBool()) {
                    crypt = cryptValue.toBool()
                                ? QStringLiteral("true")
                                : QStringLiteral("false");
                } else {
                    const QString text = cryptValue.toString();
                    if (text.isEmpty() || text == QLatin1String("off") ||
                        text == QLatin1String("false")) {
                        crypt = QStringLiteral("false");
                    } else if (text == QLatin1String("on") ||
                               text == QLatin1String("true")) {
                        crypt = QStringLiteral("true");
                    } else {
                        crypt = text;
                    }
                }
            }
        }
    }
    // Split the slot into kind + name ("header:X-Stat" -> header + name).
    if (slot == QLatin1String("body") || slot == QLatin1String("data")) {
        entry.kind = slot;
    } else if (slot.startsWith(QLatin1String("header:"))) {
        entry.kind = QStringLiteral("header");
        entry.name = slot.mid(7);
    } else if (slot.startsWith(QLatin1String("parameter:"))) {
        entry.kind = QStringLiteral("parameter");
        entry.name = slot.mid(10);
    } else {
        // Unknown spelling (the server rejects it at create time): fall
        // back to the body slot; the JSON preview shows what the form
        // will actually emit.
        entry.kind = QStringLiteral("body");
    }
    entry.encoding = encoding;
    entry.crypt = crypt;
    return entry;
}

// A fresh 32-byte crypt key as 64 lowercase hex characters
// (docs/protocol.md: crypt.key).
QString randomHexKey()
{
    QString key;
    key.reserve(64);
    for (int i = 0; i < 32; ++i) {
        key += QString::number(QRandomGenerator::system()->bounded(256), 16)
                   .rightJustified(2, QLatin1Char('0'));
    }
    return key;
}

} // namespace

ProfileEditor::ProfileEditor(QWidget *parent)
    : QWidget(parent)
{
    auto *root = new QVBoxLayout(this);

    // checkin_delay applies to every transport, so it rides above the
    // tabs rather than inside one section's page.
    auto *delayRow = new QHBoxLayout;
    auto *delayLabel = new QLabel(QStringLiteral("Extra check-in delay (s)"));
    delayLabel->setToolTip(QStringLiteral(
        "Extra seconds added to the base sleep BEFORE jitter, on every\n"
        "transport (docs/protocol.md: checkin_delay, 0-86400; 0 = none)."));
    m_checkinDelaySpin = new QSpinBox;
    m_checkinDelaySpin->setRange(0, 86400);
    m_checkinDelaySpin->setToolTip(delayLabel->toolTip());
    connect(m_checkinDelaySpin, QOverload<int>::of(&QSpinBox::valueChanged), this,
            &ProfileEditor::onFormEdited);
    delayRow->addWidget(delayLabel);
    delayRow->addWidget(m_checkinDelaySpin);
    delayRow->addStretch(1);
    root->addLayout(delayRow);

    m_tabs = new QTabWidget;

    // HTTP and DNS are the tall tabs — their content rides in a scroll
    // area so a short dialog can still reach every field.
    auto *httpScroll = new QScrollArea;
    httpScroll->setWidgetResizable(true);
    auto *httpPage = new QWidget;
    buildHttpTab(httpPage);
    httpScroll->setWidget(httpPage);
    m_tabs->addTab(httpScroll, QStringLiteral("HTTP"));

    auto *dnsScroll = new QScrollArea;
    dnsScroll->setWidgetResizable(true);
    auto *dnsPage = new QWidget;
    buildDnsTab(dnsPage);
    dnsScroll->setWidget(dnsPage);
    m_tabs->addTab(dnsScroll, QStringLiteral("DNS"));

    auto *cryptoPage = new QWidget;
    buildCryptoTab(cryptoPage);
    m_tabs->addTab(cryptoPage, QStringLiteral("Crypto"));

    auto *mappingScroll = new QScrollArea;
    mappingScroll->setWidgetResizable(true);
    auto *mappingPage = new QWidget;
    buildMappingTab(mappingPage);
    mappingScroll->setWidget(mappingPage);
    m_tabs->addTab(mappingScroll, QStringLiteral("Mapping"));

    auto *jsonPage = new QWidget;
    buildJsonTab(jsonPage);
    m_tabs->addTab(jsonPage, QStringLiteral("JSON"));
    m_jsonTabIndex = m_tabs->count() - 1;
    m_httpTabIndex = m_tabs->indexOf(httpScroll);
    m_dnsTabIndex = m_tabs->indexOf(dnsScroll);
    m_cryptoTabIndex = m_tabs->indexOf(cryptoPage);
    m_mappingTabIndex = m_tabs->indexOf(mappingScroll);

    root->addWidget(m_tabs, 1);

    // Inline field-validation label (policy in uicommon.h): JSON-tab
    // parse failures surface here, under the tabs.
    m_errorLabel = makeDialogErrorLabel(this);
    root->addWidget(m_errorLabel);

    // Last-edited-view sync: entering the JSON tab refreshes its preview
    // from the form (unless the tab holds newer edits), and leaving it
    // with unapplied edits loads them into the form. An invalid text
    // keeps the form's last valid state and shows the inline error.
    connect(m_tabs, &QTabWidget::currentChanged, this, [this](int index) {
        const int previous = m_lastTabIndex;
        m_lastTabIndex = index;
        if (index == m_jsonTabIndex) {
            if (!m_jsonDirty) {
                refreshJsonPreview();
            }
        } else if (previous == m_jsonTabIndex && m_jsonDirty) {
            QString message;
            if (!applyJsonTab(&message)) {
                showEditorError(message);
            }
        }
    });

    // Initialize the default transport's visibility and mapping choices.
    // setTransport() also refreshes the JSON preview, so the editor is
    // consistent from the first show even if that tab is never opened.
    setTransport(m_transport);
}

void ProfileEditor::buildHttpTab(QWidget *page)
{
    auto *form = new QFormLayout(page);

    m_verbCombo = new QComboBox;
    m_verbCombo->setEditable(true);
    m_verbCombo->addItems({QStringLiteral("POST"), QStringLiteral("GET"),
                           QStringLiteral("HEAD"), QStringLiteral("PUT"),
                           QStringLiteral("PATCH"), QStringLiteral("DELETE"),
                           QStringLiteral("OPTIONS")});
    m_verbCombo->setCurrentText(QStringLiteral("POST"));
    m_verbCombo->setToolTip(QStringLiteral(
        "HTTP verb of the check-in request (default POST). An HTTP token,\n"
        "up to 16 characters (docs/protocol.md: http.verb)."));
    connect(m_verbCombo, QOverload<const QString &>::of(&QComboBox::currentTextChanged),
            this, &ProfileEditor::onFormEdited);
    connect(m_verbCombo, &QComboBox::editTextChanged, this, &ProfileEditor::onFormEdited);
    form->addRow(QStringLiteral("Verb"), m_verbCombo);

    m_uriEdit = new QLineEdit;
    m_uriEdit->setPlaceholderText(QStringLiteral("/api/v1/implant/checkin (default)"));
    m_uriEdit->setToolTip(QStringLiteral(
        "Primary check-in path (default /api/v1/implant/checkin). May carry\n"
        "the %{agent_id} template token (docs/protocol.md: http.uri)."));
    connect(m_uriEdit, &QLineEdit::textChanged, this, &ProfileEditor::onFormEdited);
    form->addRow(QStringLiteral("URI"), m_uriEdit);

    m_urisList = new QListWidget;
    m_urisList->setMaximumHeight(96);
    m_urisList->setToolTip(QStringLiteral(
        "Rotation set (up to 64 paths): the implant picks one per\n"
        "check-in; the server accepts any of them (docs/protocol.md:\n"
        "http.uris)."));
    auto *urisEntry = new QLineEdit;
    urisEntry->setPlaceholderText(QStringLiteral("/a.php"));
    form->addRow(QStringLiteral("URI rotation"),
                 buildListEditor(m_urisList, urisEntry, 64));

    m_hostsList = new QListWidget;
    m_hostsList->setMaximumHeight(96);
    m_hostsList->setToolTip(QStringLiteral(
        "Callback host set (up to 64 DNS names), resolved through\n"
        "getaddrinfo when not literal (docs/protocol.md: http.hosts)."));
    auto *hostsEntry = new QLineEdit;
    hostsEntry->setPlaceholderText(QStringLiteral("cdn.example.com"));
    form->addRow(QStringLiteral("Callback hosts"),
                 buildListEditor(m_hostsList, hostsEntry, 64));

    m_hostRotationCombo = new QComboBox;
    m_hostRotationCombo->addItem(QStringLiteral("none — always the first host"),
                                 QStringLiteral("none"));
    m_hostRotationCombo->addItem(QStringLiteral("random — pick per check-in"),
                                 QStringLiteral("random"));
    m_hostRotationCombo->addItem(QStringLiteral("round-robin — walk the set"),
                                 QStringLiteral("round-robin"));
    m_hostRotationCombo->setCurrentIndex(1); // "random" is the server default
    m_hostRotationCombo->setToolTip(QStringLiteral(
        "How the callback host set is walked per check-in (default\n"
        "random; docs/protocol.md: http.host_rotation)."));
    connect(m_hostRotationCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, &ProfileEditor::onFormEdited);
    form->addRow(QStringLiteral("Host rotation"), m_hostRotationCombo);

    m_hostHeaderEdit = new QLineEdit;
    m_hostHeaderEdit->setToolTip(QStringLiteral(
        "Overrides the Host header (default: the dialed host — docs/\n"
        "protocol.md: http.host_header)."));
    connect(m_hostHeaderEdit, &QLineEdit::textChanged, this, &ProfileEditor::onFormEdited);
    form->addRow(QStringLiteral("Host header"), m_hostHeaderEdit);

    m_userAgentEdit = new QLineEdit;
    m_userAgentEdit->setToolTip(QStringLiteral(
        "User-Agent header value for check-ins (docs/protocol.md:\n"
        "http.user_agent)."));
    connect(m_userAgentEdit, &QLineEdit::textChanged, this, &ProfileEditor::onFormEdited);
    form->addRow(QStringLiteral("User agent"), m_userAgentEdit);

    m_headersTable = new QTableWidget(0, 3);
    m_headersTable->setHorizontalHeaderLabels({QStringLiteral("Name"),
                                               QStringLiteral("Value"),
                                               QStringLiteral("Prob %")});
    m_headersTable->verticalHeader()->setVisible(false);
    m_headersTable->setMaximumHeight(120);
    m_headersTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_headersTable->horizontalHeaderItem(2)->setToolTip(QStringLiteral(
        "Per-check-in send chance, 0-100. Empty = send on every check-in."));
    m_headersTable->setToolTip(QStringLiteral(
        "Static headers on every check-in (up to 64). The server never\n"
        "looks for decoys (docs/protocol.md: http.headers)."));
    connect(m_headersTable, &QTableWidget::itemChanged, this, &ProfileEditor::onFormEdited);
    form->addRow(QStringLiteral("Headers"), buildTableEditor(m_headersTable, 64));

    m_parametersTable = new QTableWidget(0, 2);
    m_parametersTable->setHorizontalHeaderLabels({QStringLiteral("Name"),
                                                  QStringLiteral("Value")});
    m_parametersTable->verticalHeader()->setVisible(false);
    m_parametersTable->setMaximumHeight(120);
    m_parametersTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_parametersTable->setToolTip(QStringLiteral(
        "Static query parameters on every check-in (up to 64, unique\n"
        "names — docs/protocol.md: http.parameters)."));
    connect(m_parametersTable, &QTableWidget::itemChanged, this, &ProfileEditor::onFormEdited);
    form->addRow(QStringLiteral("Parameters"),
                 buildTableEditor(m_parametersTable, 64));

    m_prependEdit = new QLineEdit;
    m_prependEdit->setToolTip(QStringLiteral(
        "Text placed before the body unit (up to 256 printable ASCII\n"
        "characters; at most one body slot — docs/protocol.md:\n"
        "http.prepend)."));
    connect(m_prependEdit, &QLineEdit::textChanged, this, &ProfileEditor::onFormEdited);
    form->addRow(QStringLiteral("Prepend"), m_prependEdit);

    m_appendEdit = new QLineEdit;
    m_appendEdit->setToolTip(QStringLiteral(
        "Text placed after the body unit (up to 256 printable ASCII\n"
        "characters — docs/protocol.md: http.append)."));
    connect(m_appendEdit, &QLineEdit::textChanged, this, &ProfileEditor::onFormEdited);
    form->addRow(QStringLiteral("Append"), m_appendEdit);

    m_dataJitterSpin = new QSpinBox;
    m_dataJitterSpin->setRange(0, 65535);
    m_dataJitterSpin->setToolTip(QStringLiteral(
        "Response padding ceiling: 0..N random characters appended\n"
        "inside the placed response unit, encoding-aligned (docs/\n"
        "protocol.md: http.data_jitter, Responses)."));
    connect(m_dataJitterSpin, QOverload<int>::of(&QSpinBox::valueChanged), this,
            &ProfileEditor::onFormEdited);
    form->addRow(QStringLiteral("Data jitter"), m_dataJitterSpin);

    m_statusCheck = new QCheckBox(QStringLiteral("shape status code"));
    m_statusCheck->setToolTip(QStringLiteral(
        "Override the shaped path's status code (100-599). Unchecked =\n"
        "whatever the handler set (docs/protocol.md: http.status)."));
    m_statusSpin = new QSpinBox;
    m_statusSpin->setRange(100, 599);
    m_statusSpin->setValue(200);
    m_statusSpin->setEnabled(false);
    m_statusSpin->setToolTip(QStringLiteral("Status code of the shaped path (100-599)."));
    connect(m_statusCheck, &QCheckBox::toggled, this, [this](bool checked) {
        m_statusSpin->setEnabled(checked);
        onFormEdited();
    });
    connect(m_statusSpin, QOverload<int>::of(&QSpinBox::valueChanged), this,
            &ProfileEditor::onFormEdited);
    auto *statusRow = new QHBoxLayout;
    statusRow->addWidget(m_statusCheck);
    statusRow->addWidget(m_statusSpin);
    statusRow->addStretch(1);
    form->addRow(QStringLiteral("Status"), statusRow);

    m_responseFromCombo = new QComboBox;
    m_responseFromCombo->addItem(QStringLiteral("body — wrapped in the response body"),
                                 QStringLiteral("body"));
    m_responseFromCombo->addItem(QStringLiteral("header — a named response header"),
                                 QStringLiteral("header"));
    m_responseFromCombo->setToolTip(QStringLiteral(
        "Where the reply unit rides (docs/protocol.md: http.response)."));
    connect(m_responseFromCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, [this](int) {
                m_responseNameEdit->setEnabled(
                    m_responseFromCombo->currentData().toString() == QLatin1String("header"));
                onFormEdited();
            });
    form->addRow(QStringLiteral("Response from"), m_responseFromCombo);

    m_responseNameEdit = new QLineEdit;
    m_responseNameEdit->setEnabled(false);
    m_responseNameEdit->setPlaceholderText(QStringLiteral("X-Reply"));
    m_responseNameEdit->setToolTip(QStringLiteral(
        "Response header name — required for header placement (docs/\n"
        "protocol.md: http.response.name)."));
    connect(m_responseNameEdit, &QLineEdit::textChanged, this, &ProfileEditor::onFormEdited);
    form->addRow(QStringLiteral("Response header"), m_responseNameEdit);

    m_responseEncodingCombo = new QComboBox;
    fillEncodingCombo(m_responseEncodingCombo);
    m_responseEncodingCombo->setToolTip(QStringLiteral(
        "Encoding of the placed response unit. Header placement requires\n"
        "a non-raw encoding (docs/protocol.md: http.response.encoding)."));
    connect(m_responseEncodingCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, &ProfileEditor::onFormEdited);
    form->addRow(QStringLiteral("Response encoding"), m_responseEncodingCombo);
}

void ProfileEditor::buildDnsTab(QWidget *page)
{
    auto *form = new QFormLayout(page);

    m_qtypeCombo = new QComboBox;
    // TXT first: it is the legacy default.
    m_qtypeCombo->addItem(QStringLiteral("TXT — legacy default"), QStringLiteral("TXT"));
    m_qtypeCombo->addItem(QStringLiteral("A"), QStringLiteral("A"));
    m_qtypeCombo->addItem(QStringLiteral("AAAA"), QStringLiteral("AAAA"));
    m_qtypeCombo->addItem(QStringLiteral("CNAME"), QStringLiteral("CNAME"));
    m_qtypeCombo->addItem(QStringLiteral("MX"), QStringLiteral("MX"));
    m_qtypeCombo->addItem(QStringLiteral("NULL"), QStringLiteral("NULL"));
    m_qtypeCombo->setToolTip(QStringLiteral(
        "QTYPE of the shaped queries (default TXT — docs/protocol.md:\n"
        "dns.qtype)."));
    connect(m_qtypeCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this,
            &ProfileEditor::onFormEdited);
    form->addRow(QStringLiteral("Query type"), m_qtypeCombo);

    m_rtypeCombo = new QComboBox;
    m_rtypeCombo->addItem(QStringLiteral("same — follow the query's QTYPE"),
                          QStringLiteral("same"));
    m_rtypeCombo->addItem(QStringLiteral("A"), QStringLiteral("A"));
    m_rtypeCombo->addItem(QStringLiteral("AAAA"), QStringLiteral("AAAA"));
    m_rtypeCombo->addItem(QStringLiteral("TXT"), QStringLiteral("TXT"));
    m_rtypeCombo->addItem(QStringLiteral("CNAME"), QStringLiteral("CNAME"));
    m_rtypeCombo->addItem(QStringLiteral("MX"), QStringLiteral("MX"));
    m_rtypeCombo->addItem(QStringLiteral("NULL"), QStringLiteral("NULL"));
    m_rtypeCombo->setToolTip(QStringLiteral(
        "Answer record type carrying each chunk; 'same' follows the\n"
        "query's QTYPE (default — docs/protocol.md: dns.rtype)."));
    connect(m_rtypeCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this,
            &ProfileEditor::onFormEdited);
    form->addRow(QStringLiteral("Answer type"), m_rtypeCombo);

    m_dnsEncodingCombo = new QComboBox;
    // No raw: raw bytes could carry label separators.
    m_dnsEncodingCombo->addItem(QStringLiteral("base32 — legacy default"),
                                QStringLiteral("base32"));
    m_dnsEncodingCombo->addItem(QStringLiteral("base64url"), QStringLiteral("base64url"));
    m_dnsEncodingCombo->addItem(QStringLiteral("hex"), QStringLiteral("hex"));
    m_dnsEncodingCombo->addItem(QStringLiteral("netbios — lowercase hex"),
                                QStringLiteral("netbios"));
    m_dnsEncodingCombo->addItem(QStringLiteral("netbiosu — uppercase hex"),
                                QStringLiteral("netbiosu"));
    m_dnsEncodingCombo->setToolTip(QStringLiteral(
        "Envelope codec for the label stream (default base32 — the legacy\n"
        "contract; docs/protocol.md: dns.encoding)."));
    connect(m_dnsEncodingCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this,
            &ProfileEditor::onFormEdited);
    form->addRow(QStringLiteral("Encoding"), m_dnsEncodingCombo);

    m_labelMaxSpin = new QSpinBox;
    m_labelMaxSpin->setRange(1, 63);
    m_labelMaxSpin->setValue(63);
    m_labelMaxSpin->setToolTip(QStringLiteral(
        "Characters per data label, 1-63 (default 63 — docs/protocol.md:\n"
        "dns.label_max)."));
    connect(m_labelMaxSpin, QOverload<int>::of(&QSpinBox::valueChanged), this,
            &ProfileEditor::onFormEdited);
    form->addRow(QStringLiteral("Label max"), m_labelMaxSpin);

    m_labelsPerQuerySpin = new QSpinBox;
    m_labelsPerQuerySpin->setRange(1, 16);
    m_labelsPerQuerySpin->setValue(3);
    m_labelsPerQuerySpin->setToolTip(QStringLiteral(
        "Data labels per query, 1-16 (default 3 — docs/protocol.md:\n"
        "dns.labels_per_query)."));
    connect(m_labelsPerQuerySpin, QOverload<int>::of(&QSpinBox::valueChanged), this,
            &ProfileEditor::onFormEdited);
    form->addRow(QStringLiteral("Labels per query"), m_labelsPerQuerySpin);

    m_sidCharsSpin = new QSpinBox;
    m_sidCharsSpin->setRange(0, 32);
    m_sidCharsSpin->setValue(4);
    m_sidCharsSpin->setToolTip(QStringLiteral(
        "Sid label length, 0-32 (default 4; 0 drops the sid label\n"
        "entirely — docs/protocol.md: dns.sid_chars)."));
    connect(m_sidCharsSpin, QOverload<int>::of(&QSpinBox::valueChanged), this,
            &ProfileEditor::onFormEdited);
    form->addRow(QStringLiteral("Sid chars"), m_sidCharsSpin);

    m_prefixLabelsList = new QListWidget;
    m_prefixLabelsList->setMaximumHeight(96);
    m_prefixLabelsList->setToolTip(QStringLiteral(
        "Fixed padding labels in front of the sid (up to 8, DNS labels up\n"
        "to 63 characters — docs/protocol.md: dns.prefix_labels)."));
    auto *prefixEntry = new QLineEdit;
    prefixEntry->setPlaceholderText(QStringLiteral("session"));
    form->addRow(QStringLiteral("Prefix labels"),
                 buildListEditor(m_prefixLabelsList, prefixEntry, 8));

    m_qtypesList = new QListWidget;
    m_qtypesList->setMaximumHeight(96);
    m_qtypesList->setToolTip(QStringLiteral(
        "Fallback QTYPE set (up to 8): a query that keeps failing on one\n"
        "record type walks the list, dnscat2-style (docs/protocol.md:\n"
        "dns.qtypes)."));
    auto *qtypeEntry = new QComboBox;
    qtypeEntry->addItems({QStringLiteral("TXT"), QStringLiteral("A"),
                          QStringLiteral("AAAA"), QStringLiteral("CNAME"),
                          QStringLiteral("MX"), QStringLiteral("NULL")});
    form->addRow(QStringLiteral("Fallback QTYPEs"),
                 buildListEditor(m_qtypesList, qtypeEntry, 8));
}

void ProfileEditor::buildCryptoTab(QWidget *page)
{
    auto *form = new QFormLayout(page);

    m_cryptEnabledCheck = new QCheckBox(QStringLiteral("enable encryption"));
    m_cryptEnabledCheck->setToolTip(QStringLiteral(
        "Wraps every placed value — and whole-frame units on tcp/dns — in\n"
        "nonce(8) || ciphertext: obfuscation-grade symmetric crypto, not\n"
        "AEAD (docs/protocol.md: crypt)."));
    connect(m_cryptEnabledCheck, &QCheckBox::toggled, this, [this](bool) {
        updateCryptState();
        onFormEdited();
    });
    form->addRow(QString(), m_cryptEnabledCheck);

    m_cryptModeCombo = new QComboBox;
    m_cryptModeCombo->addItem(QStringLiteral("xor — stream XOR"), QStringLiteral("xor"));
    m_cryptModeCombo->addItem(QStringLiteral("rc4 — RC4 stream"), QStringLiteral("rc4"));
    m_cryptModeCombo->addItem(QStringLiteral("aes — AES-256 (default)"), QStringLiteral("aes"));
    m_cryptModeCombo->addItem(QStringLiteral("chacha20 — ChaCha20 stream"),
                              QStringLiteral("chacha20"));
    m_cryptModeCombo->addItem(QStringLiteral("salsa20 — Salsa20 stream"),
                              QStringLiteral("salsa20"));
    m_cryptModeCombo->setToolTip(QStringLiteral(
        "Cipher mode (default aes — docs/protocol.md: crypt.mode). The\n"
        "wire format is nonce(8) || ciphertext in every mode."));
    connect(m_cryptModeCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this,
            &ProfileEditor::onFormEdited);
    form->addRow(QStringLiteral("Mode"), m_cryptModeCombo);

    m_cryptKeyEdit = new QLineEdit;
    m_cryptKeyEdit->setPlaceholderText(QStringLiteral("empty = the server mints one"));
    // Password echo by default (audit §4.4): the crypt key is key
    // material — a normal visible field hands it to every shoulder,
    // screenshot and clipboard snapshot. The Show toggle reveals it
    // while the operator is typing/checking it.
    m_cryptKeyEdit->setEchoMode(QLineEdit::Password);
    m_cryptKeyEdit->setToolTip(QStringLiteral(
        "32-byte key as 64 hex characters. Enabled with an empty key =\n"
        "minted by the server at create time (docs/protocol.md:\n"
        "crypt.key). Hidden by default; use Show to reveal it."));
    connect(m_cryptKeyEdit, &QLineEdit::textChanged, this, &ProfileEditor::onFormEdited);
    m_cryptRandomButton = new QPushButton(QStringLiteral("Random"));
    m_cryptRandomButton->setToolTip(QStringLiteral(
        "Generate a fresh 32-byte key as 64 hex characters."));
    m_cryptShowButton = new QPushButton(QStringLiteral("Show"));
    m_cryptShowButton->setCheckable(true);
    m_cryptShowButton->setToolTip(QStringLiteral(
        "Reveal/hide the key (password echo by default)."));
    connect(m_cryptShowButton, &QPushButton::toggled, this, [this](bool shown) {
        m_cryptKeyEdit->setEchoMode(shown ? QLineEdit::Normal
                                          : QLineEdit::Password);
    });
    // setText fires textChanged, which feeds the shared form-edited
    // handler — no separate connect needed.
    connect(m_cryptRandomButton, &QPushButton::clicked, this, [this]() {
        m_cryptKeyEdit->setText(randomHexKey());
    });
    auto *keyRow = new QHBoxLayout;
    keyRow->addWidget(m_cryptKeyEdit, 1);
    keyRow->addWidget(m_cryptRandomButton);
    keyRow->addWidget(m_cryptShowButton);
    form->addRow(QStringLiteral("Key"), keyRow);

    updateCryptState();
}

void ProfileEditor::buildMappingTab(QWidget *page)
{
    auto *box = new QVBoxLayout(page);

    m_mappingCheck = new QCheckBox(QStringLiteral("map check-in components"));
    m_mappingCheck->setToolTip(QStringLiteral(
        "Split the check-in into its five components and place each per\n"
        "the rows below — all five or nothing. Unchecked = the whole\n"
        "frame rides as one unit (docs/protocol.md: mapping.checkin)."));
    connect(m_mappingCheck, &QCheckBox::toggled, this, [this](bool) {
        updateMappingRowState();
        onFormEdited();
    });
    box->addWidget(m_mappingCheck);

    auto *grid = new QGridLayout;
    grid->addWidget(new QLabel(QStringLiteral("Slot")), 0, 1);
    grid->addWidget(new QLabel(QStringLiteral("Name")), 0, 2);
    grid->addWidget(new QLabel(QStringLiteral("Encoding")), 0, 3);
    grid->addWidget(new QLabel(QStringLiteral("Crypt")), 0, 4);
    for (int i = 0; i < kMappingComponents.size(); ++i) {
        MappingRow row;
        row.slot = new QComboBox;
        // The slot choices are transport-specific; updateMappingOptions()
        // fills them once every row exists.
        connect(row.slot, QOverload<int>::of(&QComboBox::currentIndexChanged), this,
                [this](int) {
                    updateMappingRowState();
                    onFormEdited();
                });

        row.name = new QLineEdit;
        row.name->setPlaceholderText(QStringLiteral("header/parameter name"));
        row.name->setToolTip(QStringLiteral(
            "Slot name for header/parameter placement — unused by the\n"
            "body and data slots."));
        connect(row.name, &QLineEdit::textChanged, this, &ProfileEditor::onFormEdited);

        row.encoding = new QComboBox;
        fillEncodingCombo(row.encoding);
        row.encoding->setToolTip(QStringLiteral(
            "Per-slot encoding of the component's bytes (raw = verbatim;\n"
            "a dns mapped stream rides raw — the dns envelope codec owns\n"
            "the transform)."));
        connect(row.encoding, QOverload<int>::of(&QComboBox::currentIndexChanged), this,
                &ProfileEditor::onFormEdited);

        row.crypt = new QComboBox;
        row.crypt->addItem(QStringLiteral("false — plaintext"), QStringLiteral("false"));
        row.crypt->addItem(QStringLiteral("true — the profile key"), QStringLiteral("true"));
        row.crypt->addItem(QStringLiteral("xor"), QStringLiteral("xor"));
        row.crypt->addItem(QStringLiteral("rc4"), QStringLiteral("rc4"));
        row.crypt->addItem(QStringLiteral("aes"), QStringLiteral("aes"));
        row.crypt->addItem(QStringLiteral("chacha20"), QStringLiteral("chacha20"));
        row.crypt->addItem(QStringLiteral("salsa20"), QStringLiteral("salsa20"));
        row.crypt->setToolTip(QStringLiteral(
            "Per-slot crypt: true uses the profile's crypt key (the\n"
            "Crypto tab must be enabled); a mode name overrides the\n"
            "profile mode (docs/protocol.md: slot crypt)."));
        connect(row.crypt, QOverload<int>::of(&QComboBox::currentIndexChanged), this,
                &ProfileEditor::onFormEdited);

        grid->addWidget(new QLabel(kMappingComponents.at(i)), i + 1, 0);
        grid->addWidget(row.slot, i + 1, 1);
        grid->addWidget(row.name, i + 1, 2);
        grid->addWidget(row.encoding, i + 1, 3);
        grid->addWidget(row.crypt, i + 1, 4);
        m_mappingRows.append(row);
    }
    grid->setColumnStretch(2, 1); // the name field absorbs the slack
    box->addLayout(grid);
    box->addStretch(1);

    // Filling the slot combos emits currentIndexChanged; the JSON tab
    // does not exist yet at this point in construction, so keep the
    // shared form-edited handler from refreshing a null preview.
    const bool outerApplying = m_applying;
    m_applying = true;
    updateMappingOptions();
    updateMappingRowState();
    m_applying = outerApplying;
}

void ProfileEditor::buildJsonTab(QWidget *page)
{
    auto *box = new QVBoxLayout(page);

    m_jsonEdit = new QPlainTextEdit;
    m_jsonEdit->setPlaceholderText(QStringLiteral("{}"));
    m_jsonEdit->setToolTip(QStringLiteral(
        "The current profile as JSON. Edited text loads into the\n"
        "structured form through the Apply button or by leaving this\n"
        "tab; text that is not a JSON object keeps the last valid state."));
    connect(m_jsonEdit, &QPlainTextEdit::textChanged, this, [this]() {
        m_jsonDirty = true;
        emit edited();
    });
    box->addWidget(m_jsonEdit, 1);

    auto *applyButton = new QPushButton(QStringLiteral("Apply JSON to form"));
    applyButton->setToolTip(QStringLiteral(
        "Parse the JSON tab's text into the structured form (default\n"
        "values are dropped on the round trip)."));
    connect(applyButton, &QPushButton::clicked, this, [this]() {
        QString message;
        if (!applyJsonTab(&message)) {
            showEditorError(message);
        }
    });
    auto *revertButton = new QPushButton(QStringLiteral("Revert"));
    revertButton->setToolTip(QStringLiteral(
        "Discard the JSON tab's edits and show the form's current\n"
        "profile."));
    connect(revertButton, &QPushButton::clicked, this, [this]() {
        m_jsonDirty = false;
        clearEditorError();
        refreshJsonPreview();
    });
    auto *buttons = new QHBoxLayout;
    buttons->addWidget(applyButton);
    buttons->addWidget(revertButton);
    buttons->addStretch(1);
    box->addLayout(buttons);

    auto *hint = new QLabel(QStringLiteral(
        "{} is the default wire — today's fixed POST. The preview mirrors "
        "the structured form; edited JSON reaches the form through the "
        "Apply button or by leaving this tab."));
    hint->setWordWrap(true);
    box->addWidget(hint);
}

QWidget *ProfileEditor::buildListEditor(QListWidget *list, QWidget *entry,
                                        int maxRows)
{
    auto *addButton = new QPushButton(QStringLiteral("Add"));
    auto *removeButton = new QPushButton(QStringLiteral("Remove"));
    // The schema's per-list cap (audit §4.3): the Add button used to be
    // unbounded, so a pasted/typed marathon of entries could stall the
    // GUI before the server's small limits ever got a chance to reject.
    addButton->setToolTip(QStringLiteral(
        "Add the entry above (up to %1 — the server's cap for this list)")
            .arg(maxRows));
    connect(addButton, &QPushButton::clicked, this, [this, list, entry,
                                                    maxRows]() {
        if (list->count() >= maxRows) {
            onFormEdited(); // no-op while applying; keeps state honest
            return;
        }
        QString text;
        if (auto *edit = qobject_cast<QLineEdit *>(entry)) {
            text = edit->text();
        } else if (auto *combo = qobject_cast<QComboBox *>(entry)) {
            text = combo->currentText();
        }
        if (text.trimmed().isEmpty()) {
            return;
        }
        list->addItem(text);
        if (auto *edit = qobject_cast<QLineEdit *>(entry)) {
            edit->clear();
        }
        onFormEdited();
    });
    connect(removeButton, &QPushButton::clicked, this, [this, list]() {
        if (list->currentRow() >= 0) {
            delete list->takeItem(list->currentRow());
            onFormEdited();
        }
    });

    auto *row = new QHBoxLayout;
    row->addWidget(entry, 1);
    row->addWidget(addButton);
    row->addWidget(removeButton);
    auto *box = new QVBoxLayout;
    box->setContentsMargins(0, 0, 0, 0);
    box->addWidget(list);
    box->addLayout(row);
    auto *container = new QWidget;
    container->setLayout(box);
    return container;
}

QWidget *ProfileEditor::buildTableEditor(QTableWidget *table, int maxRows)
{
    auto *addButton = new QPushButton(QStringLiteral("Add"));
    auto *removeButton = new QPushButton(QStringLiteral("Remove"));
    // The schema's per-table cap (audit §4.3): headers/parameters are
    // limited to 64 rows server-side; the Add button used to grow the
    // table without bound.
    addButton->setToolTip(QStringLiteral(
        "Append an empty row (up to %1 — the server's cap)").arg(maxRows));
    connect(addButton, &QPushButton::clicked, this, [this, table, maxRows]() {
        if (table->rowCount() >= maxRows) {
            return;
        }
        const int row = table->rowCount();
        table->insertRow(row);
        for (int column = 0; column < table->columnCount(); ++column) {
            table->setItem(row, column, new QTableWidgetItem);
        }
        onFormEdited();
    });
    connect(removeButton, &QPushButton::clicked, this, [this, table]() {
        if (table->currentRow() >= 0) {
            table->removeRow(table->currentRow());
            onFormEdited();
        }
    });

    auto *row = new QHBoxLayout;
    row->addStretch(1);
    row->addWidget(addButton);
    row->addWidget(removeButton);
    auto *box = new QVBoxLayout;
    box->setContentsMargins(0, 0, 0, 0);
    box->addWidget(table);
    box->addLayout(row);
    auto *container = new QWidget;
    container->setLayout(box);
    return container;
}

void ProfileEditor::updateCryptState()
{
    // Read-only mode disables every control regardless of the gating
    // checkboxes (audit §4.4): the state updaters must not re-enable
    // what setReadOnly() turned off.
    const bool live = !m_readOnly;
    const bool enabled = m_cryptEnabledCheck->isChecked() && live;
    m_cryptModeCombo->setEnabled(enabled);
    m_cryptKeyEdit->setEnabled(enabled);
    m_cryptRandomButton->setEnabled(enabled);
    m_cryptShowButton->setEnabled(live);
}

void ProfileEditor::updateMappingRowState()
{
    const bool live = !m_readOnly;
    const bool mapped = m_mappingCheck->isChecked() && live;
    const bool dns = m_transport == QLatin1String("dns") ||
                         m_transport == QLatin1String("doh");
    for (const MappingRow &row : m_mappingRows) {
        row.slot->setEnabled(mapped);
        // DNS mapping has only the one stream slot: the dns envelope
        // codec owns the encoding and the profile-level crypt owns the
        // transform, so neither per-row control applies (docs/protocol.md:
        // dns mapping slots must use raw encoding and profile-level crypt).
        row.encoding->setEnabled(mapped && !dns);
        row.crypt->setEnabled(mapped && !dns);
        const QString kind = row.slot->currentData().toString();
        row.name->setEnabled(mapped && !dns &&
                             (kind == QLatin1String("header") ||
                              kind == QLatin1String("parameter")));
    }
}

void ProfileEditor::setProfile(const QJsonObject &profile)
{
    loadProfile(profile);
    // Keep the per-transport Mapping cache in step with the loaded
    // profile, so switching transports and back restores what was just
    // loaded rather than an older form state.
    if (m_transport != QLatin1String("tcp")) {
        m_mappingStates.insert(m_transport, captureMappingState());
    }
    m_jsonDirty = false;
    clearEditorError();
    refreshJsonPreview();
}

bool ProfileEditor::applyJsonTab(QString *message)
{
    if (!m_jsonDirty) {
        return true;
    }
    const QJsonDocument doc = QJsonDocument::fromJson(m_jsonEdit->toPlainText().toUtf8());
    if (doc.isObject()) {
        setProfile(doc.object());
        emit edited();
        return true;
    }
    if (message != nullptr) {
        *message = QStringLiteral("The JSON tab's profile text is not a valid JSON "
                                  "object — fix it or revert it.");
    }
    return false;
}

bool ProfileEditor::jsonTabDirty() const
{
    return m_jsonDirty;
}

void ProfileEditor::setReadOnly(bool readOnly)
{
    m_readOnly = readOnly;
    m_checkinDelaySpin->setEnabled(!readOnly);
    // Read-only mode makes the TEXT controls read-only instead of
    // disabling the whole page (audit §4.4): a disabled page could not
    // be selected/copied at all (the stored profile went out of reach of
    // the clipboard) and disabled controls look enabled in some themes.
    // Text stays selectable; only editing actions and choice controls
    // are disabled.
    m_jsonEdit->setReadOnly(readOnly);
    for (int i = 0; i < m_tabs->count(); ++i) {
        QWidget *page = m_tabs->widget(i);
        for (QLineEdit *edit : page->findChildren<QLineEdit *>()) {
            edit->setReadOnly(readOnly);
        }
        for (QPlainTextEdit *edit : page->findChildren<QPlainTextEdit *>()) {
            edit->setReadOnly(readOnly);
        }
        // QCheckBox is a QAbstractButton: the editing actions (Add /
        // Remove / Random / Apply / Revert) and the checkboxes all go
        // through here.
        for (QAbstractButton *button : page->findChildren<QAbstractButton *>()) {
            button->setEnabled(!readOnly);
        }
        for (QComboBox *combo : page->findChildren<QComboBox *>()) {
            combo->setEnabled(!readOnly);
        }
        for (QSpinBox *spin : page->findChildren<QSpinBox *>()) {
            spin->setEnabled(!readOnly);
        }
        for (QTableWidget *table : page->findChildren<QTableWidget *>()) {
            table->setEditTriggers(
                readOnly ? QAbstractItemView::NoEditTriggers
                         : QAbstractItemView::DoubleClicked |
                               QAbstractItemView::EditKeyPressed);
        }
    }
    // The gating state updaters must not re-enable what was just turned
    // off (they run from loadProfile/setTransport too).
    updateCryptState();
    updateMappingRowState();
}

void ProfileEditor::setTransport(const QString &transport)
{
    const QString kind =
        transport == QLatin1String("tcp") || transport == QLatin1String("dns") ||
                transport == QLatin1String("doh")
            ? transport
            : QStringLiteral("http");
    const QString previous = m_transport;

    // Mapping rows are shared controls, so save the state of the
    // transport being left before reconfiguring them. HTTP -> DNS ->
    // HTTP therefore restores the original HTTP mapping choices.
    if (previous != QLatin1String("tcp")) {
        m_mappingStates.insert(previous, captureMappingState());
    }
    m_transport = kind;

    // Programmatic rebuild, NOT an operator edit (audit §4.2): the
    // combos fire currentIndexChanged while they are cleared and
    // repopulated, and the un-guarded signals used to run onFormEdited
    // mid-rebuild — clearing the dirty JSON flag, serializing partially
    // rebuilt mapping state and emitting spurious edited() notifications
    // that contradicted the dirty-JSON preservation below.
    const bool outerApplying = m_applying;
    m_applying = true;
    updateMappingOptions();
    if (m_mappingStates.contains(kind)) {
        loadMappingState(m_mappingStates.value(kind));
    } else {
        loadMappingState(QJsonObject{});
    }
    m_applying = outerApplying;
    updateTransportSections();

    // A dirty JSON tab is the last-edited view: do not overwrite its
    // text. profileObject() still applies the transport filter to valid
    // dirty JSON, and Apply/OK keeps validating the text as before.
    if (!m_jsonDirty) {
        refreshJsonPreview();
    }
}

void ProfileEditor::updateTransportSections()
{
    const bool http = m_transport == QLatin1String("http");
    const bool dns = m_transport == QLatin1String("dns") ||
                         m_transport == QLatin1String("doh");
    m_tabs->setTabVisible(m_httpTabIndex, http);
    m_tabs->setTabVisible(m_dnsTabIndex, dns);
    // Crypto applies to every transport; JSON stays available as the
    // raw escape hatch. Mapping is http/dns only.
    m_tabs->setTabVisible(m_mappingTabIndex, http || dns);

    const int current = m_tabs->currentIndex();
    const bool currentHidden =
        (current == m_httpTabIndex && !http) ||
        (current == m_dnsTabIndex && !dns) ||
        (current == m_mappingTabIndex && !http && !dns);
    if (currentHidden) {
        m_tabs->setCurrentIndex(http ? m_httpTabIndex
                                     : dns ? m_dnsTabIndex
                                           : m_cryptoTabIndex);
    }
    m_lastTabIndex = m_tabs->currentIndex();
}

void ProfileEditor::updateMappingOptions()
{
    const bool dns = m_transport == QLatin1String("dns") ||
                         m_transport == QLatin1String("doh");
    for (MappingRow &row : m_mappingRows) {
        const QString kind = row.slot->currentData().toString();
        row.slot->clear();
        if (dns) {
            row.slot->addItem(QStringLiteral("data — the dns label stream"),
                              QStringLiteral("data"));
            row.slot->setToolTip(QStringLiteral(
                "DNS listeners have only the one label stream: every\n"
                "component maps to 'data' (docs/protocol.md: dns mapping)."));
        } else {
            row.slot->addItem(QStringLiteral("body — the request/response body"),
                              QStringLiteral("body"));
            row.slot->addItem(QStringLiteral("header — a named HTTP header"),
                              QStringLiteral("header"));
            row.slot->addItem(QStringLiteral("parameter — a query parameter"),
                              QStringLiteral("parameter"));
            row.slot->setToolTip(QStringLiteral(
                "Where the component's bytes ride on an http listener\n"
                "(docs/protocol.md: mapping slots)."));
        }
        if (row.slot->findData(kind) < 0) {
            row.slot->setCurrentIndex(0);
        }
    }
}

void ProfileEditor::loadMappingState(const QJsonObject &state)
{
    const bool dns = m_transport == QLatin1String("dns") ||
                         m_transport == QLatin1String("doh");
    const QJsonObject checkin = state.value(QStringLiteral("checkin")).toObject();
    const bool outerApplying = m_applying;
    m_applying = true;
    m_mappingCheck->setChecked(state.value(QStringLiteral("enabled")).toBool(false));
    for (int i = 0; i < m_mappingRows.size(); ++i) {
        const MappingRow &row = m_mappingRows.at(i);
        // Name OR decimal CI tag lookup (audit §4.1): a mapping keyed
        // by "16"/"32"/... is valid server-side and used to collapse to
        // default rows on re-emission.
        SlotEntry entry = readSlotEntry(
            mappingComponentValue(checkin, kMappingComponents.at(i),
                                  kMappingComponentTags[i]));
        if (dns) {
            // The dns envelope codec and profile-level crypt own the
            // transform; per-slot choices would be ambiguous.
            entry.kind = QStringLiteral("data");
            entry.name.clear();
            entry.encoding = QStringLiteral("raw");
            entry.crypt = QStringLiteral("false");
        }
        selectComboData(row.slot, entry.kind, 0);
        row.name->setText(entry.name);
        selectComboData(row.encoding, entry.encoding, 0);
        selectComboData(row.crypt, entry.crypt, 0);
    }
    updateMappingRowState();
    m_applying = outerApplying;
}

QJsonObject ProfileEditor::captureMappingState() const
{
    QJsonObject state;
    state.insert(QStringLiteral("enabled"), m_mappingCheck->isChecked());
    QJsonObject checkin;
    for (int i = 0; i < m_mappingRows.size(); ++i) {
        const MappingRow &row = m_mappingRows.at(i);
        checkin.insert(kMappingComponents.at(i), mappingEntryForRow(row));
    }
    state.insert(QStringLiteral("checkin"), checkin);
    return state;
}

QJsonObject ProfileEditor::profileObject() const
{
    if (m_jsonDirty) {
        // The JSON tab was edited last: its text is the source of truth
        // (an invalid text falls back to the last valid form state).
        const QJsonDocument doc =
            QJsonDocument::fromJson(m_jsonEdit->toPlainText().toUtf8());
        if (doc.isObject()) {
            return transportFilteredProfile(doc.object());
        }
    }
    QJsonObject profile;
    // Passthrough keys first (version and anything the schema grows).
    for (auto it = m_passthrough.cbegin(); it != m_passthrough.cend(); ++it) {
        profile.insert(it.key(), it.value());
    }
    if (m_checkinDelaySpin->value() != 0) {
        profile.insert(QStringLiteral("checkin_delay"), m_checkinDelaySpin->value());
    }
    const QJsonObject http = buildHttp();
    if (!http.isEmpty()) {
        profile.insert(QStringLiteral("http"), http);
    }
    const QJsonObject dns = buildDns();
    if (!dns.isEmpty()) {
        profile.insert(QStringLiteral("dns"), dns);
    }
    const QJsonObject crypt = buildCrypt();
    if (!crypt.isEmpty()) {
        profile.insert(QStringLiteral("crypt"), crypt);
    }
    const QJsonObject mapping = buildMapping();
    if (!mapping.isEmpty()) {
        profile.insert(QStringLiteral("mapping"), mapping);
    }
    return transportFilteredProfile(profile);
}

QJsonObject ProfileEditor::transportFilteredProfile(QJsonObject profile) const
{
    const bool http = m_transport == QLatin1String("http");
    const bool dns = m_transport == QLatin1String("dns") ||
                         m_transport == QLatin1String("doh");
    if (!http) {
        profile.remove(QStringLiteral("http"));
    }
    if (!dns) {
        profile.remove(QStringLiteral("dns"));
    }
    if (!http && !dns) {
        profile.remove(QStringLiteral("mapping"));
    }
    return profile;
}

void ProfileEditor::onFormEdited()
{
    if (m_applying) {
        return; // programmatic population, not an operator edit
    }
    // The form is the source of truth again: any pending JSON-tab edits
    // lose to it, and the preview regenerates.
    m_jsonDirty = false;
    refreshJsonPreview();
    emit edited();
}

void ProfileEditor::refreshJsonPreview()
{
    // blockSignals: the regenerated text must not re-mark the tab dirty.
    m_jsonEdit->blockSignals(true);
    m_jsonEdit->setPlainText(QString::fromUtf8(
        QJsonDocument(profileObject()).toJson(QJsonDocument::Indented)));
    m_jsonEdit->blockSignals(false);
}

void ProfileEditor::showEditorError(const QString &message)
{
    // Inline, not modal (policy in uicommon.h).
    m_errorLabel->setText(message);
    m_errorLabel->setVisible(true);
}

void ProfileEditor::clearEditorError()
{
    m_errorLabel->setText(QString());
    m_errorLabel->setVisible(false);
}

void ProfileEditor::loadProfile(const QJsonObject &profile)
{
    m_applying = true;

    // Top-level keys the controls do not own pass through untouched.
    m_passthrough = QJsonObject{};
    for (auto it = profile.cbegin(); it != profile.cend(); ++it) {
        const QString &key = it.key();
        if (key != QLatin1String("http") && key != QLatin1String("dns") &&
            key != QLatin1String("crypt") && key != QLatin1String("mapping") &&
            key != QLatin1String("checkin_delay")) {
            m_passthrough.insert(key, it.value());
        }
    }
    m_checkinDelaySpin->setValue(profile.value(QStringLiteral("checkin_delay")).toInt(0));

    // --- http ---
    const QJsonObject http = profile.value(QStringLiteral("http")).toObject();
    m_verbCombo->setCurrentText(
        http.value(QStringLiteral("verb")).toString(QStringLiteral("POST")));
    m_uriEdit->setText(http.value(QStringLiteral("uri")).toString());
    fillList(m_urisList, http.value(QStringLiteral("uris")).toArray(), 64);
    fillList(m_hostsList, http.value(QStringLiteral("hosts")).toArray(), 64);
    selectComboData(m_hostRotationCombo,
                    http.value(QStringLiteral("host_rotation")).toString(QStringLiteral("random")),
                    1);
    m_hostHeaderEdit->setText(http.value(QStringLiteral("host_header")).toString());
    m_userAgentEdit->setText(http.value(QStringLiteral("user_agent")).toString());

    m_headersTable->setRowCount(0);
    const QJsonArray headers = http.value(QStringLiteral("headers")).toArray();
    for (const QJsonValue &value : headers) {
        const QJsonObject header = value.toObject();
        const int row = m_headersTable->rowCount();
        m_headersTable->insertRow(row);
        m_headersTable->setItem(row, 0,
                                new QTableWidgetItem(header.value(QStringLiteral("name")).toString()));
        m_headersTable->setItem(row, 1,
                                new QTableWidgetItem(header.value(QStringLiteral("value")).toString()));
        // Absent/null probability = send every check-in = empty cell.
        const QJsonValue probability = header.value(QStringLiteral("probability"));
        QString probabilityText;
        if (probability.isDouble()) {
            probabilityText = QString::number(probability.toDouble());
        }
        m_headersTable->setItem(row, 2, new QTableWidgetItem(probabilityText));
    }

    m_parametersTable->setRowCount(0);
    const QJsonArray parameters = http.value(QStringLiteral("parameters")).toArray();
    for (const QJsonValue &value : parameters) {
        const QJsonObject parameter = value.toObject();
        const int row = m_parametersTable->rowCount();
        m_parametersTable->insertRow(row);
        m_parametersTable->setItem(row, 0,
                                   new QTableWidgetItem(parameter.value(QStringLiteral("name")).toString()));
        m_parametersTable->setItem(row, 1,
                                   new QTableWidgetItem(parameter.value(QStringLiteral("value")).toString()));
    }

    m_prependEdit->setText(http.value(QStringLiteral("prepend")).toString());
    m_appendEdit->setText(http.value(QStringLiteral("append")).toString());
    m_dataJitterSpin->setValue(http.value(QStringLiteral("data_jitter")).toInt(0));

    const QJsonValue status = http.value(QStringLiteral("status"));
    const bool shaped = status.isDouble();
    m_statusCheck->setChecked(shaped);
    m_statusSpin->setEnabled(shaped);
    if (shaped) {
        m_statusSpin->setValue(status.toInt(200));
    }

    const QJsonObject response = http.value(QStringLiteral("response")).toObject();
    const QString from = response.value(QStringLiteral("from")).toString(QStringLiteral("body"));
    selectComboData(m_responseFromCombo, from, 0);
    m_responseNameEdit->setText(response.value(QStringLiteral("name")).toString());
    m_responseNameEdit->setEnabled(from == QLatin1String("header"));
    selectComboData(m_responseEncodingCombo,
                    response.value(QStringLiteral("encoding")).toString(QStringLiteral("raw")),
                    0);

    // --- dns ---
    const QJsonObject dns = profile.value(QStringLiteral("dns")).toObject();
    selectComboData(m_qtypeCombo, dns.value(QStringLiteral("qtype")).toString(QStringLiteral("TXT")), 0);
    selectComboData(m_rtypeCombo, dns.value(QStringLiteral("rtype")).toString(QStringLiteral("same")), 0);
    selectComboData(m_dnsEncodingCombo,
                    dns.value(QStringLiteral("encoding")).toString(QStringLiteral("base32")), 0);
    m_labelMaxSpin->setValue(dns.value(QStringLiteral("label_max")).toInt(63));
    m_labelsPerQuerySpin->setValue(dns.value(QStringLiteral("labels_per_query")).toInt(3));
    m_sidCharsSpin->setValue(dns.value(QStringLiteral("sid_chars")).toInt(4));
    fillList(m_prefixLabelsList, dns.value(QStringLiteral("prefix_labels")).toArray(), 8);
    fillList(m_qtypesList, dns.value(QStringLiteral("qtypes")).toArray(), 8);

    // --- crypt ---
    const QJsonObject crypt = profile.value(QStringLiteral("crypt")).toObject();
    m_cryptEnabledCheck->setChecked(crypt.value(QStringLiteral("enabled")).toBool());
    selectComboData(m_cryptModeCombo, crypt.value(QStringLiteral("mode")).toString(QStringLiteral("aes")), 2);
    m_cryptKeyEdit->setText(crypt.value(QStringLiteral("key")).toString());
    updateCryptState();

    // --- mapping ---
    const QJsonObject checkin =
        profile.value(QStringLiteral("mapping")).toObject().value(QStringLiteral("checkin")).toObject();
    QJsonObject mappingState;
    mappingState.insert(QStringLiteral("enabled"), !checkin.isEmpty());
    mappingState.insert(QStringLiteral("checkin"), checkin);
    // loadMappingState() preserves loadProfile's m_applying guard and
    // enforces the current transport's slot/encoding/crypt choices. Any
    // accepted shorthand form normalizes here; emission is always the
    // object form.
    loadMappingState(mappingState);

    m_applying = false;
}

QJsonObject ProfileEditor::buildHttp() const
{
    QJsonObject http;

    const QString verb = m_verbCombo->currentText().trimmed();
    if (!verb.isEmpty() && verb != QLatin1String("POST")) {
        http.insert(QStringLiteral("verb"), verb);
    }
    const QString uri = m_uriEdit->text().trimmed();
    if (!uri.isEmpty() && uri != QLatin1String("/api/v1/implant/checkin")) {
        http.insert(QStringLiteral("uri"), uri);
    }
    const QJsonArray uris = listItems(m_urisList);
    if (!uris.isEmpty()) {
        http.insert(QStringLiteral("uris"), uris);
    }
    const QJsonArray hosts = listItems(m_hostsList);
    if (!hosts.isEmpty()) {
        http.insert(QStringLiteral("hosts"), hosts);
    }
    const QString rotation = m_hostRotationCombo->currentData().toString();
    if (rotation != QLatin1String("random")) { // the server's default
        http.insert(QStringLiteral("host_rotation"), rotation);
    }
    const QString hostHeader = m_hostHeaderEdit->text();
    if (!hostHeader.trimmed().isEmpty()) {
        // Bytes preserved (audit §4.3): a Host header value may carry
        // significant boundary spaces; the old trim changed them.
        http.insert(QStringLiteral("host_header"), hostHeader);
    }
    const QString userAgent = m_userAgentEdit->text();
    if (!userAgent.trimmed().isEmpty()) {
        http.insert(QStringLiteral("user_agent"), userAgent);
    }

    QJsonArray headers;
    for (int row = 0; row < m_headersTable->rowCount(); ++row) {
        const QString name = cellText(m_headersTable, row, 0);
        if (name.trimmed().isEmpty()) {
            continue; // a whitespace-only row contributes nothing
        }
        QJsonObject header;
        header.insert(QStringLiteral("name"), name);
        header.insert(QStringLiteral("value"), cellText(m_headersTable, row, 1));
        const QString probability = cellText(m_headersTable, row, 2).trimmed();
        if (!probability.isEmpty()) {
            bool ok = false;
            const int value = probability.toInt(&ok);
            // An unparsable cell rides as-is; the server's 400 names it.
            header.insert(QStringLiteral("probability"),
                          ok ? QJsonValue(value) : QJsonValue(probability));
        }
        // Absent probability = send every check-in (docs/protocol.md).
        headers.append(header);
    }
    if (!headers.isEmpty()) {
        http.insert(QStringLiteral("headers"), headers);
    }

    QJsonArray parameters;
    for (int row = 0; row < m_parametersTable->rowCount(); ++row) {
        const QString name = cellText(m_parametersTable, row, 0);
        if (name.trimmed().isEmpty()) {
            continue;
        }
        QJsonObject parameter;
        parameter.insert(QStringLiteral("name"), name);
        parameter.insert(QStringLiteral("value"),
                         cellText(m_parametersTable, row, 1));
        parameters.append(parameter);
    }
    if (!parameters.isEmpty()) {
        http.insert(QStringLiteral("parameters"), parameters);
    }

    const QString prepend = m_prependEdit->text();
    if (!prepend.trimmed().isEmpty()) {
        http.insert(QStringLiteral("prepend"), prepend);
    }
    const QString append = m_appendEdit->text();
    if (!append.trimmed().isEmpty()) {
        http.insert(QStringLiteral("append"), append);
    }
    if (m_dataJitterSpin->value() != 0) {
        http.insert(QStringLiteral("data_jitter"), m_dataJitterSpin->value());
    }
    if (m_statusCheck->isChecked()) {
        http.insert(QStringLiteral("status"), m_statusSpin->value());
    }

    const QString from = m_responseFromCombo->currentData().toString();
    const QString encoding = m_responseEncodingCombo->currentData().toString();
    const QString responseName = from == QLatin1String("header")
                                     ? m_responseNameEdit->text()
                                     : QString();
    if (from != QLatin1String("body") || !responseName.trimmed().isEmpty() ||
        encoding != QLatin1String("raw")) {
        QJsonObject response;
        response.insert(QStringLiteral("from"), from);
        response.insert(QStringLiteral("encoding"), encoding);
        if (!responseName.isEmpty()) {
            response.insert(QStringLiteral("name"), responseName);
        }
        http.insert(QStringLiteral("response"), response);
    }

    return http;
}

QJsonObject ProfileEditor::buildDns() const
{
    QJsonObject dns;
    const QString qtype = m_qtypeCombo->currentData().toString();
    if (qtype != QLatin1String("TXT")) {
        dns.insert(QStringLiteral("qtype"), qtype);
    }
    const QString rtype = m_rtypeCombo->currentData().toString();
    if (rtype != QLatin1String("same")) {
        dns.insert(QStringLiteral("rtype"), rtype);
    }
    const QString encoding = m_dnsEncodingCombo->currentData().toString();
    if (encoding != QLatin1String("base32")) {
        dns.insert(QStringLiteral("encoding"), encoding);
    }
    if (m_labelMaxSpin->value() != 63) {
        dns.insert(QStringLiteral("label_max"), m_labelMaxSpin->value());
    }
    if (m_labelsPerQuerySpin->value() != 3) {
        dns.insert(QStringLiteral("labels_per_query"), m_labelsPerQuerySpin->value());
    }
    if (m_sidCharsSpin->value() != 4) { // 0 is meaningful: drops the sid
        dns.insert(QStringLiteral("sid_chars"), m_sidCharsSpin->value());
    }
    const QJsonArray prefixes = listItems(m_prefixLabelsList);
    if (!prefixes.isEmpty()) {
        dns.insert(QStringLiteral("prefix_labels"), prefixes);
    }
    const QJsonArray qtypes = listItems(m_qtypesList);
    if (!qtypes.isEmpty()) {
        dns.insert(QStringLiteral("qtypes"), qtypes);
    }
    return dns;
}

QJsonObject ProfileEditor::buildCrypt() const
{
    if (!m_cryptEnabledCheck->isChecked()) {
        return {}; // disabled = the absent-section default
    }
    QJsonObject crypt;
    crypt.insert(QStringLiteral("enabled"), true);
    const QString mode = m_cryptModeCombo->currentData().toString();
    if (mode != QLatin1String("aes")) {
        crypt.insert(QStringLiteral("mode"), mode);
    }
    const QString key = m_cryptKeyEdit->text().trimmed();
    if (!key.isEmpty()) {
        crypt.insert(QStringLiteral("key"), key);
        // Empty = the server mints one at create time.
    }
    return crypt;
}

QJsonObject ProfileEditor::mappingEntryForRow(const MappingRow &row) const
{
    const QString kind = row.slot->currentData().toString();
    QString slot = kind;
    if (kind == QLatin1String("header") || kind == QLatin1String("parameter")) {
        slot += QLatin1Char(':');
        slot += row.name->text().trimmed();
    }
    QJsonObject entry;
    entry.insert(QStringLiteral("slot"), slot);
    const QString encoding = row.encoding->currentData().toString();
    if (encoding != QLatin1String("raw")) {
        entry.insert(QStringLiteral("encoding"), encoding);
    }
    const QString crypt = row.crypt->currentData().toString();
    if (crypt == QLatin1String("true")) {
        entry.insert(QStringLiteral("crypt"), true);
    } else if (crypt != QLatin1String("false")) {
        entry.insert(QStringLiteral("crypt"), crypt); // a mode name
    }
    return entry;
}

QJsonObject ProfileEditor::buildMapping() const
{
    if (!m_mappingCheck->isChecked()) {
        return {}; // absent mapping = the whole frame rides as one unit
    }
    QJsonObject checkin;
    for (int i = 0; i < m_mappingRows.size(); ++i) {
        const MappingRow &row = m_mappingRows.at(i);
        checkin.insert(kMappingComponents.at(i), mappingEntryForRow(row));
    }
    QJsonObject mapping;
    mapping.insert(QStringLiteral("checkin"), checkin);
    return mapping;
}
