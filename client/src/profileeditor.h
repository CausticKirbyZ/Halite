#pragma once

#include <QHash>
#include <QJsonObject>
#include <QVector>
#include <QWidget>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;
class QTabWidget;
class QTableWidget;

/*
 * Structured editor for a listener's malleable profile
 * (docs/protocol.md "Malleable profiles"): one tab per section — HTTP,
 * DNS, Crypto, Mapping — plus a JSON tab that mirrors the form state
 * and accepts pasted JSON back. setTransport() shows only the sections
 * the selected listener kind can use and filters the emitted profile
 * accordingly. checkin_delay rides above the tabs: it applies to every
 * transport, not to one section.
 *
 * Sync model — the last-edited view wins:
 *  - editing any form control clears the JSON tab's dirty flag and
 *    regenerates its preview from the form;
 *  - editing the JSON tab marks it dirty; those edits reach the form
 *    through the "Apply JSON to form" button, through leaving the JSON
 *    tab, or through applyJsonTab() — a caller's OK handler uses that so
 *    unapplied edits are never silently dropped;
 *  - text that is not a JSON object keeps the last valid form state and
 *    surfaces an inline error (policy in uicommon.h).
 *
 * Emission omits every default value — docs/protocol.md: "the default
 * profile IS today's wire" — so an untouched form yields {} and the
 * listener keeps the fixed wire contract. Known sections that do not
 * apply to the selected transport are filtered out; top-level keys the
 * controls do not own (version, and anything the schema grows) pass
 * through untouched, so JSON-tab edits round-trip.
 */
class ProfileEditor : public QWidget
{
    Q_OBJECT
public:
    explicit ProfileEditor(QWidget *parent = nullptr);

    // Restricts the editor to the profile sections one transport can
    // actually use (docs/protocol.md "Per-kind applicability"). The
    // transport is one of "http", "tcp" or "dns"; anything else falls
    // back to "http", matching ListenerDialog's own fallback.
    void setTransport(const QString &transport);

    // Loads *profile* into the form; empty/absent sections mean the
    // default wire. Accepts the server's canonical object form and the
    // mapping shorthand forms — the editor always re-emits the object
    // form (the server normalizes either way).
    void setProfile(const QJsonObject &profile);

    // The current state as a JSON object with defaults omitted, so {}
    // is the default wire. When the JSON tab holds unapplied edits, its
    // parsed text wins (an invalid text falls back to the form state).
    QJsonObject profileObject() const;

    // True while the JSON tab's text holds edits the form has not
    // picked up. applyJsonTab() commits them — false with *message set
    // when the text is not a JSON object — so a dialog can surface that
    // inline at OK time instead of shipping stale form state.
    bool jsonTabDirty() const;
    bool applyJsonTab(QString *message = nullptr);

    // Edit mode (listeners are immutable): disables every control but
    // keeps the tab bar live, so a stored profile stays browsable.
    void setReadOnly(bool);

signals:
    // The form or the JSON tab changed (callers that track dirtiness).
    void edited();

private:
    // One mapping.checkin row: slot kind + name, encoding and crypt.
    struct MappingRow
    {
        QComboBox *slot = nullptr;
        QLineEdit *name = nullptr;
        QComboBox *encoding = nullptr;
        QComboBox *crypt = nullptr;
    };

    void buildHttpTab(QWidget *page);
    void buildDnsTab(QWidget *page);
    void buildCryptoTab(QWidget *page);
    void buildMappingTab(QWidget *page);
    void buildJsonTab(QWidget *page);

    // The form is the source of truth again: clears the JSON tab's dirty
    // flag and regenerates its preview. Guarded while the form is being
    // populated programmatically (m_applying).
    void onFormEdited();
    void refreshJsonPreview();

    void loadProfile(const QJsonObject &profile);
    // Removes sections the selected transport cannot use. Applied to
    // both form-generated profiles and valid JSON-tab content, so
    // hiding a tab also hides its state from fields().
    QJsonObject transportFilteredProfile(QJsonObject profile) const;
    QJsonObject buildHttp() const;
    QJsonObject buildDns() const;
    QJsonObject buildCrypt() const;
    QJsonObject buildMapping() const;
    QJsonObject mappingEntryForRow(const MappingRow &row) const;
    // Internal per-transport Mapping form state (the checked flag plus
    // every row's slot/name/encoding/crypt), cached so HTTP → DNS →
    // HTTP does not destroy the HTTP mapping choices.
    QJsonObject captureMappingState() const;
    void loadMappingState(const QJsonObject &state);
    void updateMappingOptions();
    void updateTransportSections();

    // Builds one list-editor row: *list* on top, an entry widget plus
    // Add/Remove buttons below. *entry* is the text source — a line
    // edit's text (bytes preserved), or a combo's current item (the
    // enum-constrained qtypes list). *maxRows* is the schema's cap for
    // the list (the Add button stops there — audit §4.3).
    QWidget *buildListEditor(QListWidget *list, QWidget *entry, int maxRows);
    // Builds one table-editor row: *table* on top, Add/Remove buttons
    // below (Add appends an empty editable row, up to *maxRows*).
    QWidget *buildTableEditor(QTableWidget *table, int maxRows);
    // Refreshes the enabled state of the crypt fields (gated by the
    // enabled checkbox) and of the mapping rows (gated by the
    // "map check-in components" checkbox; each row's name field rides
    // its slot combo).
    void updateCryptState();
    void updateMappingRowState();

    void showEditorError(const QString &message);
    void clearEditorError();

    QSpinBox *m_checkinDelaySpin = nullptr;
    QTabWidget *m_tabs = nullptr;
    int m_jsonTabIndex = -1;
    int m_lastTabIndex = 0;
    int m_httpTabIndex = -1;
    int m_dnsTabIndex = -1;
    int m_cryptoTabIndex = -1;
    int m_mappingTabIndex = -1;
    QString m_transport = QStringLiteral("http");
    // Per-transport Mapping form state; see captureMappingState().
    QHash<QString, QJsonObject> m_mappingStates;

    // HTTP tab
    QComboBox *m_verbCombo = nullptr;
    QLineEdit *m_uriEdit = nullptr;
    QListWidget *m_urisList = nullptr;
    QListWidget *m_hostsList = nullptr;
    QComboBox *m_hostRotationCombo = nullptr;
    QLineEdit *m_hostHeaderEdit = nullptr;
    QLineEdit *m_userAgentEdit = nullptr;
    QTableWidget *m_headersTable = nullptr;
    QTableWidget *m_parametersTable = nullptr;
    QLineEdit *m_prependEdit = nullptr;
    QLineEdit *m_appendEdit = nullptr;
    QSpinBox *m_dataJitterSpin = nullptr;
    QCheckBox *m_statusCheck = nullptr;
    QSpinBox *m_statusSpin = nullptr;
    QComboBox *m_responseFromCombo = nullptr;
    QLineEdit *m_responseNameEdit = nullptr;
    QComboBox *m_responseEncodingCombo = nullptr;

    // DNS tab
    QComboBox *m_qtypeCombo = nullptr;
    QComboBox *m_rtypeCombo = nullptr;
    QComboBox *m_dnsEncodingCombo = nullptr;
    QSpinBox *m_labelMaxSpin = nullptr;
    QSpinBox *m_labelsPerQuerySpin = nullptr;
    QSpinBox *m_sidCharsSpin = nullptr;
    QListWidget *m_prefixLabelsList = nullptr;
    QListWidget *m_qtypesList = nullptr;

    // Crypto tab
    QCheckBox *m_cryptEnabledCheck = nullptr;
    QComboBox *m_cryptModeCombo = nullptr;
    QLineEdit *m_cryptKeyEdit = nullptr;
    QPushButton *m_cryptRandomButton = nullptr;
    QPushButton *m_cryptShowButton = nullptr; // key echo toggle (§4.4)

    // Mapping tab
    QCheckBox *m_mappingCheck = nullptr;
    QVector<MappingRow> m_mappingRows; // canonical component order

    // JSON tab + the inline error label below the tabs
    QPlainTextEdit *m_jsonEdit = nullptr;
    QLabel *m_errorLabel = nullptr;

    // Top-level keys the controls do not own (version, future schema
    // keys) — passed through untouched so JSON edits round-trip.
    QJsonObject m_passthrough;
    bool m_applying = false;  // populating the form programmatically
    bool m_jsonDirty = false; // JSON tab text not reflected in the form
    bool m_readOnly = false;  // immutable-profile browsing mode (§4.4)
};
