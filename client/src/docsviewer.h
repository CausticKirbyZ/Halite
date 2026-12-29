#pragma once

#include <QDialog>
#include <QStringList>

class QListWidget;
class QTextBrowser;

// The Docs menu's documentation dialog: a topic list on the left, the
// topic's markdown on the right (QTextBrowser + the native markdown
// reader — QTextDocument::setMarkdown, Qt's vendored md4c). Static
// content — no server round trip — carrying the same facts
// docs/protocol.md and the READMEs do, in the operator's voice. The
// Command reference topic renders the command bar's `help` table
// through MainWindow::commandReferenceText() (inside a fenced block),
// so the dialog and the command can never drift apart.
class DocsDialog : public QDialog
{
    Q_OBJECT
public:
    // Topic indices, in list order; the menu's actions address them
    // ("How Halite works..." lands on the overview, "Command
    // reference..." jumps straight to the table).
    enum Topic {
        kOverview = 0,
        kBeacons,
        kListeners,
        kPayloads,
        kPivot,
        kImplants,
        kCommandReference,
        kTopicCount
    };

    explicit DocsDialog(QWidget *parent = nullptr, int topic = kOverview);

    // Topic-list introspection (the headless driver dumps these).
    QStringList topicTitles() const;
    int currentTopic() const;
    QString currentText() const;

public slots:
    // Swaps the content pane to *index* (clamped to the list).
    void showTopic(int index);

private:
    QListWidget *m_topicList = nullptr;
    QTextBrowser *m_content = nullptr;
    int m_current = kOverview;
};
