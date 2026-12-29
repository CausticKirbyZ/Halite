#pragma once

#include <QSyntaxHighlighter>

/*
 * Crinja/Jinja syntax highlighting for the loader-template editor: pink
 * delimiters, per-span content colours (tags pink-soft, expressions cyan),
 * gold payload.* variables and dim-italic comments. A span that is still
 * open at the end of a line carries its state into the next block, so a tag
 * split across lines keeps colouring.
 */
class CrinjaHighlighter : public QSyntaxHighlighter
{
    Q_OBJECT
public:
    enum State { None = 0, Tag = 1, Expr = 2, Comment = 3 };

    explicit CrinjaHighlighter(QTextDocument *parent = nullptr);

protected:
    void highlightBlock(const QString &text) override;

private:

    // Format for a span's CONTENT (comments/tags/expressions); the
    // delimiters and payload.* variables get their own formats on top.
    QTextCharFormat contentFormat(int state) const;

    QTextCharFormat m_comment;
    QTextCharFormat m_tag;
    QTextCharFormat m_expr;
    QTextCharFormat m_delim;
    QTextCharFormat m_variable;
};
