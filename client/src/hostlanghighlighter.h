#pragma once

#include <QSyntaxHighlighter>

/*
 * Host-language highlighting for the loader-template editor, layered UNDER
 * the Crinja/Jinja highlighter (attach order decides precedence: the Jinja
 * spans win where they overlap). Per-kind lexical colouring of the script
 * the template actually is:
 *
 *   Ps1  PowerShell  — # comments, '…'/"…" strings, $variables, keywords
 *   Hta  HTML+JScript — <!-- --> and // comments, <tags>, JS strings
 *   Vba  VBA         — ' comments, "…" strings, keywords (case-insensitive)
 *
 * Strings win over comments/keywords inside them via a single left-to-right
 * pass, so a "#" inside a string is not recoloured as a comment.
 */
enum class HostLang { None = 0, Ps1, Hta, Vba };

class HostLangHighlighter : public QSyntaxHighlighter
{
    Q_OBJECT
public:
    explicit HostLangHighlighter(QTextDocument *parent = nullptr);

    // Switches the language and re-highlights. Unknown kinds clear it.
    void setHostLang(HostLang lang);
    // Maps a loader kind token ("ps1", "hta", "vba", ...) to a language.
    static HostLang forKind(const QString &kind);

protected:
    void highlightBlock(const QString &text) override;

private:
    // Extent of a quoted string starting at *start* (doubled quotes escape).
    static int scanString(const QString &text, int start, QChar quote);
    bool isKeyword(const QString &word) const;

    HostLang m_lang = HostLang::None;
    QTextCharFormat m_comment;
    QTextCharFormat m_string;
    QTextCharFormat m_keyword;
    QTextCharFormat m_variable;
};
