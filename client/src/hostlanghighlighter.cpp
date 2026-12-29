#include "hostlanghighlighter.h"
#include "palette.h"

#include <QRegularExpression>
#include <QStringList>

HostLangHighlighter::HostLangHighlighter(QTextDocument *parent)
    : QSyntaxHighlighter(parent)
{
    // Neon-grid palette (palette.h): dim-italic comments, green strings,
    // pink-soft keywords, gold variables. The Jinja highlighter is attached
    // AFTER this one, so its spans win wherever they overlap.
    m_comment.setForeground(palette::kDimText);
    m_comment.setFontItalic(true);
    m_string.setForeground(palette::kGreen);
    m_keyword.setForeground(palette::kPinkSoft);
    m_variable.setForeground(palette::kGold);
}

void HostLangHighlighter::setHostLang(HostLang lang)
{
    if (m_lang == lang) {
        return;
    }
    m_lang = lang;
    rehighlight();
}

HostLang HostLangHighlighter::forKind(const QString &kind)
{
    const QString k = kind.trimmed().toLower();
    if (k == QLatin1String("ps1") || k == QLatin1String("ps") ||
        k == QLatin1String("powershell")) {
        return HostLang::Ps1;
    }
    if (k == QLatin1String("hta") || k == QLatin1String("html") ||
        k == QLatin1String("htm")) {
        return HostLang::Hta;
    }
    if (k == QLatin1String("vba") || k == QLatin1String("vb") ||
        k == QLatin1String("vbs")) {
        return HostLang::Vba;
    }
    return HostLang::None;
}

int HostLangHighlighter::scanString(const QString &text, int start, QChar quote)
{
    // Doubled quotes ('' / "") escape a quote inside the string; anything
    // else runs to the matching close or the end of the line.
    int i = start + 1;
    while (i < text.length()) {
        if (text.at(i) == quote) {
            if (i + 1 < text.length() && text.at(i + 1) == quote) {
                i += 2;
                continue;
            }
            return i + 1;
        }
        ++i;
    }
    return text.length();
}

bool HostLangHighlighter::isKeyword(const QString &word) const
{
    static const QStringList kPs1 = {
        "if", "elseif", "else", "foreach", "for", "while", "do", "until",
        "switch", "default", "begin", "process", "end", "function", "filter",
        "param", "return", "throw", "try", "catch", "finally", "break",
        "continue", "in", "exit",
    };
    static const QStringList kHta = {
        "var", "let", "const", "function", "if", "else", "for", "while", "do",
        "return", "new", "this", "typeof", "instanceof", "null", "true", "false",
    };
    static const QStringList kVba = {
        "sub", "function", "end", "dim", "set", "if", "then", "else", "elseif",
        "for", "to", "step", "next", "while", "wend", "do", "loop", "select",
        "case", "exit", "on", "error", "resume", "option", "explicit", "public",
        "private", "const", "as", "new", "not", "and", "or", "xor", "mod", "is",
        "nothing", "me", "call", "with", "goto",
    };
    const QStringList &set = m_lang == HostLang::Ps1   ? kPs1
                             : m_lang == HostLang::Hta ? kHta
                                                       : kVba;
    const QString lower = word.toLower();
    return set.contains(lower);
}

void HostLangHighlighter::highlightBlock(const QString &text)
{
    if (m_lang == HostLang::None) {
        return;
    }
    const int len = text.length();
    int pos = 0;
    auto isWordChar = [](QChar c) {
        return c.isLetterOrNumber() || c == QLatin1Char('_');
    };

    while (pos < len) {
        const QChar ch = text.at(pos);

        // Line comments.
        if ((m_lang == HostLang::Ps1 && ch == QLatin1Char('#')) ||
            (m_lang == HostLang::Vba && ch == QLatin1Char('\''))) {
            setFormat(pos, len - pos, m_comment);
            break;
        }
        if (m_lang == HostLang::Hta) {
            if (text.mid(pos, 4) == QLatin1String("<!--")) {
                int close = text.indexOf(QLatin1String("-->"), pos + 4);
                close = close < 0 ? len : close + 3;
                setFormat(pos, close - pos, m_comment);
                pos = close;
                continue;
            }
            if (text.mid(pos, 2) == QLatin1String("//")) {
                setFormat(pos, len - pos, m_comment);
                break;
            }
            // HTML tags.
            if (ch == QLatin1Char('<')) {
                int close = text.indexOf(QLatin1Char('>'), pos + 1);
                close = close < 0 ? len : close + 1;
                setFormat(pos, close - pos, m_keyword);
                pos = close;
                continue;
            }
        }

        // Quoted strings (ps1 ' and "; hta/vba ").
        if (ch == QLatin1Char('"') ||
            (m_lang == HostLang::Ps1 && ch == QLatin1Char('\''))) {
            const int end = scanString(text, pos, ch);
            setFormat(pos, end - pos, m_string);
            pos = end;
            continue;
        }

        // PowerShell variables ($name / ${name}).
        if (m_lang == HostLang::Ps1 && ch == QLatin1Char('$')) {
            int end = pos + 1;
            if (end < len && text.at(end) == QLatin1Char('{')) {
                int close = text.indexOf(QLatin1Char('}'), end);
                end = close < 0 ? len : close + 1;
            } else {
                while (end < len && isWordChar(text.at(end))) {
                    ++end;
                }
            }
            setFormat(pos, end - pos, m_variable);
            pos = end;
            continue;
        }

        // Bare words -> keyword check.
        if (ch.isLetter() || ch == QLatin1Char('_')) {
            int end = pos;
            while (end < len && isWordChar(text.at(end))) {
                ++end;
            }
            if (isKeyword(text.mid(pos, end - pos))) {
                setFormat(pos, end - pos, m_keyword);
            }
            pos = end;
            continue;
        }

        ++pos;
    }
}
