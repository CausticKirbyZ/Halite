#include "jinjahighlighter.h"
#include "palette.h"

#include <QFont>
#include <QRegularExpression>

CrinjaHighlighter::CrinjaHighlighter(QTextDocument *parent)
    : QSyntaxHighlighter(parent)
{
    // Neon-grid palette (palette.h): dim-italic comments, pink-soft tags,
    // cyan expression content, pink bold delimiters, gold payload.* vars.
    m_comment.setForeground(palette::kDimText);
    m_comment.setFontItalic(true);
    m_tag.setForeground(palette::kPinkSoft);
    m_expr.setForeground(palette::kCyan);
    m_delim.setForeground(palette::kPink);
    m_delim.setFontWeight(QFont::Bold);
    m_variable.setForeground(palette::kGold);
}

QTextCharFormat CrinjaHighlighter::contentFormat(int state) const
{
    switch (state) {
    case Tag: return m_tag;
    case Expr: return m_expr;
    default: return m_comment;
    }
}

namespace {

// The earliest opening delimiter at/after *from*, plus its state.
int firstOpen(const QString &text, int from, int &state)
{
    using S = CrinjaHighlighter::State;
    struct Candidate { int index; int state; };
    const Candidate candidates[] = {
        {static_cast<int>(text.indexOf("{#", from)), S::Comment},
        {static_cast<int>(text.indexOf("{%", from)), S::Tag},
        {static_cast<int>(text.indexOf("{{", from)), S::Expr},
    };
    int bestIndex = -1;
    int bestState = S::None;
    for (const Candidate &candidate : candidates) {
        if (candidate.index >= 0 && (bestIndex < 0 || candidate.index < bestIndex)) {
            bestIndex = candidate.index;
            bestState = candidate.state;
        }
    }
    state = bestState;
    return bestIndex;
}

int closeIndex(int state, const QString &text, int from)
{
    switch (state) {
    case CrinjaHighlighter::Comment: return static_cast<int>(text.indexOf("#}", from));
    case CrinjaHighlighter::Tag: return static_cast<int>(text.indexOf("%}", from));
    case CrinjaHighlighter::Expr: return static_cast<int>(text.indexOf("}}", from));
    default: return -1;
    }
}

} // namespace

void CrinjaHighlighter::highlightBlock(const QString &text)
{
    const int len = text.length();
    int state = previousBlockState();
    int pos = 0;

    // payload.* variables stand out inside whichever span they sit in.
    auto colorVariables = [&](int from, int to) {
        static const QRegularExpression varRe(QStringLiteral("\\bpayload\\.[A-Za-z0-9_]+"));
        QRegularExpressionMatch m = varRe.match(text, from);
        while (m.hasMatch() && m.capturedStart(0) < to) {
            setFormat(m.capturedStart(0), m.capturedLength(0), m_variable);
            const int next = m.capturedEnd(0);
            if (next >= to) {
                break;
            }
            m = varRe.match(text, next);
        }
    };

    // Continuation of a span that was still open on an earlier line.
    if (state == Tag || state == Expr || state == Comment) {
        const int close = closeIndex(state, text, 0);
        const int content = close < 0 ? len : close;
        if (content > 0) {
            setFormat(0, content, contentFormat(state));
        }
        colorVariables(0, content);
        if (close >= 0) {
            setFormat(close, 2, m_delim);
            pos = close + 2;
            state = None;
        }
        // else: still open at the end of this line, keep the state.
    }

    // New spans on this line.
    while (pos < len) {
        int openState = None;
        const int open = firstOpen(text, pos, openState);
        if (open < 0) {
            break;
        }
        const int close = closeIndex(openState, text, open + 2);
        if (close < 0) {
            // Open span running to the end of the line.
            setFormat(open, 2, m_delim);
            if (len > open + 2) {
                setFormat(open + 2, len - (open + 2), contentFormat(openState));
            }
            colorVariables(open, len);
            state = openState;
            break;
        }
        const int end = close + 2;
        setFormat(open, 2, m_delim);
        if (close > open + 2) {
            setFormat(open + 2, close - (open + 2), contentFormat(openState));
        }
        setFormat(close, 2, m_delim);
        colorVariables(open, end);
        pos = end;
        state = None;
    }

    setCurrentBlockState(state);
}
