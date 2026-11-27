using System.Globalization;
using System.Text;

namespace Defender.Basic;

public sealed class BasicLexer
{
    private readonly SourceText _source;
    private readonly DiagnosticBag _diagnostics = new();
    private int _position;
    private int _line;
    private int _column;

    public BasicLexer(SourceText source)
    {
        _source = source ?? throw new ArgumentNullException(nameof(source));
    }

    public IReadOnlyList<BasicDiagnostic> Diagnostics => _diagnostics.Diagnostics;

    public IReadOnlyList<SyntaxToken> LexAll()
    {
        var tokens = new List<SyntaxToken>();
        while (true)
        {
            var token = NextToken();
            if (token.Kind != SyntaxKind.BadToken) tokens.Add(token);
            if (token.Kind == SyntaxKind.EndOfFileToken) break;
        }
        return tokens;
    }

    public SyntaxToken NextToken()
    {
        SkipHorizontalWhitespaceAndComments();
        var start = _position;
        var line = _line;
        var column = _column;

        if (_position >= _source.Length)
            return Token(SyntaxKind.EndOfFileToken, start, line, column, string.Empty, null);

        var current = Current;
        if (current == '\r' || current == '\n')
        {
            if (current == '\r' && Peek(1) == '\n') Advance();
            Advance();
            return Token(SyntaxKind.NewLineToken, start, line, column,
                _source.Text.Substring(start, _position - start), null);
        }

        if (char.IsLetter(current) || current == '_') return LexIdentifier(start, line, column);
        if (char.IsDigit(current)) return LexNumber(start, line, column);
        if (current == '"') return LexString(start, line, column);

        switch (current)
        {
            case '(':
                Advance(); return Token(SyntaxKind.OpenParenthesisToken, start, line, column, "(", null);
            case ')':
                Advance(); return Token(SyntaxKind.CloseParenthesisToken, start, line, column, ")", null);
            case ',':
                Advance(); return Token(SyntaxKind.CommaToken, start, line, column, ",", null);
            case '.':
                Advance(); return Token(SyntaxKind.DotToken, start, line, column, ".", null);
            case ':':
                Advance(); return Token(SyntaxKind.ColonToken, start, line, column, ":", null);
            case '+':
                Advance(); return Token(SyntaxKind.PlusToken, start, line, column, "+", null);
            case '-':
                Advance(); return Token(SyntaxKind.MinusToken, start, line, column, "-", null);
            case '*':
                Advance(); return Token(SyntaxKind.StarToken, start, line, column, "*", null);
            case '/':
                Advance(); return Token(SyntaxKind.SlashToken, start, line, column, "/", null);
            case '&':
                Advance(); return Token(SyntaxKind.AmpersandToken, start, line, column, "&", null);
            case '=':
                Advance(); return Token(SyntaxKind.EqualsToken, start, line, column, "=", null);
            case '<':
                Advance();
                if (Current == '>') { Advance(); return Token(SyntaxKind.NotEqualsToken, start, line, column, "<>", null); }
                if (Current == '=') { Advance(); return Token(SyntaxKind.LessOrEqualsToken, start, line, column, "<=", null); }
                return Token(SyntaxKind.LessToken, start, line, column, "<", null);
            case '>':
                Advance();
                if (Current == '=') { Advance(); return Token(SyntaxKind.GreaterOrEqualsToken, start, line, column, ">=", null); }
                return Token(SyntaxKind.GreaterToken, start, line, column, ">", null);
            default:
                Advance();
                var text = _source.Text.Substring(start, 1);
                _diagnostics.Error(_source, new TextSpan(start, 1), "DB1001",
                    $"Unexpected character '{text}'.",
                    $"I do not understand the character '{text}'. Remove it or replace it with a normal letter, number, or operator.");
                return Token(SyntaxKind.BadToken, start, line, column, text, null);
        }
    }

    private SyntaxToken LexIdentifier(int start, int line, int column)
    {
        while (char.IsLetterOrDigit(Current) || Current == '_') Advance();
        var text = _source.Text.Substring(start, _position - start);
        return Token(SyntaxFacts.GetKeywordKind(text), start, line, column, text, text);
    }

    private SyntaxToken LexNumber(int start, int line, int column)
    {
        var sawDot = false;
        while (char.IsDigit(Current) || (!sawDot && Current == '.' && char.IsDigit(Peek(1))))
        {
            if (Current == '.') sawDot = true;
            Advance();
        }
        var text = _source.Text.Substring(start, _position - start);
        if (sawDot)
        {
            if (!double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var value))
            {
                _diagnostics.Error(_source, new TextSpan(start, text.Length), "DB1002",
                    $"'{text}' is not a valid number.",
                    $"The number '{text}' is too large or is written incorrectly.");
                value = 0d;
            }
            return Token(SyntaxKind.DoubleToken, start, line, column, text, value);
        }
        if (!long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var integer))
        {
            _diagnostics.Error(_source, new TextSpan(start, text.Length), "DB1003",
                $"'{text}' is outside the supported integer range.",
                $"The whole number '{text}' is too large. Use a smaller number.");
            integer = 0;
        }
        return Token(SyntaxKind.IntegerToken, start, line, column, text, integer);
    }

    private SyntaxToken LexString(int start, int line, int column)
    {
        Advance();
        var value = new StringBuilder();
        var terminated = false;
        while (_position < _source.Length)
        {
            if (Current == '"')
            {
                if (Peek(1) == '"')
                {
                    value.Append('"');
                    Advance(); Advance();
                    continue;
                }
                Advance();
                terminated = true;
                break;
            }
            if (Current == '\r' || Current == '\n') break;
            value.Append(Current);
            Advance();
        }
        if (!terminated)
        {
            _diagnostics.Error(_source, new TextSpan(start, Math.Max(1, _position - start)), "DB1004",
                "String literal is missing its closing quote.",
                "This text starts with a quote but never closes. Add another double quote at the end.");
        }
        var text = _source.Text.Substring(start, _position - start);
        return Token(SyntaxKind.StringToken, start, line, column, text, value.ToString());
    }

    private void SkipHorizontalWhitespaceAndComments()
    {
        while (_position < _source.Length)
        {
            if (Current is ' ' or '\t' or '\f') { Advance(); continue; }
            if (Current == '\'')
            {
                while (_position < _source.Length && Current != '\r' && Current != '\n') Advance();
                continue;
            }
            if ((Current == 'R' || Current == 'r') &&
                (Peek(1) == 'E' || Peek(1) == 'e') &&
                (Peek(2) == 'M' || Peek(2) == 'm') &&
                !char.IsLetterOrDigit(Peek(3)))
            {
                while (_position < _source.Length && Current != '\r' && Current != '\n') Advance();
                continue;
            }
            break;
        }
    }

    private char Current => Peek(0);

    private char Peek(int offset)
    {
        var index = _position + offset;
        return index >= 0 && index < _source.Length ? _source[index] : '\0';
    }

    private void Advance()
    {
        if (_position >= _source.Length) return;
        var value = _source[_position++];
        if (value == '\n') { _line++; _column = 0; }
        else _column++;
    }

    private SyntaxToken Token(SyntaxKind kind, int start, int line, int column, string text, object? value) =>
        new(kind, start, text, value, new TextSpan(start, _position - start), line, column);
}
