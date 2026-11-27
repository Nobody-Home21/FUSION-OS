using System.Collections.ObjectModel;

namespace Defender.Basic;

public readonly record struct TextSpan(int Start, int Length)
{
    public int End => checked(Start + Length);

    public static TextSpan FromBounds(int start, int end)
    {
        if (start < 0 || end < start) throw new ArgumentOutOfRangeException(nameof(start));
        return new TextSpan(start, end - start);
    }
}

public readonly record struct SourcePosition(int Line, int Column)
{
    public override string ToString() => $"{Line + 1}:{Column + 1}";
}

public sealed class SourceText
{
    private readonly int[] _lineStarts;

    public SourceText(string text, string fileName = "")
    {
        Text = text ?? string.Empty;
        FileName = fileName ?? string.Empty;
        var starts = new List<int> { 0 };
        for (var index = 0; index < Text.Length; index++)
        {
            if (Text[index] == '\r')
            {
                if (index + 1 < Text.Length && Text[index + 1] == '\n') index++;
                starts.Add(index + 1);
            }
            else if (Text[index] == '\n')
            {
                starts.Add(index + 1);
            }
        }
        _lineStarts = starts.ToArray();
    }

    public string Text { get; }
    public string FileName { get; }
    public int Length => Text.Length;
    public int LineCount => _lineStarts.Length;
    public char this[int index] => Text[index];

    public SourcePosition GetPosition(int offset)
    {
        if (offset < 0) offset = 0;
        if (offset > Text.Length) offset = Text.Length;
        var line = Array.BinarySearch(_lineStarts, offset);
        if (line < 0) line = ~line - 1;
        return new SourcePosition(line, offset - _lineStarts[line]);
    }

    public string Slice(TextSpan span)
    {
        if (span.Start < 0 || span.End > Text.Length) return string.Empty;
        return Text.Substring(span.Start, span.Length);
    }

    public string GetLineText(int line)
    {
        if (line < 0 || line >= _lineStarts.Length) return string.Empty;
        var start = _lineStarts[line];
        var end = line + 1 < _lineStarts.Length ? _lineStarts[line + 1] : Text.Length;
        while (end > start && (Text[end - 1] == '\r' || Text[end - 1] == '\n')) end--;
        return Text.Substring(start, end - start);
    }
}

public enum DiagnosticSeverity
{
    Information,
    Warning,
    Error
}

public sealed record BasicDiagnostic(
    string Code,
    DiagnosticSeverity Severity,
    string Message,
    string FriendlyMessage,
    string FileName,
    TextSpan Span,
    SourcePosition Position)
{
    public override string ToString()
    {
        var location = string.IsNullOrWhiteSpace(FileName)
            ? Position.ToString()
            : $"{FileName}({Position.Line + 1},{Position.Column + 1})";
        return $"{location}: {Severity.ToString().ToLowerInvariant()} {Code}: {Message}";
    }
}

public sealed class DiagnosticBag
{
    private readonly List<BasicDiagnostic> _diagnostics = new();

    public IReadOnlyList<BasicDiagnostic> Diagnostics => new ReadOnlyCollection<BasicDiagnostic>(_diagnostics);
    public bool HasErrors => _diagnostics.Any(d => d.Severity == DiagnosticSeverity.Error);

    public void Add(BasicDiagnostic diagnostic) => _diagnostics.Add(diagnostic);

    public void AddRange(IEnumerable<BasicDiagnostic> diagnostics)
    {
        if (diagnostics is null) return;
        _diagnostics.AddRange(diagnostics);
    }

    public void Report(SourceText source, TextSpan span, string code, DiagnosticSeverity severity,
        string message, string friendlyMessage)
    {
        Add(new BasicDiagnostic(code, severity, message, friendlyMessage,
            source.FileName, span, source.GetPosition(span.Start)));
    }

    public void Error(SourceText source, TextSpan span, string code, string message, string friendlyMessage) =>
        Report(source, span, code, DiagnosticSeverity.Error, message, friendlyMessage);

    public void Warning(SourceText source, TextSpan span, string code, string message, string friendlyMessage) =>
        Report(source, span, code, DiagnosticSeverity.Warning, message, friendlyMessage);
}
