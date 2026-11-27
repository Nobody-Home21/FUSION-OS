namespace Defender.Basic;

public enum SyntaxKind
{
    BadToken,
    EndOfFileToken,
    NewLineToken,
    IdentifierToken,
    IntegerToken,
    DoubleToken,
    StringToken,
    OpenParenthesisToken,
    CloseParenthesisToken,
    CommaToken,
    DotToken,
    ColonToken,
    PlusToken,
    MinusToken,
    StarToken,
    SlashToken,
    AmpersandToken,
    EqualsToken,
    NotEqualsToken,
    LessToken,
    LessOrEqualsToken,
    GreaterToken,
    GreaterOrEqualsToken,
    OptionKeyword,
    ExplicitKeyword,
    SafeKeyword,
    OnKeyword,
    OffKeyword,
    DimKeyword,
    AsKeyword,
    IntegerKeyword,
    LongKeyword,
    DoubleKeyword,
    BooleanKeyword,
    StringKeyword,
    ObjectKeyword,
    IfKeyword,
    ThenKeyword,
    ElseKeyword,
    EndKeyword,
    WhileKeyword,
    WendKeyword,
    ForKeyword,
    ToKeyword,
    StepKeyword,
    NextKeyword,
    SubKeyword,
    FunctionKeyword,
    ReturnKeyword,
    ExitKeyword,
    PrintKeyword,
    MessageBoxKeyword,
    TrueKeyword,
    FalseKeyword,
    AndKeyword,
    OrKeyword,
    NotKeyword,
    CallKeyword,
    MeKeyword,
    NothingKeyword,
    Program,
    OptionDirective,
    MethodDeclaration,
    Parameter,
    BlockStatement,
    VariableDeclarationStatement,
    AssignmentStatement,
    ExpressionStatement,
    PrintStatement,
    MessageBoxStatement,
    IfStatement,
    WhileStatement,
    ForStatement,
    ReturnStatement,
    ExitStatement,
    LiteralExpression,
    NameExpression,
    MemberAccessExpression,
    UnaryExpression,
    BinaryExpression,
    CallExpression,
    ParenthesizedExpression
}

public sealed record SyntaxToken(
    SyntaxKind Kind,
    int Position,
    string Text,
    object? Value,
    TextSpan Span,
    int Line,
    int Column);

public abstract record SyntaxNode(SyntaxKind Kind, TextSpan Span);

public sealed record OptionDirectiveSyntax(string Name, bool Enabled, TextSpan DirectiveSpan)
    : SyntaxNode(SyntaxKind.OptionDirective, DirectiveSpan);

public sealed record ParameterSyntax(string Name, BasicTypeName Type, TextSpan ParameterSpan)
    : SyntaxNode(SyntaxKind.Parameter, ParameterSpan);

public sealed record ProgramSyntax(
    IReadOnlyList<OptionDirectiveSyntax> Options,
    IReadOnlyList<MethodDeclarationSyntax> Methods,
    IReadOnlyList<StatementSyntax> GlobalStatements,
    TextSpan ProgramSpan)
    : SyntaxNode(SyntaxKind.Program, ProgramSpan);

public sealed record MethodDeclarationSyntax(
    string Name,
    bool IsFunction,
    IReadOnlyList<ParameterSyntax> Parameters,
    BasicTypeName ReturnType,
    BlockStatementSyntax Body,
    TextSpan MethodSpan)
    : SyntaxNode(SyntaxKind.MethodDeclaration, MethodSpan);

public abstract record StatementSyntax(SyntaxKind Kind, TextSpan Span) : SyntaxNode(Kind, Span);

public sealed record BlockStatementSyntax(IReadOnlyList<StatementSyntax> Statements, TextSpan BlockSpan)
    : StatementSyntax(SyntaxKind.BlockStatement, BlockSpan);

public sealed record VariableDeclarationStatementSyntax(
    string Name,
    BasicTypeName Type,
    ExpressionSyntax? Initializer,
    TextSpan StatementSpan)
    : StatementSyntax(SyntaxKind.VariableDeclarationStatement, StatementSpan);

public sealed record AssignmentStatementSyntax(
    ExpressionSyntax Target,
    ExpressionSyntax Value,
    TextSpan StatementSpan)
    : StatementSyntax(SyntaxKind.AssignmentStatement, StatementSpan);

public sealed record ExpressionStatementSyntax(ExpressionSyntax Expression, TextSpan StatementSpan)
    : StatementSyntax(SyntaxKind.ExpressionStatement, StatementSpan);

public sealed record PrintStatementSyntax(ExpressionSyntax Expression, TextSpan StatementSpan)
    : StatementSyntax(SyntaxKind.PrintStatement, StatementSpan);

public sealed record MessageBoxStatementSyntax(ExpressionSyntax Expression, TextSpan StatementSpan)
    : StatementSyntax(SyntaxKind.MessageBoxStatement, StatementSpan);

public sealed record IfStatementSyntax(
    ExpressionSyntax Condition,
    BlockStatementSyntax ThenBlock,
    BlockStatementSyntax? ElseBlock,
    TextSpan StatementSpan)
    : StatementSyntax(SyntaxKind.IfStatement, StatementSpan);

public sealed record WhileStatementSyntax(
    ExpressionSyntax Condition,
    BlockStatementSyntax Body,
    TextSpan StatementSpan)
    : StatementSyntax(SyntaxKind.WhileStatement, StatementSpan);

public sealed record ForStatementSyntax(
    string VariableName,
    ExpressionSyntax Start,
    ExpressionSyntax End,
    ExpressionSyntax? Step,
    BlockStatementSyntax Body,
    TextSpan StatementSpan)
    : StatementSyntax(SyntaxKind.ForStatement, StatementSpan);

public sealed record ReturnStatementSyntax(ExpressionSyntax? Expression, TextSpan StatementSpan)
    : StatementSyntax(SyntaxKind.ReturnStatement, StatementSpan);

public sealed record ExitStatementSyntax(string Target, TextSpan StatementSpan)
    : StatementSyntax(SyntaxKind.ExitStatement, StatementSpan);

public abstract record ExpressionSyntax(SyntaxKind Kind, TextSpan Span) : SyntaxNode(Kind, Span);

public sealed record LiteralExpressionSyntax(object? Value, BasicTypeName Type, TextSpan ExpressionSpan)
    : ExpressionSyntax(SyntaxKind.LiteralExpression, ExpressionSpan);

public sealed record NameExpressionSyntax(string Name, TextSpan ExpressionSpan)
    : ExpressionSyntax(SyntaxKind.NameExpression, ExpressionSpan);

public sealed record MemberAccessExpressionSyntax(ExpressionSyntax Receiver, string Member, TextSpan ExpressionSpan)
    : ExpressionSyntax(SyntaxKind.MemberAccessExpression, ExpressionSpan);

public sealed record UnaryExpressionSyntax(SyntaxKind OperatorKind, ExpressionSyntax Operand, TextSpan ExpressionSpan)
    : ExpressionSyntax(SyntaxKind.UnaryExpression, ExpressionSpan);

public sealed record BinaryExpressionSyntax(ExpressionSyntax Left, SyntaxKind OperatorKind,
    ExpressionSyntax Right, TextSpan ExpressionSpan)
    : ExpressionSyntax(SyntaxKind.BinaryExpression, ExpressionSpan);

public sealed record CallExpressionSyntax(ExpressionSyntax Target, IReadOnlyList<ExpressionSyntax> Arguments,
    TextSpan ExpressionSpan)
    : ExpressionSyntax(SyntaxKind.CallExpression, ExpressionSpan);

public sealed record ParenthesizedExpressionSyntax(ExpressionSyntax Expression, TextSpan ExpressionSpan)
    : ExpressionSyntax(SyntaxKind.ParenthesizedExpression, ExpressionSpan);

public enum BasicTypeName
{
    Void,
    Integer,
    Long,
    Double,
    Boolean,
    String,
    Object,
    Control,
    Unknown
}

public static class SyntaxFacts
{
    private static readonly Dictionary<string, SyntaxKind> Keywords = new(StringComparer.OrdinalIgnoreCase)
    {
        ["OPTION"] = SyntaxKind.OptionKeyword,
        ["EXPLICIT"] = SyntaxKind.ExplicitKeyword,
        ["SAFE"] = SyntaxKind.SafeKeyword,
        ["ON"] = SyntaxKind.OnKeyword,
        ["OFF"] = SyntaxKind.OffKeyword,
        ["DIM"] = SyntaxKind.DimKeyword,
        ["AS"] = SyntaxKind.AsKeyword,
        ["INTEGER"] = SyntaxKind.IntegerKeyword,
        ["LONG"] = SyntaxKind.LongKeyword,
        ["DOUBLE"] = SyntaxKind.DoubleKeyword,
        ["BOOLEAN"] = SyntaxKind.BooleanKeyword,
        ["STRING"] = SyntaxKind.StringKeyword,
        ["OBJECT"] = SyntaxKind.ObjectKeyword,
        ["IF"] = SyntaxKind.IfKeyword,
        ["THEN"] = SyntaxKind.ThenKeyword,
        ["ELSE"] = SyntaxKind.ElseKeyword,
        ["END"] = SyntaxKind.EndKeyword,
        ["WHILE"] = SyntaxKind.WhileKeyword,
        ["WEND"] = SyntaxKind.WendKeyword,
        ["FOR"] = SyntaxKind.ForKeyword,
        ["TO"] = SyntaxKind.ToKeyword,
        ["STEP"] = SyntaxKind.StepKeyword,
        ["NEXT"] = SyntaxKind.NextKeyword,
        ["SUB"] = SyntaxKind.SubKeyword,
        ["FUNCTION"] = SyntaxKind.FunctionKeyword,
        ["RETURN"] = SyntaxKind.ReturnKeyword,
        ["EXIT"] = SyntaxKind.ExitKeyword,
        ["PRINT"] = SyntaxKind.PrintKeyword,
        ["MESSAGEBOX"] = SyntaxKind.MessageBoxKeyword,
        ["TRUE"] = SyntaxKind.TrueKeyword,
        ["FALSE"] = SyntaxKind.FalseKeyword,
        ["AND"] = SyntaxKind.AndKeyword,
        ["OR"] = SyntaxKind.OrKeyword,
        ["NOT"] = SyntaxKind.NotKeyword,
        ["CALL"] = SyntaxKind.CallKeyword,
        ["ME"] = SyntaxKind.MeKeyword,
        ["NOTHING"] = SyntaxKind.NothingKeyword
    };

    public static SyntaxKind GetKeywordKind(string text) =>
        Keywords.TryGetValue(text, out var kind) ? kind : SyntaxKind.IdentifierToken;

    public static int GetUnaryPrecedence(SyntaxKind kind) => kind switch
    {
        SyntaxKind.PlusToken or SyntaxKind.MinusToken or SyntaxKind.NotKeyword => 7,
        _ => 0
    };

    public static int GetBinaryPrecedence(SyntaxKind kind) => kind switch
    {
        SyntaxKind.StarToken or SyntaxKind.SlashToken => 6,
        SyntaxKind.PlusToken or SyntaxKind.MinusToken or SyntaxKind.AmpersandToken => 5,
        SyntaxKind.EqualsToken or SyntaxKind.NotEqualsToken or SyntaxKind.LessToken or
            SyntaxKind.LessOrEqualsToken or SyntaxKind.GreaterToken or SyntaxKind.GreaterOrEqualsToken => 4,
        SyntaxKind.AndKeyword => 3,
        SyntaxKind.OrKeyword => 2,
        _ => 0
    };

    public static BasicTypeName GetTypeName(SyntaxKind kind) => kind switch
    {
        SyntaxKind.IntegerKeyword => BasicTypeName.Integer,
        SyntaxKind.LongKeyword => BasicTypeName.Long,
        SyntaxKind.DoubleKeyword => BasicTypeName.Double,
        SyntaxKind.BooleanKeyword => BasicTypeName.Boolean,
        SyntaxKind.StringKeyword => BasicTypeName.String,
        SyntaxKind.ObjectKeyword => BasicTypeName.Object,
        _ => BasicTypeName.Unknown
    };
}
