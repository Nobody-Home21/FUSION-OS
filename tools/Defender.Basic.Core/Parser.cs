namespace Defender.Basic;

public sealed class BasicParseResult
{
    public BasicParseResult(SourceText source, ProgramSyntax program, IReadOnlyList<BasicDiagnostic> diagnostics)
    {
        Source = source;
        Program = program;
        Diagnostics = diagnostics;
    }

    public SourceText Source { get; }
    public ProgramSyntax Program { get; }
    public IReadOnlyList<BasicDiagnostic> Diagnostics { get; }
    public bool Success => Diagnostics.All(d => d.Severity != DiagnosticSeverity.Error);
}

public sealed class BasicParser
{
    private readonly SourceText _source;
    private readonly IReadOnlyList<SyntaxToken> _tokens;
    private readonly DiagnosticBag _diagnostics = new();
    private int _position;

    public BasicParser(SourceText source)
    {
        _source = source ?? throw new ArgumentNullException(nameof(source));
        var lexer = new BasicLexer(source);
        _tokens = lexer.LexAll();
        _diagnostics.AddRange(lexer.Diagnostics);
    }

    public static BasicParseResult Parse(string text, string fileName = "") =>
        new BasicParser(new SourceText(text, fileName)).Parse();

    public BasicParseResult Parse()
    {
        var options = new List<OptionDirectiveSyntax>();
        var methods = new List<MethodDeclarationSyntax>();
        var globals = new List<StatementSyntax>();
        SkipNewLines();
        while (Current.Kind != SyntaxKind.EndOfFileToken)
        {
            var start = Current.Span.Start;
            if (Current.Kind == SyntaxKind.OptionKeyword)
                options.Add(ParseOption());
            else if (Current.Kind is SyntaxKind.SubKeyword or SyntaxKind.FunctionKeyword)
                methods.Add(ParseMethod());
            else
                globals.Add(ParseStatement());
            ConsumeStatementSeparator(start);
            SkipNewLines();
        }
        var end = Current.Span.End;
        var program = new ProgramSyntax(options, methods, globals, TextSpan.FromBounds(0, end));
        return new BasicParseResult(_source, program, _diagnostics.Diagnostics);
    }

    private OptionDirectiveSyntax ParseOption()
    {
        var start = Match(SyntaxKind.OptionKeyword).Span.Start;
        string name;
        if (Current.Kind == SyntaxKind.ExplicitKeyword) name = NextToken().Text;
        else if (Current.Kind == SyntaxKind.SafeKeyword) name = NextToken().Text;
        else
        {
            name = Match(SyntaxKind.IdentifierToken).Text;
            _diagnostics.Warning(_source, Current.Span, "DB1101",
                $"Unknown compiler option '{name}'.",
                $"The option '{name}' is not recognized and will be ignored.");
        }
        var enabled = Current.Kind != SyntaxKind.OffKeyword;
        if (Current.Kind is SyntaxKind.OnKeyword or SyntaxKind.OffKeyword) NextToken();
        else
            _diagnostics.Error(_source, Current.Span, "DB1102",
                "Option directive requires On or Off.",
                $"Write 'Option {name} On' or 'Option {name} Off'.");
        return new OptionDirectiveSyntax(name, enabled, TextSpan.FromBounds(start, Previous.Span.End));
    }

    private MethodDeclarationSyntax ParseMethod()
    {
        var startToken = NextToken();
        var isFunction = startToken.Kind == SyntaxKind.FunctionKeyword;
        var name = Match(SyntaxKind.IdentifierToken).Text;
        var parameters = new List<ParameterSyntax>();
        if (Current.Kind == SyntaxKind.OpenParenthesisToken)
        {
            NextToken();
            while (Current.Kind is not SyntaxKind.CloseParenthesisToken and not SyntaxKind.EndOfFileToken)
            {
                var parameterStart = Current.Span.Start;
                var parameterName = Match(SyntaxKind.IdentifierToken).Text;
                var parameterType = BasicTypeName.Object;
                if (Current.Kind == SyntaxKind.AsKeyword)
                {
                    NextToken();
                    parameterType = ParseType();
                }
                parameters.Add(new ParameterSyntax(parameterName, parameterType,
                    TextSpan.FromBounds(parameterStart, Previous.Span.End)));
                if (Current.Kind != SyntaxKind.CommaToken) break;
                NextToken();
            }
            Match(SyntaxKind.CloseParenthesisToken);
        }
        var returnType = isFunction ? BasicTypeName.Object : BasicTypeName.Void;
        if (isFunction && Current.Kind == SyntaxKind.AsKeyword)
        {
            NextToken();
            returnType = ParseType();
        }
        RequireLineEnd("A Sub or Function header must end before its code begins.");
        SkipNewLines();
        var statements = ParseStatementsUntil(() => IsEndMethod(isFunction));
        Match(SyntaxKind.EndKeyword);
        Match(isFunction ? SyntaxKind.FunctionKeyword : SyntaxKind.SubKeyword);
        var end = Previous.Span.End;
        return new MethodDeclarationSyntax(name, isFunction, parameters, returnType,
            new BlockStatementSyntax(statements, TextSpan.FromBounds(startToken.Span.End, end)),
            TextSpan.FromBounds(startToken.Span.Start, end));
    }

    private List<StatementSyntax> ParseStatementsUntil(Func<bool> stop)
    {
        var statements = new List<StatementSyntax>();
        while (Current.Kind != SyntaxKind.EndOfFileToken && !stop())
        {
            var start = Current.Span.Start;
            statements.Add(ParseStatement());
            ConsumeStatementSeparator(start);
            SkipNewLines();
        }
        return statements;
    }

    private StatementSyntax ParseStatement()
    {
        return Current.Kind switch
        {
            SyntaxKind.DimKeyword => ParseVariableDeclaration(),
            SyntaxKind.IfKeyword => ParseIfStatement(),
            SyntaxKind.WhileKeyword => ParseWhileStatement(),
            SyntaxKind.ForKeyword => ParseForStatement(),
            SyntaxKind.ReturnKeyword => ParseReturnStatement(),
            SyntaxKind.ExitKeyword => ParseExitStatement(),
            SyntaxKind.PrintKeyword => ParsePrintStatement(),
            SyntaxKind.MessageBoxKeyword => ParseMessageBoxStatement(),
            SyntaxKind.CallKeyword => ParseCallStatement(),
            _ => ParseAssignmentOrExpressionStatement()
        };
    }

    private StatementSyntax ParseVariableDeclaration()
    {
        var start = NextToken().Span.Start;
        var name = Match(SyntaxKind.IdentifierToken).Text;
        var type = BasicTypeName.Object;
        if (Current.Kind == SyntaxKind.AsKeyword)
        {
            NextToken();
            type = ParseType();
        }
        ExpressionSyntax? initializer = null;
        if (Current.Kind == SyntaxKind.EqualsToken)
        {
            NextToken();
            initializer = ParseExpression();
        }
        return new VariableDeclarationStatementSyntax(name, type, initializer,
            TextSpan.FromBounds(start, initializer?.Span.End ?? Previous.Span.End));
    }

    private StatementSyntax ParseIfStatement()
    {
        var start = NextToken().Span.Start;
        var condition = ParseExpression();
        Match(SyntaxKind.ThenKeyword);
        if (!IsLineEnd(Current.Kind))
        {
            var single = ParseStatement();
            return new IfStatementSyntax(condition,
                new BlockStatementSyntax(new[] { single }, single.Span), null,
                TextSpan.FromBounds(start, single.Span.End));
        }
        RequireLineEnd("Start the code inside If on the next line.");
        SkipNewLines();
        var thenStatements = ParseStatementsUntil(() =>
            Current.Kind == SyntaxKind.ElseKeyword || IsEndIf());
        BlockStatementSyntax? elseBlock = null;
        if (Current.Kind == SyntaxKind.ElseKeyword)
        {
            var elseStart = NextToken().Span.Start;
            RequireLineEnd("Start the Else code on the next line.");
            SkipNewLines();
            var elseStatements = ParseStatementsUntil(IsEndIf);
            var elseEnd = elseStatements.Count == 0 ? elseStart : elseStatements[^1].Span.End;
            elseBlock = new BlockStatementSyntax(elseStatements, TextSpan.FromBounds(elseStart, elseEnd));
        }
        Match(SyntaxKind.EndKeyword);
        Match(SyntaxKind.IfKeyword);
        var end = Previous.Span.End;
        return new IfStatementSyntax(condition,
            new BlockStatementSyntax(thenStatements,
                TextSpan.FromBounds(condition.Span.End, thenStatements.Count == 0 ? condition.Span.End : thenStatements[^1].Span.End)),
            elseBlock, TextSpan.FromBounds(start, end));
    }

    private StatementSyntax ParseWhileStatement()
    {
        var start = NextToken().Span.Start;
        var condition = ParseExpression();
        RequireLineEnd("Start the code inside While on the next line.");
        SkipNewLines();
        var body = ParseStatementsUntil(() => Current.Kind == SyntaxKind.WendKeyword ||
            (Current.Kind == SyntaxKind.EndKeyword && Peek(1).Kind == SyntaxKind.WhileKeyword));
        if (Current.Kind == SyntaxKind.WendKeyword) NextToken();
        else { Match(SyntaxKind.EndKeyword); Match(SyntaxKind.WhileKeyword); }
        return new WhileStatementSyntax(condition,
            new BlockStatementSyntax(body, TextSpan.FromBounds(condition.Span.End,
                body.Count == 0 ? condition.Span.End : body[^1].Span.End)),
            TextSpan.FromBounds(start, Previous.Span.End));
    }

    private StatementSyntax ParseForStatement()
    {
        var start = NextToken().Span.Start;
        var name = Match(SyntaxKind.IdentifierToken).Text;
        Match(SyntaxKind.EqualsToken);
        var first = ParseExpression();
        Match(SyntaxKind.ToKeyword);
        var last = ParseExpression();
        ExpressionSyntax? step = null;
        if (Current.Kind == SyntaxKind.StepKeyword) { NextToken(); step = ParseExpression(); }
        RequireLineEnd("Start the code inside For on the next line.");
        SkipNewLines();
        var body = ParseStatementsUntil(() => Current.Kind == SyntaxKind.NextKeyword);
        Match(SyntaxKind.NextKeyword);
        if (Current.Kind == SyntaxKind.IdentifierToken) NextToken();
        return new ForStatementSyntax(name, first, last, step,
            new BlockStatementSyntax(body, TextSpan.FromBounds(last.Span.End,
                body.Count == 0 ? last.Span.End : body[^1].Span.End)),
            TextSpan.FromBounds(start, Previous.Span.End));
    }

    private StatementSyntax ParseReturnStatement()
    {
        var start = NextToken().Span.Start;
        ExpressionSyntax? expression = null;
        if (!IsLineEnd(Current.Kind)) expression = ParseExpression();
        return new ReturnStatementSyntax(expression,
            TextSpan.FromBounds(start, expression?.Span.End ?? Previous.Span.End));
    }

    private StatementSyntax ParseExitStatement()
    {
        var start = NextToken().Span.Start;
        var target = Current.Kind is SyntaxKind.SubKeyword or SyntaxKind.FunctionKeyword or
            SyntaxKind.ForKeyword or SyntaxKind.WhileKeyword ? NextToken().Text : string.Empty;
        if (string.IsNullOrEmpty(target))
            _diagnostics.Error(_source, Current.Span, "DB1103", "Exit requires Sub, Function, For, or While.",
                "Tell Fusion Basic what to leave, for example 'Exit Sub' or 'Exit For'.");
        return new ExitStatementSyntax(target, TextSpan.FromBounds(start, Previous.Span.End));
    }

    private StatementSyntax ParsePrintStatement()
    {
        var start = NextToken().Span.Start;
        var expression = ParseExpression();
        return new PrintStatementSyntax(expression, TextSpan.FromBounds(start, expression.Span.End));
    }

    private StatementSyntax ParseMessageBoxStatement()
    {
        var start = NextToken().Span.Start;
        ExpressionSyntax expression;
        if (Current.Kind == SyntaxKind.OpenParenthesisToken)
        {
            NextToken();
            expression = ParseExpression();
            Match(SyntaxKind.CloseParenthesisToken);
        }
        else expression = ParseExpression();
        return new MessageBoxStatementSyntax(expression, TextSpan.FromBounds(start, Previous.Span.End));
    }

    private StatementSyntax ParseCallStatement()
    {
        var start = NextToken().Span.Start;
        var expression = ParseExpression();
        return new ExpressionStatementSyntax(expression, TextSpan.FromBounds(start, expression.Span.End));
    }

    private StatementSyntax ParseAssignmentOrExpressionStatement()
    {
        // In BASIC, '=' is both assignment and equality.  At statement scope we
        // first parse only a possible l-value (Name or Control.Property).  This
        // prevents `Count = Count + 1` from being consumed as an equality
        // expression before the parser has a chance to recognize assignment.
        var checkpoint = _position;
        var target = ParsePostfixExpression();
        if (Current.Kind == SyntaxKind.EqualsToken && IsAssignable(target))
        {
            NextToken();
            var value = ParseExpression();
            return new AssignmentStatementSyntax(target, value,
                TextSpan.FromBounds(target.Span.Start, value.Span.End));
        }

        _position = checkpoint;
        var expression = ParseExpression();
        return new ExpressionStatementSyntax(expression, expression.Span);
    }

    private ExpressionSyntax ParseExpression(int parentPrecedence = 0)
    {
        ExpressionSyntax left;
        var unaryPrecedence = SyntaxFacts.GetUnaryPrecedence(Current.Kind);
        if (unaryPrecedence != 0 && unaryPrecedence >= parentPrecedence)
        {
            var operatorToken = NextToken();
            var operand = ParseExpression(unaryPrecedence);
            left = new UnaryExpressionSyntax(operatorToken.Kind, operand,
                TextSpan.FromBounds(operatorToken.Span.Start, operand.Span.End));
        }
        else left = ParsePostfixExpression();

        while (true)
        {
            var precedence = SyntaxFacts.GetBinaryPrecedence(Current.Kind);
            if (precedence == 0 || precedence <= parentPrecedence) break;
            var operatorToken = NextToken();
            var right = ParseExpression(precedence);
            left = new BinaryExpressionSyntax(left, operatorToken.Kind, right,
                TextSpan.FromBounds(left.Span.Start, right.Span.End));
        }
        return left;
    }

    private ExpressionSyntax ParsePostfixExpression()
    {
        var expression = ParsePrimaryExpression();
        while (true)
        {
            if (Current.Kind == SyntaxKind.DotToken)
            {
                NextToken();
                var member = Match(SyntaxKind.IdentifierToken);
                expression = new MemberAccessExpressionSyntax(expression, member.Text,
                    TextSpan.FromBounds(expression.Span.Start, member.Span.End));
                continue;
            }
            if (Current.Kind == SyntaxKind.OpenParenthesisToken)
            {
                var start = expression.Span.Start;
                NextToken();
                var arguments = new List<ExpressionSyntax>();
                while (Current.Kind is not SyntaxKind.CloseParenthesisToken and not SyntaxKind.EndOfFileToken)
                {
                    arguments.Add(ParseExpression());
                    if (Current.Kind != SyntaxKind.CommaToken) break;
                    NextToken();
                }
                var close = Match(SyntaxKind.CloseParenthesisToken);
                expression = new CallExpressionSyntax(expression, arguments,
                    TextSpan.FromBounds(start, close.Span.End));
                continue;
            }
            break;
        }
        return expression;
    }

    private ExpressionSyntax ParsePrimaryExpression()
    {
        var token = Current;
        switch (token.Kind)
        {
            case SyntaxKind.OpenParenthesisToken:
                NextToken();
                var expression = ParseExpression();
                var close = Match(SyntaxKind.CloseParenthesisToken);
                return new ParenthesizedExpressionSyntax(expression,
                    TextSpan.FromBounds(token.Span.Start, close.Span.End));
            case SyntaxKind.TrueKeyword:
                NextToken(); return new LiteralExpressionSyntax(true, BasicTypeName.Boolean, token.Span);
            case SyntaxKind.FalseKeyword:
                NextToken(); return new LiteralExpressionSyntax(false, BasicTypeName.Boolean, token.Span);
            case SyntaxKind.NothingKeyword:
                NextToken(); return new LiteralExpressionSyntax(null, BasicTypeName.Object, token.Span);
            case SyntaxKind.IntegerToken:
                NextToken(); return new LiteralExpressionSyntax(token.Value, BasicTypeName.Long, token.Span);
            case SyntaxKind.DoubleToken:
                NextToken(); return new LiteralExpressionSyntax(token.Value, BasicTypeName.Double, token.Span);
            case SyntaxKind.StringToken:
                NextToken(); return new LiteralExpressionSyntax(token.Value, BasicTypeName.String, token.Span);
            case SyntaxKind.MeKeyword:
            case SyntaxKind.IdentifierToken:
            case SyntaxKind.MessageBoxKeyword:
                NextToken(); return new NameExpressionSyntax(token.Text, token.Span);
            default:
                _diagnostics.Error(_source, token.Span, "DB1104",
                    $"Expected an expression but found '{token.Text}'.",
                    "Fusion Basic expected a value here, such as a number, text in quotes, or a variable name.");
                NextToken();
                return new LiteralExpressionSyntax(0L, BasicTypeName.Long, token.Span);
        }
    }

    private BasicTypeName ParseType()
    {
        var type = SyntaxFacts.GetTypeName(Current.Kind);
        if (type != BasicTypeName.Unknown) { NextToken(); return type; }
        if (Current.Kind == SyntaxKind.IdentifierToken)
        {
            var text = NextToken().Text;
            if (text.Equals("Control", StringComparison.OrdinalIgnoreCase)) return BasicTypeName.Control;
        }
        _diagnostics.Error(_source, Current.Span, "DB1105", "Unknown type name.",
            "Use Integer, Long, Double, Boolean, String, Object, or Control after 'As'.");
        if (Current.Kind != SyntaxKind.EndOfFileToken) NextToken();
        return BasicTypeName.Unknown;
    }

    private void RequireLineEnd(string friendlyMessage)
    {
        if (!IsLineEnd(Current.Kind))
            _diagnostics.Error(_source, Current.Span, "DB1106", "Expected the end of the line.", friendlyMessage);
        while (!IsLineEnd(Current.Kind)) NextToken();
    }

    private void ConsumeStatementSeparator(int statementStart)
    {
        if (Current.Kind == SyntaxKind.ColonToken) { NextToken(); return; }
        if (IsLineEnd(Current.Kind)) return;
        _diagnostics.Error(_source, TextSpan.FromBounds(statementStart, Current.Span.End), "DB1107",
            "Unexpected text after the statement.",
            "Put one instruction on each line, or separate instructions with a colon.");
        while (!IsLineEnd(Current.Kind) && Current.Kind != SyntaxKind.ColonToken) NextToken();
        if (Current.Kind == SyntaxKind.ColonToken) NextToken();
    }

    private bool IsEndMethod(bool function) => Current.Kind == SyntaxKind.EndKeyword &&
        Peek(1).Kind == (function ? SyntaxKind.FunctionKeyword : SyntaxKind.SubKeyword);

    private bool IsEndIf() => Current.Kind == SyntaxKind.EndKeyword && Peek(1).Kind == SyntaxKind.IfKeyword;

    private static bool IsAssignable(ExpressionSyntax expression) =>
        expression is NameExpressionSyntax or MemberAccessExpressionSyntax;

    private static bool IsLineEnd(SyntaxKind kind) =>
        kind is SyntaxKind.NewLineToken or SyntaxKind.EndOfFileToken;

    private void SkipNewLines()
    {
        while (Current.Kind == SyntaxKind.NewLineToken) NextToken();
    }

    private SyntaxToken Match(SyntaxKind kind)
    {
        if (Current.Kind == kind) return NextToken();
        var found = Current;
        _diagnostics.Error(_source, found.Span, "DB1108",
            $"Expected {kind} but found {found.Kind}.",
            $"This line is incomplete. Fusion Basic expected {Describe(kind)} here.");
        return new SyntaxToken(kind, found.Position, string.Empty, null,
            new TextSpan(found.Position, 0), found.Line, found.Column);
    }

    private static string Describe(SyntaxKind kind) => kind switch
    {
        SyntaxKind.IdentifierToken => "a name",
        SyntaxKind.CloseParenthesisToken => "a closing parenthesis ')'",
        SyntaxKind.EndKeyword => "the word End",
        SyntaxKind.IfKeyword => "the word If",
        SyntaxKind.SubKeyword => "the word Sub",
        SyntaxKind.FunctionKeyword => "the word Function",
        SyntaxKind.ToKeyword => "the word To",
        SyntaxKind.ThenKeyword => "the word Then",
        SyntaxKind.EqualsToken => "an equals sign '='",
        _ => kind.ToString()
    };

    private SyntaxToken Current => Peek(0);
    private SyntaxToken Previous => _position == 0 ? _tokens[0] : _tokens[Math.Min(_position - 1, _tokens.Count - 1)];
    private SyntaxToken Peek(int offset)
    {
        var index = _position + offset;
        return index >= _tokens.Count ? _tokens[^1] : _tokens[index];
    }
    private SyntaxToken NextToken()
    {
        var current = Current;
        if (_position < _tokens.Count) _position++;
        return current;
    }
}
