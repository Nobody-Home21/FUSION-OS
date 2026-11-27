using System.Collections.ObjectModel;

namespace Defender.Basic;

public sealed record VariableSymbol(string Name, BasicTypeName Type, bool IsParameter, TextSpan DeclarationSpan);

public sealed record MethodSymbol(
    string Name,
    bool IsFunction,
    IReadOnlyList<VariableSymbol> Parameters,
    BasicTypeName ReturnType,
    MethodDeclarationSyntax Declaration);

public sealed record ControlSymbol(string Name, BasicControlKind Kind);

public sealed class SemanticModel
{
    internal SemanticModel(SourceText source, ProgramSyntax syntax,
        IReadOnlyDictionary<string, MethodSymbol> methods,
        IReadOnlyDictionary<string, ControlSymbol> controls,
        IReadOnlyDictionary<SyntaxNode, BasicTypeName> types,
        IReadOnlyList<BasicDiagnostic> diagnostics)
    {
        Source = source;
        Syntax = syntax;
        Methods = methods;
        Controls = controls;
        Types = types;
        Diagnostics = diagnostics;
    }

    public SourceText Source { get; }
    public ProgramSyntax Syntax { get; }
    public IReadOnlyDictionary<string, MethodSymbol> Methods { get; }
    public IReadOnlyDictionary<string, ControlSymbol> Controls { get; }
    public IReadOnlyDictionary<SyntaxNode, BasicTypeName> Types { get; }
    public IReadOnlyList<BasicDiagnostic> Diagnostics { get; }
    public bool Success => Diagnostics.All(d => d.Severity != DiagnosticSeverity.Error);
    public BasicTypeName GetType(ExpressionSyntax expression) =>
        Types.TryGetValue(expression, out var type) ? type : BasicTypeName.Unknown;
}

public sealed class BasicCompilation
{
    private readonly List<BasicParseResult> _syntaxTrees;
    private readonly BasicProject? _project;

    public BasicCompilation(IEnumerable<BasicParseResult> syntaxTrees, BasicProject? project = null)
    {
        _syntaxTrees = syntaxTrees?.ToList() ?? throw new ArgumentNullException(nameof(syntaxTrees));
        _project = project;
    }

    public IReadOnlyList<BasicParseResult> SyntaxTrees => _syntaxTrees;

    public CompilationResult Analyze()
    {
        var diagnostics = new DiagnosticBag();
        foreach (var tree in _syntaxTrees) diagnostics.AddRange(tree.Diagnostics);
        var methodTable = new Dictionary<string, MethodSymbol>(StringComparer.OrdinalIgnoreCase);
        var controlTable = new Dictionary<string, ControlSymbol>(StringComparer.OrdinalIgnoreCase);
        if (_project is not null)
        {
            foreach (var form in _project.Forms)
            {
                foreach (var control in form.Controls)
                {
                    if (!controlTable.TryAdd(control.Name, new ControlSymbol(control.Name, control.Kind)))
                    {
                        var source = _syntaxTrees.Count > 0 ? _syntaxTrees[0].Source : new SourceText(string.Empty);
                        diagnostics.Error(source, new TextSpan(0, 0), "DB2001",
                            $"Control name '{control.Name}' is used more than once.",
                            $"Two controls are named '{control.Name}'. Give each control a different name in the Properties window.");
                    }
                }
            }
        }

        foreach (var tree in _syntaxTrees)
        {
            foreach (var method in tree.Program.Methods)
            {
                var parameters = method.Parameters.Select(p =>
                    new VariableSymbol(p.Name, NormalizeType(p.Type), true, p.Span)).ToArray();
                var symbol = new MethodSymbol(method.Name, method.IsFunction, parameters,
                    NormalizeType(method.ReturnType), method);
                if (!methodTable.TryAdd(method.Name, symbol))
                    diagnostics.Error(tree.Source, method.Span, "DB2002",
                        $"Method '{method.Name}' is declared more than once.",
                        $"There are two Subs or Functions named '{method.Name}'. Rename one of them.");
                ReportDuplicateParameters(tree.Source, method, parameters, diagnostics);
            }
        }

        var models = new List<SemanticModel>();
        foreach (var tree in _syntaxTrees)
        {
            var binder = new SemanticBinder(tree.Source, tree.Program, methodTable, controlTable, diagnostics);
            models.Add(binder.Bind());
        }
        return new CompilationResult(models, diagnostics.Diagnostics);
    }

    private static void ReportDuplicateParameters(SourceText source, MethodDeclarationSyntax method,
        IReadOnlyList<VariableSymbol> parameters, DiagnosticBag diagnostics)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var parameter in parameters)
            if (!names.Add(parameter.Name))
                diagnostics.Error(source, parameter.DeclarationSpan, "DB2003",
                    $"Parameter '{parameter.Name}' is repeated in '{method.Name}'.",
                    $"The name '{parameter.Name}' appears twice in the same parameter list. Rename one parameter.");
    }

    private static BasicTypeName NormalizeType(BasicTypeName type) =>
        type is BasicTypeName.Unknown ? BasicTypeName.Object : type;
}

public sealed class CompilationResult
{
    internal CompilationResult(IReadOnlyList<SemanticModel> models, IReadOnlyList<BasicDiagnostic> diagnostics)
    {
        Models = models;
        Diagnostics = diagnostics;
    }

    public IReadOnlyList<SemanticModel> Models { get; }
    public IReadOnlyList<BasicDiagnostic> Diagnostics { get; }
    public bool Success => Diagnostics.All(d => d.Severity != DiagnosticSeverity.Error);
}

internal sealed class SemanticBinder
{
    private readonly SourceText _source;
    private readonly ProgramSyntax _program;
    private readonly IReadOnlyDictionary<string, MethodSymbol> _methods;
    private readonly IReadOnlyDictionary<string, ControlSymbol> _controls;
    private readonly DiagnosticBag _diagnostics;
    private readonly Dictionary<SyntaxNode, BasicTypeName> _types = new();
    private readonly Stack<Dictionary<string, VariableSymbol>> _scopes = new();
    private MethodSymbol? _currentMethod;

    internal SemanticBinder(SourceText source, ProgramSyntax program,
        IReadOnlyDictionary<string, MethodSymbol> methods,
        IReadOnlyDictionary<string, ControlSymbol> controls,
        DiagnosticBag diagnostics)
    {
        _source = source;
        _program = program;
        _methods = methods;
        _controls = controls;
        _diagnostics = diagnostics;
    }

    internal SemanticModel Bind()
    {
        PushScope();
        foreach (var statement in _program.GlobalStatements) BindStatement(statement);
        PopScope();
        foreach (var method in _program.Methods)
        {
            _currentMethod = _methods.TryGetValue(method.Name, out var symbol) ? symbol : null;
            PushScope();
            if (_currentMethod is not null)
                foreach (var parameter in _currentMethod.Parameters) Declare(parameter);
            BindBlock(method.Body);
            PopScope();
        }
        return new SemanticModel(_source, _program, _methods, _controls,
            new ReadOnlyDictionary<SyntaxNode, BasicTypeName>(_types), _diagnostics.Diagnostics);
    }

    private void BindBlock(BlockStatementSyntax block)
    {
        PushScope();
        foreach (var statement in block.Statements) BindStatement(statement);
        PopScope();
    }

    private void BindStatement(StatementSyntax statement)
    {
        switch (statement)
        {
            case BlockStatementSyntax block:
                BindBlock(block);
                break;
            case VariableDeclarationStatementSyntax variable:
                var declaredType = variable.Type == BasicTypeName.Object && variable.Initializer is not null
                    ? BindExpression(variable.Initializer) : Normalize(variable.Type);
                if (variable.Initializer is not null)
                {
                    var initializerType = GetType(variable.Initializer);
                    RequireConvertible(initializerType, declaredType, variable.Initializer.Span);
                }
                Declare(new VariableSymbol(variable.Name, declaredType, false, variable.Span));
                break;
            case AssignmentStatementSyntax assignment:
                var targetType = BindAssignmentTarget(assignment.Target);
                var valueType = BindExpression(assignment.Value);
                RequireConvertible(valueType, targetType, assignment.Value.Span);
                break;
            case ExpressionStatementSyntax expressionStatement:
                BindExpression(expressionStatement.Expression);
                break;
            case PrintStatementSyntax print:
                BindExpression(print.Expression);
                break;
            case MessageBoxStatementSyntax message:
                var messageType = BindExpression(message.Expression);
                RequireConvertible(messageType, BasicTypeName.String, message.Expression.Span);
                break;
            case IfStatementSyntax conditional:
                RequireBoolean(BindExpression(conditional.Condition), conditional.Condition.Span);
                BindBlock(conditional.ThenBlock);
                if (conditional.ElseBlock is not null) BindBlock(conditional.ElseBlock);
                break;
            case WhileStatementSyntax loop:
                RequireBoolean(BindExpression(loop.Condition), loop.Condition.Span);
                BindBlock(loop.Body);
                break;
            case ForStatementSyntax forStatement:
                var existing = LookupVariable(forStatement.VariableName);
                if (existing is null)
                {
                    existing = new VariableSymbol(forStatement.VariableName, BasicTypeName.Long, false, forStatement.Span);
                    Declare(existing);
                }
                else if (!IsNumeric(existing.Type))
                    _diagnostics.Error(_source, forStatement.Span, "DB2004",
                        $"For variable '{existing.Name}' is not numeric.",
                        $"The loop counter '{existing.Name}' must be an Integer, Long, or Double.");
                RequireNumeric(BindExpression(forStatement.Start), forStatement.Start.Span);
                RequireNumeric(BindExpression(forStatement.End), forStatement.End.Span);
                if (forStatement.Step is not null) RequireNumeric(BindExpression(forStatement.Step), forStatement.Step.Span);
                BindBlock(forStatement.Body);
                break;
            case ReturnStatementSyntax returnStatement:
                var expected = _currentMethod?.ReturnType ?? BasicTypeName.Void;
                if (expected == BasicTypeName.Void && returnStatement.Expression is not null)
                    _diagnostics.Error(_source, returnStatement.Span, "DB2005",
                        "A Sub cannot return a value.",
                        "Remove the value after Return, or change this Sub into a Function.");
                else if (expected != BasicTypeName.Void && returnStatement.Expression is null)
                    _diagnostics.Error(_source, returnStatement.Span, "DB2006",
                        "A Function must return a value.",
                        $"Add a value after Return for function '{_currentMethod?.Name}'.");
                else if (returnStatement.Expression is not null)
                    RequireConvertible(BindExpression(returnStatement.Expression), expected, returnStatement.Expression.Span);
                break;
            case ExitStatementSyntax:
                break;
        }
    }

    private BasicTypeName BindAssignmentTarget(ExpressionSyntax target)
    {
        switch (target)
        {
            case NameExpressionSyntax name:
                var variable = LookupVariable(name.Name);
                if (variable is null)
                {
                    _diagnostics.Error(_source, name.Span, "DB2007",
                        $"Variable '{name.Name}' is not declared.",
                        $"Fusion Basic does not know what '{name.Name}' is. Add 'Dim {name.Name} As ...' before using it.");
                    return SetType(target, BasicTypeName.Unknown);
                }
                return SetType(target, variable.Type);
            case MemberAccessExpressionSyntax member:
                var receiverType = BindExpression(member.Receiver);
                if (receiverType != BasicTypeName.Control && receiverType != BasicTypeName.Object)
                    _diagnostics.Error(_source, member.Span, "DB2008",
                        $"'{member.Member}' cannot be assigned on {receiverType}.",
                        "Only a control property, such as Button1.Text, can be changed this way.");
                return SetType(target, GetControlPropertyType(member.Member));
            default:
                _diagnostics.Error(_source, target.Span, "DB2009", "The left side of '=' cannot be changed.",
                    "Put a variable or control property on the left side of the equals sign.");
                return SetType(target, BasicTypeName.Unknown);
        }
    }

    private BasicTypeName BindExpression(ExpressionSyntax expression)
    {
        switch (expression)
        {
            case LiteralExpressionSyntax literal:
                return SetType(expression, literal.Type);
            case NameExpressionSyntax name:
                var variable = LookupVariable(name.Name);
                if (variable is not null) return SetType(expression, variable.Type);
                if (_controls.ContainsKey(name.Name)) return SetType(expression, BasicTypeName.Control);
                if (_methods.ContainsKey(name.Name)) return SetType(expression, BasicTypeName.Object);
                if (IsBuiltin(name.Name)) return SetType(expression, BasicTypeName.Object);
                _diagnostics.Error(_source, name.Span, "DB2010", $"Name '{name.Name}' is not declared.",
                    $"Fusion Basic cannot find '{name.Name}'. Check the spelling or declare it with Dim.");
                return SetType(expression, BasicTypeName.Unknown);
            case MemberAccessExpressionSyntax member:
                var receiverType = BindExpression(member.Receiver);
                if (receiverType is not BasicTypeName.Control and not BasicTypeName.Object)
                    _diagnostics.Error(_source, member.Span, "DB2011",
                        $"Type {receiverType} does not have member '{member.Member}'.",
                        $"'{member.Member}' can be used on controls, but not on this kind of value.");
                return SetType(expression, GetControlPropertyType(member.Member));
            case ParenthesizedExpressionSyntax parenthesized:
                return SetType(expression, BindExpression(parenthesized.Expression));
            case UnaryExpressionSyntax unary:
                return SetType(expression, BindUnary(unary));
            case BinaryExpressionSyntax binary:
                return SetType(expression, BindBinary(binary));
            case CallExpressionSyntax call:
                return SetType(expression, BindCall(call));
            default:
                return SetType(expression, BasicTypeName.Unknown);
        }
    }

    private BasicTypeName BindUnary(UnaryExpressionSyntax unary)
    {
        var operand = BindExpression(unary.Operand);
        if (unary.OperatorKind == SyntaxKind.NotKeyword)
        {
            RequireBoolean(operand, unary.Operand.Span);
            return BasicTypeName.Boolean;
        }
        RequireNumeric(operand, unary.Operand.Span);
        return operand;
    }

    private BasicTypeName BindBinary(BinaryExpressionSyntax binary)
    {
        var left = BindExpression(binary.Left);
        var right = BindExpression(binary.Right);
        if (binary.OperatorKind is SyntaxKind.EqualsToken or SyntaxKind.NotEqualsToken or
            SyntaxKind.LessToken or SyntaxKind.LessOrEqualsToken or SyntaxKind.GreaterToken or
            SyntaxKind.GreaterOrEqualsToken)
        {
            if (!CanConvert(left, right) && !CanConvert(right, left))
                _diagnostics.Error(_source, binary.Span, "DB2012",
                    $"Values of type {left} and {right} cannot be compared.",
                    "Compare two values of the same kind, such as two numbers or two pieces of text.");
            return BasicTypeName.Boolean;
        }
        if (binary.OperatorKind is SyntaxKind.AndKeyword or SyntaxKind.OrKeyword)
        {
            RequireBoolean(left, binary.Left.Span);
            RequireBoolean(right, binary.Right.Span);
            return BasicTypeName.Boolean;
        }
        if (binary.OperatorKind == SyntaxKind.AmpersandToken || left == BasicTypeName.String || right == BasicTypeName.String)
            return BasicTypeName.String;
        RequireNumeric(left, binary.Left.Span);
        RequireNumeric(right, binary.Right.Span);
        return left == BasicTypeName.Double || right == BasicTypeName.Double ? BasicTypeName.Double : BasicTypeName.Long;
    }

    private BasicTypeName BindCall(CallExpressionSyntax call)
    {
        if (call.Target is not NameExpressionSyntax name)
        {
            BindExpression(call.Target);
            foreach (var argument in call.Arguments) BindExpression(argument);
            return BasicTypeName.Object;
        }
        foreach (var argument in call.Arguments) BindExpression(argument);
        if (_methods.TryGetValue(name.Name, out var method))
        {
            if (call.Arguments.Count != method.Parameters.Count)
                _diagnostics.Error(_source, call.Span, "DB2013",
                    $"'{method.Name}' expects {method.Parameters.Count} argument(s), but {call.Arguments.Count} were supplied.",
                    $"Give '{method.Name}' exactly {method.Parameters.Count} value(s) inside the parentheses.");
            var count = Math.Min(call.Arguments.Count, method.Parameters.Count);
            for (var index = 0; index < count; index++)
                RequireConvertible(GetType(call.Arguments[index]), method.Parameters[index].Type, call.Arguments[index].Span);
            return method.ReturnType;
        }
        return name.Name.ToUpperInvariant() switch
        {
            "LEN" => BasicTypeName.Long,
            "VAL" => BasicTypeName.Double,
            "CSTR" or "TOSTRING" or "GETTEXT" or "NOW" => BasicTypeName.String,
            "CINT" or "CLNG" => BasicTypeName.Long,
            "CDBL" => BasicTypeName.Double,
            "MESSAGEBOX" or "PRINT" or "SETTEXT" or "CLOSE" or "SLEEP" => BasicTypeName.Void,
            _ => ReportUnknownCall(name)
        };
    }

    private BasicTypeName ReportUnknownCall(NameExpressionSyntax name)
    {
        _diagnostics.Error(_source, name.Span, "DB2014", $"Sub or Function '{name.Name}' does not exist.",
            $"Fusion Basic cannot find '{name.Name}'. Check its spelling or create a Sub or Function with that name.");
        return BasicTypeName.Unknown;
    }

    private void Declare(VariableSymbol symbol)
    {
        var scope = _scopes.Peek();
        if (!scope.TryAdd(symbol.Name, symbol))
            _diagnostics.Error(_source, symbol.DeclarationSpan, "DB2015",
                $"Variable '{symbol.Name}' is already declared in this block.",
                $"'{symbol.Name}' already exists here. Choose a different variable name.");
    }

    private VariableSymbol? LookupVariable(string name)
    {
        foreach (var scope in _scopes)
            if (scope.TryGetValue(name, out var symbol)) return symbol;
        return null;
    }

    private void PushScope() => _scopes.Push(new Dictionary<string, VariableSymbol>(StringComparer.OrdinalIgnoreCase));
    private void PopScope() => _scopes.Pop();

    private BasicTypeName SetType(SyntaxNode node, BasicTypeName type)
    {
        _types[node] = type;
        return type;
    }

    private BasicTypeName GetType(SyntaxNode node) =>
        _types.TryGetValue(node, out var type) ? type : BasicTypeName.Unknown;

    private void RequireBoolean(BasicTypeName type, TextSpan span)
    {
        if (type is not BasicTypeName.Boolean and not BasicTypeName.Unknown)
            _diagnostics.Error(_source, span, "DB2016", $"Expected Boolean but found {type}.",
                "This decision needs True or False. Compare values first, for example: Score > 10.");
    }

    private void RequireNumeric(BasicTypeName type, TextSpan span)
    {
        if (!IsNumeric(type) && type != BasicTypeName.Unknown)
            _diagnostics.Error(_source, span, "DB2017", $"Expected a number but found {type}.",
                "Use an Integer, Long, or Double value here.");
    }

    private void RequireConvertible(BasicTypeName source, BasicTypeName target, TextSpan span)
    {
        if (!CanConvert(source, target))
            _diagnostics.Error(_source, span, "DB2018", $"Cannot convert {source} to {target}.",
                $"This value is {source}, but this place needs {target}. Convert it or use a matching value.");
    }

    private static bool CanConvert(BasicTypeName source, BasicTypeName target)
    {
        if (source == BasicTypeName.Unknown || target == BasicTypeName.Unknown ||
            source == target || target == BasicTypeName.Object) return true;
        if (IsNumeric(source) && IsNumeric(target)) return true;
        if (target == BasicTypeName.String) return true;
        return false;
    }

    private static bool IsNumeric(BasicTypeName type) =>
        type is BasicTypeName.Integer or BasicTypeName.Long or BasicTypeName.Double;

    private static BasicTypeName Normalize(BasicTypeName type) => type switch
    {
        BasicTypeName.Unknown => BasicTypeName.Object,
        BasicTypeName.Integer => BasicTypeName.Long,
        _ => type
    };

    private static bool IsBuiltin(string name) => name.Equals("Len", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("Val", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("CStr", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("ToString", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("CInt", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("CLng", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("CDbl", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("MessageBox", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("Print", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("GetText", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("SetText", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("Close", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("Sleep", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("Now", StringComparison.OrdinalIgnoreCase);

    private static BasicTypeName GetControlPropertyType(string member) => member.ToUpperInvariant() switch
    {
        "TEXT" or "NAME" => BasicTypeName.String,
        "LEFT" or "TOP" or "WIDTH" or "HEIGHT" or "VALUE" or "MAXIMUM" or "MINIMUM" => BasicTypeName.Long,
        "VISIBLE" or "ENABLED" or "CHECKED" => BasicTypeName.Boolean,
        _ => BasicTypeName.Object
    };
}
