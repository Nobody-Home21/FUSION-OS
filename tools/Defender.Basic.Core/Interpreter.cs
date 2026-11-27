using System.Collections.ObjectModel;
using System.Globalization;

namespace Defender.Basic;

public readonly struct BasicValue : IEquatable<BasicValue>
{
    public BasicValue(BasicTypeName type, object? value)
    {
        Type = type;
        Value = value;
    }

    public BasicTypeName Type { get; }
    public object? Value { get; }

    public static BasicValue Nothing => new(BasicTypeName.Object, null);
    public static BasicValue From(long value) => new(BasicTypeName.Long, value);
    public static BasicValue From(double value) => new(BasicTypeName.Double, value);
    public static BasicValue From(bool value) => new(BasicTypeName.Boolean, value);
    public static BasicValue From(string? value) => new(BasicTypeName.String, value ?? string.Empty);

    public long AsLong() => Type switch
    {
        BasicTypeName.Long or BasicTypeName.Integer => Convert.ToInt64(Value, CultureInfo.InvariantCulture),
        BasicTypeName.Double => checked((long)Convert.ToDouble(Value, CultureInfo.InvariantCulture)),
        BasicTypeName.Boolean => Equals(Value, true) ? 1L : 0L,
        BasicTypeName.String when long.TryParse(Convert.ToString(Value, CultureInfo.InvariantCulture),
            NumberStyles.Integer, CultureInfo.InvariantCulture, out var result) => result,
        _ => 0L
    };

    public double AsDouble() => Type switch
    {
        BasicTypeName.Double => Convert.ToDouble(Value, CultureInfo.InvariantCulture),
        BasicTypeName.Long or BasicTypeName.Integer => Convert.ToInt64(Value, CultureInfo.InvariantCulture),
        BasicTypeName.Boolean => Equals(Value, true) ? 1d : 0d,
        BasicTypeName.String when double.TryParse(Convert.ToString(Value, CultureInfo.InvariantCulture),
            NumberStyles.Float, CultureInfo.InvariantCulture, out var result) => result,
        _ => 0d
    };

    public bool AsBoolean() => Type switch
    {
        BasicTypeName.Boolean => Equals(Value, true),
        BasicTypeName.Long or BasicTypeName.Integer => AsLong() != 0,
        BasicTypeName.Double => Math.Abs(AsDouble()) > double.Epsilon,
        BasicTypeName.String => !string.IsNullOrEmpty(AsString()),
        _ => Value is not null
    };

    public string AsString() => Value switch
    {
        null => string.Empty,
        bool boolean => boolean ? "True" : "False",
        double number => number.ToString("G17", CultureInfo.InvariantCulture),
        IFormattable formattable => formattable.ToString(null, CultureInfo.InvariantCulture) ?? string.Empty,
        _ => Value.ToString() ?? string.Empty
    };

    public override string ToString() => AsString();
    public bool Equals(BasicValue other) => Type == other.Type && Equals(Value, other.Value);
    public override bool Equals(object? obj) => obj is BasicValue other && Equals(other);
    public override int GetHashCode() => HashCode.Combine(Type, Value);
}

public interface IBasicRuntimeHost
{
    void Print(string text);
    void ShowMessage(string text, string title = "Fusion Basic");
    BasicValue GetControlProperty(string controlName, string propertyName);
    void SetControlProperty(string controlName, string propertyName, BasicValue value);
    BasicValue InvokeHostFunction(string name, IReadOnlyList<BasicValue> arguments);
    void CloseApplication();
}

public class BasicMemoryRuntimeHost : IBasicRuntimeHost
{
    private readonly Dictionary<string, Dictionary<string, BasicValue>> _controls =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _output = new();
    private readonly List<string> _messages = new();

    public IReadOnlyList<string> Output => new ReadOnlyCollection<string>(_output);
    public IReadOnlyList<string> Messages => new ReadOnlyCollection<string>(_messages);
    public bool CloseRequested { get; private set; }

    public virtual void LoadProject(BasicProject project)
    {
        ArgumentNullException.ThrowIfNull(project);
        _controls.Clear();
        foreach (var control in project.Forms.SelectMany(f => f.Controls))
        {
            _controls[control.Name] = new Dictionary<string, BasicValue>(StringComparer.OrdinalIgnoreCase)
            {
                ["Name"] = BasicValue.From(control.Name),
                ["Text"] = BasicValue.From(control.Text),
                ["Left"] = BasicValue.From(control.Left),
                ["Top"] = BasicValue.From(control.Top),
                ["Width"] = BasicValue.From(control.Width),
                ["Height"] = BasicValue.From(control.Height),
                ["Visible"] = BasicValue.From(control.Visible),
                ["Enabled"] = BasicValue.From(control.Enabled),
                ["Checked"] = BasicValue.From(control.Checked),
                ["Value"] = BasicValue.From(control.Value),
                ["Minimum"] = BasicValue.From(control.Minimum),
                ["Maximum"] = BasicValue.From(control.Maximum)
            };
        }
    }

    public virtual void Print(string text) => _output.Add(text ?? string.Empty);
    public virtual void ShowMessage(string text, string title = "Fusion Basic") => _messages.Add($"{title}: {text}");

    public virtual BasicValue GetControlProperty(string controlName, string propertyName)
    {
        if (_controls.TryGetValue(controlName, out var properties) &&
            properties.TryGetValue(propertyName, out var value)) return value;
        return BasicValue.Nothing;
    }

    public virtual void SetControlProperty(string controlName, string propertyName, BasicValue value)
    {
        if (!_controls.TryGetValue(controlName, out var properties))
        {
            properties = new Dictionary<string, BasicValue>(StringComparer.OrdinalIgnoreCase);
            _controls[controlName] = properties;
        }
        properties[propertyName] = value;
    }

    public virtual BasicValue InvokeHostFunction(string name, IReadOnlyList<BasicValue> arguments) => BasicValue.Nothing;
    public virtual void CloseApplication() => CloseRequested = true;
}

public enum DebugStepMode
{
    Continue,
    StepInto,
    StepOver,
    StepOut
}

public sealed record DebugFrameSnapshot(string MethodName, int Depth,
    IReadOnlyDictionary<string, BasicValue> Locals, string FileName, SourcePosition Position);

public sealed record DebugPauseEventArgs(BasicDiagnostic? Error, DebugFrameSnapshot Frame,
    StatementSyntax Statement, IReadOnlyList<DebugFrameSnapshot> CallStack);

public interface IBasicDebugController
{
    bool ShouldPause(string fileName, StatementSyntax statement, int callDepth);
    void OnPaused(DebugPauseEventArgs args);
}

public sealed class BasicDebugger : IBasicDebugController
{
    private readonly HashSet<(string File, int Line)> _breakpoints = new();
    private readonly ManualResetEventSlim _resume = new(initialState: true);
    private DebugStepMode _mode = DebugStepMode.Continue;
    private int _stepDepth;

    public event EventHandler<DebugPauseEventArgs>? Paused;
    public bool IsPaused { get; private set; }

    public IReadOnlyCollection<(string File, int Line)> Breakpoints => _breakpoints;

    public void AddBreakpoint(string fileName, int oneBasedLine) =>
        _breakpoints.Add((Normalize(fileName), Math.Max(1, oneBasedLine)));

    public void RemoveBreakpoint(string fileName, int oneBasedLine) =>
        _breakpoints.Remove((Normalize(fileName), Math.Max(1, oneBasedLine)));

    public void ClearBreakpoints() => _breakpoints.Clear();

    public bool ShouldPause(string fileName, StatementSyntax statement, int callDepth)
    {
        var line = statement.Span.Start;
        var breakpoint = _breakpoints.Any(b => b.File == Normalize(fileName) && b.Line == line);
        return breakpoint || _mode switch
        {
            DebugStepMode.StepInto => true,
            DebugStepMode.StepOver => callDepth <= _stepDepth,
            DebugStepMode.StepOut => callDepth < _stepDepth,
            _ => false
        };
    }

    public void OnPaused(DebugPauseEventArgs args)
    {
        IsPaused = true;
        _resume.Reset();
        Paused?.Invoke(this, args);
        _resume.Wait();
        IsPaused = false;
    }

    public void Continue()
    {
        _mode = DebugStepMode.Continue;
        _resume.Set();
    }

    public void StepInto(int currentDepth = 0)
    {
        _stepDepth = currentDepth;
        _mode = DebugStepMode.StepInto;
        _resume.Set();
    }

    public void StepOver(int currentDepth)
    {
        _stepDepth = currentDepth;
        _mode = DebugStepMode.StepOver;
        _resume.Set();
    }

    public void StepOut(int currentDepth)
    {
        _stepDepth = currentDepth;
        _mode = DebugStepMode.StepOut;
        _resume.Set();
    }

    private static string Normalize(string fileName) => Path.GetFullPath(string.IsNullOrEmpty(fileName) ? "." : fileName)
        .Replace('\\', '/').ToUpperInvariant();
}

public sealed class BasicInterpreter
{
    private readonly CompilationResult _compilation;
    private readonly IBasicRuntimeHost _host;
    private readonly IBasicDebugController? _debugger;
    private readonly Dictionary<string, (SemanticModel Model, MethodDeclarationSyntax Method)> _methods =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly Stack<ExecutionFrame> _callStack = new();
    private const int MaximumCallDepth = 256;
    private const int MaximumLoopIterations = 10_000_000;

    public BasicInterpreter(CompilationResult compilation, IBasicRuntimeHost host,
        IBasicDebugController? debugger = null)
    {
        _compilation = compilation ?? throw new ArgumentNullException(nameof(compilation));
        _host = host ?? throw new ArgumentNullException(nameof(host));
        _debugger = debugger;
        foreach (var model in compilation.Models)
            foreach (var method in model.Syntax.Methods)
                _methods[method.Name] = (model, method);
    }

    public BasicValue Run(string entryPoint, params BasicValue[] arguments)
    {
        if (!_compilation.Success)
            throw new InvalidOperationException("The program contains errors and cannot run.");
        return InvokeMethod(entryPoint, arguments);
    }

    public bool HasMethod(string methodName) => _methods.ContainsKey(methodName);

    private BasicValue InvokeMethod(string name, IReadOnlyList<BasicValue> arguments)
    {
        if (!_methods.TryGetValue(name, out var target))
            return InvokeBuiltin(name, arguments);
        if (_callStack.Count >= MaximumCallDepth)
            throw new BasicRuntimeException("DB3001", "The program called too many Subs or Functions without returning.",
                "The program is stuck calling itself. Check for a Function or Sub that calls itself forever.", target.Model.Source, target.Method.Span);
        var frame = new ExecutionFrame(target.Model, target.Method, _callStack.Count);
        for (var index = 0; index < target.Method.Parameters.Count; index++)
        {
            var value = index < arguments.Count ? arguments[index] : DefaultValue(target.Method.Parameters[index].Type);
            frame.Locals[target.Method.Parameters[index].Name] = value;
        }
        _callStack.Push(frame);
        try
        {
            var signal = ExecuteBlock(target.Method.Body, frame, 0);
            return signal.Kind == FlowSignalKind.Return ? signal.Value : DefaultValue(target.Method.ReturnType);
        }
        finally
        {
            _callStack.Pop();
        }
    }

    private FlowSignal ExecuteBlock(BlockStatementSyntax block, ExecutionFrame frame, int loopDepth)
    {
        foreach (var statement in block.Statements)
        {
            PauseIfRequired(frame, statement);
            var signal = ExecuteStatement(statement, frame, loopDepth);
            if (signal.Kind != FlowSignalKind.None) return signal;
        }
        return FlowSignal.None;
    }

    private FlowSignal ExecuteStatement(StatementSyntax statement, ExecutionFrame frame, int loopDepth)
    {
        switch (statement)
        {
            case VariableDeclarationStatementSyntax variable:
                frame.Locals[variable.Name] = variable.Initializer is null
                    ? DefaultValue(variable.Type) : Evaluate(variable.Initializer, frame);
                break;
            case AssignmentStatementSyntax assignment:
                Assign(assignment.Target, Evaluate(assignment.Value, frame), frame);
                break;
            case ExpressionStatementSyntax expression:
                _ = Evaluate(expression.Expression, frame);
                break;
            case PrintStatementSyntax print:
                _host.Print(Evaluate(print.Expression, frame).AsString());
                break;
            case MessageBoxStatementSyntax message:
                _host.ShowMessage(Evaluate(message.Expression, frame).AsString());
                break;
            case IfStatementSyntax conditional:
                var branch = Evaluate(conditional.Condition, frame).AsBoolean()
                    ? conditional.ThenBlock : conditional.ElseBlock;
                if (branch is not null)
                {
                    var result = ExecuteBlock(branch, frame, loopDepth);
                    if (result.Kind != FlowSignalKind.None) return result;
                }
                break;
            case WhileStatementSyntax loop:
                var iterations = 0;
                while (Evaluate(loop.Condition, frame).AsBoolean())
                {
                    if (++iterations > MaximumLoopIterations) ThrowLoopLimit(frame.Model.Source, loop.Span);
                    var result = ExecuteBlock(loop.Body, frame, loopDepth + 1);
                    if (result.Kind == FlowSignalKind.ExitLoop) break;
                    if (result.Kind != FlowSignalKind.None) return result;
                }
                break;
            case ForStatementSyntax forStatement:
                var start = Evaluate(forStatement.Start, frame).AsDouble();
                var end = Evaluate(forStatement.End, frame).AsDouble();
                var step = forStatement.Step is null ? 1d : Evaluate(forStatement.Step, frame).AsDouble();
                if (Math.Abs(step) < double.Epsilon)
                    throw new BasicRuntimeException("DB3002", "For Step cannot be zero.",
                        "Change Step 0 to a number that moves the loop forward or backward.", frame.Model.Source, forStatement.Span);
                frame.Locals[forStatement.VariableName] = BasicValue.From(start);
                var forIterations = 0;
                while (step > 0 ? frame.Locals[forStatement.VariableName].AsDouble() <= end :
                    frame.Locals[forStatement.VariableName].AsDouble() >= end)
                {
                    if (++forIterations > MaximumLoopIterations) ThrowLoopLimit(frame.Model.Source, forStatement.Span);
                    var result = ExecuteBlock(forStatement.Body, frame, loopDepth + 1);
                    if (result.Kind == FlowSignalKind.ExitLoop) break;
                    if (result.Kind != FlowSignalKind.None) return result;
                    frame.Locals[forStatement.VariableName] = BasicValue.From(
                        frame.Locals[forStatement.VariableName].AsDouble() + step);
                }
                break;
            case ReturnStatementSyntax returnStatement:
                return FlowSignal.Return(returnStatement.Expression is null
                    ? BasicValue.Nothing : Evaluate(returnStatement.Expression, frame));
            case ExitStatementSyntax exit:
                if (exit.Target.Equals("For", StringComparison.OrdinalIgnoreCase) ||
                    exit.Target.Equals("While", StringComparison.OrdinalIgnoreCase)) return FlowSignal.ExitLoop;
                return FlowSignal.Return(BasicValue.Nothing);
        }
        return FlowSignal.None;
    }

    private BasicValue Evaluate(ExpressionSyntax expression, ExecutionFrame frame)
    {
        return expression switch
        {
            LiteralExpressionSyntax literal => new BasicValue(literal.Type, literal.Value),
            NameExpressionSyntax name => ResolveName(name.Name, frame),
            MemberAccessExpressionSyntax member => GetMember(member, frame),
            ParenthesizedExpressionSyntax parenthesized => Evaluate(parenthesized.Expression, frame),
            UnaryExpressionSyntax unary => EvaluateUnary(unary, frame),
            BinaryExpressionSyntax binary => EvaluateBinary(binary, frame),
            CallExpressionSyntax call => EvaluateCall(call, frame),
            _ => BasicValue.Nothing
        };
    }

    private BasicValue ResolveName(string name, ExecutionFrame frame)
    {
        if (frame.Locals.TryGetValue(name, out var value)) return value;
        return BasicValue.From(name); // control/method symbolic reference
    }

    private BasicValue GetMember(MemberAccessExpressionSyntax member, ExecutionFrame frame)
    {
        var receiver = member.Receiver is NameExpressionSyntax name ? name.Name : Evaluate(member.Receiver, frame).AsString();
        return _host.GetControlProperty(receiver, member.Member);
    }

    private void Assign(ExpressionSyntax target, BasicValue value, ExecutionFrame frame)
    {
        if (target is NameExpressionSyntax name) frame.Locals[name.Name] = value;
        else if (target is MemberAccessExpressionSyntax member)
        {
            var receiver = member.Receiver is NameExpressionSyntax receiverName
                ? receiverName.Name : Evaluate(member.Receiver, frame).AsString();
            _host.SetControlProperty(receiver, member.Member, value);
        }
    }

    private BasicValue EvaluateUnary(UnaryExpressionSyntax unary, ExecutionFrame frame)
    {
        var operand = Evaluate(unary.Operand, frame);
        return unary.OperatorKind switch
        {
            SyntaxKind.NotKeyword => BasicValue.From(!operand.AsBoolean()),
            SyntaxKind.MinusToken when operand.Type == BasicTypeName.Double => BasicValue.From(-operand.AsDouble()),
            SyntaxKind.MinusToken => BasicValue.From(-operand.AsLong()),
            _ => operand
        };
    }

    private BasicValue EvaluateBinary(BinaryExpressionSyntax binary, ExecutionFrame frame)
    {
        var left = Evaluate(binary.Left, frame);
        if (binary.OperatorKind == SyntaxKind.AndKeyword && !left.AsBoolean()) return BasicValue.From(false);
        if (binary.OperatorKind == SyntaxKind.OrKeyword && left.AsBoolean()) return BasicValue.From(true);
        var right = Evaluate(binary.Right, frame);
        if (binary.OperatorKind == SyntaxKind.AmpersandToken ||
            left.Type == BasicTypeName.String || right.Type == BasicTypeName.String)
        {
            return binary.OperatorKind switch
            {
                SyntaxKind.EqualsToken => BasicValue.From(string.Equals(left.AsString(), right.AsString(), StringComparison.Ordinal)),
                SyntaxKind.NotEqualsToken => BasicValue.From(!string.Equals(left.AsString(), right.AsString(), StringComparison.Ordinal)),
                SyntaxKind.LessToken => BasicValue.From(string.CompareOrdinal(left.AsString(), right.AsString()) < 0),
                SyntaxKind.LessOrEqualsToken => BasicValue.From(string.CompareOrdinal(left.AsString(), right.AsString()) <= 0),
                SyntaxKind.GreaterToken => BasicValue.From(string.CompareOrdinal(left.AsString(), right.AsString()) > 0),
                SyntaxKind.GreaterOrEqualsToken => BasicValue.From(string.CompareOrdinal(left.AsString(), right.AsString()) >= 0),
                _ => BasicValue.From(left.AsString() + right.AsString())
            };
        }
        if (binary.OperatorKind is SyntaxKind.AndKeyword or SyntaxKind.OrKeyword)
            return BasicValue.From(binary.OperatorKind == SyntaxKind.AndKeyword
                ? left.AsBoolean() && right.AsBoolean() : left.AsBoolean() || right.AsBoolean());
        var floating = left.Type == BasicTypeName.Double || right.Type == BasicTypeName.Double;
        var comparison = binary.OperatorKind switch
        {
            SyntaxKind.EqualsToken => left.AsDouble() == right.AsDouble(),
            SyntaxKind.NotEqualsToken => left.AsDouble() != right.AsDouble(),
            SyntaxKind.LessToken => left.AsDouble() < right.AsDouble(),
            SyntaxKind.LessOrEqualsToken => left.AsDouble() <= right.AsDouble(),
            SyntaxKind.GreaterToken => left.AsDouble() > right.AsDouble(),
            SyntaxKind.GreaterOrEqualsToken => left.AsDouble() >= right.AsDouble(),
            _ => (bool?)null
        };
        if (comparison.HasValue) return BasicValue.From(comparison.Value);
        if (floating)
        {
            var divisor = right.AsDouble();
            if (binary.OperatorKind == SyntaxKind.SlashToken && Math.Abs(divisor) < double.Epsilon)
                ThrowDivideByZero(frame.Model.Source, binary.Span);
            return binary.OperatorKind switch
            {
                SyntaxKind.PlusToken => BasicValue.From(left.AsDouble() + divisor),
                SyntaxKind.MinusToken => BasicValue.From(left.AsDouble() - divisor),
                SyntaxKind.StarToken => BasicValue.From(left.AsDouble() * divisor),
                SyntaxKind.SlashToken => BasicValue.From(left.AsDouble() / divisor),
                _ => BasicValue.Nothing
            };
        }
        var rightLong = right.AsLong();
        if (binary.OperatorKind == SyntaxKind.SlashToken && rightLong == 0) ThrowDivideByZero(frame.Model.Source, binary.Span);
        return binary.OperatorKind switch
        {
            SyntaxKind.PlusToken => BasicValue.From(checked(left.AsLong() + rightLong)),
            SyntaxKind.MinusToken => BasicValue.From(checked(left.AsLong() - rightLong)),
            SyntaxKind.StarToken => BasicValue.From(checked(left.AsLong() * rightLong)),
            SyntaxKind.SlashToken => BasicValue.From(left.AsLong() / rightLong),
            _ => BasicValue.Nothing
        };
    }

    private BasicValue EvaluateCall(CallExpressionSyntax call, ExecutionFrame frame)
    {
        if (call.Target is not NameExpressionSyntax name) return BasicValue.Nothing;
        var arguments = call.Arguments.Select(a => Evaluate(a, frame)).ToArray();
        return _methods.ContainsKey(name.Name) ? InvokeMethod(name.Name, arguments) : InvokeBuiltin(name.Name, arguments);
    }

    private BasicValue InvokeBuiltin(string name, IReadOnlyList<BasicValue> arguments)
    {
        switch (name.ToUpperInvariant())
        {
            case "MESSAGEBOX":
                _host.ShowMessage(arguments.Count > 0 ? arguments[0].AsString() : string.Empty);
                return BasicValue.Nothing;
            case "PRINT":
                _host.Print(arguments.Count > 0 ? arguments[0].AsString() : string.Empty);
                return BasicValue.Nothing;
            case "LEN":
                return BasicValue.From(arguments.Count > 0 ? arguments[0].AsString().Length : 0);
            case "VAL":
                return BasicValue.From(arguments.Count > 0 ? arguments[0].AsDouble() : 0d);
            case "CSTR":
            case "TOSTRING":
                return BasicValue.From(arguments.Count > 0 ? arguments[0].AsString() : string.Empty);
            case "CINT":
            case "CLNG":
                return BasicValue.From(arguments.Count > 0 ? arguments[0].AsLong() : 0L);
            case "CDBL":
                return BasicValue.From(arguments.Count > 0 ? arguments[0].AsDouble() : 0d);
            case "GETTEXT":
                return arguments.Count > 0 ? _host.GetControlProperty(arguments[0].AsString(), "Text") : BasicValue.From(string.Empty);
            case "SETTEXT":
                if (arguments.Count > 1) _host.SetControlProperty(arguments[0].AsString(), "Text", arguments[1]);
                return BasicValue.Nothing;
            case "CLOSE":
                _host.CloseApplication();
                return BasicValue.Nothing;
            case "SLEEP":
                if (arguments.Count > 0) Thread.Sleep((int)Math.Clamp(arguments[0].AsLong(), 0, 60_000));
                return BasicValue.Nothing;
            case "NOW":
                return BasicValue.From(DateTime.Now.ToString("O", CultureInfo.InvariantCulture));
            default:
                return _host.InvokeHostFunction(name, arguments);
        }
    }

    private void PauseIfRequired(ExecutionFrame frame, StatementSyntax statement)
    {
        if (_debugger is null) return;
        var position = frame.Model.Source.GetPosition(statement.Span.Start);
        var synthetic = new DebugStatementLocation(frame.Model.Source.FileName, position.Line + 1);
        if (!_debugger.ShouldPause(synthetic.FileName, new DebuggableStatement(statement, synthetic.Line), frame.Depth)) return;
        var stack = _callStack.Reverse().Select(f => ReferenceEquals(f, frame) ? f.Snapshot(position) : f.Snapshot()).ToArray();
        _debugger.OnPaused(new DebugPauseEventArgs(null, frame.Snapshot(position), statement, stack));
    }

    private static BasicValue DefaultValue(BasicTypeName type) => type switch
    {
        BasicTypeName.Boolean => BasicValue.From(false),
        BasicTypeName.Double => BasicValue.From(0d),
        BasicTypeName.Integer or BasicTypeName.Long => BasicValue.From(0L),
        BasicTypeName.String => BasicValue.From(string.Empty),
        _ => BasicValue.Nothing
    };

    private static void ThrowLoopLimit(SourceText source, TextSpan span) =>
        throw new BasicRuntimeException("DB3003", "Loop iteration limit exceeded.",
            "This loop ran too many times. Check that its condition eventually becomes False.", source, span);

    private static void ThrowDivideByZero(SourceText source, TextSpan span) =>
        throw new BasicRuntimeException("DB3004", "Division by zero.",
            "The program tried to divide by zero. Check the value on the right side of '/'.", source, span);

    private sealed class ExecutionFrame
    {
        internal ExecutionFrame(SemanticModel model, MethodDeclarationSyntax method, int depth)
        {
            Model = model;
            Method = method;
            Depth = depth;
        }
        internal SemanticModel Model { get; }
        internal MethodDeclarationSyntax Method { get; }
        internal int Depth { get; }
        internal Dictionary<string, BasicValue> Locals { get; } = new(StringComparer.OrdinalIgnoreCase);
        internal DebugFrameSnapshot Snapshot(SourcePosition? currentPosition = null) => new(Method.Name, Depth,
            new ReadOnlyDictionary<string, BasicValue>(new Dictionary<string, BasicValue>(Locals, StringComparer.OrdinalIgnoreCase)),
            Model.Source.FileName, currentPosition ?? Model.Source.GetPosition(Method.Span.Start));
    }

    private enum FlowSignalKind { None, Return, ExitLoop }
    private readonly record struct FlowSignal(FlowSignalKind Kind, BasicValue Value)
    {
        internal static FlowSignal None => new(FlowSignalKind.None, BasicValue.Nothing);
        internal static FlowSignal ExitLoop => new(FlowSignalKind.ExitLoop, BasicValue.Nothing);
        internal static FlowSignal Return(BasicValue value) => new(FlowSignalKind.Return, value);
    }

    private sealed record DebugStatementLocation(string FileName, int Line);

    private sealed record DebuggableStatement : StatementSyntax
    {
        internal DebuggableStatement(StatementSyntax original, int line) : base(original.Kind,
            new TextSpan(line, Math.Max(1, original.Span.Length)))
        {
            Original = original;
        }
        internal StatementSyntax Original { get; }
    }
}

public sealed class BasicRuntimeException : Exception
{
    public BasicRuntimeException(string code, string message, string friendlyMessage,
        SourceText source, TextSpan span, Exception? innerException = null)
        : base(message, innerException)
    {
        Code = code;
        FriendlyMessage = friendlyMessage;
        Diagnostic = new BasicDiagnostic(code, DiagnosticSeverity.Error, message, friendlyMessage,
            source.FileName, span, source.GetPosition(span.Start));
    }

    public string Code { get; }
    public string FriendlyMessage { get; }
    public BasicDiagnostic Diagnostic { get; }
}
