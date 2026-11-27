using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Defender.Basic;

public enum BasicBlockKind
{
    Event,
    SetProperty,
    Message,
    Print,
    Variable,
    If,
    While,
    For,
    Call,
    Return
}

public sealed class BasicBlock
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public BasicBlockKind Kind { get; set; }
    public string Label { get; set; } = string.Empty;
    public Dictionary<string, string> Values { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public List<BasicBlock> Children { get; set; } = new();
    public List<BasicBlock> ElseChildren { get; set; } = new();
}

public sealed class BasicBlockDocument
{
    public int Schema { get; set; } = 1;
    public List<BasicBlock> Blocks { get; set; } = new();

    public static BasicBlockDocument FromProgram(ProgramSyntax program)
    {
        var document = new BasicBlockDocument();
        foreach (var method in program.Methods)
        {
            var eventBlock = new BasicBlock
            {
                Kind = BasicBlockKind.Event,
                Label = method.Name,
                Values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["name"] = method.Name }
            };
            eventBlock.Children.AddRange(method.Body.Statements.Select(FromStatement));
            document.Blocks.Add(eventBlock);
        }
        return document;
    }

    public string ToBasicCode()
    {
        var builder = new StringBuilder();
        builder.AppendLine("Option Explicit On");
        builder.AppendLine("Option Safe On");
        builder.AppendLine();
        foreach (var block in Blocks)
        {
            if (block.Kind != BasicBlockKind.Event) continue;
            var name = block.Values.TryGetValue("name", out var eventName) ? eventName : block.Label;
            builder.Append("Sub ").Append(name).AppendLine("()");
            foreach (var child in block.Children) WriteBlock(builder, child, 1);
            builder.AppendLine("End Sub");
            builder.AppendLine();
        }
        return builder.ToString();
    }

    public string ToJson() => JsonSerializer.Serialize(this, new JsonSerializerOptions
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) }
    }) + Environment.NewLine;

    private static BasicBlock FromStatement(StatementSyntax statement)
    {
        return statement switch
        {
            MessageBoxStatementSyntax message => new BasicBlock
            {
                Kind = BasicBlockKind.Message,
                Label = "Show message",
                Values = { ["text"] = BasicFormatter.FormatExpression(message.Expression) }
            },
            PrintStatementSyntax print => new BasicBlock
            {
                Kind = BasicBlockKind.Print,
                Label = "Print",
                Values = { ["text"] = BasicFormatter.FormatExpression(print.Expression) }
            },
            VariableDeclarationStatementSyntax variable => new BasicBlock
            {
                Kind = BasicBlockKind.Variable,
                Label = "Make variable",
                Values =
                {
                    ["name"] = variable.Name,
                    ["type"] = variable.Type.ToString(),
                    ["value"] = variable.Initializer is null ? string.Empty : BasicFormatter.FormatExpression(variable.Initializer)
                }
            },
            AssignmentStatementSyntax assignment when assignment.Target is MemberAccessExpressionSyntax => new BasicBlock
            {
                Kind = BasicBlockKind.SetProperty,
                Label = "Set property",
                Values =
                {
                    ["target"] = BasicFormatter.FormatExpression(assignment.Target),
                    ["value"] = BasicFormatter.FormatExpression(assignment.Value)
                }
            },
            IfStatementSyntax conditional => CreateIfBlock(conditional),
            WhileStatementSyntax loop => CreateLoopBlock(loop),
            ForStatementSyntax forStatement => CreateForBlock(forStatement),
            ReturnStatementSyntax returnStatement => new BasicBlock
            {
                Kind = BasicBlockKind.Return,
                Label = "Return",
                Values = { ["value"] = returnStatement.Expression is null ? string.Empty : BasicFormatter.FormatExpression(returnStatement.Expression) }
            },
            ExpressionStatementSyntax expression => new BasicBlock
            {
                Kind = BasicBlockKind.Call,
                Label = "Do",
                Values = { ["code"] = BasicFormatter.FormatExpression(expression.Expression) }
            },
            AssignmentStatementSyntax assignment => new BasicBlock
            {
                Kind = BasicBlockKind.Call,
                Label = "Set value",
                Values =
                {
                    ["code"] = BasicFormatter.FormatExpression(assignment.Target) + " = " + BasicFormatter.FormatExpression(assignment.Value)
                }
            },
            _ => new BasicBlock { Kind = BasicBlockKind.Call, Label = "Code", Values = { ["code"] = "' Unsupported block" } }
        };
    }

    private static BasicBlock CreateIfBlock(IfStatementSyntax syntax)
    {
        var block = new BasicBlock
        {
            Kind = BasicBlockKind.If,
            Label = "If",
            Values = { ["condition"] = BasicFormatter.FormatExpression(syntax.Condition) }
        };
        block.Children.AddRange(syntax.ThenBlock.Statements.Select(FromStatement));
        if (syntax.ElseBlock is not null) block.ElseChildren.AddRange(syntax.ElseBlock.Statements.Select(FromStatement));
        return block;
    }

    private static BasicBlock CreateLoopBlock(WhileStatementSyntax syntax)
    {
        var block = new BasicBlock
        {
            Kind = BasicBlockKind.While,
            Label = "Repeat while",
            Values = { ["condition"] = BasicFormatter.FormatExpression(syntax.Condition) }
        };
        block.Children.AddRange(syntax.Body.Statements.Select(FromStatement));
        return block;
    }

    private static BasicBlock CreateForBlock(ForStatementSyntax syntax)
    {
        var block = new BasicBlock
        {
            Kind = BasicBlockKind.For,
            Label = "Count",
            Values =
            {
                ["variable"] = syntax.VariableName,
                ["start"] = BasicFormatter.FormatExpression(syntax.Start),
                ["end"] = BasicFormatter.FormatExpression(syntax.End),
                ["step"] = syntax.Step is null ? "1" : BasicFormatter.FormatExpression(syntax.Step)
            }
        };
        block.Children.AddRange(syntax.Body.Statements.Select(FromStatement));
        return block;
    }

    private static void WriteBlock(StringBuilder builder, BasicBlock block, int indent)
    {
        var prefix = new string(' ', indent * 4);
        string Get(string key, string fallback = "") => block.Values.TryGetValue(key, out var value) ? value : fallback;
        switch (block.Kind)
        {
            case BasicBlockKind.Message:
                builder.Append(prefix).Append("MessageBox ").AppendLine(Get("text", "\"Hello!\""));
                break;
            case BasicBlockKind.Print:
                builder.Append(prefix).Append("Print ").AppendLine(Get("text", "\"\""));
                break;
            case BasicBlockKind.SetProperty:
                builder.Append(prefix).Append(Get("target")).Append(" = ").AppendLine(Get("value", "\"\""));
                break;
            case BasicBlockKind.Variable:
                builder.Append(prefix).Append("Dim ").Append(Get("name", "Value")).Append(" As ")
                    .Append(Get("type", "Object"));
                if (!string.IsNullOrWhiteSpace(Get("value"))) builder.Append(" = ").Append(Get("value"));
                builder.AppendLine();
                break;
            case BasicBlockKind.If:
                builder.Append(prefix).Append("If ").Append(Get("condition", "True")).AppendLine(" Then");
                foreach (var child in block.Children) WriteBlock(builder, child, indent + 1);
                if (block.ElseChildren.Count != 0)
                {
                    builder.Append(prefix).AppendLine("Else");
                    foreach (var child in block.ElseChildren) WriteBlock(builder, child, indent + 1);
                }
                builder.Append(prefix).AppendLine("End If");
                break;
            case BasicBlockKind.While:
                builder.Append(prefix).Append("While ").AppendLine(Get("condition", "True"));
                foreach (var child in block.Children) WriteBlock(builder, child, indent + 1);
                builder.Append(prefix).AppendLine("Wend");
                break;
            case BasicBlockKind.For:
                builder.Append(prefix).Append("For ").Append(Get("variable", "Index")).Append(" = ")
                    .Append(Get("start", "1")).Append(" To ").Append(Get("end", "10"));
                if (Get("step", "1") != "1") builder.Append(" Step ").Append(Get("step"));
                builder.AppendLine();
                foreach (var child in block.Children) WriteBlock(builder, child, indent + 1);
                builder.Append(prefix).Append("Next ").AppendLine(Get("variable", "Index"));
                break;
            case BasicBlockKind.Return:
                builder.Append(prefix).Append("Return");
                if (!string.IsNullOrWhiteSpace(Get("value"))) builder.Append(' ').Append(Get("value"));
                builder.AppendLine();
                break;
            default:
                builder.Append(prefix).AppendLine(Get("code", "' Add code here"));
                break;
        }
    }
}

public static class BasicFormatter
{
    public static string Format(string text, string fileName = "")
    {
        var result = BasicParser.Parse(text, fileName);
        if (!result.Success) return NormalizeNewLines(text);
        var builder = new StringBuilder(text.Length + 128);
        foreach (var option in result.Program.Options)
            builder.Append("Option ").Append(option.Name).Append(option.Enabled ? " On" : " Off").AppendLine();
        if (result.Program.Options.Count != 0) builder.AppendLine();
        foreach (var statement in result.Program.GlobalStatements) WriteStatement(builder, statement, 0);
        foreach (var method in result.Program.Methods)
        {
            builder.Append(method.IsFunction ? "Function " : "Sub ").Append(method.Name).Append('(');
            for (var index = 0; index < method.Parameters.Count; index++)
            {
                if (index != 0) builder.Append(", ");
                builder.Append(method.Parameters[index].Name).Append(" As ").Append(method.Parameters[index].Type);
            }
            builder.Append(')');
            if (method.IsFunction) builder.Append(" As ").Append(method.ReturnType);
            builder.AppendLine();
            foreach (var statement in method.Body.Statements) WriteStatement(builder, statement, 1);
            builder.Append("End ").AppendLine(method.IsFunction ? "Function" : "Sub");
            builder.AppendLine();
        }
        return builder.ToString();
    }

    public static string FormatExpression(ExpressionSyntax expression) => expression switch
    {
        LiteralExpressionSyntax literal when literal.Type == BasicTypeName.String => "\"" +
            (Convert.ToString(literal.Value) ?? string.Empty).Replace("\"", "\"\"") + "\"",
        LiteralExpressionSyntax literal when literal.Type == BasicTypeName.Boolean => Equals(literal.Value, true) ? "True" : "False",
        LiteralExpressionSyntax literal => Convert.ToString(literal.Value, System.Globalization.CultureInfo.InvariantCulture) ?? "Nothing",
        NameExpressionSyntax name => name.Name,
        MemberAccessExpressionSyntax member => FormatExpression(member.Receiver) + "." + member.Member,
        ParenthesizedExpressionSyntax parenthesized => "(" + FormatExpression(parenthesized.Expression) + ")",
        UnaryExpressionSyntax unary => OperatorText(unary.OperatorKind) + FormatExpression(unary.Operand),
        BinaryExpressionSyntax binary => FormatExpression(binary.Left) + " " + OperatorText(binary.OperatorKind) + " " + FormatExpression(binary.Right),
        CallExpressionSyntax call => FormatExpression(call.Target) + "(" + string.Join(", ", call.Arguments.Select(FormatExpression)) + ")",
        _ => string.Empty
    };

    private static void WriteStatement(StringBuilder builder, StatementSyntax statement, int indent)
    {
        var prefix = new string(' ', indent * 4);
        switch (statement)
        {
            case VariableDeclarationStatementSyntax variable:
                builder.Append(prefix).Append("Dim ").Append(variable.Name).Append(" As ").Append(variable.Type);
                if (variable.Initializer is not null) builder.Append(" = ").Append(FormatExpression(variable.Initializer));
                builder.AppendLine();
                break;
            case AssignmentStatementSyntax assignment:
                builder.Append(prefix).Append(FormatExpression(assignment.Target)).Append(" = ")
                    .AppendLine(FormatExpression(assignment.Value));
                break;
            case ExpressionStatementSyntax expression:
                builder.Append(prefix).AppendLine(FormatExpression(expression.Expression));
                break;
            case PrintStatementSyntax print:
                builder.Append(prefix).Append("Print ").AppendLine(FormatExpression(print.Expression));
                break;
            case MessageBoxStatementSyntax message:
                builder.Append(prefix).Append("MessageBox ").AppendLine(FormatExpression(message.Expression));
                break;
            case IfStatementSyntax conditional:
                builder.Append(prefix).Append("If ").Append(FormatExpression(conditional.Condition)).AppendLine(" Then");
                foreach (var child in conditional.ThenBlock.Statements) WriteStatement(builder, child, indent + 1);
                if (conditional.ElseBlock is not null)
                {
                    builder.Append(prefix).AppendLine("Else");
                    foreach (var child in conditional.ElseBlock.Statements) WriteStatement(builder, child, indent + 1);
                }
                builder.Append(prefix).AppendLine("End If");
                break;
            case WhileStatementSyntax loop:
                builder.Append(prefix).Append("While ").AppendLine(FormatExpression(loop.Condition));
                foreach (var child in loop.Body.Statements) WriteStatement(builder, child, indent + 1);
                builder.Append(prefix).AppendLine("Wend");
                break;
            case ForStatementSyntax forStatement:
                builder.Append(prefix).Append("For ").Append(forStatement.VariableName).Append(" = ")
                    .Append(FormatExpression(forStatement.Start)).Append(" To ").Append(FormatExpression(forStatement.End));
                if (forStatement.Step is not null) builder.Append(" Step ").Append(FormatExpression(forStatement.Step));
                builder.AppendLine();
                foreach (var child in forStatement.Body.Statements) WriteStatement(builder, child, indent + 1);
                builder.Append(prefix).Append("Next ").AppendLine(forStatement.VariableName);
                break;
            case ReturnStatementSyntax returnStatement:
                builder.Append(prefix).Append("Return");
                if (returnStatement.Expression is not null) builder.Append(' ').Append(FormatExpression(returnStatement.Expression));
                builder.AppendLine();
                break;
            case ExitStatementSyntax exit:
                builder.Append(prefix).Append("Exit ").AppendLine(exit.Target);
                break;
        }
    }

    private static string OperatorText(SyntaxKind kind) => kind switch
    {
        SyntaxKind.PlusToken => "+",
        SyntaxKind.MinusToken => "-",
        SyntaxKind.StarToken => "*",
        SyntaxKind.SlashToken => "/",
        SyntaxKind.AmpersandToken => "&",
        SyntaxKind.EqualsToken => "=",
        SyntaxKind.NotEqualsToken => "<>",
        SyntaxKind.LessToken => "<",
        SyntaxKind.LessOrEqualsToken => "<=",
        SyntaxKind.GreaterToken => ">",
        SyntaxKind.GreaterOrEqualsToken => ">=",
        SyntaxKind.AndKeyword => "And",
        SyntaxKind.OrKeyword => "Or",
        SyntaxKind.NotKeyword => "Not ",
        _ => string.Empty
    };

    private static string NormalizeNewLines(string text) => text.Replace("\r\n", "\n").Replace("\r", "\n")
        .Replace("\n", Environment.NewLine);
}
