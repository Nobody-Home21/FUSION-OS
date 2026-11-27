using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Defender.Basic;

public sealed class BasicBuildOptions
{
    public string Configuration { get; set; } = "Release";
    public string? OutputDirectory { get; set; }
    public string? RepositoryRoot { get; set; }
    public string ClangPath { get; set; } = "clang";
    public string LinkerPath { get; set; } = "ld.lld";
    public bool EmitGeneratedSource { get; set; } = true;
    public bool CreateApplicationBundle { get; set; } = true;
    public bool KeepIntermediateFiles { get; set; }
    public bool TreatWarningsAsErrors { get; set; } = true;
}

public sealed class BasicBuildResult
{
    public bool Success { get; init; }
    public string OutputDirectory { get; init; } = string.Empty;
    public string ExecutablePath { get; init; } = string.Empty;
    public string BundlePath { get; init; } = string.Empty;
    public string GeneratedSourcePath { get; init; } = string.Empty;
    public string ManifestPath { get; init; } = string.Empty;
    public string BuildReportPath { get; init; } = string.Empty;
    public IReadOnlyList<BasicDiagnostic> Diagnostics { get; init; } = Array.Empty<BasicDiagnostic>();
    public IReadOnlyList<string> ToolOutput { get; init; } = Array.Empty<string>();
}

public sealed class BasicProjectCompiler
{
    private readonly BasicProject _project;
    private readonly string _projectFile;

    public BasicProjectCompiler(string projectFile)
    {
        _projectFile = Path.GetFullPath(projectFile);
        _project = BasicProjectSerializer.Load(_projectFile);
    }

    public BasicProjectCompiler(BasicProject project, string projectFile)
    {
        _project = project ?? throw new ArgumentNullException(nameof(project));
        _projectFile = Path.GetFullPath(projectFile);
        _project.ProjectDirectory = Path.GetDirectoryName(_projectFile) ?? Environment.CurrentDirectory;
        _project.ProjectFilePath = _projectFile;
        BasicProjectSerializer.Validate(_project);
    }

    public BasicProject Project => _project;

    public string GenerateNativeSource()
    {
        var compilation = Analyze(out _);
        if (!compilation.Success)
            throw new InvalidOperationException("Native source cannot be generated while the project contains errors.");
        return new NativeCGenerator(_project, compilation.Models).Generate();
    }

    public CompilationResult Analyze(out IReadOnlyList<BasicParseResult> syntaxTrees)
    {
        var trees = new List<BasicParseResult>();
        foreach (var sourceFile in _project.Sources)
        {
            var fullPath = ResolveProjectPath(sourceFile.Path);
            if (!File.Exists(fullPath))
            {
                var source = new SourceText(string.Empty, fullPath);
                var diagnostics = new[]
                {
                    new BasicDiagnostic("DB4001", DiagnosticSeverity.Error,
                        $"Source file was not found: {sourceFile.Path}.",
                        $"The project expects '{sourceFile.Path}', but that file is missing. Restore it or remove it from the project.",
                        fullPath, new TextSpan(0, 0), new SourcePosition(0, 0))
                };
                trees.Add(new BasicParseResult(source,
                    new ProgramSyntax(Array.Empty<OptionDirectiveSyntax>(), Array.Empty<MethodDeclarationSyntax>(),
                        Array.Empty<StatementSyntax>(), new TextSpan(0, 0)), diagnostics));
                continue;
            }
            var text = File.ReadAllText(fullPath);
            trees.Add(BasicParser.Parse(text, fullPath));
        }
        syntaxTrees = trees;
        return new BasicCompilation(trees, _project).Analyze();
    }

    public BasicBuildResult Build(BasicBuildOptions? options = null)
    {
        options ??= new BasicBuildOptions();
        var compilation = Analyze(out var syntaxTrees);
        var outputRoot = Path.GetFullPath(options.OutputDirectory ??
            Path.Combine(_project.ProjectDirectory, "bin", options.Configuration));
        Directory.CreateDirectory(outputRoot);
        if (!compilation.Success)
            return new BasicBuildResult { Success = false, OutputDirectory = outputRoot, Diagnostics = compilation.Diagnostics };

        var repositoryRoot = ResolveRepositoryRoot(options.RepositoryRoot);
        var intermediate = Path.Combine(outputRoot, "obj");
        var generated = Path.Combine(intermediate, "app.generated.c");
        var executable = Path.Combine(outputRoot, _project.OutputName + ".DEXE");
        var bundle = Path.Combine(outputRoot, _project.OutputName + ".DAPP");
        Directory.CreateDirectory(intermediate);
        if (Directory.Exists(bundle)) Directory.Delete(bundle, true);

        var generator = new NativeCGenerator(_project, compilation.Models);
        var generatedText = generator.Generate();
        WriteUtf8Atomic(generated, generatedText);

        var toolOutput = new List<string>();
        try
        {
            var runtimeRoot = Path.Combine(repositoryRoot, "ports", "native-runtime");
            var basicRuntimeRoot = Path.Combine(repositoryRoot, "ports", "defender-basic-runtime");
            RequireFile(Path.Combine(runtimeRoot, "src", "start.S"));
            RequireFile(Path.Combine(runtimeRoot, "src", "runtime.c"));
            RequireFile(Path.Combine(runtimeRoot, "runtime.ld"));
            RequireFile(Path.Combine(basicRuntimeRoot, "src", "defender_basic_runtime.c"));

            var compiler = ResolveTool(options.ClangPath);
            var linker = ResolveTool(options.LinkerPath);
            var common = new List<string>
            {
                "--target=x86_64-unknown-none-elf", "-std=c11", "-ffreestanding", "-fno-pie", "-fno-pic",
                "-fno-stack-protector", "-fno-builtin", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
                "-mno-red-zone", "-mcmodel=large", "-ffunction-sections", "-fdata-sections",
                options.Configuration.Equals("Debug", StringComparison.OrdinalIgnoreCase) ? "-O0" : "-O2",
                "-Wall", "-Wextra", options.TreatWarningsAsErrors ? "-Werror" : "-Wno-error",
                "-I" + Path.Combine(runtimeRoot, "include"),
                "-I" + Path.Combine(basicRuntimeRoot, "include")
            };
            var startObject = Path.Combine(intermediate, "start.o");
            var nativeRuntimeObject = Path.Combine(intermediate, "dos_runtime.o");
            var basicRuntimeObject = Path.Combine(intermediate, "defender_basic_runtime.o");
            var appObject = Path.Combine(intermediate, "app.o");

            RunTool(compiler, new[]
            {
                "--target=x86_64-unknown-none-elf", "-ffreestanding", "-fno-pie", "-fno-pic",
                "-fno-stack-protector", "-mno-red-zone", "-c", Path.Combine(runtimeRoot, "src", "start.S"),
                "-o", startObject
            }, toolOutput);
            RunTool(compiler, common.Concat(new[] { "-c", Path.Combine(runtimeRoot, "src", "runtime.c"), "-o", nativeRuntimeObject }), toolOutput);
            RunTool(compiler, common.Concat(new[] { "-c", Path.Combine(basicRuntimeRoot, "src", "defender_basic_runtime.c"), "-o", basicRuntimeObject }), toolOutput);
            RunTool(compiler, common.Concat(new[] { "-c", generated, "-o", appObject }), toolOutput);
            RunTool(linker, new[]
            {
                "-nostdlib", "-static", "--build-id=none", "-z", "noexecstack", "--gc-sections",
                "-T", Path.Combine(runtimeRoot, "runtime.ld"), startObject, nativeRuntimeObject,
                basicRuntimeObject, appObject, "-o", executable
            }, toolOutput);
            DefenderElfMarker.MarkAndValidate(executable);

            string manifestPath;
            if (options.CreateApplicationBundle)
            {
                Directory.CreateDirectory(bundle);
                File.Copy(executable, Path.Combine(bundle, "APP.DEXE"), true);
                manifestPath = Path.Combine(bundle, "MANIFEST.CFG");
                WriteUtf8Atomic(manifestPath, BuildManifest());
                WriteUtf8Atomic(Path.Combine(bundle, "PROJECT.JSON"), BasicProjectSerializer.Serialize(_project));
                WriteUtf8Atomic(Path.Combine(bundle, "FORM.DBUI"), JsonSerializer.Serialize(_project.Forms,
                    JsonOptions.Indented) + Environment.NewLine);
                WriteUtf8Atomic(Path.Combine(bundle, "SOURCE.MAP"), generator.GenerateSourceMapJson());
            }
            else manifestPath = string.Empty;

            var reportPath = Path.Combine(outputRoot, "defender-basic-build.json");
            var report = new
            {
                schema = "defender-basic-build-v1",
                project = _project.Name,
                package_id = _project.Id,
                configuration = options.Configuration,
                source_files = syntaxTrees.Select(t => Path.GetRelativePath(_project.ProjectDirectory, t.Source.FileName)
                    .Replace('\\', '/')).OrderBy(v => v, StringComparer.Ordinal).ToArray(),
                executable = new
                {
                    file = Path.GetFileName(executable),
                    bytes = new FileInfo(executable).Length,
                    sha256 = HashFile(executable)
                },
                bundle = options.CreateApplicationBundle ? Path.GetFileName(bundle) : null,
                generated_source_sha256 = HashText(generatedText),
                capabilities = _project.Capabilities.Select(c => c.ToString()).OrderBy(v => v, StringComparer.Ordinal).ToArray(),
                compiler = "Fusion Basic native C backend v1",
                target = "Fusion OS ELF64 x86-64 OSABI 0xDF ABI 1"
            };
            WriteUtf8Atomic(reportPath, JsonSerializer.Serialize(report, JsonOptions.Indented) + Environment.NewLine);
            if (!options.EmitGeneratedSource && File.Exists(generated)) File.Delete(generated);
            if (!options.KeepIntermediateFiles)
            {
                foreach (var objectFile in Directory.EnumerateFiles(intermediate, "*.o")) File.Delete(objectFile);
            }
            return new BasicBuildResult
            {
                Success = true,
                OutputDirectory = outputRoot,
                ExecutablePath = executable,
                BundlePath = options.CreateApplicationBundle ? bundle : string.Empty,
                GeneratedSourcePath = options.EmitGeneratedSource ? generated : string.Empty,
                ManifestPath = manifestPath,
                BuildReportPath = reportPath,
                Diagnostics = compilation.Diagnostics,
                ToolOutput = toolOutput
            };
        }
        catch (Exception exception)
        {
            var source = syntaxTrees.FirstOrDefault()?.Source ?? new SourceText(string.Empty, _projectFile);
            var diagnostic = new BasicDiagnostic("DB4002", DiagnosticSeverity.Error, exception.Message,
                "Fusion Basic could not finish the native build. Open the Build Output panel for the exact tool command and error.",
                source.FileName, new TextSpan(0, 0), new SourcePosition(0, 0));
            return new BasicBuildResult
            {
                Success = false,
                OutputDirectory = outputRoot,
                GeneratedSourcePath = generated,
                Diagnostics = compilation.Diagnostics.Concat(new[] { diagnostic }).ToArray(),
                ToolOutput = toolOutput
            };
        }
    }

    private string ResolveProjectPath(string relative)
    {
        var full = Path.GetFullPath(Path.Combine(_project.ProjectDirectory, relative));
        var root = Path.GetFullPath(_project.ProjectDirectory) + Path.DirectorySeparatorChar;
        if (!full.StartsWith(root, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException($"Source path escapes the project directory: {relative}.");
        return full;
    }

    private string ResolveRepositoryRoot(string? provided)
    {
        if (!string.IsNullOrWhiteSpace(provided)) return Path.GetFullPath(provided);
        var directory = new DirectoryInfo(_project.ProjectDirectory);
        while (directory is not null)
        {
            if (File.Exists(Path.Combine(directory.FullName, "DefenderOS.sln")) &&
                Directory.Exists(Path.Combine(directory.FullName, "ports", "native-runtime"))) return directory.FullName;
            directory = directory.Parent;
        }
        var environment = (Environment.GetEnvironmentVariable("FUSIONOS_SOURCE_ROOT") ?? Environment.GetEnvironmentVariable("DEFENDEROS_SOURCE_ROOT"));
        if (!string.IsNullOrWhiteSpace(environment)) return Path.GetFullPath(environment);
        throw new DirectoryNotFoundException("FUSION OS source root was not found. Set FUSIONOS_SOURCE_ROOT or pass --repository-root.");
    }

    private string BuildManifest()
    {
        var capabilities = _project.Capabilities.Count == 0
            ? "NONE" : string.Join(',', _project.Capabilities.Select(c => c.ToString().ToUpperInvariant()));
        return string.Join("\r\n", new[]
        {
            "DEFENDER-APPLICATION-V1",
            "ID=" + _project.Id.ToUpperInvariant(),
            "NAME=" + _project.Name.ToUpperInvariant(),
            "VERSION=" + _project.Version,
            "ENTRY=APP.DEXE",
            "RUNTIME=DEFENDER-BASIC-NATIVE-V1",
            "CAPABILITIES=" + capabilities,
            "DESCRIPTION=" + SanitizeManifest(_project.Description),
            "SHORTCUT_START=1",
            "SHORTCUT_DESKTOP=0",
            "SHORTCUT_NAME=" + SanitizeManifest(_project.Name),
            "SHORTCUT_ICON=9",
            string.Empty
        });
    }

    private static string SanitizeManifest(string value) => string.Concat((value ?? string.Empty)
        .Select(character => character is >= ' ' and <= '~' && character != '=' ? character : ' ')).Trim();

    private static string ResolveTool(string name)
    {
        if (Path.IsPathRooted(name) && File.Exists(name)) return Path.GetFullPath(name);
        var path = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        foreach (var directory in path.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            var candidate = Path.Combine(directory.Trim(), name);
            if (File.Exists(candidate)) return candidate;
            if (OperatingSystem.IsWindows() && File.Exists(candidate + ".exe")) return candidate + ".exe";
        }
        throw new FileNotFoundException($"Required native build tool was not found: {name}.");
    }

    private static void RunTool(string fileName, IEnumerable<string> arguments, List<string> output)
    {
        var start = new ProcessStartInfo(fileName)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        output.Add("> " + fileName + " " + string.Join(" ", start.ArgumentList.Select(QuoteDisplay)));
        using var process = Process.Start(start) ?? throw new InvalidOperationException($"Could not start {fileName}.");
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        process.WaitForExit();
        Task.WaitAll(stdout, stderr);
        foreach (var line in (stdout.Result + Environment.NewLine + stderr.Result)
            .Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries)) output.Add(line);
        if (process.ExitCode != 0)
            throw new InvalidOperationException($"{Path.GetFileName(fileName)} failed with exit code {process.ExitCode}.\n" + stderr.Result.Trim());
    }

    private static string QuoteDisplay(string value) => value.Any(char.IsWhiteSpace) ? '"' + value.Replace("\"", "\\\"") + '"' : value;
    private static void RequireFile(string path) { if (!File.Exists(path)) throw new FileNotFoundException("Required Fusion OS build input is missing.", path); }
    private static void WriteUtf8Atomic(string path, string text)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path) ?? Environment.CurrentDirectory);
        var temp = path + ".tmp-" + Guid.NewGuid().ToString("N");
        File.WriteAllText(temp, text, new UTF8Encoding(false));
        File.Move(temp, path, true);
    }
    private static string HashFile(string path) => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))).ToLowerInvariant();
    private static string HashText(string text) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text))).ToLowerInvariant();
}

internal static class JsonOptions
{
    internal static JsonSerializerOptions Indented { get; } = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) }
    };
}

public static class DefenderElfMarker
{
    public static void MarkAndValidate(string path)
    {
        var data = File.ReadAllBytes(path);
        if (data.Length < 64 || data[0] != 0x7F || data[1] != (byte)'E' || data[2] != (byte)'L' || data[3] != (byte)'F')
            throw new InvalidDataException("Native linker output is not an ELF image.");
        if (data[4] != 2 || data[5] != 1 || data[6] != 1)
            throw new InvalidDataException("Fusion OS requires a current little-endian ELF64 image.");
        data[7] = 0xDF;
        data[8] = 1;
        File.WriteAllBytes(path, data);
        Validate(data);
    }

    private static void Validate(byte[] data)
    {
        var type = BitConverter.ToUInt16(data, 16);
        var machine = BitConverter.ToUInt16(data, 18);
        var entry = BitConverter.ToUInt64(data, 24);
        var programOffset = BitConverter.ToUInt64(data, 32);
        var headerSize = BitConverter.ToUInt16(data, 52);
        var entrySize = BitConverter.ToUInt16(data, 54);
        var count = BitConverter.ToUInt16(data, 56);
        if (type != 2 || machine != 62 || headerSize < 64 || entrySize < 56 || count == 0 || count > 128)
            throw new InvalidDataException("Native output is not a supported Fusion OS x86-64 ET_EXEC image.");
        if (programOffset + (ulong)entrySize * count > (ulong)data.Length)
            throw new InvalidDataException("Native output has an invalid program-header table.");
        var entryExecutable = false;
        for (var index = 0; index < count; index++)
        {
            var offset = checked((int)(programOffset + (ulong)index * entrySize));
            var segmentType = BitConverter.ToUInt32(data, offset);
            var flags = BitConverter.ToUInt32(data, offset + 4);
            if (segmentType is 2 or 3) throw new InvalidDataException("Fusion OS native applications must be statically linked.");
            if (segmentType != 1) continue;
            var virtualAddress = BitConverter.ToUInt64(data, offset + 16);
            var memorySize = BitConverter.ToUInt64(data, offset + 40);
            if ((flags & 3) == 3) throw new InvalidDataException("Native output contains a writable-executable segment.");
            if ((flags & 1) != 0 && entry >= virtualAddress && entry < virtualAddress + memorySize) entryExecutable = true;
        }
        if (!entryExecutable) throw new InvalidDataException("Native output entry point is not inside an executable segment.");
    }
}

internal sealed class NativeCGenerator
{
    private readonly BasicProject _project;
    private readonly IReadOnlyList<SemanticModel> _models;
    private readonly Dictionary<string, int> _controlIds = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, MethodDeclarationSyntax> _methods = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, SemanticModel> _methodModels = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<object> _sourceMap = new();
    private int _labelCounter;

    internal NativeCGenerator(BasicProject project, IReadOnlyList<SemanticModel> models)
    {
        _project = project;
        _models = models;
        var id = 1;
        foreach (var control in project.Forms.SelectMany(f => f.Controls)) _controlIds[control.Name] = id++;
        foreach (var model in models)
            foreach (var method in model.Syntax.Methods)
            {
                _methods[method.Name] = method;
                _methodModels[method.Name] = model;
            }
    }

    internal string Generate()
    {
        var builder = new StringBuilder(32 * 1024);
        builder.AppendLine("/* Generated deterministically by Fusion Basic Compiler. */");
        builder.AppendLine("#include \"defender_basic_runtime.h\"");
        builder.AppendLine();
        foreach (var method in _methods.Values.OrderBy(m => m.Name, StringComparer.OrdinalIgnoreCase))
            builder.Append("static db_value db_fn_").Append(CIdentifier(method.Name)).AppendLine("(int argc, db_value *argv);");
        builder.AppendLine("static db_value db_call_named(const char *name, int argc, db_value *argv);");
        builder.AppendLine();
        foreach (var method in _methods.Values.OrderBy(m => m.Name, StringComparer.OrdinalIgnoreCase))
            EmitMethod(builder, method, _methodModels[method.Name]);
        EmitDispatch(builder);
        EmitEventDispatch(builder);
        EmitMain(builder);
        return builder.ToString();
    }

    internal string GenerateSourceMapJson() => JsonSerializer.Serialize(new
    {
        schema = "defender-basic-source-map-v1",
        project = _project.Name,
        entries = _sourceMap
    }, JsonOptions.Indented) + Environment.NewLine;

    private void EmitMethod(StringBuilder builder, MethodDeclarationSyntax method, SemanticModel model)
    {
        var context = new GenerationContext(model, method);
        builder.Append("static db_value db_fn_").Append(CIdentifier(method.Name)).AppendLine("(int argc, db_value *argv)");
        builder.AppendLine("{");
        builder.AppendLine("    db_value db_result = db_nothing();");
        if (method.Parameters.Count == 0)
        {
            builder.AppendLine("    (void)argc;");
            builder.AppendLine("    (void)argv;");
        }
        for (var index = 0; index < method.Parameters.Count; index++)
        {
            var name = CIdentifier(method.Parameters[index].Name);
            context.Locals.Add(method.Parameters[index].Name);
            builder.Append("    db_value ").Append(name).Append(" = argc > ").Append(index)
                .Append(" ? argv[").Append(index).Append("] : db_nothing();").AppendLine();
        }
        EmitBlock(builder, method.Body, context, 1);
        builder.AppendLine("db_return:");
        builder.AppendLine("    return db_result;");
        builder.AppendLine("}");
        builder.AppendLine();
    }

    private void EmitBlock(StringBuilder builder, BlockStatementSyntax block, GenerationContext context, int indent)
    {
        foreach (var statement in block.Statements) EmitStatement(builder, statement, context, indent);
    }

    private void EmitStatement(StringBuilder builder, StatementSyntax statement, GenerationContext context, int indent)
    {
        var prefix = new string(' ', indent * 4);
        _sourceMap.Add(new
        {
            method = context.Method.Name,
            generated_sequence = _sourceMap.Count + 1,
            source_file = context.Model.Source.FileName.Replace('\\', '/'),
            source_line = context.Model.Source.GetPosition(statement.Span.Start).Line + 1,
            source_column = context.Model.Source.GetPosition(statement.Span.Start).Column + 1
        });
        builder.Append(prefix).Append("db_sequence(").Append(_sourceMap.Count).AppendLine(");");
        switch (statement)
        {
            case VariableDeclarationStatementSyntax variable:
                context.Locals.Add(variable.Name);
                builder.Append(prefix).Append("db_value ").Append(CIdentifier(variable.Name)).Append(" = ")
                    .Append(variable.Initializer is null ? "db_nothing()" : EmitExpression(variable.Initializer, context)).AppendLine(";");
                break;
            case AssignmentStatementSyntax assignment:
                EmitAssignment(builder, assignment, context, prefix);
                break;
            case ExpressionStatementSyntax expression:
                builder.Append(prefix).Append("(void)").Append(EmitExpression(expression.Expression, context)).AppendLine(";");
                break;
            case PrintStatementSyntax print:
                builder.Append(prefix).Append("db_print_value(").Append(EmitExpression(print.Expression, context)).AppendLine(");");
                break;
            case MessageBoxStatementSyntax message:
                builder.Append(prefix).Append("db_message_value(").Append(EmitExpression(message.Expression, context)).AppendLine(");");
                break;
            case IfStatementSyntax conditional:
                builder.Append(prefix).Append("if (db_truthy(").Append(EmitExpression(conditional.Condition, context)).AppendLine(")) {");
                EmitBlock(builder, conditional.ThenBlock, context.CloneScope(), indent + 1);
                if (conditional.ElseBlock is not null)
                {
                    builder.Append(prefix).AppendLine("} else {");
                    EmitBlock(builder, conditional.ElseBlock, context.CloneScope(), indent + 1);
                }
                builder.Append(prefix).AppendLine("}");
                break;
            case WhileStatementSyntax loop:
                var whileExit = "db_loop_exit_" + ++_labelCounter;
                context.LoopExitLabels.Push(whileExit);
                builder.Append(prefix).Append("while (db_truthy(").Append(EmitExpression(loop.Condition, context)).AppendLine(")) {");
                EmitBlock(builder, loop.Body, context.CloneScope(), indent + 1);
                builder.Append(prefix).AppendLine("}");
                builder.Append(whileExit).AppendLine(":;");
                context.LoopExitLabels.Pop();
                break;
            case ForStatementSyntax forStatement:
                var forName = CIdentifier(forStatement.VariableName);
                if (!context.Locals.Contains(forStatement.VariableName))
                {
                    context.Locals.Add(forStatement.VariableName);
                    builder.Append(prefix).Append("db_value ").Append(forName).AppendLine(" = db_long(0);");
                }
                var endName = "db_for_end_" + ++_labelCounter;
                var stepName = "db_for_step_" + _labelCounter;
                var forExit = "db_loop_exit_" + _labelCounter;
                builder.Append(prefix).Append(forName).Append(" = ").Append(EmitExpression(forStatement.Start, context)).AppendLine(";");
                builder.Append(prefix).Append("db_value ").Append(endName).Append(" = ").Append(EmitExpression(forStatement.End, context)).AppendLine(";");
                builder.Append(prefix).Append("db_value ").Append(stepName).Append(" = ")
                    .Append(forStatement.Step is null ? "db_long(1)" : EmitExpression(forStatement.Step, context)).AppendLine(";");
                context.LoopExitLabels.Push(forExit);
                builder.Append(prefix).Append("while (db_for_continue(").Append(forName).Append(", ").Append(endName).Append(", ").Append(stepName).AppendLine(")) {");
                EmitBlock(builder, forStatement.Body, context.CloneScope(), indent + 1);
                builder.Append(prefix).Append("    ").Append(forName).Append(" = db_binary(DB_OP_ADD, ").Append(forName).Append(", ").Append(stepName).AppendLine(");");
                builder.Append(prefix).AppendLine("}");
                builder.Append(forExit).AppendLine(":;");
                context.LoopExitLabels.Pop();
                break;
            case ReturnStatementSyntax returnStatement:
                if (returnStatement.Expression is not null)
                    builder.Append(prefix).Append("db_result = ").Append(EmitExpression(returnStatement.Expression, context)).AppendLine(";");
                builder.Append(prefix).AppendLine("goto db_return;");
                break;
            case ExitStatementSyntax exit:
                if (exit.Target.Equals("For", StringComparison.OrdinalIgnoreCase) ||
                    exit.Target.Equals("While", StringComparison.OrdinalIgnoreCase))
                {
                    if (context.LoopExitLabels.Count != 0)
                        builder.Append(prefix).Append("goto ").Append(context.LoopExitLabels.Peek()).AppendLine(";");
                }
                else builder.Append(prefix).AppendLine("goto db_return;");
                break;
        }
    }

    private void EmitAssignment(StringBuilder builder, AssignmentStatementSyntax assignment,
        GenerationContext context, string prefix)
    {
        if (assignment.Target is NameExpressionSyntax name)
        {
            builder.Append(prefix).Append(CIdentifier(name.Name)).Append(" = ")
                .Append(EmitExpression(assignment.Value, context)).AppendLine(";");
            return;
        }
        if (assignment.Target is MemberAccessExpressionSyntax member)
        {
            var controlId = ResolveControlId(member.Receiver, context);
            builder.Append(prefix).Append("db_control_set(").Append(controlId).Append(", ")
                .Append(PropertyConstant(member.Member)).Append(", ")
                .Append(EmitExpression(assignment.Value, context)).AppendLine(");");
        }
    }

    private string EmitExpression(ExpressionSyntax expression, GenerationContext context)
    {
        return expression switch
        {
            LiteralExpressionSyntax literal => EmitLiteral(literal),
            NameExpressionSyntax name => EmitName(name, context),
            MemberAccessExpressionSyntax member => $"db_control_get({ResolveControlId(member.Receiver, context)}, {PropertyConstant(member.Member)})",
            ParenthesizedExpressionSyntax parenthesized => "(" + EmitExpression(parenthesized.Expression, context) + ")",
            UnaryExpressionSyntax unary => $"db_unary({UnaryConstant(unary.OperatorKind)}, {EmitExpression(unary.Operand, context)})",
            BinaryExpressionSyntax binary => $"db_binary({BinaryConstant(binary.OperatorKind)}, {EmitExpression(binary.Left, context)}, {EmitExpression(binary.Right, context)})",
            CallExpressionSyntax call => EmitCall(call, context),
            _ => "db_nothing()"
        };
    }

    private string EmitName(NameExpressionSyntax name, GenerationContext context)
    {
        if (context.Locals.Contains(name.Name)) return CIdentifier(name.Name);
        if (_controlIds.TryGetValue(name.Name, out var id)) return $"db_control_ref({id})";
        return "db_string(\"" + CEscape(name.Name) + "\")";
    }

    private string EmitCall(CallExpressionSyntax call, GenerationContext context)
    {
        if (call.Target is not NameExpressionSyntax name) return "db_nothing()";
        var args = call.Arguments.Select(a => EmitExpression(a, context)).ToArray();
        var array = args.Length == 0 ? "0" : "(db_value[]){" + string.Join(", ", args) + "}";
        var upper = name.Name.ToUpperInvariant();
        return upper switch
        {
            "MESSAGEBOX" => $"db_builtin_message({args.ElementAtOrDefault(0) ?? "db_string(\"\")"})",
            "PRINT" => $"db_builtin_print({args.ElementAtOrDefault(0) ?? "db_string(\"\")"})",
            "LEN" => $"db_builtin_len({args.ElementAtOrDefault(0) ?? "db_string(\"\")"})",
            "VAL" => $"db_builtin_val({args.ElementAtOrDefault(0) ?? "db_long(0)"})",
            "CSTR" or "TOSTRING" => $"db_builtin_cstr({args.ElementAtOrDefault(0) ?? "db_nothing()"})",
            "CINT" or "CLNG" => $"db_builtin_clng({args.ElementAtOrDefault(0) ?? "db_long(0)"})",
            "CDBL" => $"db_builtin_cdbl({args.ElementAtOrDefault(0) ?? "db_double(0.0)"})",
            "GETTEXT" => $"db_builtin_get_text({args.ElementAtOrDefault(0) ?? "db_nothing()"})",
            "SETTEXT" => $"db_builtin_set_text({args.ElementAtOrDefault(0) ?? "db_nothing()"}, {args.ElementAtOrDefault(1) ?? "db_string(\"\")"})",
            "CLOSE" => "db_builtin_close()",
            "SLEEP" => $"db_builtin_sleep({args.ElementAtOrDefault(0) ?? "db_long(0)"})",
            "NOW" => "db_builtin_now()",
            _ => $"db_call_named(\"{CEscape(name.Name)}\", {args.Length}, {array})"
        };
    }

    private static string EmitLiteral(LiteralExpressionSyntax literal) => literal.Type switch
    {
        BasicTypeName.Boolean => Equals(literal.Value, true) ? "db_bool(1)" : "db_bool(0)",
        BasicTypeName.Double => "db_double(" + Convert.ToDouble(literal.Value, CultureInfo.InvariantCulture).ToString("R", CultureInfo.InvariantCulture) + ")",
        BasicTypeName.Integer or BasicTypeName.Long => "db_long(" + Convert.ToInt64(literal.Value, CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture) + "LL)",
        BasicTypeName.String => "db_string(\"" + CEscape(Convert.ToString(literal.Value, CultureInfo.InvariantCulture) ?? string.Empty) + "\")",
        _ => "db_nothing()"
    };

    private void EmitDispatch(StringBuilder builder)
    {
        builder.AppendLine("static db_value db_call_named(const char *name, int argc, db_value *argv)");
        builder.AppendLine("{");
        foreach (var method in _methods.Values.OrderBy(m => m.Name, StringComparer.OrdinalIgnoreCase))
            builder.Append("    if (db_text_equal(name, \"").Append(CEscape(method.Name)).Append("\")) return db_fn_")
                .Append(CIdentifier(method.Name)).AppendLine("(argc, argv);");
        builder.AppendLine("    return db_nothing();");
        builder.AppendLine("}");
        builder.AppendLine();
    }

    private void EmitEventDispatch(StringBuilder builder)
    {
        builder.AppendLine("static void db_application_event(int control_id, int event_type)");
        builder.AppendLine("{");
        builder.AppendLine("    (void)event_type;");
        foreach (var form in _project.Forms)
        {
            var load = form.Name + "_Load";
            if (_methods.ContainsKey(load))
                builder.Append("    if (control_id == 0 && event_type == DB_EVENT_LOAD) { (void)db_fn_")
                    .Append(CIdentifier(load)).AppendLine("(0, 0); return; }");
            foreach (var control in form.Controls)
            {
                if (!_controlIds.TryGetValue(control.Name, out var id)) continue;
                foreach (var eventPair in control.Events.OrderBy(e => e.Key, StringComparer.OrdinalIgnoreCase))
                {
                    if (!_methods.ContainsKey(eventPair.Value)) continue;
                    builder.Append("    if (control_id == ").Append(id).Append(" && event_type == ")
                        .Append(EventConstant(eventPair.Key)).Append(") { (void)db_fn_")
                        .Append(CIdentifier(eventPair.Value)).AppendLine("(0, 0); return; }");
                }
            }
        }
        builder.AppendLine("}");
        builder.AppendLine();
    }

    private void EmitMain(StringBuilder builder)
    {
        var form = _project.GetStartupForm();
        builder.AppendLine("int main(int argc, char **argv)");
        builder.AppendLine("{");
        builder.AppendLine("    (void)argc; (void)argv;");
        builder.Append("    if (!db_app_begin(\"").Append(CEscape(form.Text)).Append("\", ")
            .Append(form.Width).Append(", ").Append(form.Height).AppendLine(")) return 2;");
        foreach (var control in form.Controls.OrderBy(c => c.TabIndex).ThenBy(c => c.Name, StringComparer.OrdinalIgnoreCase))
        {
            var id = _controlIds[control.Name];
            builder.Append("    db_control_add(").Append(id).Append(", ").Append(ControlConstant(control.Kind)).Append(", \"")
                .Append(CEscape(control.Name)).Append("\", \"").Append(CEscape(control.Text)).Append("\", ")
                .Append(control.Left).Append(", ").Append(control.Top).Append(", ").Append(control.Width).Append(", ")
                .Append(control.Height).Append(", ").Append(control.Visible ? 1 : 0).Append(", ")
                .Append(control.Enabled ? 1 : 0).AppendLine(");");
            if (control.Checked)
                builder.Append("    db_control_set(").Append(id).AppendLine(", DB_PROPERTY_CHECKED, db_bool(1));");
            if (control.Value != 0)
                builder.Append("    db_control_set(").Append(id).Append(", DB_PROPERTY_VALUE, db_long(")
                    .Append(control.Value).AppendLine("));");
        }
        builder.AppendLine("    return db_app_run(db_application_event);");
        builder.AppendLine("}");
    }

    private int ResolveControlId(ExpressionSyntax expression, GenerationContext context)
    {
        if (expression is NameExpressionSyntax name && _controlIds.TryGetValue(name.Name, out var id)) return id;
        return 0;
    }

    private static string CIdentifier(string value)
    {
        var builder = new StringBuilder(value.Length + 4);
        foreach (var character in value)
            builder.Append(char.IsLetterOrDigit(character) || character == '_' ? character : '_');
        if (builder.Length == 0 || char.IsDigit(builder[0])) builder.Insert(0, "db_");
        return builder.ToString();
    }

    private static string CEscape(string value)
    {
        var builder = new StringBuilder(value.Length + 16);
        foreach (var character in value)
        {
            switch (character)
            {
                case '\\': builder.Append("\\\\"); break;
                case '"': builder.Append("\\\""); break;
                case '\n': builder.Append("\\n"); break;
                case '\r': builder.Append("\\r"); break;
                case '\t': builder.Append("\\t"); break;
                default:
                    if (character is >= ' ' and <= '~') builder.Append(character);
                    else builder.Append("\\x").Append(((int)character & 0xFF).ToString("X2", CultureInfo.InvariantCulture));
                    break;
            }
        }
        return builder.ToString();
    }

    private static string BinaryConstant(SyntaxKind kind) => kind switch
    {
        SyntaxKind.PlusToken => "DB_OP_ADD",
        SyntaxKind.MinusToken => "DB_OP_SUBTRACT",
        SyntaxKind.StarToken => "DB_OP_MULTIPLY",
        SyntaxKind.SlashToken => "DB_OP_DIVIDE",
        SyntaxKind.AmpersandToken => "DB_OP_CONCAT",
        SyntaxKind.EqualsToken => "DB_OP_EQUAL",
        SyntaxKind.NotEqualsToken => "DB_OP_NOT_EQUAL",
        SyntaxKind.LessToken => "DB_OP_LESS",
        SyntaxKind.LessOrEqualsToken => "DB_OP_LESS_EQUAL",
        SyntaxKind.GreaterToken => "DB_OP_GREATER",
        SyntaxKind.GreaterOrEqualsToken => "DB_OP_GREATER_EQUAL",
        SyntaxKind.AndKeyword => "DB_OP_AND",
        SyntaxKind.OrKeyword => "DB_OP_OR",
        _ => "DB_OP_ADD"
    };

    private static string UnaryConstant(SyntaxKind kind) => kind switch
    {
        SyntaxKind.MinusToken => "DB_UNARY_NEGATE",
        SyntaxKind.NotKeyword => "DB_UNARY_NOT",
        _ => "DB_UNARY_IDENTITY"
    };

    private static string PropertyConstant(string property) => property.ToUpperInvariant() switch
    {
        "TEXT" => "DB_PROPERTY_TEXT",
        "LEFT" => "DB_PROPERTY_LEFT",
        "TOP" => "DB_PROPERTY_TOP",
        "WIDTH" => "DB_PROPERTY_WIDTH",
        "HEIGHT" => "DB_PROPERTY_HEIGHT",
        "VISIBLE" => "DB_PROPERTY_VISIBLE",
        "ENABLED" => "DB_PROPERTY_ENABLED",
        "CHECKED" => "DB_PROPERTY_CHECKED",
        "VALUE" => "DB_PROPERTY_VALUE",
        "MINIMUM" => "DB_PROPERTY_MINIMUM",
        "MAXIMUM" => "DB_PROPERTY_MAXIMUM",
        _ => "DB_PROPERTY_TEXT"
    };

    private static string EventConstant(string eventName) => eventName.ToUpperInvariant() switch
    {
        "CLICK" => "DB_EVENT_CLICK",
        "DOUBLECLICK" => "DB_EVENT_DOUBLE_CLICK",
        "CHANGE" => "DB_EVENT_CHANGE",
        "LOAD" => "DB_EVENT_LOAD",
        "CLOSE" => "DB_EVENT_CLOSE",
        "KEYDOWN" => "DB_EVENT_KEY_DOWN",
        _ => "DB_EVENT_CLICK"
    };

    private static string ControlConstant(BasicControlKind kind) => "DB_CONTROL_" + kind.ToString().ToUpperInvariant();

    private sealed class GenerationContext
    {
        internal GenerationContext(SemanticModel model, MethodDeclarationSyntax method)
        {
            Model = model;
            Method = method;
        }
        private GenerationContext(SemanticModel model, MethodDeclarationSyntax method,
            HashSet<string> locals, Stack<string> loopExitLabels)
        {
            Model = model;
            Method = method;
            Locals = new HashSet<string>(locals, StringComparer.OrdinalIgnoreCase);
            LoopExitLabels = new Stack<string>(loopExitLabels.Reverse());
        }
        internal SemanticModel Model { get; }
        internal MethodDeclarationSyntax Method { get; }
        internal HashSet<string> Locals { get; } = new(StringComparer.OrdinalIgnoreCase);
        internal Stack<string> LoopExitLabels { get; } = new();
        internal GenerationContext CloneScope() => new(Model, Method, Locals, LoopExitLabels);
    }
}
