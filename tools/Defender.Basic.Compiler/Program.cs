using System.Text.Json;
using Defender.Basic;

namespace Defender.Basic.Compiler;

internal static class Program
{
    private const int Success = 0;
    private const int UsageError = 2;
    private const int CompilationError = 3;
    private const int ToolError = 4;

    private static int Main(string[] args)
    {
        try
        {
            if (args.Length == 0 || IsHelp(args[0]))
            {
                PrintHelp();
                return args.Length == 0 ? UsageError : Success;
            }
            var command = args[0].ToLowerInvariant();
            var options = CommandLine.Parse(args.Skip(1).ToArray());
            return command switch
            {
                "new" => NewProject(options),
                "check" => CheckProject(options),
                "run" => RunProject(options),
                "build" => BuildProject(options),
                "format" => FormatProject(options),
                "blocks" => ExportBlocks(options),
                "doctor" => Doctor(options),
                "selftest" => SelfTest(options),
                _ => Unknown(command)
            };
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine("Fusion Basic compiler failed:");
            Console.Error.WriteLine(exception.Message);
            return ToolError;
        }
    }

    private static int NewProject(CommandLine options)
    {
        var name = options.Positionals.FirstOrDefault() ?? "MyDefenderApp";
        var directory = Path.GetFullPath(options.Get("output") ?? name);
        var template = options.Get("template") ?? "hello";
        if (Directory.Exists(directory) && Directory.EnumerateFileSystemEntries(directory).Any() && !options.Has("force"))
            throw new IOException($"Destination is not empty: {directory}. Use --force only when replacement is intentional.");
        Directory.CreateDirectory(directory);
        var project = template.Equals("blank", StringComparison.OrdinalIgnoreCase)
            ? BasicProjectTemplates.CreateBlank(name, directory)
            : BasicProjectTemplates.CreateHello(name, directory);
        var projectFile = Path.Combine(directory, name + ".dbproj");
        BasicProjectSerializer.Save(project, projectFile);
        var code = template.Equals("blank", StringComparison.OrdinalIgnoreCase)
            ? BasicProjectTemplates.BlankCode : BasicProjectTemplates.HelloCode;
        File.WriteAllText(Path.Combine(directory, "MainForm.dbas"), code, new System.Text.UTF8Encoding(false));
        Console.WriteLine($"Created Fusion Basic project: {projectFile}");
        Console.WriteLine("Open it in Fusion Basic Studio, or run:");
        Console.WriteLine($"  Defender.Basic.Compiler check \"{projectFile}\"");
        return Success;
    }

    private static int CheckProject(CommandLine options)
    {
        var projectFile = RequireProject(options);
        var compiler = new BasicProjectCompiler(projectFile);
        var result = compiler.Analyze(out _);
        PrintDiagnostics(result.Diagnostics, friendly: options.Has("friendly"));
        if (!result.Success) return CompilationError;
        Console.WriteLine($"{compiler.Project.Name}: no errors.");
        return Success;
    }

    private static int RunProject(CommandLine options)
    {
        var projectFile = RequireProject(options);
        var compiler = new BasicProjectCompiler(projectFile);
        var result = compiler.Analyze(out _);
        PrintDiagnostics(result.Diagnostics, friendly: options.Has("friendly"));
        if (!result.Success) return CompilationError;
        var host = new ConsoleRuntimeHost();
        host.LoadProject(compiler.Project);
        var interpreter = new BasicInterpreter(result, host);
        var form = compiler.Project.GetStartupForm();
        var loadHandler = form.Name + "_Load";
        if (interpreter.HasMethod(loadHandler)) interpreter.Run(loadHandler);
        var eventName = options.Get("event");
        if (!string.IsNullOrWhiteSpace(eventName)) interpreter.Run(eventName);
        Console.WriteLine("Program preview completed.");
        return Success;
    }

    private static int BuildProject(CommandLine options)
    {
        var projectFile = RequireProject(options);
        var compiler = new BasicProjectCompiler(projectFile);
        var build = compiler.Build(new BasicBuildOptions
        {
            Configuration = options.Get("configuration") ?? "Release",
            OutputDirectory = options.Get("output"),
            RepositoryRoot = options.Get("repository-root"),
            ClangPath = options.Get("clang") ?? "clang",
            LinkerPath = options.Get("linker") ?? "ld.lld",
            EmitGeneratedSource = !options.Has("no-source"),
            CreateApplicationBundle = !options.Has("no-bundle"),
            KeepIntermediateFiles = options.Has("keep-intermediate")
        });
        foreach (var line in build.ToolOutput) Console.WriteLine(line);
        PrintDiagnostics(build.Diagnostics, friendly: options.Has("friendly"));
        if (!build.Success) return CompilationError;
        Console.WriteLine($"Native Fusion OS executable: {build.ExecutablePath}");
        if (!string.IsNullOrEmpty(build.BundlePath)) Console.WriteLine($"Application bundle: {build.BundlePath}");
        Console.WriteLine($"Build report: {build.BuildReportPath}");
        return Success;
    }

    private static int FormatProject(CommandLine options)
    {
        var projectFile = RequireProject(options);
        var project = BasicProjectSerializer.Load(projectFile);
        foreach (var source in project.Sources)
        {
            var path = Path.GetFullPath(Path.Combine(project.ProjectDirectory, source.Path));
            var original = File.ReadAllText(path);
            var formatted = BasicFormatter.Format(original, path);
            if (!options.Has("check")) File.WriteAllText(path, formatted, new System.Text.UTF8Encoding(false));
            else if (!string.Equals(original, formatted, StringComparison.Ordinal))
            {
                Console.Error.WriteLine($"Formatting required: {source.Path}");
                return CompilationError;
            }
        }
        Console.WriteLine(options.Has("check") ? "Formatting is clean." : "Project formatted.");
        return Success;
    }

    private static int ExportBlocks(CommandLine options)
    {
        var projectFile = RequireProject(options);
        var project = BasicProjectSerializer.Load(projectFile);
        var output = options.Get("output") ?? Path.Combine(project.ProjectDirectory, "program.dbblocks");
        var document = new BasicBlockDocument();
        foreach (var source in project.Sources)
        {
            var path = Path.Combine(project.ProjectDirectory, source.Path);
            var parsed = BasicParser.Parse(File.ReadAllText(path), path);
            if (!parsed.Success)
            {
                PrintDiagnostics(parsed.Diagnostics, true);
                return CompilationError;
            }
            document.Blocks.AddRange(BasicBlockDocument.FromProgram(parsed.Program).Blocks);
        }
        File.WriteAllText(output, document.ToJson(), new System.Text.UTF8Encoding(false));
        Console.WriteLine($"Block program: {Path.GetFullPath(output)}");
        return Success;
    }

    private static int SelfTest(CommandLine options)
    {
        var temporary = Path.Combine(Path.GetTempPath(), "defender-basic-selftest-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(temporary);
        try
        {
            var project = BasicProjectTemplates.CreateHello("SelfTestApp", temporary);
            var projectFile = Path.Combine(temporary, "SelfTestApp.dbproj");
            BasicProjectSerializer.Save(project, projectFile);
            File.WriteAllText(Path.Combine(temporary, "MainForm.dbas"), BasicProjectTemplates.HelloCode,
                new System.Text.UTF8Encoding(false));

            var compiler = new BasicProjectCompiler(projectFile);
            var compilation = compiler.Analyze(out var trees);
            if (!compilation.Success || trees.Count != 1)
                throw new InvalidOperationException("Parser or semantic-analysis self-test failed.");

            var host = new SelfTestRuntimeHost();
            host.LoadProject(compiler.Project);
            var interpreter = new BasicInterpreter(compilation, host);
            interpreter.Run("MainForm_Load");
            interpreter.Run("HelloButton_Click");
            if (!host.Printed.Contains("My app is ready.", StringComparer.Ordinal) ||
                !host.ShownMessages.Contains("Hello from Fusion OS!", StringComparer.Ordinal))
                throw new InvalidOperationException("Interpreter event self-test failed.");

            var blocks = BasicBlockDocument.FromProgram(trees[0].Program);
            var blockCode = blocks.ToBasicCode();
            if (!BasicParser.Parse(blockCode, "selftest.dbas").Success)
                throw new InvalidOperationException("Block-to-text round-trip self-test failed.");

            var generated = compiler.GenerateNativeSource();
            var nativeMarkers = new (string Feature, string Marker)[]
            {
                ("application initialization", "db_app_begin"),
                ("application event dispatcher", "static void db_application_event"),
                ("startup-form load dispatch", "DB_EVENT_LOAD"),
                ("button control", "\"HelloButton\""),
                ("Print statement", "db_print_value(db_string(\"My app is ready.\"));"),
                ("MessageBox statement", "db_message_value(db_string(\"Hello from Fusion OS!\"));")
            };
            foreach (var (feature, marker) in nativeMarkers)
                if (!generated.Contains(marker, StringComparison.Ordinal))
                    throw new InvalidOperationException($"Native backend self-test failed: missing {feature} emission ({marker}).");

            var serialized = BasicProjectSerializer.Serialize(project);
            if (!serialized.Contains("selfTestApp", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Project serialization self-test failed.");

            Console.WriteLine("Fusion Basic compiler self-test passed.");
            Console.WriteLine("Parser, semantic analysis, interpreter, blocks, project schema, and native C generation are healthy.");
            return Success;
        }
        finally
        {
            try { Directory.Delete(temporary, true); } catch { }
        }
    }

    private static int Doctor(CommandLine options)
    {
        var report = new Dictionary<string, object?>
        {
            ["schema"] = "defender-basic-doctor-v1",
            ["operatingSystem"] = Environment.OSVersion.ToString(),
            ["framework"] = Environment.Version.ToString(),
            ["sourceRoot"] = options.Get("repository-root") ?? (Environment.GetEnvironmentVariable("FUSIONOS_SOURCE_ROOT") ?? Environment.GetEnvironmentVariable("DEFENDEROS_SOURCE_ROOT")),
            ["clang"] = FindTool(options.Get("clang") ?? "clang"),
            ["linker"] = FindTool(options.Get("linker") ?? "ld.lld")
        };
        Console.WriteLine(JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true }));
        return report["clang"] is null || report["linker"] is null ? ToolError : Success;
    }

    private static string? FindTool(string name)
    {
        if (Path.IsPathRooted(name)) return File.Exists(name) ? Path.GetFullPath(name) : null;
        foreach (var directory in (Environment.GetEnvironmentVariable("PATH") ?? string.Empty)
            .Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            var candidate = Path.Combine(directory.Trim(), name);
            if (File.Exists(candidate)) return candidate;
            if (OperatingSystem.IsWindows() && File.Exists(candidate + ".exe")) return candidate + ".exe";
        }
        return null;
    }

    private static string RequireProject(CommandLine options)
    {
        var value = options.Positionals.FirstOrDefault() ?? options.Get("project");
        if (string.IsNullOrWhiteSpace(value)) throw new ArgumentException("A .dbproj project path is required.");
        var full = Path.GetFullPath(value);
        if (!File.Exists(full)) throw new FileNotFoundException("Fusion Basic project was not found.", full);
        return full;
    }

    private static void PrintDiagnostics(IEnumerable<BasicDiagnostic> diagnostics, bool friendly)
    {
        foreach (var diagnostic in diagnostics.OrderBy(d => d.FileName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(d => d.Position.Line).ThenBy(d => d.Position.Column))
        {
            var writer = diagnostic.Severity == DiagnosticSeverity.Error ? Console.Error : Console.Out;
            writer.WriteLine(diagnostic);
            if (friendly) writer.WriteLine("  Help: " + diagnostic.FriendlyMessage);
        }
    }

    private static bool IsHelp(string value) => value is "-h" or "--help" or "help" or "/?";
    private static int Unknown(string command)
    {
        Console.Error.WriteLine($"Unknown command: {command}");
        PrintHelp();
        return UsageError;
    }

    private static void PrintHelp()
    {
        Console.WriteLine("Fusion Basic Compiler");
        Console.WriteLine("Native Fusion OS application compiler and project utility");
        Console.WriteLine();
        Console.WriteLine("Commands:");
        Console.WriteLine("  new NAME [--output DIR] [--template hello|blank]");
        Console.WriteLine("  check PROJECT.dbproj [--friendly]");
        Console.WriteLine("  run PROJECT.dbproj [--event METHOD]");
        Console.WriteLine("  build PROJECT.dbproj [--configuration Release|Debug]");
        Console.WriteLine("       [--repository-root DIR] [--output DIR] [--clang PATH] [--linker PATH]");
        Console.WriteLine("  format PROJECT.dbproj [--check]");
        Console.WriteLine("  blocks PROJECT.dbproj [--output FILE]");
        Console.WriteLine("  doctor [--repository-root DIR]");
        Console.WriteLine("  selftest");
    }

    private sealed class SelfTestRuntimeHost : BasicMemoryRuntimeHost
    {
        internal List<string> Printed { get; } = new();
        internal List<string> ShownMessages { get; } = new();
        public override void Print(string text) => Printed.Add(text);
        public override void ShowMessage(string text, string title = "Fusion Basic") => ShownMessages.Add(text);
    }

    private sealed class ConsoleRuntimeHost : BasicMemoryRuntimeHost
    {
        public override void Print(string text) => Console.WriteLine(text);
        public override void ShowMessage(string text, string title = "Fusion Basic") => Console.WriteLine($"[{title}] {text}");
    }
}

internal sealed class CommandLine
{
    private readonly Dictionary<string, string?> _options = new(StringComparer.OrdinalIgnoreCase);
    public List<string> Positionals { get; } = new();

    public static CommandLine Parse(string[] args)
    {
        var result = new CommandLine();
        for (var index = 0; index < args.Length; index++)
        {
            var value = args[index];
            if (!value.StartsWith("--", StringComparison.Ordinal))
            {
                result.Positionals.Add(value);
                continue;
            }
            var name = value[2..];
            var separator = name.IndexOf('=');
            if (separator >= 0)
            {
                result._options[name[..separator]] = name[(separator + 1)..];
                continue;
            }
            if (index + 1 < args.Length && !args[index + 1].StartsWith("--", StringComparison.Ordinal))
                result._options[name] = args[++index];
            else result._options[name] = null;
        }
        return result;
    }

    public string? Get(string name) => _options.TryGetValue(name, out var value) ? value : null;
    public bool Has(string name) => _options.ContainsKey(name);
}
