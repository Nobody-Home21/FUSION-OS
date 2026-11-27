using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Defender.Basic;

public enum BasicControlKind
{
    Form,
    Label,
    TextBox,
    Button,
    CheckBox,
    RadioButton,
    ListBox,
    ComboBox,
    PictureBox,
    ProgressBar,
    Slider,
    TabControl,
    Menu,
    Toolbar,
    StatusBar,
    Timer
}

public enum BasicCapability
{
    FilesRead,
    FilesWrite,
    NetworkClient,
    NetworkListen,
    Printing,
    AudioPlayback,
    Microphone,
    Camera,
    UsbDevice,
    Clipboard,
    Notifications,
    BackgroundActivity,
    ExternalLaunch
}

public sealed class BasicControl
{
    public string Name { get; set; } = "Control1";
    public BasicControlKind Kind { get; set; } = BasicControlKind.Label;
    public string Text { get; set; } = string.Empty;
    public int Left { get; set; } = 16;
    public int Top { get; set; } = 36;
    public int Width { get; set; } = 100;
    public int Height { get; set; } = 28;
    public bool Visible { get; set; } = true;
    public bool Enabled { get; set; } = true;
    public bool Checked { get; set; }
    public int Value { get; set; }
    public int Minimum { get; set; }
    public int Maximum { get; set; } = 100;
    public string Anchor { get; set; } = "Top,Left";
    public int TabIndex { get; set; }
    public Dictionary<string, string> Events { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    [JsonIgnore]
    public string DisplayName => $"{Name} ({Kind})";

    public BasicControl Clone() => new()
    {
        Name = Name,
        Kind = Kind,
        Text = Text,
        Left = Left,
        Top = Top,
        Width = Width,
        Height = Height,
        Visible = Visible,
        Enabled = Enabled,
        Checked = Checked,
        Value = Value,
        Minimum = Minimum,
        Maximum = Maximum,
        Anchor = Anchor,
        TabIndex = TabIndex,
        Events = new Dictionary<string, string>(Events, StringComparer.OrdinalIgnoreCase)
    };
}

public sealed class BasicForm
{
    public string Name { get; set; } = "MainForm";
    public string Text { get; set; } = "My Fusion OS App";
    public int Width { get; set; } = 640;
    public int Height { get; set; } = 480;
    public bool Resizable { get; set; } = true;
    public List<BasicControl> Controls { get; set; } = new();

    public BasicControl AddControl(BasicControlKind kind, int left = 24, int top = 40)
    {
        var prefix = kind.ToString();
        var used = new HashSet<string>(Controls.Select(c => c.Name), StringComparer.OrdinalIgnoreCase);
        var index = 1;
        while (used.Contains(prefix + index)) index++;
        var size = BasicControlDefaults.GetDefaultSize(kind);
        var control = new BasicControl
        {
            Name = prefix + index,
            Kind = kind,
            Text = BasicControlDefaults.GetDefaultText(kind, index),
            Left = Math.Max(0, left),
            Top = Math.Max(0, top),
            Width = size.Width,
            Height = size.Height,
            TabIndex = Controls.Count
        };
        if (kind == BasicControlKind.Button)
            control.Events["Click"] = control.Name + "_Click";
        Controls.Add(control);
        return control;
    }
}

public static class BasicControlDefaults
{
    public static (int Width, int Height) GetDefaultSize(BasicControlKind kind) => kind switch
    {
        BasicControlKind.Form => (640, 480),
        BasicControlKind.Label => (120, 20),
        BasicControlKind.TextBox => (160, 24),
        BasicControlKind.Button => (96, 28),
        BasicControlKind.CheckBox or BasicControlKind.RadioButton => (130, 24),
        BasicControlKind.ListBox => (160, 110),
        BasicControlKind.ComboBox => (160, 26),
        BasicControlKind.PictureBox => (160, 120),
        BasicControlKind.ProgressBar => (180, 22),
        BasicControlKind.Slider => (180, 30),
        BasicControlKind.TabControl => (300, 200),
        BasicControlKind.Menu => (300, 22),
        BasicControlKind.Toolbar => (300, 28),
        BasicControlKind.StatusBar => (300, 22),
        BasicControlKind.Timer => (32, 32),
        _ => (100, 28)
    };

    public static string GetDefaultText(BasicControlKind kind, int index) => kind switch
    {
        BasicControlKind.Label => "Label " + index,
        BasicControlKind.Button => "Button " + index,
        BasicControlKind.CheckBox => "Check box " + index,
        BasicControlKind.RadioButton => "Option " + index,
        BasicControlKind.StatusBar => "Ready",
        _ => string.Empty
    };
}

public sealed class BasicSourceFile
{
    public string Path { get; set; } = "MainForm.dbas";
    public string Kind { get; set; } = "code";
}

public sealed class BasicProject
{
    public int Schema { get; set; } = 1;
    public string Name { get; set; } = "MyDefenderApp";
    public string Id { get; set; } = "com.fusionos.myapp";
    public string Version { get; set; } = "1.0.0";
    public string Description { get; set; } = "A Fusion OS native application";
    public string StartupForm { get; set; } = "MainForm";
    public string OutputName { get; set; } = "MyDefenderApp";
    public string IconPath { get; set; } = string.Empty;
    public bool OptionExplicit { get; set; } = true;
    public bool OptionSafe { get; set; } = true;
    public List<BasicCapability> Capabilities { get; set; } = new();
    public List<BasicForm> Forms { get; set; } = new();
    public List<BasicSourceFile> Sources { get; set; } = new();

    [JsonIgnore]
    public string ProjectDirectory { get; internal set; } = string.Empty;
    [JsonIgnore]
    public string ProjectFilePath { get; internal set; } = string.Empty;

    public BasicForm GetStartupForm() => Forms.FirstOrDefault(f =>
        f.Name.Equals(StartupForm, StringComparison.OrdinalIgnoreCase)) ??
        Forms.FirstOrDefault() ?? throw new InvalidOperationException("The project does not contain a form.");
}

public static class BasicProjectSerializer
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) }
    };

    public static BasicProject Load(string projectFile)
    {
        if (string.IsNullOrWhiteSpace(projectFile)) throw new ArgumentException("Project path is required.", nameof(projectFile));
        var full = Path.GetFullPath(projectFile);
        var json = File.ReadAllText(full);
        var project = JsonSerializer.Deserialize<BasicProject>(json, Options) ??
            throw new InvalidDataException("The Fusion Basic project is empty or invalid.");
        project.ProjectFilePath = full;
        project.ProjectDirectory = Path.GetDirectoryName(full) ?? Environment.CurrentDirectory;
        Validate(project);
        return project;
    }

    public static void Save(BasicProject project, string projectFile)
    {
        ArgumentNullException.ThrowIfNull(project);
        var full = Path.GetFullPath(projectFile);
        Validate(project);
        Directory.CreateDirectory(Path.GetDirectoryName(full) ?? Environment.CurrentDirectory);
        var json = JsonSerializer.Serialize(project, Options) + Environment.NewLine;
        WriteAtomic(full, json);
        project.ProjectFilePath = full;
        project.ProjectDirectory = Path.GetDirectoryName(full) ?? Environment.CurrentDirectory;
    }

    public static string Serialize(BasicProject project)
    {
        Validate(project);
        return JsonSerializer.Serialize(project, Options) + Environment.NewLine;
    }

    public static void Validate(BasicProject project)
    {
        if (project.Schema != 1) throw new InvalidDataException($"Unsupported Fusion Basic project schema: {project.Schema}.");
        ValidateIdentifier(project.Name, nameof(project.Name));
        ValidatePackageId(project.Id);
        ValidateIdentifier(project.OutputName, nameof(project.OutputName));
        if (project.Forms.Count == 0) throw new InvalidDataException("A Fusion Basic project must contain at least one form.");
        var formNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var controlNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var form in project.Forms)
        {
            ValidateIdentifier(form.Name, "form name");
            if (!formNames.Add(form.Name)) throw new InvalidDataException($"Duplicate form name: {form.Name}.");
            if (form.Width is < 240 or > 2048 || form.Height is < 160 or > 2048)
                throw new InvalidDataException($"Form {form.Name} has an unsupported size.");
            foreach (var control in form.Controls)
            {
                ValidateIdentifier(control.Name, "control name");
                if (!controlNames.Add(control.Name)) throw new InvalidDataException($"Duplicate control name: {control.Name}.");
                if (control.Left < 0 || control.Top < 0 || control.Width <= 0 || control.Height <= 0 ||
                    control.Left + control.Width > form.Width || control.Top + control.Height > form.Height)
                    throw new InvalidDataException($"Control {control.Name} is outside form {form.Name}.");
            }
        }
        if (!formNames.Contains(project.StartupForm))
            throw new InvalidDataException($"Startup form '{project.StartupForm}' was not found.");
        var sourcePaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var source in project.Sources)
        {
            if (string.IsNullOrWhiteSpace(source.Path) || Path.IsPathRooted(source.Path) ||
                source.Path.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar).Any(p => p == ".."))
                throw new InvalidDataException($"Unsafe source path: {source.Path}.");
            if (!sourcePaths.Add(source.Path)) throw new InvalidDataException($"Duplicate source path: {source.Path}.");
        }
    }

    public static void ValidateIdentifier(string value, string description)
    {
        if (string.IsNullOrWhiteSpace(value) || !Regex.IsMatch(value, "^[A-Za-z_][A-Za-z0-9_]{0,62}$"))
            throw new InvalidDataException($"Invalid {description}: '{value}'. Use letters, numbers, and underscores, starting with a letter.");
    }

    private static void ValidatePackageId(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 127 ||
            !Regex.IsMatch(value, "^[a-z][a-z0-9]*(\\.[a-z][a-z0-9]*)+$"))
            throw new InvalidDataException($"Invalid package id: '{value}'. Example: com.example.myapp.");
    }

    private static void WriteAtomic(string path, string text)
    {
        var temp = path + ".tmp-" + Guid.NewGuid().ToString("N");
        File.WriteAllText(temp, text, new System.Text.UTF8Encoding(false));
        File.Move(temp, path, true);
    }
}

public static class BasicProjectTemplates
{
    public static BasicProject CreateBlank(string name, string directory)
    {
        BasicProjectSerializer.ValidateIdentifier(name, "project name");
        var form = new BasicForm { Name = "MainForm", Text = name, Width = 640, Height = 480 };
        var project = new BasicProject
        {
            Name = name,
            Id = "com.fusionos." + ToPackageSegment(name),
            Description = name + " built with Fusion Basic Studio",
            StartupForm = form.Name,
            OutputName = name,
            Forms = new List<BasicForm> { form },
            Sources = new List<BasicSourceFile> { new() { Path = "MainForm.dbas", Kind = "form-code" } },
            ProjectDirectory = Path.GetFullPath(directory)
        };
        return project;
    }

    public static BasicProject CreateHello(string name, string directory)
    {
        var project = CreateBlank(name, directory);
        var form = project.Forms[0];
        form.Text = "My First Fusion OS App";
        form.Controls.Add(new BasicControl
        {
            Name = "WelcomeLabel",
            Kind = BasicControlKind.Label,
            Text = "Hello! Click the button below.",
            Left = 40,
            Top = 48,
            Width = 280,
            Height = 24
        });
        form.Controls.Add(new BasicControl
        {
            Name = "HelloButton",
            Kind = BasicControlKind.Button,
            Text = "Say Hello",
            Left = 40,
            Top = 92,
            Width = 120,
            Height = 32,
            Events = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["Click"] = "HelloButton_Click"
            }
        });
        return project;
    }

    public static string HelloCode => """
Option Explicit On
Option Safe On

Sub MainForm_Load()
    Print "My app is ready."
End Sub

Sub HelloButton_Click()
    MessageBox "Hello from Fusion OS!"
End Sub
""" + Environment.NewLine;

    public static string BlankCode => """
Option Explicit On
Option Safe On

Sub MainForm_Load()
End Sub
""" + Environment.NewLine;

    private static string ToPackageSegment(string name)
    {
        var builder = new System.Text.StringBuilder(name.Length);
        foreach (var character in name.ToLowerInvariant())
            if (character is >= 'a' and <= 'z' or >= '0' and <= '9') builder.Append(character);
        if (builder.Length == 0 || builder[0] is < 'a' or > 'z') builder.Insert(0, "app");
        return builder.ToString();
    }
}
