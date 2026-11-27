using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Defender.Basic.Studio;

internal sealed class StudioMainForm : Form
{
    private readonly ToolStrip _toolbar = new();
    private readonly ToolStripButton _runButton = new("Run");
    private readonly ToolStripButton _continueButton = new("Continue") { Enabled = false };
    private readonly ToolStripButton _stepIntoButton = new("Step Into") { Enabled = false };
    private readonly ToolStripButton _stepOverButton = new("Step Over") { Enabled = false };
    private readonly ToolStripButton _stepOutButton = new("Step Out") { Enabled = false };
    private readonly TreeView _projectTree = new() { Dock = DockStyle.Fill, HideSelection = false };
    private readonly ListBox _toolbox = new() { Dock = DockStyle.Fill };
    private readonly PropertyGrid _propertyGrid = new() { Dock = DockStyle.Fill, HelpVisible = true, ToolbarVisible = true };
    private readonly DesignerSurface _designer = new() { Dock = DockStyle.Fill };
    private readonly RichTextBox _code = new()
    {
        Dock = DockStyle.Fill,
        AcceptsTab = true,
        DetectUrls = false,
        Font = new Font("Consolas", 10f),
        WordWrap = false,
        HideSelection = false
    };
    private readonly TreeView _blocks = new() { Dock = DockStyle.Fill, HideSelection = false };
    private readonly RichTextBox _output = new() { Dock = DockStyle.Fill, ReadOnly = true, BackColor = Color.White, Font = new Font("Consolas", 9f) };
    private readonly DataGridView _errors = new()
    {
        Dock = DockStyle.Fill,
        ReadOnly = true,
        AllowUserToAddRows = false,
        AllowUserToDeleteRows = false,
        RowHeadersVisible = false,
        SelectionMode = DataGridViewSelectionMode.FullRowSelect,
        AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill
    };
    private readonly DataGridView _locals = new()
    {
        Dock = DockStyle.Fill,
        ReadOnly = true,
        AllowUserToAddRows = false,
        AllowUserToDeleteRows = false,
        RowHeadersVisible = false,
        AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill
    };
    private readonly ComboBox _eventSelector = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 160 };
    private readonly ToolStripStatusLabel _status = new("Ready");
    private readonly TabControl _centerTabs = new() { Dock = DockStyle.Fill };
    private readonly TabControl _bottomTabs = new() { Dock = DockStyle.Fill };
    private readonly System.Windows.Forms.Timer _analysisTimer = new() { Interval = 450 };
    private readonly HashSet<int> _breakpointLines = new();
    private BasicProject? _project;
    private string? _projectFile;
    private BasicSourceFile? _activeSource;
    private bool _dirty;
    private bool _loading;
    private BasicDebugger? _debugger;
    private PreviewForm? _preview;
    private string? _repositoryRoot;
    private int _debugDepth;

    internal StudioMainForm(string? initialProject)
    {
        Text = "Fusion Basic Studio";
        Icon = SystemIcons.Application;
        WindowState = FormWindowState.Maximized;
        MinimumSize = new Size(1000, 700);
        Font = SystemFonts.MessageBoxFont;
        BuildShell();
        WireEvents();
        PopulateToolbox();
        Shown += (_, _) =>
        {
            if (!string.IsNullOrWhiteSpace(initialProject) && File.Exists(initialProject)) OpenProject(initialProject);
            else ShowWelcome();
        };
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!ConfirmDiscardOrSave()) e.Cancel = true;
        base.OnFormClosing(e);
    }

    private void BuildShell()
    {
        MainMenuStrip = BuildMenu();
        Controls.Add(MainMenuStrip);
        MainMenuStrip.Dock = DockStyle.Top;

        _toolbar.GripStyle = ToolStripGripStyle.Hidden;
        _toolbar.Items.AddRange(new ToolStripItem[]
        {
            Button("New", (_, _) => NewProject()),
            Button("Open", (_, _) => OpenProjectDialog()),
            Button("Save", (_, _) => SaveProject()),
            new ToolStripSeparator(),
            _runButton,
            Button("Build App", async (_, _) => await BuildProjectAsync()),
            Button("Check", (_, _) => AnalyzeProject(true)),
            new ToolStripSeparator(),
            Button("Breakpoint", (_, _) => ToggleBreakpoint()),
            _continueButton, _stepIntoButton, _stepOverButton, _stepOutButton,
            new ToolStripSeparator(),
            new ToolStripLabel("Event:"),
            new ToolStripControlHost(_eventSelector)
        });
        Controls.Add(_toolbar);
        _toolbar.Dock = DockStyle.Top;

        var outer = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, SplitterDistance = 520, Panel2MinSize = 120 };
        var work = new SplitContainer { Dock = DockStyle.Fill, SplitterDistance = 210, Panel1MinSize = 160 };
        var right = new SplitContainer { Dock = DockStyle.Fill, SplitterDistance = 760, Panel2MinSize = 220 };
        work.Panel2.Controls.Add(right);
        var leftTabs = new TabControl { Dock = DockStyle.Fill };
        leftTabs.TabPages.Add(Page("Project", _projectTree));
        leftTabs.TabPages.Add(Page("Toolbox", _toolbox));
        work.Panel1.Controls.Add(leftTabs);

        _centerTabs.TabPages.Add(Page("Form Designer", _designer));
        _centerTabs.TabPages.Add(Page("Code", BuildCodePage()));
        _centerTabs.TabPages.Add(Page("Blocks", BuildBlocksPage()));
        right.Panel1.Controls.Add(_centerTabs);
        right.Panel2.Controls.Add(_propertyGrid);
        outer.Panel1.Controls.Add(work);

        _errors.Columns.Add("severity", "Severity");
        _errors.Columns.Add("code", "Code");
        _errors.Columns.Add("message", "Message");
        _errors.Columns.Add("file", "File");
        _errors.Columns.Add("line", "Line");
        _errors.Columns[0].FillWeight = 35;
        _errors.Columns[1].FillWeight = 35;
        _errors.Columns[2].FillWeight = 250;
        _errors.Columns[3].FillWeight = 100;
        _errors.Columns[4].FillWeight = 30;
        _locals.Columns.Add("name", "Variable");
        _locals.Columns.Add("value", "Value");
        _locals.Columns.Add("type", "Type");
        _bottomTabs.TabPages.Add(Page("Output", _output));
        _bottomTabs.TabPages.Add(Page("Errors", _errors));
        _bottomTabs.TabPages.Add(Page("Locals", _locals));
        outer.Panel2.Controls.Add(_bottomTabs);
        Controls.Add(outer);

        var statusStrip = new StatusStrip();
        statusStrip.Items.Add(_status);
        statusStrip.Items.Add(new ToolStripStatusLabel { Spring = true });
        statusStrip.Items.Add(new ToolStripStatusLabel("Target: Fusion OS ELF64 / DEXE"));
        Controls.Add(statusStrip);
        statusStrip.Dock = DockStyle.Bottom;
    }

    private MenuStrip BuildMenu()
    {
        var menu = new MenuStrip();
        menu.Items.Add(Menu("File",
            Item("New Project...", (_, _) => NewProject(), Keys.Control | Keys.N),
            Item("Open Project...", (_, _) => OpenProjectDialog(), Keys.Control | Keys.O),
            new ToolStripSeparator(),
            Item("Save", (_, _) => SaveProject(), Keys.Control | Keys.S),
            Item("Save All", (_, _) => SaveProject(), Keys.Control | Keys.Shift | Keys.S),
            new ToolStripSeparator(),
            Item("Exit", (_, _) => Close())));
        menu.Items.Add(Menu("Edit",
            Item("Undo", (_, _) => { if (_code.CanUndo) _code.Undo(); }, Keys.Control | Keys.Z),
            Item("Redo", (_, _) => { if (_code.CanRedo) _code.Redo(); }, Keys.Control | Keys.Y),
            new ToolStripSeparator(),
            Item("Cut", (_, _) => _code.Cut(), Keys.Control | Keys.X),
            Item("Copy", (_, _) => _code.Copy(), Keys.Control | Keys.C),
            Item("Paste", (_, _) => _code.Paste(), Keys.Control | Keys.V),
            new ToolStripSeparator(),
            Item("Delete selected control", (_, _) => _designer.DeleteSelected(), Keys.Delete)));
        menu.Items.Add(Menu("View",
            Item("Form Designer", (_, _) => _centerTabs.SelectedIndex = 0, Keys.Shift | Keys.F7),
            Item("Code", (_, _) => _centerTabs.SelectedIndex = 1, Keys.F7),
            Item("Blocks", (_, _) => _centerTabs.SelectedIndex = 2, Keys.Control | Keys.F7)));
        menu.Items.Add(Menu("Run",
            Item("Start", (_, _) => RunProject(), Keys.F5),
            Item("Check Project", (_, _) => AnalyzeProject(true), Keys.Control | Keys.F5),
            Item("Toggle Breakpoint", (_, _) => ToggleBreakpoint(), Keys.F9),
            Item("Build Native App", async (_, _) => await BuildProjectAsync(), Keys.Control | Keys.B)));
        menu.Items.Add(Menu("Project",
            Item("Add Form", (_, _) => AddForm()),
            Item("Project Properties", (_, _) => SelectProjectProperties()),
            Item("Capabilities", (_, _) => EditCapabilities())));
        menu.Items.Add(Menu("Help",
            Item("Beginner Guide", (_, _) => ShowBeginnerGuide()),
            Item("About", (_, _) => MessageBox.Show(this,
                "Fusion Basic Studio 1.0\n\nVisual BASIC-inspired development for native Fusion OS applications.",
                "About Fusion Basic Studio", MessageBoxButtons.OK, MessageBoxIcon.Information))));
        return menu;
    }

    private Control BuildCodePage()
    {
        var panel = new Panel { Dock = DockStyle.Fill };
        var lineLabel = new Label { Dock = DockStyle.Bottom, Height = 22, TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(6, 0, 0, 0), Text = "Line 1, Column 1" };
        panel.Controls.Add(_code);
        panel.Controls.Add(lineLabel);
        _code.SelectionChanged += (_, _) =>
        {
            var line = _code.GetLineFromCharIndex(_code.SelectionStart) + 1;
            var first = _code.GetFirstCharIndexFromLine(line - 1);
            lineLabel.Text = $"Line {line}, Column {_code.SelectionStart - Math.Max(0, first) + 1}" +
                (_breakpointLines.Contains(line) ? "    ● Breakpoint" : string.Empty);
        };
        return panel;
    }

    private Control BuildBlocksPage()
    {
        var panel = new Panel { Dock = DockStyle.Fill };
        var help = new Label
        {
            Dock = DockStyle.Top,
            Height = 44,
            Padding = new Padding(8),
            Text = "Beginner view: the blocks below and BASIC code are two views of the same program. Double-click a block to insert a friendly example."
        };
        panel.Controls.Add(_blocks);
        panel.Controls.Add(help);
        return panel;
    }

    private void WireEvents()
    {
        _runButton.Click += (_, _) => RunProject();
        _continueButton.Click += (_, _) => Resume(DebugStepMode.Continue);
        _stepIntoButton.Click += (_, _) => Resume(DebugStepMode.StepInto);
        _stepOverButton.Click += (_, _) => Resume(DebugStepMode.StepOver);
        _stepOutButton.Click += (_, _) => Resume(DebugStepMode.StepOut);
        _toolbox.DoubleClick += (_, _) => AddToolboxControl();
        _projectTree.NodeMouseDoubleClick += (_, e) => OpenProjectNode(e.Node);
        _designer.SelectionChanged += (_, _) => UpdateSelection();
        _designer.ModelChanged += (_, _) => MarkDirty();
        _designer.ControlDoubleClicked += (_, control) => OpenDefaultEvent(control);
        _propertyGrid.PropertyValueChanged += (_, _) =>
        {
            _designer.RefreshFromModel();
            MarkDirty();
            RefreshProjectTree();
        };
        _eventSelector.SelectedIndexChanged += (_, _) => OpenSelectedEvent();
        _code.TextChanged += (_, _) =>
        {
            if (_loading) return;
            MarkDirty();
            _analysisTimer.Stop();
            _analysisTimer.Start();
        };
        _analysisTimer.Tick += (_, _) => { _analysisTimer.Stop(); AnalyzeProject(false); };
        _errors.CellDoubleClick += (_, e) => NavigateToDiagnostic(e.RowIndex);
        _blocks.NodeMouseDoubleClick += (_, e) => InsertBlockExample(e.Node);
        FormClosing += (_, _) => _preview?.Close();
    }

    private void PopulateToolbox()
    {
        _toolbox.Items.Clear();
        foreach (var kind in Enum.GetValues<BasicControlKind>().Where(k => k != BasicControlKind.Form)) _toolbox.Items.Add(kind);
    }

    private void ShowWelcome()
    {
        _output.Text = "Welcome to Fusion Basic Studio.\r\n\r\n" +
            "1. Create a project.\r\n2. Drag or double-click controls in the Toolbox.\r\n" +
            "3. Double-click a button to write its Click event.\r\n4. Press F5 to run.\r\n5. Choose Build App to create a native .DEXE and .DAPP.\r\n";
    }

    private void NewProject()
    {
        if (!ConfirmDiscardOrSave()) return;
        using var dialog = new NewProjectDialog();
        if (dialog.ShowDialog(this) != DialogResult.OK) return;
        var directory = dialog.ProjectDirectory;
        if (Directory.Exists(directory) && Directory.EnumerateFileSystemEntries(directory).Any())
        {
            MessageBox.Show(this, "The project folder is not empty.", "Cannot create project", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        Directory.CreateDirectory(directory);
        var project = dialog.UseHelloTemplate
            ? BasicProjectTemplates.CreateHello(dialog.ProjectName, directory)
            : BasicProjectTemplates.CreateBlank(dialog.ProjectName, directory);
        var projectFile = Path.Combine(directory, dialog.ProjectName + ".dbproj");
        BasicProjectSerializer.Save(project, projectFile);
        File.WriteAllText(Path.Combine(directory, "MainForm.dbas"),
            dialog.UseHelloTemplate ? BasicProjectTemplates.HelloCode : BasicProjectTemplates.BlankCode,
            new UTF8Encoding(false));
        OpenProject(projectFile);
    }

    private void OpenProjectDialog()
    {
        if (!ConfirmDiscardOrSave()) return;
        using var dialog = new OpenFileDialog { Filter = "Fusion Basic project (*.dbproj)|*.dbproj|All files (*.*)|*.*", CheckFileExists = true };
        if (dialog.ShowDialog(this) == DialogResult.OK) OpenProject(dialog.FileName);
    }

    private void OpenProject(string projectFile)
    {
        try
        {
            _loading = true;
            _project = BasicProjectSerializer.Load(projectFile);
            _projectFile = Path.GetFullPath(projectFile);
            _repositoryRoot = FindRepositoryRoot(Path.GetDirectoryName(_projectFile)!);
            _activeSource = _project.Sources.FirstOrDefault();
            LoadActiveSource();
            _designer.LoadForm(_project.GetStartupForm());
            RefreshProjectTree();
            UpdateBlocks();
            _dirty = false;
            Text = $"{_project.Name} — Fusion Basic Studio";
            _status.Text = "Project loaded";
            AnalyzeProject(false);
        }
        catch (Exception exception)
        {
            MessageBox.Show(this, exception.Message, "Could not open project", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally { _loading = false; }
    }

    private void SaveProject()
    {
        if (_project is null || _projectFile is null) return;
        try
        {
            SaveActiveSource();
            BasicProjectSerializer.Save(_project, _projectFile);
            _dirty = false;
            _status.Text = "Saved " + DateTime.Now.ToLongTimeString();
            Text = $"{_project.Name} — Fusion Basic Studio";
        }
        catch (Exception exception)
        {
            MessageBox.Show(this, exception.Message, "Could not save project", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private bool ConfirmDiscardOrSave()
    {
        if (!_dirty) return true;
        var choice = MessageBox.Show(this, "Save changes to the current project?", "Fusion Basic Studio",
            MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
        if (choice == DialogResult.Cancel) return false;
        if (choice == DialogResult.Yes) SaveProject();
        return !_dirty || choice == DialogResult.No;
    }

    private void LoadActiveSource()
    {
        _loading = true;
        try
        {
            _code.Text = _activeSource is null || _project is null ? string.Empty :
                File.ReadAllText(Path.Combine(_project.ProjectDirectory, _activeSource.Path));
            _code.SelectionStart = 0;
            _code.ClearUndo();
        }
        finally { _loading = false; }
    }

    private void SaveActiveSource()
    {
        if (_project is null || _activeSource is null) return;
        var path = Path.Combine(_project.ProjectDirectory, _activeSource.Path);
        Directory.CreateDirectory(Path.GetDirectoryName(path) ?? _project.ProjectDirectory);
        WriteAtomic(path, _code.Text.Replace("\r\n", "\n").Replace("\n", Environment.NewLine));
    }

    private CompilationResult? AnalyzeProject(bool announce)
    {
        if (_project is null || _projectFile is null) return null;
        try
        {
            SaveActiveSource();
            var compiler = new BasicProjectCompiler(_project, _projectFile);
            var result = compiler.Analyze(out _);
            DisplayDiagnostics(result.Diagnostics);
            if (announce)
            {
                _output.AppendText(result.Success ? "Check succeeded: no errors.\r\n" : $"Check failed: {result.Diagnostics.Count(d => d.Severity == DiagnosticSeverity.Error)} error(s).\r\n");
                _bottomTabs.SelectedIndex = result.Success ? 0 : 1;
            }
            _status.Text = result.Success ? "No errors" : "Fix the errors before running";
            UpdateBlocks();
            return result;
        }
        catch (Exception exception)
        {
            if (announce) MessageBox.Show(this, exception.Message, "Check failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return null;
        }
    }

    private void DisplayDiagnostics(IEnumerable<BasicDiagnostic> diagnostics)
    {
        _errors.Rows.Clear();
        foreach (var diagnostic in diagnostics.OrderBy(d => d.FileName).ThenBy(d => d.Position.Line))
        {
            var row = _errors.Rows.Add(diagnostic.Severity, diagnostic.Code, diagnostic.Message,
                Path.GetFileName(diagnostic.FileName), diagnostic.Position.Line + 1);
            _errors.Rows[row].Tag = diagnostic;
        }
    }

    private void NavigateToDiagnostic(int rowIndex)
    {
        if (rowIndex < 0 || rowIndex >= _errors.Rows.Count || _errors.Rows[rowIndex].Tag is not BasicDiagnostic diagnostic) return;
        SelectSourceByPath(diagnostic.FileName);
        _centerTabs.SelectedIndex = 1;
        var line = Math.Clamp(diagnostic.Position.Line, 0, Math.Max(0, _code.Lines.Length - 1));
        var start = _code.GetFirstCharIndexFromLine(line);
        if (start >= 0) { _code.SelectionStart = start; _code.SelectionLength = 0; _code.ScrollToCaret(); _code.Focus(); }
    }

    private void RunProject()
    {
        if (_project is null || _projectFile is null) return;
        var result = AnalyzeProject(false);
        if (result is null || !result.Success)
        {
            _bottomTabs.SelectedIndex = 1;
            System.Media.SystemSounds.Exclamation.Play();
            return;
        }
        _preview?.Close();
        _debugger = new BasicDebugger();
        if (_activeSource is not null)
        {
            var sourcePath = Path.Combine(_project.ProjectDirectory, _activeSource.Path);
            foreach (var line in _breakpointLines) _debugger.AddBreakpoint(sourcePath, line);
        }
        _debugger.Paused += DebuggerPaused;
        _preview = new PreviewForm(_project, result, _debugger);
        _preview.ProgramOutput += text => BeginInvoke(new Action(() =>
        {
            _output.AppendText(text + Environment.NewLine);
            _bottomTabs.SelectedIndex = 0;
        }));
        _preview.FormClosed += (_, _) =>
        {
            _preview = null;
            SetDebugButtons(false);
            _status.Text = "Program stopped";
        };
        _preview.Show(this);
        _status.Text = "Program running";
    }

    private void DebuggerPaused(object? sender, DebugPauseEventArgs e)
    {
        BeginInvoke(new Action(() =>
        {
            SelectSourceByPath(e.Frame.FileName);
            _centerTabs.SelectedIndex = 1;
            var line = e.Frame.Position.Line;
            var start = _code.GetFirstCharIndexFromLine(Math.Clamp(line, 0, Math.Max(0, _code.Lines.Length - 1)));
            if (start >= 0) { _code.SelectionStart = start; _code.SelectionLength = Math.Max(1, e.Statement.Span.Length); _code.ScrollToCaret(); }
            _locals.Rows.Clear();
            foreach (var pair in e.Frame.Locals.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase))
                _locals.Rows.Add(pair.Key, pair.Value.AsString(), pair.Value.Type);
            _bottomTabs.SelectedIndex = 2;
            _debugDepth = e.Frame.Depth;
            SetDebugButtons(true);
            _status.Text = $"Paused in {e.Frame.MethodName}";
        }));
    }

    private void Resume(DebugStepMode mode)
    {
        if (_debugger is null || !_debugger.IsPaused) return;
        SetDebugButtons(false);
        var depth = _debugDepth;
        switch (mode)
        {
            case DebugStepMode.StepInto: _debugger.StepInto(depth); break;
            case DebugStepMode.StepOver: _debugger.StepOver(depth); break;
            case DebugStepMode.StepOut: _debugger.StepOut(depth); break;
            default: _debugger.Continue(); break;
        }
        _status.Text = "Program running";
    }

    private void SetDebugButtons(bool enabled)
    {
        _continueButton.Enabled = enabled;
        _stepIntoButton.Enabled = enabled;
        _stepOverButton.Enabled = enabled;
        _stepOutButton.Enabled = enabled;
    }

    private async Task BuildProjectAsync()
    {
        if (_project is null || _projectFile is null) return;
        SaveProject();
        _output.Clear();
        _bottomTabs.SelectedIndex = 0;
        _status.Text = "Building native Fusion OS application...";
        Enabled = false;
        try
        {
            var projectFile = _projectFile;
            var repositoryRoot = _repositoryRoot;
            var build = await Task.Run(() => new BasicProjectCompiler(projectFile).Build(new BasicBuildOptions
            {
                Configuration = "Release",
                RepositoryRoot = repositoryRoot,
                CreateApplicationBundle = true,
                EmitGeneratedSource = true
            }));
            foreach (var line in build.ToolOutput) _output.AppendText(line + Environment.NewLine);
            DisplayDiagnostics(build.Diagnostics);
            if (!build.Success)
            {
                _output.AppendText("Build failed. Open the Errors tab for details." + Environment.NewLine);
                _bottomTabs.SelectedIndex = 1;
                _status.Text = "Build failed";
                return;
            }
            _output.AppendText(Environment.NewLine + "Native application created:" + Environment.NewLine + build.ExecutablePath + Environment.NewLine);
            if (!string.IsNullOrEmpty(build.BundlePath)) _output.AppendText(build.BundlePath + Environment.NewLine);
            _status.Text = "Build succeeded";
            MessageBox.Show(this, "Your native Fusion OS application was built successfully.\n\n" + build.BundlePath,
                "Build App", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception exception)
        {
            _output.AppendText(exception + Environment.NewLine);
            _status.Text = "Build failed";
            MessageBox.Show(this, exception.Message, "Build failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally { Enabled = true; }
    }

    private void ToggleBreakpoint()
    {
        var line = _code.GetLineFromCharIndex(_code.SelectionStart) + 1;
        if (!_breakpointLines.Add(line)) _breakpointLines.Remove(line);
        _code.Invalidate();
        _status.Text = _breakpointLines.Contains(line) ? $"Breakpoint added at line {line}" : $"Breakpoint removed from line {line}";
    }

    private void AddToolboxControl()
    {
        if (_toolbox.SelectedItem is not BasicControlKind kind || _project is null) return;
        var point = _designer.PointToClient(Cursor.Position);
        var control = _designer.AddControl(kind, point.X < 0 || point.Y < 0 ? new Point(80, 80) : point);
        RefreshProjectTree();
        _propertyGrid.SelectedObject = control;
    }

    private void UpdateSelection()
    {
        if (_designer.SelectedControl is not null)
        {
            _propertyGrid.SelectedObject = _designer.SelectedControl;
            PopulateEvents(_designer.SelectedControl);
        }
        else
        {
            _propertyGrid.SelectedObject = _designer.FormModel;
            _eventSelector.Items.Clear();
        }
    }

    private void PopulateEvents(BasicControl control)
    {
        _eventSelector.BeginUpdate();
        _eventSelector.Items.Clear();
        foreach (var name in EventsFor(control.Kind)) _eventSelector.Items.Add(name);
        _eventSelector.EndUpdate();
        if (_eventSelector.Items.Count > 0) _eventSelector.SelectedIndex = 0;
    }

    private void OpenDefaultEvent(BasicControl control)
    {
        var eventName = control.Kind == BasicControlKind.TextBox ? "Change" : "Click";
        OpenEvent(control, eventName);
    }

    private void OpenSelectedEvent()
    {
        if (_designer.SelectedControl is not { } control || _eventSelector.SelectedItem is not string eventName) return;
        if (_eventSelector.Focused) OpenEvent(control, eventName);
    }

    private void OpenEvent(BasicControl control, string eventName)
    {
        var handler = control.Events.TryGetValue(eventName, out var existing) ? existing : control.Name + "_" + eventName;
        control.Events[eventName] = handler;
        var marker = "Sub " + handler + "(";
        var location = _code.Text.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        if (location < 0)
        {
            var code = Environment.NewLine + "Sub " + handler + "()" + Environment.NewLine +
                "    ' Write what happens here." + Environment.NewLine + "End Sub" + Environment.NewLine;
            _code.AppendText(code);
            location = _code.Text.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        }
        _centerTabs.SelectedIndex = 1;
        _code.SelectionStart = Math.Max(0, location);
        _code.ScrollToCaret();
        _code.Focus();
        MarkDirty();
    }

    private void RefreshProjectTree()
    {
        _projectTree.BeginUpdate();
        _projectTree.Nodes.Clear();
        if (_project is not null)
        {
            var root = _projectTree.Nodes.Add(_project.Name);
            root.Tag = _project;
            var forms = root.Nodes.Add("Forms");
            foreach (var form in _project.Forms)
            {
                var node = forms.Nodes.Add(form.Name + ".dbui");
                node.Tag = form;
                foreach (var control in form.Controls) node.Nodes.Add(control.DisplayName).Tag = control;
            }
            var sources = root.Nodes.Add("Code");
            foreach (var source in _project.Sources) sources.Nodes.Add(source.Path).Tag = source;
            var references = root.Nodes.Add("Capabilities");
            foreach (var capability in _project.Capabilities) references.Nodes.Add(capability.ToString());
            root.Expand(); forms.Expand(); sources.Expand();
        }
        _projectTree.EndUpdate();
    }

    private void OpenProjectNode(TreeNode node)
    {
        switch (node.Tag)
        {
            case BasicForm form:
                _designer.LoadForm(form);
                _centerTabs.SelectedIndex = 0;
                break;
            case BasicSourceFile source:
                SaveActiveSource();
                _activeSource = source;
                LoadActiveSource();
                _centerTabs.SelectedIndex = 1;
                break;
            case BasicControl control:
                _centerTabs.SelectedIndex = 0;
                _propertyGrid.SelectedObject = control;
                break;
        }
    }

    private void SelectSourceByPath(string fileName)
    {
        if (_project is null) return;
        var full = Path.GetFullPath(fileName);
        var source = _project.Sources.FirstOrDefault(s =>
            Path.GetFullPath(Path.Combine(_project.ProjectDirectory, s.Path)).Equals(full, StringComparison.OrdinalIgnoreCase));
        if (source is null || ReferenceEquals(source, _activeSource)) return;
        SaveActiveSource();
        _activeSource = source;
        LoadActiveSource();
    }

    private void UpdateBlocks()
    {
        _blocks.BeginUpdate();
        _blocks.Nodes.Clear();
        var examples = _blocks.Nodes.Add("Drag-friendly building blocks");
        examples.Nodes.Add("WHEN button IS CLICKED").Tag = "event";
        examples.Nodes.Add("SHOW MESSAGE \"Hello!\"").Tag = "message";
        examples.Nodes.Add("SET label TEXT TO \"Ready\"").Tag = "settext";
        examples.Nodes.Add("IF something THEN").Tag = "if";
        examples.Nodes.Add("REPEAT 10 TIMES").Tag = "loop";
        examples.Nodes.Add("CREATE A VARIABLE").Tag = "variable";
        if (!string.IsNullOrWhiteSpace(_code.Text))
        {
            var parsed = BasicParser.Parse(_code.Text, _activeSource?.Path ?? "Code");
            var program = _blocks.Nodes.Add("Your program");
            if (parsed.Success)
            {
                var document = BasicBlockDocument.FromProgram(parsed.Program);
                foreach (var block in document.Blocks) program.Nodes.Add(BlockNode(block));
            }
            else program.Nodes.Add("Fix code errors to rebuild this view.");
            program.Expand();
        }
        examples.Expand();
        _blocks.EndUpdate();
    }

    private static TreeNode BlockNode(BasicBlock block)
    {
        var node = new TreeNode(block.Label) { Tag = block };
        foreach (var child in block.Children) node.Nodes.Add(BlockNode(child));
        return node;
    }

    private void InsertBlockExample(TreeNode node)
    {
        if (node.Tag is not string kind) return;
        var snippet = kind switch
        {
            "event" => "Sub Button1_Click()\r\n    MessageBox \"Hello!\"\r\nEnd Sub\r\n",
            "message" => "MessageBox \"Hello!\"",
            "settext" => "Label1.Text = \"Ready\"",
            "if" => "If Name <> \"\" Then\r\n    MessageBox \"Hello, \" & Name\r\nEnd If",
            "loop" => "For Count = 1 To 10\r\n    Print Count\r\nNext Count",
            "variable" => "Dim Name As String = \"Friend\"",
            _ => string.Empty
        };
        _centerTabs.SelectedIndex = 1;
        _code.SelectedText = snippet + Environment.NewLine;
        _code.Focus();
    }

    private void AddForm()
    {
        if (_project is null) return;
        var index = 1;
        while (_project.Forms.Any(f => f.Name.Equals("Form" + index, StringComparison.OrdinalIgnoreCase))) index++;
        var form = new BasicForm { Name = "Form" + index, Text = "Form " + index };
        _project.Forms.Add(form);
        var source = new BasicSourceFile { Path = form.Name + ".dbas", Kind = "form-code" };
        _project.Sources.Add(source);
        WriteAtomic(Path.Combine(_project.ProjectDirectory, source.Path), $"Option Explicit On{Environment.NewLine}Option Safe On{Environment.NewLine}{Environment.NewLine}Sub {form.Name}_Load(){Environment.NewLine}End Sub{Environment.NewLine}");
        _designer.LoadForm(form);
        RefreshProjectTree();
        MarkDirty();
    }

    private void SelectProjectProperties()
    {
        if (_project is null) return;
        _propertyGrid.SelectedObject = _project;
    }

    private void EditCapabilities()
    {
        if (_project is null) return;
        using var dialog = new Form { Text = "Application Capabilities", StartPosition = FormStartPosition.CenterParent, ClientSize = new Size(420, 430), MinimizeBox = false, MaximizeBox = false };
        var list = new CheckedListBox { Dock = DockStyle.Fill, CheckOnClick = true };
        foreach (var capability in Enum.GetValues<BasicCapability>()) list.Items.Add(capability, _project.Capabilities.Contains(capability));
        var ok = new Button { Text = "OK", Dock = DockStyle.Bottom, DialogResult = DialogResult.OK, Height = 34 };
        dialog.Controls.Add(list); dialog.Controls.Add(ok); dialog.AcceptButton = ok;
        if (dialog.ShowDialog(this) != DialogResult.OK) return;
        _project.Capabilities = list.CheckedItems.Cast<BasicCapability>().ToList();
        RefreshProjectTree();
        MarkDirty();
    }

    private void ShowBeginnerGuide()
    {
        MessageBox.Show(this,
            "Build an app in five steps:\n\n1. Choose a control in the Toolbox.\n2. Double-click it to place it on the form.\n3. Change Text in the Properties window.\n4. Double-click a button and write: MessageBox \"Hello!\"\n5. Press F5.\n\nBuild App creates a native Fusion OS .DEXE and .DAPP.",
            "Fusion Basic Beginner Guide", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private void MarkDirty()
    {
        if (_loading) return;
        _dirty = true;
        if (!Text.EndsWith(" *", StringComparison.Ordinal)) Text += " *";
    }

    private static IEnumerable<string> EventsFor(BasicControlKind kind)
    {
        yield return "Click";
        yield return "DoubleClick";
        if (kind is BasicControlKind.TextBox or BasicControlKind.CheckBox or BasicControlKind.RadioButton or BasicControlKind.ComboBox or BasicControlKind.Slider) yield return "Change";
        yield return "KeyDown";
    }

    private static string? FindRepositoryRoot(string start)
    {
        var directory = new DirectoryInfo(start);
        while (directory is not null)
        {
            if (Directory.Exists(Path.Combine(directory.FullName, "ports", "native-runtime")) && Directory.Exists(Path.Combine(directory.FullName, "src", "Defender.Kernel"))) return directory.FullName;
            directory = directory.Parent;
        }
        return (Environment.GetEnvironmentVariable("FUSIONOS_SOURCE_ROOT") ?? Environment.GetEnvironmentVariable("DEFENDEROS_SOURCE_ROOT"));
    }

    private static void WriteAtomic(string path, string text)
    {
        var temp = path + ".tmp-" + Guid.NewGuid().ToString("N");
        File.WriteAllText(temp, text, new UTF8Encoding(false));
        File.Move(temp, path, true);
    }

    private static ToolStripButton Button(string text, EventHandler handler)
    {
        var button = new ToolStripButton(text) { DisplayStyle = ToolStripItemDisplayStyle.Text };
        button.Click += handler;
        return button;
    }

    private static ToolStripMenuItem Menu(string text, params ToolStripItem[] items)
    {
        var menu = new ToolStripMenuItem(text);
        menu.DropDownItems.AddRange(items);
        return menu;
    }

    private static ToolStripMenuItem Item(string text, EventHandler handler, Keys shortcut = Keys.None)
    {
        var item = new ToolStripMenuItem(text) { ShortcutKeys = shortcut };
        item.Click += handler;
        return item;
    }

    private static TabPage Page(string title, Control content)
    {
        var page = new TabPage(title);
        page.Controls.Add(content);
        return page;
    }
}
