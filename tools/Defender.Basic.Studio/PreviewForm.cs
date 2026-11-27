using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Defender.Basic.Studio;

internal sealed class PreviewForm : Form
{
    private readonly BasicProject _project;
    private readonly CompilationResult _compilation;
    private readonly BasicDebugger? _debugger;
    private readonly Dictionary<string, Control> _controls = new(StringComparer.OrdinalIgnoreCase);
    private readonly PreviewRuntimeHost _host;
    private readonly SemaphoreSlim _executionGate = new(1, 1);
    private BasicInterpreter? _interpreter;

    internal PreviewForm(BasicProject project, CompilationResult compilation, BasicDebugger? debugger = null)
    {
        _project = project;
        _compilation = compilation;
        _debugger = debugger;
        _host = new PreviewRuntimeHost(this, _controls);
        var form = project.GetStartupForm();
        Text = form.Text + " — Preview";
        ClientSize = new Size(form.Width, form.Height);
        StartPosition = FormStartPosition.CenterParent;
        FormBorderStyle = form.Resizable ? FormBorderStyle.Sizable : FormBorderStyle.FixedSingle;
        MaximizeBox = form.Resizable;
        Font = SystemFonts.MessageBoxFont;
        BuildControls(form);
        Shown += (_, _) => StartProgram(form);
    }

    internal event Action<string>? ProgramOutput;

    private void BuildControls(BasicForm form)
    {
        foreach (var model in form.Controls.OrderBy(c => c.TabIndex).ThenBy(c => c.Name, StringComparer.OrdinalIgnoreCase))
        {
            var visual = CreateVisual(model);
            visual.Name = model.Name;
            visual.Text = model.Text;
            visual.SetBounds(model.Left, model.Top, model.Width, model.Height);
            visual.Visible = model.Visible;
            visual.Enabled = model.Enabled;
            visual.TabIndex = model.TabIndex;
            visual.Tag = model;
            Controls.Add(visual);
            _controls[model.Name] = visual;
            WireEvents(model, visual);
        }
    }

    private void StartProgram(BasicForm form)
    {
        _host.LoadProject(_project);
        _interpreter = new BasicInterpreter(_compilation, _host, _debugger);
        var handler = form.Name + "_Load";
        if (_interpreter.HasMethod(handler)) RunHandler(handler);
    }

    private void WireEvents(BasicControl model, Control visual)
    {
        if (model.Events.TryGetValue("Click", out var click)) visual.Click += (_, _) => RunHandler(click);
        if (model.Events.TryGetValue("DoubleClick", out var doubleClick)) visual.DoubleClick += (_, _) => RunHandler(doubleClick);
        if (model.Events.TryGetValue("Change", out var change))
        {
            if (visual is TextBox textBox) textBox.TextChanged += (_, _) => RunHandler(change);
            else if (visual is CheckBox checkBox) checkBox.CheckedChanged += (_, _) => RunHandler(change);
            else if (visual is ComboBox comboBox) comboBox.SelectedIndexChanged += (_, _) => RunHandler(change);
            else if (visual is TrackBar trackBar) trackBar.ValueChanged += (_, _) => RunHandler(change);
        }
        if (model.Events.TryGetValue("KeyDown", out var keyDown)) visual.KeyDown += (_, _) => RunHandler(keyDown);
    }

    private void RunHandler(string name)
    {
        if (_interpreter is null || string.IsNullOrWhiteSpace(name) || !_interpreter.HasMethod(name)) return;
        _ = Task.Run(async () =>
        {
            await _executionGate.WaitAsync().ConfigureAwait(false);
            try { _interpreter.Run(name); }
            catch (BasicRuntimeException exception)
            {
                if (!IsDisposed && IsHandleCreated)
                    BeginInvoke(new Action(() => MessageBox.Show(this, exception.FriendlyMessage + Environment.NewLine + Environment.NewLine + exception.Message,
                        "Program stopped", MessageBoxButtons.OK, MessageBoxIcon.Error)));
            }
            catch (Exception exception)
            {
                if (!IsDisposed && IsHandleCreated)
                    BeginInvoke(new Action(() => MessageBox.Show(this, exception.Message, "Program stopped", MessageBoxButtons.OK, MessageBoxIcon.Error)));
            }
            finally { _executionGate.Release(); }
        });
    }

    private static Control CreateVisual(BasicControl model)
    {
        Control result = model.Kind switch
        {
            BasicControlKind.Label => new Label { AutoSize = false, TextAlign = ContentAlignment.MiddleLeft },
            BasicControlKind.TextBox => new TextBox(),
            BasicControlKind.Button => new Button(),
            BasicControlKind.CheckBox => new CheckBox { Checked = model.Checked },
            BasicControlKind.RadioButton => new RadioButton { Checked = model.Checked },
            BasicControlKind.ListBox => new ListBox(),
            BasicControlKind.ComboBox => new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList },
            BasicControlKind.PictureBox => new PictureBox { BorderStyle = BorderStyle.Fixed3D, BackColor = Color.White },
            BasicControlKind.ProgressBar => new ProgressBar { Minimum = model.Minimum, Maximum = Math.Max(model.Minimum + 1, model.Maximum), Value = Math.Clamp(model.Value, model.Minimum, Math.Max(model.Minimum + 1, model.Maximum)) },
            BasicControlKind.Slider => new TrackBar { Minimum = model.Minimum, Maximum = Math.Max(model.Minimum + 1, model.Maximum), Value = Math.Clamp(model.Value, model.Minimum, Math.Max(model.Minimum + 1, model.Maximum)), TickStyle = TickStyle.None },
            BasicControlKind.TabControl => new TabControl { TabPages = { new TabPage("Page 1"), new TabPage("Page 2") } },
            BasicControlKind.Menu => new MenuStrip { Items = { "File", "Edit", "Help" } },
            BasicControlKind.Toolbar => new ToolStrip { Items = { new ToolStripButton("New"), new ToolStripButton("Open"), new ToolStripButton("Save") } },
            BasicControlKind.StatusBar => new StatusStrip { Items = { new ToolStripStatusLabel(model.Text) } },
            BasicControlKind.Timer => new Panel { Visible = false },
            _ => new Panel { BorderStyle = BorderStyle.FixedSingle }
        };
        result.Font = SystemFonts.MessageBoxFont;
        return result;
    }

    private sealed class PreviewRuntimeHost : BasicMemoryRuntimeHost
    {
        private readonly PreviewForm _form;
        private readonly Dictionary<string, Control> _controls;

        internal PreviewRuntimeHost(PreviewForm form, Dictionary<string, Control> controls)
        {
            _form = form;
            _controls = controls;
        }

        public override void Print(string text)
        {
            base.Print(text);
            _form.BeginInvoke(new Action(() => _form.ProgramOutput?.Invoke(text)));
        }

        public override void ShowMessage(string text, string title = "Fusion Basic") =>
            _form.BeginInvoke(new Action(() => MessageBox.Show(_form, text, title, MessageBoxButtons.OK, MessageBoxIcon.Information)));

        public override BasicValue GetControlProperty(string controlName, string propertyName)
        {
            if (!_controls.TryGetValue(controlName, out var control)) return base.GetControlProperty(controlName, propertyName);
            if (control.InvokeRequired)
                return (BasicValue)control.Invoke(new Func<BasicValue>(() => ReadProperty(control, propertyName)));
            return ReadProperty(control, propertyName);
        }

        public override void SetControlProperty(string controlName, string propertyName, BasicValue value)
        {
            base.SetControlProperty(controlName, propertyName, value);
            if (!_controls.TryGetValue(controlName, out var control)) return;
            if (control.InvokeRequired) control.BeginInvoke(new Action(() => WriteProperty(control, propertyName, value)));
            else WriteProperty(control, propertyName, value);
        }

        public override void CloseApplication()
        {
            base.CloseApplication();
            _form.BeginInvoke(new Action(_form.Close));
        }

        private static BasicValue ReadProperty(Control control, string property)
        {
            return property.ToUpperInvariant() switch
            {
                "TEXT" => BasicValue.From(control.Text),
                "LEFT" => BasicValue.From(control.Left),
                "TOP" => BasicValue.From(control.Top),
                "WIDTH" => BasicValue.From(control.Width),
                "HEIGHT" => BasicValue.From(control.Height),
                "VISIBLE" => BasicValue.From(control.Visible),
                "ENABLED" => BasicValue.From(control.Enabled),
                "CHECKED" when control is CheckBox box => BasicValue.From(box.Checked),
                "CHECKED" when control is RadioButton radio => BasicValue.From(radio.Checked),
                "VALUE" when control is ProgressBar progress => BasicValue.From(progress.Value),
                "VALUE" when control is TrackBar track => BasicValue.From(track.Value),
                _ => BasicValue.Nothing
            };
        }

        private static void WriteProperty(Control control, string property, BasicValue value)
        {
            switch (property.ToUpperInvariant())
            {
                case "TEXT": control.Text = value.AsString(); break;
                case "LEFT": control.Left = (int)value.AsLong(); break;
                case "TOP": control.Top = (int)value.AsLong(); break;
                case "WIDTH": control.Width = Math.Max(1, (int)value.AsLong()); break;
                case "HEIGHT": control.Height = Math.Max(1, (int)value.AsLong()); break;
                case "VISIBLE": control.Visible = value.AsBoolean(); break;
                case "ENABLED": control.Enabled = value.AsBoolean(); break;
                case "CHECKED" when control is CheckBox box: box.Checked = value.AsBoolean(); break;
                case "CHECKED" when control is RadioButton radio: radio.Checked = value.AsBoolean(); break;
                case "VALUE" when control is ProgressBar progress: progress.Value = Math.Clamp((int)value.AsLong(), progress.Minimum, progress.Maximum); break;
                case "VALUE" when control is TrackBar track: track.Value = Math.Clamp((int)value.AsLong(), track.Minimum, track.Maximum); break;
            }
        }
    }
}
