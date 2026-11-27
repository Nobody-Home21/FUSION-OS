using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace Defender.Basic.Studio;

internal sealed class DesignerSurface : UserControl
{
    private sealed class CanvasPanel : Panel
    {
        internal CanvasPanel() { DoubleBuffered = true; BackColor = SystemColors.Control; }
    }

    private readonly CanvasPanel _canvas = new();
    private readonly Panel _resizeHandle = new();
    private BasicForm? _form;
    private BasicControl? _selected;
    private Control? _selectedVisual;
    private Point _dragStart;
    private Point _controlStart;
    private Size _sizeStart;
    private bool _dragging;
    private bool _resizing;

    internal DesignerSurface()
    {
        AutoScroll = true;
        BackColor = SystemColors.AppWorkspace;
        _canvas.Location = new Point(24, 24);
        _canvas.BorderStyle = BorderStyle.FixedSingle;
        Controls.Add(_canvas);
        _resizeHandle.Size = new Size(9, 9);
        _resizeHandle.BackColor = Color.Navy;
        _resizeHandle.Cursor = Cursors.SizeNWSE;
        _resizeHandle.Visible = false;
        _resizeHandle.MouseDown += (_, e) => BeginResize(e);
        _resizeHandle.MouseMove += (_, e) => ResizeSelected(e);
        _resizeHandle.MouseUp += (_, _) => EndGesture();
        _canvas.Controls.Add(_resizeHandle);
        _canvas.MouseDown += (_, _) => SelectControl(null, null);
    }

    internal event EventHandler? SelectionChanged;
    internal event EventHandler? ModelChanged;
    internal event EventHandler<BasicControl>? ControlDoubleClicked;
    internal BasicControl? SelectedControl => _selected;
    internal BasicForm? FormModel => _form;

    internal void LoadForm(BasicForm form)
    {
        _form = form ?? throw new ArgumentNullException(nameof(form));
        Rebuild();
    }

    internal BasicControl AddControl(BasicControlKind kind, Point clientPoint)
    {
        if (_form is null) throw new InvalidOperationException("No form is open.");
        var canvasPoint = _canvas.PointToClient(PointToScreen(clientPoint));
        var control = _form.AddControl(kind, Snap(Math.Max(4, canvasPoint.X)), Snap(Math.Max(32, canvasPoint.Y)));
        Rebuild();
        SelectByModel(control);
        ModelChanged?.Invoke(this, EventArgs.Empty);
        return control;
    }

    internal void DeleteSelected()
    {
        if (_form is null || _selected is null) return;
        _form.Controls.Remove(_selected);
        _selected = null;
        _selectedVisual = null;
        Rebuild();
        ModelChanged?.Invoke(this, EventArgs.Empty);
        SelectionChanged?.Invoke(this, EventArgs.Empty);
    }

    internal void RefreshFromModel()
    {
        if (_form is null) return;
        var selectedName = _selected?.Name;
        Rebuild();
        if (!string.IsNullOrEmpty(selectedName))
        {
            var model = _form.Controls.FirstOrDefault(c => c.Name.Equals(selectedName, StringComparison.OrdinalIgnoreCase));
            if (model is not null) SelectByModel(model);
        }
    }

    internal void SelectForm()
    {
        SelectControl(null, null);
    }

    private void Rebuild()
    {
        _canvas.SuspendLayout();
        _canvas.Controls.Clear();
        if (_form is not null)
        {
            _canvas.Size = new Size(_form.Width, _form.Height);
            foreach (var model in _form.Controls.OrderBy(c => c.TabIndex).ThenBy(c => c.Name, StringComparer.OrdinalIgnoreCase))
            {
                var visual = CreateVisual(model);
                visual.Tag = model;
                visual.Location = new Point(model.Left, model.Top);
                visual.Size = new Size(model.Width, model.Height);
                visual.Enabled = true;
                visual.Visible = true;
                visual.MouseDown += VisualMouseDown;
                visual.MouseMove += VisualMouseMove;
                visual.MouseUp += (_, _) => EndGesture();
                visual.DoubleClick += (_, _) => ControlDoubleClicked?.Invoke(this, model);
                _canvas.Controls.Add(visual);
            }
        }
        _canvas.Controls.Add(_resizeHandle);
        _resizeHandle.BringToFront();
        _resizeHandle.Visible = false;
        _canvas.ResumeLayout();
        AutoScrollMinSize = _canvas.Size + new Size(48, 48);
    }

    private static Control CreateVisual(BasicControl model)
    {
        Control result = model.Kind switch
        {
            BasicControlKind.Label => new Label { TextAlign = ContentAlignment.MiddleLeft, AutoSize = false },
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
            BasicControlKind.Timer => new Panel { BorderStyle = BorderStyle.FixedSingle, BackColor = Color.LightGoldenrodYellow },
            _ => new Panel { BorderStyle = BorderStyle.FixedSingle }
        };
        if (result is not StatusStrip) result.Text = model.Text;
        result.Name = model.Name;
        result.Font = SystemFonts.MessageBoxFont;
        return result;
    }

    private void VisualMouseDown(object? sender, MouseEventArgs e)
    {
        if (sender is not Control visual || visual.Tag is not BasicControl model || e.Button != MouseButtons.Left) return;
        SelectControl(model, visual);
        _dragStart = _canvas.PointToClient(visual.PointToScreen(e.Location));
        _controlStart = visual.Location;
        _dragging = true;
        visual.Capture = true;
    }

    private void VisualMouseMove(object? sender, MouseEventArgs e)
    {
        if (!_dragging || sender is not Control visual || _selected is null || e.Button != MouseButtons.Left) return;
        var current = _canvas.PointToClient(visual.PointToScreen(e.Location));
        var x = Snap(Math.Clamp(_controlStart.X + current.X - _dragStart.X, 0, Math.Max(0, _canvas.ClientSize.Width - visual.Width)));
        var y = Snap(Math.Clamp(_controlStart.Y + current.Y - _dragStart.Y, 0, Math.Max(0, _canvas.ClientSize.Height - visual.Height)));
        visual.Location = new Point(x, y);
        _selected.Left = x;
        _selected.Top = y;
        PositionHandle();
        ModelChanged?.Invoke(this, EventArgs.Empty);
    }

    private void BeginResize(MouseEventArgs e)
    {
        if (_selectedVisual is null || _selected is null || e.Button != MouseButtons.Left) return;
        _resizing = true;
        _dragStart = _canvas.PointToClient(_resizeHandle.PointToScreen(e.Location));
        _sizeStart = _selectedVisual.Size;
        _resizeHandle.Capture = true;
    }

    private void ResizeSelected(MouseEventArgs e)
    {
        if (!_resizing || _selectedVisual is null || _selected is null || e.Button != MouseButtons.Left) return;
        var current = _canvas.PointToClient(_resizeHandle.PointToScreen(e.Location));
        var width = Snap(Math.Clamp(_sizeStart.Width + current.X - _dragStart.X, 16, _canvas.Width - _selectedVisual.Left));
        var height = Snap(Math.Clamp(_sizeStart.Height + current.Y - _dragStart.Y, 16, _canvas.Height - _selectedVisual.Top));
        _selectedVisual.Size = new Size(width, height);
        _selected.Width = width;
        _selected.Height = height;
        PositionHandle();
        ModelChanged?.Invoke(this, EventArgs.Empty);
    }

    private void EndGesture()
    {
        if (_selectedVisual is not null) _selectedVisual.Capture = false;
        _resizeHandle.Capture = false;
        _dragging = false;
        _resizing = false;
    }

    private void SelectByModel(BasicControl model)
    {
        var visual = _canvas.Controls.Cast<Control>().FirstOrDefault(c => ReferenceEquals(c.Tag, model));
        SelectControl(model, visual);
    }

    private void SelectControl(BasicControl? model, Control? visual)
    {
        _selected = model;
        _selectedVisual = visual;
        PositionHandle();
        SelectionChanged?.Invoke(this, EventArgs.Empty);
    }

    private void PositionHandle()
    {
        if (_selectedVisual is null)
        {
            _resizeHandle.Visible = false;
            return;
        }
        _resizeHandle.Location = new Point(_selectedVisual.Right - 4, _selectedVisual.Bottom - 4);
        _resizeHandle.Visible = true;
        _resizeHandle.BringToFront();
    }

    private static int Snap(int value) => Math.Max(0, ((value + 3) / 6) * 6);
}
