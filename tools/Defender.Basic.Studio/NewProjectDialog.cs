using System;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

namespace Defender.Basic.Studio;

internal sealed class NewProjectDialog : Form
{
    private readonly TextBox _name = new() { Text = "MyDefenderApp" };
    private readonly TextBox _directory = new();
    private readonly ComboBox _template = new() { DropDownStyle = ComboBoxStyle.DropDownList };

    internal NewProjectDialog()
    {
        Text = "New Fusion Basic Project";
        Font = SystemFonts.MessageBoxFont;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        StartPosition = FormStartPosition.CenterParent;
        MaximizeBox = false;
        MinimizeBox = false;
        ClientSize = new Size(560, 215);
        _directory.Text = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "Fusion Basic Projects");
        _template.Items.AddRange(new object[] { "Hello App", "Blank App" });
        _template.SelectedIndex = 0;

        var table = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(12), ColumnCount = 3, RowCount = 4 };
        table.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 92));
        table.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        table.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 88));
        table.RowStyles.Add(new RowStyle(SizeType.Absolute, 38));
        table.RowStyles.Add(new RowStyle(SizeType.Absolute, 38));
        table.RowStyles.Add(new RowStyle(SizeType.Absolute, 38));
        table.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        table.Controls.Add(new Label { Text = "Name:", AutoSize = true, Anchor = AnchorStyles.Left }, 0, 0);
        table.Controls.Add(_name, 1, 0); table.SetColumnSpan(_name, 2);
        table.Controls.Add(new Label { Text = "Folder:", AutoSize = true, Anchor = AnchorStyles.Left }, 0, 1);
        table.Controls.Add(_directory, 1, 1);
        var browse = new Button { Text = "Browse...", Dock = DockStyle.Fill };
        browse.Click += (_, _) => Browse();
        table.Controls.Add(browse, 2, 1);
        table.Controls.Add(new Label { Text = "Template:", AutoSize = true, Anchor = AnchorStyles.Left }, 0, 2);
        table.Controls.Add(_template, 1, 2); table.SetColumnSpan(_template, 2);
        var buttons = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.RightToLeft };
        var ok = new Button { Text = "Create", DialogResult = DialogResult.OK, Width = 92 };
        var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, Width = 92 };
        buttons.Controls.Add(ok); buttons.Controls.Add(cancel);
        table.Controls.Add(buttons, 0, 3); table.SetColumnSpan(buttons, 3);
        Controls.Add(table);
        AcceptButton = ok;
        CancelButton = cancel;
    }

    internal string ProjectName => _name.Text.Trim();
    internal string ProjectDirectory => Path.Combine(Path.GetFullPath(_directory.Text.Trim()), ProjectName);
    internal bool UseHelloTemplate => _template.SelectedIndex == 0;

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (DialogResult == DialogResult.OK)
        {
            try
            {
                BasicProjectSerializer.ValidateIdentifier(ProjectName, "project name");
                _ = Path.GetFullPath(_directory.Text.Trim());
            }
            catch (Exception exception)
            {
                e.Cancel = true;
                MessageBox.Show(this, exception.Message, "Cannot create project", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }
        base.OnFormClosing(e);
    }

    private void Browse()
    {
        using var dialog = new FolderBrowserDialog { SelectedPath = _directory.Text, Description = "Choose where Fusion Basic projects are stored." };
        if (dialog.ShowDialog(this) == DialogResult.OK) _directory.Text = dialog.SelectedPath;
    }
}
