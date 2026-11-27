using System;
using System.Windows.Forms;

namespace Defender.Basic.Studio;

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        ApplicationConfiguration.Initialize();
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, eventArgs) =>
            MessageBox.Show(eventArgs.Exception.Message, "Fusion Basic Studio", MessageBoxButtons.OK, MessageBoxIcon.Error);
        Application.Run(new StudioMainForm(args.Length > 0 ? args[0] : null));
    }
}
