using System;

// Launches revision-pinned protocol and compatibility engines as isolated,
// detached Ring-3 Linux processes. Every image is validated by the normal ELF
// loader and sandbox policy before it is admitted to the native scheduler.
internal static unsafe class DefenderUniversalServiceRuntime
{
    private const uint SystemOwnerProcessId = 1;

    internal static bool IsManaged(byte* name, int nameLength)
    {
        return Profile(name, nameLength, null, 0, null, 0, out _, out _, out _);
    }

    internal static bool Start(byte* name, int nameLength, out int processId)
    {
        processId = 0;
        byte* imagePath = stackalloc byte[64];
        byte* arguments = stackalloc byte[192];
        if (!Profile(name, nameLength, imagePath, 64, arguments, 192,
            out int imagePathLength, out int argumentLength, out ChromiumProcessRole role)) return false;
        DefenderCompatibilityLaunchResult result = DefenderLinuxExecutableRuntime.LaunchService(
            imagePath, imagePathLength, arguments, argumentLength, SystemOwnerProcessId, role,
            out processId);
        if (result != DefenderCompatibilityLaunchResult.Success)
        {
            processId = 0;
            SystemLogManager.Log(SystemLogLevel.Error, "compatd",
                "A protocol or compatibility service failed validated Ring-3 launch.");
            return false;
        }
        return true;
    }

    internal static bool Stop(int processId)
    {
        return processId > 0 && ProtectedExecution.TerminateProcess(processId);
    }

    internal static bool IsAlive(int processId)
    {
        if (processId <= 0) return false;
        UserProcess* process = ProtectedExecution.FindProcessById(processId);
        return process != null && process->State != UserProcessState.Empty &&
            process->State != UserProcessState.Exited && process->State != UserProcessState.Faulted;
    }

    private static bool Profile(byte* name, int nameLength,
        byte* imagePath, int imagePathCapacity, byte* arguments, int argumentCapacity,
        out int imagePathLength, out int argumentLength, out ChromiumProcessRole role)
    {
        imagePathLength = 0;
        argumentLength = 0;
        role = ChromiumProcessRole.None;
        if (name == null || nameLength <= 0) return false;

        string image = null;
        string command = null;
        if (PlatformText.EqualsLiteral(name, nameLength, "smbd"))
        { image = "SYSTEM/SVC/SMBD.DEXE"; command = ""; role = ChromiumProcessRole.FileSharingService; }
        else if (PlatformText.EqualsLiteral(name, nameLength, "nfsd"))
        { image = "SYSTEM/SVC/NFSD.DEXE"; command = ""; role = ChromiumProcessRole.FileSharingService; }
        else if (PlatformText.EqualsLiteral(name, nameLength, "atalkd"))
        { image = "SYSTEM/SVC/ATALKD.DEXE"; command = ""; role = ChromiumProcessRole.NetworkDiscoveryService; }
        else if (PlatformText.EqualsLiteral(name, nameLength, "afpd"))
        { image = "SYSTEM/SVC/AFPD.DEXE"; command = ""; role = ChromiumProcessRole.FileSharingService; }
        else if (PlatformText.EqualsLiteral(name, nameLength, "ftpd"))
        { image = "SYSTEM/SVC/FTPD.DEXE"; command = ""; role = ChromiumProcessRole.FileTransferService; }
        else if (PlatformText.EqualsLiteral(name, nameLength, "cupsd"))
        { image = "SYSTEM/SVC/CUPSD.DEXE"; command = ""; role = ChromiumProcessRole.PrintService; }
        else if (PlatformText.EqualsLiteral(name, nameLength, "ippd"))
        { image = "SYSTEM/SVC/IPPD.DEXE"; command = ""; role = ChromiumProcessRole.PrintService; }
        else if (PlatformText.EqualsLiteral(name, nameLength, "wincompat"))
        { image = "SYSTEM/SVC/WINRT.DEXE"; command = "--service"; role = ChromiumProcessRole.WindowsRuntimeService; }
        else if (PlatformText.EqualsLiteral(name, nameLength, "linuxcompat"))
        { image = "SYSTEM/SVC/LINUXRT.DEXE"; command = "--service"; role = ChromiumProcessRole.CompatibilityService; }
        else if (PlatformText.EqualsLiteral(name, nameLength, "androidd"))
        { image = "SYSTEM/SVC/ANDROID.DEXE"; command = "--service"; role = ChromiumProcessRole.AndroidRuntimeService; }
        else if (PlatformText.EqualsLiteral(name, nameLength, "darwind"))
        { image = "SYSTEM/SVC/DARWIN.DEXE"; command = "--service"; role = ChromiumProcessRole.DarwinRuntimeService; }
        else if (PlatformText.EqualsLiteral(name, nameLength, "graphicsrt"))
        { image = "SYSTEM/SVC/GUIRT.DEXE"; command = "--service"; role = ChromiumProcessRole.GraphicsRuntimeService; }
        else if (PlatformText.EqualsLiteral(name, nameLength, "pipewired"))
        { image = "SYSTEM/SVC/AUDIOD.DEXE"; command = ""; role = ChromiumProcessRole.AudioRuntimeService; }
        else if (PlatformText.EqualsLiteral(name, nameLength, "camerad"))
        { image = "SYSTEM/SVC/CAMERAD.DEXE"; command = ""; role = ChromiumProcessRole.CameraRuntimeService; }
        else if (PlatformText.EqualsLiteral(name, nameLength, "usbguardd"))
        { image = "SYSTEM/SVC/USBD.DEXE"; command = ""; role = ChromiumProcessRole.UsbRuntimeService; }
        else if (PlatformText.EqualsLiteral(name, nameLength, "identityd"))
        { image = "SYSTEM/SVC/IDENTITYD.DEXE"; command = ""; role = ChromiumProcessRole.EnterpriseIdentityService; }
        else return false;

        if (imagePath == null || arguments == null) return true;
        imagePathLength = PlatformText.Copy(imagePath, imagePathCapacity, image);
        argumentLength = PlatformText.Copy(arguments, argumentCapacity, command);
        return imagePathLength > 0 && argumentLength >= 0 && role != ChromiumProcessRole.None;
    }
}
