using System;

// Unified launch facade for stock Linux ELF, Wine, Android ART/Bionic/Binder,
// Darling, and the on-demand SMB/NFS/FTP/IPP client tools. All paths cross the
// same ELF validator, role sandbox, process quotas, and detached scheduler.
internal static unsafe class DefenderUniversalApplicationRuntime
{
    private const uint SystemOwnerProcessId = 1;
    private const int MaximumCommandBytes = 4095;

    internal static DefenderCompatibilityLaunchResult LaunchLinux(byte* path, int pathLength,
        byte* arguments, int argumentLength, out int processId)
    {
        return DefenderLinuxExecutableRuntime.LaunchWithRole(path, pathLength,
            arguments, argumentLength, SystemOwnerProcessId,
            ChromiumProcessRole.LinuxApplication, out processId);
    }

    // Standard Windows launch NEVER silently enters a third-party runtime.
    // PE images which exceed the first-party Win32 ABI return a precise failure.
    internal static DefenderCompatibilityLaunchResult LaunchWindows(byte* path, int pathLength,
        byte* arguments, int argumentLength, out int processId)
    {
        processId = 0;
        DefenderPortablePeImage envelope = default;
        if (!DefenderPortablePeRuntime.InspectFileHeader(path, pathLength, &envelope, false))
            return DefenderCompatibilityLaunchResult.InvalidImage;
        if (envelope.Machine != DefenderPortableMachine.I386 &&
            envelope.Machine != DefenderPortableMachine.Amd64)
            return DefenderCompatibilityLaunchResult.UnsupportedArchitecture;
        return NativeExecutableCompatibilityRuntime.Launch(path, pathLength,
            arguments, argumentLength, SystemOwnerProcessId);
    }

    // Explicit opt-in compatibility path retained for historical applications.
    // This is NOT the default and is NOT claimed to be a native ABI implementation.
    internal static DefenderCompatibilityLaunchResult LaunchWindowsLegacy(byte* path, int pathLength,
        byte* arguments, int argumentLength, out int processId)
    {
        processId = 0;
        // Legacy Wine/Broker fallback is deliberately opt-in only.
        DefenderPortablePeImage envelope = default;
        if (!DefenderPortablePeRuntime.InspectFileHeader(path, pathLength, &envelope, false))
            return DefenderCompatibilityLaunchResult.InvalidImage;
        if (envelope.Machine != DefenderPortableMachine.I386 &&
            envelope.Machine != DefenderPortableMachine.Amd64)
            return DefenderCompatibilityLaunchResult.UnsupportedArchitecture;
        DefenderCompatibilityLaunchResult native = NativeExecutableCompatibilityRuntime.Launch(
            path, pathLength, arguments, argumentLength, SystemOwnerProcessId);
        if (native == DefenderCompatibilityLaunchResult.Success ||
            native == DefenderCompatibilityLaunchResult.SignatureRejected ||
            native == DefenderCompatibilityLaunchResult.IsolationFailure ||
            native == DefenderCompatibilityLaunchResult.ResourceLimit)
            return native;
        return LaunchTarget("SYSTEM/SVC/WINRT.DEXE", "--run-win", path, pathLength,
            arguments, argumentLength, ChromiumProcessRole.WindowsRuntimeService, out processId);
    }

    internal static DefenderCompatibilityLaunchResult LaunchWindowsInstaller(byte* path, int pathLength,
        byte* arguments, int argumentLength, out int processId)
    {
        return LaunchTarget("SYSTEM/SVC/MSIRUN.DEXE", "--run-msi", path, pathLength,
            arguments, argumentLength, ChromiumProcessRole.WindowsRuntimeService, out processId);
    }

    internal static DefenderCompatibilityLaunchResult LaunchAndroid(byte* packagePath,
        int packagePathLength, byte* component, int componentLength,
        byte* arguments, int argumentLength, out int processId)
    {
        processId = 0;
        if (component == null || componentLength <= 0 || componentLength > 255 ||
            !IsSafeToken(component, componentLength))
            return DefenderCompatibilityLaunchResult.InvalidImage;
        byte* suffix = stackalloc byte[MaximumCommandBytes + 1];
        int suffixLength = AppendQuoted(suffix, MaximumCommandBytes + 1, 0,
            component, componentLength);
        if (suffixLength < 0) return DefenderCompatibilityLaunchResult.InvalidImage;
        if (arguments != null && argumentLength > 0)
        {
            if (!AppendRaw(suffix, MaximumCommandBytes + 1, ref suffixLength,
                arguments, argumentLength)) return DefenderCompatibilityLaunchResult.InvalidImage;
        }
        return LaunchTarget("SYSTEM/SVC/ANDROID.DEXE", "--run-apk", packagePath,
            packagePathLength, suffix, suffixLength,
            ChromiumProcessRole.AndroidRuntimeService, out processId);
    }

    internal static DefenderCompatibilityLaunchResult LaunchAndroidClass(byte* classPath,
        int classPathLength, byte* mainClass, int mainClassLength,
        byte* arguments, int argumentLength, out int processId)
    {
        processId = 0;
        if (mainClass == null || mainClassLength <= 0 || mainClassLength > 255 ||
            !IsSafeToken(mainClass, mainClassLength))
            return DefenderCompatibilityLaunchResult.InvalidImage;
        byte* suffix = stackalloc byte[MaximumCommandBytes + 1];
        int suffixLength = AppendQuoted(suffix, MaximumCommandBytes + 1, 0,
            mainClass, mainClassLength);
        if (suffixLength < 0) return DefenderCompatibilityLaunchResult.InvalidImage;
        if (arguments != null && argumentLength > 0 &&
            !AppendRaw(suffix, MaximumCommandBytes + 1, ref suffixLength,
                arguments, argumentLength)) return DefenderCompatibilityLaunchResult.InvalidImage;
        return LaunchTarget("SYSTEM/SVC/ANDROID.DEXE", "--run-class", classPath,
            classPathLength, suffix, suffixLength,
            ChromiumProcessRole.AndroidRuntimeService, out processId);
    }

    internal static DefenderCompatibilityLaunchResult LaunchDarwin(byte* path, int pathLength,
        byte* arguments, int argumentLength, out int processId)
    {
        return LaunchTarget("SYSTEM/SVC/DARWIN.DEXE", "--run-macho", path, pathLength,
            arguments, argumentLength, ChromiumProcessRole.DarwinRuntimeService, out processId);
    }

    internal static DefenderCompatibilityLaunchResult LaunchSmbClient(byte* arguments,
        int argumentLength, out int processId)
    {
        return LaunchClient("SYSTEM/SVC/SMBCLI.DEXE", arguments, argumentLength,
            ChromiumProcessRole.FileSharingService, out processId);
    }

    internal static DefenderCompatibilityLaunchResult LaunchNfsClient(byte* arguments,
        int argumentLength, out int processId)
    {
        return LaunchClient("SYSTEM/SVC/NFSCLI.DEXE", arguments, argumentLength,
            ChromiumProcessRole.FileSharingService, out processId);
    }

    internal static DefenderCompatibilityLaunchResult LaunchFtpClient(byte* arguments,
        int argumentLength, out int processId)
    {
        return LaunchClient("SYSTEM/SVC/FTPCLI.DEXE", arguments, argumentLength,
            ChromiumProcessRole.FileTransferService, out processId);
    }

    internal static DefenderCompatibilityLaunchResult LaunchPrintClient(byte* arguments,
        int argumentLength, out int processId)
    {
        return LaunchClient("SYSTEM/SVC/LPCLI.DEXE", arguments, argumentLength,
            ChromiumProcessRole.PrintService, out processId);
    }

    internal static DefenderCompatibilityLaunchResult LaunchRuntimeClient(string client,
        byte* arguments, int argumentLength, out int processId)
    {
        if (System.String.EqualsOrdinal(client, "gpu")) return LaunchClient("SYSTEM/SVC/GPUCLI.DEXE", arguments, argumentLength,
            ChromiumProcessRole.GraphicsRuntimeService, out processId);
        if (System.String.EqualsOrdinal(client, "audio")) return LaunchClient("SYSTEM/SVC/AUDIOCLI.DEXE", arguments, argumentLength,
            ChromiumProcessRole.AudioRuntimeService, out processId);
        if (System.String.EqualsOrdinal(client, "camera")) return LaunchClient("SYSTEM/SVC/CAMERACLI.DEXE", arguments, argumentLength,
            ChromiumProcessRole.CameraRuntimeService, out processId);
        if (System.String.EqualsOrdinal(client, "usb")) return LaunchClient("SYSTEM/SVC/USBCLI.DEXE", arguments, argumentLength,
            ChromiumProcessRole.UsbRuntimeService, out processId);
        if (System.String.EqualsOrdinal(client, "domain")) return LaunchClient("SYSTEM/SVC/DOMAINCLI.DEXE", arguments, argumentLength,
            ChromiumProcessRole.EnterpriseIdentityService, out processId);
        processId = 0;
        return DefenderCompatibilityLaunchResult.InvalidImage;
    }

    private static DefenderCompatibilityLaunchResult LaunchTarget(string alias, string verb,
        byte* target, int targetLength, byte* arguments, int argumentLength,
        ChromiumProcessRole role, out int processId)
    {
        processId = 0;
        if (!ValidateInput(target, targetLength, arguments, argumentLength))
            return DefenderCompatibilityLaunchResult.InvalidImage;
        byte* linuxPath = stackalloc byte[LinuxRuntimePath.MaximumPath];
        int linuxLength = LinuxRuntimePath.TranslateKernelToLinux(target, targetLength,
            linuxPath, LinuxRuntimePath.MaximumPath);
        if (linuxLength <= 0) return DefenderCompatibilityLaunchResult.InvalidImage;

        byte* command = stackalloc byte[MaximumCommandBytes + 1];
        int commandLength = PlatformText.Copy(command, MaximumCommandBytes + 1, verb);
        if (commandLength <= 0 || !AppendSpace(command, MaximumCommandBytes + 1, ref commandLength))
            return DefenderCompatibilityLaunchResult.InvalidImage;
        commandLength = AppendQuoted(command, MaximumCommandBytes + 1, commandLength,
            linuxPath, linuxLength);
        if (commandLength < 0) return DefenderCompatibilityLaunchResult.InvalidImage;
        if (arguments != null && argumentLength > 0 &&
            !AppendRaw(command, MaximumCommandBytes + 1, ref commandLength,
                arguments, argumentLength)) return DefenderCompatibilityLaunchResult.InvalidImage;
        return LaunchAlias(alias, command, commandLength, role, out processId);
    }

    private static DefenderCompatibilityLaunchResult LaunchClient(string alias,
        byte* arguments, int argumentLength, ChromiumProcessRole role, out int processId)
    {
        processId = 0;
        if (argumentLength < 0 || argumentLength > MaximumCommandBytes ||
            (argumentLength > 0 && (arguments == null || !IsSafeCommand(arguments, argumentLength))))
            return DefenderCompatibilityLaunchResult.InvalidImage;
        return LaunchAlias(alias, arguments, argumentLength, role, out processId);
    }

    private static DefenderCompatibilityLaunchResult LaunchAlias(string alias, byte* command,
        int commandLength, ChromiumProcessRole role, out int processId)
    {
        byte* image = stackalloc byte[64];
        int imageLength = PlatformText.Copy(image, 64, alias);
        if (imageLength <= 0) { processId = 0; return DefenderCompatibilityLaunchResult.InvalidImage; }
        DefenderCompatibilityLaunchResult result = DefenderLinuxExecutableRuntime.LaunchWithRole(
            image, imageLength, command, commandLength, SystemOwnerProcessId, role, out processId);
        // A missing or malformed runtime launcher is an unavailable engine, not
        // evidence that the user's target PE image is malformed.
        return result == DefenderCompatibilityLaunchResult.InvalidImage
            ? DefenderCompatibilityLaunchResult.ProviderUnavailable : result;
    }

    private static bool ValidateInput(byte* target, int targetLength,
        byte* arguments, int argumentLength)
    {
        if (target == null || targetLength <= 0 ||
            targetLength >= LinuxRuntimePath.MaximumPath ||
            argumentLength < 0 || argumentLength > MaximumCommandBytes ||
            (argumentLength > 0 && (arguments == null || !IsSafeCommand(arguments, argumentLength))))
            return false;
        for (int index = 0; index < targetLength; index++)
        {
            byte value = target[index];
            if (value < 0x20 || value == 0x7F || value == (byte)'\\') return false;
        }
        return true;
    }

    private static bool IsSafeCommand(byte* value, int length)
    {
        if (value == null || length < 0 || length > MaximumCommandBytes) return false;
        for (int index = 0; index < length; index++)
            if (value[index] < 0x20 && value[index] != (byte)'\t') return false;
        return true;
    }

    private static bool IsSafeToken(byte* value, int length)
    {
        if (value == null || length <= 0) return false;
        for (int index = 0; index < length; index++)
        {
            byte current = value[index];
            bool accepted = current >= (byte)'a' && current <= (byte)'z' ||
                current >= (byte)'A' && current <= (byte)'Z' ||
                current >= (byte)'0' && current <= (byte)'9' ||
                current == (byte)'.' || current == (byte)'/' ||
                current == (byte)'_' || current == (byte)'-' || current == (byte)'$';
            if (!accepted) return false;
        }
        return true;
    }

    private static int AppendQuoted(byte* destination, int capacity, int position,
        byte* value, int length)
    {
        if (destination == null || value == null || length <= 0 || position < 0 ||
            position >= capacity - 2) return -1;
        destination[position++] = (byte)'"';
        for (int index = 0; index < length; index++)
        {
            byte current = value[index];
            if (current == (byte)'"' || current == (byte)'\\')
            {
                if (position >= capacity - 2) return -1;
                destination[position++] = (byte)'\\';
            }
            if (position >= capacity - 1) return -1;
            destination[position++] = current;
        }
        if (position >= capacity - 1) return -1;
        destination[position++] = (byte)'"';
        destination[position] = 0;
        return position;
    }

    private static bool AppendRaw(byte* destination, int capacity, ref int position,
        byte* value, int length)
    {
        if (!IsSafeCommand(value, length) ||
            !AppendSpace(destination, capacity, ref position) ||
            position > capacity - 1 - length) return false;
        for (int index = 0; index < length; index++) destination[position++] = value[index];
        destination[position] = 0;
        return true;
    }

    private static bool AppendSpace(byte* destination, int capacity, ref int position)
    {
        if (destination == null || position < 0 || position >= capacity - 1) return false;
        destination[position++] = (byte)' ';
        destination[position] = 0;
        return true;
    }
}
