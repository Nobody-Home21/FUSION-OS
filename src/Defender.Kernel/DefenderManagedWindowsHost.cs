using System.Runtime.InteropServices;

internal enum DefenderManagedRuntimeFlavor : byte { Automatic, CoreClr, NetFramework, Mono }

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderManagedRuntimeRequirements
{
    internal DefenderManagedRuntimeFlavor PreferredRuntime;
    internal byte RequiresWinForms;
    internal byte RequiresWpf;
    internal byte RequiresDesktopBcl;
    internal DefenderWindowsRuntimeCapability RequiredCapabilities;
}

// Selects a full managed runtime provider when one is installed. The small built-in IL host
// remains only a recovery/diagnostic fallback for assemblies that do not require a desktop BCL.
internal static unsafe class DefenderManagedWindowsHost
{
    private const uint MaximumProbeBytes = 64U * 1024U * 1024U;

    internal static DefenderManagedRuntimeRequirements Inspect(byte* path, int pathLength)
    {
        DefenderManagedRuntimeRequirements requirements = default;
        requirements.PreferredRuntime = DefenderManagedRuntimeFlavor.Automatic;
        requirements.RequiredCapabilities = DefenderWindowsRuntimeCapability.CoreClr |
            DefenderWindowsRuntimeCapability.NetFramework | DefenderWindowsRuntimeCapability.Mono;
        uint bytes, cluster; byte attributes;
        if (path == null || pathLength <= 0 || !StorageStack.GetFileInfo(path, pathLength, out bytes, out cluster, out attributes) ||
            bytes < 256 || bytes > MaximumProbeBytes) return requirements;
        byte* image = (byte*)Kernel.AllocateKernelMemory(bytes, 16);
        if (image == null) return requirements;
        int read;
        if (!StorageStack.ReadFile(path, pathLength, image, (int)bytes, out read) || read != (int)bytes)
        { Kernel.FreeKernelMemory(image); return requirements; }
        bool winForms = ContainsAscii(image, read, "System.Windows.Forms") || ContainsUtf16(image, read, "System.Windows.Forms");
        bool wpf = ContainsAscii(image, read, "PresentationFramework") || ContainsUtf16(image, read, "PresentationFramework") ||
            ContainsAscii(image, read, "WindowsBase") || ContainsUtf16(image, read, "WindowsBase");
        bool core = ContainsAscii(image, read, "System.Private.CoreLib") || ContainsUtf16(image, read, "System.Private.CoreLib") ||
            ContainsAscii(image, read, ".NETCoreApp") || ContainsUtf16(image, read, ".NETCoreApp");
        bool framework = ContainsAscii(image, read, "mscorlib") || ContainsUtf16(image, read, "mscorlib");
        bool mono = ContainsAscii(image, read, "Mono.Runtime") || ContainsUtf16(image, read, "Mono.Runtime");
        Kernel.FreeKernelMemory(image);
        requirements.RequiresWinForms = winForms ? (byte)1 : (byte)0;
        requirements.RequiresWpf = wpf ? (byte)1 : (byte)0;
        requirements.RequiresDesktopBcl = winForms || wpf || framework ? (byte)1 : (byte)0;
        if (core) requirements.PreferredRuntime = DefenderManagedRuntimeFlavor.CoreClr;
        else if (framework) requirements.PreferredRuntime = DefenderManagedRuntimeFlavor.NetFramework;
        else if (mono) requirements.PreferredRuntime = DefenderManagedRuntimeFlavor.Mono;
        if (winForms) requirements.RequiredCapabilities |= DefenderWindowsRuntimeCapability.WinForms;
        if (wpf) requirements.RequiredCapabilities |= DefenderWindowsRuntimeCapability.Wpf;
        return requirements;
    }

    internal static bool IsFallbackEligible(DefenderManagedRuntimeRequirements requirements)
    { return requirements.RequiresWinForms == 0 && requirements.RequiresWpf == 0 && requirements.RequiresDesktopBcl == 0; }

    private static bool ContainsAscii(byte* bytes, int length, string value)
    {
        if (bytes == null || value == null || value.Length == 0 || value.Length > length) return false;
        int limit = length - value.Length;
        for (int offset = 0; offset <= limit; offset++)
        {
            int index = 0;
            while (index < value.Length && Fold(bytes[offset + index]) == Fold((byte)value[index])) index++;
            if (index == value.Length) return true;
        }
        return false;
    }

    private static bool ContainsUtf16(byte* bytes, int length, string value)
    {
        if (bytes == null || value == null || value.Length == 0 || value.Length * 2 > length) return false;
        int encoded = value.Length * 2, limit = length - encoded;
        for (int offset = 0; offset <= limit; offset++)
        {
            int index = 0;
            while (index < value.Length && bytes[offset + index * 2 + 1] == 0 &&
                Fold(bytes[offset + index * 2]) == Fold((byte)value[index])) index++;
            if (index == value.Length) return true;
        }
        return false;
    }

    private static byte Fold(byte value)
    { return value >= (byte)'a' && value <= (byte)'z' ? (byte)(value - 32) : value; }
}
