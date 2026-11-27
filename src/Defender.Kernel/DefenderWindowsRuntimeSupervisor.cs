internal static unsafe class DefenderWindowsRuntimeSupervisor
{
    internal static void Install(byte* path, int pathLength)
    {
        DefenderWindowsRuntimePackageResult result = DefenderWindowsRuntimePackageManager.Install(path, pathLength);
        Kernel.ConsoleWriteLine(DefenderWindowsRuntimePackageManager.Describe(result));
        if (result == DefenderWindowsRuntimePackageResult.Success)
            Kernel.ConsoleWriteLine("Provider package installed; use winprovider health to confirm runtime service activation.");
    }

    internal static void PrintHealth()
    {
        PrintKind(DefenderWindowsRuntimeProviderKindV4.CpuTranslator, "CPU translators");
        PrintKind(DefenderWindowsRuntimeProviderKindV4.ManagedRuntime, "Managed runtimes");
        PrintKind(DefenderWindowsRuntimeProviderKindV4.GraphicsRuntime, "Graphics runtimes");
        PrintKind(DefenderWindowsRuntimeProviderKindV4.CabinetCodec, "CAB codecs");
        PrintKind(DefenderWindowsRuntimeProviderKindV4.MsiEngine, "MSI engines");
        PrintKind(DefenderWindowsRuntimeProviderKindV4.DriverTranslator, "Driver translators");
    }

    internal static void Cancel(byte* value, int length)
    {
        ulong operationId;
        if (!TryParseUnsigned(value, length, out operationId) || operationId == 0)
        {
            Kernel.ConsoleWriteLine("winprovider cancel: invalid operation identifier");
            return;
        }
        Kernel.ConsoleWriteLine(DefenderWindowsRuntimeProviderV4.Cancel(operationId)
            ? "Cancellation was delivered to the runtime providers."
            : "No active provider accepted that cancellation request.");
    }

    private static void PrintKind(DefenderWindowsRuntimeProviderKindV4 kind, string label)
    {
        uint flags = 0;
        int count = DefenderWindowsRuntimeProviderV4.QueryHealth(kind, &flags);
        Kernel.ConsoleWrite(label);
        Kernel.ConsoleWrite(": providers=");
        Kernel.ConsoleWriteUnsigned((ulong)(count < 0 ? 0 : count));
        Kernel.ConsoleWrite(" health=0x");
        Kernel.ConsoleWriteHex(flags);
        Kernel.ConsoleWriteLine("");
    }

    private static bool TryParseUnsigned(byte* value, int length, out ulong result)
    {
        result = 0;
        if (value == null || length <= 0 || length > 20) return false;
        for (int index = 0; index < length; index++)
        {
            byte digit = value[index];
            if (digit < (byte)'0' || digit > (byte)'9') return false;
            ulong next = result * 10UL + (ulong)(digit - (byte)'0');
            if (next < result) return false;
            result = next;
        }
        return true;
    }
}
