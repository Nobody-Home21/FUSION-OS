internal static unsafe class DefenderMacRuntimeSupervisor
{
    internal static void Install(byte* path, int pathLength)
    {
        DefenderMacRuntimePackageResult result = DefenderMacRuntimePackageManager.Install(path, pathLength);
        Kernel.ConsoleWriteLine(DefenderMacRuntimePackageManager.Describe(result));
        if (result == DefenderMacRuntimePackageResult.Success)
            Kernel.ConsoleWriteLine("Provider package installed; use macprovider health to confirm runtime service activation.");
    }

    internal static void PrintHealth()
    {
        PrintKind(DefenderMacRuntimeProviderKindV1.CpuTranslator, "CPU translators");
        PrintKind(DefenderMacRuntimeProviderKindV1.DarwinRuntime, "Darwin runtimes");
        PrintKind(DefenderMacRuntimeProviderKindV1.FrameworkRuntime, "Framework runtimes");
        PrintKind(DefenderMacRuntimeProviderKindV1.GraphicsRuntime, "Graphics runtimes");
        PrintKind(DefenderMacRuntimeProviderKindV1.DiskImageRuntime, "Disk-image runtimes");
        PrintKind(DefenderMacRuntimeProviderKindV1.SignatureRuntime, "Signature runtimes");
    }

    internal static void Cancel(byte* value, int length)
    {
        ulong operationId;
        if (!TryParseUnsigned(value, length, out operationId) || operationId == 0)
        {
            Kernel.ConsoleWriteLine("macprovider cancel: invalid operation identifier");
            return;
        }
        Kernel.ConsoleWriteLine(DefenderMacRuntimeProviderV1.Cancel(operationId)
            ? "Cancellation was delivered to the runtime providers."
            : "No active provider accepted that cancellation request.");
    }

    private static void PrintKind(DefenderMacRuntimeProviderKindV1 kind, string label)
    {
        uint flags = 0;
        int count = DefenderMacRuntimeProviderV1.QueryHealth(kind, &flags);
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
