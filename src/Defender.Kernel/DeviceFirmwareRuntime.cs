using System.Runtime.InteropServices;

internal enum DefenderFirmwareClass : byte
{
    CpuMicrocode,
    Graphics,
    Apu,
    Network,
    Storage,
    Wireless,
    Usb,
    Platform
}

internal enum DefenderFirmwareState : byte
{
    Missing,
    ManifestRejected,
    HashRejected,
    Staged,
    Validated,
    Applied,
    Unsupported,
    RestartRequired
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderFirmwareRequest
{
    internal DefenderFirmwareClass Class;
    internal DefenderFirmwareState State;
    internal ushort VendorId;
    internal ushort DeviceId;
    internal uint Revision;
    internal int Length;
    internal fixed byte Name[96];
    internal fixed byte Sha256[32];
}

internal static unsafe class DeviceFirmwareRuntime
{
    private const int PathCapacity = 192;
    private const int MaximumFirmwareBytes = 4 * 1024 * 1024;
    private const uint IntelBiosSignIdMsr = 0x8BU;
    private const uint IntelBiosUpdateTriggerMsr = 0x79U;
    private static delegate* unmanaged<uint, uint, uint*, void> s_cpuid;
    private static delegate* unmanaged<uint, ulong> s_readMsr;
    private static delegate* unmanaged<uint, ulong, void> s_writeMsr;
    private static bool s_initialized;
    private static bool s_intelCpu;
    private static bool s_amdCpu;
    private static uint s_cpuSignature;
    private static uint s_cpuMicrocodeRevision;

    internal static bool IsInitialized => s_initialized;
    internal static uint CpuSignature => s_cpuSignature;
    internal static uint CpuMicrocodeRevision => s_cpuMicrocodeRevision;
    internal static bool IntelCpu => s_intelCpu;
    internal static bool AmdCpu => s_amdCpu;

    internal static bool Initialize(ulong runtimeThunkPage,
        delegate* unmanaged<uint, ulong> readMsr,
        delegate* unmanaged<uint, ulong, void> writeMsr)
    {
        if (runtimeThunkPage == 0 || readMsr == null || writeMsr == null) return false;
        s_cpuid = (delegate* unmanaged<uint, uint, uint*, void>)(runtimeThunkPage + 0x6C0);
        s_readMsr = readMsr;
        s_writeMsr = writeMsr;
        uint* registers = stackalloc uint[4];
        s_cpuid(0, 0, registers);
        s_intelCpu = registers[1] == 0x756E6547U && registers[3] == 0x49656E69U && registers[2] == 0x6C65746EU;
        s_amdCpu = registers[1] == 0x68747541U && registers[3] == 0x69746E65U && registers[2] == 0x444D4163U;
        s_cpuid(1, 0, registers);
        s_cpuSignature = registers[0];
        s_cpuMicrocodeRevision = ReadCurrentMicrocodeRevision();
        s_initialized = true;
        return true;
    }

    internal static uint ReadCurrentMicrocodeRevision()
    {
        if (s_cpuid == null || s_readMsr == null) return 0;
        if (s_intelCpu)
        {
            s_writeMsr(IntelBiosSignIdMsr, 0);
            uint* registers = stackalloc uint[4];
            s_cpuid(1, 0, registers);
            return (uint)(s_readMsr(IntelBiosSignIdMsr) >> 32);
        }
        // AMD exposes patch-level information through family-specific MSRs.
        // Reading those without a family table is unsafe, so the runtime reports
        // the CPUID signature and keeps update activation provider-gated.
        return 0;
    }

    internal static bool Request(byte* fileName, int fileNameLength, DefenderFirmwareClass firmwareClass,
        ushort vendorId, ushort deviceId, DefenderFirmwareRequest* result) =>
        Request(fileName, fileNameLength, firmwareClass, vendorId, deviceId, 0, result);

    internal static bool Request(byte* fileName, int fileNameLength, DefenderFirmwareClass firmwareClass,
        ushort vendorId, ushort deviceId, uint revision, DefenderFirmwareRequest* result)
    {
        if (!s_initialized || !FirmwarePayloadPinsGenerated.RuntimeFirmwareConfigured ||
            fileName == null || fileNameLength <= 0 || fileNameLength > 90 ||
            result == null || !StorageStack.IsMounted) return false;
        *result = default;
        result->Class = firmwareClass;
        result->VendorId = vendorId;
        result->DeviceId = deviceId;
        result->Revision = revision;
        for (int index = 0; index < fileNameLength; index++) result->Name[index] = fileName[index];
        byte* expected = stackalloc byte[32];
        if (!FirmwarePayloadPinsGenerated.TryGetRuntimeFirmware(fileName, fileNameLength, firmwareClass,
            vendorId, deviceId, revision, expected))
        {
            result->State = DefenderFirmwareState.ManifestRejected;
            return false;
        }
        byte* path = stackalloc byte[PathCapacity];
        int pathLength = BuildPath("SYSTEM/FIRMWARE/", fileName, fileNameLength, path, PathCapacity);
        uint size; uint cluster; byte attributes;
        if (pathLength <= 0 || !StorageStack.GetFileInfo(path, pathLength, out size, out cluster, out attributes) ||
            (attributes & 0x10) != 0 || size == 0 || size > MaximumFirmwareBytes)
        {
            result->State = DefenderFirmwareState.Missing;
            return false;
        }
        byte* image = (byte*)Kernel.AllocateKernelMemory(size, 64);
        if (image == null) return false;
        int read;
        bool ok = StorageStack.ReadFile(path, pathLength, image, (int)size, out read) && read == (int)size;
        if (!ok)
        {
            Kernel.FreeKernelMemory(image);
            result->State = DefenderFirmwareState.Missing;
            return false;
        }
        Sha256Context context = default;
        byte* actual = stackalloc byte[32];
        DefenderCrypto.Sha256Initialize(&context);
        DefenderCrypto.Sha256Update(&context, image, read);
        DefenderCrypto.Sha256Finalize(&context, actual);
        for (int index = 0; index < 32; index++)
        {
            result->Sha256[index] = actual[index];
            if (actual[index] != expected[index])
            {
                Kernel.FreeKernelMemory(image);
                result->State = DefenderFirmwareState.HashRejected;
                return false;
            }
        }
        result->Length = read;
        result->State = DefenderFirmwareState.Validated;
        Kernel.FreeKernelMemory(image);
        return true;
    }

    internal static bool ValidateIntelMicrocode(byte* image, int length, out uint updateRevision)
    {
        updateRevision = 0;
        if (!s_initialized || !s_intelCpu || image == null || length < 48 || (length & 3) != 0) return false;
        uint headerVersion = Read32(image, 0);
        uint revision = Read32(image, 4);
        uint processorSignature = Read32(image, 12);
        uint loaderRevision = Read32(image, 20);
        uint processorFlags = Read32(image, 24);
        uint dataSize = Read32(image, 28);
        uint totalSize = Read32(image, 32);
        if (headerVersion != 1 || loaderRevision != 1 || revision <= s_cpuMicrocodeRevision) return false;
        if (dataSize == 0) dataSize = 2000;
        if (totalSize == 0) totalSize = 2048;
        if (totalSize > (uint)length || totalSize < 48 || dataSize + 48 > totalSize || (totalSize & 15) != 0) return false;
        if (processorSignature != s_cpuSignature) return false;
        uint* registers = stackalloc uint[4];
        s_cpuid(1, 0, registers);
        uint platformId = (uint)((s_readMsr(0x17U) >> 50) & 7UL);
        if ((processorFlags & (1U << (int)platformId)) == 0) return false;
        uint checksum = 0;
        for (uint offset = 0; offset < totalSize; offset += 4) checksum += Read32(image, (int)offset);
        if (checksum != 0) return false;
        updateRevision = revision;
        return true;
    }

    internal static DefenderFirmwareState ApplyIntelMicrocode(byte* image, int length, bool authorizedMaintenanceBoot)
    {
        uint revision;
        if (!authorizedMaintenanceBoot || !ValidateIntelMicrocode(image, length, out revision))
            return DefenderFirmwareState.Unsupported;
        uint totalSize = Read32(image, 32);
        if (totalSize == 0) totalSize = 2048;
        nuint pages = ((nuint)totalSize + 4095) / 4096;
        ulong physical = PhysicalMemoryManager.AllocateContiguous(pages, PhysicalPageOwner.Driver);
        if (physical == 0) return DefenderFirmwareState.Unsupported;
        byte* copy = (byte*)physical;
        for (uint index = 0; index < totalSize; index++) copy[index] = image[index];
        // Intel expects the physical address of the data body, excluding the 48-byte header.
        s_writeMsr(IntelBiosUpdateTriggerMsr, physical + 48);
        uint observed = ReadCurrentMicrocodeRevision();
        PhysicalMemoryManager.FreeContiguous(physical, pages);
        if (observed != revision) return DefenderFirmwareState.Unsupported;
        s_cpuMicrocodeRevision = observed;
        return DefenderFirmwareState.Applied;
    }

    private static int BuildPath(string prefix, byte* name, int nameLength, byte* destination, int capacity)
    {
        int position = 0;
        fixed (char* chars = prefix)
        {
            int length = *(int*)((byte*)chars - sizeof(int));
            if (length + nameLength >= capacity) return 0;
            for (int i = 0; i < length; i++) destination[position++] = (byte)chars[i];
        }
        for (int i = 0; i < nameLength; i++)
        {
            byte value = name[i];
            if (!((value >= (byte)'A' && value <= (byte)'Z') || (value >= (byte)'a' && value <= (byte)'z') ||
                (value >= (byte)'0' && value <= (byte)'9') || value == (byte)'.' || value == (byte)'_' || value == (byte)'-')) return 0;
            destination[position++] = value;
        }
        destination[position] = 0;
        return position;
    }

    private static uint Read32(byte* data, int offset) =>
        (uint)(data[offset] | (data[offset + 1] << 8) | (data[offset + 2] << 16) | (data[offset + 3] << 24));

}
