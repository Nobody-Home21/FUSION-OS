using System;
using System.Runtime.InteropServices;

#region Minimal compiler system module

namespace System
{
    public class Object
    {
#pragma warning disable 169
        private IntPtr _methodTable;
#pragma warning restore 169
    }

    public struct Void { }
    public struct Boolean { }
    public struct Char { }
    public struct SByte { }
    public struct Byte { }
    public struct Int16 { }
    public struct UInt16 { }
    public struct Int32 { }
    public struct UInt32 { }
    public struct Int64 { }
    public struct UInt64 { }
    public struct IntPtr { }
    public struct UIntPtr { }
    public struct Single { }
    public struct Double { }

    public abstract class ValueType { }
    public abstract class Enum : ValueType { }
    public struct Nullable<T> where T : struct { }
    public sealed class String { public readonly int Length; }
    public abstract class Array { }
    internal class Array<T> : Array { }
    public abstract class Delegate { }
    public abstract class MulticastDelegate : Delegate { }

    public struct RuntimeTypeHandle { }
    public struct RuntimeMethodHandle { }
    public struct RuntimeFieldHandle { }

    public class Attribute { }
    public enum AttributeTargets { }

    public sealed class AttributeUsageAttribute : Attribute
    {
        public AttributeUsageAttribute(AttributeTargets validOn) { }
        public bool AllowMultiple { get; set; }
        public bool Inherited { get; set; }
    }

    public static class AppContext
    {
        public static void SetData(string name, object value) { }
    }

    namespace Runtime.CompilerServices
    {
        public static class RuntimeHelpers
        {
            public static unsafe int OffsetToStringData =>
                sizeof(IntPtr) + sizeof(int);
        }

        public static class RuntimeFeature
        {
            public const string UnmanagedSignatureCallingConvention =
                nameof(UnmanagedSignatureCallingConvention);
        }
    }
}

namespace System.Runtime.InteropServices
{
    public class UnmanagedType { }

    internal sealed class StructLayoutAttribute : Attribute
    {
        public StructLayoutAttribute(LayoutKind layoutKind) { }

        // Named attribute arguments must bind to a writable field or property.
        // Packed firmware, TPM, and catalog structures require byte alignment.
        public int Pack { get; set; }
    }

    internal enum LayoutKind
    {
        Sequential = 0,
        Explicit = 2,
        Auto = 3
    }

    internal enum CharSet
    {
        None = 1,
        Ansi = 2,
        Unicode = 3,
        Auto = 4
    }
}

namespace System.Runtime
{
    internal sealed class RuntimeExportAttribute : Attribute
    {
        public RuntimeExportAttribute(string entryPoint) { }
    }
}

namespace Internal.Runtime.CompilerHelpers
{
    using System.Runtime;

    // NativeAOT's IL scanner resolves this EE-known helper container when a
    // method contains operations with implicit exceptional paths, including
    // checked stack-allocation size multiplication. Defender.Boot is a
    // freestanding UEFI application without managed exception objects or
    // unwinding, so every helper terminates through one deterministic
    // fail-stop path instead of constructing an exception.
    internal static class ThrowHelpers
    {
        private static void FailStop()
        {
            while (true) { }
        }

        internal static void ThrowNullReferenceException() => FailStop();
        internal static void ThrowArgumentException() => FailStop();
        internal static void ThrowArgumentOutOfRangeException() => FailStop();
        internal static void ThrowDivideByZeroException() => FailStop();
        internal static void ThrowIndexOutOfRangeException() => FailStop();
        internal static void ThrowOverflowException() => FailStop();
        internal static void ThrowPlatformNotSupportedException() => FailStop();
        internal static void ThrowNotImplementedException() => FailStop();
        internal static void ThrowArrayTypeMismatchException() => FailStop();
        internal static void ThrowNotSupportedException() => FailStop();
        internal static void ThrowTypeNotSupportedException() => FailStop();
        internal static void ThrowVerificationException(int ilOffset) => FailStop();
    }

    internal static class StartupCodeHelpers
    {
        [RuntimeExport("RhpReversePInvoke")]
        private static void RhpReversePInvoke(IntPtr frame) { }

        [RuntimeExport("RhpReversePInvokeReturn")]
        private static void RhpReversePInvokeReturn(IntPtr frame) { }

        [RuntimeExport("RhpPInvoke")]
        private static void RhpPInvoke(IntPtr frame) { }

        [RuntimeExport("RhpPInvokeReturn")]
        private static void RhpPInvokeReturn(IntPtr frame) { }

        [RuntimeExport("RhpFallbackFailFast")]
        private static void RhpFallbackFailFast()
        {
            while (true) { }
        }
    }
}

#endregion

#region UEFI ABI

[StructLayout(LayoutKind.Sequential)]
internal readonly struct EfiHandle
{
    private readonly IntPtr _value;
}

[StructLayout(LayoutKind.Sequential)]
internal readonly struct EfiGuid
{
    internal readonly uint Data1;
    internal readonly ushort Data2;
    internal readonly ushort Data3;
    internal readonly ulong Data4;

    internal EfiGuid(uint data1, ushort data2, ushort data3, ulong data4)
    {
        Data1 = data1;
        Data2 = data2;
        Data3 = data3;
        Data4 = data4;
    }
}

[StructLayout(LayoutKind.Sequential)]
internal readonly struct EfiTableHeader
{
    internal readonly ulong Signature;
    internal readonly uint Revision;
    internal readonly uint HeaderSize;
    internal readonly uint Crc32;
    internal readonly uint Reserved;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe readonly struct EfiSimpleTextOutputProtocol
{
    private readonly IntPtr _reset;

    internal readonly delegate* unmanaged<
        EfiSimpleTextOutputProtocol*,
        char*,
        ulong> OutputString;

    private readonly IntPtr _testString;
    private readonly IntPtr _queryMode;
    private readonly IntPtr _setMode;
    private readonly IntPtr _setAttribute;

    internal readonly delegate* unmanaged<
        EfiSimpleTextOutputProtocol*,
        ulong> ClearScreen;

    private readonly IntPtr _setCursorPosition;
    private readonly IntPtr _enableCursor;
    private readonly IntPtr _mode;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe readonly struct EfiBootServices
{
    internal readonly EfiTableHeader Header;
    private readonly IntPtr _raiseTpl;
    private readonly IntPtr _restoreTpl;

    internal readonly delegate* unmanaged<
        uint,
        uint,
        nuint,
        ulong*,
        ulong> AllocatePages;

    internal readonly delegate* unmanaged<
        ulong,
        nuint,
        ulong> FreePages;

    internal readonly delegate* unmanaged<
        nuint*,
        EfiMemoryDescriptor*,
        nuint*,
        nuint*,
        uint*,
        ulong> GetMemoryMap;

    internal readonly delegate* unmanaged<
        uint,
        nuint,
        void**,
        ulong> AllocatePool;

    internal readonly delegate* unmanaged<
        void*,
        ulong> FreePool;

    private readonly IntPtr _createEvent;
    private readonly IntPtr _setTimer;

    internal readonly delegate* unmanaged<
        nuint,
        IntPtr*,
        nuint*,
        ulong> WaitForEvent;

    private readonly IntPtr _signalEvent;
    private readonly IntPtr _closeEvent;
    private readonly IntPtr _checkEvent;
    private readonly IntPtr _installProtocolInterface;
    private readonly IntPtr _reinstallProtocolInterface;
    private readonly IntPtr _uninstallProtocolInterface;

    internal readonly delegate* unmanaged<
        EfiHandle,
        EfiGuid*,
        void**,
        ulong> HandleProtocol;

    private readonly IntPtr _reserved;
    private readonly IntPtr _registerProtocolNotify;
    private readonly IntPtr _locateHandle;
    private readonly IntPtr _locateDevicePath;
    private readonly IntPtr _installConfigurationTable;
    private readonly IntPtr _loadImage;
    private readonly IntPtr _startImage;
    private readonly IntPtr _exit;
    private readonly IntPtr _unloadImage;

    internal readonly delegate* unmanaged<
        EfiHandle,
        nuint,
        ulong> ExitBootServices;

    private readonly IntPtr _getNextMonotonicCount;

    internal readonly delegate* unmanaged<
        nuint,
        ulong> Stall;

    private readonly IntPtr _setWatchdogTimer;
    private readonly IntPtr _connectController;
    private readonly IntPtr _disconnectController;
    private readonly IntPtr _openProtocol;
    private readonly IntPtr _closeProtocol;
    private readonly IntPtr _openProtocolInformation;
    private readonly IntPtr _protocolsPerHandle;
    private readonly IntPtr _locateHandleBuffer;

    internal readonly delegate* unmanaged<
        EfiGuid*,
        void*,
        void**,
        ulong> LocateProtocol;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe readonly struct EfiSystemTable
{
    internal readonly EfiTableHeader Header;
    internal readonly char* FirmwareVendor;
    internal readonly uint FirmwareRevision;

    internal readonly EfiHandle ConsoleInHandle;
    internal readonly void* ConsoleIn;

    internal readonly EfiHandle ConsoleOutHandle;
    internal readonly EfiSimpleTextOutputProtocol* ConsoleOut;

    internal readonly EfiHandle StandardErrorHandle;
    internal readonly EfiSimpleTextOutputProtocol* StandardError;

    internal readonly void* RuntimeServices;
    internal readonly EfiBootServices* BootServices;

    internal readonly nuint NumberOfTableEntries;
    internal readonly EfiConfigurationTable* ConfigurationTable;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe readonly struct EfiConfigurationTable
{
    internal readonly EfiGuid VendorGuid;
    internal readonly void* VendorTable;
}

[StructLayout(LayoutKind.Sequential)]
internal readonly struct EfiMemoryDescriptor
{
    internal readonly uint Type;
    internal readonly uint Padding;
    internal readonly ulong PhysicalStart;
    internal readonly ulong VirtualStart;
    internal readonly ulong NumberOfPages;
    internal readonly ulong Attribute;
}

[StructLayout(LayoutKind.Sequential)]
internal readonly struct EfiPixelBitmask
{
    internal readonly uint RedMask;
    internal readonly uint GreenMask;
    internal readonly uint BlueMask;
    internal readonly uint ReservedMask;
}

[StructLayout(LayoutKind.Sequential)]
internal readonly struct EfiGraphicsOutputModeInformation
{
    internal readonly uint Version;
    internal readonly uint HorizontalResolution;
    internal readonly uint VerticalResolution;
    internal readonly uint PixelFormat;
    internal readonly EfiPixelBitmask PixelInformation;
    internal readonly uint PixelsPerScanLine;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe readonly struct EfiGraphicsOutputProtocolMode
{
    internal readonly uint MaxMode;
    internal readonly uint Mode;
    internal readonly EfiGraphicsOutputModeInformation* Info;
    internal readonly nuint SizeOfInfo;
    internal readonly ulong FrameBufferBase;
    internal readonly nuint FrameBufferSize;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe readonly struct EfiGraphicsOutputProtocol
{
    private readonly IntPtr _queryMode;
    private readonly IntPtr _setMode;
    private readonly IntPtr _blt;
    internal readonly EfiGraphicsOutputProtocolMode* Mode;
}

#endregion

#region Defender boot protocol

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct BootInfo
{
    internal ulong Signature;
    internal uint Version;
    internal uint StructureSize;

    internal EfiMemoryDescriptor* MemoryMap;
    internal nuint MemoryMapSize;
    internal nuint MemoryMapKey;
    internal nuint MemoryDescriptorSize;
    internal uint MemoryDescriptorVersion;
    internal uint MemoryDescriptorCount;
    internal ulong ConventionalMemoryBytes;

    internal ulong FramebufferBase;
    internal nuint FramebufferSize;
    internal uint FramebufferWidth;
    internal uint FramebufferHeight;
    internal uint PixelsPerScanLine;
    internal uint PixelFormat;

    internal void* AcpiRsdp;
    internal uint AcpiRevision;
    internal uint Reserved;

    internal ulong KernelPhysicalBase;
    internal ulong KernelPreferredBase;
    internal nuint KernelImageSize;
    internal ulong KernelEntry;

    internal ulong KernelStackAllocationBase;
    internal ulong KernelStackBase;
    internal ulong KernelStackTop;
    internal nuint KernelStackSize;

    internal uint KernelPayloadCrc32;
    internal uint KernelImageVersion;
    internal ulong KernelFlags;

    internal ulong RuntimeThunkPage;
    internal ulong HandoffThunk;
    internal ulong PortOut8Thunk;
    internal ulong PortIn8Thunk;
    internal ulong PortOut32Thunk;
    internal ulong PortIn32Thunk;
    internal ulong CpuHaltThunk;
    internal ulong ReadCr3Thunk;
    internal ulong WriteCr3Thunk;
    internal ulong InvalidatePageThunk;
    internal ulong DisableInterruptsThunk;
    internal ulong EnableInterruptsThunk;
    internal ulong ReadCr2Thunk;
    internal ulong LoadGdtThunk;
    internal ulong LoadIdtThunk;
    internal ulong LoadTaskRegisterThunk;
    internal ulong ReadRflagsThunk;
    internal ulong WaitForInterruptThunk;
    internal ulong WriteMsrThunk;
    internal ulong ReadMsrThunk;
    internal ulong EnterUserModeThunk;
    internal ulong InitializeCpuStateThunk;
    internal ulong ApTrampolinePage;
    internal ulong ExceptionStubBase;
    internal uint ExceptionStubStride;
    internal uint CpuAbiVersion;
    internal ulong EarlyMicrocodeAddress;
    internal uint EarlyMicrocodeBytes;
    internal uint EarlyMicrocodeRevision;
    internal uint EarlyMicrocodeStatus;
    internal uint EarlyMicrocodeReserved;
    internal uint EarlyMicrocodeCatalogVersion;
    internal ulong EarlyMicrocodeCatalogGeneration;
    internal byte EarlyMicrocodeVendor;
    internal byte EarlyMicrocodeMeasured;
    internal ushort EarlyMicrocodeFlags;
    internal uint EarlyMicrocodeCpuSignature;
    internal uint EarlyMicrocodePlatform;
    internal uint EarlyMicrocodeRequestedRevision;
    internal uint EarlyMicrocodeRevisionBefore;
    internal uint EarlyMicrocodeRevisionAfter;
    internal fixed byte EarlyMicrocodeDigest[32];

    // v12: boot-owned immutable RGB565 splash image loaded before ExitBootServices.
    internal ulong SplashImageAddress;
    internal uint SplashImageBytes;
    internal uint SplashImageWidth;
    internal uint SplashImageHeight;
    internal uint SplashImageFormat;
    internal uint SplashImageReserved;

    // v13: immutable EFI-loader TLS service image and pinned trust roots.
    internal ulong TlsImageAddress;
    internal uint TlsImageBytes;
    internal uint TlsImageReserved;
    internal ulong TlsRootsAddress;
    internal uint TlsRootsBytes;
    internal uint TlsRootsReserved;
}

internal unsafe struct MemoryMapResult
{
    internal EfiMemoryDescriptor* Buffer;
    internal nuint MapSize;
    internal nuint MapKey;
    internal nuint DescriptorSize;
    internal uint DescriptorVersion;
    internal nuint BufferCapacity;
}

#endregion

internal static unsafe partial class Program
{
    private const ulong EfiSuccess = 0;
    private const ulong EfiInvalidParameter = 0x8000000000000002UL;
    private const ulong EfiBufferTooSmall = 0x8000000000000005UL;

    private const ulong EfiSystemTableSignature = 0x5453595320494249UL;
    private const ulong EfiBootServicesSignature = 0x56524553544F4F42UL;

    private const uint EfiLoaderCode = 1;
    private const uint EfiLoaderData = 2;
    private const uint EfiConventionalMemory = 7;
    private const uint AllocateAnyPages = 0;
    private const uint AllocateMaxAddress = 1;

    private const ulong PageSize = 4096;
    private const ulong BootInfoSignature = 0x5245444E45464544UL;
    private const uint BootInfoVersion = 13;

    private const nuint HexBufferCharacterCount = 17;
    private const nuint DecimalBufferCharacterCount = 32;

    // Firmware-pool-backed scratch buffers avoid protected local arrays and
    // keep the firmware image independent from the Windows C runtime.
    private static char* s_hexBuffer;
    private static char* s_decimalBuffer;

    private static readonly EfiGuid GraphicsOutputProtocolGuid =
        new EfiGuid(
            0x9042A9DE,
            0x23DC,
            0x4A38,
            0x6A5180D0DE7AFB96UL);

    private static readonly EfiGuid Acpi20TableGuid =
        new EfiGuid(
            0x8868E871,
            0xE4F1,
            0x11D3,
            0x81883CC7800022BCUL);

    private static readonly EfiGuid Acpi10TableGuid =
        new EfiGuid(
            0xEB9D2D30,
            0x2D88,
            0x11D3,
            0x4DC13F279000169AUL);

    private static void Main() { }

    [System.Runtime.RuntimeExport("EfiMain")]
    private static ulong EfiMain(
        EfiHandle imageHandle,
        EfiSystemTable* systemTable)
    {
        if (!ValidateSystemTable(systemTable))
        {
            return EfiInvalidParameter;
        }

        ulong bufferStatus = InitializeFormattingBuffers(
            systemTable->BootServices);

        if (IsError(bufferStatus))
        {
            return bufferStatus;
        }

        ClearScreen(systemTable);
        PrintBanner(systemTable);
        WriteLine(systemTable, "[ OK ] Runtime-less C# NativeAOT started.");
        WriteLine(systemTable, "[ OK ] UEFI system table validated.");
        WriteLine(systemTable, "[ OK ] Boot Services table validated.");

        BootInfo* bootInfo = AllocateBootInfo(systemTable->BootServices);
        if (bootInfo == null)
        {
            WriteLine(systemTable, "[FAIL] BootInfo page allocation failed.");
            Halt();
        }

        MemoryMapResult memoryMap;
        ulong status = AcquireMemoryMap(
            systemTable->BootServices,
            &memoryMap);

        if (IsError(status))
        {
            WriteStatus(systemTable, "[FAIL] GetMemoryMap: ", status);
            Halt();
        }

        InitializeBootInfo(bootInfo, &memoryMap);
        AnalyzeMemoryMap(bootInfo);

        WriteLine(systemTable, "[ OK ] UEFI memory map acquired.");
        WriteUnsigned(
            systemTable,
            "[INFO] Memory descriptors: ",
            bootInfo->MemoryDescriptorCount);
        WriteMiB(
            systemTable,
            "[INFO] Conventional memory: ",
            bootInfo->ConventionalMemoryBytes);
        WriteUnsigned(
            systemTable,
            "[INFO] Descriptor size: ",
            (ulong)bootInfo->MemoryDescriptorSize);

        status = DiscoverFramebuffer(systemTable->BootServices, bootInfo);
        if (IsError(status))
        {
            WriteStatus(systemTable, "[WARN] GOP unavailable: ", status);
        }
        else
        {
            WriteLine(systemTable, "[ OK ] Graphics Output Protocol located.");
            WriteResolution(
                systemTable,
                bootInfo->FramebufferWidth,
                bootInfo->FramebufferHeight);
        }

        if (DiscoverAcpi(systemTable, bootInfo))
        {
            WriteLine(systemTable, "[ OK ] ACPI RSDP located and validated.");
            WriteUnsigned(
                systemTable,
                "[INFO] ACPI revision: ",
                bootInfo->AcpiRevision);
        }
        else
        {
            WriteLine(systemTable, "[WARN] Valid ACPI RSDP was not found.");
        }

        WriteLine(systemTable, "[ OK ] BootInfo v12 initialized.");
        WriteHex(
            systemTable,
            "[INFO] BootInfo address: 0x",
            (ulong)bootInfo);

        status = LoadDefenderKernel(
            imageHandle,
            systemTable,
            bootInfo);

        if (IsError(status))
        {
            WriteStatus(systemTable, "[FAIL] Kernel loader: ", status);
            Halt();
        }

        WriteLine(systemTable, "[ OK ] FUSION OS kernel package validated.");
        WriteHex(systemTable, "[INFO] Kernel base: 0x", bootInfo->KernelPhysicalBase);
        WriteHex(systemTable, "[INFO] Kernel entry: 0x", bootInfo->KernelEntry);
        WriteUnsigned(systemTable, "[INFO] Kernel image bytes: ", (ulong)bootInfo->KernelImageSize);
        WriteHex(systemTable, "[INFO] Kernel stack top: 0x", bootInfo->KernelStackTop);
        status = PrepareRuntimeThunks(systemTable->BootServices, bootInfo);
        if (IsError(status))
        {
            WriteStatus(systemTable, "[FAIL] Runtime thunk setup: ", status);
            Halt();
        }

        WriteLine(systemTable, "[ OK ] Runtime handoff and port-I/O thunks prepared.");
        bool microcodeApplied = TryStageAndApplyEarlyFirmware(imageHandle, systemTable, bootInfo);
        if (microcodeApplied)
        {
            WriteUnsigned(systemTable, "[ OK ] Early CPU microcode revision: ", bootInfo->EarlyMicrocodeRevision);
            WriteUnsigned(systemTable, "[INFO] Firmware catalog version: ", bootInfo->EarlyMicrocodeCatalogVersion);
        }
        else if (bootInfo->EarlyMicrocodeStatus == 2 || bootInfo->EarlyMicrocodeStatus == 4)
        {
            WriteUnsigned(systemTable, "[INFO] No newer matching CPU microcode; current revision: ", bootInfo->EarlyMicrocodeRevision);
        }
        else
        {
            WriteUnsigned(systemTable, "[WARN] Early firmware status: ", bootInfo->EarlyMicrocodeStatus);
        }
        status = PrepareApplicationProcessorTrampoline(systemTable->BootServices, bootInfo);
        if (IsError(status))
        {
            WriteStatus(systemTable, "[FAIL] AP trampoline reservation: ", status);
            Halt();
        }
        WriteHex(systemTable, "[ OK ] AP startup trampoline reserved at: 0x", bootInfo->ApTrampolinePage);
        WriteLine(systemTable, "[BOOT] Acquiring final memory map and exiting UEFI...");

        status = ExitFirmwareAndEnterKernel(
            imageHandle,
            systemTable,
            bootInfo);

        // This point is reachable only when ExitBootServices fails.
        WriteStatus(systemTable, "[FAIL] Firmware handoff: ", status);
        Halt();
        return status;
    }

    private static bool ValidateSystemTable(EfiSystemTable* systemTable)
    {
        return systemTable != null &&
            systemTable->Header.Signature == EfiSystemTableSignature &&
            systemTable->ConsoleOut != null &&
            systemTable->ConsoleOut->OutputString != null &&
            systemTable->BootServices != null &&
            systemTable->BootServices->Header.Signature ==
                EfiBootServicesSignature &&
            systemTable->BootServices->AllocatePages != null &&
            systemTable->BootServices->AllocatePool != null &&
            systemTable->BootServices->GetMemoryMap != null &&
            systemTable->BootServices->ExitBootServices != null &&
            systemTable->BootServices->LocateProtocol != null;
    }

    private static ulong InitializeFormattingBuffers(
        EfiBootServices* services)
    {
        void* allocation = null;
        nuint bytes =
            (HexBufferCharacterCount + DecimalBufferCharacterCount) *
            (nuint)sizeof(char);

        ulong status = services->AllocatePool(
            EfiLoaderData,
            bytes,
            &allocation);

        if (IsError(status))
        {
            return status;
        }

        if (allocation == null)
        {
            return 0x8000000000000009UL;
        }

        ZeroMemory((byte*)allocation, bytes);
        s_hexBuffer = (char*)allocation;
        s_decimalBuffer = s_hexBuffer + HexBufferCharacterCount;
        return EfiSuccess;
    }

    private static BootInfo* AllocateBootInfo(EfiBootServices* services)
    {
        ulong address = 0;
        ulong status = services->AllocatePages(
            AllocateAnyPages,
            EfiLoaderData,
            1,
            &address);

        if (IsError(status) || address == 0)
        {
            return null;
        }

        ZeroMemory((byte*)address, (nuint)PageSize);
        return (BootInfo*)address;
    }

    private static ulong AcquireMemoryMap(
        EfiBootServices* services,
        MemoryMapResult* result)
    {
        ZeroMemory((byte*)result, (nuint)sizeof(MemoryMapResult));

        nuint requiredSize = 0;
        nuint mapKey = 0;
        nuint descriptorSize = 0;
        uint descriptorVersion = 0;

        ulong status = services->GetMemoryMap(
            &requiredSize,
            null,
            &mapKey,
            &descriptorSize,
            &descriptorVersion);

        if (status != EfiBufferTooSmall || descriptorSize == 0)
        {
            return status;
        }

        nuint slack = descriptorSize * 16;
        nuint allocationSize = requiredSize + slack;
        void* buffer = null;

        status = services->AllocatePool(
            EfiLoaderData,
            allocationSize,
            &buffer);

        if (IsError(status))
        {
            return status;
        }

        if (buffer == null)
        {
            return 0x8000000000000009UL;
        }

        ZeroMemory((byte*)buffer, allocationSize);

        nuint actualSize = allocationSize;
        status = services->GetMemoryMap(
            &actualSize,
            (EfiMemoryDescriptor*)buffer,
            &mapKey,
            &descriptorSize,
            &descriptorVersion);

        if (IsError(status))
        {
            services->FreePool(buffer);
            return status;
        }

        result->Buffer = (EfiMemoryDescriptor*)buffer;
        result->MapSize = actualSize;
        result->MapKey = mapKey;
        result->DescriptorSize = descriptorSize;
        result->DescriptorVersion = descriptorVersion;
        result->BufferCapacity = allocationSize;
        return EfiSuccess;
    }

    private static void InitializeBootInfo(
        BootInfo* bootInfo,
        MemoryMapResult* memoryMap)
    {
        bootInfo->Signature = BootInfoSignature;
        bootInfo->Version = BootInfoVersion;
        bootInfo->StructureSize = (uint)sizeof(BootInfo);
        bootInfo->MemoryMap = memoryMap->Buffer;
        bootInfo->MemoryMapSize = memoryMap->MapSize;
        bootInfo->MemoryMapKey = memoryMap->MapKey;
        bootInfo->MemoryDescriptorSize = memoryMap->DescriptorSize;
        bootInfo->MemoryDescriptorVersion = memoryMap->DescriptorVersion;
    }

    private static void AnalyzeMemoryMap(BootInfo* bootInfo)
    {
        if (bootInfo->MemoryDescriptorSize == 0)
        {
            return;
        }

        nuint count =
            bootInfo->MemoryMapSize / bootInfo->MemoryDescriptorSize;

        if (count > (nuint)0xFFFFFFFFU)
        {
            count = (nuint)0xFFFFFFFFU;
        }

        bootInfo->MemoryDescriptorCount = (uint)count;

        ulong conventionalPages = 0;
        byte* descriptor = (byte*)bootInfo->MemoryMap;

        for (nuint index = 0; index < count; index++)
        {
            EfiMemoryDescriptor* current =
                (EfiMemoryDescriptor*)descriptor;

            if (current->Type == EfiConventionalMemory)
            {
                conventionalPages += current->NumberOfPages;
            }

            descriptor += bootInfo->MemoryDescriptorSize;
        }

        bootInfo->ConventionalMemoryBytes = conventionalPages * PageSize;
    }

    private static ulong DiscoverFramebuffer(
        EfiBootServices* services,
        BootInfo* bootInfo)
    {
        EfiGraphicsOutputProtocol* graphics = null;
        EfiGuid guid = GraphicsOutputProtocolGuid;

        ulong status = services->LocateProtocol(
            &guid,
            null,
            (void**)&graphics);

        if (IsError(status))
        {
            return status;
        }

        if (graphics == null ||
            graphics->Mode == null ||
            graphics->Mode->Info == null)
        {
            return 0x800000000000000EUL;
        }

        EfiGraphicsOutputProtocolMode* mode = graphics->Mode;
        EfiGraphicsOutputModeInformation* info = mode->Info;

        bootInfo->FramebufferBase = mode->FrameBufferBase;
        bootInfo->FramebufferSize = mode->FrameBufferSize;
        bootInfo->FramebufferWidth = info->HorizontalResolution;
        bootInfo->FramebufferHeight = info->VerticalResolution;
        bootInfo->PixelsPerScanLine = info->PixelsPerScanLine;
        bootInfo->PixelFormat = info->PixelFormat;
        return EfiSuccess;
    }

    private static bool DiscoverAcpi(
        EfiSystemTable* systemTable,
        BootInfo* bootInfo)
    {
        void* acpi10 = null;

        for (nuint index = 0;
            index < systemTable->NumberOfTableEntries;
            index++)
        {
            EfiConfigurationTable* entry =
                systemTable->ConfigurationTable + index;

            if (GuidEquals(entry->VendorGuid, Acpi20TableGuid))
            {
                if (ValidateRsdp((byte*)entry->VendorTable, 2))
                {
                    bootInfo->AcpiRsdp = entry->VendorTable;
                    bootInfo->AcpiRevision = 2;
                    return true;
                }
            }
            else if (GuidEquals(entry->VendorGuid, Acpi10TableGuid))
            {
                acpi10 = entry->VendorTable;
            }
        }

        if (acpi10 != null && ValidateRsdp((byte*)acpi10, 1))
        {
            bootInfo->AcpiRsdp = acpi10;
            bootInfo->AcpiRevision = 1;
            return true;
        }

        return false;
    }

    private static bool ValidateRsdp(byte* rsdp, uint requestedRevision)
    {
        if (rsdp == null)
        {
            return false;
        }

        if (rsdp[0] != (byte)'R' ||
            rsdp[1] != (byte)'S' ||
            rsdp[2] != (byte)'D' ||
            rsdp[3] != (byte)' ' ||
            rsdp[4] != (byte)'P' ||
            rsdp[5] != (byte)'T' ||
            rsdp[6] != (byte)'R' ||
            rsdp[7] != (byte)' ')
        {
            return false;
        }

        if (!ChecksumIsZero(rsdp, 20))
        {
            return false;
        }

        byte revision = rsdp[15];
        if (revision < 2)
        {
            return requestedRevision < 2;
        }

        uint length = ReadUInt32(rsdp + 20);
        return length >= 36 && length <= 4096 && ChecksumIsZero(rsdp, length);
    }

    private static bool ChecksumIsZero(byte* data, uint length)
    {
        byte sum = 0;

        for (uint index = 0; index < length; index++)
        {
            sum = (byte)(sum + data[index]);
        }

        return sum == 0;
    }

    private static uint ReadUInt32(byte* data)
    {
        return (uint)(
            data[0] |
            ((uint)data[1] << 8) |
            ((uint)data[2] << 16) |
            ((uint)data[3] << 24));
    }

    private static bool GuidEquals(EfiGuid left, EfiGuid right)
    {
        return left.Data1 == right.Data1 &&
            left.Data2 == right.Data2 &&
            left.Data3 == right.Data3 &&
            left.Data4 == right.Data4;
    }

    private static bool IsError(ulong status)
    {
        return (status & 0x8000000000000000UL) != 0;
    }

    private static void ClearScreen(EfiSystemTable* systemTable)
    {
        if (systemTable->ConsoleOut->ClearScreen != null)
        {
            systemTable->ConsoleOut->ClearScreen(systemTable->ConsoleOut);
        }
    }

    private static void PrintBanner(EfiSystemTable* systemTable)
    {
        WriteLine(systemTable, "========================================");
        WriteLine(systemTable, "          FUSION OS BOOTLOADER");
        WriteLine(systemTable, "========================================");
        WriteLine(systemTable, "");
    }

    private static void WriteResolution(
        EfiSystemTable* systemTable,
        uint width,
        uint height)
    {
        Write(systemTable, "[INFO] Framebuffer: ");
        WriteDecimal(systemTable, width);
        Write(systemTable, " x ");
        WriteDecimal(systemTable, height);
        Write(systemTable, "\r\n");
    }

    private static void WriteMiB(
        EfiSystemTable* systemTable,
        string label,
        ulong bytes)
    {
        Write(systemTable, label);
        WriteDecimal(systemTable, bytes / (1024UL * 1024UL));
        Write(systemTable, " MiB\r\n");
    }

    private static void WriteUnsigned(
        EfiSystemTable* systemTable,
        string label,
        ulong value)
    {
        Write(systemTable, label);
        WriteDecimal(systemTable, value);
        Write(systemTable, "\r\n");
    }

    private static void WriteStatus(
        EfiSystemTable* systemTable,
        string label,
        ulong status)
    {
        Write(systemTable, label);
        WriteHex(systemTable, "0x", status);
    }

    private static void WriteHex(
        EfiSystemTable* systemTable,
        string label,
        ulong value)
    {
        Write(systemTable, label);

        char* buffer = s_hexBuffer;
        if (buffer == null)
        {
            WriteLine(systemTable, "<format-buffer-unavailable>");
            return;
        }

        for (int index = 0; index < 16; index++)
        {
            int shift = (15 - index) * 4;
            uint digit = (uint)((value >> shift) & 0xFUL);
            buffer[index] = digit < 10
                ? (char)('0' + digit)
                : (char)('A' + (digit - 10));
        }

        buffer[16] = '\0';
        systemTable->ConsoleOut->OutputString(
            systemTable->ConsoleOut,
            buffer);
        Write(systemTable, "\r\n");
    }

    private static void WriteDecimal(
        EfiSystemTable* systemTable,
        ulong value)
    {
        char* buffer = s_decimalBuffer;
        if (buffer == null)
        {
            return;
        }

        int position = 31;
        buffer[position] = '\0';

        if (value == 0)
        {
            buffer[--position] = '0';
        }
        else
        {
            while (value != 0 && position > 0)
            {
                ulong digit = value % 10;
                value /= 10;
                buffer[--position] = (char)('0' + digit);
            }
        }

        systemTable->ConsoleOut->OutputString(
            systemTable->ConsoleOut,
            buffer + position);
    }

    private static void WriteLine(
        EfiSystemTable* systemTable,
        string text)
    {
        Write(systemTable, text);
        Write(systemTable, "\r\n");
    }

    private static void Write(
        EfiSystemTable* systemTable,
        string text)
    {
        fixed (char* pointer = text)
        {
            systemTable->ConsoleOut->OutputString(
                systemTable->ConsoleOut,
                pointer);
        }
    }

    private static void ZeroMemory(byte* destination, nuint byteCount)
    {
        for (nuint index = 0; index < byteCount; index++)
        {
            destination[index] = 0;
        }
    }

    private static void Halt()
    {
        while (true) { }
    }
}
