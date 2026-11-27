using System;
using System.Runtime.InteropServices;

internal enum ModernVirtioFailureCode : byte
{
    None = 0,
    InvalidDevice = 1,
    BarMapping = 2,
    PciCommand = 3,
    CapabilityLayout = 4,
    ResetTimeout = 5,
    VersionFeatureMissing = 6,
    FeatureNegotiationRejected = 7,
    QueueAlreadyEnabled = 8,
    QueueUnavailable = 9,
    QueueMemoryAllocation = 10,
    QueueEnableRejected = 11,
    NotifyRangeInvalid = 12,
    CapacityUnstable = 13,
    CapacityZero = 14,
    DriverOkRejected = 15,
    SectorReadVerification = 16
}

internal enum ModernVirtioCapabilityFailureCode : byte
{
    None = 0,
    CapabilityPointerMissing = 1,
    CapabilityChainMalformed = 2,
    RequiredBarUnavailable = 3,
    CapabilityRangeInvalid = 4,
    CapabilityMappingFailed = 5,
    CommonConfigurationMissing = 6,
    NotifyConfigurationMissing = 7,
    DeviceConfigurationMissing = 8
}

internal static unsafe class ModernVirtioBlock
{
    private const byte StatusAcknowledge = 1;
    private const byte StatusDriver = 2;
    private const byte StatusDriverOk = 4;
    private const byte StatusFeaturesOk = 8;
    private const byte StatusDeviceNeedsReset = 64;
    private const byte StatusFailed = 128;
    private const ushort DescriptorNext = 1;
    private const ushort DescriptorWrite = 2;
    private const uint RequestRead = 0;
    private const uint RequestWrite = 1;
    private const uint RequestFlush = 4;
    private const uint FeatureFlush = 1U << 9;
    private const uint FeatureVersion1 = 1U << 0; // feature word 1 => bit 32.
    private const uint MaximumTransferSectors = 64;
    private const int MaximumTransferBytes = 64 * 512;
    private const int RequestHeaderBytes = 16;
    private const int RequestPayloadOffset = 64;
    private const int RequestStatusOffset = RequestPayloadOffset + MaximumTransferBytes;
    private const int RequestBytes = RequestStatusOffset + 1;
    private const byte CommonConfiguration = 1;
    private const byte NotifyConfiguration = 2;
    private const byte DeviceConfiguration = 4;
    private const uint MaximumCapabilityLength = 0x04000000U;

    private static byte* s_common;
    private static byte* s_notify;
    private static byte* s_device;
    private static uint s_notifyLength;
    private static uint s_notifyMultiplier;
    private static ushort s_queueSize;
    private static byte* s_ring;
    private static ulong s_ringPhysical;
    private static int s_ringPages;
    private static VirtQueueDescriptor* s_descriptors;
    private static ushort* s_available;
    private static ushort* s_used;
    private static ushort s_lastUsed;
    private static ushort s_notifyOffset;
    private static byte* s_request;
    private static ulong s_requestPhysical;
    private static int s_requestPages;
    private static ulong s_capacitySectors;
    private static bool s_supportsFlush;
    private static bool s_ready;
    private static bool s_attempted;
    private static ModernVirtioFailureCode s_lastFailure;
    private static DefenderBootProgressStage s_lastFailureStage;
    private static ModernVirtioCapabilityFailureCode s_lastCapabilityFailure;
    private static byte s_lastCapabilityListOffset;
    private static byte s_lastCapabilityType;
    private static byte s_lastCapabilityBar;
    private static uint s_lastCapabilityOffset;
    private static uint s_lastCapabilityLength;
    private static ulong s_lastCapabilityBarBase;
    private static ulong s_lastCapabilityBarLength;
    private static KernelMutex s_ioMutex;

    internal static bool IsReady => s_ready;
    internal static ulong CapacitySectors => s_capacitySectors;
    internal static uint SectorSize => 512;
    internal static bool SupportsFlush => s_supportsFlush;
    internal static bool Attempted => s_attempted;
    internal static ModernVirtioFailureCode LastFailure => s_lastFailure;
    internal static DefenderBootProgressStage LastFailureStage => s_lastFailureStage;
    internal static ModernVirtioCapabilityFailureCode LastCapabilityFailure => s_lastCapabilityFailure;

    internal static bool Initialize(KernelDevice* device)
    {
        s_attempted = true;
        Shutdown();
        s_lastFailure = ModernVirtioFailureCode.None;
        s_lastFailureStage = DefenderBootProgressStage.VirtioModernMap;
        ResetCapabilityFailure();

        if (device == null || device->Pci.VendorId != 0x1AF4 || device->Pci.DeviceId != 0x1042)
            return Fail(ModernVirtioFailureCode.InvalidDevice, DefenderBootProgressStage.VirtioModernMap);

        Kernel.ConsoleWrite("[VIRTIO] Probing PCI function ");
        WritePciAddress(device->Pci.Address);
        Kernel.ConsoleWriteLine("");
        Kernel.ReportBootProgress(63, DefenderBootProgressStage.VirtioModernMap);
        if (!PlatformManager.EnablePciMemoryAndBusMaster(device->Pci.Address))
            return Fail(ModernVirtioFailureCode.PciCommand, DefenderBootProgressStage.VirtioModernMap);
        if (!ResolveAndMapCapabilities(&device->Pci))
            return Fail(ModernVirtioFailureCode.CapabilityLayout, DefenderBootProgressStage.VirtioModernMap);

        Kernel.ReportBootProgress(63, DefenderBootProgressStage.VirtioModernReset);
        Write8(s_common + 0x14, 0);
        uint resetSpins = 0;
        while (Read8(s_common + 0x14) != 0)
        {
            if (++resetSpins > 1000000U)
                return Fail(ModernVirtioFailureCode.ResetTimeout, DefenderBootProgressStage.VirtioModernReset);
            if ((resetSpins & 0x3FFFFU) == 0) Kernel.ReportBootHeartbeat();
            if (SpinLock.CpuPauseThunk != null) SpinLock.CpuPauseThunk();
        }
        Write8(s_common + 0x14, StatusAcknowledge);
        Write8(s_common + 0x14, StatusAcknowledge | StatusDriver);

        Kernel.ReportBootProgress(63, DefenderBootProgressStage.VirtioModernFeatures);
        Write32(s_common + 0x00, 1);
        uint highFeatures = Read32(s_common + 0x04);
        if ((highFeatures & FeatureVersion1) == 0)
            return Fail(ModernVirtioFailureCode.VersionFeatureMissing, DefenderBootProgressStage.VirtioModernFeatures);
        Write32(s_common + 0x00, 0);
        uint lowFeatures = Read32(s_common + 0x04);
        uint acceptedLow = lowFeatures & FeatureFlush;
        s_supportsFlush = (acceptedLow & FeatureFlush) != 0;
        Write32(s_common + 0x08, 0);
        Write32(s_common + 0x0C, acceptedLow);
        Write32(s_common + 0x08, 1);
        Write32(s_common + 0x0C, FeatureVersion1);

        byte status = (byte)(StatusAcknowledge | StatusDriver | StatusFeaturesOk);
        Write8(s_common + 0x14, status);
        byte featureStatus = Read8(s_common + 0x14);
        if ((featureStatus & StatusFeaturesOk) == 0 ||
            (featureStatus & (StatusFailed | StatusDeviceNeedsReset)) != 0)
            return Fail(ModernVirtioFailureCode.FeatureNegotiationRejected,
                DefenderBootProgressStage.VirtioModernFeatures);

        Kernel.ReportBootProgress(63, DefenderBootProgressStage.VirtioModernQueue);
        Write16(s_common + 0x16, 0);
        if (Read16(s_common + 0x1C) != 0)
            return Fail(ModernVirtioFailureCode.QueueAlreadyEnabled,
                DefenderBootProgressStage.VirtioModernQueue);
        ushort offered = Read16(s_common + 0x18);
        if (offered < 8)
            return Fail(ModernVirtioFailureCode.QueueUnavailable,
                DefenderBootProgressStage.VirtioModernQueue);
        s_queueSize = offered > 128 ? (ushort)128 : offered;
        Write16(s_common + 0x18, s_queueSize);
        if (Read16(s_common + 0x18) != s_queueSize)
            return Fail(ModernVirtioFailureCode.QueueUnavailable,
                DefenderBootProgressStage.VirtioModernQueue);

        int descriptorBytes = s_queueSize * 16;
        int availableOffset = descriptorBytes;
        int availableBytes = 4 + s_queueSize * 2;
        int usedOffset = Align(availableOffset + availableBytes, 4);
        int usedBytes = 4 + s_queueSize * 8;
        int ringBytes = usedOffset + usedBytes;
        s_ringPages = (ringBytes + 4095) / 4096;
        s_ring = (byte*)DmaAllocator.AllocatePages(s_ringPages, out s_ringPhysical);
        if (s_ring == null)
            return Fail(ModernVirtioFailureCode.QueueMemoryAllocation,
                DefenderBootProgressStage.VirtioModernQueue);
        s_descriptors = (VirtQueueDescriptor*)s_ring;
        s_available = (ushort*)(s_ring + availableOffset);
        s_used = (ushort*)(s_ring + usedOffset);

        s_requestPages = (RequestBytes + 4095) / 4096;
        s_request = (byte*)DmaAllocator.AllocatePages(s_requestPages, out s_requestPhysical);
        if (s_request == null)
            return Fail(ModernVirtioFailureCode.QueueMemoryAllocation,
                DefenderBootProgressStage.VirtioModernQueue);
        Zero(s_ring, s_ringPages * 4096);
        Zero(s_request, s_requestPages * 4096);

        // PCI transport permits each half of a 64-bit field to be written with
        // a naturally aligned 32-bit access while the queue is disabled.
        Write64(s_common + 0x20, s_ringPhysical);
        Write64(s_common + 0x28, s_ringPhysical + (ulong)availableOffset);
        Write64(s_common + 0x30, s_ringPhysical + (ulong)usedOffset);
        s_notifyOffset = Read16(s_common + 0x1E);
        ulong notifyByteOffset = (ulong)s_notifyOffset * s_notifyMultiplier;
        if (notifyByteOffset > uint.MaxValue || notifyByteOffset + 2UL > s_notifyLength)
            return Fail(ModernVirtioFailureCode.NotifyRangeInvalid,
                DefenderBootProgressStage.VirtioModernQueue);
        Write16(s_common + 0x1C, 1);
        if (Read16(s_common + 0x1C) != 1)
            return Fail(ModernVirtioFailureCode.QueueEnableRejected,
                DefenderBootProgressStage.VirtioModernQueue);

        Kernel.ReportBootProgress(63, DefenderBootProgressStage.VirtioModernCapacity);
        ulong capacity = 0;
        bool stableConfiguration = false;
        for (int attempt = 0; attempt < 1024; attempt++)
        {
            byte generationBefore = Read8(s_common + 0x15);
            capacity = Read64(s_device);
            byte generationAfter = Read8(s_common + 0x15);
            if (generationBefore == generationAfter)
            {
                stableConfiguration = true;
                break;
            }
        }
        if (!stableConfiguration)
            return Fail(ModernVirtioFailureCode.CapacityUnstable,
                DefenderBootProgressStage.VirtioModernCapacity);
        if (capacity == 0)
            return Fail(ModernVirtioFailureCode.CapacityZero,
                DefenderBootProgressStage.VirtioModernCapacity);
        s_capacitySectors = capacity;
        s_lastUsed = ReadShared16(s_used + 1);

        status = (byte)(StatusAcknowledge | StatusDriver | StatusFeaturesOk | StatusDriverOk);
        Write8(s_common + 0x14, status);
        byte finalStatus = Read8(s_common + 0x14);
        if ((finalStatus & StatusDriverOk) == 0 ||
            (finalStatus & (StatusFailed | StatusDeviceNeedsReset)) != 0)
            return Fail(ModernVirtioFailureCode.DriverOkRejected,
                DefenderBootProgressStage.VirtioModernCapacity);

        s_ready = true;
        Kernel.ReportBootProgress(63, DefenderBootProgressStage.VirtioModernReadTest);
        // Verify the complete queue/notification/DMA path before publishing the
        // device as the primary disk. The destination uses otherwise unused
        // space in the dedicated request page, avoiding a second allocation.
        if (!Transfer(RequestRead, 0, 1, s_request + RequestPayloadOffset + 512))
            return Fail(ModernVirtioFailureCode.SectorReadVerification,
                DefenderBootProgressStage.VirtioModernReadTest);

        s_lastFailure = ModernVirtioFailureCode.None;
        return true;
    }

    internal static void Shutdown()
    {
        if (s_common != null) Write8(s_common + 0x14, 0);
        if (s_requestPhysical != 0 && s_requestPages > 0)
            DmaAllocator.FreePages(s_requestPhysical, s_requestPages);
        if (s_ringPhysical != 0 && s_ringPages > 0) DmaAllocator.FreePages(s_ringPhysical, s_ringPages);
        s_common = null;
        s_notify = null;
        s_device = null;
        s_notifyLength = 0;
        s_notifyMultiplier = 0;
        s_ring = null;
        s_descriptors = null;
        s_available = null;
        s_used = null;
        s_request = null;
        s_ringPhysical = 0;
        s_requestPhysical = 0;
        s_requestPages = 0;
        s_ringPages = 0;
        s_queueSize = 0;
        s_capacitySectors = 0;
        s_supportsFlush = false;
        s_ready = false;
    }

    internal static bool ReadSector(ulong sector, void* destination) =>
        ReadSectors(sector, 1, destination);

    internal static bool ReadSectors(ulong sector, uint count, void* destination)
    {
        if (count == 0 || count > MaximumTransferSectors) return false;
        s_ioMutex.Acquire();
        bool result = Transfer(RequestRead, sector, count, destination);
        s_ioMutex.Release();
        return result;
    }

    internal static bool WriteSector(ulong sector, void* source)
    {
        s_ioMutex.Acquire();
        bool result = Transfer(RequestWrite, sector, 1, source);
        s_ioMutex.Release();
        return result;
    }

    internal static bool Flush()
    {
        if (!s_supportsFlush) return false;
        s_ioMutex.Acquire();
        bool result = Transfer(RequestFlush, 0, 0, null);
        s_ioMutex.Release();
        return result;
    }

    [UnmanagedCallersOnly]
    internal static bool ReadSectorThunk(ulong sector, void* destination) => ReadSector(sector, destination);
    [UnmanagedCallersOnly]
    internal static bool ReadSectorsThunk(ulong sector, uint count, void* destination) =>
        ReadSectors(sector, count, destination);
    [UnmanagedCallersOnly]
    internal static bool WriteSectorThunk(ulong sector, void* source) => WriteSector(sector, source);
    [UnmanagedCallersOnly]
    internal static bool FlushThunk() => Flush();

    private static bool Transfer(uint type, ulong sector, uint sectorCount, void* buffer)
    {
        bool flush = type == RequestFlush;
        bool write = type == RequestWrite;
        if (!s_ready) return false;
        if (!flush)
        {
            if (buffer == null || sectorCount == 0 || sectorCount > MaximumTransferSectors ||
                sector >= s_capacitySectors || (ulong)sectorCount > s_capacitySectors - sector)
                return false;
        }
        uint transferBytes = sectorCount * 512U;
        byte* request = s_request;
        Zero(request, RequestHeaderBytes);
        Write32(request, type);
        Write64(request + 8, flush ? 0 : sector);
        byte* data = request + RequestPayloadOffset;
        byte* result = request + RequestStatusOffset;
        *result = 0xFF;
        if (write) Copy(data, buffer, (int)transferBytes);

        s_descriptors[0].Address = s_requestPhysical;
        s_descriptors[0].Length = RequestHeaderBytes;
        s_descriptors[0].Flags = DescriptorNext;
        s_descriptors[0].Next = flush ? (ushort)2 : (ushort)1;
        if (!flush)
        {
            s_descriptors[1].Address = s_requestPhysical + RequestPayloadOffset;
            s_descriptors[1].Length = transferBytes;
            s_descriptors[1].Flags = (ushort)(DescriptorNext | (write ? 0 : DescriptorWrite));
            s_descriptors[1].Next = 2;
        }
        s_descriptors[2].Address = s_requestPhysical + RequestStatusOffset;
        s_descriptors[2].Length = 1;
        s_descriptors[2].Flags = DescriptorWrite;
        s_descriptors[2].Next = 0;

        ushort availableIndex = ReadShared16(s_available + 1);
        ushort* ring = s_available + 2;
        ring[availableIndex % s_queueSize] = 0;
        MemoryBarrier();
        WriteShared16(s_available + 1, (ushort)(availableIndex + 1));
        MemoryBarrier();
        byte* notifyAddress = s_notify + (nuint)((ulong)s_notifyOffset * s_notifyMultiplier);
        Write16(notifyAddress, 0);

        uint spins = 0;
        while (ReadShared16(s_used + 1) == s_lastUsed)
        {
            if (++spins > 2000000U) return false;
            if ((spins & 0x3FFFFU) == 0) Kernel.ReportBootHeartbeat();
            if (SpinLock.CpuPauseThunk != null) SpinLock.CpuPauseThunk();
        }
        MemoryBarrier();
        s_lastUsed = ReadShared16(s_used + 1);
        if (ReadShared8(result) != 0) return false;
        if (!flush && !write) Copy(buffer, data, (int)transferBytes);
        return true;
    }

    private static bool ResolveAndMapCapabilities(PciDeviceDescriptor* descriptor)
    {
        if (descriptor == null) return false;
        s_common = null;
        s_notify = null;
        s_device = null;
        s_notifyLength = 0;
        s_notifyMultiplier = 0;

        byte offset = (byte)(PlatformManager.ReadPci32(descriptor->Address, 0x34) & 0xFCU);
        if (offset < 0x40)
        {
            SetCapabilityFailure(ModernVirtioCapabilityFailureCode.CapabilityPointerMissing,
                offset, 0, 0xFF, 0, 0, 0, 0);
            return false;
        }

        ulong visited = 0;
        bool chainTerminated = false;
        for (int count = 0; count < 48 && offset >= 0x40; count++)
        {
            int bit = (offset >> 2) & 63;
            ulong mask = 1UL << bit;
            if ((visited & mask) != 0)
            {
                SetCapabilityFailure(ModernVirtioCapabilityFailureCode.CapabilityChainMalformed,
                    offset, 0, 0xFF, 0, 0, 0, 0);
                break;
            }
            visited |= mask;

            byte id = PlatformManager.ReadPci8(descriptor->Address, offset);
            byte next = PlatformManager.ReadPci8(descriptor->Address, (ushort)(offset + 1));
            if (id == 0xFF)
            {
                SetCapabilityFailure(ModernVirtioCapabilityFailureCode.CapabilityChainMalformed,
                    offset, 0, 0xFF, 0, 0, 0, 0);
                break;
            }

            if (id == PciCapabilities.VendorSpecific)
            {
                byte capLength = PlatformManager.ReadPci8(descriptor->Address, (ushort)(offset + 2));
                byte type = PlatformManager.ReadPci8(descriptor->Address, (ushort)(offset + 3));
                if (type == CommonConfiguration || type == NotifyConfiguration ||
                    type == DeviceConfiguration)
                {
                    byte bar = PlatformManager.ReadPci8(descriptor->Address, (ushort)(offset + 4));
                    uint regionOffset = PlatformManager.ReadPci32(descriptor->Address,
                        (ushort)(offset + 8));
                    uint regionLength = PlatformManager.ReadPci32(descriptor->Address,
                        (ushort)(offset + 12));
                    uint minimumLength = type == CommonConfiguration ? 0x38U :
                        type == DeviceConfiguration ? 8U : 2U;

                    byte* regionAddress = null;
                    if (capLength < 16 || (type == NotifyConfiguration && capLength < 20) ||
                        regionLength < minimumLength || regionLength > MaximumCapabilityLength ||
                        regionOffset > MaximumCapabilityLength - regionLength)
                    {
                        RememberCapabilityFailure(ModernVirtioCapabilityFailureCode.CapabilityRangeInvalid,
                            offset, type, bar, regionOffset, regionLength, 0, 0);
                    }
                    else if (TryMapCapabilityRegion(descriptor, offset, type, bar,
                        regionOffset, regionLength, out regionAddress))
                    {
                        if (type == CommonConfiguration && s_common == null)
                            s_common = regionAddress;
                        else if (type == DeviceConfiguration && s_device == null)
                            s_device = regionAddress;
                        else if (type == NotifyConfiguration && s_notify == null)
                        {
                            s_notify = regionAddress;
                            s_notifyLength = regionLength;
                            s_notifyMultiplier = PlatformManager.ReadPci32(descriptor->Address,
                                (ushort)(offset + 16));
                        }
                    }
                }
            }

            if (next == 0)
            {
                chainTerminated = true;
                break;
            }
            byte nextOffset = (byte)(next & 0xFC);
            if (nextOffset < 0x40)
            {
                SetCapabilityFailure(ModernVirtioCapabilityFailureCode.CapabilityChainMalformed,
                    offset, 0, 0xFF, 0, 0, 0, 0);
                break;
            }
            offset = nextOffset;
        }

        if (!chainTerminated && s_common == null && s_notify == null && s_device == null &&
            s_lastCapabilityFailure == ModernVirtioCapabilityFailureCode.None)
        {
            SetCapabilityFailure(ModernVirtioCapabilityFailureCode.CapabilityChainMalformed,
                offset, 0, 0xFF, 0, 0, 0, 0);
        }

        if (s_common == null)
        {
            if (s_lastCapabilityFailure == ModernVirtioCapabilityFailureCode.None)
                SetCapabilityFailure(ModernVirtioCapabilityFailureCode.CommonConfigurationMissing,
                    offset, CommonConfiguration, 0xFF, 0, 0, 0, 0);
            return false;
        }
        if (s_notify == null || s_notifyLength < 2)
        {
            if (s_lastCapabilityFailure == ModernVirtioCapabilityFailureCode.None)
                SetCapabilityFailure(ModernVirtioCapabilityFailureCode.NotifyConfigurationMissing,
                    offset, NotifyConfiguration, 0xFF, 0, 0, 0, 0);
            return false;
        }
        if (s_device == null)
        {
            if (s_lastCapabilityFailure == ModernVirtioCapabilityFailureCode.None)
                SetCapabilityFailure(ModernVirtioCapabilityFailureCode.DeviceConfigurationMissing,
                    offset, DeviceConfiguration, 0xFF, 0, 0, 0, 0);
            return false;
        }

        ResetCapabilityFailure();
        return true;
    }

    private static bool TryMapCapabilityRegion(PciDeviceDescriptor* descriptor,
        byte capabilityListOffset, byte type, byte bar, uint regionOffset,
        uint regionLength, out byte* regionAddress)
    {
        regionAddress = null;
        ulong barBase = 0;
        ulong barLength = 0;
        if (!TryResolveMemoryBar(descriptor, bar, out barBase, out barLength))
        {
            RememberCapabilityFailure(ModernVirtioCapabilityFailureCode.RequiredBarUnavailable,
                capabilityListOffset, type, bar, regionOffset, regionLength, barBase, barLength);
            return false;
        }

        ulong requiredEnd = (ulong)regionOffset + regionLength;
        if (requiredEnd > MaximumCapabilityLength || barBase > ulong.MaxValue - requiredEnd)
        {
            RememberCapabilityFailure(ModernVirtioCapabilityFailureCode.CapabilityRangeInvalid,
                capabilityListOffset, type, bar, regionOffset, regionLength, barBase, barLength);
            return false;
        }

        // BAR-size probing is advisory. Some OVMF/QEMU combinations expose the
        // correct capability table while destructive BAR sizing yields zero or
        // an unusable mask. The device-authored capability range is the minimum
        // aperture required by this driver, so map that bounded range directly.
        if (barLength == 0 || barLength < requiredEnd)
        {
            barLength = requiredEnd;
            descriptor->BarSizes[bar] = barLength;
        }

        ulong physical = barBase + regionOffset;
        ulong mappedVirtual;
        if (!Kernel.TryMapPhysicalMmio(physical, regionLength, out mappedVirtual))
        {
            RememberCapabilityFailure(ModernVirtioCapabilityFailureCode.CapabilityMappingFailed,
                capabilityListOffset, type, bar, regionOffset, regionLength, barBase, barLength);
            Kernel.WriteMmioMappingFailureToConsole();
            return false;
        }

        if (mappedVirtual != physical)
        {
            Kernel.ConsoleWrite("[VIRTIO] Capability MMIO physical=0x");
            Kernel.ConsoleWriteHex(physical);
            Kernel.ConsoleWrite(" virtual=0x");
            Kernel.ConsoleWriteHex(mappedVirtual);
            Kernel.ConsoleWriteLine("");
        }
        regionAddress = (byte*)(nuint)mappedVirtual;
        return true;
    }

    private static bool TryResolveMemoryBar(PciDeviceDescriptor* descriptor, byte bar,
        out ulong barBase, out ulong barLength)
    {
        barBase = 0;
        barLength = 0;
        if (descriptor == null || bar >= 6 || descriptor->BarTypes[bar] == 0xFF) return false;

        byte recordedType = descriptor->BarTypes[bar];
        ulong recordedBase = descriptor->Bars[bar];
        if ((recordedType == 2 || recordedType == 3) && recordedBase != 0)
        {
            barBase = recordedBase;
            barLength = descriptor->BarSizes[bar];
            return true;
        }

        ushort barOffset = (ushort)(0x10 + bar * 4);
        uint low = PlatformManager.ReadPci32(descriptor->Address, barOffset);
        if (low == 0 || low == 0xFFFFFFFFU || (low & 1U) != 0) return false;
        bool is64Bit = ((low >> 1) & 3U) == 2U;
        barBase = low & 0xFFFFFFF0U;
        byte resolvedType = 2;
        if (is64Bit)
        {
            if (bar >= 5) return false;
            uint high = PlatformManager.ReadPci32(descriptor->Address, (ushort)(barOffset + 4));
            if (high == 0xFFFFFFFFU) return false;
            barBase |= (ulong)high << 32;
            resolvedType = 3;
            descriptor->BarTypes[bar + 1] = 0xFF;
        }
        if (barBase == 0) return false;

        descriptor->Bars[bar] = barBase;
        descriptor->BarTypes[bar] = resolvedType;
        barLength = descriptor->BarSizes[bar];
        return true;
    }

    internal static void WriteCapabilityFailureToConsole()
    {
        Kernel.ConsoleWrite("[VIRTIO] Capability detail code: 0x");
        Kernel.ConsoleWriteHex((ulong)s_lastCapabilityFailure);
        Kernel.ConsoleWrite(" list=0x"); Kernel.ConsoleWriteHex(s_lastCapabilityListOffset);
        Kernel.ConsoleWrite(" type=0x"); Kernel.ConsoleWriteHex(s_lastCapabilityType);
        Kernel.ConsoleWrite(" bar=0x"); Kernel.ConsoleWriteHex(s_lastCapabilityBar);
        Kernel.ConsoleWrite(" offset=0x"); Kernel.ConsoleWriteHex(s_lastCapabilityOffset);
        Kernel.ConsoleWrite(" length=0x"); Kernel.ConsoleWriteHex(s_lastCapabilityLength);
        Kernel.ConsoleWrite(" base=0x"); Kernel.ConsoleWriteHex(s_lastCapabilityBarBase);
        Kernel.ConsoleWrite(" barLength=0x"); Kernel.ConsoleWriteHex(s_lastCapabilityBarLength);
        Kernel.ConsoleWriteLine("");
    }

    private static void ResetCapabilityFailure()
    {
        s_lastCapabilityFailure = ModernVirtioCapabilityFailureCode.None;
        s_lastCapabilityListOffset = 0;
        s_lastCapabilityType = 0;
        s_lastCapabilityBar = 0xFF;
        s_lastCapabilityOffset = 0;
        s_lastCapabilityLength = 0;
        s_lastCapabilityBarBase = 0;
        s_lastCapabilityBarLength = 0;
    }

    private static void RememberCapabilityFailure(ModernVirtioCapabilityFailureCode failure,
        byte listOffset, byte type, byte bar, uint regionOffset, uint regionLength,
        ulong barBase, ulong barLength)
    {
        if (s_lastCapabilityFailure != ModernVirtioCapabilityFailureCode.None) return;
        SetCapabilityFailure(failure, listOffset, type, bar, regionOffset,
            regionLength, barBase, barLength);
    }

    private static void SetCapabilityFailure(ModernVirtioCapabilityFailureCode failure,
        byte listOffset, byte type, byte bar, uint regionOffset, uint regionLength,
        ulong barBase, ulong barLength)
    {
        s_lastCapabilityFailure = failure;
        s_lastCapabilityListOffset = listOffset;
        s_lastCapabilityType = type;
        s_lastCapabilityBar = bar;
        s_lastCapabilityOffset = regionOffset;
        s_lastCapabilityLength = regionLength;
        s_lastCapabilityBarBase = barBase;
        s_lastCapabilityBarLength = barLength;
    }

    private static void WritePciAddress(PciAddress address)
    {
        Kernel.ConsoleWriteHex(address.Segment);
        Kernel.ConsoleWrite(":"); Kernel.ConsoleWriteHex(address.Bus);
        Kernel.ConsoleWrite(":"); Kernel.ConsoleWriteHex(address.Device);
        Kernel.ConsoleWrite("."); Kernel.ConsoleWriteHex(address.Function);
    }

    private static bool Fail(ModernVirtioFailureCode failure, DefenderBootProgressStage stage)
    {
        s_lastFailure = failure;
        s_lastFailureStage = stage;
        if (s_common != null)
            Write8(s_common + 0x14, (byte)(Read8(s_common + 0x14) | StatusFailed));
        Shutdown();
        return false;
    }

    private static int Align(int value, int alignment) => (value + alignment - 1) & ~(alignment - 1);
    private static byte Read8(byte* address) => Kernel.MmioRead8(address);
    private static ushort Read16(byte* address) => Kernel.MmioRead16(address);
    private static uint Read32(byte* address) => Kernel.MmioRead32(address);
    private static ulong Read64(byte* address) => Kernel.MmioRead64(address);
    private static void Write8(byte* address, byte value) => Kernel.MmioWrite8(address, value);
    private static void Write16(byte* address, ushort value) => Kernel.MmioWrite16(address, value);
    private static void Write32(byte* address, uint value) => Kernel.MmioWrite32(address, value);
    private static void Write64(byte* address, ulong value) => Kernel.MmioWrite64(address, value);
    private static byte ReadShared8(byte* address) => Kernel.MmioRead8(address);
    private static ushort ReadShared16(ushort* address) => Kernel.MmioRead16(address);
    private static void WriteShared16(ushort* address, ushort value) => Kernel.MmioWrite16(address, value);
    private static void Copy(void* destination, void* source, int length) { byte* d=(byte*)destination;byte* s=(byte*)source;for(int i=0;i<length;i++)d[i]=s[i]; }
    private static void Zero(void* destination, int length) { byte* d=(byte*)destination;for(int i=0;i<length;i++)d[i]=0; }
    private static void MemoryBarrier() => Kernel.PortOut8(0x80, 0);
}

internal static unsafe class AhciBlock
{
    private const uint GhcAhciEnable = 1U << 31;
    private const uint PortCommandStart = 1U << 0;
    private const uint PortCommandFisReceive = 1U << 4;
    private const uint PortCommandFisRunning = 1U << 14;
    private const uint PortCommandListRunning = 1U << 15;
    private const uint PortInterruptTaskFileError = 1U << 30;
    private const uint SataSignature = 0x00000101U;

    private static byte* s_abar;
    private static byte* s_port;
    private static byte* s_commandList;
    private static ulong s_commandListPhysical;
    private static byte* s_receivedFis;
    private static ulong s_receivedFisPhysical;
    private static byte* s_commandTable;
    private static ulong s_commandTablePhysical;
    private static byte* s_transfer;
    private static ulong s_transferPhysical;
    private static ulong s_capacitySectors;
    private static bool s_ready;
    private static KernelMutex s_ioMutex;

    internal static bool IsReady => s_ready;
    internal static ulong CapacitySectors => s_capacitySectors;

    internal static bool Initialize(KernelDevice* device)
    {
        if (device == null || device->Pci.ClassCode != 0x01 || device->Pci.Subclass != 0x06 ||
            device->Pci.ProgrammingInterface != 0x01) return false;
        Shutdown();
        if (!PlatformManager.EnablePciMemoryAndBusMaster(device->Pci.Address)) return false;
        ulong abar = device->Pci.Bars[5];
        if (abar == 0 || device->Pci.BarTypes[5] == 1) return false;
        s_abar = (byte*)(nuint)abar;
        Write32(s_abar + 0x04, Read32(s_abar + 0x04) | GhcAhciEnable);
        uint implemented = Read32(s_abar + 0x0C);
        for (int portIndex = 0; portIndex < 32; portIndex++)
        {
            if ((implemented & (1U << portIndex)) == 0) continue;
            byte* port = s_abar + 0x100 + portIndex * 0x80;
            uint status = Read32(port + 0x28);
            uint signature = Read32(port + 0x24);
            if ((status & 0x0FU) == 3 && ((status >> 8) & 0x0FU) == 1 && signature == SataSignature)
            {
                s_port = port;
                break;
            }
        }
        if (s_port == null || !StopEngine()) return false;

        s_commandList = (byte*)DmaAllocator.AllocatePages(1, out s_commandListPhysical);
        s_receivedFis = (byte*)DmaAllocator.AllocatePages(1, out s_receivedFisPhysical);
        s_commandTable = (byte*)DmaAllocator.AllocatePages(1, out s_commandTablePhysical);
        s_transfer = (byte*)DmaAllocator.AllocatePages(1, out s_transferPhysical);
        if (s_commandList == null || s_receivedFis == null || s_commandTable == null || s_transfer == null)
        {
            Shutdown();
            return false;
        }
        Zero(s_commandList, 4096);
        Zero(s_receivedFis, 4096);
        Zero(s_commandTable, 4096);
        Zero(s_transfer, 4096);
        Write32(s_port + 0x00, (uint)s_commandListPhysical);
        Write32(s_port + 0x04, (uint)(s_commandListPhysical >> 32));
        Write32(s_port + 0x08, (uint)s_receivedFisPhysical);
        Write32(s_port + 0x0C, (uint)(s_receivedFisPhysical >> 32));
        Write32(s_port + 0x30, 0xFFFFFFFFU);
        Write32(s_port + 0x10, 0xFFFFFFFFU);
        if (!StartEngine() || !Identify())
        {
            Shutdown();
            return false;
        }
        s_ready = s_capacitySectors != 0;
        return s_ready;
    }

    internal static void Shutdown()
    {
        if (s_port != null) StopEngine();
        if (s_transferPhysical != 0) DmaAllocator.FreePages(s_transferPhysical, 1);
        if (s_commandTablePhysical != 0) DmaAllocator.FreePages(s_commandTablePhysical, 1);
        if (s_receivedFisPhysical != 0) DmaAllocator.FreePages(s_receivedFisPhysical, 1);
        if (s_commandListPhysical != 0) DmaAllocator.FreePages(s_commandListPhysical, 1);
        s_abar = null; s_port = null; s_commandList = null; s_receivedFis = null; s_commandTable = null; s_transfer = null;
        s_commandListPhysical = 0; s_receivedFisPhysical = 0; s_commandTablePhysical = 0; s_transferPhysical = 0;
        s_capacitySectors = 0; s_ready = false;
    }

    internal static bool ReadSector(ulong sector, void* destination)
    {
        s_ioMutex.Acquire();
        bool ok = ExecuteAta(0x25, sector, false, true);
        if (ok) Copy(destination, s_transfer, 512);
        s_ioMutex.Release();
        return ok;
    }

    internal static bool WriteSector(ulong sector, void* source)
    {
        s_ioMutex.Acquire();
        Copy(s_transfer, source, 512);
        bool ok = ExecuteAta(0x35, sector, true, true);
        s_ioMutex.Release();
        return ok;
    }

    internal static bool Flush()
    {
        s_ioMutex.Acquire();
        bool ok = ExecuteAta(0xEA, 0, false, false);
        s_ioMutex.Release();
        return ok;
    }

    [UnmanagedCallersOnly]
    internal static bool ReadSectorThunk(ulong sector, void* destination) => ReadSector(sector, destination);
    [UnmanagedCallersOnly]
    internal static bool WriteSectorThunk(ulong sector, void* source) => WriteSector(sector, source);
    [UnmanagedCallersOnly]
    internal static bool FlushThunk() => Flush();

    private static bool Identify()
    {
        if (!ExecuteAta(0xEC, 0, false, true)) return false;
        ulong sectors = Read16(s_transfer + 200) | ((ulong)Read16(s_transfer + 202) << 16) |
            ((ulong)Read16(s_transfer + 204) << 32) | ((ulong)Read16(s_transfer + 206) << 48);
        if (sectors == 0)
            sectors = Read16(s_transfer + 120) | ((ulong)Read16(s_transfer + 122) << 16);
        s_capacitySectors = sectors;
        return sectors != 0;
    }

    private static bool ExecuteAta(byte command, ulong sector, bool write, bool dataCommand)
    {
        if (s_port == null || (dataCommand && sector >= s_capacitySectors && command != 0xEC)) return false;
        if (!WaitTaskFileReady()) return false;
        Zero(s_commandList, 1024);
        Zero(s_commandTable, 4096);
        uint header = 5U | (write ? (1U << 6) : 0U) | (dataCommand ? (1U << 16) : 0U);
        Write32(s_commandList, header);
        Write64(s_commandList + 8, s_commandTablePhysical);
        if (dataCommand)
        {
            Write64(s_commandTable + 128, s_transferPhysical);
            Write32(s_commandTable + 140, 511U);
        }
        byte* fis = s_commandTable;
        fis[0] = 0x27;
        fis[1] = 0x80;
        fis[2] = command;
        if (command != 0xEC && command != 0xEA)
        {
            fis[4] = (byte)sector; fis[5] = (byte)(sector >> 8); fis[6] = (byte)(sector >> 16);
            fis[7] = 0x40;
            fis[8] = (byte)(sector >> 24); fis[9] = (byte)(sector >> 32); fis[10] = (byte)(sector >> 40);
            fis[12] = 1; fis[13] = 0;
        }
        Write32(s_port + 0x30, 0xFFFFFFFFU);
        Write32(s_port + 0x10, 0xFFFFFFFFU);
        MemoryBarrier();
        Write32(s_port + 0x38, 1);
        uint spins = 0;
        while ((Read32(s_port + 0x38) & 1U) != 0)
        {
            if ((Read32(s_port + 0x10) & PortInterruptTaskFileError) != 0) return false;
            if (++spins > 2000000U) return false;
            if ((spins & 0x3FFFFU) == 0) Kernel.ReportBootHeartbeat();
            if (SpinLock.CpuPauseThunk != null) SpinLock.CpuPauseThunk();
        }
        return (Read32(s_port + 0x10) & PortInterruptTaskFileError) == 0;
    }

    private static bool StopEngine()
    {
        if (s_port == null) return false;
        uint command = Read32(s_port + 0x18);
        command &= ~PortCommandStart;
        Write32(s_port + 0x18, command);
        if (!WaitClear(s_port + 0x18, PortCommandListRunning)) return false;
        command &= ~PortCommandFisReceive;
        Write32(s_port + 0x18, command);
        return WaitClear(s_port + 0x18, PortCommandFisRunning);
    }

    private static bool StartEngine()
    {
        if (s_port == null) return false;
        if (!WaitClear(s_port + 0x18, PortCommandListRunning | PortCommandFisRunning)) return false;
        uint command = Read32(s_port + 0x18) | PortCommandFisReceive | PortCommandStart;
        Write32(s_port + 0x18, command);
        return true;
    }

    private static bool WaitTaskFileReady()
    {
        for (uint spin = 0; spin < 4000000U; spin++)
        {
            if ((Read32(s_port + 0x20) & 0x88U) == 0) return true;
            if (SpinLock.CpuPauseThunk != null) SpinLock.CpuPauseThunk();
        }
        return false;
    }

    private static bool WaitClear(byte* register, uint mask)
    {
        for (uint spin = 0; spin < 4000000U; spin++)
        {
            if ((Read32(register) & mask) == 0) return true;
            if (SpinLock.CpuPauseThunk != null) SpinLock.CpuPauseThunk();
        }
        return false;
    }

    private static ushort Read16(byte* address) => Kernel.MmioRead16(address);
    private static uint Read32(byte* address) => Kernel.MmioRead32(address);
    private static void Write32(byte* address, uint value) => Kernel.MmioWrite32(address, value);
    private static void Write64(byte* address, ulong value) => Kernel.MmioWrite64(address, value);
    private static void Copy(void* destination, void* source, int length) { byte* d=(byte*)destination;byte* s=(byte*)source;for(int i=0;i<length;i++)d[i]=s[i]; }
    private static void Zero(void* destination, int length) { byte* d=(byte*)destination;for(int i=0;i<length;i++)d[i]=0; }
    private static void MemoryBarrier() => Kernel.PortOut8(0x80, 0);
}

internal static unsafe class NvmeBlock
{
    private const int QueueDepth = 16;
    private static byte* s_registers;
    private static byte* s_adminSubmission;
    private static ulong s_adminSubmissionPhysical;
    private static byte* s_adminCompletion;
    private static ulong s_adminCompletionPhysical;
    private static byte* s_ioSubmission;
    private static ulong s_ioSubmissionPhysical;
    private static byte* s_ioCompletion;
    private static ulong s_ioCompletionPhysical;
    private static byte* s_transfer;
    private static ulong s_transferPhysical;
    private static uint s_doorbellStride;
    private static ushort s_adminTail;
    private static ushort s_adminHead;
    private static byte s_adminPhase;
    private static ushort s_ioTail;
    private static ushort s_ioHead;
    private static byte s_ioPhase;
    private static ushort s_commandId;
    private static ulong s_capacitySectors;
    private static bool s_ready;
    private static KernelMutex s_ioMutex;

    internal static bool IsReady => s_ready;
    internal static ulong CapacitySectors => s_capacitySectors;

    internal static bool Initialize(KernelDevice* device)
    {
        if (device == null || device->Pci.ClassCode != 0x01 || device->Pci.Subclass != 0x08 ||
            device->Pci.ProgrammingInterface != 0x02) return false;
        Shutdown();
        if (!PlatformManager.EnablePciMemoryAndBusMaster(device->Pci.Address)) return false;
        ulong bar = device->Pci.Bars[0];
        if (bar == 0 || device->Pci.BarTypes[0] == 1) return false;
        s_registers = (byte*)(nuint)bar;
        ulong capabilities = Read64(s_registers);
        if (((capabilities >> 48) & 0x0FUL) != 0) return false; // v0.41 supports 4 KiB controller pages.
        uint maximumEntries = (uint)(capabilities & 0xFFFFUL) + 1U;
        if (maximumEntries < QueueDepth) return false;
        s_doorbellStride = 4U << (int)((capabilities >> 32) & 0x0FUL);

        uint controllerConfig = Read32(s_registers + 0x14);
        if ((controllerConfig & 1U) != 0)
        {
            Write32(s_registers + 0x14, controllerConfig & ~1U);
            if (!WaitReady(false)) return false;
        }

        s_adminSubmission = (byte*)DmaAllocator.AllocatePages(1, out s_adminSubmissionPhysical);
        s_adminCompletion = (byte*)DmaAllocator.AllocatePages(1, out s_adminCompletionPhysical);
        s_ioSubmission = (byte*)DmaAllocator.AllocatePages(1, out s_ioSubmissionPhysical);
        s_ioCompletion = (byte*)DmaAllocator.AllocatePages(1, out s_ioCompletionPhysical);
        s_transfer = (byte*)DmaAllocator.AllocatePages(1, out s_transferPhysical);
        if (s_adminSubmission == null || s_adminCompletion == null || s_ioSubmission == null ||
            s_ioCompletion == null || s_transfer == null)
        {
            Shutdown();
            return false;
        }
        Zero(s_adminSubmission, 4096);
        Zero(s_adminCompletion, 4096);
        Zero(s_ioSubmission, 4096);
        Zero(s_ioCompletion, 4096);
        Zero(s_transfer, 4096);

        Write32(s_registers + 0x24, ((QueueDepth - 1U) << 16) | (QueueDepth - 1U));
        Write64(s_registers + 0x28, s_adminSubmissionPhysical);
        Write64(s_registers + 0x30, s_adminCompletionPhysical);
        s_adminTail = s_adminHead = s_ioTail = s_ioHead = 0;
        s_adminPhase = s_ioPhase = 1;
        controllerConfig = (6U << 16) | (4U << 20) | 1U;
        Write32(s_registers + 0x14, controllerConfig);
        if (!WaitReady(true)) { Shutdown(); return false; }

        if (!AdminCommand(0x05, 0, s_ioCompletionPhysical,
            (uint)(((QueueDepth - 1) << 16) | 1), 1U, 0, 0)) { Shutdown(); return false; }
        if (!AdminCommand(0x01, 0, s_ioSubmissionPhysical,
            (uint)(((QueueDepth - 1) << 16) | 1), (1U << 16) | 1U, 0, 0)) { Shutdown(); return false; }
        Zero(s_transfer, 4096);
        if (!AdminCommand(0x06, 1, s_transferPhysical, 0, 0, 0, 0)) { Shutdown(); return false; }
        ulong namespaceSize = Read64(s_transfer);
        byte format = (byte)(s_transfer[26] & 0x0F);
        byte* lbaFormat = s_transfer + 128 + format * 4;
        byte lbaDataSize = lbaFormat[2];
        if (namespaceSize == 0 || lbaDataSize != 9) { Shutdown(); return false; }
        s_capacitySectors = namespaceSize;
        s_ready = true;
        return true;
    }

    internal static void Shutdown()
    {
        if (s_registers != null)
        {
            uint config = Read32(s_registers + 0x14);
            if ((config & 1U) != 0) Write32(s_registers + 0x14, config & ~1U);
        }
        if (s_transferPhysical != 0) DmaAllocator.FreePages(s_transferPhysical, 1);
        if (s_ioCompletionPhysical != 0) DmaAllocator.FreePages(s_ioCompletionPhysical, 1);
        if (s_ioSubmissionPhysical != 0) DmaAllocator.FreePages(s_ioSubmissionPhysical, 1);
        if (s_adminCompletionPhysical != 0) DmaAllocator.FreePages(s_adminCompletionPhysical, 1);
        if (s_adminSubmissionPhysical != 0) DmaAllocator.FreePages(s_adminSubmissionPhysical, 1);
        s_registers=null;s_adminSubmission=null;s_adminCompletion=null;s_ioSubmission=null;s_ioCompletion=null;s_transfer=null;
        s_transferPhysical=0;s_ioCompletionPhysical=0;s_ioSubmissionPhysical=0;s_adminCompletionPhysical=0;s_adminSubmissionPhysical=0;
        s_capacitySectors=0;s_ready=false;
    }

    internal static bool ReadSector(ulong sector, void* destination)
    {
        s_ioMutex.Acquire();
        bool ok = IoCommand(0x02, sector, true);
        if (ok) Copy(destination, s_transfer, 512);
        s_ioMutex.Release();
        return ok;
    }

    internal static bool WriteSector(ulong sector, void* source)
    {
        s_ioMutex.Acquire();
        Copy(s_transfer, source, 512);
        bool ok = IoCommand(0x01, sector, true);
        s_ioMutex.Release();
        return ok;
    }

    internal static bool Flush()
    {
        s_ioMutex.Acquire();
        bool ok = IoCommand(0x00, 0, false);
        s_ioMutex.Release();
        return ok;
    }

    [UnmanagedCallersOnly]
    internal static bool ReadSectorThunk(ulong sector, void* destination) => ReadSector(sector, destination);
    [UnmanagedCallersOnly]
    internal static bool WriteSectorThunk(ulong sector, void* source) => WriteSector(sector, source);
    [UnmanagedCallersOnly]
    internal static bool FlushThunk() => Flush();

    private static bool AdminCommand(byte opcode, uint namespaceId, ulong prp1,
        uint cdw10, uint cdw11, uint cdw12, uint cdw13)
    {
        ushort cid = ++s_commandId;
        byte* command = s_adminSubmission + s_adminTail * 64;
        Zero(command, 64);
        command[0] = opcode;
        Write16(command + 2, cid);
        Write32(command + 4, namespaceId);
        Write64(command + 24, prp1);
        Write32(command + 40, cdw10); Write32(command + 44, cdw11);
        Write32(command + 48, cdw12); Write32(command + 52, cdw13);
        s_adminTail = (ushort)((s_adminTail + 1) % QueueDepth);
        MemoryBarrier();
        Write32(Doorbell(0, false), s_adminTail);
        return WaitCompletion(s_adminCompletion, ref s_adminHead, ref s_adminPhase, cid, 0);
    }

    private static bool IoCommand(byte opcode, ulong sector, bool transfer)
    {
        if (!s_ready || (transfer && sector >= s_capacitySectors)) return false;
        ushort cid = ++s_commandId;
        byte* command = s_ioSubmission + s_ioTail * 64;
        Zero(command, 64);
        command[0] = opcode;
        Write16(command + 2, cid);
        Write32(command + 4, 1);
        if (transfer) Write64(command + 24, s_transferPhysical);
        Write32(command + 40, (uint)sector);
        Write32(command + 44, (uint)(sector >> 32));
        if (transfer) Write32(command + 48, 0); // zero-based block count => one block.
        s_ioTail = (ushort)((s_ioTail + 1) % QueueDepth);
        MemoryBarrier();
        Write32(Doorbell(1, false), s_ioTail);
        return WaitCompletion(s_ioCompletion, ref s_ioHead, ref s_ioPhase, cid, 1);
    }

    private static bool WaitCompletion(byte* completionQueue, ref ushort head, ref byte phase,
        ushort commandId, int queueId)
    {
        byte* completion = completionQueue + head * 16;
        for (uint spin = 0; spin < 2000000U; spin++)
        {
            if ((spin & 0x3FFFFU) == 0 && spin != 0) Kernel.ReportBootHeartbeat();
            uint status = Read32(completion + 12);
            if (((status >> 16) & 1U) == phase)
            {
                ushort completedId = (ushort)status;
                uint code = status >> 17;
                head++;
                if (head == QueueDepth) { head = 0; phase ^= 1; }
                MemoryBarrier();
                Write32(Doorbell(queueId, true), head);
                return completedId == commandId && code == 0;
            }
            if ((Read32(s_registers + 0x1C) & 2U) != 0) return false;
            if (SpinLock.CpuPauseThunk != null) SpinLock.CpuPauseThunk();
        }
        return false;
    }

    private static byte* Doorbell(int queueId, bool completion)
    {
        int index = queueId * 2 + (completion ? 1 : 0);
        return s_registers + 0x1000 + (nuint)(index * s_doorbellStride);
    }

    private static bool WaitReady(bool ready)
    {
        for (uint spin = 0; spin < 2000000U; spin++)
        {
            if ((spin & 0x3FFFFU) == 0 && spin != 0) Kernel.ReportBootHeartbeat();
            uint status = Read32(s_registers + 0x1C);
            if ((status & 2U) != 0) return false;
            if (((status & 1U) != 0) == ready) return true;
            if (SpinLock.CpuPauseThunk != null) SpinLock.CpuPauseThunk();
        }
        return false;
    }

    private static ushort Read16(byte* address) => Kernel.MmioRead16(address);
    private static uint Read32(byte* address) => Kernel.MmioRead32(address);
    private static ulong Read64(byte* address) => Kernel.MmioRead64(address);
    private static void Write16(byte* address, ushort value) => Kernel.MmioWrite16(address, value);
    private static void Write32(byte* address, uint value) => Kernel.MmioWrite32(address, value);
    private static void Write64(byte* address, ulong value) => Kernel.MmioWrite64(address, value);
    private static void Copy(void* destination, void* source, int length) { byte* d=(byte*)destination;byte* s=(byte*)source;for(int i=0;i<length;i++)d[i]=s[i]; }
    private static void Zero(void* destination, int length) { byte* d=(byte*)destination;for(int i=0;i<length;i++)d[i]=0; }
    private static void MemoryBarrier() => Kernel.PortOut8(0x80, 0);
}

internal static unsafe class InstalledSystemLifecycle
{
    private const int StateFileSize = 4096;
    private static ulong s_diskIdentity;
    private static bool s_previousShutdownUnclean;
    private static bool s_stateReady;
    private static bool s_duplicateIdentityDetected;
    private static uint s_consistencyRepairs;

    internal static ulong DiskIdentity => s_diskIdentity;
    internal static bool PreviousShutdownUnclean => s_previousShutdownUnclean;
    internal static bool StateReady => s_stateReady;
    internal static bool DuplicateIdentityDetected => s_duplicateIdentityDetected;
    internal static uint ConsistencyRepairs => s_consistencyRepairs;

    internal static bool SelectInstalledSystemDisk()
    {
        s_duplicateIdentityDetected = false;
        s_diskIdentity = 0;
        int bestIndex = -1;
        int bestScore = -1;
        ulong bestIdentity = 0;
        ulong* identities = stackalloc ulong[16];
        int identityCount = 0;
        for (int index = 0; index < BlockDeviceManager.DeviceCount; index++)
        {
            BlockDeviceSnapshot snapshot = default;
            if (!BlockDeviceManager.GetSnapshot(index, &snapshot) || snapshot.State != BlockDeviceState.Active ||
                snapshot.SectorSize != 512 || (snapshot.Capabilities & BlockDeviceCapabilities.Read) == 0) continue;
            if (!ProbeGptFat(index, snapshot.CapacitySectors, out ulong identity)) continue;
            for (int seen = 0; seen < identityCount; seen++)
                if (identity != 0 && identities[seen] == identity)
                {
                    s_duplicateIdentityDetected = true;
                    Kernel.ConsoleWriteLine("[STORAGE] Duplicate installed-disk identity detected; automatic root selection is blocked.");
                    return false;
                }
            if (identityCount < 16) identities[identityCount++] = identity;
            int score = 1000 + snapshot.BootPriority;
            if ((snapshot.Capabilities & BlockDeviceCapabilities.Flush) != 0) score += 100;
            if (snapshot.Transport == BlockDeviceTransport.Nvme) score += 30;
            else if (snapshot.Transport == BlockDeviceTransport.Ahci) score += 20;
            else if (snapshot.Transport == BlockDeviceTransport.VirtioModern) score += 10;
            if (score > bestScore || (score == bestScore && snapshot.DeviceId < (bestIndex < 0 ? ulong.MaxValue : GetDeviceId(bestIndex))))
            {
                bestIndex = index;
                bestScore = score;
                bestIdentity = identity;
            }
        }
        if (bestIndex < 0) return false;
        if (!BlockDeviceManager.SelectPrimary(bestIndex)) return false;
        s_diskIdentity = bestIdentity;
        return true;
    }

    internal static bool BeginMountedSession(ulong bootGeneration)
    {
        s_stateReady = false;
        s_previousShutdownUnclean = false;
        byte* path = stackalloc byte[40];
        int pathLength = PlatformText.Copy(path, 40, "CONFIG/INSTSTAT.CFG");
        byte* content = stackalloc byte[StateFileSize];
        int read;
        if (Fat32FileSystem.ReadFilePath(path, pathLength, content, StateFileSize, out read) && read == StateFileSize)
        {
            byte* dirty = stackalloc byte[16];
            int dirtyLength = PlatformText.Copy(dirty, 16, "STATE=DIRTY");
            s_previousShutdownUnclean = Contains(content, 256, dirty, dirtyLength);
        }
        BuildState(content, false, bootGeneration);
        if (!Fat32FileSystem.EnsureSystemFile(path, pathLength, content, StateFileSize)) return false;
        if (!BlockDeviceManager.FlushPrimary()) return false;
        s_stateReady = true;
        if (s_previousShutdownUnclean)
        {
            Fat32FileSystem.RefreshFreeSpace();
            s_consistencyRepairs++;
            Kernel.ConsoleWriteLine("[STORAGE] Previous session was not marked clean; journal recovery and bounded FAT recount completed.");
        }
        return true;
    }

    internal static bool PrepareForPowerTransition(ulong bootGeneration)
    {
        if (!Fat32FileSystem.IsMounted || !s_stateReady) return false;
        byte* path = stackalloc byte[40];
        int pathLength = PlatformText.Copy(path, 40, "CONFIG/INSTSTAT.CFG");
        byte* content = stackalloc byte[StateFileSize];
        BuildState(content, true, bootGeneration);
        if (!Fat32FileSystem.EnsureSystemFile(path, pathLength, content, StateFileSize)) return false;
        return BlockDeviceManager.FlushPrimary();
    }

    internal static string TransportName(BlockDeviceTransport transport)
    {
        if (transport == BlockDeviceTransport.Nvme) return "NVMe";
        if (transport == BlockDeviceTransport.Ahci) return "AHCI/SATA";
        if (transport == BlockDeviceTransport.VirtioModern) return "modern VirtIO block";
        if (transport == BlockDeviceTransport.VirtioLegacy) return "legacy VirtIO block";
        return "unknown block transport";
    }

    private static ulong GetDeviceId(int index)
    {
        BlockDeviceSnapshot snapshot = default;
        return BlockDeviceManager.GetSnapshot(index, &snapshot) ? snapshot.DeviceId : ulong.MaxValue;
    }

    private static bool ProbeGptFat(int index, ulong capacity, out ulong identity)
    {
        identity = 0;
        if (capacity < 34) return false;
        if (TryProbeGptAt(index, capacity, 1, out identity)) return true;
        return TryProbeGptAt(index, capacity, capacity - 1, out identity);
    }

    private static bool TryProbeGptAt(int index, ulong capacity, ulong headerLba, out ulong identity)
    {
        identity = 0;
        byte* header = stackalloc byte[512];
        if (!BlockDeviceManager.ReadSector(index, headerLba, header) ||
            Read64(header) != 0x5452415020494645UL) return false;
        uint headerSize = Read32(header + 12);
        if (headerSize < 92 || headerSize > 512 || Read64(header + 24) != headerLba) return false;
        uint expectedHeaderCrc = Read32(header + 16);
        byte* headerCopy = stackalloc byte[512];
        Copy(headerCopy, header, 512);
        Write32(headerCopy + 16, 0);
        if (Crc32(headerCopy, (int)headerSize) != expectedHeaderCrc) return false;

        ulong alternateLba = Read64(header + 32);
        ulong firstUsable = Read64(header + 40);
        ulong lastUsable = Read64(header + 48);
        ulong entriesLba = Read64(header + 72);
        uint entryCount = Read32(header + 80);
        uint entrySize = Read32(header + 84);
        uint expectedEntriesCrc = Read32(header + 88);
        if (alternateLba >= capacity || alternateLba == headerLba || firstUsable > lastUsable ||
            lastUsable >= capacity || entryCount == 0 || entrySize < 128 || entrySize > 512 ||
            512U % entrySize != 0) return false;
        ulong entryBytes64 = (ulong)entryCount * entrySize;
        if (entryBytes64 == 0 || entryBytes64 > 32768) return false;
        int entryBytes = (int)entryBytes64;
        int allocatedBytes = (entryBytes + 511) & ~511;
        ulong entrySectors = (ulong)allocatedBytes / 512;
        if (entriesLba >= capacity || entrySectors > capacity - entriesLba) return false;

        byte* entries = (byte*)Kernel.AllocateKernelMemory((nuint)allocatedBytes, 16);
        if (entries == null) return false;
        bool valid = false;
        bool entriesRead = true;
        for (ulong sectorIndex = 0; sectorIndex < entrySectors; sectorIndex++)
        {
            if (!BlockDeviceManager.ReadSector(index, entriesLba + sectorIndex,
                entries + (nuint)(sectorIndex * 512)))
            {
                entriesRead = false;
                break;
            }
        }

        if (entriesRead && Crc32(entries, entryBytes) == expectedEntriesCrc)
        {
            identity = Hash(header + 56, 16);
            byte* boot = stackalloc byte[512];
            for (uint entryIndex = 0; entryIndex < entryCount; entryIndex++)
            {
                byte* entry = entries + (nuint)(entryIndex * entrySize);
                if (!IsEfiSystemPartition(entry)) continue;
                ulong start = Read64(entry + 32);
                ulong end = Read64(entry + 40);
                if (start < firstUsable || end < start || end > lastUsable || end >= capacity) continue;
                if (!BlockDeviceManager.ReadSector(index, start, boot)) continue;
                if (ValidateFat32BootSector(boot, end - start + 1))
                {
                    valid = true;
                    break;
                }
            }
        }

        Kernel.FreeKernelMemory(entries);
        if (!entriesRead || !valid) identity = 0;
        return valid;
    }

    private static bool IsEfiSystemPartition(byte* entry)
    {
        // GPT stores the EFI System Partition GUID in mixed-endian byte order.
        byte* expected = stackalloc byte[16]
        {
            0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
            0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B
        };
        for (int index = 0; index < 16; index++) if (entry[index] != expected[index]) return false;
        return true;
    }

    private static bool ValidateFat32BootSector(byte* boot, ulong partitionSectors)
    {
        if (boot[510] != 0x55 || boot[511] != 0xAA || Read16(boot + 11) != 512) return false;
        byte sectorsPerCluster = boot[13];
        ushort reserved = Read16(boot + 14);
        byte fatCount = boot[16];
        uint sectorsPerFat = Read32(boot + 36);
        uint rootCluster = Read32(boot + 44);
        ulong totalSectors = Read16(boot + 19);
        if (totalSectors == 0) totalSectors = Read32(boot + 32);
        if (sectorsPerCluster == 0 || (sectorsPerCluster & (sectorsPerCluster - 1)) != 0 ||
            sectorsPerCluster > 128 || reserved == 0 || fatCount == 0 || fatCount > 2 ||
            sectorsPerFat == 0 || rootCluster < 2 || totalSectors == 0 || totalSectors > partitionSectors) return false;
        ulong metadataSectors = (ulong)reserved + (ulong)fatCount * sectorsPerFat;
        return metadataSectors < totalSectors;
    }

    private static void BuildState(byte* content, bool clean, ulong bootGeneration)
    {
        for (int i = 0; i < StateFileSize; i++) content[i] = (byte)' ';
        int position = 0;
        Append(content, ref position, "DEFENDER-INSTALLED-STATE-V1\r\nSTATE=");
        Append(content, ref position, clean ? "CLEAN\r\n" : "DIRTY\r\n");
        Append(content, ref position, "BOOT-GENERATION=");
        AppendUnsigned(content, ref position, bootGeneration);
        Append(content, ref position, "\r\nDISK-ID=0x");
        AppendHex(content, ref position, s_diskIdentity);
        Append(content, ref position, "\r\n");
    }

    private static bool Contains(byte* source, int sourceLength, byte* value, int valueLength)
    {
        if (source == null || value == null || valueLength <= 0 || sourceLength < valueLength) return false;
        for (int i = 0; i <= sourceLength - valueLength; i++)
        {
            int j = 0;
            while (j < valueLength && source[i + j] == value[j]) j++;
            if (j == valueLength) return true;
        }
        return false;
    }

    private static void Append(byte* destination, ref int position, string text)
    {
        fixed (char* chars = text)
        {
            int length = *(int*)((byte*)chars - sizeof(int));
            for (int i = 0; i < length && position < StateFileSize; i++) destination[position++] = (byte)chars[i];
        }
    }

    private static void AppendUnsigned(byte* destination, ref int position, ulong value)
    {
        byte* digits = stackalloc byte[20];
        int count = 0;
        do { digits[count++] = (byte)('0' + value % 10); value /= 10; } while (value != 0 && count < 20);
        while (count > 0 && position < StateFileSize) destination[position++] = digits[--count];
    }

    private static void AppendHex(byte* destination, ref int position, ulong value)
    {
        for (int shift = 60; shift >= 0 && position < StateFileSize; shift -= 4)
        {
            int digit = (int)((value >> shift) & 0x0F);
            destination[position++] = (byte)(digit < 10 ? '0' + digit : 'A' + digit - 10);
        }
    }

    private static ulong Hash(byte* data, int length)
    {
        ulong hash = 1469598103934665603UL;
        for (int i = 0; i < length; i++) { hash ^= data[i]; hash *= 1099511628211UL; }
        return hash;
    }

    private static uint Crc32(byte* data, int length)
    {
        uint crc = 0xFFFFFFFFU;
        for (int index = 0; index < length; index++)
        {
            crc ^= data[index];
            for (int bit = 0; bit < 8; bit++) crc = (crc & 1U) != 0 ? (crc >> 1) ^ 0xEDB88320U : crc >> 1;
        }
        return ~crc;
    }

    private static ushort Read16(byte* address) => Kernel.MmioRead16(address);
    private static uint Read32(byte* address) => Kernel.MmioRead32(address);
    private static ulong Read64(byte* address) => Kernel.MmioRead64(address);
    private static void Write32(byte* address, uint value) => Kernel.MmioWrite32(address, value);
    private static void Copy(void* destination, void* source, int length) { byte* d=(byte*)destination;byte* s=(byte*)source;for(int i=0;i<length;i++)d[i]=s[i]; }
}
