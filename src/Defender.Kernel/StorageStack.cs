using System;
using System.Runtime.InteropServices;


[StructLayout(LayoutKind.Sequential)]
internal unsafe struct StorageDirectoryEntry
{
    internal uint Size;
    internal uint FirstCluster;
    internal byte Attributes;
    internal fixed byte Name[64];
}

internal enum StorageMoveResult : byte
{
    Success,
    NotMounted,
    InvalidPath,
    SourceMissing,
    DestinationMissing,
    DestinationNotDirectory,
    DestinationExists,
    DestinationFull,
    ProtectedPath,
    LongNameUnsupported,
    RecursiveMove,
    JournalUnavailable,
    IoFailure
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct VirtQueueDescriptor
{
    internal ulong Address;
    internal uint Length;
    internal ushort Flags;
    internal ushort Next;
}

internal static unsafe class DmaAllocator
{
    internal static void* AllocatePages(int pageCount, out ulong physicalAddress)
    {
        physicalAddress = 0;
        if (pageCount <= 0 || pageCount > 64) return null;
        ulong first = Kernel.AllocateContiguousPhysicalPagesForDma((nuint)pageCount);
        if (first == 0) return null;
        physicalAddress = first;
        byte* bytes = (byte*)first;
        nuint length = (nuint)(pageCount * 4096);
        for (nuint i = 0; i < length; i++) bytes[i] = 0;
        return bytes;
    }

    internal static bool FreePages(ulong physicalAddress, int pageCount)
    {
        if (physicalAddress == 0 || pageCount <= 0) return false;
        return Kernel.FreeContiguousPhysicalPages(physicalAddress, (nuint)pageCount);
    }
}

internal static unsafe class VirtioLegacyBlock
{
    private const byte StatusAcknowledge = 1;
    private const byte StatusDriver = 2;
    private const byte StatusDriverOk = 4;
    private const byte StatusFailed = 128;
    private const ushort DescriptorNext = 1;
    private const ushort DescriptorWrite = 2;
    private const uint RequestRead = 0;
    private const uint RequestWrite = 1;
    private const uint RequestFlush = 4;
    private const uint FeatureFlush = 1U << 9;

    private static ushort s_ioBase;
    private static ushort s_queueSize;
    private static byte* s_queue;
    private static ulong s_queuePhysical;
    private static int s_queuePages;
    private static VirtQueueDescriptor* s_descriptors;
    private static ushort* s_available;
    private static ushort* s_used;
    private static ushort s_lastUsed;
    private static byte* s_request;
    private static ulong s_requestPhysical;
    private static ulong s_capacitySectors;
    private static bool s_ready;
    private static bool s_supportsFlush;
    private static KernelMutex s_ioMutex;

    internal static bool IsReady => s_ready;
    internal static ulong CapacitySectors => s_capacitySectors;
    internal static uint SectorSize => 512;
    internal static bool SupportsFlush => s_supportsFlush;

    internal static bool Initialize()
    {
        if (s_ready) return true;
        PciDeviceCollection* devices = PlatformManager.PciDevices;
        if (devices == null) return false;
        for (int i = 0; i < devices->Count; i++)
        {
            PciDeviceDescriptor* descriptor = &devices->Devices[i];
            if (descriptor->VendorId == 0x1AF4 && descriptor->DeviceId == 0x1001)
                return InitializeDescriptor(descriptor);
        }
        return false;
    }

    internal static bool Initialize(KernelDevice* device)
    {
        if (device == null || device->Pci.VendorId != 0x1AF4 || device->Pci.DeviceId != 0x1001)
            return false;
        return InitializeDescriptor(&device->Pci);
    }

    private static bool InitializeDescriptor(PciDeviceDescriptor* selected)
    {
        if (s_ready) return true;
        s_ready = false;
        ReleaseResources();
        s_ioBase = 0;
        s_queueSize = 0;
        s_capacitySectors = 0;
        if (selected == null) return false;
        for (int bar = 0; bar < 6; bar++)
        {
            if (selected->BarTypes[bar] == 1 && selected->Bars[bar] != 0 && selected->Bars[bar] <= 0xFFFF)
            {
                s_ioBase = (ushort)selected->Bars[bar];
                break;
            }
        }
        if (s_ioBase == 0 || selected->Address.Segment != 0) return false;
        if (!EnablePciIoAndBusMaster(selected->Address)) return false;

        Write8(18, 0);
        Write8(18, StatusAcknowledge);
        Write8(18, StatusAcknowledge | StatusDriver);
        // This path uses the legacy/transitional I/O-port interface. Legacy
        // drivers do not set or require the modern-only FEATURES_OK status bit.
        // Negotiate only the durability primitive used by transactional GPT
        // updates. The legacy queue remains direct-descriptor based.
        uint deviceFeatures = Read32(0);
        uint acceptedFeatures = deviceFeatures & FeatureFlush;
        Write32(4, acceptedFeatures);
        s_supportsFlush = (acceptedFeatures & FeatureFlush) != 0;

        Write16(14, 0);
        s_queueSize = Read16(12);
        // The legacy queue-size register is read-only; silently clamping it
        // changes the ring layout seen by the device. Use the actual size or fail.
        if (s_queueSize < 8 || s_queueSize > 1024)
        {
            Write8(18, StatusFailed);
            return false;
        }

        int descriptorBytes = s_queueSize * 16;
        int availableBytes = 6 + s_queueSize * 2;
        int usedOffset = Align(descriptorBytes + availableBytes, 4096);
        int usedBytes = 6 + s_queueSize * 8;
        int total = usedOffset + usedBytes;
        int pages = (total + 4095) / 4096;
        s_queuePages = pages;
        s_queue = (byte*)DmaAllocator.AllocatePages(pages, out s_queuePhysical);
        if (s_queue == null || (s_queuePhysical & 4095) != 0)
        {
            Write8(18, StatusFailed);
            return false;
        }
        s_descriptors = (VirtQueueDescriptor*)s_queue;
        s_available = (ushort*)(s_queue + descriptorBytes);
        s_used = (ushort*)(s_queue + usedOffset);
        Write32(8, (uint)(s_queuePhysical >> 12));

        s_request = (byte*)DmaAllocator.AllocatePages(1, out s_requestPhysical);
        if (s_request == null)
        {
            Write8(18, StatusFailed);
            ReleaseResources();
            return false;
        }

        uint low = Read32(20);
        uint high = Read32(24);
        s_capacitySectors = low | ((ulong)high << 32);
        if (s_capacitySectors == 0)
        {
            Write8(18, StatusFailed);
            ReleaseResources();
            return false;
        }

        s_lastUsed = 0;
        Write8(18, StatusAcknowledge | StatusDriver | StatusDriverOk);
        byte finalStatus = Read8(18);
        if ((finalStatus & StatusDriverOk) == 0 || (finalStatus & StatusFailed) != 0)
        {
            Write8(18, (byte)(finalStatus | StatusFailed));
            ReleaseResources();
            return false;
        }
        s_ready = true;
        return true;
    }

    internal static void Shutdown()
    {
        if (s_ioBase != 0) Write8(18, 0);
        s_ready = false;
        s_capacitySectors = 0;
        s_supportsFlush = false;
        ReleaseResources();
    }

    private static void ReleaseResources()
    {
        if (s_requestPhysical != 0) DmaAllocator.FreePages(s_requestPhysical, 1);
        if (s_queuePhysical != 0 && s_queuePages > 0)
            DmaAllocator.FreePages(s_queuePhysical, s_queuePages);
        s_queue = null;
        s_descriptors = null;
        s_available = null;
        s_used = null;
        s_request = null;
        s_queuePhysical = 0;
        s_requestPhysical = 0;
        s_queuePages = 0;
        s_queueSize = 0;
        s_lastUsed = 0;
    }

    internal static bool ReadSector(ulong sector, void* destination)
    {
        s_ioMutex.Acquire();
        bool result = TransferRequestCore(RequestRead, sector, destination);
        s_ioMutex.Release();
        return result;
    }

    internal static bool WriteSector(ulong sector, void* source)
    {
        s_ioMutex.Acquire();
        bool result = TransferRequestCore(RequestWrite, sector, source);
        s_ioMutex.Release();
        return result;
    }

    internal static bool Flush()
    {
        if (!s_supportsFlush) return false;
        s_ioMutex.Acquire();
        bool result = TransferRequestCore(RequestFlush, 0, null);
        s_ioMutex.Release();
        return result;
    }

    [UnmanagedCallersOnly]
    internal static bool ReadSectorThunk(ulong sector, void* destination) => ReadSector(sector, destination);

    [UnmanagedCallersOnly]
    internal static bool WriteSectorThunk(ulong sector, void* source) => WriteSector(sector, source);

    [UnmanagedCallersOnly]
    internal static bool FlushThunk() => Flush();

    private static bool TransferRequestCore(uint requestType, ulong sector, void* buffer)
    {
        bool flush = requestType == RequestFlush;
        bool write = requestType == RequestWrite;
        if (!s_ready || (!flush && (buffer == null || sector >= s_capacitySectors))) return false;
        byte* request = s_request;
        WriteU32(request + 0, requestType);
        WriteU32(request + 4, 0);
        WriteU64(request + 8, flush ? 0 : sector);
        byte* data = request + 32;
        ulong dataPhysical = s_requestPhysical + 32;
        byte* status = request + 544;
        *status = 0xFF;
        if (write) Copy(data, buffer, 512);

        s_descriptors[0].Address = s_requestPhysical;
        s_descriptors[0].Length = 16;
        s_descriptors[0].Flags = DescriptorNext;
        s_descriptors[0].Next = flush ? (ushort)2 : (ushort)1;
        if (!flush)
        {
            s_descriptors[1].Address = dataPhysical;
            s_descriptors[1].Length = 512;
            s_descriptors[1].Flags = (ushort)(write ? DescriptorNext : DescriptorNext | DescriptorWrite);
            s_descriptors[1].Next = 2;
        }
        s_descriptors[2].Address = s_requestPhysical + 544;
        s_descriptors[2].Length = 1;
        s_descriptors[2].Flags = DescriptorWrite;
        s_descriptors[2].Next = 0;

        ushort availIndex = s_available[1];
        ushort* ring = s_available + 2;
        ring[availIndex % s_queueSize] = 0;
        MemoryBarrier();
        s_available[1] = (ushort)(availIndex + 1);
        MemoryBarrier();
        Write16(16, 0);

        uint spins = 0;
        while (s_used[1] == s_lastUsed)
        {
            if (++spins > 2000000U) return false;
            if ((spins & 0x3FFFFU) == 0) Kernel.ReportBootHeartbeat();
        }
        MemoryBarrier();
        s_lastUsed++;
        if (*status != 0) return false;
        if (!flush && !write) Copy(buffer, data, 512);
        return true;
    }

    private static bool EnablePciIoAndBusMaster(PciAddress address)
    {
        uint configurationAddress = 0x80000000U |
            ((uint)address.Bus << 16) |
            ((uint)address.Device << 11) |
            ((uint)address.Function << 8) |
            0x04U;
        Kernel.PortOut32(0xCF8, configurationAddress);
        ushort command = Kernel.PortIn16(0xCFC);
        ushort enabled = (ushort)(command | 0x0005U); // I/O space + bus master.
        Kernel.PortOut32(0xCF8, configurationAddress);
        Kernel.PortOut16(0xCFC, enabled);
        Kernel.PortOut32(0xCF8, configurationAddress);
        return (Kernel.PortIn16(0xCFC) & 0x0005U) == 0x0005U;
    }

    private static int Align(int value, int alignment) => (value + alignment - 1) & ~(alignment - 1);
    private static byte Read8(int offset) => Kernel.PortIn8((ushort)(s_ioBase + offset));
    private static ushort Read16(int offset) =>
        Kernel.PortIn16((ushort)(s_ioBase + offset));
    private static uint Read32(int offset) => Kernel.PortIn32((ushort)(s_ioBase + offset));
    private static void Write8(int offset, byte value) => Kernel.PortOut8((ushort)(s_ioBase + offset), value);
    private static void Write16(int offset, ushort value) =>
        Kernel.PortOut16((ushort)(s_ioBase + offset), value);
    private static void Write32(int offset, uint value) => Kernel.PortOut32((ushort)(s_ioBase + offset), value);
    private static void WriteU32(byte* p, uint v) { p[0]=(byte)v;p[1]=(byte)(v>>8);p[2]=(byte)(v>>16);p[3]=(byte)(v>>24); }
    private static void WriteU64(byte* p, ulong v) { WriteU32(p,(uint)v);WriteU32(p+4,(uint)(v>>32)); }
    private static void Copy(void* dst, void* src, int n) { byte* d=(byte*)dst;byte* s=(byte*)src;for(int i=0;i<n;i++)d[i]=s[i]; }
    private static void MemoryBarrier()
    {
        // x86 OUT is serializing with respect to prior normal-memory writes and
        // cannot be optimized into a no-op like the previous dummy read.
        Kernel.PortOut8(0x80, 0);
    }
}

internal static unsafe class GptPartitionTable
{
    internal static bool TryFindFatPartition(out ulong firstSector, out ulong sectorCount)
    {
        firstSector = 0; sectorCount = 0;
        byte* sector = stackalloc byte[512];
        if (!BlockDeviceManager.ReadPrimarySector(1, sector)) return false;
        if (Read64(sector) != 0x5452415020494645UL) return false; // EFI PART
        uint headerSize = Read32(sector + 12);
        if (headerSize < 92 || headerSize > 512) return false;
        ulong entriesLba = Read64(sector + 72);
        uint entryCount = Read32(sector + 80);
        uint entrySize = Read32(sector + 84);
        if (entrySize < 128 || entrySize > 512 || entryCount == 0 || entryCount > 4096) return false;
        if ((512U % entrySize) != 0) return false;
        uint entriesPerSector = 512 / entrySize;
        if (entriesPerSector == 0 || entriesLba >= BlockDeviceManager.PrimaryCapacitySectors) return false;
        uint max = entryCount > 128 ? 128 : entryCount;
        byte* boot = stackalloc byte[512];
        for (uint i = 0; i < max; i++)
        {
            ulong entrySectorOffset = i / entriesPerSector;
            if (entriesLba > 0xFFFFFFFFFFFFFFFFUL - entrySectorOffset) return false;
            ulong lba = entriesLba + entrySectorOffset;
            if (!BlockDeviceManager.ReadPrimarySector(lba, sector)) return false;
            byte* entry = sector + (i % entriesPerSector) * entrySize;
            bool empty = true;
            for (int b = 0; b < 16; b++) if (entry[b] != 0) { empty = false; break; }
            if (empty) continue;
            ulong start = Read64(entry + 32);
            ulong end = Read64(entry + 40);
            if (start == 0 || end < start || end >= BlockDeviceManager.PrimaryCapacitySectors) continue;
            if (!BlockDeviceManager.ReadPrimarySector(start, boot)) continue;
            if (boot[510] == 0x55 && boot[511] == 0xAA && Read16(boot + 11) == 512)
            {
                firstSector = start;
                sectorCount = end - start + 1;
                return true;
            }
        }
        return false;
    }
    private static ushort Read16(byte* p) => (ushort)(p[0] | p[1] << 8);
    private static uint Read32(byte* p) => (uint)(p[0] | p[1]<<8 | p[2]<<16 | p[3]<<24);
    private static ulong Read64(byte* p) => Read32(p) | ((ulong)Read32(p+4)<<32);
}

internal static unsafe partial class Fat32FileSystem
{
    private const int JournalRecordSize = 224;
    private const byte JournalPrepared = 1;
    private const byte JournalDestinationCommitted = 2;
    private const byte JournalSourceDeleted = 3;
    private static ulong s_partitionStart;
    private static ulong s_partitionSectors;
    private static ushort s_bytesPerSector;
    private static byte s_sectorsPerCluster;
    private static ushort s_reserved;
    private static byte s_fatCount;
    private static uint s_sectorsPerFat;
    private static uint s_rootCluster;
    private static ulong s_firstDataSector;
    private static ulong s_fatStartSector;
    private static ulong s_fatSectors;
    private static ulong s_clusterLimit;
    private static ulong s_totalClusters;
    private static ulong s_freeClusters;
    private static bool s_mounted;
    private static KernelMutex s_mutationMutex;

    internal static bool IsMounted => s_mounted;
    internal static ulong PartitionSectors => s_partitionSectors;
    internal static uint ClusterSize => (uint)s_bytesPerSector * s_sectorsPerCluster;
    internal static ulong TotalBytes => s_totalClusters * ClusterSize;
    internal static ulong FreeBytes => s_freeClusters * ClusterSize;
    internal static ulong UsedBytes => TotalBytes >= FreeBytes ? TotalBytes - FreeBytes : 0;
    internal static ulong FreeClusters => s_freeClusters;
    internal static ulong TotalClusters => s_totalClusters;

    internal static bool Flush()
    {
        if (!s_mounted) return false;
        return !BlockDeviceManager.PrimarySupportsFlush || BlockDeviceManager.FlushPrimary();
    }

    internal static bool Mount(ulong start, ulong sectors)
    {
        s_mounted = false;
        s_clusterLimit = 0;
        s_totalClusters = 0;
        s_freeClusters = 0;
        if (sectors == 0 || start >= BlockDeviceManager.PrimaryCapacitySectors ||
            sectors > BlockDeviceManager.PrimaryCapacitySectors - start)
            return false;

        byte* boot = stackalloc byte[512];
        if (!BlockDeviceManager.ReadPrimarySector(start, boot)) return false;
        if (boot[510] != 0x55 || boot[511] != 0xAA) return false;
        s_bytesPerSector = Read16(boot + 11);
        s_sectorsPerCluster = boot[13];
        s_reserved = Read16(boot + 14);
        s_fatCount = boot[16];
        ushort rootEntryCount = Read16(boot + 17);
        ushort totalSectors16 = Read16(boot + 19);
        ushort sectorsPerFat16 = Read16(boot + 22);
        uint totalSectors32 = Read32(boot + 32);
        s_sectorsPerFat = Read32(boot + 36);
        s_rootCluster = Read32(boot + 44);
        if (s_bytesPerSector != 512 || s_sectorsPerCluster == 0 ||
            s_sectorsPerCluster > 128 ||
            (s_sectorsPerCluster & (s_sectorsPerCluster - 1)) != 0 ||
            s_reserved == 0 || s_fatCount == 0 || s_sectorsPerFat == 0 ||
            rootEntryCount != 0 || sectorsPerFat16 != 0 || s_rootCluster < 2)
            return false;

        ulong volumeSectors = totalSectors16 != 0 ? totalSectors16 : totalSectors32;
        if (volumeSectors == 0 || volumeSectors > sectors) return false;

        ulong fatSectors = (ulong)s_fatCount * s_sectorsPerFat;
        if (fatSectors > volumeSectors || (ulong)s_reserved > volumeSectors - fatSectors)
            return false;
        ulong firstDataRelative = (ulong)s_reserved + fatSectors;
        if (firstDataRelative >= volumeSectors || start > 0xFFFFFFFFFFFFFFFFUL - firstDataRelative)
            return false;
        ulong dataSectors = volumeSectors - firstDataRelative;
        ulong clusterCount = dataSectors / s_sectorsPerCluster;
        if (clusterCount == 0 || clusterCount > 0x0FFFFFF5UL ||
            clusterCount > 0xFFFFFFFFFFFFFFFFUL - 2)
            return false;
        ulong clusterLimit = clusterCount + 2;
        if ((ulong)s_rootCluster >= clusterLimit) return false;

        ulong requiredFatBytes = clusterLimit * 4;
        ulong fatCapacityBytes = (ulong)s_sectorsPerFat * 512;
        if (requiredFatBytes > fatCapacityBytes) return false;
        if (start > 0xFFFFFFFFFFFFFFFFUL - s_reserved) return false;

        s_partitionStart = start;
        s_partitionSectors = volumeSectors;
        s_fatStartSector = start + s_reserved;
        s_fatSectors = s_sectorsPerFat;
        s_firstDataSector = start + firstDataRelative;
        s_clusterLimit = clusterLimit;
        s_totalClusters = clusterCount;
        s_mounted = true;
        RefreshFreeSpace();
        if (!RecoverPendingMove() || !RecoverPendingVfsTransaction())
        {
            s_mounted = false;
            return false;
        }
        return true;
    }

    internal static void RefreshFreeSpace()
    {
        if (!s_mounted) { s_freeClusters = 0; return; }
        byte* sector = stackalloc byte[512];
        ulong free = 0;
        ulong entry = 0;
        ulong requiredEntries = s_clusterLimit;
        for (ulong fatSectorOffset = 0; fatSectorOffset < s_fatSectors && entry < requiredEntries; fatSectorOffset++)
        {
            if (!BlockDeviceManager.ReadPrimarySector(s_fatStartSector + fatSectorOffset, sector))
            {
                s_freeClusters = 0;
                return;
            }
            for (int offset = 0; offset < 512 && entry < requiredEntries; offset += 4, entry++)
            {
                uint value = Read32(sector + offset) & 0x0FFFFFFF;
                if (entry >= 2 && value == 0) free++;
            }
        }
        s_freeClusters = free;
    }

    private static bool HasPciClass(byte classCode, byte subclass, byte programmingInterface)
    {
        PciDeviceCollection* devices = PlatformManager.PciDevices;
        if (devices == null) return false;
        for (int index = 0; index < devices->Count; index++)
            if (devices->Devices[index].ClassCode == classCode &&
                devices->Devices[index].Subclass == subclass &&
                devices->Devices[index].ProgrammingInterface == programmingInterface) return true;
        return false;
    }

    internal static void ListRoot()
    {
        if (!s_mounted) { Kernel.ConsoleWriteLine("ls: no FAT32 volume mounted"); return; }
        WalkDirectory(s_rootCluster, null, 0, 0);
    }

    internal static bool Stat(byte* name, int length, out uint size, out uint cluster, out byte attributes)
    {
        return StatPath(name, length, out size, out cluster, out attributes);
    }

    internal static bool StatPath(byte* path, int length, out uint size, out uint cluster, out byte attributes)
    {
        size = 0; cluster = 0; attributes = 0;
        if (!s_mounted || path == null || length <= 0) return false;
        uint resolvedSize = 0;
        uint resolvedCluster = 0;
        byte resolvedAttributes = 0;
        if (!ResolvePath(path, length, &resolvedSize, &resolvedCluster, &resolvedAttributes)) return false;
        size = resolvedSize;
        cluster = resolvedCluster;
        attributes = resolvedAttributes;
        return true;
    }

    internal static bool ReadFile(byte* name, int length, byte* destination, int capacity, out int bytesRead)
    {
        return ReadFilePath(name, length, destination, capacity, out bytesRead);
    }

    internal static bool ReadFilePath(byte* path, int length, byte* destination, int capacity, out int bytesRead)
    {
        bytesRead = 0;
        if (!s_mounted || path == null || length <= 0 || destination == null || capacity < 0)
            return false;
        uint size, cluster; byte attr;
        if (!StatPath(path, length, out size, out cluster, out attr) || (attr & 0x10) != 0) return false;
        return ReadFileByEntry(cluster, size, destination, capacity, out bytesRead);
    }

    internal static bool WriteFileInPlace(byte* path, int pathLength, byte* source, int length)
    {
        if (!s_mounted || path == null || pathLength <= 0 || source == null || length < 0)
            return false;
        uint fileSize, cluster; byte attr;
        if (!StatPath(path, pathLength, out fileSize, out cluster, out attr) || (attr & 0x10) != 0)
            return false;
        if ((uint)length > fileSize) return false;

        uint remainingFile = fileSize;
        int sourceOffset = 0;
        uint current = cluster;
        int clusterGuard = 0;
        byte* sector = stackalloc byte[512];
        while ((ulong)current >= 2 && (ulong)current < s_clusterLimit &&
            current < 0x0FFFFFF8 && remainingFile > 0 && clusterGuard++ < 65536)
        {
            if (!TryClusterToSector(current, out ulong first)) return false;
            for (uint sectorIndex = 0; sectorIndex < s_sectorsPerCluster && remainingFile > 0; sectorIndex++)
            {
                int validBytes = remainingFile > 512 ? 512 : (int)remainingFile;
                for (int index = 0; index < 512; index++) sector[index] = 0;
                int copy = length - sourceOffset;
                if (copy > validBytes) copy = validBytes;
                if (copy > 0)
                {
                    for (int index = 0; index < copy; index++) sector[index] = source[sourceOffset + index];
                    sourceOffset += copy;
                }
                if (!BlockDeviceManager.WritePrimarySector(first + sectorIndex, sector)) return false;
                remainingFile -= (uint)validBytes;
            }
            current = ReadFat(current);
        }
        return remainingFile == 0 && sourceOffset == length && Flush();
    }


    internal static bool ListDirectory(byte* path, int length, StorageDirectoryEntry* entries,
        int capacity, out int count)
    {
        count = 0;
        if (!s_mounted || entries == null || capacity <= 0) return false;
        uint directoryCluster = s_rootCluster;
        if (path != null && length > 0)
        {
            uint size; byte attributes;
            if (!ResolvePath(path, length, &size, &directoryCluster, &attributes) ||
                (attributes & 0x10) == 0 || directoryCluster < 2)
                return false;
        }
        return CollectDirectory(directoryCluster, entries, capacity, out count);
    }

    internal static bool ListDirectoryPage(byte* path, int pathLength,
        StorageDirectoryEntry* entries, int capacity, int offset,
        out int count, out int totalCount, out bool hasMore)
    {
        count = 0;
        totalCount = 0;
        hasMore = false;
        if (!s_mounted || entries == null || capacity <= 0 || offset < 0) return false;
        uint cluster = s_rootCluster;
        if (path != null && pathLength > 0)
        {
            uint size; byte attributes;
            if (!ResolvePath(path, pathLength, &size, &cluster, &attributes) ||
                (attributes & 0x10) == 0 || cluster < 2) return false;
        }
        return CollectDirectoryVfatPage(cluster, entries, capacity, offset,
            out count, out totalCount, out hasMore);
    }

    internal static bool ReadFileRange(byte* path, int pathLength, uint offset,
        byte* destination, int capacity, out int bytesRead)
    {
        bytesRead = 0;
        if (!s_mounted || path == null || pathLength <= 0 || destination == null || capacity < 0)
            return false;
        uint size, cluster; byte attributes;
        if (!StatPath(path, pathLength, out size, out cluster, out attributes) ||
            (attributes & 0x10) != 0 || offset > size)
            return false;
        uint remaining = size - offset;
        if (remaining > (uint)capacity) remaining = (uint)capacity;
        if (remaining == 0) return true;

        uint clusterSize = ClusterSize;
        uint skipClusters = clusterSize == 0 ? 0 : offset / clusterSize;
        uint clusterOffset = clusterSize == 0 ? 0 : offset % clusterSize;
        uint current = cluster;
        for (uint skipped = 0; skipped < skipClusters; skipped++)
        {
            current = ReadFat(current);
            if ((ulong)current < 2 || (ulong)current >= s_clusterLimit || current >= 0x0FFFFFF8)
                return false;
        }

        byte* sector = stackalloc byte[512];
        int output = 0;
        int clusterGuard = 0;
        while (remaining > 0 && (ulong)current >= 2 && (ulong)current < s_clusterLimit &&
            current < 0x0FFFFFF8 && clusterGuard++ < 65536)
        {
            if (!TryClusterToSector(current, out ulong first)) return false;
            uint firstSector = clusterOffset / 512;
            int byteOffset = (int)(clusterOffset % 512);
            for (uint sectorIndex = firstSector; sectorIndex < s_sectorsPerCluster && remaining > 0; sectorIndex++)
            {
                if (!BlockDeviceManager.ReadPrimarySector(first + sectorIndex, sector)) return false;
                int take = 512 - byteOffset;
                if ((uint)take > remaining) take = (int)remaining;
                for (int index = 0; index < take; index++) destination[output + index] = sector[byteOffset + index];
                output += take;
                remaining -= (uint)take;
                byteOffset = 0;
            }
            clusterOffset = 0;
            if (remaining > 0) current = ReadFat(current);
        }
        bytesRead = output;
        return remaining == 0;
    }

    internal static bool WriteFileRange(byte* path, int pathLength, uint offset,
        byte* source, int length, out int bytesWritten)
    {
        bytesWritten = 0;
        if (!s_mounted || path == null || pathLength <= 0 || source == null || length < 0)
            return false;
        uint size, cluster; byte attributes;
        if (!StatPath(path, pathLength, out size, out cluster, out attributes) ||
            (attributes & 0x10) != 0 || offset > size)
            return false;
        uint remaining = size - offset;
        if (remaining > (uint)length) remaining = (uint)length;
        if (remaining == 0) return true;

        uint clusterSize = ClusterSize;
        uint skipClusters = clusterSize == 0 ? 0 : offset / clusterSize;
        uint clusterOffset = clusterSize == 0 ? 0 : offset % clusterSize;
        uint current = cluster;
        for (uint skipped = 0; skipped < skipClusters; skipped++)
        {
            current = ReadFat(current);
            if ((ulong)current < 2 || (ulong)current >= s_clusterLimit || current >= 0x0FFFFFF8)
                return false;
        }

        byte* sector = stackalloc byte[512];
        int input = 0;
        int clusterGuard = 0;
        while (remaining > 0 && (ulong)current >= 2 && (ulong)current < s_clusterLimit &&
            current < 0x0FFFFFF8 && clusterGuard++ < 65536)
        {
            if (!TryClusterToSector(current, out ulong first)) return false;
            uint firstSector = clusterOffset / 512;
            int byteOffset = (int)(clusterOffset % 512);
            for (uint sectorIndex = firstSector; sectorIndex < s_sectorsPerCluster && remaining > 0; sectorIndex++)
            {
                int take = 512 - byteOffset;
                if ((uint)take > remaining) take = (int)remaining;
                if (byteOffset != 0 || take != 512)
                {
                    if (!BlockDeviceManager.ReadPrimarySector(first + sectorIndex, sector)) return false;
                }
                else
                {
                    for (int index = 0; index < 512; index++) sector[index] = 0;
                }
                for (int index = 0; index < take; index++) sector[byteOffset + index] = source[input + index];
                if (!BlockDeviceManager.WritePrimarySector(first + sectorIndex, sector)) return false;
                input += take;
                remaining -= (uint)take;
                byteOffset = 0;
            }
            clusterOffset = 0;
            if (remaining > 0) current = ReadFat(current);
        }
        bytesWritten = input;
        return remaining == 0 && Flush();
    }

    internal static StorageMoveResult MovePath(byte* sourcePath, int sourceLength,
        byte* destinationDirectory, int destinationLength) =>
        MovePathTransactional(sourcePath, sourceLength, destinationDirectory, destinationLength);

    internal static bool RecoverPendingMove()
    {
        if (!s_mounted) return false;
        byte* journal = stackalloc byte[JournalRecordSize];
        if (!ReadJournal(journal)) return true;
        byte state = journal[8];
        if (state == 0) return true;
        if (!ValidateJournal(journal))
        {
            ClearJournal();
            return false;
        }

        ulong sourceSector = Read64(journal + 16);
        ulong destinationSector = Read64(journal + 24);
        ulong dotDotSector = Read64(journal + 32);
        int sourceOffset = Read16(journal + 40);
        int destinationOffset = Read16(journal + 42);
        int dotDotOffset = Read16(journal + 44);
        bool hasDotDot = (journal[9] & 1) != 0;
        bool ok;
        if (state == JournalPrepared)
        {
            ok = WriteEntryBytes(destinationSector, destinationOffset, journal + 80) &&
                WriteEntryBytes(sourceSector, sourceOffset, journal + 48);
            if (ok && hasDotDot) ok = WriteEntryBytes(dotDotSector, dotDotOffset, journal + 144);
        }
        else
        {
            ok = WriteEntryBytes(destinationSector, destinationOffset, journal + 112);
            if (ok && hasDotDot) ok = WriteEntryBytes(dotDotSector, dotDotOffset, journal + 176);
            if (ok)
            {
                byte* deleted = stackalloc byte[32];
                CopyBytes(deleted, journal + 48, 32);
                deleted[0] = 0xE5;
                ok = WriteEntryBytes(sourceSector, sourceOffset, deleted);
            }
        }
        if (ok) ok = Flush();
        if (ok) ClearJournal();
        return ok;
    }

    private static StorageMoveResult MovePathCore(byte* sourcePath, int sourceLength,
        byte* destinationDirectory, int destinationLength)
    {
        if (!ResolveParent(sourcePath, sourceLength, out uint sourceParent,
            out int sourceNameStart, out int sourceNameLength))
            return StorageMoveResult.InvalidPath;
        byte* sourceEntryBuffer = stackalloc byte[32];
        bool sourceHasLongName;
        if (!FindEntryLocation(sourceParent, sourcePath + sourceNameStart, sourceNameLength,
            out ulong sourceSector, out int sourceOffset, sourceEntryBuffer, out sourceHasLongName))
            return sourceHasLongName ? StorageMoveResult.LongNameUnsupported : StorageMoveResult.SourceMissing;

        uint destinationCluster = s_rootCluster;
        if (destinationLength > 0)
        {
            uint size; byte attributes;
            if (!ResolvePath(destinationDirectory, destinationLength, &size, &destinationCluster, &attributes))
                return StorageMoveResult.DestinationMissing;
            if ((attributes & 0x10) == 0 || destinationCluster < 2)
                return StorageMoveResult.DestinationNotDirectory;
        }
        if (sourceParent == destinationCluster) return StorageMoveResult.Success;
        if (FindEntryInDirectory(destinationCluster, sourcePath + sourceNameStart,
            sourceNameLength, null, null, null))
            return StorageMoveResult.DestinationExists;

        bool sourceIsDirectory = (sourceEntryBuffer[11] & 0x10) != 0;
        if (sourceIsDirectory && PathIsWithin(destinationDirectory, destinationLength,
            sourcePath, sourceLength))
            return StorageMoveResult.RecursiveMove;

        byte* destinationBackup = stackalloc byte[32];
        if (!FindFreeDirectorySlot(destinationCluster, out ulong destinationSector,
            out int destinationOffset, destinationBackup))
            return StorageMoveResult.DestinationFull;

        byte* destinationEntry = stackalloc byte[32];
        CopyBytes(destinationEntry, sourceEntryBuffer, 32);
        byte* dotDotBackup = stackalloc byte[32];
        byte* dotDotEntry = stackalloc byte[32];
        ulong dotDotSector = 0;
        int dotDotOffset = 0;
        bool hasDotDot = false;
        if (sourceIsDirectory)
        {
            uint sourceCluster = ((uint)Read16(sourceEntryBuffer + 20) << 16) | Read16(sourceEntryBuffer + 26);
            byte* dotDotName = stackalloc byte[2];
            dotDotName[0] = (byte)'.';
            dotDotName[1] = (byte)'.';
            if (sourceCluster < 2 || !FindEntryLocation(sourceCluster, dotDotName, 2,
                out dotDotSector, out dotDotOffset, dotDotBackup))
                return StorageMoveResult.IoFailure;
            CopyBytes(dotDotEntry, dotDotBackup, 32);
            uint encodedParent = destinationCluster == s_rootCluster ? 0U : destinationCluster;
            Write16(dotDotEntry + 20, (ushort)(encodedParent >> 16));
            Write16(dotDotEntry + 26, (ushort)encodedParent);
            hasDotDot = true;
        }

        byte* journal = stackalloc byte[JournalRecordSize];
        for (int index = 0; index < JournalRecordSize; index++) journal[index] = 0;
        CopyAsciiBytes(journal, "DFSJNL1", 7);
        journal[8] = JournalPrepared;
        journal[9] = hasDotDot ? (byte)1 : (byte)0;
        Write64(journal + 16, sourceSector);
        Write64(journal + 24, destinationSector);
        Write64(journal + 32, dotDotSector);
        Write16(journal + 40, (ushort)sourceOffset);
        Write16(journal + 42, (ushort)destinationOffset);
        Write16(journal + 44, (ushort)dotDotOffset);
        CopyBytes(journal + 48, sourceEntryBuffer, 32);
        CopyBytes(journal + 80, destinationBackup, 32);
        CopyBytes(journal + 112, destinationEntry, 32);
        if (hasDotDot)
        {
            CopyBytes(journal + 144, dotDotBackup, 32);
            CopyBytes(journal + 176, dotDotEntry, 32);
        }
        SealJournal(journal);
        if (!WriteJournal(journal)) return StorageMoveResult.JournalUnavailable;

        if (!WriteEntryBytes(destinationSector, destinationOffset, destinationEntry))
        {
            RecoverPendingMove();
            return StorageMoveResult.IoFailure;
        }
        if (hasDotDot && !WriteEntryBytes(dotDotSector, dotDotOffset, dotDotEntry))
        {
            RecoverPendingMove();
            return StorageMoveResult.IoFailure;
        }
        if (!Flush())
        {
            RecoverPendingMove();
            return StorageMoveResult.IoFailure;
        }

        journal[8] = JournalDestinationCommitted;
        SealJournal(journal);
        if (!WriteJournal(journal))
        {
            RecoverPendingMove();
            return StorageMoveResult.JournalUnavailable;
        }

        byte* deletedSource = stackalloc byte[32];
        CopyBytes(deletedSource, sourceEntryBuffer, 32);
        deletedSource[0] = 0xE5;
        if (!WriteEntryBytes(sourceSector, sourceOffset, deletedSource))
        {
            RecoverPendingMove();
            return StorageMoveResult.IoFailure;
        }
        if (!Flush())
        {
            RecoverPendingMove();
            return StorageMoveResult.IoFailure;
        }
        journal[8] = JournalSourceDeleted;
        SealJournal(journal);
        if (!WriteJournal(journal)) return StorageMoveResult.JournalUnavailable;
        ClearJournal();
        return StorageMoveResult.Success;
    }

    private static bool ReadFileByEntry(uint cluster, uint size, byte* destination, int capacity, out int bytesRead)
    {
        bytesRead = 0;
        uint remaining = size;
        byte* sector = stackalloc byte[512];
        uint current = cluster;
        int output = 0;
        int clusterGuard = 0;
        uint heartbeatCounter = 0;
        while ((ulong)current >= 2 && (ulong)current < s_clusterLimit &&
            current < 0x0FFFFFF8 && remaining > 0 && clusterGuard++ < 65536)
        {
            if (!TryClusterToSector(current, out ulong first)) return false;
            uint sectorIndex = 0;
            while (sectorIndex < s_sectorsPerCluster && remaining > 0)
            {
                int available = capacity - output;
                if (available <= 0) { bytesRead = output; return true; }

                uint fullSectors = remaining / 512U;
                uint capacitySectors = (uint)available / 512U;
                uint clusterSectors = s_sectorsPerCluster - sectorIndex;
                uint batch = fullSectors;
                if (batch > capacitySectors) batch = capacitySectors;
                if (batch > clusterSectors) batch = clusterSectors;
                if (batch > 64U) batch = 64U;
                if (batch != 0)
                {
                    if (!BlockDeviceManager.ReadPrimarySectors(first + sectorIndex, batch,
                        destination + output)) return false;
                    uint bytes = batch * 512U;
                    output += (int)bytes;
                    remaining -= bytes;
                    sectorIndex += batch;
                    if ((++heartbeatCounter & 0x0FU) == 0) Kernel.ReportBootHeartbeat();
                    continue;
                }

                if (!BlockDeviceManager.ReadPrimarySector(first + sectorIndex, sector)) return false;
                int take = remaining > 512 ? 512 : (int)remaining;
                if (take > available) take = available;
                if (take <= 0) { bytesRead = output; return true; }
                for (int i = 0; i < take; i++) destination[output + i] = sector[i];
                output += take;
                remaining -= (uint)take;
                sectorIndex++;
                if ((++heartbeatCounter & 0x3FU) == 0) Kernel.ReportBootHeartbeat();
            }
            current = ReadFat(current);
        }
        bytesRead = output;
        return output == size || output == capacity;
    }

    private static bool ResolvePath(byte* path, int length, uint* outSize, uint* outCluster, byte* outAttr)
    {
        int position = 0;
        while (position < length && IsSeparator(path[position])) position++;
        if (position >= length)
        {
            if (outSize != null) *outSize = 0;
            if (outCluster != null) *outCluster = s_rootCluster;
            if (outAttr != null) *outAttr = 0x10;
            return true;
        }

        uint directory = s_rootCluster;
        while (position < length)
        {
            int start = position;
            while (position < length && !IsSeparator(path[position])) position++;
            int componentLength = position - start;
            while (position < length && IsSeparator(path[position])) position++;
            bool last = position >= length;
            uint size = 0; uint cluster = 0; byte attr = 0;
            if (componentLength <= 0 || !FindEntryInDirectory(directory, path + start, componentLength, &size, &cluster, &attr))
                return false;
            if (last)
            {
                if (outSize != null) *outSize = size;
                if (outCluster != null) *outCluster = cluster;
                if (outAttr != null) *outAttr = attr;
                return true;
            }
            if ((attr & 0x10) == 0 || cluster < 2) return false;
            directory = cluster;
        }
        return false;
    }

    private static bool FindEntryInDirectory(uint directoryCluster, byte* wanted, int wantedLength,
        uint* outSize, uint* outCluster, byte* outAttr) =>
        FindEntryVfat(directoryCluster, wanted, wantedLength, outSize, outCluster, outAttr);

    private static bool WalkDirectory(uint directoryCluster, byte* wanted, int wantedLength, int mode,
        uint* outSize = null, uint* outCluster = null, byte* outAttr = null)
    {
        uint cluster = directoryCluster;
        byte* sector = stackalloc byte[512];
        int clusterGuard = 0;
        while ((ulong)cluster >= 2 && (ulong)cluster < s_clusterLimit &&
            cluster < 0x0FFFFFF8 && clusterGuard++ < 65536)
        {
            if (!TryClusterToSector(cluster, out ulong first)) return false;
            for (uint s = 0; s < s_sectorsPerCluster; s++)
            {
                if (!BlockDeviceManager.ReadPrimarySector(first + s, sector)) return false;
                for (int off = 0; off < 512; off += 32)
                {
                    byte* entry = sector + off;
                    if (entry[0] == 0) return false;
                    if (entry[0] == 0xE5 || entry[11] == 0x0F || (entry[11] & 0x08) != 0) continue;
                    if (mode == 0) PrintEntry(entry);
                    else if (NameMatches(entry, wanted, wantedLength))
                    {
                        if (outSize != null) *outSize = Read32(entry + 28);
                        if (outCluster != null) *outCluster = ((uint)Read16(entry + 20) << 16) | Read16(entry + 26);
                        if (outAttr != null) *outAttr = entry[11];
                        return true;
                    }
                }
            }
            cluster = ReadFat(cluster);
        }
        return false;
    }

    private static void PrintEntry(byte* entry)
    {
        Kernel.ConsoleWrite((entry[11] & 0x10) != 0 ? "<DIR> " : "      ");
        WriteShortName(entry);
        Kernel.ConsoleWrite("  ");
        Kernel.ConsoleWriteUnsigned(Read32(entry + 28));
        Kernel.ConsoleWriteLine("");
    }

    private static void WriteShortName(byte* entry)
    {
        for (int i = 0; i < 8 && entry[i] != (byte)' '; i++) Kernel.ConsoleWriteByte(entry[i]);
        if (entry[8] != (byte)' ')
        {
            Kernel.ConsoleWriteByte((byte)'.');
            for (int i = 8; i < 11 && entry[i] != (byte)' '; i++) Kernel.ConsoleWriteByte(entry[i]);
        }
    }

    private static bool NameMatches(byte* entry, byte* name, int length)
    {
        byte* normalized = stackalloc byte[12];
        int count = 0;
        for (int i = 0; i < 8 && entry[i] != (byte)' '; i++) normalized[count++] = ToUpper(entry[i]);
        if (entry[8] != (byte)' ')
        {
            normalized[count++] = (byte)'.';
            for (int i = 8; i < 11 && entry[i] != (byte)' '; i++) normalized[count++] = ToUpper(entry[i]);
        }
        if (count != length) return false;
        for (int i = 0; i < count; i++) if (normalized[i] != ToUpper(name[i])) return false;
        return true;
    }

    private static bool IsSeparator(byte value) => value == (byte)'/' || value == (byte)'\\';
    private static byte ToUpper(byte c) => c >= (byte)'a' && c <= (byte)'z' ? (byte)(c - 32) : c;


    private static bool CollectDirectory(uint directoryCluster, StorageDirectoryEntry* entries,
        int capacity, out int count) =>
        CollectDirectoryVfat(directoryCluster, entries, capacity, out count);

    private static int CopyShortName(byte* entry, byte* destination, int capacity)
    {
        if (entry == null || destination == null || capacity <= 0) return 0;
        int count = 0;
        for (int index = 0; index < 8 && entry[index] != (byte)' ' && count < capacity - 1; index++)
            destination[count++] = entry[index];
        if (entry[8] != (byte)' ' && count < capacity - 1)
        {
            destination[count++] = (byte)'.';
            for (int index = 8; index < 11 && entry[index] != (byte)' ' && count < capacity - 1; index++)
                destination[count++] = entry[index];
        }
        return count;
    }

    private static bool ResolveParent(byte* path, int length, out uint parentCluster,
        out int nameStart, out int nameLength)
    {
        parentCluster = s_rootCluster;
        nameStart = 0;
        nameLength = 0;
        if (path == null || length <= 0) return false;
        int end = length;
        while (end > 0 && IsSeparator(path[end - 1])) end--;
        if (end <= 0) return false;
        int separator = -1;
        for (int index = 0; index < end; index++) if (IsSeparator(path[index])) separator = index;
        nameStart = separator + 1;
        nameLength = end - nameStart;
        if (nameLength <= 0 || nameLength > 63) return false;
        if (separator >= 0)
        {
            uint size = 0;
            uint resolvedParent = 0;
            byte attributes = 0;
            if (!ResolvePath(path, separator, &size, &resolvedParent, &attributes) ||
                (attributes & 0x10) == 0 || resolvedParent < 2)
                return false;
            parentCluster = resolvedParent;
        }
        return true;
    }

    private static bool FindEntryLocation(uint directoryCluster, byte* wanted, int wantedLength,
        out ulong sectorNumber, out int entryOffset, byte* entryCopy)
    {
        bool ignoredLongName;
        return FindEntryLocation(directoryCluster, wanted, wantedLength, out sectorNumber,
            out entryOffset, entryCopy, out ignoredLongName);
    }

    private static bool FindEntryLocation(uint directoryCluster, byte* wanted, int wantedLength,
        out ulong sectorNumber, out int entryOffset, byte* entryCopy, out bool hasLongName) =>
        FindEntryLocationVfat(directoryCluster, wanted, wantedLength,
            out sectorNumber, out entryOffset, entryCopy, out hasLongName);

    private static bool FindFreeDirectorySlot(uint directoryCluster, out ulong sectorNumber,
        out int entryOffset, byte* entryBackup)
    {
        sectorNumber = 0;
        entryOffset = 0;
        if (entryBackup == null) return false;
        uint cluster = directoryCluster;
        byte* sector = stackalloc byte[512];
        int guard = 0;
        while ((ulong)cluster >= 2 && (ulong)cluster < s_clusterLimit &&
            cluster < 0x0FFFFFF8 && guard++ < 65536)
        {
            if (!TryClusterToSector(cluster, out ulong first)) return false;
            for (uint sectorIndex = 0; sectorIndex < s_sectorsPerCluster; sectorIndex++)
            {
                ulong currentSector = first + sectorIndex;
                if (!BlockDeviceManager.ReadPrimarySector(currentSector, sector)) return false;
                for (int offset = 0; offset < 512; offset += 32)
                {
                    byte* entry = sector + offset;
                    if (entry[0] != 0 && entry[0] != 0xE5) continue;
                    CopyBytes(entryBackup, entry, 32);
                    sectorNumber = currentSector;
                    entryOffset = offset;
                    return true;
                }
            }
            cluster = ReadFat(cluster);
        }
        return false;
    }

    private static bool WriteEntryBytes(ulong sectorNumber, int entryOffset, byte* entry)
    {
        if (entry == null || entryOffset < 0 || entryOffset > 480 || (entryOffset & 31) != 0)
            return false;
        byte* sector = stackalloc byte[512];
        if (!BlockDeviceManager.ReadPrimarySector(sectorNumber, sector)) return false;
        CopyBytes(sector + entryOffset, entry, 32);
        return BlockDeviceManager.WritePrimarySector(sectorNumber, sector);
    }

    private static bool IsSafePath(byte* path, int length, bool allowRoot)
    {
        if (length == 0) return allowRoot;
        if (path == null || length < 0 || length > 239) return false;
        int componentStart = 0;
        for (int index = 0; index <= length; index++)
        {
            bool end = index == length || IsSeparator(path[index]);
            if (!end) continue;
            int componentLength = index - componentStart;
            if (componentLength <= 0 || componentLength > 63) return false;
            if ((componentLength == 1 && path[componentStart] == (byte)'.') ||
                (componentLength == 2 && path[componentStart] == (byte)'.' && path[componentStart + 1] == (byte)'.'))
                return false;
            componentStart = index + 1;
        }
        return true;
    }

    private static bool IsProtectedSourcePath(byte* path, int length)
    {
        int separator = -1;
        for (int index = 0; index < length; index++)
            if (IsSeparator(path[index])) { separator = index; break; }
        int firstLength = separator >= 0 ? separator : length;
        if (PathEquals(path, firstLength, "EFI") || PathEquals(path, firstLength, "CONFIG") ||
            PathEquals(path, firstLength, "SYSTEM")) return true;

        if (separator < 0)
            return PathEquals(path, length, "PROGRAMS") || PathEquals(path, length, "PACKAGES") ||
                PathEquals(path, length, "USERS") || PathEquals(path, length, "PUBLIC") ||
                PathEquals(path, length, "MEDIA") || PathEquals(path, length, "FONTS") ||
                PathEquals(path, length, "RECYCLE") || PathEquals(path, length, "TEMP");

        // Protect the structural directories that define the boot, package,
        // compatibility, public-data, media, and account-profile namespaces.
        // Their contents may be moved, but moving one of these roots would
        // strand configuration records or make the next login unbootable.
        if (PathEqualsCanonical(path, length, "PROGRAMS/COMPAT") ||
            PathEqualsCanonical(path, length, "PROGRAMS/COMPAT/WINDOWS") ||
            PathEqualsCanonical(path, length, "PROGRAMS/COMPAT/LINUX") ||
            PathEqualsCanonical(path, length, "PROGRAMS/COMPAT/ANDROID") ||
            PathEqualsCanonical(path, length, "PROGRAMS/COMPAT/MAC") ||
            PathEqualsCanonical(path, length, "PACKAGES/INBOX") ||
            PathEqualsCanonical(path, length, "PACKAGES/STAGING") ||
            PathEqualsCanonical(path, length, "PACKAGES/DRIVERS") ||
            PathEqualsCanonical(path, length, "PACKAGES/FOREIGN") ||
            PathEqualsCanonical(path, length, "PACKAGES/QUARANT") ||
            PathEqualsCanonical(path, length, "PUBLIC/DESKTOP") ||
            PathEqualsCanonical(path, length, "PUBLIC/DOCS") ||
            PathEqualsCanonical(path, length, "MEDIA/IMAGES") ||
            PathEqualsCanonical(path, length, "MEDIA/MUSIC") ||
            PathEqualsCanonical(path, length, "MEDIA/VIDEO")) return true;

        if (PathEqualsCanonical(path, length, "USERS/ADMIN") ||
            PathEqualsCanonical(path, length, "USERS/ADMIN/DESKTOP") ||
            PathEqualsCanonical(path, length, "USERS/ADMIN/DOCS") ||
            PathEqualsCanonical(path, length, "USERS/ADMIN/DOCUMENTS") ||
            PathEqualsCanonical(path, length, "USERS/ADMIN/DOWNLOAD") ||
            PathEqualsCanonical(path, length, "USERS/ADMIN/DOWNLOADS") ||
            PathEqualsCanonical(path, length, "USERS/ADMIN/PICTURES") ||
            PathEqualsCanonical(path, length, "USERS/ADMIN/MUSIC") ||
            PathEqualsCanonical(path, length, "USERS/ADMIN/STARTMENU") ||
            PathEqualsCanonical(path, length, "USERS/ADMIN/APPDATA")) return true;

        for (byte slot = 1; slot <= 7; slot++)
        {
            if (IsProtectedNumericProfilePath(path, length, slot)) return true;
        }
        return false;
    }

    private static bool IsProtectedNumericProfilePath(byte* path, int length, byte slot)
    {
        byte* profile = stackalloc byte[32];
        int position = CopyPathLiteral(profile, 32, "USERS/USER");
        if (position <= 0 || position >= 31) return false;
        profile[position++] = (byte)('0' + slot);
        if (PathEqualsBytes(path, length, profile, position)) return true;
        return PathEqualsProfileChild(path, length, profile, position, "DESKTOP") ||
            PathEqualsProfileChild(path, length, profile, position, "DOCS") ||
            PathEqualsProfileChild(path, length, profile, position, "DOCUMENTS") ||
            PathEqualsProfileChild(path, length, profile, position, "DOWNLOAD") ||
            PathEqualsProfileChild(path, length, profile, position, "DOWNLOADS") ||
            PathEqualsProfileChild(path, length, profile, position, "PICTURES") ||
            PathEqualsProfileChild(path, length, profile, position, "MUSIC") ||
            PathEqualsProfileChild(path, length, profile, position, "STARTMENU") ||
            PathEqualsProfileChild(path, length, profile, position, "APPDATA");
    }

    private static bool PathEqualsProfileChild(byte* path, int length, byte* profile,
        int profileLength, string child)
    {
        if (profile == null || profileLength <= 0 || profileLength >= 31) return false;
        byte* candidate = stackalloc byte[32];
        for (int index = 0; index < profileLength; index++) candidate[index] = profile[index];
        int position = profileLength;
        candidate[position++] = (byte)'/';
        fixed (char* characters = child)
        {
            int childLength = child.Length;
            if (childLength <= 0 || position + childLength >= 32) return false;
            for (int index = 0; index < childLength; index++)
                candidate[position++] = (byte)characters[index];
        }
        return PathEqualsBytes(path, length, candidate, position);
    }

    private static bool PathEqualsBytes(byte* left, int leftLength, byte* right, int rightLength)
    {
        if (left == null || right == null || leftLength != rightLength) return false;
        for (int index = 0; index < leftLength; index++)
        {
            byte expected = right[index];
            if (expected == (byte)'/' && IsSeparator(left[index])) continue;
            if (ToUpper(left[index]) != ToUpper(expected)) return false;
        }
        return true;
    }

    private static bool PathEqualsCanonical(byte* path, int length, string expected)
    {
        fixed (char* characters = expected)
        {
            int expectedLength = expected.Length;
            if (expectedLength != length) return false;
            for (int index = 0; index < length; index++)
            {
                byte expectedByte = (byte)characters[index];
                if (expectedByte == (byte)'/' && IsSeparator(path[index])) continue;
                if (ToUpper(path[index]) != ToUpper(expectedByte)) return false;
            }
            return true;
        }
    }

    private static bool PathIsWithin(byte* destination, int destinationLength,
        byte* source, int sourceLength)
    {
        if (destinationLength < sourceLength || sourceLength <= 0) return false;
        for (int index = 0; index < sourceLength; index++)
            if (ToUpper(destination[index]) != ToUpper(source[index])) return false;
        return destinationLength == sourceLength || IsSeparator(destination[sourceLength]);
    }

    private static bool PathEquals(byte* path, int length, string expected)
    {
        fixed (char* characters = expected)
        {
            int expectedLength = expected.Length;
            if (expectedLength != length) return false;
            for (int index = 0; index < length; index++)
                if (ToUpper(path[index]) != ToUpper((byte)characters[index])) return false;
            return true;
        }
    }

    private static bool ReadJournal(byte* journal)
    {
        byte* path = stackalloc byte[32];
        int length = CopyPathLiteral(path, 32, "CONFIG/FSJOURN.BIN");
        int read;
        if (!ReadFilePath(path, length, journal, JournalRecordSize, out read)) return false;
        return read == JournalRecordSize;
    }

    private static bool WriteJournal(byte* journal)
    {
        byte* path = stackalloc byte[32];
        int length = CopyPathLiteral(path, 32, "CONFIG/FSJOURN.BIN");
        return WriteFileInPlace(path, length, journal, JournalRecordSize);
    }

    private static void ClearJournal()
    {
        byte* journal = stackalloc byte[JournalRecordSize];
        for (int index = 0; index < JournalRecordSize; index++) journal[index] = 0;
        WriteJournal(journal);
    }

    private static bool ValidateJournal(byte* journal)
    {
        if (journal == null || journal[0] != (byte)'D' || journal[1] != (byte)'F' ||
            journal[2] != (byte)'S' || journal[3] != (byte)'J' || journal[4] != (byte)'N' ||
            journal[5] != (byte)'L' || journal[6] != (byte)'1') return false;
        uint stored = Read32(journal + 12);
        Write32(journal + 12, 0);
        uint actual = JournalChecksum(journal);
        Write32(journal + 12, stored);
        if (stored != actual || journal[8] < JournalPrepared || journal[8] > JournalSourceDeleted)
            return false;
        ulong sourceSector = Read64(journal + 16);
        ulong destinationSector = Read64(journal + 24);
        ulong dotDotSector = Read64(journal + 32);
        int sourceOffset = Read16(journal + 40);
        int destinationOffset = Read16(journal + 42);
        int dotDotOffset = Read16(journal + 44);
        if (!IsValidJournalLocation(sourceSector, sourceOffset) ||
            !IsValidJournalLocation(destinationSector, destinationOffset)) return false;
        return (journal[9] & 1) == 0 || IsValidJournalLocation(dotDotSector, dotDotOffset);
    }

    private static bool IsValidJournalLocation(ulong sector, int offset)
    {
        if (offset < 0 || offset > 480 || (offset & 31) != 0) return false;
        ulong partitionEnd = s_partitionStart + s_partitionSectors;
        if (partitionEnd < s_partitionStart) return false;
        return sector >= s_firstDataSector && sector < partitionEnd;
    }

    private static void SealJournal(byte* journal)
    {
        Write32(journal + 12, 0);
        Write32(journal + 12, JournalChecksum(journal));
    }

    private static uint JournalChecksum(byte* journal)
    {
        uint hash = 2166136261U;
        for (int index = 0; index < JournalRecordSize; index++)
        {
            hash ^= journal[index];
            hash *= 16777619U;
        }
        return hash;
    }

    private static int CopyPathLiteral(byte* destination, int capacity, string value)
    {
        fixed (char* characters = value)
        {
            int length = value.Length;
            if (length >= capacity) length = capacity - 1;
            for (int index = 0; index < length; index++) destination[index] = (byte)characters[index];
            destination[length] = 0;
            return length;
        }
    }

    private static void CopyAsciiBytes(byte* destination, string value, int maximum)
    {
        fixed (char* characters = value)
        {
            int length = value.Length;
            if (length > maximum) length = maximum;
            for (int index = 0; index < length; index++) destination[index] = (byte)characters[index];
        }
    }

    private static void CopyBytes(byte* destination, byte* source, int length)
    {
        for (int index = 0; index < length; index++) destination[index] = source[index];
    }

    private static void Write16(byte* data, ushort value)
    {
        data[0] = (byte)value;
        data[1] = (byte)(value >> 8);
    }

    private static void Write32(byte* data, uint value)
    {
        data[0] = (byte)value;
        data[1] = (byte)(value >> 8);
        data[2] = (byte)(value >> 16);
        data[3] = (byte)(value >> 24);
    }

    private static ulong Read64(byte* data) => Read32(data) | ((ulong)Read32(data + 4) << 32);

    private static void Write64(byte* data, ulong value)
    {
        Write32(data, (uint)value);
        Write32(data + 4, (uint)(value >> 32));
    }

    private static bool TryClusterToSector(uint cluster, out ulong sector)
    {
        sector = 0;
        if ((ulong)cluster < 2 || (ulong)cluster >= s_clusterLimit) return false;
        ulong relativeCluster = (ulong)cluster - 2;
        if (relativeCluster > 0xFFFFFFFFFFFFFFFFUL / s_sectorsPerCluster) return false;
        ulong relativeSector = relativeCluster * s_sectorsPerCluster;
        if (relativeSector >= s_partitionSectors ||
            s_firstDataSector > 0xFFFFFFFFFFFFFFFFUL - relativeSector)
            return false;
        ulong first = s_firstDataSector + relativeSector;
        if (s_partitionStart > 0xFFFFFFFFFFFFFFFFUL - s_partitionSectors) return false;
        ulong partitionEnd = s_partitionStart + s_partitionSectors;
        if (first < s_partitionStart || first >= partitionEnd ||
            (ulong)s_sectorsPerCluster > partitionEnd - first)
            return false;
        sector = first;
        return true;
    }

    private static uint ReadFat(uint cluster)
    {
        if ((ulong)cluster < 2 || (ulong)cluster >= s_clusterLimit) return 0x0FFFFFFF;
        ulong offset = (ulong)cluster * 4;
        ulong fatSectorOffset = offset / 512;
        if (fatSectorOffset >= s_fatSectors ||
            s_fatStartSector > 0xFFFFFFFFFFFFFFFFUL - fatSectorOffset)
            return 0x0FFFFFFF;
        ulong sector = s_fatStartSector + fatSectorOffset;
        int index = (int)(offset % 512);
        byte* data = stackalloc byte[512];
        if (!BlockDeviceManager.ReadPrimarySector(sector, data)) return 0x0FFFFFFF;
        return Read32(data + index) & 0x0FFFFFFF;
    }

    private static ushort Read16(byte* p) => (ushort)(p[0] | p[1] << 8);
    private static uint Read32(byte* p) => (uint)(p[0] | p[1] << 8 | p[2] << 16 | p[3] << 24);
}

internal enum StorageInitializationStatus : byte
{
    NotStarted = 0,
    DataDiskMissing = 1,
    LegacyDriverFailed = 2,
    ModernVirtioUnsupported = 3,
    GptMissing = 4,
    FatValidationFailed = 5,
    MountedDegraded = 6,
    MountedDurable = 7,
    SupportedDriverFailed = 8,
    DuplicateDiskIdentity = 9,
    InstalledStateFailed = 10
}

internal static unsafe partial class StorageStack
{
    private static bool s_blockReady;
    private static bool s_gptReady;
    private static ulong s_partitionStart;
    private static ulong s_partitionSectors;
    private static ulong s_persistentBootGeneration;
    private static bool s_persistenceSentinelReady;
    private static StorageInitializationStatus s_initializationStatus;

    internal static bool IsMounted => Fat32FileSystem.IsMounted;
    internal static bool IsWritable => Fat32FileSystem.IsMounted && s_blockReady;
    internal static bool DurabilityAvailable => IsMounted && BlockDeviceManager.PrimarySupportsFlush &&
        s_persistenceSentinelReady && InstalledSystemLifecycle.StateReady;
    internal static ulong PersistentBootGeneration => s_persistentBootGeneration;
    internal static StorageInitializationStatus InitializationStatus => s_initializationStatus;
    internal static ulong SystemPartitionStart => s_partitionStart;
    internal static bool Ext4Mounted => Ext4FileSystem.IsMounted;
    internal static bool ApfsMounted => ApfsReadOnlyFileSystem.IsMounted;
    internal static ulong TotalBytes => Fat32FileSystem.TotalBytes;
    internal static ulong FreeBytes => Fat32FileSystem.FreeBytes;
    internal static ulong UsedBytes => Fat32FileSystem.UsedBytes;
    internal static uint ClusterSize => Fat32FileSystem.ClusterSize;
    internal static string PrimaryTransportName => InstalledSystemLifecycle.TransportName(BlockDeviceManager.PrimaryTransport);
    internal static ulong InstalledDiskIdentity => InstalledSystemLifecycle.DiskIdentity;
    internal static bool PreviousShutdownUnclean => InstalledSystemLifecycle.PreviousShutdownUnclean;
    internal static uint ConsistencyRepairs => InstalledSystemLifecycle.ConsistencyRepairs;

    internal static void Initialize()
    {
        s_blockReady = false;
        s_gptReady = false;
        s_partitionStart = 0;
        s_partitionSectors = 0;
        s_persistentBootGeneration = 0;
        s_persistenceSentinelReady = false;
        s_initializationStatus = StorageInitializationStatus.NotStarted;

        Kernel.ReportBootProgress(65, DefenderBootProgressStage.SelectingInstalledDisk);
        Kernel.ConsoleWriteLine("[STORAGE] Probing installed-system block-device path...");
        Kernel.ConsoleWrite("[STORAGE] Registered block devices: ");
        Kernel.ConsoleWriteUnsigned((ulong)BlockDeviceManager.DeviceCount);
        Kernel.ConsoleWriteLine("");

        bool selected = InstalledSystemLifecycle.SelectInstalledSystemDisk();
        s_blockReady = selected && BlockDeviceManager.PrimaryReady;
        if (!s_blockReady)
        {
            bool legacyPresent = HasPciDevice(0x1AF4, 0x1001);
            bool modernPresent = HasPciDevice(0x1AF4, 0x1042);
            bool ahciPresent = HasPciClass(0x01, 0x06, 0x01);
            bool nvmePresent = HasPciClass(0x01, 0x08, 0x02);
            if (InstalledSystemLifecycle.DuplicateIdentityDetected)
            {
                s_initializationStatus = StorageInitializationStatus.DuplicateDiskIdentity;
                Kernel.ConsoleWriteLine("[STORAGE] Duplicate GPT disk identity blocked deterministic root selection.");
            }
            else if (BlockDeviceManager.DeviceCount > 0)
            {
                s_initializationStatus = StorageInitializationStatus.GptMissing;
                Kernel.ConsoleWriteLine("[STORAGE] Block devices are active, but no valid installed GPT/FAT system disk was found.");
            }
            else if (modernPresent || ahciPresent || nvmePresent || legacyPresent)
            {
                s_initializationStatus = legacyPresent && !modernPresent && !ahciPresent && !nvmePresent
                    ? StorageInitializationStatus.LegacyDriverFailed
                    : StorageInitializationStatus.SupportedDriverFailed;
                Kernel.ConsoleWriteLine("[STORAGE] A supported storage controller is present, but driver initialization failed.");
            }
            else
            {
                s_initializationStatus = StorageInitializationStatus.DataDiskMissing;
                Kernel.ConsoleWriteLine("[STORAGE] No supported modern VirtIO, AHCI/SATA, NVMe, or legacy VirtIO disk is attached.");
            }
            Kernel.ConsoleWriteLine("[STORAGE] Persistent root unavailable; runtime changes remain ephemeral.");
            return;
        }

        BlockDeviceSnapshot snapshot = default;
        if (BlockDeviceManager.GetPrimarySnapshot(&snapshot))
        {
            Kernel.ConsoleWrite("[STORAGE] Selected installed device 0x");
            Kernel.ConsoleWriteHex(snapshot.DeviceId);
            Kernel.ConsoleWrite(" transport=");
            Kernel.ConsoleWrite(InstalledSystemLifecycle.TransportName(snapshot.Transport));
            Kernel.ConsoleWrite(" sectors=");
            Kernel.ConsoleWriteUnsigned(snapshot.CapacitySectors);
            Kernel.ConsoleWrite(" sector-size=");
            Kernel.ConsoleWriteUnsigned(snapshot.SectorSize);
            Kernel.ConsoleWrite(" flush=");
            Kernel.ConsoleWriteLine((snapshot.Capabilities & BlockDeviceCapabilities.Flush) != 0 ? "yes" : "no");
        }

        Kernel.ReportBootProgress(66, DefenderBootProgressStage.ReadingGpt);
        bool inventoryReady = PartitionManagerRuntime.Initialize();
        s_gptReady = GptPartitionTable.TryFindFatPartition(out s_partitionStart, out s_partitionSectors);
        if (!s_gptReady)
        {
            s_initializationStatus = StorageInitializationStatus.GptMissing;
            Kernel.ConsoleWriteLine("[GPT] No mountable GPT FAT partition found on selected installed disk.");
            Kernel.ConsoleWriteLine(@"[GPT] Run build\Format-DefenderDisk.ps1 -Force only for an intentional clean installation.");
            return;
        }
        Kernel.ReportBootProgress(67, DefenderBootProgressStage.MountingSystemVolume);
        if (!Fat32FileSystem.Mount(s_partitionStart, s_partitionSectors))
        {
            s_initializationStatus = StorageInitializationStatus.FatValidationFailed;
            Kernel.ConsoleWriteLine("[FAT32] BPB validation, journal recovery, or bounded consistency repair failed.");
            return;
        }
        MountManager.MarkMounted(BlockDeviceManager.PrimaryDeviceId, s_partitionStart, false);
        Kernel.ConsoleWrite("[FAT32] Mounted installed root read/write at /, first LBA ");
        Kernel.ConsoleWriteUnsigned(s_partitionStart);
        Kernel.ConsoleWriteLine("");
        Kernel.ConsoleWrite("[FAT32] Total bytes: ");
        Kernel.ConsoleWriteUnsigned(Fat32FileSystem.TotalBytes);
        Kernel.ConsoleWrite(" free bytes: ");
        Kernel.ConsoleWriteUnsigned(Fat32FileSystem.FreeBytes);
        Kernel.ConsoleWriteLine("");

        Kernel.ReportBootProgress(68, DefenderBootProgressStage.ValidatingPersistentState);
        s_persistenceSentinelReady = AdvancePersistentBootGeneration(out ulong previousGeneration,
            out s_persistentBootGeneration);
        if (s_persistenceSentinelReady)
        {
            Kernel.ConsoleWrite("[STORAGE] Persistent boot generation advanced from ");
            Kernel.ConsoleWriteUnsigned(previousGeneration);
            Kernel.ConsoleWrite(" to ");
            Kernel.ConsoleWriteUnsigned(s_persistentBootGeneration);
            Kernel.ConsoleWriteLine(".");
        }
        else Kernel.ConsoleWriteLine("[STORAGE] Persistent boot-generation sentinel could not be committed.");

        bool installedStateReady = s_persistenceSentinelReady &&
            InstalledSystemLifecycle.BeginMountedSession(s_persistentBootGeneration);
        if (installedStateReady)
        {
            Kernel.ConsoleWrite("[STORAGE] Installed disk identity: 0x");
            Kernel.ConsoleWriteHex(InstalledSystemLifecycle.DiskIdentity);
            Kernel.ConsoleWriteLine("");
        }
        else
        {
            s_initializationStatus = StorageInitializationStatus.InstalledStateFailed;
            Kernel.ConsoleWriteLine("[STORAGE] Installed-system clean/dirty state could not be committed.");
        }

        if (BlockDeviceManager.PrimarySupportsFlush && s_persistenceSentinelReady && installedStateReady)
        {
            s_initializationStatus = StorageInitializationStatus.MountedDurable;
            Kernel.ConsoleWriteLine("[STORAGE] PERSISTENCE READY: installed root, boot sentinel, clean-state journal, and device flush barriers are active.");
        }
        else if (s_initializationStatus != StorageInitializationStatus.InstalledStateFailed)
        {
            s_initializationStatus = StorageInitializationStatus.MountedDegraded;
            Kernel.ConsoleWriteLine("[STORAGE] PERSISTENCE DEGRADED: mount succeeded but the complete durability path is unavailable.");
        }

        Kernel.ReportBootProgress(69, DefenderBootProgressStage.ScanningAuxiliaryFilesystems);
        if (inventoryReady && PartitionManagerRuntime.Scan())
        {
            int ext4 = PartitionManagerRuntime.FindFirst(DefenderPartitionKind.Ext4);
            if (ext4 >= 0 && PartitionManagerRuntime.MountReadOnly(ext4))
                Kernel.ConsoleWriteLine("[EXT4] Mounted read-only at EXT4/");
            int apfs = PartitionManagerRuntime.FindFirst(DefenderPartitionKind.Apfs);
            if (apfs >= 0 && PartitionManagerRuntime.MountReadOnly(apfs))
                Kernel.ConsoleWriteLine("[APFS] Mounted verified container inventory at APFS/");
            int iso = PartitionManagerRuntime.FindFirst(DefenderPartitionKind.Iso9660);
            if (iso >= 0 && PartitionManagerRuntime.MountReadOnly(iso))
                Kernel.ConsoleWriteLine(Iso9660FileSystem.Joliet ?
                    "[ISO9660] Mounted read-only Joliet volume at ISO9660/" :
                    "[ISO9660] Mounted read-only volume at ISO9660/");
            int squash = PartitionManagerRuntime.FindFirst(DefenderPartitionKind.SquashFs);
            if (squash >= 0 && PartitionManagerRuntime.MountReadOnly(squash))
                Kernel.ConsoleWriteLine("[SQUASHFS] Mounted validated read-only image inventory at SQUASHFS/");
            else
            {
                int erofs = PartitionManagerRuntime.FindFirst(DefenderPartitionKind.Erofs);
                if (erofs >= 0 && PartitionManagerRuntime.MountReadOnly(erofs))
                    Kernel.ConsoleWriteLine("[EROFS] Mounted validated read-only image inventory at EROFS/");
            }
        }
    }

    internal static bool Sync()
    {
        if (!IsMounted || !BlockDeviceManager.PrimarySupportsFlush) return false;
        return BlockDeviceManager.FlushPrimary();
    }

    internal static bool PrepareForPowerTransition()
    {
        if (!IsMounted || !BlockDeviceManager.PrimarySupportsFlush) return false;
        if (!InstalledSystemLifecycle.PrepareForPowerTransition(s_persistentBootGeneration)) return false;
        return BlockDeviceManager.FlushPrimary();
    }

    internal static string DescribeInitializationStatus()
    {
        return s_initializationStatus switch
        {
            StorageInitializationStatus.DataDiskMissing => "data disk not attached",
            StorageInitializationStatus.LegacyDriverFailed => "legacy VirtIO driver failed",
            StorageInitializationStatus.ModernVirtioUnsupported => "modern VirtIO compatibility failure",
            StorageInitializationStatus.SupportedDriverFailed => "supported storage driver failed",
            StorageInitializationStatus.DuplicateDiskIdentity => "duplicate installed-disk identity",
            StorageInitializationStatus.InstalledStateFailed => "installed clean-state journal failed",
            StorageInitializationStatus.GptMissing => "installed GPT FAT partition missing",
            StorageInitializationStatus.FatValidationFailed => "FAT32 validation/recovery failed",
            StorageInitializationStatus.MountedDegraded => "mounted without flush durability",
            StorageInitializationStatus.MountedDurable => "persistent root mounted with flush durability",
            _ => "storage initialization not started"
        };
    }

    private static bool AdvancePersistentBootGeneration(out ulong previous, out ulong current)
    {
        previous = 0;
        current = 0;
        const int FileSize = 4096;
        byte* path = stackalloc byte[32];
        int pathLength = PlatformText.Copy(path, 32, "CONFIG/BOOTGEN.CFG");
        byte* prefix = stackalloc byte[64];
        int prefixLength = PlatformText.Copy(prefix, 64,
            "DEFENDER-BOOT-GENERATION-V1\r\nGENERATION=");
        if (pathLength <= 0 || prefixLength <= 0) return false;

        byte* content = stackalloc byte[FileSize];
        uint size;
        uint cluster;
        byte attributes;
        bool exists = Fat32FileSystem.StatPath(path, pathLength, out size, out cluster, out attributes);
        if (!exists)
        {
            BuildBootGenerationContent(content, FileSize, prefix, prefixLength, 1);
            if (!Fat32FileSystem.EnsureSystemFile(path, pathLength, content, FileSize)) return false;
            current = 1;
            return true;
        }
        if ((attributes & 0x10) != 0 || size != FileSize) return false;

        int bytesRead;
        if (!Fat32FileSystem.ReadFilePath(path, pathLength, content, FileSize, out bytesRead) ||
            bytesRead != FileSize) return false;
        for (int index = 0; index < prefixLength; index++)
            if (content[index] != prefix[index]) return false;

        int position = prefixLength;
        bool digit = false;
        ulong generation = 0;
        while (position < FileSize && content[position] >= (byte)'0' && content[position] <= (byte)'9')
        {
            ulong value = (ulong)(content[position] - (byte)'0');
            if (generation > (0xFFFFFFFFFFFFFFFFUL - value) / 10) return false;
            generation = generation * 10 + value;
            position++;
            digit = true;
        }
        if (!digit || generation == 0xFFFFFFFFFFFFFFFFUL) return false;
        previous = generation;
        current = generation + 1;
        BuildBootGenerationContent(content, FileSize, prefix, prefixLength, current);
        return Fat32FileSystem.WriteFileInPlace(path, pathLength, content, FileSize);
    }

    private static void BuildBootGenerationContent(byte* destination, int capacity,
        byte* prefix, int prefixLength, ulong generation)
    {
        for (int index = 0; index < capacity; index++) destination[index] = 0;
        int position = 0;
        for (int index = 0; index < prefixLength && position < capacity; index++)
            destination[position++] = prefix[index];
        byte* digits = stackalloc byte[32];
        int count = 0;
        do
        {
            digits[count++] = (byte)((byte)'0' + (byte)(generation % 10));
            generation /= 10;
        }
        while (generation != 0 && count < 32);
        for (int index = count - 1; index >= 0 && position < capacity; index--)
            destination[position++] = digits[index];
        if (position < capacity) destination[position++] = (byte)'\r';
        if (position < capacity) destination[position] = (byte)'\n';
    }

    private static bool HasPciClass(byte classCode, byte subclass, byte programmingInterface)
    {
        PciDeviceCollection* devices = PlatformManager.PciDevices;
        if (devices == null) return false;
        for (int index = 0; index < devices->Count; index++)
            if (devices->Devices[index].ClassCode == classCode &&
                devices->Devices[index].Subclass == subclass &&
                devices->Devices[index].ProgrammingInterface == programmingInterface) return true;
        return false;
    }

    private static bool HasPciDevice(ushort vendorId, ushort deviceId)
    {
        PciDeviceCollection* devices = PlatformManager.PciDevices;
        if (devices == null) return false;
        for (int index = 0; index < devices->Count; index++)
            if (devices->Devices[index].VendorId == vendorId && devices->Devices[index].DeviceId == deviceId)
                return true;
        return false;
    }

    internal static void ListRoot()
    {
        Fat32FileSystem.ListRoot();
        if (Ext4FileSystem.IsMounted) Kernel.ConsoleWriteLine("<DIR> EXT4");
        if (ApfsReadOnlyFileSystem.IsMounted) Kernel.ConsoleWriteLine("<DIR> APFS");
        if (Iso9660FileSystem.IsMounted) Kernel.ConsoleWriteLine("<DIR> ISO9660");
        if (LinuxImageReadOnlyFileSystem.IsMounted)
            Kernel.ConsoleWriteLine(LinuxImageReadOnlyFileSystem.Format == LinuxImageFormat.SquashFs ? "<DIR> SQUASHFS" : "<DIR> EROFS");
    }

    internal static bool ReadFile(byte* path, int pathLength, byte* destination, int capacity, out int bytesRead)
    {
        if (TryStripMount(path, pathLength, "EXT4", out byte* relative, out int relativeLength))
            return Ext4FileSystem.ReadFile(relative, relativeLength, destination, capacity, out bytesRead);
        if (TryStripMount(path, pathLength, "APFS", out relative, out relativeLength))
            return ApfsReadOnlyFileSystem.ReadFile(relative, relativeLength, destination, capacity, out bytesRead);
        if (TryStripMount(path, pathLength, "ISO9660", out relative, out relativeLength))
            return Iso9660FileSystem.ReadFile(relative, relativeLength, destination, capacity, out bytesRead);
        if (LinuxImageReadOnlyFileSystem.Format == LinuxImageFormat.SquashFs &&
            TryStripMount(path, pathLength, "SQUASHFS", out relative, out relativeLength))
            return LinuxImageReadOnlyFileSystem.ReadFile(relative, relativeLength, destination, capacity, out bytesRead);
        if (LinuxImageReadOnlyFileSystem.Format == LinuxImageFormat.Erofs &&
            TryStripMount(path, pathLength, "EROFS", out relative, out relativeLength))
            return LinuxImageReadOnlyFileSystem.ReadFile(relative, relativeLength, destination, capacity, out bytesRead);
        return Fat32FileSystem.ReadFilePath(path, pathLength, destination, capacity, out bytesRead);
    }

    internal static bool WriteExistingFile(byte* path, int pathLength, byte* source, int length) =>
        Fat32FileSystem.WriteFileInPlace(path, pathLength, source, length);

    internal static bool WriteFileInPlace(byte* path, int pathLength, byte* source, int length) =>
        Fat32FileSystem.WriteFileInPlace(path, pathLength, source, length);

    internal static bool ListDirectory(byte* path, int pathLength, StorageDirectoryEntry* entries,
        int capacity, out int count)
    {
        if (TryStripMount(path, pathLength, "EXT4", out byte* relative, out int relativeLength))
            return Ext4FileSystem.ListDirectory(relative, relativeLength, entries, capacity, out count);
        if (TryStripMount(path, pathLength, "APFS", out relative, out relativeLength))
            return ApfsReadOnlyFileSystem.ListDirectory(relative, relativeLength, entries, capacity, out count);
        if (TryStripMount(path, pathLength, "ISO9660", out relative, out relativeLength))
            return Iso9660FileSystem.ListDirectory(relative, relativeLength, entries, capacity, out count);
        if (LinuxImageReadOnlyFileSystem.Format == LinuxImageFormat.SquashFs &&
            TryStripMount(path, pathLength, "SQUASHFS", out relative, out relativeLength))
            return LinuxImageReadOnlyFileSystem.ListDirectory(relative, relativeLength, entries, capacity, out count);
        if (LinuxImageReadOnlyFileSystem.Format == LinuxImageFormat.Erofs &&
            TryStripMount(path, pathLength, "EROFS", out relative, out relativeLength))
            return LinuxImageReadOnlyFileSystem.ListDirectory(relative, relativeLength, entries, capacity, out count);
        bool result = Fat32FileSystem.ListDirectory(path, pathLength, entries, capacity, out count);
        if (result && (pathLength == 0 || IsRootPath(path, pathLength)))
        {
            if (Ext4FileSystem.IsMounted && count < capacity) AddVirtualMount(entries, ref count, "EXT4");
            if (ApfsReadOnlyFileSystem.IsMounted && count < capacity) AddVirtualMount(entries, ref count, "APFS");
            if (Iso9660FileSystem.IsMounted && count < capacity) AddVirtualMount(entries, ref count, "ISO9660");
            if (LinuxImageReadOnlyFileSystem.IsMounted && count < capacity)
                AddVirtualMount(entries, ref count, LinuxImageReadOnlyFileSystem.Format == LinuxImageFormat.SquashFs ? "SQUASHFS" : "EROFS");
        }
        return result;
    }

    // Paged FAT32 listing. Virtual root mount points participate after on-disk
    // entries; they are appended exactly once even across page boundaries.
    internal static bool ListDirectoryPage(byte* path, int pathLength,
        StorageDirectoryEntry* entries, int capacity, int offset,
        out int count, out int totalCount, out bool hasMore)
    {
        count = 0;
        totalCount = 0;
        hasMore = false;
        if (entries == null || capacity <= 0 || offset < 0) return false;
        // Each mounted provider owns its paging semantics and validates
        // directory contents before reporting a successful complete page.
        if (TryStripMount(path, pathLength, "EXT4", out byte* relative, out int relativeLength))
            return Ext4FileSystem.ListDirectoryPage(relative, relativeLength, entries, capacity, offset,
                out count, out totalCount, out hasMore);
        if (TryStripMount(path, pathLength, "APFS", out relative, out relativeLength))
            return ApfsReadOnlyFileSystem.ListDirectoryPage(relative, relativeLength, entries, capacity, offset,
                out count, out totalCount, out hasMore);
        if (TryStripMount(path, pathLength, "ISO9660", out relative, out relativeLength))
            return Iso9660FileSystem.ListDirectoryPage(relative, relativeLength, entries, capacity, offset,
                out count, out totalCount, out hasMore);
        if (LinuxImageReadOnlyFileSystem.Format == LinuxImageFormat.SquashFs &&
            TryStripMount(path, pathLength, "SQUASHFS", out relative, out relativeLength))
            return LinuxImageReadOnlyFileSystem.ListDirectoryPage(relative, relativeLength, entries, capacity, offset,
                out count, out totalCount, out hasMore);
        if (LinuxImageReadOnlyFileSystem.Format == LinuxImageFormat.Erofs &&
            TryStripMount(path, pathLength, "EROFS", out relative, out relativeLength))
            return LinuxImageReadOnlyFileSystem.ListDirectoryPage(relative, relativeLength, entries, capacity, offset,
                out count, out totalCount, out hasMore);
        if (!Fat32FileSystem.ListDirectoryPage(path, pathLength, entries, capacity, offset,
            out count, out int physicalCount, out _)) return false;
        bool root = pathLength == 0 || IsRootPath(path, pathLength);
        int mounts = root ? (Ext4FileSystem.IsMounted ? 1 : 0) +
            (ApfsReadOnlyFileSystem.IsMounted ? 1 : 0) +
            (Iso9660FileSystem.IsMounted ? 1 : 0) +
            (LinuxImageReadOnlyFileSystem.IsMounted ? 1 : 0) : 0;
        totalCount = physicalCount + mounts;
        int index = physicalCount;
        if (root)
        {
            if (Ext4FileSystem.IsMounted)
            {
                if (index >= offset && count < capacity) AddVirtualMount(entries, ref count, "EXT4");
                index++;
            }
            if (ApfsReadOnlyFileSystem.IsMounted)
            {
                if (index >= offset && count < capacity) AddVirtualMount(entries, ref count, "APFS");
                index++;
            }
            if (Iso9660FileSystem.IsMounted)
            {
                if (index >= offset && count < capacity) AddVirtualMount(entries, ref count, "ISO9660");
                index++;
            }
            if (LinuxImageReadOnlyFileSystem.IsMounted)
            {
                if (index >= offset && count < capacity)
                    AddVirtualMount(entries, ref count,
                        LinuxImageReadOnlyFileSystem.Format == LinuxImageFormat.SquashFs ? "SQUASHFS" : "EROFS");
                index++;
            }
        }
        hasMore = offset < totalCount && totalCount - offset > count;
        return true;
    }

    internal static bool ReadFileRange(byte* path, int pathLength, uint offset, byte* destination,
        int capacity, out int bytesRead)
    {
        if (TryStripMount(path, pathLength, "EXT4", out byte* relative, out int relativeLength))
            return Ext4FileSystem.ReadFileRange(relative, relativeLength, offset, destination, capacity, out bytesRead);
        if (TryStripMount(path, pathLength, "APFS", out relative, out relativeLength))
            return ApfsReadOnlyFileSystem.ReadFileRange(relative, relativeLength, offset, destination, capacity, out bytesRead);
        if (TryStripMount(path, pathLength, "ISO9660", out relative, out relativeLength))
            return Iso9660FileSystem.ReadFileRange(relative, relativeLength, offset, destination, capacity, out bytesRead);
        if (LinuxImageReadOnlyFileSystem.Format == LinuxImageFormat.SquashFs &&
            TryStripMount(path, pathLength, "SQUASHFS", out relative, out relativeLength))
            return LinuxImageReadOnlyFileSystem.ReadFileRange(relative, relativeLength, offset, destination, capacity, out bytesRead);
        if (LinuxImageReadOnlyFileSystem.Format == LinuxImageFormat.Erofs &&
            TryStripMount(path, pathLength, "EROFS", out relative, out relativeLength))
            return LinuxImageReadOnlyFileSystem.ReadFileRange(relative, relativeLength, offset, destination, capacity, out bytesRead);
        return Fat32FileSystem.ReadFileRange(path, pathLength, offset, destination, capacity, out bytesRead);
    }

    internal static bool WriteFileRange(byte* path, int pathLength, uint offset, byte* source,
        int length, out int bytesWritten) =>
        Fat32FileSystem.WriteFileRange(path, pathLength, offset, source, length, out bytesWritten);

    internal static StorageMoveResult MovePath(byte* sourcePath, int sourceLength,
        byte* destinationDirectory, int destinationLength) =>
        Fat32FileSystem.MovePath(sourcePath, sourceLength, destinationDirectory, destinationLength);

    internal static string DescribeMoveResult(StorageMoveResult result)
    {
        return result switch
        {
            StorageMoveResult.Success => "MOVE COMPLETED",
            StorageMoveResult.NotMounted => "NO WRITABLE FILESYSTEM",
            StorageMoveResult.InvalidPath => "INVALID 8.3 PATH",
            StorageMoveResult.SourceMissing => "SOURCE NOT FOUND",
            StorageMoveResult.DestinationMissing => "DESTINATION NOT FOUND",
            StorageMoveResult.DestinationNotDirectory => "DROP TARGET IS NOT A DIRECTORY",
            StorageMoveResult.DestinationExists => "DESTINATION ALREADY CONTAINS THIS NAME",
            StorageMoveResult.DestinationFull => "DESTINATION DIRECTORY HAS NO FREE SLOT",
            StorageMoveResult.ProtectedPath => "PROTECTED SYSTEM OR PROFILE ROOT CANNOT BE MOVED",
            StorageMoveResult.LongNameUnsupported => "VFAT LONG-NAME MOVE REQUIRES THE NEXT FILESYSTEM PHASE",
            StorageMoveResult.RecursiveMove => "DIRECTORY CANNOT BE MOVED INTO ITSELF",
            StorageMoveResult.JournalUnavailable => "FILESYSTEM JOURNAL IS UNAVAILABLE",
            _ => "FILESYSTEM I/O FAILURE"
        };
    }

    internal static bool GetFileInfo(byte* path, int pathLength, out uint size, out uint cluster, out byte attributes)
    {
        if (TryStripMount(path, pathLength, "EXT4", out byte* relative, out int relativeLength))
            return Ext4FileSystem.Stat(relative, relativeLength, out size, out cluster, out attributes);
        if (TryStripMount(path, pathLength, "APFS", out relative, out relativeLength))
            return ApfsReadOnlyFileSystem.Stat(relative, relativeLength, out size, out cluster, out attributes);
        if (TryStripMount(path, pathLength, "ISO9660", out relative, out relativeLength))
            return Iso9660FileSystem.Stat(relative, relativeLength, out size, out cluster, out attributes);
        if (LinuxImageReadOnlyFileSystem.Format == LinuxImageFormat.SquashFs &&
            TryStripMount(path, pathLength, "SQUASHFS", out relative, out relativeLength))
            return LinuxImageReadOnlyFileSystem.Stat(relative, relativeLength, out size, out cluster, out attributes);
        if (LinuxImageReadOnlyFileSystem.Format == LinuxImageFormat.Erofs &&
            TryStripMount(path, pathLength, "EROFS", out relative, out relativeLength))
            return LinuxImageReadOnlyFileSystem.Stat(relative, relativeLength, out size, out cluster, out attributes);
        return Fat32FileSystem.StatPath(path, pathLength, out size, out cluster, out attributes);
    }

    internal static void RefreshSpace() => Fat32FileSystem.RefreshFreeSpace();

    internal static void PrintMounts()
    {
        if (IsMounted) Kernel.ConsoleWriteLine("/dev/vda1 on / type fat32 (rw)");
        if (Ext4FileSystem.IsMounted) Kernel.ConsoleWriteLine("/dev/vdaX on EXT4 type ext4 (ro,noload)");
        if (ApfsReadOnlyFileSystem.IsMounted) Kernel.ConsoleWriteLine("/dev/vdaY on APFS type apfs (ro,container-inventory)");
        if (Iso9660FileSystem.IsMounted) Kernel.ConsoleWriteLine("/dev/vdaZ on ISO9660 type iso9660 (ro)");
        if (LinuxImageReadOnlyFileSystem.IsMounted)
            Kernel.ConsoleWriteLine(LinuxImageReadOnlyFileSystem.Format == LinuxImageFormat.SquashFs ?
                "/dev/vdaW on SQUASHFS type squashfs (ro,validated-inventory)" :
                "/dev/vdaW on EROFS type erofs (ro,validated-inventory)");
        if (!IsMounted && !Ext4FileSystem.IsMounted && !ApfsReadOnlyFileSystem.IsMounted &&
            !Iso9660FileSystem.IsMounted && !LinuxImageReadOnlyFileSystem.IsMounted)
            Kernel.ConsoleWriteLine("No mounted filesystems.");
    }

    internal static void PrintDiskFree()
    {
        if (!s_blockReady)
        {
            Kernel.ConsoleWriteLine("df: no block device");
            return;
        }
        Kernel.ConsoleWrite("/dev/vda sectors: ");
        Kernel.ConsoleWriteUnsigned(BlockDeviceManager.PrimaryCapacitySectors);
        Kernel.ConsoleWriteLine("");
        if (!IsMounted) return;
        Kernel.ConsoleWrite("/dev/vda1 total bytes: ");
        Kernel.ConsoleWriteUnsigned(TotalBytes);
        Kernel.ConsoleWrite(" used: ");
        Kernel.ConsoleWriteUnsigned(UsedBytes);
        Kernel.ConsoleWrite(" free: ");
        Kernel.ConsoleWriteUnsigned(FreeBytes);
        Kernel.ConsoleWrite(" cluster bytes: ");
        Kernel.ConsoleWriteUnsigned(ClusterSize);
        Kernel.ConsoleWriteLine("");
        ulong percent = TotalBytes == 0 ? 0 : (UsedBytes * 100UL) / TotalBytes;
        Kernel.ConsoleWrite("usage: ");
        Kernel.ConsoleWriteUnsigned(percent);
        Kernel.ConsoleWriteLine("%");
    }

    internal static void Stat(byte* name, int length)
    {
        uint size, cluster; byte attr;
        if (!GetFileInfo(name, length, out size, out cluster, out attr))
        {
            Kernel.ConsoleWriteLine("stat: file not found");
            return;
        }
        Kernel.ConsoleWrite("size: ");
        Kernel.ConsoleWriteUnsigned(size);
        Kernel.ConsoleWrite(" cluster: ");
        Kernel.ConsoleWriteUnsigned(cluster);
        Kernel.ConsoleWrite(" attributes: 0x");
        Kernel.ConsoleWriteHex(attr);
        Kernel.ConsoleWriteLine("");
    }

    private static bool TryStripMount(byte* path, int length, string mount, out byte* relative, out int relativeLength)
    {
        relative = path; relativeLength = length;
        if (path == null || length <= 0) return false;
        fixed (char* text = mount)
        {
            int mountLength = *(int*)((byte*)text - sizeof(int));
            if (length < mountLength) return false;
            for (int index = 0; index < mountLength; index++)
            {
                byte value = path[index];
                if (value >= (byte)'a' && value <= (byte)'z') value = (byte)(value - 32);
                if (value != (byte)text[index]) return false;
            }
            if (length == mountLength) { relative = path + length; relativeLength = 0; return true; }
            if (path[mountLength] != '/' && path[mountLength] != '\\') return false;
            relative = path + mountLength + 1; relativeLength = length - mountLength - 1;
            return true;
        }
    }

    private static bool IsRootPath(byte* path, int length)
    {
        if (length == 0) return true;
        return length == 1 && (path[0] == '/' || path[0] == '\\');
    }

    private static void AddVirtualMount(StorageDirectoryEntry* entries, ref int count, string name)
    {
        StorageDirectoryEntry* entry = &entries[count++];
        *entry = default;
        entry->Attributes = 0x10;
        PlatformText.Copy(entry->Name, 64, name);
    }

    internal static void Cat(byte* name, int length)
    {
        byte* buffer = (byte*)Kernel.AllocateKernelMemory(65536, 16);
        if (buffer == null)
        {
            Kernel.ConsoleWriteLine("cat: out of memory");
            return;
        }
        int read;
        if (!ReadFile(name, length, buffer, 65536, out read))
        {
            Kernel.ConsoleWriteLine("cat: file not found, directory, or read error");
            Kernel.FreeKernelMemory(buffer);
            return;
        }
        for (int i = 0; i < read; i++)
        {
            byte c = buffer[i];
            if (c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c <= 0x7E))
                Kernel.ConsoleWriteByte(c);
            else
                Kernel.ConsoleWriteByte((byte)'.');
        }
        if (read == 0 || buffer[read - 1] != (byte)'\n') Kernel.ConsoleWriteLine("");
        Kernel.FreeKernelMemory(buffer);
    }

    internal static void HexDump(byte* name, int length)
    {
        byte* buffer = (byte*)Kernel.AllocateKernelMemory(256, 16);
        if (buffer == null)
        {
            Kernel.ConsoleWriteLine("hexdump: out of memory");
            return;
        }
        int read;
        if (!ReadFile(name, length, buffer, 256, out read))
        {
            Kernel.ConsoleWriteLine("hexdump: read failed");
            Kernel.FreeKernelMemory(buffer);
            return;
        }
        for (int i = 0; i < read; i++)
        {
            if ((i & 15) == 0)
            {
                Kernel.ConsoleWriteHex((ulong)i);
                Kernel.ConsoleWrite("  ");
            }
            byte b = buffer[i];
            byte hi = (byte)(b >> 4), lo = (byte)(b & 15);
            Kernel.ConsoleWriteByte((byte)(hi < 10 ? '0' + hi : 'A' + hi - 10));
            Kernel.ConsoleWriteByte((byte)(lo < 10 ? '0' + lo : 'A' + lo - 10));
            Kernel.ConsoleWriteByte((byte)' ');
            if ((i & 15) == 15) Kernel.ConsoleWriteLine("");
        }
        if ((read & 15) != 0) Kernel.ConsoleWriteLine("");
        Kernel.FreeKernelMemory(buffer);
    }
}
