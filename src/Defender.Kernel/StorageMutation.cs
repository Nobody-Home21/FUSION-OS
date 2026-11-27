using System;
using System.Runtime.InteropServices;

internal enum StorageOperationResult : byte
{
    Success,
    NotMounted,
    InvalidPath,
    SourceMissing,
    DestinationMissing,
    DestinationExists,
    NotDirectory,
    DirectoryNotEmpty,
    ProtectedPath,
    NoSpace,
    NameTooLong,
    InvalidName,
    RecursiveOperation,
    JournalUnavailable,
    IoFailure,
    Unsupported,
    DirectoryListingTruncated
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct FatEntrySpan
{
    internal uint ParentCluster;
    internal uint Size;
    internal uint FirstCluster;
    internal byte Attributes;
    internal byte NameLength;
    internal byte EntryCount;
    internal byte Reserved;
    internal fixed byte Name[64];
    internal fixed byte ShortEntry[32];
    internal fixed ulong Sectors[6];
    internal fixed ushort Offsets[6];
}

internal static unsafe partial class Fat32FileSystem
{
    private const int VfsJournalSize = 4096;
    private const int VfsJournalHeaderSize = 32;
    private const int VfsJournalRecordSize = 80;
    private const int VfsJournalMaximumRecords = 48;
    private const byte VfsJournalPrepared = 1;
    private const byte VfsJournalCommitted = 2;
    private const int MaximumLongNameLength = 63;
    private const int MaximumLongNameEntries = 5;
    private const uint FatEndOfChain = 0x0FFFFFFF;
    private const uint FatBadCluster = 0x0FFFFFF7;
    private static uint s_nextFreeHint = 2;

    internal static StorageMoveResult MovePathTransactional(byte* sourcePath, int sourceLength,
        byte* destinationDirectory, int destinationLength)
    {
        if (!s_mounted) return StorageMoveResult.NotMounted;
        if (!IsSafePath(sourcePath, sourceLength, false) ||
            !IsSafePath(destinationDirectory, destinationLength, true))
            return StorageMoveResult.InvalidPath;
        if (IsProtectedSourcePath(sourcePath, sourceLength)) return StorageMoveResult.ProtectedPath;
        s_mutationMutex.Acquire();
        StorageOperationResult result = MovePathV2(sourcePath, sourceLength,
            destinationDirectory, destinationLength, null, 0, false);
        s_mutationMutex.Release();
        return result switch
        {
            StorageOperationResult.Success => StorageMoveResult.Success,
            StorageOperationResult.NotMounted => StorageMoveResult.NotMounted,
            StorageOperationResult.InvalidPath => StorageMoveResult.InvalidPath,
            StorageOperationResult.SourceMissing => StorageMoveResult.SourceMissing,
            StorageOperationResult.DestinationMissing => StorageMoveResult.DestinationMissing,
            StorageOperationResult.DestinationExists => StorageMoveResult.DestinationExists,
            StorageOperationResult.NotDirectory => StorageMoveResult.DestinationNotDirectory,
            StorageOperationResult.ProtectedPath => StorageMoveResult.ProtectedPath,
            StorageOperationResult.NoSpace => StorageMoveResult.DestinationFull,
            StorageOperationResult.RecursiveOperation => StorageMoveResult.RecursiveMove,
            StorageOperationResult.JournalUnavailable => StorageMoveResult.JournalUnavailable,
            _ => StorageMoveResult.IoFailure
        };
    }

    internal static bool EnsureSystemFile(byte* path, int pathLength, byte* data, int dataLength)
    {
        if (!s_mounted || path == null || pathLength <= 0 || data == null || dataLength < 0)
            return false;
        s_mutationMutex.Acquire();
        StorageOperationResult result = CreateOrReplaceFileCore(path, pathLength, data, dataLength, true);
        s_mutationMutex.Release();
        return result == StorageOperationResult.Success;
    }

    // Reserved for authenticated kernel services such as profile provisioning,
    // installer recovery, firmware catalogs, and package registration.  User
    // shell operations continue through CreateDirectory/DeletePath and cannot
    // modify protected profile or system roots.
    internal static bool EnsureSystemDirectory(byte* path, int pathLength)
    {
        if (!s_mounted || path == null || pathLength <= 0 || !IsSafePath(path, pathLength, false))
            return false;
        s_mutationMutex.Acquire();
        uint size; uint cluster; byte attributes;
        bool exists = StatPath(path, pathLength, out size, out cluster, out attributes);
        StorageOperationResult result = exists
            ? ((attributes & 0x10) != 0 ? StorageOperationResult.Success : StorageOperationResult.NotDirectory)
            : CreateDirectoryCore(path, pathLength);
        s_mutationMutex.Release();
        return result == StorageOperationResult.Success;
    }

    internal static bool DeleteSystemPath(byte* path, int pathLength, bool recursive)
    {
        if (!s_mounted || path == null || pathLength <= 0 || !IsSafePath(path, pathLength, false))
            return false;
        s_mutationMutex.Acquire();
        StorageOperationResult result = DeletePathCore(path, pathLength, recursive, 0);
        s_mutationMutex.Release();
        return result == StorageOperationResult.Success || result == StorageOperationResult.SourceMissing;
    }

    internal static StorageOperationResult CreateFile(byte* path, int pathLength,
        byte* data, int dataLength, bool replace)
    {
        if (!s_mounted) return StorageOperationResult.NotMounted;
        if (!IsSafePath(path, pathLength, false) || dataLength < 0 ||
            (dataLength > 0 && data == null)) return StorageOperationResult.InvalidPath;
        if (IsProtectedSourcePath(path, pathLength)) return StorageOperationResult.ProtectedPath;
        s_mutationMutex.Acquire();
        StorageOperationResult result = CreateOrReplaceFileCore(path, pathLength, data, dataLength, replace);
        s_mutationMutex.Release();
        return result;
    }

    internal static StorageOperationResult ResizeFile(byte* path, int pathLength, uint newSize)
    {
        if (!s_mounted) return StorageOperationResult.NotMounted;
        if (!IsSafePath(path, pathLength, false)) return StorageOperationResult.InvalidPath;
        if (IsProtectedSourcePath(path, pathLength)) return StorageOperationResult.ProtectedPath;
        s_mutationMutex.Acquire();
        StorageOperationResult result = ResizeFileCore(path, pathLength, newSize);
        s_mutationMutex.Release();
        return result;
    }

    internal static StorageOperationResult CreateDirectory(byte* path, int pathLength)
    {
        if (!s_mounted) return StorageOperationResult.NotMounted;
        if (!IsSafePath(path, pathLength, false)) return StorageOperationResult.InvalidPath;
        if (IsProtectedSourcePath(path, pathLength)) return StorageOperationResult.ProtectedPath;
        s_mutationMutex.Acquire();
        StorageOperationResult result = CreateDirectoryCore(path, pathLength);
        s_mutationMutex.Release();
        return result;
    }

    internal static StorageOperationResult DeletePath(byte* path, int pathLength, bool recursive)
    {
        if (!s_mounted) return StorageOperationResult.NotMounted;
        if (!IsSafePath(path, pathLength, false)) return StorageOperationResult.InvalidPath;
        if (IsProtectedSourcePath(path, pathLength)) return StorageOperationResult.ProtectedPath;
        s_mutationMutex.Acquire();
        StorageOperationResult result = DeletePathCore(path, pathLength, recursive, 0);
        s_mutationMutex.Release();
        return result;
    }

    internal static StorageOperationResult CopyPath(byte* sourcePath, int sourceLength,
        byte* destinationDirectory, int destinationLength)
    {
        if (!s_mounted) return StorageOperationResult.NotMounted;
        if (!IsSafePath(sourcePath, sourceLength, false) ||
            !IsSafePath(destinationDirectory, destinationLength, true))
            return StorageOperationResult.InvalidPath;
        if (IsProtectedSourcePath(sourcePath, sourceLength)) return StorageOperationResult.ProtectedPath;
        s_mutationMutex.Acquire();
        StorageOperationResult result = CopyPathCore(sourcePath, sourceLength,
            destinationDirectory, destinationLength, 0);
        s_mutationMutex.Release();
        return result;
    }

    internal static StorageOperationResult RenamePath(byte* path, int pathLength,
        byte* newName, int newNameLength)
    {
        if (!s_mounted) return StorageOperationResult.NotMounted;
        if (!IsSafePath(path, pathLength, false) || !IsValidComponent(newName, newNameLength))
            return StorageOperationResult.InvalidPath;
        if (IsProtectedSourcePath(path, pathLength)) return StorageOperationResult.ProtectedPath;
        s_mutationMutex.Acquire();
        StorageOperationResult result;
        if (!ResolveParent(path, pathLength, out uint parent, out _, out _))
            result = StorageOperationResult.InvalidPath;
        else
        {
            byte* parentPath = stackalloc byte[240];
            int parentLength = CopyParentPath(path, pathLength, parentPath, 240);
            result = MovePathV2(path, pathLength, parentPath, parentLength, newName, newNameLength, false);
        }
        s_mutationMutex.Release();
        return result;
    }

    internal static StorageOperationResult MoveAndRenamePath(byte* sourcePath, int sourceLength,
        byte* destinationDirectory, int destinationLength, byte* newName, int newNameLength, bool replace)
    {
        if (!s_mounted) return StorageOperationResult.NotMounted;
        if (!IsSafePath(sourcePath, sourceLength, false) ||
            !IsSafePath(destinationDirectory, destinationLength, true) ||
            !IsValidComponent(newName, newNameLength)) return StorageOperationResult.InvalidPath;
        if (IsProtectedSourcePath(sourcePath, sourceLength)) return StorageOperationResult.ProtectedPath;
        s_mutationMutex.Acquire();
        StorageOperationResult result = MovePathV2(sourcePath, sourceLength,
            destinationDirectory, destinationLength, newName, newNameLength, replace);
        s_mutationMutex.Release();
        return result;
    }

    internal static bool RecoverPendingVfsTransaction()
    {
        if (!s_mounted) return false;
        byte* journal = stackalloc byte[VfsJournalSize];
        if (!ReadVfsJournal(journal)) return true;
        byte state = journal[8];
        if (state == 0) return true;
        if (!ValidateVfsJournal(journal))
        {
            ClearVfsJournal();
            return false;
        }
        int count = journal[9];
        bool ok = true;
        if (state == VfsJournalPrepared)
        {
            for (int index = count - 1; index >= 0; index--)
                if (!ApplyVfsPatch(journal, index, false)) ok = false;
        }
        else
        {
            for (int index = 0; index < count; index++)
                if (!ApplyVfsPatch(journal, index, true)) ok = false;
        }
        if (ok) ok = Flush();
        if (ok) ClearVfsJournal();
        return ok;
    }

    internal static bool FindEntryVfat(uint directoryCluster, byte* wanted, int wantedLength,
        uint* outSize, uint* outCluster, byte* outAttr)
    {
        FatEntrySpan span = default;
        if (!FindEntrySpan(directoryCluster, wanted, wantedLength, &span)) return false;
        if (outSize != null) *outSize = span.Size;
        if (outCluster != null) *outCluster = span.FirstCluster;
        if (outAttr != null) *outAttr = span.Attributes;
        return true;
    }

    internal static bool CollectDirectoryVfat(uint directoryCluster, StorageDirectoryEntry* entries,
        int capacity, out int count) =>
        CollectDirectoryVfat(directoryCluster, entries, capacity, out count, out _);

    // Source-of-truth directory scan: returns a requested window AND the exact
    // number of visible entries. A caller must never interpret count == capacity
    // as end-of-directory. This is offset-based paging, O(offset) per request;
    // future VFS cursors can replace this without changing the public contract.
    internal static bool CollectDirectoryVfatPage(uint directoryCluster, StorageDirectoryEntry* entries,
        int capacity, int offset, out int count, out int totalCount, out bool hasMore)
    {
        count = 0;
        totalCount = 0;
        hasMore = false;
        if (entries == null || capacity <= 0 || offset < 0) return false;
        uint cluster = directoryCluster;
        byte* sector = stackalloc byte[512];
        byte* longName = stackalloc byte[64];
        int longNameLength = 0;
        int expectedOrdinal = 0;
        byte expectedChecksum = 0;
        bool longNameValid = false;
        int guard = 0;
        while ((ulong)cluster >= 2 && (ulong)cluster < s_clusterLimit &&
            cluster < 0x0FFFFFF8 && guard++ < 65536)
        {
            if (!TryClusterToSector(cluster, out ulong first)) return false;
            for (uint sectorIndex = 0; sectorIndex < s_sectorsPerCluster; sectorIndex++)
            {
                if (!BlockDeviceManager.ReadPrimarySector(first + sectorIndex, sector)) return false;
                for (int location = 0; location < 512; location += 32)
                {
                    byte* entry = sector + location;
                    if (entry[0] == 0)
                    {
                        hasMore = totalCount - offset > count;
                        return true;
                    }
                    if (entry[0] == 0xE5)
                    {
                        ResetLongName(longName, ref longNameLength, ref expectedOrdinal, ref longNameValid);
                        continue;
                    }
                    if (entry[11] == 0x0F)
                    {
                        ConsumeLongNameEntry(entry, longName, ref longNameLength,
                            ref expectedOrdinal, ref expectedChecksum, ref longNameValid);
                        continue;
                    }
                    if ((entry[11] & 0x08) != 0)
                    {
                        ResetLongName(longName, ref longNameLength, ref expectedOrdinal, ref longNameValid);
                        continue;
                    }
                    bool hasLongName = longNameValid && expectedOrdinal == 1 &&
                        LongNameChecksum(entry) == expectedChecksum && longNameLength > 0;
                    if (entry[0] != (byte)'.')
                    {
                        if (totalCount == int.MaxValue) return false;
                        if (totalCount >= offset && count < capacity)
                        {
                            StorageDirectoryEntry* output = &entries[count++];
                            output->Size = Read32(entry + 28);
                            output->FirstCluster = ((uint)Read16(entry + 20) << 16) | Read16(entry + 26);
                            output->Attributes = entry[11];
                            byte* outputName = output->Name;
                            int nameLength;
                            if (hasLongName)
                            {
                                nameLength = longNameLength > 63 ? 63 : longNameLength;
                                for (int i = 0; i < nameLength; i++) outputName[i] = longName[i];
                            }
                            else nameLength = CopyShortName(entry, outputName, 64);
                            outputName[nameLength] = 0;
                        }
                        totalCount++;
                    }
                    ResetLongName(longName, ref longNameLength, ref expectedOrdinal, ref longNameValid);
                }
            }
            cluster = ReadFat(cluster);
        }
        hasMore = totalCount - offset > count;
        // A chain loop or corrupt next-cluster pointer is a read FAILURE, not EOF.
        return cluster >= 0x0FFFFFF8 && cluster <= 0x0FFFFFFF;
    }

    private static bool CollectDirectoryVfat(uint directoryCluster, StorageDirectoryEntry* entries,
        int capacity, out int count, out bool truncated)
    {
        return CollectDirectoryVfatPage(directoryCluster, entries, capacity, 0,
            out count, out _, out truncated);
    }

    internal static bool FindEntryLocationVfat(uint directoryCluster, byte* wanted, int wantedLength,
        out ulong sectorNumber, out int entryOffset, byte* entryCopy, out bool hasLongName)
    {
        sectorNumber = 0;
        entryOffset = 0;
        hasLongName = false;
        if (entryCopy == null) return false;
        FatEntrySpan span = default;
        if (!FindEntrySpan(directoryCluster, wanted, wantedLength, &span)) return false;
        { ulong* sectors = span.Sectors; { ushort* offsets = span.Offsets; { byte* shortEntry = span.ShortEntry; {
            int shortIndex = span.EntryCount - 1;
            sectorNumber = sectors[shortIndex];
            entryOffset = offsets[shortIndex];
            CopyBytes(entryCopy, shortEntry, 32);
            hasLongName = span.EntryCount > 1;
        } } } }
        return true;
    }

    internal static int CheckFileSystem(bool repair)
    {
        if (!s_mounted) return -1;
        nuint bitmapBytes = (nuint)((s_clusterLimit + 7) / 8);
        byte* bitmap = (byte*)Kernel.AllocateKernelMemory(bitmapBytes, 16);
        if (bitmap == null) return -1;
        for (nuint index = 0; index < bitmapBytes; index++) bitmap[index] = 0;
        MarkDirectoryTree(s_rootCluster, bitmap, bitmapBytes, 0);
        int orphanCount = 0;
        for (uint cluster = 2; (ulong)cluster < s_clusterLimit; cluster++)
        {
            uint value = ReadFat(cluster);
            if (value == 0 || value == FatBadCluster || (value >= 0x0FFFFFF0 && value < 0x0FFFFFF8)) continue;
            if (IsClusterMarked(bitmap, bitmapBytes, cluster)) continue;
            orphanCount++;
            if (repair) WriteFatEntry(cluster, 0);
        }
        Kernel.FreeKernelMemory(bitmap);
        if (repair)
        {
            RefreshFreeSpace();
            Flush();
        }
        return orphanCount;
    }

    private static StorageOperationResult CreateOrReplaceFileCore(byte* path, int pathLength,
        byte* data, int dataLength, bool replace)
    {
        if (!ResolveParent(path, pathLength, out uint parentCluster, out int nameStart, out int nameLength))
            return StorageOperationResult.InvalidPath;
        FatEntrySpan existing = default;
        bool exists = FindEntrySpan(parentCluster, path + nameStart, nameLength, &existing);
        if (exists && !replace) return StorageOperationResult.DestinationExists;
        if (exists && (existing.Attributes & 0x10) != 0) return StorageOperationResult.DestinationExists;

        uint newCluster;
        if (!AllocateFileChain((uint)dataLength, out newCluster)) return StorageOperationResult.NoSpace;
        if (dataLength > 0 && !WriteBufferToChain(newCluster, data, dataLength))
        {
            FreeClusterChain(newCluster);
            return StorageOperationResult.IoFailure;
        }

        if (exists)
        {
            byte* journal = stackalloc byte[VfsJournalSize];
            BeginVfsJournal(journal);
            byte* updated = stackalloc byte[32];
            { byte* shortEntry = existing.ShortEntry; CopyBytes(updated, shortEntry, 32); }
            WriteEntryClusterAndSize(updated, newCluster, (uint)dataLength);
            { ulong* sectors = existing.Sectors; { ushort* offsets = existing.Offsets; {
                int shortIndex = existing.EntryCount - 1;
                if (!AddVfsPatch(journal, sectors[shortIndex], offsets[shortIndex], updated) ||
                    !CommitVfsJournal(journal))
                {
                    FreeClusterChain(newCluster);
                    return StorageOperationResult.JournalUnavailable;
                }
            } } }
            uint oldCluster = existing.FirstCluster;
            if (oldCluster >= 2) FreeClusterChain(oldCluster);
            RefreshFreeSpace();
            return StorageOperationResult.Success;
        }

        StorageOperationResult created = CreateDirectoryEntry(parentCluster, path + nameStart,
            nameLength, 0x20, newCluster, (uint)dataLength, null);
        if (created != StorageOperationResult.Success && newCluster >= 2) FreeClusterChain(newCluster);
        RefreshFreeSpace();
        return created;
    }

    private static StorageOperationResult ResizeFileCore(byte* path, int pathLength, uint newSize)
    {
        if (!ResolveParent(path, pathLength, out uint parentCluster, out int nameStart, out int nameLength))
            return StorageOperationResult.InvalidPath;
        FatEntrySpan span = default;
        if (!FindEntrySpan(parentCluster, path + nameStart, nameLength, &span))
            return StorageOperationResult.SourceMissing;
        if ((span.Attributes & 0x10) != 0) return StorageOperationResult.NotDirectory;
        if (span.Size == newSize) return StorageOperationResult.Success;

        uint clusterSize = ClusterSize;
        if (clusterSize == 0) return StorageOperationResult.IoFailure;
        uint oldClusters = span.Size == 0 ? 0 : (span.Size + clusterSize - 1) / clusterSize;
        uint newClusters = newSize == 0 ? 0 : (newSize + clusterSize - 1) / clusterSize;
        uint firstCluster = span.FirstCluster;

        if (newClusters == 0)
        {
            if (!UpdateFileEntry(&span, 0, 0)) return StorageOperationResult.JournalUnavailable;
            if (firstCluster >= 2 && !FreeClusterChain(firstCluster)) return StorageOperationResult.IoFailure;
            RefreshFreeSpace();
            return StorageOperationResult.Success;
        }

        if (oldClusters == 0)
        {
            if (!AllocateFileChain(newSize, out uint allocated)) return StorageOperationResult.NoSpace;
            if (!UpdateFileEntry(&span, allocated, newSize))
            {
                FreeClusterChain(allocated);
                return StorageOperationResult.JournalUnavailable;
            }
            RefreshFreeSpace();
            return StorageOperationResult.Success;
        }

        if (newClusters == oldClusters)
        {
            if (newSize > span.Size && !ZeroFileTail(firstCluster, span.Size))
                return StorageOperationResult.IoFailure;
            if (!UpdateFileEntry(&span, firstCluster, newSize))
                return StorageOperationResult.JournalUnavailable;
            if (newSize < span.Size && !ZeroFileTail(firstCluster, newSize))
                return StorageOperationResult.IoFailure;
            return Flush() ? StorageOperationResult.Success : StorageOperationResult.IoFailure;
        }

        if (newClusters > oldClusters)
        {
            if (!FindChainCluster(firstCluster, oldClusters - 1, out uint oldLast))
                return StorageOperationResult.IoFailure;
            uint additional = newClusters - oldClusters;
            if (additional > uint.MaxValue / clusterSize ||
                !AllocateFileChain(additional * clusterSize, out uint extension))
                return StorageOperationResult.NoSpace;
            if (!WriteFatEntry(oldLast, extension))
            {
                FreeClusterChain(extension);
                return StorageOperationResult.IoFailure;
            }
            if (!ZeroFileTail(firstCluster, span.Size) ||
                !UpdateFileEntry(&span, firstCluster, newSize))
            {
                WriteFatEntry(oldLast, FatEndOfChain);
                FreeClusterChain(extension);
                return StorageOperationResult.JournalUnavailable;
            }
            RefreshFreeSpace();
            return Flush() ? StorageOperationResult.Success : StorageOperationResult.IoFailure;
        }

        if (!FindChainCluster(firstCluster, newClusters - 1, out uint retainedLast))
            return StorageOperationResult.IoFailure;
        uint released = ReadFat(retainedLast);
        if (!WriteFatEntry(retainedLast, FatEndOfChain)) return StorageOperationResult.IoFailure;
        if (!UpdateFileEntry(&span, firstCluster, newSize))
        {
            WriteFatEntry(retainedLast, released);
            return StorageOperationResult.JournalUnavailable;
        }
        bool zeroed = ZeroFileTail(firstCluster, newSize);
        bool freed = released < 0x0FFFFFF8 && released >= 2 && (ulong)released < s_clusterLimit
            ? FreeClusterChain(released) : true;
        RefreshFreeSpace();
        return zeroed && freed && Flush()
            ? StorageOperationResult.Success : StorageOperationResult.IoFailure;
    }

    private static bool UpdateFileEntry(FatEntrySpan* span, uint firstCluster, uint size)
    {
        if (span == null || span->EntryCount == 0) return false;
        byte* journal = stackalloc byte[VfsJournalSize];
        BeginVfsJournal(journal);
        byte* updated = stackalloc byte[32];
        { byte* shortEntry = span->ShortEntry; CopyBytes(updated, shortEntry, 32); }
        WriteEntryClusterAndSize(updated, firstCluster, size);
        { ulong* sectors = span->Sectors; { ushort* offsets = span->Offsets; {
            int shortIndex = span->EntryCount - 1;
            return AddVfsPatch(journal, sectors[shortIndex], offsets[shortIndex], updated) &&
                CommitVfsJournal(journal);
        } } }
    }

    private static bool FindChainCluster(uint firstCluster, uint index, out uint cluster)
    {
        cluster = firstCluster;
        if (cluster < 2 || (ulong)cluster >= s_clusterLimit) return false;
        for (uint current = 0; current < index; current++)
        {
            uint next = ReadFat(cluster);
            if (next < 2 || (ulong)next >= s_clusterLimit || next >= 0x0FFFFFF8) return false;
            cluster = next;
        }
        return true;
    }

    private static bool ZeroFileTail(uint firstCluster, uint offset)
    {
        uint clusterSize = ClusterSize;
        if (clusterSize == 0 || firstCluster < 2) return false;
        uint index = offset / clusterSize;
        uint within = offset % clusterSize;
        if (within == 0) return true;
        if (!FindChainCluster(firstCluster, index, out uint cluster) ||
            !TryClusterToSector(cluster, out ulong firstSector)) return false;
        byte* sector = stackalloc byte[512];
        uint sectorIndex = within / 512;
        int byteOffset = (int)(within % 512);
        for (; sectorIndex < s_sectorsPerCluster; sectorIndex++)
        {
            if (byteOffset != 0)
            {
                if (!BlockDeviceManager.ReadPrimarySector(firstSector + sectorIndex, sector)) return false;
                for (int indexInSector = byteOffset; indexInSector < 512; indexInSector++)
                    sector[indexInSector] = 0;
                byteOffset = 0;
            }
            else
            {
                for (int indexInSector = 0; indexInSector < 512; indexInSector++) sector[indexInSector] = 0;
            }
            if (!BlockDeviceManager.WritePrimarySector(firstSector + sectorIndex, sector)) return false;
        }
        return true;
    }

    private static StorageOperationResult CreateDirectoryCore(byte* path, int pathLength)
    {
        if (!ResolveParent(path, pathLength, out uint parentCluster, out int nameStart, out int nameLength))
            return StorageOperationResult.InvalidPath;
        FatEntrySpan existing = default;
        if (FindEntrySpan(parentCluster, path + nameStart, nameLength, &existing))
            return StorageOperationResult.DestinationExists;
        uint cluster;
        if (!AllocateCluster(out cluster)) return StorageOperationResult.NoSpace;
        if (!InitializeDirectoryCluster(cluster, parentCluster))
        {
            FreeClusterChain(cluster);
            return StorageOperationResult.IoFailure;
        }
        StorageOperationResult result = CreateDirectoryEntry(parentCluster, path + nameStart,
            nameLength, 0x10, cluster, 0, null);
        if (result != StorageOperationResult.Success) FreeClusterChain(cluster);
        RefreshFreeSpace();
        return result;
    }

    private static StorageOperationResult DeletePathCore(byte* path, int pathLength,
        bool recursive, int depth)
    {
        if (depth > 24) return StorageOperationResult.RecursiveOperation;
        if (!ResolveParent(path, pathLength, out uint parentCluster, out int nameStart, out int nameLength))
            return StorageOperationResult.InvalidPath;
        FatEntrySpan span = default;
        if (!FindEntrySpan(parentCluster, path + nameStart, nameLength, &span))
            return StorageOperationResult.SourceMissing;
        bool directory = (span.Attributes & 0x10) != 0;
        if (directory)
        {
            // A directory is changing as we delete children. Fetch its FIRST
            // remaining child each iteration instead of keeping a stale bounded
            // snapshot or advancing an offset that skips moved entries.
            StorageDirectoryEntry* child = stackalloc StorageDirectoryEntry[1];
            byte* childPath = stackalloc byte[240];
            while (true)
            {
                if (!CollectDirectoryVfatPage(span.FirstCluster, child, 1, 0,
                    out int count, out _, out _)) return StorageOperationResult.IoFailure;
                if (count == 0) break;
                if (!recursive) return StorageOperationResult.DirectoryNotEmpty;
                int childLength = JoinPathBytes(childPath, 240, path, pathLength,
                    child->Name, NameLength(child->Name, 63));
                if (childLength <= 0) return StorageOperationResult.NameTooLong;
                StorageOperationResult removed = DeletePathCore(childPath, childLength, true, depth + 1);
                if (removed != StorageOperationResult.Success) return removed;
            }
        }

        byte* journal = stackalloc byte[VfsJournalSize];
        BeginVfsJournal(journal);
        if (!AddDeleteSpanPatches(journal, &span) || !CommitVfsJournal(journal))
            return StorageOperationResult.JournalUnavailable;
        if (span.FirstCluster >= 2) FreeClusterChain(span.FirstCluster);
        RefreshFreeSpace();
        return StorageOperationResult.Success;
    }

    private static StorageOperationResult CopyPathCore(byte* sourcePath, int sourceLength,
        byte* destinationDirectory, int destinationLength, int depth)
    {
        if (depth > 24) return StorageOperationResult.RecursiveOperation;
        if (!ResolveParent(sourcePath, sourceLength, out uint sourceParent,
            out int sourceNameStart, out int sourceNameLength)) return StorageOperationResult.InvalidPath;
        FatEntrySpan source = default;
        if (!FindEntrySpan(sourceParent, sourcePath + sourceNameStart, sourceNameLength, &source))
            return StorageOperationResult.SourceMissing;
        uint destinationCluster = s_rootCluster;
        if (destinationLength > 0)
        {
            uint size; byte attributes;
            if (!ResolvePath(destinationDirectory, destinationLength, &size, &destinationCluster, &attributes))
                return StorageOperationResult.DestinationMissing;
            if ((attributes & 0x10) == 0) return StorageOperationResult.NotDirectory;
        }
        { byte* sourceName = source.Name; {
            FatEntrySpan duplicate = default;
            if (FindEntrySpan(destinationCluster, sourceName, source.NameLength, &duplicate))
                return StorageOperationResult.DestinationExists;
            if ((source.Attributes & 0x10) != 0)
            {
                if (PathIsWithin(destinationDirectory, destinationLength, sourcePath, sourceLength))
                    return StorageOperationResult.RecursiveOperation;
                byte* newPath = stackalloc byte[240];
                int newLength = JoinPathBytes(newPath, 240, destinationDirectory, destinationLength,
                    sourceName, source.NameLength);
                StorageOperationResult created = CreateDirectoryCore(newPath, newLength);
                if (created != StorageOperationResult.Success) return created;
                // Stream pages from the SOURCE, which never changes during
                // copy. No fixed-size listing can truncate the tree.
                // Heap-buffer each recursion level: 32 FAT entries per level
                // on a small kernel thread stack can overflow at depth 24.
                StorageDirectoryEntry* entries = (StorageDirectoryEntry*)Kernel.AllocateKernelMemory(
                    (nuint)(32 * sizeof(StorageDirectoryEntry)), 16);
                if (entries == null)
                {
                    DeletePathCore(newPath, newLength, true, depth + 1);
                    return StorageOperationResult.NoSpace;
                }
                byte* childSource = stackalloc byte[240];
                int pageOffset = 0;
                while (true)
                {
                    bool listed = CollectDirectoryVfatPage(source.FirstCluster, entries, 32,
                        pageOffset, out int count, out _, out bool more);
                    if (!listed)
                    {
                        // Cleanup is best effort, failure must remain visible.
                        Kernel.FreeKernelMemory(entries);
                        DeletePathCore(newPath, newLength, true, depth + 1);
                        return StorageOperationResult.IoFailure;
                    }
                    for (int index = 0; index < count; index++)
                    {
                        int childSourceLength = JoinPathBytes(childSource, 240, sourcePath, sourceLength,
                            entries[index].Name, NameLength(entries[index].Name, 63));
                        if (childSourceLength <= 0)
                        {
                            Kernel.FreeKernelMemory(entries);
                            DeletePathCore(newPath, newLength, true, depth + 1);
                            return StorageOperationResult.NameTooLong;
                        }
                        StorageOperationResult result = CopyPathCore(childSource, childSourceLength,
                            newPath, newLength, depth + 1);
                        if (result != StorageOperationResult.Success)
                        {
                            Kernel.FreeKernelMemory(entries);
                            DeletePathCore(newPath, newLength, true, depth + 1);
                            return result;
                        }
                    }
                    pageOffset += count;
                    if (!more) break;
                    if (count == 0)
                    {
                        Kernel.FreeKernelMemory(entries);
                        DeletePathCore(newPath, newLength, true, depth + 1);
                        return StorageOperationResult.IoFailure;
                    }
                }
                Kernel.FreeKernelMemory(entries);
                return StorageOperationResult.Success;
            }

            uint newCluster;
            if (!AllocateFileChain(source.Size, out newCluster)) return StorageOperationResult.NoSpace;
            if (source.Size > 0 && !CopyFileToChain(sourcePath, sourceLength, source.Size, newCluster))
            {
                FreeClusterChain(newCluster);
                return StorageOperationResult.IoFailure;
            }
            { byte* sourceShort = source.ShortEntry; {
                StorageOperationResult result = CreateDirectoryEntry(destinationCluster, sourceName,
                    source.NameLength, source.Attributes, newCluster, source.Size, sourceShort);
                if (result != StorageOperationResult.Success && newCluster >= 2) FreeClusterChain(newCluster);
                RefreshFreeSpace();
                return result;
            } }
        } }
    }

    private static StorageOperationResult MovePathV2(byte* sourcePath, int sourceLength,
        byte* destinationDirectory, int destinationLength, byte* replacementName, int replacementNameLength,
        bool replace)
    {
        if (!ResolveParent(sourcePath, sourceLength, out uint sourceParent,
            out int sourceNameStart, out int sourceNameLength)) return StorageOperationResult.InvalidPath;
        FatEntrySpan source = default;
        if (!FindEntrySpan(sourceParent, sourcePath + sourceNameStart, sourceNameLength, &source))
            return StorageOperationResult.SourceMissing;
        uint destinationCluster = s_rootCluster;
        if (destinationLength > 0)
        {
            uint size; byte attributes;
            if (!ResolvePath(destinationDirectory, destinationLength, &size, &destinationCluster, &attributes))
                return StorageOperationResult.DestinationMissing;
            if ((attributes & 0x10) == 0) return StorageOperationResult.NotDirectory;
        }
        byte* destinationName = replacementName;
        int destinationNameLength = replacementNameLength;
        { byte* sourceName = source.Name; {
            if (destinationName == null || destinationNameLength <= 0)
            {
                destinationName = sourceName;
                destinationNameLength = source.NameLength;
            }
            if (!IsValidComponent(destinationName, destinationNameLength))
                return StorageOperationResult.InvalidName;
            if (sourceParent == destinationCluster && NamesEqual(sourceName, source.NameLength,
                destinationName, destinationNameLength)) return StorageOperationResult.Success;
            FatEntrySpan duplicate = default;
            bool hasDuplicate = FindEntrySpan(destinationCluster, destinationName, destinationNameLength, &duplicate);
            if (hasDuplicate)
            {
                if (!replace) return StorageOperationResult.DestinationExists;
                bool sourceDirectory = (source.Attributes & 0x10) != 0;
                bool destinationDirectoryEntry = (duplicate.Attributes & 0x10) != 0;
                if (sourceDirectory != destinationDirectoryEntry) return StorageOperationResult.NotDirectory;
                if (destinationDirectoryEntry)
                {
                    StorageDirectoryEntry* entries = (StorageDirectoryEntry*)Kernel.AllocateKernelMemory(
                        (nuint)(sizeof(StorageDirectoryEntry) * 2), 16);
                    if (entries == null) return StorageOperationResult.IoFailure;
                    bool listed = CollectDirectoryVfat(duplicate.FirstCluster, entries, 2, out int count);
                    Kernel.FreeKernelMemory(entries);
                    if (!listed) return StorageOperationResult.IoFailure;
                    if (count != 0) return StorageOperationResult.DirectoryNotEmpty;
                }
            }
            if ((source.Attributes & 0x10) != 0 &&
                PathIsWithin(destinationDirectory, destinationLength, sourcePath, sourceLength))
                return StorageOperationResult.RecursiveOperation;

            byte* entrySet = stackalloc byte[32 * 6];
            int entryCount;
            { byte* sourceShortEntry = source.ShortEntry; {
                entryCount = BuildEntrySet(destinationCluster, destinationName, destinationNameLength,
                    source.Attributes, source.FirstCluster, source.Size, sourceShortEntry, entrySet);
            } }
            if (entryCount <= 0) return StorageOperationResult.InvalidName;
            ulong* destinationSectors = stackalloc ulong[6];
            ushort* destinationOffsets = stackalloc ushort[6];
            if (!FindOrCreateDirectorySlots(destinationCluster, entryCount,
                destinationSectors, destinationOffsets)) return StorageOperationResult.NoSpace;

            byte* journal = stackalloc byte[VfsJournalSize];
            BeginVfsJournal(journal);
            for (int index = 0; index < entryCount; index++)
                if (!AddVfsPatch(journal, destinationSectors[index], destinationOffsets[index],
                    entrySet + index * 32)) return StorageOperationResult.JournalUnavailable;
            if (hasDuplicate && !AddDeleteSpanPatches(journal, &duplicate))
                return StorageOperationResult.JournalUnavailable;
            if (!AddDeleteSpanPatches(journal, &source)) return StorageOperationResult.JournalUnavailable;

            if ((source.Attributes & 0x10) != 0 && source.FirstCluster >= 2 &&
                sourceParent != destinationCluster)
            {
                byte* dotDotName = stackalloc byte[2]; dotDotName[0] = (byte)'.'; dotDotName[1] = (byte)'.';
                FatEntrySpan dotDot = default;
                if (!FindEntrySpan(source.FirstCluster, dotDotName, 2, &dotDot))
                    return StorageOperationResult.IoFailure;
                byte* updated = stackalloc byte[32];
                { byte* shortEntry = dotDot.ShortEntry; CopyBytes(updated, shortEntry, 32); }
                uint encodedParent = destinationCluster == s_rootCluster ? 0U : destinationCluster;
                Write16(updated + 20, (ushort)(encodedParent >> 16));
                Write16(updated + 26, (ushort)encodedParent);
                { ulong* sectors = dotDot.Sectors; { ushort* offsets = dotDot.Offsets; {
                    int shortIndex = dotDot.EntryCount - 1;
                    if (!AddVfsPatch(journal, sectors[shortIndex], offsets[shortIndex], updated))
                        return StorageOperationResult.JournalUnavailable;
                } } }
            }
            if (!CommitVfsJournal(journal)) return StorageOperationResult.JournalUnavailable;
            if (hasDuplicate && duplicate.FirstCluster >= 2 &&
                !FreeClusterChain(duplicate.FirstCluster)) return StorageOperationResult.IoFailure;
            RefreshFreeSpace();
            return Flush() ? StorageOperationResult.Success : StorageOperationResult.IoFailure;
        } }
    }

    private static StorageOperationResult CreateDirectoryEntry(uint parentCluster, byte* name,
        int nameLength, byte attributes, uint firstCluster, uint size, byte* sourceShortEntry)
    {
        FatEntrySpan duplicate = default;
        if (FindEntrySpan(parentCluster, name, nameLength, &duplicate))
            return StorageOperationResult.DestinationExists;
        byte* entrySet = stackalloc byte[32 * 6];
        int entryCount = BuildEntrySet(parentCluster, name, nameLength, attributes,
            firstCluster, size, sourceShortEntry, entrySet);
        if (entryCount <= 0) return StorageOperationResult.InvalidName;
        ulong* sectors = stackalloc ulong[6];
        ushort* offsets = stackalloc ushort[6];
        if (!FindOrCreateDirectorySlots(parentCluster, entryCount, sectors, offsets))
            return StorageOperationResult.NoSpace;
        byte* journal = stackalloc byte[VfsJournalSize];
        BeginVfsJournal(journal);
        for (int index = 0; index < entryCount; index++)
            if (!AddVfsPatch(journal, sectors[index], offsets[index], entrySet + index * 32))
                return StorageOperationResult.JournalUnavailable;
        return CommitVfsJournal(journal)
            ? StorageOperationResult.Success : StorageOperationResult.JournalUnavailable;
    }

    private static bool FindEntrySpan(uint directoryCluster, byte* wanted, int wantedLength,
        FatEntrySpan* span)
    {
        if (span == null || wanted == null || wantedLength <= 0 || wantedLength > 63) return false;
        ZeroSpan(span);
        span->ParentCluster = directoryCluster;
        uint cluster = directoryCluster;
        byte* sector = stackalloc byte[512];
        byte* longName = stackalloc byte[64];
        ulong* longSectors = stackalloc ulong[5];
        ushort* longOffsets = stackalloc ushort[5];
        int longEntryCount = 0;
        int longNameLength = 0;
        int expectedOrdinal = 0;
        byte expectedChecksum = 0;
        bool longNameValid = false;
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
                    if (entry[0] == 0) return false;
                    if (entry[0] == 0xE5)
                    {
                        longEntryCount = 0;
                        ResetLongName(longName, ref longNameLength, ref expectedOrdinal, ref longNameValid);
                        continue;
                    }
                    if (entry[11] == 0x0F)
                    {
                        if ((entry[0] & 0x40) != 0) longEntryCount = 0;
                        if (longEntryCount < 5)
                        {
                            longSectors[longEntryCount] = currentSector;
                            longOffsets[longEntryCount] = (ushort)offset;
                            longEntryCount++;
                        }
                        else longNameValid = false;
                        ConsumeLongNameEntry(entry, longName, ref longNameLength,
                            ref expectedOrdinal, ref expectedChecksum, ref longNameValid);
                        continue;
                    }
                    if ((entry[11] & 0x08) != 0)
                    {
                        longEntryCount = 0;
                        ResetLongName(longName, ref longNameLength, ref expectedOrdinal, ref longNameValid);
                        continue;
                    }
                    bool hasLongName = longNameValid && expectedOrdinal == 1 &&
                        LongNameChecksum(entry) == expectedChecksum && longNameLength > 0;
                    bool matches = hasLongName
                        ? NamesEqual(longName, longNameLength, wanted, wantedLength)
                        : NameMatches(entry, wanted, wantedLength);
                    if (matches)
                    {
                        span->Size = Read32(entry + 28);
                        span->FirstCluster = ((uint)Read16(entry + 20) << 16) | Read16(entry + 26);
                        span->Attributes = entry[11];
                        span->NameLength = (byte)(hasLongName ? longNameLength : CopyShortName(entry, span->Name, 64));
                        if (hasLongName)
                            for (int index = 0; index < longNameLength; index++) span->Name[index] = longName[index];
                        span->Name[span->NameLength] = 0;
                        CopyBytes(span->ShortEntry, entry, 32);
                        span->EntryCount = (byte)(hasLongName ? longEntryCount + 1 : 1);
                        for (int index = 0; index < longEntryCount && hasLongName; index++)
                        {
                            span->Sectors[index] = longSectors[index];
                            span->Offsets[index] = longOffsets[index];
                        }
                        int shortIndex = span->EntryCount - 1;
                        span->Sectors[shortIndex] = currentSector;
                        span->Offsets[shortIndex] = (ushort)offset;
                        return true;
                    }
                    longEntryCount = 0;
                    ResetLongName(longName, ref longNameLength, ref expectedOrdinal, ref longNameValid);
                }
            }
            cluster = ReadFat(cluster);
        }
        return false;
    }

    private static int BuildEntrySet(uint parentCluster, byte* name, int nameLength,
        byte attributes, uint firstCluster, uint size, byte* sourceShortEntry, byte* output)
    {
        if (!IsValidComponent(name, nameLength) || output == null) return 0;
        byte* shortName = stackalloc byte[11];
        bool needsLongName = !BuildExactShortName(name, nameLength, shortName);
        if (needsLongName && !BuildUniqueShortAlias(parentCluster, name, nameLength, shortName)) return 0;
        int longCount = needsLongName ? (nameLength + 12) / 13 : 0;
        if (longCount > MaximumLongNameEntries) return 0;
        for (int index = 0; index < (longCount + 1) * 32; index++) output[index] = 0;
        byte checksum = LongNameChecksum(shortName);
        for (int diskIndex = 0; diskIndex < longCount; diskIndex++)
        {
            int ordinal = longCount - diskIndex;
            byte* entry = output + diskIndex * 32;
            entry[0] = (byte)ordinal;
            if (diskIndex == 0) entry[0] |= 0x40;
            entry[11] = 0x0F;
            entry[12] = 0;
            entry[13] = checksum;
            entry[26] = 0;
            entry[27] = 0;
            WriteLongNameCharacters(entry, name, nameLength, (ordinal - 1) * 13);
        }
        byte* shortEntry = output + longCount * 32;
        if (sourceShortEntry != null) CopyBytes(shortEntry, sourceShortEntry, 32);
        else for (int index = 0; index < 32; index++) shortEntry[index] = 0;
        for (int index = 0; index < 11; index++) shortEntry[index] = shortName[index];
        shortEntry[11] = attributes;
        shortEntry[12] = 0;
        WriteEntryClusterAndSize(shortEntry, firstCluster, size);
        return longCount + 1;
    }

    private static bool FindOrCreateDirectorySlots(uint directoryCluster, int required,
        ulong* sectors, ushort* offsets)
    {
        if (required <= 0 || required > 6 || sectors == null || offsets == null) return false;
        uint cluster = directoryCluster;
        uint lastCluster = directoryCluster;
        byte* sector = stackalloc byte[512];
        int run = 0;
        int guard = 0;
        while ((ulong)cluster >= 2 && (ulong)cluster < s_clusterLimit &&
            cluster < 0x0FFFFFF8 && guard++ < 65536)
        {
            lastCluster = cluster;
            if (!TryClusterToSector(cluster, out ulong first)) return false;
            for (uint sectorIndex = 0; sectorIndex < s_sectorsPerCluster; sectorIndex++)
            {
                ulong currentSector = first + sectorIndex;
                if (!BlockDeviceManager.ReadPrimarySector(currentSector, sector)) return false;
                for (int offset = 0; offset < 512; offset += 32)
                {
                    byte* entry = sector + offset;
                    if (entry[0] == 0 || entry[0] == 0xE5)
                    {
                        sectors[run] = currentSector;
                        offsets[run] = (ushort)offset;
                        run++;
                        if (run == required) return true;
                    }
                    else run = 0;
                }
            }
            uint next = ReadFat(cluster);
            if (next >= 0x0FFFFFF8) break;
            cluster = next;
        }
        uint extension;
        if (!AllocateCluster(out extension)) return false;
        if (!WriteFatEntry(lastCluster, extension))
        {
            WriteFatEntry(extension, 0);
            return false;
        }
        if (!TryClusterToSector(extension, out ulong extensionFirst)) return false;
        for (int index = 0; index < required; index++)
        {
            sectors[index] = extensionFirst + (ulong)((index * 32) / 512);
            offsets[index] = (ushort)((index * 32) % 512);
        }
        return true;
    }

    private static bool AllocateFileChain(uint size, out uint firstCluster)
    {
        firstCluster = 0;
        if (size == 0) return true;
        uint clusterSize = ClusterSize;
        uint required = (size + clusterSize - 1) / clusterSize;
        uint previous = 0;
        for (uint index = 0; index < required; index++)
        {
            uint cluster;
            if (!AllocateCluster(out cluster))
            {
                if (firstCluster >= 2) FreeClusterChain(firstCluster);
                firstCluster = 0;
                return false;
            }
            if (firstCluster == 0) firstCluster = cluster;
            if (previous >= 2 && !WriteFatEntry(previous, cluster))
            {
                FreeClusterChain(firstCluster);
                firstCluster = 0;
                return false;
            }
            previous = cluster;
        }
        return true;
    }

    private static bool AllocateCluster(out uint cluster)
    {
        cluster = 0;
        if (!s_mounted || s_freeClusters == 0) return false;
        uint start = s_nextFreeHint;
        if (start < 2 || (ulong)start >= s_clusterLimit) start = 2;
        uint current = start;
        do
        {
            if (ReadFat(current) == 0)
            {
                if (!WriteFatEntry(current, FatEndOfChain)) return false;
                if (!ZeroCluster(current))
                {
                    WriteFatEntry(current, 0);
                    return false;
                }
                cluster = current;
                s_nextFreeHint = current + 1;
                if ((ulong)s_nextFreeHint >= s_clusterLimit) s_nextFreeHint = 2;
                if (s_freeClusters > 0) s_freeClusters--;
                UpdateFsInfo();
                return true;
            }
            current++;
            if ((ulong)current >= s_clusterLimit) current = 2;
        }
        while (current != start);
        return false;
    }

    private static bool WriteFatEntry(uint cluster, uint value)
    {
        if ((ulong)cluster < 2 || (ulong)cluster >= s_clusterLimit) return false;
        ulong byteOffset = (ulong)cluster * 4;
        ulong sectorOffset = byteOffset / 512;
        int offset = (int)(byteOffset % 512);
        if (sectorOffset >= s_fatSectors) return false;
        uint oldValue = ReadFat(cluster);
        byte* sector = stackalloc byte[512];
        int writtenCopies = 0;
        for (int copy = 0; copy < s_fatCount; copy++)
        {
            ulong sectorNumber = s_fatStartSector + (ulong)copy * s_sectorsPerFat + sectorOffset;
            if (!BlockDeviceManager.ReadPrimarySector(sectorNumber, sector)) break;
            uint raw = Read32(sector + offset);
            Write32(sector + offset, (raw & 0xF0000000U) | (value & 0x0FFFFFFFU));
            if (!BlockDeviceManager.WritePrimarySector(sectorNumber, sector)) break;
            writtenCopies++;
        }
        if (writtenCopies == s_fatCount) return true;
        for (int copy = 0; copy < writtenCopies; copy++)
        {
            ulong sectorNumber = s_fatStartSector + (ulong)copy * s_sectorsPerFat + sectorOffset;
            if (!BlockDeviceManager.ReadPrimarySector(sectorNumber, sector)) continue;
            uint raw = Read32(sector + offset);
            Write32(sector + offset, (raw & 0xF0000000U) | oldValue);
            BlockDeviceManager.WritePrimarySector(sectorNumber, sector);
        }
        return false;
    }

    private static bool FreeClusterChain(uint firstCluster)
    {
        uint cluster = firstCluster;
        int guard = 0;
        bool ok = true;
        while ((ulong)cluster >= 2 && (ulong)cluster < s_clusterLimit &&
            cluster < 0x0FFFFFF8 && guard++ < 1048576)
        {
            uint next = ReadFat(cluster);
            if (!WriteFatEntry(cluster, 0)) { ok = false; break; }
            s_freeClusters++;
            if (next >= 0x0FFFFFF8 || next < 2 || (ulong)next >= s_clusterLimit) break;
            cluster = next;
        }
        if (firstCluster < s_nextFreeHint || s_nextFreeHint < 2) s_nextFreeHint = firstCluster;
        UpdateFsInfo();
        return ok && Flush();
    }

    private static bool ZeroCluster(uint cluster)
    {
        if (!TryClusterToSector(cluster, out ulong first)) return false;
        byte* sector = stackalloc byte[512];
        for (int index = 0; index < 512; index++) sector[index] = 0;
        for (uint index = 0; index < s_sectorsPerCluster; index++)
            if (!BlockDeviceManager.WritePrimarySector(first + index, sector)) return false;
        return true;
    }

    private static bool InitializeDirectoryCluster(uint cluster, uint parentCluster)
    {
        if (!TryClusterToSector(cluster, out ulong first)) return false;
        byte* sector = stackalloc byte[512];
        for (int index = 0; index < 512; index++) sector[index] = 0;
        for (int index = 0; index < 11; index++) sector[index] = (byte)' ';
        sector[0] = (byte)'.';
        sector[11] = 0x10;
        Write16(sector + 20, (ushort)(cluster >> 16));
        Write16(sector + 26, (ushort)cluster);
        byte* dotDot = sector + 32;
        for (int index = 0; index < 11; index++) dotDot[index] = (byte)' ';
        dotDot[0] = (byte)'.'; dotDot[1] = (byte)'.';
        dotDot[11] = 0x10;
        uint encodedParent = parentCluster == s_rootCluster ? 0U : parentCluster;
        Write16(dotDot + 20, (ushort)(encodedParent >> 16));
        Write16(dotDot + 26, (ushort)encodedParent);
        if (!BlockDeviceManager.WritePrimarySector(first, sector)) return false;
        for (uint index = 1; index < s_sectorsPerCluster; index++)
        {
            for (int byteIndex = 0; byteIndex < 512; byteIndex++) sector[byteIndex] = 0;
            if (!BlockDeviceManager.WritePrimarySector(first + index, sector)) return false;
        }
        return Flush();
    }

    private static bool WriteBufferToChain(uint firstCluster, byte* data, int length)
    {
        if (length == 0) return true;
        uint cluster = firstCluster;
        int sourceOffset = 0;
        byte* sector = stackalloc byte[512];
        int guard = 0;
        while ((ulong)cluster >= 2 && (ulong)cluster < s_clusterLimit &&
            cluster < 0x0FFFFFF8 && sourceOffset < length && guard++ < 1048576)
        {
            if (!TryClusterToSector(cluster, out ulong first)) return false;
            for (uint sectorIndex = 0; sectorIndex < s_sectorsPerCluster && sourceOffset < length; sectorIndex++)
            {
                for (int index = 0; index < 512; index++) sector[index] = 0;
                int take = length - sourceOffset;
                if (take > 512) take = 512;
                for (int index = 0; index < take; index++) sector[index] = data[sourceOffset + index];
                if (!BlockDeviceManager.WritePrimarySector(first + sectorIndex, sector)) return false;
                sourceOffset += take;
            }
            if (sourceOffset < length) cluster = ReadFat(cluster);
        }
        return sourceOffset == length && Flush();
    }

    private static bool CopyFileToChain(byte* sourcePath, int sourceLength, uint size, uint targetCluster)
    {
        byte* buffer = stackalloc byte[512];
        uint sourceOffset = 0;
        uint cluster = targetCluster;
        int guard = 0;
        while (sourceOffset < size && (ulong)cluster >= 2 && (ulong)cluster < s_clusterLimit &&
            cluster < 0x0FFFFFF8 && guard++ < 1048576)
        {
            if (!TryClusterToSector(cluster, out ulong first)) return false;
            for (uint sectorIndex = 0; sectorIndex < s_sectorsPerCluster && sourceOffset < size; sectorIndex++)
            {
                int requested = size - sourceOffset > 512 ? 512 : (int)(size - sourceOffset);
                int read;
                if (!ReadFileRange(sourcePath, sourceLength, sourceOffset, buffer, requested, out read) ||
                    read != requested) return false;
                for (int index = requested; index < 512; index++) buffer[index] = 0;
                if (!BlockDeviceManager.WritePrimarySector(first + sectorIndex, buffer)) return false;
                sourceOffset += (uint)requested;
            }
            if (sourceOffset < size) cluster = ReadFat(cluster);
        }
        return sourceOffset == size && Flush();
    }

    private static bool AddDeleteSpanPatches(byte* journal, FatEntrySpan* span)
    {
        if (journal == null || span == null || span->EntryCount == 0 || span->EntryCount > 6) return false;
        byte* deleted = stackalloc byte[32];
        byte* current = stackalloc byte[32];
        { ulong* sectors = span->Sectors; { ushort* offsets = span->Offsets; {
            for (int index = 0; index < span->EntryCount; index++)
            {
                if (!ReadEntryBytes(sectors[index], offsets[index], current)) return false;
                CopyBytes(deleted, current, 32);
                deleted[0] = 0xE5;
                if (!AddVfsPatch(journal, sectors[index], offsets[index], deleted)) return false;
            }
        } } }
        return true;
    }

    private static void BeginVfsJournal(byte* journal)
    {
        for (int index = 0; index < VfsJournalSize; index++) journal[index] = 0;
        CopyAsciiBytes(journal, "DVFSJ2", 6);
        journal[8] = VfsJournalPrepared;
        journal[9] = 0;
    }

    private static bool AddVfsPatch(byte* journal, ulong sector, ushort offset, byte* after)
    {
        if (journal == null || after == null || offset > 480 || (offset & 31) != 0) return false;
        int count = journal[9];
        if (count < 0 || count >= VfsJournalMaximumRecords) return false;
        for (int index = 0; index < count; index++)
        {
            byte* record = journal + VfsJournalHeaderSize + index * VfsJournalRecordSize;
            if (Read64(record) == sector && Read16(record + 8) == offset) return false;
        }
        byte* target = journal + VfsJournalHeaderSize + count * VfsJournalRecordSize;
        Write64(target, sector);
        Write16(target + 8, offset);
        target[10] = 32;
        if (!ReadEntryBytes(sector, offset, target + 16)) return false;
        CopyBytes(target + 48, after, 32);
        journal[9] = (byte)(count + 1);
        return true;
    }

    private static bool CommitVfsJournal(byte* journal)
    {
        if (journal == null || journal[9] == 0) return true;
        SealVfsJournal(journal);
        if (!WriteVfsJournal(journal)) return false;
        int count = journal[9];
        int applied = 0;
        for (; applied < count; applied++)
            if (!ApplyVfsPatch(journal, applied, true)) break;
        if (applied != count)
        {
            for (int index = applied - 1; index >= 0; index--) ApplyVfsPatch(journal, index, false);
            Flush();
            ClearVfsJournal();
            return false;
        }
        if (!Flush())
        {
            for (int index = count - 1; index >= 0; index--) ApplyVfsPatch(journal, index, false);
            Flush();
            ClearVfsJournal();
            return false;
        }
        journal[8] = VfsJournalCommitted;
        SealVfsJournal(journal);
        if (!WriteVfsJournal(journal)) return false;
        ClearVfsJournal();
        return true;
    }

    private static bool ApplyVfsPatch(byte* journal, int index, bool after)
    {
        if (journal == null || index < 0 || index >= journal[9]) return false;
        byte* record = journal + VfsJournalHeaderSize + index * VfsJournalRecordSize;
        return WriteEntryBytes(Read64(record), Read16(record + 8), record + (after ? 48 : 16));
    }

    private static bool ReadVfsJournal(byte* journal)
    {
        byte* path = stackalloc byte[32];
        int length = CopyPathLiteral(path, 32, "CONFIG/VFSJNL.BIN");
        int read;
        if (!ReadFilePath(path, length, journal, VfsJournalSize, out read)) return false;
        return read == VfsJournalSize;
    }

    private static bool WriteVfsJournal(byte* journal)
    {
        byte* path = stackalloc byte[32];
        int length = CopyPathLiteral(path, 32, "CONFIG/VFSJNL.BIN");
        return WriteFileInPlace(path, length, journal, VfsJournalSize);
    }

    private static void ClearVfsJournal()
    {
        byte* journal = stackalloc byte[VfsJournalSize];
        for (int index = 0; index < VfsJournalSize; index++) journal[index] = 0;
        WriteVfsJournal(journal);
    }

    private static bool ValidateVfsJournal(byte* journal)
    {
        if (journal == null || journal[0] != (byte)'D' || journal[1] != (byte)'V' ||
            journal[2] != (byte)'F' || journal[3] != (byte)'S' || journal[4] != (byte)'J' ||
            journal[5] != (byte)'2') return false;
        if (journal[8] != VfsJournalPrepared && journal[8] != VfsJournalCommitted) return false;
        int count = journal[9];
        if (count <= 0 || count > VfsJournalMaximumRecords) return false;
        uint stored = Read32(journal + 12);
        Write32(journal + 12, 0);
        uint actual = VfsJournalChecksum(journal);
        Write32(journal + 12, stored);
        if (stored != actual) return false;
        for (int index = 0; index < count; index++)
        {
            byte* record = journal + VfsJournalHeaderSize + index * VfsJournalRecordSize;
            if (!IsValidJournalLocation(Read64(record), Read16(record + 8)) || record[10] != 32)
                return false;
        }
        return true;
    }

    private static void SealVfsJournal(byte* journal)
    {
        Write32(journal + 12, 0);
        Write32(journal + 12, VfsJournalChecksum(journal));
    }

    private static uint VfsJournalChecksum(byte* journal)
    {
        uint hash = 2166136261U;
        for (int index = 0; index < VfsJournalSize; index++)
        {
            hash ^= journal[index];
            hash *= 16777619U;
        }
        return hash;
    }

    private static bool ReadEntryBytes(ulong sector, int offset, byte* entry)
    {
        if (entry == null || offset < 0 || offset > 480 || (offset & 31) != 0) return false;
        byte* buffer = stackalloc byte[512];
        if (!BlockDeviceManager.ReadPrimarySector(sector, buffer)) return false;
        CopyBytes(entry, buffer + offset, 32);
        return true;
    }

    private static bool BuildExactShortName(byte* name, int length, byte* output)
    {
        if (name == null || output == null || length <= 0 || length > 12) return false;
        for (int index = 0; index < 11; index++) output[index] = (byte)' ';
        int dot = -1;
        for (int index = 0; index < length; index++) if (name[index] == (byte)'.') dot = index;
        int baseLength = dot >= 0 ? dot : length;
        int extensionLength = dot >= 0 ? length - dot - 1 : 0;
        if (baseLength <= 0 || baseLength > 8 || extensionLength > 3) return false;
        for (int index = 0; index < baseLength; index++)
        {
            byte value = name[index];
            if (!IsShortNameCharacter(value) || value >= (byte)'a' && value <= (byte)'z') return false;
            output[index] = value;
        }
        for (int index = 0; index < extensionLength; index++)
        {
            byte value = name[dot + 1 + index];
            if (!IsShortNameCharacter(value) || value >= (byte)'a' && value <= (byte)'z') return false;
            output[8 + index] = value;
        }
        return true;
    }

    private static bool BuildUniqueShortAlias(uint parentCluster, byte* name, int length, byte* output)
    {
        byte* extension = stackalloc byte[3];
        for (int index = 0; index < 3; index++) extension[index] = (byte)' ';
        int dot = -1;
        for (int index = 0; index < length; index++) if (name[index] == (byte)'.') dot = index;
        int baseEnd = dot >= 0 ? dot : length;
        if (dot >= 0)
        {
            int extensionIndex = 0;
            for (int index = dot + 1; index < length && extensionIndex < 3; index++)
            {
                byte value = ToUpper(name[index]);
                if (IsAliasCharacter(value)) extension[extensionIndex++] = value;
            }
        }
        byte* digits = stackalloc byte[4];
        for (int suffix = 1; suffix <= 9999; suffix++)
        {
            for (int index = 0; index < 11; index++) output[index] = (byte)' ';
            int position = 0;
            for (int index = 0; index < baseEnd && position < 6; index++)
            {
                byte value = ToUpper(name[index]);
                if (IsAliasCharacter(value)) output[position++] = value;
            }
            if (position == 0) { output[position++] = (byte)'F'; output[position++] = (byte)'I'; output[position++] = (byte)'L'; output[position++] = (byte)'E'; }
            output[position++] = (byte)'~';
            int digitCount = 0;
            int valueNumber = suffix;
            do { digits[digitCount++] = (byte)('0' + valueNumber % 10); valueNumber /= 10; } while (valueNumber > 0 && digitCount < 4);
            while (position + digitCount > 8 && position > 1) position--;
            for (int digit = digitCount - 1; digit >= 0 && position < 8; digit--) output[position++] = digits[digit];
            for (int index = 0; index < 3; index++) output[8 + index] = extension[index];
            if (!ShortNameExists(parentCluster, output)) return true;
        }
        return false;
    }

    private static bool ShortNameExists(uint directoryCluster, byte* shortName)
    {
        uint cluster = directoryCluster;
        byte* sector = stackalloc byte[512];
        int guard = 0;
        while ((ulong)cluster >= 2 && (ulong)cluster < s_clusterLimit &&
            cluster < 0x0FFFFFF8 && guard++ < 65536)
        {
            if (!TryClusterToSector(cluster, out ulong first)) return true;
            for (uint sectorIndex = 0; sectorIndex < s_sectorsPerCluster; sectorIndex++)
            {
                if (!BlockDeviceManager.ReadPrimarySector(first + sectorIndex, sector)) return true;
                for (int offset = 0; offset < 512; offset += 32)
                {
                    byte* entry = sector + offset;
                    if (entry[0] == 0) return false;
                    if (entry[0] == 0xE5 || entry[11] == 0x0F) continue;
                    bool equal = true;
                    for (int index = 0; index < 11; index++) if (entry[index] != shortName[index]) { equal = false; break; }
                    if (equal) return true;
                }
            }
            cluster = ReadFat(cluster);
        }
        return false;
    }

    private static void WriteLongNameCharacters(byte* entry, byte* name, int length, int start)
    {
        bool terminated = false;
        for (int index = 0; index < 13; index++)
        {
            int sourceIndex = start + index;
            ushort value;
            if (sourceIndex < length) value = name[sourceIndex];
            else if (!terminated) { value = 0; terminated = true; }
            else value = 0xFFFF;
            Write16(entry + LongNameCharacterOffset(index), value);
        }
    }

    private static void ConsumeLongNameEntry(byte* entry, byte* name, ref int nameLength,
        ref int expectedOrdinal, ref byte expectedChecksum, ref bool valid)
    {
        int ordinal = entry[0] & 0x1F;
        bool last = (entry[0] & 0x40) != 0;
        if (ordinal <= 0 || ordinal > MaximumLongNameEntries || entry[12] != 0 || Read16(entry + 26) != 0)
        {
            valid = false;
            return;
        }
        if (last)
        {
            for (int index = 0; index < 64; index++) name[index] = 0;
            nameLength = 0;
            expectedOrdinal = ordinal;
            expectedChecksum = entry[13];
            valid = true;
        }
        else if (!valid || ordinal != expectedOrdinal - 1 || entry[13] != expectedChecksum)
        {
            valid = false;
            return;
        }
        int baseIndex = (ordinal - 1) * 13;
        for (int index = 0; index < 13; index++)
        {
            ushort character = Read16(entry + LongNameCharacterOffset(index));
            int destination = baseIndex + index;
            if (destination >= 63) { valid = false; return; }
            if (character == 0 || character == 0xFFFF) continue;
            if (character > 0x7F || character < 0x20) { valid = false; return; }
            name[destination] = (byte)character;
            if (destination + 1 > nameLength) nameLength = destination + 1;
        }
        expectedOrdinal = ordinal;
    }

    private static void ResetLongName(byte* name, ref int length, ref int ordinal, ref bool valid)
    {
        if (name != null) for (int index = 0; index < 64; index++) name[index] = 0;
        length = 0;
        ordinal = 0;
        valid = false;
    }


    private static int LongNameCharacterOffset(int index)
    {
        return index switch
        {
            0 => 1, 1 => 3, 2 => 5, 3 => 7, 4 => 9,
            5 => 14, 6 => 16, 7 => 18, 8 => 20, 9 => 22, 10 => 24,
            11 => 28, 12 => 30,
            _ => 1
        };
    }

    private static byte LongNameChecksum(byte* shortEntryOrName)
    {
        byte sum = 0;
        for (int index = 0; index < 11; index++)
            sum = (byte)(((sum & 1) << 7) + (sum >> 1) + shortEntryOrName[index]);
        return sum;
    }

    private static bool IsValidComponent(byte* name, int length)
    {
        if (name == null || length <= 0 || length > 63) return false;
        if (length == 1 && name[0] == (byte)'.') return false;
        if (length == 2 && name[0] == (byte)'.' && name[1] == (byte)'.') return false;
        byte last = name[length - 1];
        if (last == (byte)' ' || last == (byte)'.') return false;
        for (int index = 0; index < length; index++)
        {
            byte value = name[index];
            if (value < 0x20 || value == (byte)'"' || value == (byte)'*' || value == (byte)'/' ||
                value == (byte)':' || value == (byte)'<' || value == (byte)'>' || value == (byte)'?' ||
                value == (byte)'\\' || value == (byte)'|') return false;
        }
        return true;
    }

    private static bool IsShortNameCharacter(byte value)
    {
        if (value >= (byte)'A' && value <= (byte)'Z') return true;
        if (value >= (byte)'0' && value <= (byte)'9') return true;
        return value == (byte)'$' || value == (byte)'%' || value == (byte)'\'' ||
            value == (byte)'-' || value == (byte)'_' || value == (byte)'@' ||
            value == (byte)'~' || value == (byte)'`' || value == (byte)'!' ||
            value == (byte)'(' || value == (byte)')' || value == (byte)'{' ||
            value == (byte)'}' || value == (byte)'^' || value == (byte)'#' || value == (byte)'&';
    }

    private static bool IsAliasCharacter(byte value) => IsShortNameCharacter(value) && value != (byte)' ';

    private static bool NamesEqual(byte* left, int leftLength, byte* right, int rightLength)
    {
        if (left == null || right == null || leftLength != rightLength) return false;
        for (int index = 0; index < leftLength; index++) if (ToUpper(left[index]) != ToUpper(right[index])) return false;
        return true;
    }

    private static int CopyParentPath(byte* path, int pathLength, byte* destination, int capacity)
    {
        int separator = -1;
        for (int index = 0; index < pathLength; index++) if (IsSeparator(path[index])) separator = index;
        if (separator < 0) { destination[0] = 0; return 0; }
        int length = separator;
        if (length >= capacity) length = capacity - 1;
        for (int index = 0; index < length; index++) destination[index] = path[index];
        destination[length] = 0;
        return length;
    }

    private static int JoinPathBytes(byte* destination, int capacity, byte* parent,
        int parentLength, byte* child, int childLength)
    {
        if (destination == null || capacity <= 0 || child == null || childLength <= 0) return 0;
        int position = 0;
        for (int index = 0; index < parentLength && position < capacity - 1; index++) destination[position++] = parent[index];
        if (position > 0 && !IsSeparator(destination[position - 1]) && position < capacity - 1)
            destination[position++] = (byte)'/';
        for (int index = 0; index < childLength && position < capacity - 1; index++) destination[position++] = child[index];
        destination[position] = 0;
        return position;
    }

    private static int NameLength(byte* name, int maximum)
    {
        int length = 0;
        while (length < maximum && name[length] != 0) length++;
        return length;
    }

    private static void WriteEntryClusterAndSize(byte* entry, uint cluster, uint size)
    {
        Write16(entry + 20, (ushort)(cluster >> 16));
        Write16(entry + 26, (ushort)cluster);
        Write32(entry + 28, size);
    }

    private static void ZeroSpan(FatEntrySpan* span)
    {
        byte* bytes = (byte*)span;
        for (nuint index = 0; index < (nuint)sizeof(FatEntrySpan); index++) bytes[index] = 0;
    }

    private static void UpdateFsInfo()
    {
        byte* boot = stackalloc byte[512];
        if (!BlockDeviceManager.ReadPrimarySector(s_partitionStart, boot)) return;
        ushort fsInfoRelative = Read16(boot + 48);
        if (fsInfoRelative == 0 || fsInfoRelative >= s_reserved) return;
        ulong sectorNumber = s_partitionStart + fsInfoRelative;
        byte* sector = stackalloc byte[512];
        if (!BlockDeviceManager.ReadPrimarySector(sectorNumber, sector)) return;
        if (Read32(sector) != 0x41615252U || Read32(sector + 484) != 0x61417272U ||
            Read32(sector + 508) != 0xAA550000U) return;
        uint free = s_freeClusters > 0xFFFFFFFFUL ? 0xFFFFFFFFU : (uint)s_freeClusters;
        Write32(sector + 488, free);
        Write32(sector + 492, s_nextFreeHint);
        BlockDeviceManager.WritePrimarySector(sectorNumber, sector);
    }

    private static void MarkDirectoryTree(uint directoryCluster, byte* bitmap, nuint bitmapBytes, int depth)
    {
        if (depth > 32 || directoryCluster < 2 || IsClusterMarked(bitmap, bitmapBytes, directoryCluster)) return;
        MarkClusterChain(directoryCluster, bitmap, bitmapBytes);
        uint cluster = directoryCluster;
        byte* sector = stackalloc byte[512];
        int guard = 0;
        while ((ulong)cluster >= 2 && (ulong)cluster < s_clusterLimit && cluster < 0x0FFFFFF8 && guard++ < 65536)
        {
            if (!TryClusterToSector(cluster, out ulong first)) return;
            for (uint sectorIndex = 0; sectorIndex < s_sectorsPerCluster; sectorIndex++)
            {
                if (!BlockDeviceManager.ReadPrimarySector(first + sectorIndex, sector)) return;
                for (int offset = 0; offset < 512; offset += 32)
                {
                    byte* entry = sector + offset;
                    if (entry[0] == 0) return;
                    if (entry[0] == 0xE5 || entry[11] == 0x0F || (entry[11] & 0x08) != 0 || entry[0] == (byte)'.') continue;
                    uint firstCluster = ((uint)Read16(entry + 20) << 16) | Read16(entry + 26);
                    if (firstCluster < 2) continue;
                    if ((entry[11] & 0x10) != 0) MarkDirectoryTree(firstCluster, bitmap, bitmapBytes, depth + 1);
                    else MarkClusterChain(firstCluster, bitmap, bitmapBytes);
                }
            }
            cluster = ReadFat(cluster);
        }
    }

    private static void MarkClusterChain(uint cluster, byte* bitmap, nuint bitmapBytes)
    {
        int guard = 0;
        while ((ulong)cluster >= 2 && (ulong)cluster < s_clusterLimit && cluster < 0x0FFFFFF8 && guard++ < 1048576)
        {
            MarkCluster(bitmap, bitmapBytes, cluster);
            uint next = ReadFat(cluster);
            if (next >= 0x0FFFFFF8 || next < 2 || (ulong)next >= s_clusterLimit) break;
            cluster = next;
        }
    }

    private static void MarkCluster(byte* bitmap, nuint bitmapBytes, uint cluster)
    {
        nuint byteIndex = (nuint)(cluster >> 3);
        if (byteIndex >= bitmapBytes) return;
        bitmap[byteIndex] |= (byte)(1 << (int)(cluster & 7));
    }

    private static bool IsClusterMarked(byte* bitmap, nuint bitmapBytes, uint cluster)
    {
        nuint byteIndex = (nuint)(cluster >> 3);
        return byteIndex < bitmapBytes && (bitmap[byteIndex] & (1 << (int)(cluster & 7))) != 0;
    }
}

internal static unsafe partial class StorageStack
{
    internal static StorageOperationResult CreateFile(byte* path, int pathLength,
        byte* data, int dataLength, bool replace) =>
        Fat32FileSystem.CreateFile(path, pathLength, data, dataLength, replace);

    internal static StorageOperationResult ResizeFile(byte* path, int pathLength, uint newSize) =>
        Fat32FileSystem.ResizeFile(path, pathLength, newSize);

    internal static StorageOperationResult CreateDirectory(byte* path, int pathLength) =>
        Fat32FileSystem.CreateDirectory(path, pathLength);

    internal static StorageOperationResult DeletePath(byte* path, int pathLength, bool recursive) =>
        Fat32FileSystem.DeletePath(path, pathLength, recursive);

    internal static StorageOperationResult CopyPath(byte* sourcePath, int sourceLength,
        byte* destinationDirectory, int destinationLength) =>
        Fat32FileSystem.CopyPath(sourcePath, sourceLength, destinationDirectory, destinationLength);

    internal static StorageOperationResult RenamePath(byte* path, int pathLength,
        byte* newName, int newNameLength) =>
        Fat32FileSystem.RenamePath(path, pathLength, newName, newNameLength);

    internal static StorageOperationResult MoveAndRenamePath(byte* sourcePath, int sourceLength,
        byte* destinationDirectory, int destinationLength, byte* newName, int newNameLength, bool replace) =>
        Fat32FileSystem.MoveAndRenamePath(sourcePath, sourceLength, destinationDirectory,
            destinationLength, newName, newNameLength, replace);

    internal static int CheckFileSystem(bool repair) => Fat32FileSystem.CheckFileSystem(repair);

    internal static void PrintDirectory(byte* path, int pathLength)
    {
        const int Capacity = 128;
        nuint bytes = (nuint)(sizeof(StorageDirectoryEntry) * Capacity);
        StorageDirectoryEntry* entries = (StorageDirectoryEntry*)Kernel.AllocateKernelMemory(bytes, 16);
        if (entries == null)
        {
            Kernel.ConsoleWriteLine("ls: out of memory");
            return;
        }
        int count;
        bool listed = Fat32FileSystem.ListDirectory(path, pathLength, entries, Capacity, out count);
        if (!listed) Kernel.ConsoleWriteLine("ls: directory not found or read failure");
        else
        {
            for (int index = 0; index < count; index++)
            {
                StorageDirectoryEntry* entry = &entries[index];
                int nameLength = 0;
                while (nameLength < 63 && entry->Name[nameLength] != 0) nameLength++;
                for (int character = 0; character < nameLength; character++)
                    Kernel.ConsoleWriteByte(entry->Name[character]);
                if ((entry->Attributes & 0x10) != 0) Kernel.ConsoleWrite("/");
                Kernel.ConsoleWrite("  ");
                Kernel.ConsoleWriteUnsigned(entry->Size);
                Kernel.ConsoleWriteLine("");
            }
            if (count == Capacity) Kernel.ConsoleWriteLine("ls: output truncated at 128 entries");
        }
        Kernel.FreeKernelMemory(entries);
    }

    internal static string DescribeOperationResult(StorageOperationResult result)
    {
        return result switch
        {
            StorageOperationResult.Success => "OPERATION COMPLETED",
            StorageOperationResult.NotMounted => "NO WRITABLE FILESYSTEM",
            StorageOperationResult.InvalidPath => "INVALID PATH",
            StorageOperationResult.SourceMissing => "SOURCE NOT FOUND",
            StorageOperationResult.DestinationMissing => "DESTINATION NOT FOUND",
            StorageOperationResult.DestinationExists => "DESTINATION ALREADY EXISTS",
            StorageOperationResult.NotDirectory => "TARGET IS NOT A DIRECTORY",
            StorageOperationResult.DirectoryNotEmpty => "DIRECTORY IS NOT EMPTY",
            StorageOperationResult.ProtectedPath => "PROTECTED SYSTEM PATH",
            StorageOperationResult.NoSpace => "FILESYSTEM HAS NO FREE SPACE OR DIRECTORY SLOTS",
            StorageOperationResult.NameTooLong => "NAME EXCEEDS VFAT LIMIT",
            StorageOperationResult.InvalidName => "INVALID FAT/VFAT NAME",
            StorageOperationResult.RecursiveOperation => "RECURSIVE OPERATION IS NOT SAFE",
            StorageOperationResult.JournalUnavailable => "TRANSACTION JOURNAL IS UNAVAILABLE",
            StorageOperationResult.Unsupported => "OPERATION IS NOT SUPPORTED",
            _ => "FILESYSTEM I/O FAILURE"
        };
    }
}
