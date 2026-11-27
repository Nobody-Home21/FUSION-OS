using System;
using System.Runtime.InteropServices;

// Best-effort FAT32 persistent intent/audit log for the kernel copy/move worker.
// A journal surviving boot is evidence of interruption, NOT authorization to
// delete/replay user data. No automatic rollback of unknown states is attempted.
// Flush durability is conditional on a real storage-device FLUSH primitive.
[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal unsafe struct DurableFileJobRecord
{
    internal uint Magic;
    internal ushort Version;
    internal byte Kind;
    internal byte State;
    internal uint JobId;
    internal uint BytesDone;
    internal uint BytesTotal;
    internal byte Collision;
    internal byte Reserved;
    internal ushort SourceLength;
    internal ushort DestinationLength;
    internal ushort PublishedLength;
    internal fixed byte Source[240];
    internal fixed byte Destination[240];
    internal fixed byte Published[240];
    internal fixed byte Sha256[32];
    internal uint Checksum;
}

internal static unsafe class FileJobJournal
{
    private const uint Magic = 0x334A4644U; // DFJ3
    private const ushort Version = 1;
    private const int PageSize = 32;
    private const uint MaximumRecordId = 99999999U;
    private static bool s_ready;
    private static bool s_flushSupported;
    private static uint s_highestId;
    private static uint s_interrupted;
    private static uint s_corrupt;
    internal static bool Ready => s_ready;
    internal static bool CrashFlushSupported => s_ready && s_flushSupported;
    internal static uint HighestId => s_highestId;
    internal static uint InterruptedFromPreviousBoot => s_interrupted;
    internal static uint CorruptRecords => s_corrupt;

    internal static bool Initialize()
    {
        if (s_ready) return true;
        s_highestId = 0; s_interrupted = 0; s_corrupt = 0;
        if (!StorageStack.IsWritable) return false;
        byte* dir = stackalloc byte[32];
        int rootLen = CopyName(dir, "SYSTEM");
        if (!Fat32FileSystem.EnsureSystemDirectory(dir, rootLen)) return false;
        int dirLen = CopyName(dir, "SYSTEM/XFJOBS");
        if (!Fat32FileSystem.EnsureSystemDirectory(dir, dirLen)) return false;
        StorageDirectoryEntry* page = (StorageDirectoryEntry*)Kernel.AllocateKernelMemory(
            (nuint)(PageSize * sizeof(StorageDirectoryEntry)), 16);
        if (page == null) return false;
        // One reusable path buffer avoids per-record stack growth during
        // potentially long journal-directory enumeration.
        byte* path = stackalloc byte[40];
        bool valid = true;
        int offset = 0;
        while (true)
        {
            if (!StorageStack.ListDirectoryPage(dir, dirLen, page, PageSize, offset,
                out int count, out _, out bool hasMore)) { valid = false; break; }
            for (int i = 0; i < count; i++)
            {
                if ((page[i].Attributes & 0x10) != 0) { s_corrupt++; valid = false; continue; }
                uint id = ParseRecordName(page[i].Name);
                if (id == 0) { s_corrupt++; valid = false; continue; }
                if (id > s_highestId) s_highestId = id;
                int pathLength = BuildPath(id, path);
                if (pathLength <= 0 || page[i].Size != sizeof(DurableFileJobRecord))
                { s_corrupt++; valid = false; continue; }
                DurableFileJobRecord record = default;
                if (!StorageStack.ReadFile(path, pathLength, (byte*)&record,
                    sizeof(DurableFileJobRecord), out int read) ||
                    read != sizeof(DurableFileJobRecord) || !Validate(&record, id))
                { s_corrupt++; valid = false; continue; }
                FileJobState state = (FileJobState)record.State;
                if (state == FileJobState.Queued || state == FileJobState.Running ||
                    state == FileJobState.Paused || state == FileJobState.Committing)
                    s_interrupted++;
            }
            if (count == 0 && hasMore) { valid = false; break; }
            offset += count;
            if (!hasMore) break;
        }
        Kernel.FreeKernelMemory(page);
        s_flushSupported = BlockDeviceManager.PrimarySupportsFlush;
        s_ready = valid && s_highestId < MaximumRecordId;
        return s_ready;
    }

    internal static bool Write(FileJob* job)
    {
        if (!s_ready || job == null || job->Id == 0 || job->Id > MaximumRecordId ||
            job->SourceLength <= 0 || job->SourceLength >= 240 ||
            job->DestinationLength < 0 || job->DestinationLength >= 240 ||
            job->PublishedLength < 0 || job->PublishedLength >= 240) return false;
        DurableFileJobRecord record = default;
        record.Magic = Magic; record.Version = Version;
        record.JobId = job->Id; record.Kind = (byte)job->Kind;
        record.State = (byte)job->State;
        record.Collision = (byte)job->Collision;
        record.BytesDone = job->BytesDone;
        record.BytesTotal = job->BytesTotal;
        record.SourceLength = (ushort)job->SourceLength;
        record.DestinationLength = (ushort)job->DestinationLength;
        record.PublishedLength = (ushort)job->PublishedLength;
        for (int i = 0; i < record.SourceLength; i++) record.Source[i] = job->Source[i];
        for (int i = 0; i < record.DestinationLength; i++) record.Destination[i] = job->Destination[i];
        for (int i = 0; i < record.PublishedLength; i++) record.Published[i] = job->Published[i];
        for (int i = 0; i < 32; i++) record.Sha256[i] = job->Digest[i];
        record.Checksum = Checksum(&record);
        byte* path = stackalloc byte[40];
        int pathLen = BuildPath(job->Id, path);
        if (pathLen <= 0 || !Fat32FileSystem.EnsureSystemFile(path, pathLen,
            (byte*)&record, sizeof(DurableFileJobRecord))) return false;
        return Fat32FileSystem.Flush();
    }

    private static bool Validate(DurableFileJobRecord* record, uint expectedId)
    {
        return record != null && record->Magic == Magic && record->Version == Version &&
            record->JobId == expectedId && record->SourceLength > 0 &&
            record->SourceLength < 240 && record->DestinationLength < 240 &&
            record->PublishedLength < 240 && record->Kind >= 1 && record->Kind <= 2 &&
            record->State >= 1 && record->State <= 8 &&
            record->Checksum == Checksum(record);
    }

    // FNV-1a detects torn/partial metadata; NOT a cryptographic authentication.
    private static uint Checksum(DurableFileJobRecord* record)
    {
        byte* content = (byte*)record;
        uint checksum = 2166136261U;
        for (int i = 0; i < sizeof(DurableFileJobRecord) - 4; i++)
            checksum = (checksum ^ content[i]) * 16777619U;
        return checksum;
    }

    private static int CopyName(byte* target, string text)
    {
        for (int i = 0; i < text.Length; i++) target[i] = (byte)text[i];
        return text.Length;
    }

    private static int BuildPath(uint id, byte* path)
    {
        if (id == 0 || id > MaximumRecordId) return -1;
        int length = CopyName(path, "SYSTEM/XFJOBS/");
        for (int i = 7; i >= 0; i--) { path[length + i] = (byte)('0' + (id % 10)); id /= 10; }
        length += 8;
        path[length++] = (byte)'.'; path[length++] = (byte)'T';
        path[length++] = (byte)'X'; path[length++] = (byte)'N';
        return length;
    }

    private static uint ParseRecordName(byte* name)
    {
        uint id = 0;
        for (int i = 0; i < 8; i++)
        {
            if (name[i] < '0' || name[i] > '9') return 0;
            id = id * 10 + (uint)(name[i] - '0');
        }
        if (name[8] != '.' || (name[9] != 'T' && name[9] != 't') ||
            (name[10] != 'X' && name[10] != 'x') ||
            (name[11] != 'N' && name[11] != 'n') || name[12] != 0) return 0;
        return id;
    }
}
