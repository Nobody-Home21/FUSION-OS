using System;
using System.Runtime.InteropServices;

// Single-worker, bounded file-operation engine. Source and destination are
// paths copied into kernel-owned storage; caller stack buffers never escape.
// Copy uses a unique staging file, streaming SHA-256 and a final FAT journaled
// rename. A cancelled/failed copy never publishes a partially written target.
// This is NOT a cross-volume ACID transaction or crash-durable job queue.
internal enum FileJobKind : byte { Copy = 1, Move = 2 }
internal enum FileJobState : byte
{
    Empty = 0, Queued = 1, Running = 2, Paused = 3,
    Completed = 4, Failed = 5, Canceled = 6, Skipped = 7,
    Committing = 8 // non-cancellable, OS operation has crossed its publish boundary
}
internal enum FileCollisionPolicy : byte { Fail = 0, Skip = 1, KeepBoth = 2 }

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct FileJobSnapshot
{
    internal uint Id;
    internal FileJobKind Kind;
    internal FileJobState State;
    internal StorageOperationResult Error;
    internal ulong BytesDone;
    internal ulong BytesTotal;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct FileJob
{
    internal uint Id;
    internal FileJobKind Kind;
    internal volatile FileJobState State;
    internal FileCollisionPolicy Collision;
    internal StorageOperationResult Error;
    internal int SourceLength;
    internal int DestinationLength;
    internal int PublishedLength;
    internal volatile uint BytesDone;
    internal volatile uint BytesTotal;
    internal volatile byte PauseRequested;
    internal volatile byte CancelRequested;
    internal byte Active;
    internal fixed byte Source[240];
    internal fixed byte Destination[240];
    internal fixed byte Published[240];
    internal fixed byte Digest[32];
}

internal static unsafe class FileOperationsService
{
    private const int MaximumJobs = 256;
    private const int MaximumPath = 240;
    private const int Chunk = 16384;
    private static FileJob* s_jobs;
    private static KernelMutex s_lock;
    private static uint s_nextId = 1;
    private static int s_thread = -1;
    private static volatile uint s_completionGeneration;
    internal static uint CompletionGeneration => s_completionGeneration;

    internal static bool Initialize()
    {
        if (s_jobs != null) return s_thread >= 0;
        s_jobs = (FileJob*)Kernel.AllocateKernelMemory((nuint)(MaximumJobs * sizeof(FileJob)), 16);
        if (s_jobs == null) return false;
        for (int i = 0; i < MaximumJobs; i++) s_jobs[i] = default;
        if (!FileJobJournal.Initialize())
        {
            Kernel.FreeKernelMemory(s_jobs);
            s_jobs = null;
            return false; // Do not silently run with no durable intent records.
        }
        s_nextId = FileJobJournal.HighestId + 1;
        s_thread = Kernel.CreateKernelWorker(&RunWorker, null, 1);
        if (s_thread < 0)
        {
            Kernel.FreeKernelMemory(s_jobs);
            s_jobs = null;
            return false;
        }
        return true;
    }

    internal static bool Enqueue(FileJobKind kind, byte* source, int sourceLength,
        byte* destination, int destinationLength, FileCollisionPolicy collision, out uint jobId)
    {
        jobId = 0;
        if (s_thread < 0 || source == null || destination == null ||
            sourceLength <= 0 || sourceLength >= MaximumPath ||
            destinationLength < 0 || destinationLength >= MaximumPath ||
            (kind != FileJobKind.Copy && kind != FileJobKind.Move)) return false;
        s_lock.Acquire();
        int slot = -1;
        for (int i = 0; i < MaximumJobs; i++)
        {
            if (s_jobs[i].State == FileJobState.Empty) { slot = i; break; }
        }
        // Bounded history: reuse only terminal jobs, never running/paused jobs.
        if (slot < 0)
        {
            uint oldest = uint.MaxValue;
            for (int i = 0; i < MaximumJobs; i++)
            {
                FileJobState state = s_jobs[i].State;
                if (state != FileJobState.Completed && state != FileJobState.Failed &&
                    state != FileJobState.Canceled && state != FileJobState.Skipped) continue;
                if (s_jobs[i].Id <= oldest) { oldest = s_jobs[i].Id; slot = i; }
            }
        }
        if (slot < 0) { s_lock.Release(); return false; }
        FileJob* job = &s_jobs[slot];
        *job = default;
        job->Id = s_nextId++;
        if (s_nextId == 0) s_nextId = 1;
        job->Kind = kind;
        job->Collision = collision;
        job->SourceLength = sourceLength;
        job->DestinationLength = destinationLength;
        for (int i = 0; i < sourceLength; i++) job->Source[i] = source[i];
        for (int i = 0; i < destinationLength; i++) job->Destination[i] = destination[i];
        job->State = FileJobState.Queued;
        if (!FileJobJournal.Write(job))
        {
            *job = default;
            s_lock.Release();
            return false;
        }
        jobId = job->Id;
        s_lock.Release();
        return true;
    }

    internal static bool Get(uint jobId, out FileJobSnapshot snapshot)
    {
        snapshot = default;
        if (s_jobs == null || jobId == 0) return false;
        s_lock.Acquire();
        FileJob* job = Find(jobId);
        if (job == null) { s_lock.Release(); return false; }
        snapshot.Id = job->Id;
        snapshot.Kind = job->Kind;
        snapshot.State = job->State;
        snapshot.Error = job->Error;
        snapshot.BytesDone = job->BytesDone;
        snapshot.BytesTotal = job->BytesTotal;
        s_lock.Release();
        return true;
    }

    internal static bool CanAccept(int requested)
    {
        if (s_jobs == null || requested <= 0 || requested > MaximumJobs) return false;
        s_lock.Acquire();
        int available = 0;
        for (int i = 0; i < MaximumJobs; i++)
        {
            FileJobState state = s_jobs[i].State;
            if (state == FileJobState.Empty || state == FileJobState.Completed ||
                state == FileJobState.Failed || state == FileJobState.Canceled ||
                state == FileJobState.Skipped) available++;
        }
        s_lock.Release();
        return available >= requested;
    }

    internal static bool Pause(uint id)
    {
        if (s_jobs == null) return false;
        s_lock.Acquire();
        FileJob* job = Find(id);
        bool ok = job != null &&
            (job->State == FileJobState.Queued || job->State == FileJobState.Running);
        if (ok) job->PauseRequested = 1;
        s_lock.Release();
        return ok;
    }

    internal static bool Resume(uint id)
    {
        if (s_jobs == null) return false;
        s_lock.Acquire();
        FileJob* job = Find(id);
        bool ok = job != null && (job->State == FileJobState.Paused || job->PauseRequested != 0);
        if (ok)
        {
            job->PauseRequested = 0;
            // If a worker is suspended inside a chunked transfer, it will
            // switch itself back to Running. Never schedule it twice.
            if (job->State == FileJobState.Paused && job->Active == 0)
                job->State = FileJobState.Queued;
        }
        s_lock.Release();
        return ok;
    }

    internal static bool Cancel(uint id)
    {
        if (s_jobs == null) return false;
        s_lock.Acquire();
        FileJob* job = Find(id);
        bool ok = job != null && (job->State == FileJobState.Queued ||
            job->State == FileJobState.Paused || job->State == FileJobState.Running);
        if (ok)
        {
            job->CancelRequested = 1;
            // A paused job has no active worker to observe cancellation.
            // Queued/paused jobs must transition immediately to a terminal state.
            if (job->Active == 0 &&
                (job->State == FileJobState.Queued || job->State == FileJobState.Paused))
            {
                job->State = FileJobState.Canceled;
                if (!FileJobJournal.Write(job))
                {
                    // Refuse to claim durable cancellation if metadata failed.
                    job->Error = StorageOperationResult.JournalUnavailable;
                }
                s_completionGeneration++;
            }
            else
            {
                // Wake an active, paused transfer so it removes its temporary
                // staging file before reporting cancellation as complete.
                job->PauseRequested = 0;
            }
        }
        s_lock.Release();
        return ok;
    }

    internal static uint LatestId => s_nextId - 1;

    internal static void PrintStatus()
    {
        Kernel.ConsoleWrite("Transfer journal: ");
        Kernel.ConsoleWriteLine(FileJobJournal.Ready ? "READY" : "UNAVAILABLE");
        Kernel.ConsoleWrite("Device durable flush: ");
        Kernel.ConsoleWriteLine(FileJobJournal.CrashFlushSupported ? "SUPPORTED" : "UNVERIFIED");
        Kernel.ConsoleWrite("Prior interrupted transfer records (manual review): ");
        Kernel.ConsoleWriteUnsigned(FileJobJournal.InterruptedFromPreviousBoot);
        Kernel.ConsoleWriteLine("");
        if (s_jobs == null) return;
        s_lock.Acquire();
        for (int i = 0; i < MaximumJobs; i++)
        {
            FileJob* j = &s_jobs[i];
            if (j->State == FileJobState.Empty) continue;
            Kernel.ConsoleWrite("#"); Kernel.ConsoleWriteUnsigned(j->Id);
            Kernel.ConsoleWrite(" ");
            Kernel.ConsoleWrite(j->Kind == FileJobKind.Copy ? "COPY " : "MOVE ");
            Kernel.ConsoleWrite(JobStateName(j->State));
            Kernel.ConsoleWrite(" "); Kernel.ConsoleWriteUnsigned(j->BytesDone);
            Kernel.ConsoleWrite("/"); Kernel.ConsoleWriteUnsigned(j->BytesTotal);
            Kernel.ConsoleWriteLine("");
        }
        s_lock.Release();
    }

    private static string JobStateName(FileJobState value) => value switch
    {
        FileJobState.Queued => "QUEUED",
        FileJobState.Running => "RUNNING",
        FileJobState.Paused => "PAUSED",
        FileJobState.Committing => "COMMITTING",
        FileJobState.Completed => "COMPLETED",
        FileJobState.Failed => "FAILED",
        FileJobState.Canceled => "CANCELED",
        FileJobState.Skipped => "SKIPPED",
        _ => "UNKNOWN"
    };
    private static FileJob* Find(uint id)
    {
        for (int i = 0; i < MaximumJobs; i++)
            if (s_jobs[i].Id == id) return &s_jobs[i];
        return null;
    }

    [UnmanagedCallersOnly]
    private static void RunWorker(void* ignored)
    {
        while (true)
        {
            FileJob* candidate = null;
            s_lock.Acquire();
            for (int i = 0; i < MaximumJobs; i++)
            {
                FileJob* job = &s_jobs[i];
                if (job->State != FileJobState.Queued) continue;
                if (job->CancelRequested != 0)
                { job->State = FileJobState.Canceled; s_completionGeneration++; continue; }
                if (job->PauseRequested != 0) { job->State = FileJobState.Paused; continue; }
                candidate = job;
                job->Active = 1;
                job->State = FileJobState.Running;
                if (!FileJobJournal.Write(job))
                {
                    job->Active = 0;
                    job->State = FileJobState.Failed;
                    job->Error = StorageOperationResult.JournalUnavailable;
                    s_completionGeneration++;
                    candidate = null;
                }
                break;
            }
            s_lock.Release();
            if (candidate == null) { Kernel.SleepKernelThread(2); continue; }
            RunJob(candidate);
            Kernel.SleepKernelThread(1);
        }
    }

    private static bool IsCanceled(FileJob* job)
    {
        if (job->CancelRequested != 0) return true;
        while (job->PauseRequested != 0 && job->CancelRequested == 0)
        {
            job->State = FileJobState.Paused;
            Kernel.SleepKernelThread(2);
        }
        if (job->State == FileJobState.Paused) job->State = FileJobState.Running;
        return job->CancelRequested != 0;
    }

    private static void Finish(FileJob* job, FileJobState state, StorageOperationResult error)
    {
        s_lock.Acquire();
        job->Error = error;
        job->State = state;
        job->Active = 0;
        if (!FileJobJournal.Write(job)) job->Error = StorageOperationResult.JournalUnavailable;
        s_completionGeneration++;
        s_lock.Release();
    }

    private static bool BeginCommit(FileJob* job)
    {
        s_lock.Acquire();
        bool allowed = job->CancelRequested == 0;
        if (allowed)
        {
            job->State = FileJobState.Committing;
            allowed = FileJobJournal.Write(job);
            if (!allowed)
            {
                job->State = FileJobState.Running;
                job->Error = StorageOperationResult.JournalUnavailable;
            }
        }
        s_lock.Release();
        return allowed;
    }

    private static int Join(byte* result, byte* directory, int directoryLength, byte* name, int nameLength)
    {
        if (nameLength <= 0 || nameLength > 63) return -1;
        int needsSlash = directoryLength != 0 && directory[directoryLength - 1] != (byte)'/' ? 1 : 0;
        if (directoryLength + needsSlash + nameLength >= MaximumPath) return -1;
        int pos = 0;
        for (int i = 0; i < directoryLength; i++) result[pos++] = directory[i];
        if (needsSlash != 0) result[pos++] = (byte)'/';
        for (int i = 0; i < nameLength; i++) result[pos++] = name[i];
        result[pos] = 0;
        return pos;
    }

    private static void RunJob(FileJob* job)
    {
        byte* source = job->Source;
        byte* destDir = job->Destination;
        if (IsCanceled(job)) { Finish(job, FileJobState.Canceled, StorageOperationResult.Success); return; }
        if (!StorageStack.GetFileInfo(source, job->SourceLength, out uint size, out _, out byte attributes))
        { Finish(job, FileJobState.Failed, StorageOperationResult.SourceMissing); return; }
        int nameStart = job->SourceLength - 1;
        while (nameStart > 0 && source[nameStart - 1] != (byte)'/' && source[nameStart - 1] != (byte)'\\') nameStart--;
        int nameLength = job->SourceLength - nameStart;
        byte* name = source + nameStart;
        byte* finalPath = stackalloc byte[MaximumPath];
        int finalLength = Join(finalPath, destDir, job->DestinationLength, name, nameLength);
        if (finalLength < 0) { Finish(job, FileJobState.Failed, StorageOperationResult.NameTooLong); return; }
        bool exists = StorageStack.GetFileInfo(finalPath, finalLength, out _, out _, out _);
        if (exists)
        {
            if (job->Collision == FileCollisionPolicy.Skip)
            { Finish(job, FileJobState.Skipped, StorageOperationResult.DestinationExists); return; }
            if (job->Collision == FileCollisionPolicy.KeepBoth)
            {
                byte* alternate = stackalloc byte[64];
                int maxBase = nameLength > 56 ? 56 : nameLength;
                bool found = false;
                for (int attempt = 1; attempt <= 99; attempt++)
                {
                    for (int i = 0; i < maxBase; i++) alternate[i] = name[i];
                    int n = maxBase;
                    alternate[n++] = (byte)'~';
                    if (attempt >= 10) alternate[n++] = (byte)('0' + attempt / 10);
                    alternate[n++] = (byte)('0' + attempt % 10);
                    int proposed = Join(finalPath, destDir, job->DestinationLength, alternate, n);
                    if (proposed < 0) break;
                    if (!StorageStack.GetFileInfo(finalPath, proposed, out _, out _, out _))
                    { name = alternate; nameLength = n; finalLength = proposed; found = true; break; }
                }
                if (!found) { Finish(job, FileJobState.Failed, StorageOperationResult.DestinationExists); return; }
            }
            else { Finish(job, FileJobState.Failed, StorageOperationResult.DestinationExists); return; }
        }
        // Reject source == destination, even when the original exists.
        if (EqualPath(source, job->SourceLength, finalPath, finalLength))
        { Finish(job, FileJobState.Failed, StorageOperationResult.RecursiveOperation); return; }

        if (job->Kind == FileJobKind.Move)
        {
            // Move is atomic only at the FAT entry-rename boundary, not across
            // volumes. Once started we cannot honestly promise cancellation.
            if (!BeginCommit(job))
            {
                bool canceled = job->CancelRequested != 0;
                Finish(job, canceled ? FileJobState.Canceled : FileJobState.Failed,
                    canceled ? StorageOperationResult.Success : StorageOperationResult.JournalUnavailable);
                return;
            }
            StorageOperationResult moved = StorageStack.MoveAndRenamePath(source, job->SourceLength,
                destDir, job->DestinationLength, name, nameLength, false);
            if (moved == StorageOperationResult.Success)
            {
                for (int i = 0; i < finalLength; i++) job->Published[i] = finalPath[i];
                job->PublishedLength = finalLength;
            }
            Finish(job, moved == StorageOperationResult.Success ? FileJobState.Completed : FileJobState.Failed, moved);
            return;
        }
        if ((attributes & 0x10) != 0)
        {
            // Directory copies must be staged, hashed per file, and atomically
            // published only after all child operations have succeeded. A
            // half-copied tree is never exposed under its intended final name.
            // This is still not durable resume after reboot; the intent log
            // identifies orphan staging trees for deliberate recovery.
            if (IsParentOrSame(source, job->SourceLength, destDir, job->DestinationLength))
            { Finish(job, FileJobState.Failed, StorageOperationResult.RecursiveOperation); return; }
            byte* stageName = stackalloc byte[16];
            BuildStageName(job->Id, stageName);
            byte* stagePath = stackalloc byte[MaximumPath];
            int stageLength = Join(stagePath, destDir, job->DestinationLength, stageName, 15);
            if (stageLength < 0)
            { Finish(job, FileJobState.Failed, StorageOperationResult.NameTooLong); return; }
            if (StorageStack.GetFileInfo(stagePath, stageLength, out _, out _, out _))
            { Finish(job, FileJobState.Failed, StorageOperationResult.DestinationExists); return; }
            StorageOperationResult result = StorageStack.CreateDirectory(stagePath, stageLength);
            if (result == StorageOperationResult.Success)
                result = CopyStagedDirectory(job, source, job->SourceLength, stagePath, stageLength, 0);
            if (result == StorageOperationResult.Success && !IsCanceled(job) &&
                !StorageStack.GetFileInfo(finalPath, finalLength, out _, out _, out _))
            {
                if (BeginCommit(job))
                    result = StorageStack.MoveAndRenamePath(stagePath, stageLength,
                        destDir, job->DestinationLength, name, nameLength, false);
                else
                    result = StorageOperationResult.JournalUnavailable;
                if (result == StorageOperationResult.Success)
                {
                    for (int i = 0; i < finalLength; i++) job->Published[i] = finalPath[i];
                    job->PublishedLength = finalLength;
                }
            }
            else if (result == StorageOperationResult.Success && job->CancelRequested == 0)
                result = StorageOperationResult.DestinationExists;
            // Once Committing was durably journaled, ignore a late cancel
            // request. Report Completed if the publish actually succeeded.
            // A failed publish is uncertain: preserve its staging tree for
            // investigation instead of deleting user data after a partial rename.
            bool directoryPublished = result == StorageOperationResult.Success &&
                job->PublishedLength != 0;
            if (!directoryPublished && job->State != FileJobState.Committing)
                StorageStack.DeletePath(stagePath, stageLength, true);
            Finish(job, directoryPublished ? FileJobState.Completed :
                job->CancelRequested != 0 && job->State != FileJobState.Committing ?
                    FileJobState.Canceled : FileJobState.Failed, result);
            return;
        }

        job->BytesTotal = size;
        byte* stagingName = stackalloc byte[16];
        stagingName[0] = (byte)'D'; stagingName[1] = (byte)'O'; stagingName[2] = (byte)'P';
        uint id = job->Id;
        for (int i = 0; i < 8; i++)
        { stagingName[10 - i] = (byte)('0' + id % 10); id /= 10; }
        stagingName[11] = (byte)'.'; stagingName[12] = (byte)'T';
        stagingName[13] = (byte)'M'; stagingName[14] = (byte)'P';
        byte* staging = stackalloc byte[MaximumPath];
        int stagingLength = Join(staging, destDir, job->DestinationLength, stagingName, 15);
        if (stagingLength < 0 || StorageStack.GetFileInfo(staging, stagingLength, out _, out _, out _))
        { Finish(job, FileJobState.Failed, StorageOperationResult.DestinationExists); return; }
        StorageOperationResult created = StorageStack.CreateFile(staging, stagingLength, null, 0, false);
        if (created != StorageOperationResult.Success)
        { Finish(job, FileJobState.Failed, created); return; }
        StorageOperationResult outcome = StorageStack.ResizeFile(staging, stagingLength, size);
        if (outcome == StorageOperationResult.Success)
        {
            byte* data = (byte*)Kernel.AllocateKernelMemory(Chunk, 16);
            if (data == null) outcome = StorageOperationResult.IoFailure;
            else
            {
                Sha256Context fromHash = default;
                DefenderCrypto.Sha256Initialize(&fromHash);
                for (uint offset = 0; offset < size; )
                {
                    if (IsCanceled(job)) break;
                    int take = size - offset > Chunk ? Chunk : (int)(size - offset);
                    if (!StorageStack.ReadFileRange(source, job->SourceLength, offset, data, take, out int got) || got != take)
                    { outcome = StorageOperationResult.IoFailure; break; }
                    if (!StorageStack.WriteFileRange(staging, stagingLength, offset, data, take, out int written) || written != take)
                    { outcome = StorageOperationResult.IoFailure; break; }
                    DefenderCrypto.Sha256Update(&fromHash, data, take);
                    offset += (uint)take;
                    job->BytesDone = offset;
                    Kernel.SleepKernelThread(1);
                }
                if (job->CancelRequested == 0 && outcome == StorageOperationResult.Success && job->BytesDone == size)
                {
                    byte* sourceDigest = stackalloc byte[32];
                    byte* targetDigest = stackalloc byte[32];
                    DefenderCrypto.Sha256Finalize(&fromHash, sourceDigest);
                    if (!DigestPath(staging, stagingLength, size, data, targetDigest) ||
                        !EqualDigest(sourceDigest, targetDigest) ||
                        !DigestPath(source, job->SourceLength, size, data, targetDigest) ||
                        !EqualDigest(sourceDigest, targetDigest))
                        outcome = StorageOperationResult.IoFailure;
                    else for (int i = 0; i < 32; i++) job->Digest[i] = sourceDigest[i];
                }
                Kernel.FreeKernelMemory(data);
            }
        }
        if (outcome == StorageOperationResult.Success && job->CancelRequested == 0 && job->BytesDone == size &&
            !StorageStack.GetFileInfo(finalPath, finalLength, out _, out _, out _))
        {
            if (BeginCommit(job))
                outcome = StorageStack.MoveAndRenamePath(staging, stagingLength,
                    destDir, job->DestinationLength, name, nameLength, false);
            else
                outcome = job->CancelRequested != 0 ? StorageOperationResult.IoFailure :
                    StorageOperationResult.JournalUnavailable; // no publish without durable intent
            if (outcome == StorageOperationResult.Success)
            {
                for (int i = 0; i < finalLength; i++) job->Published[i] = finalPath[i];
                job->PublishedLength = finalLength;
            }
        }
        else if (outcome == StorageOperationResult.Success && job->CancelRequested == 0)
            outcome = StorageOperationResult.DestinationExists;
        bool filePublished = outcome == StorageOperationResult.Success &&
            job->PublishedLength != 0;
        if (!filePublished && job->State != FileJobState.Committing)
            StorageStack.DeletePath(staging, stagingLength, false); // explicit cancel only; retain ambiguous commits
        Finish(job, filePublished ? FileJobState.Completed :
            job->CancelRequested != 0 && job->State != FileJobState.Committing ?
                FileJobState.Canceled : FileJobState.Failed, outcome);
    }

    private static bool IsParentOrSame(byte* parent, int parentLength, byte* child, int childLength)
    {
        if (childLength < parentLength) return false;
        for (int i = 0; i < parentLength; i++)
        {
            byte a = parent[i], b = child[i];
            if (a >= 'a' && a <= 'z') a = (byte)(a - 32);
            if (b >= 'a' && b <= 'z') b = (byte)(b - 32);
            if (a != b) return false;
        }
        return childLength == parentLength || child[parentLength] == '/' ||
            child[parentLength] == '\\';
    }

    private static void BuildStageName(uint id, byte* stage)
    {
        stage[0] = (byte)'D'; stage[1] = (byte)'O'; stage[2] = (byte)'P';
        for (int i = 0; i < 8; i++) { stage[10 - i] = (byte)('0' + id % 10); id /= 10; }
        stage[11] = (byte)'.';stage[12] = (byte)'T';
        stage[13] = (byte)'M';stage[14] = (byte)'P';stage[15] = 0;
    }

    // Never traverse a directory deeper than a bounded kernel call stack.
    // Every listed child is required to succeed, including verification.
    private static StorageOperationResult CopyStagedDirectory(FileJob* job,
        byte* source, int sourceLength, byte* target, int targetLength, int depth)
    {
        if (depth >= 12) return StorageOperationResult.RecursiveOperation;
        StorageDirectoryEntry* entries = stackalloc StorageDirectoryEntry[8];
        // Reuse child-path buffers across all entries/pages. Every recursive
        // invocation owns its own pair, bounded by the maximum tree depth.
        byte* sourceChild = stackalloc byte[MaximumPath];
        byte* targetChild = stackalloc byte[MaximumPath];
        int cursor = 0;
        while (true)
        {
            if (IsCanceled(job)) return StorageOperationResult.IoFailure;
            if (!StorageStack.ListDirectoryPage(source, sourceLength, entries, 8, cursor,
                out int count, out _, out bool hasMore)) return StorageOperationResult.IoFailure;
            if (count == 0 && hasMore) return StorageOperationResult.IoFailure;
            for (int i = 0; i < count; i++)
            {
                if (IsCanceled(job)) return StorageOperationResult.IoFailure;
                byte* name = entries[i].Name;
                int nameLength = PlatformText.Length(name, 64);
                if (nameLength == 0 || nameLength >= 64 ||
                    (nameLength == 1 && name[0] == '.') ||
                    (nameLength == 2 && name[0] == '.' && name[1] == '.'))
                    return StorageOperationResult.InvalidPath;
                int sourceChildLength = Join(sourceChild, source, sourceLength, name, nameLength);
                int targetChildLength = Join(targetChild, target, targetLength, name, nameLength);
                if (sourceChildLength < 0 || targetChildLength < 0)
                    return StorageOperationResult.NameTooLong;
                StorageOperationResult result;
                if ((entries[i].Attributes & 0x10) != 0)
                {
                    result = StorageStack.CreateDirectory(targetChild, targetChildLength);
                    if (result == StorageOperationResult.Success)
                        result = CopyStagedDirectory(job, sourceChild, sourceChildLength,
                            targetChild, targetChildLength, depth + 1);
                }
                else
                    result = CopyStagedFile(job, sourceChild, sourceChildLength,
                        targetChild, targetChildLength, entries[i].Size);
                if (result != StorageOperationResult.Success) return result;
            }
            cursor += count;
            if (!hasMore) return StorageOperationResult.Success;
        }
    }

    private static StorageOperationResult CopyStagedFile(FileJob* job,
        byte* source, int sourceLength, byte* target, int targetLength, uint listedSize)
    {
        if (!StorageStack.GetFileInfo(source, sourceLength, out uint size, out _, out byte flags) ||
            (flags & 0x10) != 0 || size != listedSize) return StorageOperationResult.IoFailure;
        StorageOperationResult result = StorageStack.CreateFile(target, targetLength, null, 0, false);
        if (result != StorageOperationResult.Success) return result;
        result = StorageStack.ResizeFile(target, targetLength, size);
        if (result != StorageOperationResult.Success) return result;
        byte* chunk = (byte*)Kernel.AllocateKernelMemory(Chunk, 16);
        if (chunk == null) return StorageOperationResult.IoFailure;
        Sha256Context hash = default;
        DefenderCrypto.Sha256Initialize(&hash);
        for (uint offset = 0; offset < size; )
        {
            if (IsCanceled(job)) { result = StorageOperationResult.IoFailure; break; }
            int take = size - offset > Chunk ? Chunk : (int)(size - offset);
            if (!StorageStack.ReadFileRange(source, sourceLength, offset, chunk, take, out int got) || got != take ||
                !StorageStack.WriteFileRange(target, targetLength, offset, chunk, take, out int written) || written != take)
            { result = StorageOperationResult.IoFailure; break; }
            DefenderCrypto.Sha256Update(&hash, chunk, take);
            offset += (uint)take;
            job->BytesDone = uint.MaxValue - job->BytesDone < (uint)take ? uint.MaxValue :
                job->BytesDone + (uint)take;
            Kernel.SleepKernelThread(1);
        }
        if (result == StorageOperationResult.Success)
        {
            byte* expected = stackalloc byte[32];byte* actual = stackalloc byte[32];
            DefenderCrypto.Sha256Finalize(&hash, expected);
            if (!DigestPath(target, targetLength, size, chunk, actual) ||
                !EqualDigest(expected, actual) ||
                !DigestPath(source, sourceLength, size, chunk, actual) ||
                !EqualDigest(expected, actual)) result = StorageOperationResult.IoFailure;
        }
        Kernel.FreeKernelMemory(chunk);
        return result;
    }

    private static bool DigestPath(byte* path, int pathLength, uint expectedSize, byte* buffer, byte* output)
    {
        if (!StorageStack.GetFileInfo(path, pathLength, out uint size, out _, out byte flags) ||
            size != expectedSize || (flags & 0x10) != 0) return false;
        Sha256Context hash = default;
        DefenderCrypto.Sha256Initialize(&hash);
        for (uint offset = 0; offset < size; )
        {
            int take = size - offset > Chunk ? Chunk : (int)(size - offset);
            if (!StorageStack.ReadFileRange(path, pathLength, offset, buffer, take, out int got) ||
                got != take) return false;
            DefenderCrypto.Sha256Update(&hash, buffer, take);
            offset += (uint)take;
        }
        DefenderCrypto.Sha256Finalize(&hash, output);
        return true;
    }

    private static bool EqualDigest(byte* a, byte* b)
    {
        int difference = 0;
        for (int i = 0; i < 32; i++) difference |= a[i] ^ b[i];
        return difference == 0;
    }

    private static bool EqualPath(byte* a, int al, byte* b, int bl)
    {
        if (al != bl) return false;
        for (int i = 0; i < al; i++)
        {
            byte x = a[i], y = b[i];
            if (x >= (byte)'a' && x <= (byte)'z') x -= 32;
            if (y >= (byte)'a' && y <= (byte)'z') y -= 32;
            if (x != y) return false;
        }
        return true;
    }
}
