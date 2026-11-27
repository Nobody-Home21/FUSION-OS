using System.Runtime.InteropServices;

internal enum DefenderInstallPhase : byte
{
    None,
    Planned,
    JournalCreated,
    PartitionTablePrepared,
    FileSystemPrepared,
    PayloadCopied,
    BootloaderInstalled,
    Verified,
    Committed,
    RollbackRequired
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderInstallJournal
{
    internal uint Magic;
    internal ushort Version;
    internal DefenderInstallPhase Phase;
    internal byte TargetFileSystem;
    internal ulong TargetDiskIdentity;
    internal ulong TransactionId;
    internal ulong PayloadBytes;
    internal uint PayloadCrc32;
    internal uint Flags;
    internal fixed byte TargetName[64];
}

internal static unsafe class InstallTransactionRuntime
{
    private const uint JournalMagic = 0x49544A44U; // DJTI
    private const uint RecoveryOriginPresent = 0x80000000U;
    private const uint RecoveryOriginMask = 0x000000FFU;
    private const string JournalPath = "CONFIG/INSTALL.JRN";
    private static bool s_initialized;
    private static DefenderInstallJournal s_journal;

    internal static bool Initialize()
    {
        s_journal = default;
        s_initialized = true;
        return Recover();
    }

    internal static bool Begin(ulong targetIdentity, byte targetFileSystem, byte* targetName, int targetNameLength,
        ulong payloadBytes, uint payloadCrc32)
    {
        if (!s_initialized || !StorageStack.IsWritable || s_journal.Magic == JournalMagic || targetIdentity == 0 ||
            targetName == null || targetNameLength <= 0 || targetNameLength > 63 || payloadBytes == 0) return false;
        s_journal = default;
        s_journal.Magic = JournalMagic;
        s_journal.Version = 1;
        s_journal.Phase = DefenderInstallPhase.Planned;
        s_journal.TargetFileSystem = targetFileSystem;
        s_journal.TargetDiskIdentity = targetIdentity;
        s_journal.TransactionId = Kernel.ClockTicks ^ targetIdentity ^ payloadBytes;
        s_journal.PayloadBytes = payloadBytes;
        s_journal.PayloadCrc32 = payloadCrc32;
        for (int i = 0; i < targetNameLength; i++) s_journal.TargetName[i] = targetName[i];
        return Persist(DefenderInstallPhase.JournalCreated);
    }

    internal static bool Advance(DefenderInstallPhase next)
    {
        if (!s_initialized || s_journal.Magic != JournalMagic) return false;
        if (next <= s_journal.Phase || next > DefenderInstallPhase.Committed) return false;
        if ((byte)next != (byte)s_journal.Phase + 1 && next != DefenderInstallPhase.RollbackRequired) return false;
        return Persist(next);
    }

    internal static bool Commit()
    {
        if (s_journal.Phase != DefenderInstallPhase.Verified) return false;
        // Keep the durable Committed record until the target-specific rollback
        // record has also been marked committed or removed. This avoids an
        // ambiguous no-journal window during boot recovery.
        return Persist(DefenderInstallPhase.Committed);
    }

    internal static bool FinalizeCommittedCleanup()
    {
        if (!s_initialized) return false;
        if (s_journal.Magic != JournalMagic) return true;
        if (s_journal.Phase != DefenderInstallPhase.Committed) return false;
        byte* path = stackalloc byte[32];
        int length = Copy(path, 32, JournalPath);
        if (!DeleteIfPresent(path, length)) return false;
        s_journal = default;
        return true;
    }

    internal static bool AbortAndClear()
    {
        if (!s_initialized) return false;
        if (s_journal.Magic != JournalMagic) return true;
        if (s_journal.Phase == DefenderInstallPhase.Committed) return false;
        if (s_journal.Phase != DefenderInstallPhase.RollbackRequired && !PersistRollbackRequired()) return false;
        byte* path = stackalloc byte[32];
        int length = Copy(path, 32, JournalPath);
        if (!DeleteIfPresent(path, length)) return false;
        s_journal = default;
        return true;
    }

    internal static bool MarkRollbackRequired() =>
        s_journal.Magic == JournalMagic &&
        (s_journal.Phase == DefenderInstallPhase.RollbackRequired || PersistRollbackRequired());

    internal static bool CanClearWithoutDiskRollback()
    {
        if (s_journal.Magic != JournalMagic) return true;
        DefenderInstallPhase origin = s_journal.Phase;
        if (origin == DefenderInstallPhase.RollbackRequired)
        {
            if ((s_journal.Flags & RecoveryOriginPresent) == 0) return false;
            origin = (DefenderInstallPhase)(s_journal.Flags & RecoveryOriginMask);
        }
        return origin <= DefenderInstallPhase.JournalCreated;
    }

    internal static bool Initialized => s_initialized;

    internal static bool TryGet(out DefenderInstallJournal journal)
    {
        journal = s_journal;
        return s_journal.Magic == JournalMagic;
    }

    private static bool Recover()
    {
        if (!StorageStack.IsMounted) return true;
        byte* path = stackalloc byte[32];
        int pathLength = Copy(path, 32, JournalPath);
        int read;
        DefenderInstallJournal journal = default;
        if (!StorageStack.ReadFile(path, pathLength, (byte*)&journal, sizeof(DefenderInstallJournal), out read))
            return true;
        if (read != sizeof(DefenderInstallJournal) || journal.Magic != JournalMagic || journal.Version != 1)
        {
            s_journal = default;
            return false;
        }
        s_journal = journal;
        if (s_journal.Phase == DefenderInstallPhase.Committed)
            return true; // target-specific recovery reconciles rollback artifacts first
        return PersistRollbackRequired();
    }

    private static bool PersistRollbackRequired()
    {
        if (s_journal.Phase != DefenderInstallPhase.RollbackRequired)
        {
            s_journal.Flags = (s_journal.Flags & ~(RecoveryOriginPresent | RecoveryOriginMask)) |
                RecoveryOriginPresent | (uint)(byte)s_journal.Phase;
        }
        return Persist(DefenderInstallPhase.RollbackRequired);
    }

    private static bool Persist(DefenderInstallPhase phase)
    {
        DefenderInstallJournal journal = s_journal;
        journal.Phase = phase;
        byte* path = stackalloc byte[32];
        int pathLength = Copy(path, 32, JournalPath);
        if (!Fat32FileSystem.EnsureSystemFile(path, pathLength,
            (byte*)&journal, sizeof(DefenderInstallJournal))) return false;
        s_journal = journal;
        return true;
    }

    private static bool DeleteIfPresent(byte* path, int pathLength)
    {
        uint bytes, cluster; byte attributes;
        if (!StorageStack.GetFileInfo(path, pathLength, out bytes, out cluster, out attributes)) return true;
        return Fat32FileSystem.DeleteSystemPath(path, pathLength, (attributes & 0x10) != 0);
    }

    private static int Copy(byte* destination, int capacity, string text)
    {
        int position = 0;
        fixed (char* chars = text)
        {
            int length = *(int*)((byte*)chars - sizeof(int));
            while (position < length && position < capacity - 1)
            {
                destination[position] = (byte)chars[position];
                position++;
            }
        }
        destination[position] = 0;
        return position;
    }
}
