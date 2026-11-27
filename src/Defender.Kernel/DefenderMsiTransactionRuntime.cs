using System.Runtime.InteropServices;

internal enum DefenderMsiTransactionPhase : byte
{
    None = 0,
    Planned = 1,
    PackageCached = 2,
    PayloadDeployed = 3,
    ProductRegistered = 4,
    Committed = 5,
    RollbackRequired = 6
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal unsafe struct DefenderMsiTransactionJournal
{
    internal uint Magic;
    internal ushort Version;
    internal DefenderMsiTransactionPhase Phase;
    internal byte Reserved;
    internal uint Sequence;
    internal uint RecordCrc32;
    internal fixed byte ProductCode[80];
    internal fixed byte ProductName[96];
    internal fixed byte CachedPath[192];
}

internal static unsafe class DefenderMsiTransactionRuntime
{
    private const uint JournalMagic = 0x4A49534DU; // "MSIJ"
    private const ushort JournalVersion = 2;
    private const int JournalPathCapacity = 32;
    private static DefenderMsiTransactionJournal s_journal;
    private static bool s_recoveryChecked;
    private static uint s_sequence;

    internal static bool Begin(byte* productCode, int productCodeLength,
        byte* productName, int productNameLength, byte* cachedPath, int cachedPathLength)
    {
        RecoverIfRequired();
        s_journal = default;
        s_journal.Magic = JournalMagic;
        s_journal.Version = JournalVersion;
        s_journal.Phase = DefenderMsiTransactionPhase.Planned;
        s_journal.Sequence = ++s_sequence;
        fixed (byte* code = s_journal.ProductCode)
        fixed (byte* name = s_journal.ProductName)
        fixed (byte* path = s_journal.CachedPath)
        {
            CopyBounded(code, 80, productCode, productCodeLength);
            CopyBounded(name, 96, productName, productNameLength);
            CopyBounded(path, 192, cachedPath, cachedPathLength);
        }
        return Persist();
    }

    internal static bool Advance(DefenderMsiTransactionPhase phase)
    {
        if (s_journal.Magic != JournalMagic || phase <= s_journal.Phase ||
            phase > DefenderMsiTransactionPhase.Committed) return false;
        s_journal.Phase = phase;
        return Persist();
    }

    internal static bool Commit()
    {
        if (s_journal.Magic != JournalMagic) return false;
        s_journal.Phase = DefenderMsiTransactionPhase.Committed;
        if (!Persist()) return false;
        ClearJournalFile();
        s_journal = default;
        return true;
    }

    internal static void Abort()
    {
        if (s_journal.Magic == JournalMagic)
        {
            s_journal.Phase = DefenderMsiTransactionPhase.RollbackRequired;
            Persist();
            fixed (byte* productCode = s_journal.ProductCode)
            fixed (byte* cachedPath = s_journal.CachedPath)
            {
                int productCodeLength = StringLength(productCode, 80);
                if (productCodeLength > 0)
                {
                    DefenderMsiDeploymentRuntime.Rollback(productCode, productCodeLength);
                    DefenderWindowsInstallerRuntime.RollbackProductRegistration(productCode, productCodeLength);
                }
                int length = StringLength(cachedPath, 192);
                if (length > 0) StorageStack.DeletePath(cachedPath, length, false);
            }
        }
        ClearJournalFile();
        s_journal = default;
    }

    internal static void RecoverIfRequired()
    {
        if (s_recoveryChecked) return;
        s_recoveryChecked = true;
        byte* journalPath = stackalloc byte[JournalPathCapacity];
        int journalPathLength = CopyLiteral(journalPath, JournalPathCapacity, "CONFIG/MSI.JRN");
        uint size, cluster; byte attributes;
        if (!StorageStack.GetFileInfo(journalPath, journalPathLength, out size, out cluster, out attributes) ||
            (attributes & 0x10) != 0 || size != sizeof(DefenderMsiTransactionJournal)) return;
        DefenderMsiTransactionJournal record = default;
        int read;
        if (!StorageStack.ReadFile(journalPath, journalPathLength, (byte*)&record,
            sizeof(DefenderMsiTransactionJournal), out read) || read != sizeof(DefenderMsiTransactionJournal))
        {
            ClearJournalFile();
            return;
        }
        uint savedCrc = record.RecordCrc32;
        record.RecordCrc32 = 0;
        if (record.Magic != JournalMagic || record.Version != JournalVersion ||
            Crc32((byte*)&record, sizeof(DefenderMsiTransactionJournal)) != savedCrc)
        {
            ClearJournalFile();
            return;
        }
        s_sequence = record.Sequence > s_sequence ? record.Sequence : s_sequence;
        if (record.Phase != DefenderMsiTransactionPhase.Committed)
        {
            byte* productCode = record.ProductCode;
            byte* cachedPath = record.CachedPath;
            {
                int productCodeLength = StringLength(productCode, 80);
                if (productCodeLength > 0)
                {
                    DefenderMsiDeploymentRuntime.Rollback(productCode, productCodeLength);
                    DefenderWindowsInstallerRuntime.RollbackProductRegistration(productCode, productCodeLength);
                }
                int length = StringLength(cachedPath, 192);
                if (length > 0) StorageStack.DeletePath(cachedPath, length, false);
            }
        }
        ClearJournalFile();
    }

    private static bool Persist()
    {
        byte* journalPath = stackalloc byte[JournalPathCapacity];
        int journalPathLength = CopyLiteral(journalPath, JournalPathCapacity, "CONFIG/MSI.JRN");
        s_journal.RecordCrc32 = 0;
        fixed (DefenderMsiTransactionJournal* journal = &s_journal)
            s_journal.RecordCrc32 = Crc32((byte*)journal, sizeof(DefenderMsiTransactionJournal));
        fixed (DefenderMsiTransactionJournal* journal = &s_journal)
        {
            StorageOperationResult result = StorageStack.CreateFile(journalPath, journalPathLength,
                (byte*)journal, sizeof(DefenderMsiTransactionJournal), true);
            return result == StorageOperationResult.Success;
        }
    }

    private static void ClearJournalFile()
    {
        byte* journalPath = stackalloc byte[JournalPathCapacity];
        int journalPathLength = CopyLiteral(journalPath, JournalPathCapacity, "CONFIG/MSI.JRN");
        StorageStack.DeletePath(journalPath, journalPathLength, false);
    }

    private static void CopyBounded(byte* destination, int capacity, byte* source, int length)
    {
        if (destination == null || capacity <= 0) return;
        int copy = source == null || length <= 0 ? 0 : length;
        if (copy >= capacity) copy = capacity - 1;
        for (int index = 0; index < copy; index++) destination[index] = source[index];
        destination[copy] = 0;
    }

    private static int StringLength(byte* value, int capacity)
    {
        if (value == null) return 0;
        int length = 0;
        while (length < capacity && value[length] != 0) length++;
        return length;
    }

    private static int CopyLiteral(byte* destination, int capacity, string value)
    {
        if (destination == null || capacity <= 0 || value == null) return 0;
        int position = 0;
        fixed (char* characters = value)
        {
            int length = value.Length;
            while (position < length && position < capacity - 1)
            {
                destination[position] = (byte)characters[position];
                position++;
            }
        }
        destination[position] = 0;
        return position;
    }

    private static uint Crc32(byte* data, int length)
    {
        uint crc = 0xFFFFFFFFU;
        for (int index = 0; index < length; index++)
        {
            crc ^= data[index];
            for (int bit = 0; bit < 8; bit++)
                crc = (crc >> 1) ^ (0xEDB88320U & (uint)-(int)(crc & 1));
        }
        return ~crc;
    }
}
