using System.Runtime.InteropServices;

internal enum MountLifecycleState : byte
{
    Empty = 0,
    Discovered = 1,
    Mounted = 2,
    Unmounting = 3,
    Unmounted = 4,
    DeviceLost = 5,
    Failed = 6
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct MountSnapshot
{
    internal ulong VolumeId;
    internal ulong DeviceId;
    internal ulong Generation;
    internal ulong FirstLba;
    internal ulong SectorCount;
    internal int PartitionIndex;
    internal DefenderPartitionKind Kind;
    internal MountLifecycleState State;
    internal byte ReadOnly;
    internal byte SystemVolume;
    internal uint OpenHandles;
    internal fixed byte Alias[32];
}

internal static unsafe class MountManager
{
    private const int MaximumMounts = 128;

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct MountRecord
    {
        internal MountSnapshot Snapshot;
        internal byte Seen;
        internal fixed byte Reserved[7];
    }

    private static MountRecord* s_records;
    private static int s_count;
    private static ulong s_generation;
    private static SpinLock s_guard;

    internal static int Count => s_count;
    internal static ulong Generation => s_generation;

    internal static bool Initialize()
    {
        if (s_records != null) return true;
        s_records = (MountRecord*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(MountRecord) * MaximumMounts), 16);
        if (s_records == null) return false;
        Zero(s_records, (nuint)(sizeof(MountRecord) * MaximumMounts));
        return true;
    }

    internal static bool BeginInventory()
    {
        if (!Initialize()) return false;
        ulong flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        for (int index = 0; index < s_count; index++) s_records[index].Seen = 0;
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);
        return true;
    }

    internal static bool RegisterPartition(ulong deviceId, int partitionIndex,
        ulong firstLba, ulong sectorCount, DefenderPartitionKind kind,
        bool readOnly, bool systemVolume, byte* alias, int aliasLength)
    {
        if (!Initialize() || deviceId == 0 || sectorCount == 0) return false;
        ulong volumeId = ComputeVolumeId(deviceId, firstLba, sectorCount, partitionIndex);
        ulong flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        int index = FindByVolumeId(volumeId);
        if (index < 0)
        {
            if (s_count >= MaximumMounts)
            {
                s_guard.Exit();
                Kernel.ExitSchedulerCritical(flags);
                return false;
            }
            index = s_count++;
            s_records[index] = default;
            s_records[index].Snapshot.VolumeId = volumeId;
            s_records[index].Snapshot.State = MountLifecycleState.Discovered;
        }

        MountRecord* record = &s_records[index];
        record->Snapshot.DeviceId = deviceId;
        record->Snapshot.FirstLba = firstLba;
        record->Snapshot.SectorCount = sectorCount;
        record->Snapshot.PartitionIndex = partitionIndex;
        record->Snapshot.Kind = kind;
        record->Snapshot.ReadOnly = readOnly ? (byte)1 : (byte)0;
        record->Snapshot.SystemVolume = systemVolume ? (byte)1 : (byte)0;
        record->Snapshot.Generation = ++s_generation;
        record->Seen = 1;
        CopyAlias(record->Snapshot.Alias, 32, alias, aliasLength);
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);
        return true;
    }

    internal static void AbortInventory()
    {
        if (s_records == null) return;
        ulong flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        for (int index = 0; index < s_count; index++) s_records[index].Seen = 1;
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);
    }

    internal static void EndInventory(ulong deviceId)
    {
        if (s_records == null) return;
        ulong flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        for (int index = 0; index < s_count; index++)
        {
            MountRecord* record = &s_records[index];
            if (record->Snapshot.DeviceId != deviceId || record->Seen != 0) continue;
            if (record->Snapshot.OpenHandles == 0)
                record->Snapshot.State = MountLifecycleState.Unmounted;
            else
                record->Snapshot.State = MountLifecycleState.DeviceLost;
            record->Snapshot.Generation = ++s_generation;
        }
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);
    }

    internal static bool MarkMounted(ulong deviceId, ulong firstLba, bool readOnly)
    {
        if (s_records == null) return false;
        ulong flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        int index = FindByLocation(deviceId, firstLba);
        if (index < 0)
        {
            s_guard.Exit();
            Kernel.ExitSchedulerCritical(flags);
            return false;
        }
        s_records[index].Snapshot.State = MountLifecycleState.Mounted;
        s_records[index].Snapshot.ReadOnly = readOnly ? (byte)1 : (byte)0;
        s_records[index].Snapshot.Generation = ++s_generation;
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);
        return true;
    }

    internal static bool Acquire(ulong volumeId, out ulong generation)
    {
        generation = 0;
        if (s_records == null) return false;
        ulong flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        int index = FindByVolumeId(volumeId);
        if (index < 0 || s_records[index].Snapshot.State != MountLifecycleState.Mounted)
        {
            s_guard.Exit();
            Kernel.ExitSchedulerCritical(flags);
            return false;
        }
        s_records[index].Snapshot.OpenHandles++;
        generation = s_records[index].Snapshot.Generation;
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);
        return true;
    }

    internal static bool Release(ulong volumeId, ulong generation)
    {
        if (s_records == null) return false;
        ulong flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        int index = FindByVolumeId(volumeId);
        if (index < 0 || s_records[index].Snapshot.Generation != generation ||
            s_records[index].Snapshot.OpenHandles == 0)
        {
            s_guard.Exit();
            Kernel.ExitSchedulerCritical(flags);
            return false;
        }
        s_records[index].Snapshot.OpenHandles--;
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);
        return true;
    }

    internal static bool HasMountedVolumes(ulong deviceId)
    {
        if (s_records == null) return false;
        ulong flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        bool mounted = false;
        for (int index = 0; index < s_count; index++)
        {
            MountSnapshot* snapshot = &s_records[index].Snapshot;
            if (snapshot->DeviceId == deviceId &&
                (snapshot->State == MountLifecycleState.Mounted || snapshot->OpenHandles != 0))
            {
                mounted = true;
                break;
            }
        }
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);
        return mounted;
    }

    internal static bool GetSnapshot(int index, MountSnapshot* destination)
    {
        if (destination == null || s_records == null || index < 0 || index >= s_count) return false;
        ulong flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        *destination = s_records[index].Snapshot;
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);
        return true;
    }

    private static int FindByVolumeId(ulong volumeId)
    {
        for (int index = 0; index < s_count; index++)
            if (s_records[index].Snapshot.VolumeId == volumeId) return index;
        return -1;
    }

    private static int FindByLocation(ulong deviceId, ulong firstLba)
    {
        for (int index = 0; index < s_count; index++)
            if (s_records[index].Snapshot.DeviceId == deviceId &&
                s_records[index].Snapshot.FirstLba == firstLba) return index;
        return -1;
    }

    private static ulong ComputeVolumeId(ulong deviceId, ulong firstLba,
        ulong sectorCount, int partitionIndex)
    {
        ulong value = 1469598103934665603UL;
        value = (value ^ deviceId) * 1099511628211UL;
        value = (value ^ firstLba) * 1099511628211UL;
        value = (value ^ sectorCount) * 1099511628211UL;
        value = (value ^ (uint)partitionIndex) * 1099511628211UL;
        return value == 0 ? 1UL : value;
    }

    private static void CopyAlias(byte* destination, int capacity, byte* source, int length)
    {
        int count = source == null || length < 0 ? 0 : length;
        if (count >= capacity) count = capacity - 1;
        for (int index = 0; index < count; index++) destination[index] = source[index];
        for (int index = count; index < capacity; index++) destination[index] = 0;
    }

    private static void Zero(void* destination, nuint bytes)
    {
        byte* pointer = (byte*)destination;
        for (nuint index = 0; index < bytes; index++) pointer[index] = 0;
    }
}
