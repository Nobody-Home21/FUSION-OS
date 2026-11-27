using System.Runtime.InteropServices;

[System.Flags]
internal enum BlockDeviceCapabilities : uint
{
    None = 0,
    Read = 1U << 0,
    Write = 1U << 1,
    Flush = 1U << 2,
    Discard = 1U << 3,
    Removable = 1U << 4
}

internal enum BlockDeviceState : byte
{
    Empty = 0,
    Active = 1,
    Quiescing = 2,
    Stopped = 3,
    Failed = 4,
    Removed = 5
}

internal enum BlockDeviceTransport : byte
{
    Unknown = 0,
    VirtioLegacy = 1,
    VirtioModern = 2,
    Ahci = 3,
    Nvme = 4
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct BlockDeviceSnapshot
{
    internal ulong DeviceId;
    internal ulong Generation;
    internal ulong CapacitySectors;
    internal uint SectorSize;
    internal BlockDeviceCapabilities Capabilities;
    internal BlockDeviceState State;
    internal BlockDeviceTransport Transport;
    internal byte Primary;
    internal byte BootPriority;
    internal uint InFlightRequests;
    internal ulong ReadOperations;
    internal ulong WriteOperations;
    internal ulong FlushOperations;
    internal ulong FailedOperations;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct BlockDeviceRegistration
{
    internal ulong DeviceId;
    internal ulong CapacitySectors;
    internal uint SectorSize;
    internal BlockDeviceCapabilities Capabilities;
    internal BlockDeviceTransport Transport;
    internal byte BootPriority;
    internal ushort Reserved;
    internal delegate* unmanaged<ulong, void*, bool> ReadSector;
    internal delegate* unmanaged<ulong, uint, void*, bool> ReadSectors;
    internal delegate* unmanaged<ulong, void*, bool> WriteSector;
    internal delegate* unmanaged<bool> Flush;
}

internal static unsafe class BlockDeviceManager
{
    private const int MaximumDevices = 16;
    // Keep explicit ABI headroom because this table is represented by fixed storage.
    private const int RecordSize = 128;

    [StructLayout(LayoutKind.Sequential)]
    private struct BlockDeviceRecord
    {
        internal BlockDeviceRegistration Registration;
        internal ulong Generation;
        internal ulong ReadOperations;
        internal ulong WriteOperations;
        internal ulong FlushOperations;
        internal ulong FailedOperations;
        internal uint InFlightRequests;
        internal BlockDeviceState State;
        internal byte Primary;
        internal ushort Reserved;
    }

    private unsafe struct BlockDeviceStorage
    {
        internal fixed byte Bytes[MaximumDevices * RecordSize];
    }

    private static BlockDeviceStorage s_storage;
    private static SpinLock s_guard;
    private static int s_count;
    private static int s_primaryIndex = -1;
    private static ulong s_generation;

    internal static int DeviceCount => s_count;
    internal static int PrimaryIndex => s_primaryIndex;
    internal static bool PrimaryReady => s_primaryIndex >= 0 && IsActive(s_primaryIndex);
    internal static ulong PrimaryDeviceId => s_primaryIndex < 0 ? 0 : Records[s_primaryIndex].Registration.DeviceId;
    internal static ulong PrimaryCapacitySectors => s_primaryIndex < 0 ? 0 : Records[s_primaryIndex].Registration.CapacitySectors;
    internal static uint PrimarySectorSize => s_primaryIndex < 0 ? 0 : Records[s_primaryIndex].Registration.SectorSize;
    internal static BlockDeviceTransport PrimaryTransport => s_primaryIndex < 0 ? BlockDeviceTransport.Unknown : Records[s_primaryIndex].Registration.Transport;
    internal static bool PrimarySupportsFlush => s_primaryIndex >= 0 &&
        (Records[s_primaryIndex].Registration.Capabilities & BlockDeviceCapabilities.Flush) != 0;

    private static BlockDeviceRecord* Records
    {
        get
        {
            fixed (byte* pointer = s_storage.Bytes) return (BlockDeviceRecord*)pointer;
        }
    }

    internal static bool RegisterVirtioLegacy(ulong deviceId)
    {
        if (!VirtioLegacyBlock.IsReady) return false;
        BlockDeviceRegistration registration = default;
        registration.DeviceId = deviceId;
        registration.CapacitySectors = VirtioLegacyBlock.CapacitySectors;
        registration.SectorSize = VirtioLegacyBlock.SectorSize;
        registration.Capabilities = BlockDeviceCapabilities.Read | BlockDeviceCapabilities.Write;
        registration.Transport = BlockDeviceTransport.VirtioLegacy;
        registration.BootPriority = 40;
        if (VirtioLegacyBlock.SupportsFlush)
            registration.Capabilities |= BlockDeviceCapabilities.Flush;
        registration.ReadSector = &VirtioLegacyBlock.ReadSectorThunk;
        registration.WriteSector = &VirtioLegacyBlock.WriteSectorThunk;
        registration.Flush = VirtioLegacyBlock.SupportsFlush ? &VirtioLegacyBlock.FlushThunk : null;
        return Register(&registration, false);
    }

    internal static bool Register(BlockDeviceRegistration* registration, bool forcePrimary)
    {
        if (registration == null || registration->DeviceId == 0 ||
            registration->CapacitySectors == 0 || registration->SectorSize == 0 ||
            registration->ReadSector == null) return false;

        ulong flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        int existing = FindById(registration->DeviceId);
        int index = existing;
        if (index < 0)
        {
            index = FindReusableSlot();
            if (index < 0)
            {
                if (s_count >= MaximumDevices)
                {
                    s_guard.Exit();
                    Kernel.ExitSchedulerCritical(flags);
                    return false;
                }
                index = s_count++;
            }
        }

        BlockDeviceRecord* record = &Records[index];
        if (record->InFlightRequests != 0)
        {
            s_guard.Exit();
            Kernel.ExitSchedulerCritical(flags);
            return false;
        }

        bool makePrimary = forcePrimary || s_primaryIndex < 0 || s_primaryIndex == index;
        if (!makePrimary && s_primaryIndex >= 0)
        {
            BlockDeviceRegistration* current = &Records[s_primaryIndex].Registration;
            if (registration->BootPriority > current->BootPriority ||
                (registration->BootPriority == current->BootPriority && registration->DeviceId < current->DeviceId))
                makePrimary = true;
        }

        if (makePrimary && s_primaryIndex >= 0 && s_primaryIndex < s_count)
            Records[s_primaryIndex].Primary = 0;
        *record = default;
        record->Registration = *registration;
        record->Generation = ++s_generation;
        record->State = BlockDeviceState.Active;
        record->Primary = makePrimary ? (byte)1 : (byte)0;
        if (makePrimary) s_primaryIndex = index;
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);
        return true;
    }

    internal static bool SelectPrimary(int index)
    {
        ulong flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        if (index < 0 || index >= s_count || Records[index].State != BlockDeviceState.Active)
        {
            s_guard.Exit();
            Kernel.ExitSchedulerCritical(flags);
            return false;
        }
        if (s_primaryIndex >= 0 && s_primaryIndex < s_count) Records[s_primaryIndex].Primary = 0;
        Records[index].Primary = 1;
        Records[index].Generation = ++s_generation;
        s_primaryIndex = index;
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);
        return true;
    }

    internal static bool Unregister(ulong deviceId)
    {
        ulong flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        int index = FindById(deviceId);
        if (index < 0 || Records[index].InFlightRequests != 0)
        {
            s_guard.Exit();
            Kernel.ExitSchedulerCritical(flags);
            return false;
        }
        Records[index].State = BlockDeviceState.Removed;
        Records[index].Primary = 0;
        Records[index].Generation = ++s_generation;
        if (s_primaryIndex == index)
        {
            s_primaryIndex = FindBestActiveExcept(index);
            if (s_primaryIndex >= 0) Records[s_primaryIndex].Primary = 1;
        }
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);
        return true;
    }

    internal static bool BeginQuiesce(ulong deviceId, ulong maximumTicks)
    {
        int index;
        ulong flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        index = FindById(deviceId);
        if (index < 0 || Records[index].State != BlockDeviceState.Active)
        {
            s_guard.Exit();
            Kernel.ExitSchedulerCritical(flags);
            return false;
        }
        Records[index].State = BlockDeviceState.Quiescing;
        Records[index].Generation = ++s_generation;
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);

        ulong deadline = Kernel.ClockTicks + maximumTicks;
        while (true)
        {
            flags = Kernel.EnterSchedulerCritical();
            s_guard.Enter();
            uint inFlight = Records[index].InFlightRequests;
            s_guard.Exit();
            Kernel.ExitSchedulerCritical(flags);
            if (inFlight == 0) return true;
            if (Kernel.ClockTicks >= deadline)
            {
                flags = Kernel.EnterSchedulerCritical();
                s_guard.Enter();
                if (Records[index].State == BlockDeviceState.Quiescing)
                    Records[index].State = BlockDeviceState.Active;
                s_guard.Exit();
                Kernel.ExitSchedulerCritical(flags);
                return false;
            }
            Kernel.YieldKernelThread();
        }
    }

    internal static bool Resume(ulong deviceId)
    {
        ulong flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        int index = FindById(deviceId);
        if (index < 0 || Records[index].State == BlockDeviceState.Removed)
        {
            s_guard.Exit();
            Kernel.ExitSchedulerCritical(flags);
            return false;
        }
        Records[index].State = BlockDeviceState.Active;
        Records[index].Generation = ++s_generation;
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);
        return true;
    }

    internal static bool ReadPrimarySector(ulong sector, void* destination) =>
        Execute(s_primaryIndex, sector, destination, false);

    internal static bool ReadPrimarySectors(ulong sector, uint count, void* destination)
    {
        if (count == 0 || destination == null) return false;
        if (count == 1) return ReadPrimarySector(sector, destination);
        return ExecuteReadSectors(s_primaryIndex, sector, count, destination);
    }

    internal static bool WritePrimarySector(ulong sector, void* source) =>
        Execute(s_primaryIndex, sector, source, true);

    // The raw backing write is available only to the in-kernel COW engine.
    // Ordinary driver clients cannot write a reserved backup device.
    internal static bool WriteSnapshotBackingSector(int index, ulong sector, void* data) =>
        Execute(index, sector, data, true, true);

    internal static bool FlushPrimary() => Flush(s_primaryIndex);
    internal static bool ReadSector(int index, ulong sector, void* destination) => Execute(index, sector, destination, false);
    internal static bool WriteSector(int index, ulong sector, void* source) => Execute(index, sector, source, true);
    internal static bool FlushDevice(int index) => Flush(index);

    internal static bool GetPrimarySnapshot(BlockDeviceSnapshot* destination) =>
        GetSnapshot(s_primaryIndex, destination);

    internal static bool GetSnapshot(int index, BlockDeviceSnapshot* destination)
    {
        if (destination == null || index < 0 || index >= s_count) return false;
        ulong flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        BlockDeviceRecord* record = &Records[index];
        *destination = default;
        destination->DeviceId = record->Registration.DeviceId;
        destination->Generation = record->Generation;
        destination->CapacitySectors = record->Registration.CapacitySectors;
        destination->SectorSize = record->Registration.SectorSize;
        destination->Capabilities = record->Registration.Capabilities;
        destination->State = record->State;
        destination->Transport = record->Registration.Transport;
        destination->BootPriority = record->Registration.BootPriority;
        destination->Primary = record->Primary;
        destination->InFlightRequests = record->InFlightRequests;
        destination->ReadOperations = record->ReadOperations;
        destination->WriteOperations = record->WriteOperations;
        destination->FlushOperations = record->FlushOperations;
        destination->FailedOperations = record->FailedOperations;
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);
        return true;
    }

    private static bool Execute(int index, ulong sector, void* buffer, bool write) =>
        Execute(index, sector, buffer, write, false);

    private static bool Execute(int index, ulong sector, void* buffer, bool write, bool snapshotInternal)
    {
        if (write && !snapshotInternal && BlockCowSnapshot.IsReservedBacking(index)) return false;
        if (index < 0 || buffer == null) return false;
        delegate* unmanaged<ulong, void*, bool> operation;
        ulong flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        if (!CanSubmit(index, sector, write))
        {
            s_guard.Exit();
            Kernel.ExitSchedulerCritical(flags);
            return false;
        }
        BlockDeviceRecord* record = &Records[index];
        operation = write ? record->Registration.WriteSector : record->Registration.ReadSector;
        record->InFlightRequests++;
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);

        bool result = operation != null &&
            (!write || snapshotInternal || BlockCowSnapshot.BeforeSourceWrite(index, sector)) &&
            operation(sector, buffer);

        flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        record = &Records[index];
        if (record->InFlightRequests != 0) record->InFlightRequests--;
        if (result)
        {
            if (write) record->WriteOperations++; else record->ReadOperations++;
        }
        else record->FailedOperations++;
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);
        return result;
    }

    private static bool ExecuteReadSectors(int index, ulong sector, uint count, void* destination)
    {
        if (index < 0 || destination == null || count == 0) return false;
        delegate* unmanaged<ulong, uint, void*, bool> bulkOperation = null;
        delegate* unmanaged<ulong, void*, bool> sectorOperation = null;
        uint sectorSize = 0;
        ulong flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        if (index >= s_count)
        {
            s_guard.Exit();
            Kernel.ExitSchedulerCritical(flags);
            return false;
        }
        BlockDeviceRecord* record = &Records[index];
        ulong capacity = record->Registration.CapacitySectors;
        if (record->State != BlockDeviceState.Active ||
            (record->Registration.Capabilities & BlockDeviceCapabilities.Read) == 0 ||
            record->Registration.ReadSector == null || sector >= capacity ||
            (ulong)count > capacity - sector)
        {
            s_guard.Exit();
            Kernel.ExitSchedulerCritical(flags);
            return false;
        }
        bulkOperation = record->Registration.ReadSectors;
        sectorOperation = record->Registration.ReadSector;
        sectorSize = record->Registration.SectorSize;
        record->InFlightRequests++;
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);

        bool result;
        if (bulkOperation != null)
        {
            result = bulkOperation(sector, count, destination);
        }
        else
        {
            result = true;
            byte* output = (byte*)destination;
            for (uint indexInRange = 0; indexInRange < count; indexInRange++)
            {
                if (!sectorOperation(sector + indexInRange,
                    output + (nuint)((ulong)indexInRange * sectorSize)))
                {
                    result = false;
                    break;
                }
            }
        }

        flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        record = &Records[index];
        if (record->InFlightRequests != 0) record->InFlightRequests--;
        if (result) record->ReadOperations++; else record->FailedOperations++;
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);
        return result;
    }

    private static bool Flush(int index)
    {
        if (index < 0) return false;
        delegate* unmanaged<bool> operation;
        ulong flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        if (index >= s_count)
        {
            s_guard.Exit();
            Kernel.ExitSchedulerCritical(flags);
            return false;
        }
        BlockDeviceRecord* record = &Records[index];
        if (record->State != BlockDeviceState.Active ||
            (record->Registration.Capabilities & BlockDeviceCapabilities.Flush) == 0 ||
            record->Registration.Flush == null)
        {
            s_guard.Exit();
            Kernel.ExitSchedulerCritical(flags);
            return false;
        }
        operation = record->Registration.Flush;
        record->InFlightRequests++;
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);

        bool result = operation();

        flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        record = &Records[index];
        if (record->InFlightRequests != 0) record->InFlightRequests--;
        if (result) record->FlushOperations++; else record->FailedOperations++;
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);
        return result;
    }

    private static bool CanSubmit(int index, ulong sector, bool write)
    {
        if (index < 0 || index >= s_count) return false;
        BlockDeviceRecord* record = &Records[index];
        if (record->State != BlockDeviceState.Active || sector >= record->Registration.CapacitySectors)
            return false;
        if (write && ((record->Registration.Capabilities & BlockDeviceCapabilities.Write) == 0 ||
            record->Registration.WriteSector == null)) return false;
        return write ||
            ((record->Registration.Capabilities & BlockDeviceCapabilities.Read) != 0 &&
             record->Registration.ReadSector != null);
    }

    private static bool IsActive(int index)
    {
        if (index < 0 || index >= s_count) return false;
        return Records[index].State == BlockDeviceState.Active;
    }

    private static int FindById(ulong deviceId)
    {
        for (int index = 0; index < s_count; index++)
            if (Records[index].Registration.DeviceId == deviceId &&
                Records[index].State != BlockDeviceState.Empty &&
                Records[index].State != BlockDeviceState.Removed) return index;
        return -1;
    }

    private static int FindReusableSlot()
    {
        for (int index = 0; index < s_count; index++)
            if (Records[index].State == BlockDeviceState.Empty ||
                Records[index].State == BlockDeviceState.Removed) return index;
        return -1;
    }

    private static int FindBestActiveExcept(int excluded)
    {
        int best = -1;
        for (int index = 0; index < s_count; index++)
        {
            if (index == excluded || Records[index].State != BlockDeviceState.Active) continue;
            if (best < 0 || Records[index].Registration.BootPriority > Records[best].Registration.BootPriority ||
                (Records[index].Registration.BootPriority == Records[best].Registration.BootPriority &&
                 Records[index].Registration.DeviceId < Records[best].Registration.DeviceId))
                best = index;
        }
        return best;
    }
}
