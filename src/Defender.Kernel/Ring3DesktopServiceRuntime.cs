using System;
using System.Runtime.InteropServices;

internal enum Ring3DesktopServiceState : byte
{
    Empty,
    Starting,
    Running,
    Degraded,
    Restarting,
    Failed,
    Stopped
}

internal enum Ring3DesktopServiceKind : byte
{
    DisplayServer = 1,
    Compositor = 2,
    Shell = 3,
    SessionBroker = 4,
    Portal = 5,
    NotificationBroker = 6
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Ring3DesktopServiceRecord
{
    internal Ring3DesktopServiceKind Kind;
    internal Ring3DesktopServiceState State;
    internal byte RestartOnFailure;
    internal byte Critical;
    internal int ProcessId;
    internal uint Generation;
    internal uint RestartCount;
    internal uint ConsecutiveFailures;
    internal ulong LastHeartbeatTick;
    internal ulong RestartAfterTick;
    internal ulong IpcEndpoint;
    internal ulong CapabilityMask;
}

// Supervises the shell/compositor boundary as isolated Ring-3 services.  The
// service manager owns policy while this runtime owns generations, heartbeat
// leases, crash containment, bounded restart backoff, and IPC endpoint epochs.
internal static unsafe class Ring3DesktopServiceRuntime
{
    private const int MaximumServices = 8;
    private const ulong HeartbeatTimeoutTicks = 500;
    private const ulong MaximumRestartDelayTicks = 800;
    private static Ring3DesktopServiceRecord* s_records;
    private static int s_count;
    private static uint s_nextGeneration;
    private static bool s_initialized;

    internal static bool Ready => s_initialized;

    internal static bool Initialize()
    {
        s_records = (Ring3DesktopServiceRecord*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(Ring3DesktopServiceRecord) * MaximumServices), 16);
        if (s_records == null) return false;
        for (int index = 0; index < MaximumServices; index++) s_records[index] = default;
        s_count = 0;
        s_nextGeneration = 1;
        Register(Ring3DesktopServiceKind.DisplayServer, true, true, 0x01);
        Register(Ring3DesktopServiceKind.Compositor, true, true, 0x03);
        Register(Ring3DesktopServiceKind.Shell, true, true, 0x07);
        Register(Ring3DesktopServiceKind.SessionBroker, true, true, 0x0F);
        Register(Ring3DesktopServiceKind.Portal, true, false, 0x1F);
        Register(Ring3DesktopServiceKind.NotificationBroker, true, false, 0x27);
        s_initialized = true;
        return true;
    }

    internal static bool Start(Ring3DesktopServiceKind kind, int processId, ulong ipcEndpoint)
    {
        Ring3DesktopServiceRecord* record = Find(kind);
        if (record == null || processId <= 0 || ipcEndpoint == 0) return false;
        record->State = Ring3DesktopServiceState.Starting;
        record->ProcessId = processId;
        record->Generation = s_nextGeneration++;
        if (record->Generation == 0) record->Generation = s_nextGeneration++;
        record->IpcEndpoint = ipcEndpoint ^ ((ulong)record->Generation << 32);
        record->LastHeartbeatTick = Kernel.ClockTicks;
        record->RestartAfterTick = 0;
        record->State = Ring3DesktopServiceState.Running;
        return true;
    }

    internal static bool Heartbeat(Ring3DesktopServiceKind kind, int processId, uint generation)
    {
        Ring3DesktopServiceRecord* record = Find(kind);
        if (record == null || record->State != Ring3DesktopServiceState.Running ||
            record->ProcessId != processId || record->Generation != generation) return false;
        record->LastHeartbeatTick = Kernel.ClockTicks;
        record->ConsecutiveFailures = 0;
        return true;
    }

    internal static void NotifyExit(Ring3DesktopServiceKind kind, int processId, uint generation, bool clean)
    {
        Ring3DesktopServiceRecord* record = Find(kind);
        if (record == null || record->ProcessId != processId || record->Generation != generation) return;
        record->ProcessId = 0;
        record->IpcEndpoint = 0;
        if (clean || record->RestartOnFailure == 0)
        {
            record->State = Ring3DesktopServiceState.Stopped;
            return;
        }
        ScheduleRestart(record);
    }

    internal static void Poll()
    {
        if (!s_initialized) return;
        ulong now = Kernel.ClockTicks;
        for (int index = 0; index < s_count; index++)
        {
            Ring3DesktopServiceRecord* record = &s_records[index];
            if (record->State == Ring3DesktopServiceState.Running &&
                now - record->LastHeartbeatTick > HeartbeatTimeoutTicks)
            {
                record->State = Ring3DesktopServiceState.Degraded;
                record->ProcessId = 0;
                record->IpcEndpoint = 0;
                ScheduleRestart(record);
            }
            else if (record->State == Ring3DesktopServiceState.Restarting && now >= record->RestartAfterTick)
            {
                // The platform service manager performs the actual process launch.
                // Keeping this state explicit prevents stale IPC clients from
                // crossing a service generation after a crash.
                record->State = Ring3DesktopServiceState.Failed;
            }
        }
    }

    internal static bool IsLaunchRequired(Ring3DesktopServiceKind kind)
    {
        Ring3DesktopServiceRecord* record = Find(kind);
        return record != null && (record->State == Ring3DesktopServiceState.Empty ||
            record->State == Ring3DesktopServiceState.Failed ||
            record->State == Ring3DesktopServiceState.Stopped);
    }

    internal static bool GetRecord(Ring3DesktopServiceKind kind, Ring3DesktopServiceRecord* destination)
    {
        Ring3DesktopServiceRecord* record = Find(kind);
        if (record == null || destination == null) return false;
        *destination = *record;
        return true;
    }

    internal static bool ValidateIpcEpoch(Ring3DesktopServiceKind kind, uint generation, ulong endpoint)
    {
        Ring3DesktopServiceRecord* record = Find(kind);
        return record != null && record->State == Ring3DesktopServiceState.Running &&
            record->Generation == generation && record->IpcEndpoint == endpoint;
    }

    private static void Register(Ring3DesktopServiceKind kind, bool restart, bool critical, ulong capabilities)
    {
        if (s_count >= MaximumServices) return;
        Ring3DesktopServiceRecord* record = &s_records[s_count++];
        *record = default;
        record->Kind = kind;
        record->State = Ring3DesktopServiceState.Stopped;
        record->RestartOnFailure = restart ? (byte)1 : (byte)0;
        record->Critical = critical ? (byte)1 : (byte)0;
        record->CapabilityMask = capabilities;
    }

    private static void ScheduleRestart(Ring3DesktopServiceRecord* record)
    {
        record->State = Ring3DesktopServiceState.Restarting;
        record->RestartCount++;
        record->ConsecutiveFailures++;
        ulong shift = record->ConsecutiveFailures > 6 ? 6UL : record->ConsecutiveFailures;
        ulong delay = 10UL << (int)shift;
        if (delay > MaximumRestartDelayTicks) delay = MaximumRestartDelayTicks;
        record->RestartAfterTick = Kernel.ClockTicks + delay;
    }

    private static Ring3DesktopServiceRecord* Find(Ring3DesktopServiceKind kind)
    {
        if (s_records == null) return null;
        for (int index = 0; index < s_count; index++)
            if (s_records[index].Kind == kind) return &s_records[index];
        return null;
    }
}
