using System;
using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct SymmetricCpuSchedulerState
{
    internal byte Online;
    internal byte Reserved0;
    internal ushort RunnableThreads;
    internal uint CurrentSlot;
    internal ulong Dispatches;
    internal ulong Steals;
    internal ulong MigrationsIn;
    internal ulong MigrationsOut;
}

// Per-CPU ownership and load-balancing policy shared by kernel and user threads.
// The architecture-specific interrupt path remains in PreemptiveScheduler; this
// component owns placement, affinity, migration accounting, and bounded stealing.
internal static unsafe class SymmetricSchedulerRuntime
{
    private const int MaximumCpus = 16;
    private const int MaximumThreads = 32;
    private const byte UnassignedCpu = 0xFF;

    private static SymmetricCpuSchedulerState* s_cpus;
    private static byte* s_ownerCpu;
    private static byte* s_lastCpu;
    private static ulong* s_affinity;
    private static ulong* s_migrations;
    private static int s_cpuCount;
    private static bool s_initialized;

    internal static int CpuCount => s_cpuCount;
    internal static bool Ready => s_initialized;

    internal static bool Initialize(int onlineCpus)
    {
        if (onlineCpus <= 0) onlineCpus = 1;
        if (onlineCpus > MaximumCpus) onlineCpus = MaximumCpus;
        s_cpus = (SymmetricCpuSchedulerState*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(SymmetricCpuSchedulerState) * MaximumCpus), 16);
        s_ownerCpu = (byte*)Kernel.AllocateKernelMemory(MaximumThreads, 16);
        s_lastCpu = (byte*)Kernel.AllocateKernelMemory(MaximumThreads, 16);
        s_affinity = (ulong*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(ulong) * MaximumThreads), 16);
        s_migrations = (ulong*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(ulong) * MaximumThreads), 16);
        if (s_cpus == null || s_ownerCpu == null || s_lastCpu == null ||
            s_affinity == null || s_migrations == null) return false;

        Zero((byte*)s_cpus, (nuint)(sizeof(SymmetricCpuSchedulerState) * MaximumCpus));
        for (int index = 0; index < MaximumThreads; index++)
        {
            s_ownerCpu[index] = UnassignedCpu;
            s_lastCpu[index] = UnassignedCpu;
            s_affinity[index] = 0;
            s_migrations[index] = 0;
        }
        s_cpuCount = onlineCpus;
        for (int cpu = 0; cpu < s_cpuCount; cpu++) s_cpus[cpu].Online = 1;
        s_initialized = true;
        return true;
    }

    internal static bool RegisterThread(int slot, ulong affinityMask, int preferredCpu)
    {
        if (!s_initialized || slot < 0 || slot >= MaximumThreads) return false;
        ulong onlineMask = OnlineMask();
        affinityMask &= onlineMask;
        if (affinityMask == 0) affinityMask = onlineMask != 0 ? onlineMask : 1UL;
        int cpu = SelectLeastLoadedCpu(affinityMask, preferredCpu);
        if (cpu < 0) return false;
        byte previous = s_ownerCpu[slot];
        if (previous != UnassignedCpu && previous < s_cpuCount && s_cpus[previous].RunnableThreads != 0)
            s_cpus[previous].RunnableThreads--;
        s_ownerCpu[slot] = (byte)cpu;
        s_lastCpu[slot] = (byte)cpu;
        s_affinity[slot] = affinityMask;
        s_cpus[cpu].RunnableThreads++;
        return true;
    }

    internal static void UnregisterThread(int slot)
    {
        if (!s_initialized || slot < 0 || slot >= MaximumThreads) return;
        byte owner = s_ownerCpu[slot];
        if (owner != UnassignedCpu && owner < s_cpuCount && s_cpus[owner].RunnableThreads != 0)
            s_cpus[owner].RunnableThreads--;
        s_ownerCpu[slot] = UnassignedCpu;
        s_affinity[slot] = 0;
    }

    internal static bool SetAffinity(int slot, ulong affinityMask)
    {
        if (!s_initialized || slot < 0 || slot >= MaximumThreads) return false;
        ulong onlineMask = OnlineMask();
        affinityMask &= onlineMask;
        if (affinityMask == 0) return false;
        s_affinity[slot] = affinityMask;
        byte owner = s_ownerCpu[slot];
        if (owner == UnassignedCpu || (affinityMask & (1UL << owner)) == 0)
            return Migrate(slot, SelectLeastLoadedCpu(affinityMask, -1));
        return true;
    }

    internal static int OwnerCpu(int slot)
    {
        if (!s_initialized || slot < 0 || slot >= MaximumThreads) return 0;
        byte owner = s_ownerCpu[slot];
        return owner == UnassignedCpu || owner >= s_cpuCount ? 0 : owner;
    }

    internal static bool IsOwnedByCpu(int slot, int cpu)
    {
        return s_initialized && slot >= 0 && slot < MaximumThreads &&
            cpu >= 0 && cpu < s_cpuCount && s_ownerCpu[slot] == cpu;
    }

    internal static void NoteDispatch(int slot, int cpu)
    {
        if (!s_initialized || slot < 0 || slot >= MaximumThreads || cpu < 0 || cpu >= s_cpuCount) return;
        s_lastCpu[slot] = (byte)cpu;
        s_cpus[cpu].CurrentSlot = (uint)slot;
        s_cpus[cpu].Dispatches++;
    }

    internal static bool RebalanceForCpu(int targetCpu, KernelThreadControlBlock* threads, int threadLimit)
    {
        if (!s_initialized || threads == null || targetCpu < 0 || targetCpu >= s_cpuCount ||
            s_cpus[targetCpu].Online == 0) return false;
        int sourceCpu = -1;
        int sourceLoad = 0;
        int targetLoad = s_cpus[targetCpu].RunnableThreads;
        for (int cpu = 0; cpu < s_cpuCount; cpu++)
        {
            if (cpu == targetCpu || s_cpus[cpu].Online == 0) continue;
            int load = s_cpus[cpu].RunnableThreads;
            if (load > sourceLoad && load > targetLoad + 1)
            {
                sourceLoad = load;
                sourceCpu = cpu;
            }
        }
        if (sourceCpu < 0) return false;
        if (threadLimit > MaximumThreads) threadLimit = MaximumThreads;
        for (int slot = 1; slot < threadLimit; slot++)
        {
            KernelThreadControlBlock* thread = &threads[slot];
            if (s_ownerCpu[slot] != sourceCpu ||
                (thread->State != KernelThreadState.Ready && thread->State != KernelThreadState.Running) ||
                (s_affinity[slot] & (1UL << targetCpu)) == 0) continue;
            if (!Migrate(slot, targetCpu)) continue;
            thread->AssignedCpu = (byte)targetCpu;
            thread->LastCpu = (byte)sourceCpu;
            thread->MigrationCount++;
            s_cpus[targetCpu].Steals++;
            return true;
        }
        return false;
    }

    internal static ulong MigrationCount(int slot) =>
        !s_initialized || slot < 0 || slot >= MaximumThreads ? 0 : s_migrations[slot];

    internal static bool GetCpuState(int cpu, SymmetricCpuSchedulerState* destination)
    {
        if (!s_initialized || destination == null || cpu < 0 || cpu >= s_cpuCount) return false;
        *destination = s_cpus[cpu];
        return true;
    }

    private static bool Migrate(int slot, int targetCpu)
    {
        if (targetCpu < 0 || targetCpu >= s_cpuCount || s_cpus[targetCpu].Online == 0) return false;
        byte source = s_ownerCpu[slot];
        if (source == targetCpu) return true;
        if (source != UnassignedCpu && source < s_cpuCount)
        {
            if (s_cpus[source].RunnableThreads != 0) s_cpus[source].RunnableThreads--;
            s_cpus[source].MigrationsOut++;
        }
        s_ownerCpu[slot] = (byte)targetCpu;
        s_lastCpu[slot] = source;
        s_cpus[targetCpu].RunnableThreads++;
        s_cpus[targetCpu].MigrationsIn++;
        s_migrations[slot]++;
        return true;
    }

    private static int SelectLeastLoadedCpu(ulong affinityMask, int preferredCpu)
    {
        if (preferredCpu >= 0 && preferredCpu < s_cpuCount && s_cpus[preferredCpu].Online != 0 &&
            (affinityMask & (1UL << preferredCpu)) != 0) return preferredCpu;
        int selected = -1;
        int selectedLoad = int.MaxValue;
        for (int cpu = 0; cpu < s_cpuCount; cpu++)
        {
            if (s_cpus[cpu].Online == 0 || (affinityMask & (1UL << cpu)) == 0) continue;
            int load = s_cpus[cpu].RunnableThreads;
            if (load < selectedLoad)
            {
                selected = cpu;
                selectedLoad = load;
            }
        }
        return selected;
    }

    private static ulong OnlineMask()
    {
        ulong mask = 0;
        for (int cpu = 0; cpu < s_cpuCount; cpu++)
            if (s_cpus[cpu].Online != 0) mask |= 1UL << cpu;
        return mask;
    }

    private static void Zero(byte* destination, nuint length)
    {
        for (nuint index = 0; index < length; index++) destination[index] = 0;
    }
}
