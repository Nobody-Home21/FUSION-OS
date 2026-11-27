using System;
using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct ApplicationProcessorContext
{
    internal uint CpuIndex;
    internal uint ApicId;
    internal ulong StackBase;
    internal ulong StackTop;
    internal ulong LocalApicAddress;
    internal volatile int Online;
    internal volatile int Failed;
    internal ulong WorkItemsCompleted;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct SmpWorkItem
{
    internal delegate* unmanaged<void*, void> Entry;
    internal void* Argument;
    internal int* Completion;
    internal int Reserved;
}

internal static unsafe class SmpManager
{
    private const int MaximumCpus = 16;
    private const int PerCpuWorkQueueCapacity = 64;
    private const int WorkQueueCapacity = PerCpuWorkQueueCapacity * MaximumCpus;
    private const nuint ApplicationProcessorStackPages = 16;
    private const ulong PageSize = 4096;
    private const uint LocalApicIdRegister = 0x20;
    private const uint LocalApicSpuriousRegister = 0xF0;
    private const uint LocalApicIcrLow = 0x300;
    private const uint LocalApicIcrHigh = 0x310;
    private const uint IcrDeliveryPending = 1U << 12;
    private const uint IcrInitAssert = 0x0000C500U;
    private const uint IcrInitDeassert = 0x00008500U;
    private const uint IcrStartup = 0x00004600U;
    private const uint MsrLocalApicBase = 0x0000001BU;
    private const ulong LocalApicBaseMask = 0x0000000FFFFFF000UL;
    private const ulong LocalApicGlobalEnable = 1UL << 11;
    private const ulong LocalApicX2ModeEnable = 1UL << 10;
    private const ushort PitChannel2Port = 0x42;
    private const ushort PitCommandPort = 0x43;
    private const ushort PitSpeakerPort = 0x61;
    private const byte PitChannel2OneShot = 0xB0;
    private const ulong PitFrequency = 1193182UL;
    private const uint InitSettleMicroseconds = 10000;
    private const uint StartupInterIpiMicroseconds = 200;
    private const uint StartupCompletionMicroseconds = 250000;
    private const uint MaximumPitWindowMicroseconds = 50000;

    private static ApplicationProcessorContext* s_processors;
    private static SmpWorkItem* s_workQueue;
    private static int* s_queueHeads;
    private static int* s_queueTails;
    private static int* s_queueCounts;
    private static int s_queueCount;
    private static SpinLock s_queueLock;
    private static int s_discoveredProcessors;
    private static int s_onlineProcessors;
    private static int s_failedProcessors;
    private static ulong s_trampolinePage;
    private static ulong s_localApicAddress;
    private static bool s_initialized;
    private static volatile int s_parallelWorkEnabled;

    internal static int DiscoveredProcessorCount => s_discoveredProcessors;
    internal static int OnlineProcessorCount => s_onlineProcessors;
    internal static int OnlineApplicationProcessorCount => s_onlineProcessors > 0 ? s_onlineProcessors - 1 : 0;
    internal static int FailedProcessorCount => s_failedProcessors;
    internal static bool IsInitialized => s_initialized;
    internal static bool ParallelWorkAvailable =>
        s_initialized && s_parallelWorkEnabled != 0 && OnlineApplicationProcessorCount > 0;
    internal static int CurrentCpuIndex
    {
        get
        {
            if (s_processors == null || s_localApicAddress == 0) return 0;
            uint apicId = ((uint*)s_localApicAddress)[LocalApicIdRegister / 4] >> 24;
            for (int index = 0; index < MaximumCpus; index++)
                if (s_processors[index].Online != 0 && s_processors[index].ApicId == apicId) return index;
            return 0;
        }
    }

    internal static bool Initialize(BootInfo* bootInfo, AcpiPlatformTopology* topology)
    {
        if (bootInfo == null || topology == null || topology->LocalApicAddress == 0) return false;
        s_discoveredProcessors = topology->EnabledProcessorCount > 0
            ? topology->EnabledProcessorCount
            : 1;
        s_onlineProcessors = 1;
        s_failedProcessors = 0;
        s_parallelWorkEnabled = 0;
        s_trampolinePage = bootInfo->ApTrampolinePage;
        s_localApicAddress = topology->LocalApicAddress;
        if (s_trampolinePage == 0 || s_trampolinePage >= 0x00100000UL || (s_trampolinePage & (PageSize - 1)) != 0) return false;
        if (Kernel.KernelPageTableRoot == 0 || Kernel.KernelPageTableRoot > 0xFFFFFFFFUL) return false;
        if (!EnsureLocalApicEnabled()) return false;

        s_processors = (ApplicationProcessorContext*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(ApplicationProcessorContext) * MaximumCpus), 16);
        s_workQueue = (SmpWorkItem*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(SmpWorkItem) * PerCpuWorkQueueCapacity * MaximumCpus), 16);
        s_queueHeads = (int*)Kernel.AllocateKernelMemory((nuint)(sizeof(int) * MaximumCpus), 16);
        s_queueTails = (int*)Kernel.AllocateKernelMemory((nuint)(sizeof(int) * MaximumCpus), 16);
        s_queueCounts = (int*)Kernel.AllocateKernelMemory((nuint)(sizeof(int) * MaximumCpus), 16);
        if (s_processors == null || s_workQueue == null || s_queueHeads == null ||
            s_queueTails == null || s_queueCounts == null) return false;
        Zero((byte*)s_processors, (nuint)(sizeof(ApplicationProcessorContext) * MaximumCpus));
        Zero((byte*)s_workQueue, (nuint)(sizeof(SmpWorkItem) * PerCpuWorkQueueCapacity * MaximumCpus));
        Zero((byte*)s_queueHeads, (nuint)(sizeof(int) * MaximumCpus));
        Zero((byte*)s_queueTails, (nuint)(sizeof(int) * MaximumCpus));
        Zero((byte*)s_queueCounts, (nuint)(sizeof(int) * MaximumCpus));
        s_queueCount = 0;
        if (s_discoveredProcessors > MaximumCpus)
            s_failedProcessors += s_discoveredProcessors - MaximumCpus;

        uint* localApic = (uint*)s_localApicAddress;
        localApic[LocalApicSpuriousRegister / 4] =
            localApic[LocalApicSpuriousRegister / 4] | 0x100U | 0xFFU;
        uint bootstrapApicId = localApic[LocalApicIdRegister / 4] >> 24;
        s_processors[0].CpuIndex = 0;
        s_processors[0].ApicId = bootstrapApicId;
        s_processors[0].Online = 1;
        s_processors[0].LocalApicAddress = s_localApicAddress;

        if (s_discoveredProcessors <= 1)
        {
            s_initialized = true;
            return true;
        }

        Kernel.ConsoleWriteLine("[SMP] Beginning bounded INIT-SIPI startup.");
        int cpuIndex = 1;
        AcpiProcessorInfo* processors = topology->Processors;
        for (int index = 0; index < topology->ProcessorCount && cpuIndex < MaximumCpus; index++)
        {
            AcpiProcessorInfo* processor = &processors[index];
            if (!processor->Enabled || processor->ApicId == bootstrapApicId) continue;
            if (processor->IsX2Apic || processor->ApicId > 255)
            {
                s_failedProcessors++;
                continue;
            }

            ApplicationProcessorContext* context = &s_processors[cpuIndex];
            ulong stackBase = Kernel.AllocateContiguousPhysicalPagesForDma(ApplicationProcessorStackPages);
            if (stackBase == 0)
            {
                context->Failed = 1;
                s_failedProcessors++;
                cpuIndex++;
                continue;
            }
            context->CpuIndex = (uint)cpuIndex;
            context->ApicId = processor->ApicId;
            context->StackBase = stackBase;
            context->StackTop = stackBase + (ulong)ApplicationProcessorStackPages * PageSize;
            context->LocalApicAddress = s_localApicAddress;
            context->Online = 0;
            context->Failed = 0;
            BuildStartupTrampoline(
                (byte*)s_trampolinePage,
                (uint)Kernel.KernelPageTableRoot,
                context->StackTop,
                &ApplicationProcessorEntry,
                context);

            Kernel.ConsoleWrite("[SMP] Starting APIC ID 0x");
            Kernel.ConsoleWriteHex(processor->ApicId);
            Kernel.ConsoleWriteLine(".");
            if (StartApplicationProcessor((byte)processor->ApicId, context))
            {
                s_onlineProcessors++;
                Kernel.ConsoleWriteLine("[SMP] Application processor online.");
            }
            else
            {
                context->Failed = 1;
                s_failedProcessors++;
                Kernel.ConsoleWriteLine("[SMP] AP startup timed out; processor quarantined.");
            }
            cpuIndex++;
        }

        int accountedProcessors = s_onlineProcessors + s_failedProcessors;
        if (accountedProcessors < s_discoveredProcessors)
            s_failedProcessors += s_discoveredProcessors - accountedProcessors;

        s_parallelWorkEnabled = s_onlineProcessors > 1 ? 1 : 0;
        s_initialized = true;
        return true;
    }

    internal static bool QueueWork(
        delegate* unmanaged<void*, void> entry,
        void* argument,
        int* completion)
    {
        if (!ParallelWorkAvailable || entry == null) return false;
        int targetCpu = SelectLeastLoadedApplicationProcessor();
        return targetCpu > 0 && QueueWorkOnCpu(targetCpu, entry, argument, completion);
    }

    internal static bool QueueWorkOnCpu(
        int cpuIndex,
        delegate* unmanaged<void*, void> entry,
        void* argument,
        int* completion)
    {
        if (!ParallelWorkAvailable || entry == null || cpuIndex <= 0 ||
            cpuIndex >= MaximumCpus || s_processors[cpuIndex].Online == 0) return false;
        ulong interruptFlags = Kernel.EnterSchedulerCritical();
        s_queueLock.Enter();
        int count = s_queueCounts[cpuIndex];
        if (s_parallelWorkEnabled == 0 || s_queueCount >= WorkQueueCapacity)
        {
            s_queueLock.Exit();
            Kernel.ExitSchedulerCritical(interruptFlags);
            return false;
        }
        if (count >= PerCpuWorkQueueCapacity)
        {
            s_queueLock.Exit();
            Kernel.ExitSchedulerCritical(interruptFlags);
            return false;
        }
        int tail = s_queueTails[cpuIndex];
        SmpWorkItem* item = &s_workQueue[cpuIndex * PerCpuWorkQueueCapacity + tail];
        item->Entry = entry;
        item->Argument = argument;
        item->Completion = completion;
        item->Reserved = cpuIndex;
        tail++;
        if (tail == PerCpuWorkQueueCapacity) tail = 0;
        s_queueTails[cpuIndex] = tail;
        s_queueCounts[cpuIndex] = count + 1;
        s_queueCount++;
        s_queueLock.Exit();
        Kernel.ExitSchedulerCritical(interruptFlags);
        return true;
    }

    internal static ulong GetCompletedWorkItems(int cpuIndex)
    {
        if (s_processors == null || cpuIndex < 0 || cpuIndex >= MaximumCpus) return 0;
        return s_processors[cpuIndex].WorkItemsCompleted;
    }

    [UnmanagedCallersOnly]
    private static void ApplicationProcessorEntry(void* argument)
    {
        ApplicationProcessorContext* context = (ApplicationProcessorContext*)argument;
        if (context == null || context->Failed != 0 ||
            !Kernel.InitializeApplicationProcessorCpuTables(context->StackTop) ||
            !EnsureLocalApicEnabled())
        {
            if (context != null) context->Failed = 1;
            while (true) SpinLock.CpuPauseThunk();
        }

        uint* localApic = (uint*)context->LocalApicAddress;
        localApic[LocalApicSpuriousRegister / 4] =
            localApic[LocalApicSpuriousRegister / 4] | 0x100U | 0xFFU;
        if (context->Failed != 0)
            while (true) SpinLock.CpuPauseThunk();

        context->Online = 1;
        while (true)
        {
            if (context->Failed == 0 && s_parallelWorkEnabled != 0 &&
                TryDequeue((int)context->CpuIndex, out SmpWorkItem item))
            {
                item.Entry(item.Argument);
                context->WorkItemsCompleted++;
                if (item.Completion != null) SpinLock.AtomicExchangeThunk(item.Completion, 1);
            }
            else
            {
                SpinLock.CpuPauseThunk();
            }
        }
    }

    private static bool TryDequeue(int cpuIndex, out SmpWorkItem item)
    {
        item = default;
        if (cpuIndex <= 0 || cpuIndex >= MaximumCpus) return false;
        ulong interruptFlags = Kernel.EnterSchedulerCritical();
        s_queueLock.Enter();
        if (s_parallelWorkEnabled == 0 || s_queueCount == 0)
        {
            s_queueLock.Exit();
            Kernel.ExitSchedulerCritical(interruptFlags);
            return false;
        }
        bool found = DequeueFromCpu(cpuIndex, out item);
        if (!found && s_parallelWorkEnabled != 0)
        {
            int sourceCpu = SelectMostLoadedApplicationProcessor(cpuIndex);
            if (sourceCpu > 0 && DequeueFromCpu(sourceCpu, out item))
            {
                item.Reserved = cpuIndex;
                found = true;
            }
        }
        s_queueLock.Exit();
        Kernel.ExitSchedulerCritical(interruptFlags);
        return found;
    }

    private static bool DequeueFromCpu(int cpuIndex, out SmpWorkItem item)
    {
        item = default;
        int count = s_queueCounts[cpuIndex];
        if (count == 0) return false;
        int head = s_queueHeads[cpuIndex];
        int offset = cpuIndex * PerCpuWorkQueueCapacity + head;
        item = s_workQueue[offset];
        s_workQueue[offset] = default;
        head++;
        if (head == PerCpuWorkQueueCapacity) head = 0;
        s_queueHeads[cpuIndex] = head;
        s_queueCounts[cpuIndex] = count - 1;
        s_queueCount--;
        return item.Entry != null;
    }

    private static int SelectLeastLoadedApplicationProcessor()
    {
        int selected = -1;
        int selectedLoad = int.MaxValue;
        for (int cpu = 1; cpu < MaximumCpus; cpu++)
        {
            if (s_processors[cpu].Online == 0 || s_processors[cpu].Failed != 0) continue;
            int load = s_queueCounts[cpu];
            if (load < selectedLoad ||
                (load == selectedLoad && selected > 0 &&
                 s_processors[cpu].WorkItemsCompleted < s_processors[selected].WorkItemsCompleted))
            {
                selected = cpu;
                selectedLoad = load;
            }
        }
        return selected;
    }

    private static int SelectMostLoadedApplicationProcessor(int excludeCpu)
    {
        int selected = -1;
        int selectedLoad = 0;
        for (int cpu = 1; cpu < MaximumCpus; cpu++)
        {
            if (cpu == excludeCpu || s_processors[cpu].Online == 0 || s_processors[cpu].Failed != 0) continue;
            int load = s_queueCounts[cpu];
            if (load > selectedLoad + 1)
            {
                selected = cpu;
                selectedLoad = load;
            }
        }
        return selected;
    }

    private static bool EnsureLocalApicEnabled()
    {
        if (s_localApicAddress == 0 || (s_localApicAddress & (PageSize - 1)) != 0 ||
            s_localApicAddress > LocalApicBaseMask) return false;
        ulong value = Kernel.ReadModelSpecificRegister(MsrLocalApicBase);
        if ((value & LocalApicX2ModeEnable) != 0) return false;
        ulong desired = s_localApicAddress & LocalApicBaseMask;
        ulong configured = value & LocalApicBaseMask;
        if (configured != desired || (value & LocalApicGlobalEnable) == 0)
        {
            value = (value & ~LocalApicBaseMask) | desired | LocalApicGlobalEnable;
            Kernel.WriteModelSpecificRegister(MsrLocalApicBase, value);
            value = Kernel.ReadModelSpecificRegister(MsrLocalApicBase);
        }
        return (value & LocalApicX2ModeEnable) == 0 &&
            (value & LocalApicGlobalEnable) != 0 &&
            (value & LocalApicBaseMask) == desired;
    }

    private static bool StartApplicationProcessor(byte apicId, ApplicationProcessorContext* context)
    {
        if (context == null) return false;
        uint* localApic = (uint*)s_localApicAddress;
        byte vector = (byte)(s_trampolinePage >> 12);

        if (!SendIpi(localApic, apicId, IcrInitAssert))
            return FailStartup(context);
        DelayMicroseconds(InitSettleMicroseconds);

        if (!SendIpi(localApic, apicId, IcrInitDeassert))
            return FailStartup(context);
        DelayMicroseconds(InitSettleMicroseconds);

        if (!SendIpi(localApic, apicId, IcrStartup | vector))
            return FailStartup(context);
        int state = WaitForProcessorSignal(context, StartupInterIpiMicroseconds);
        if (state != 0) return state > 0;

        if (!SendIpi(localApic, apicId, IcrStartup | vector))
            return FailStartup(context);
        state = WaitForProcessorSignal(context, StartupCompletionMicroseconds);
        if (state > 0) return true;
        return FailStartup(context);
    }

    private static bool FailStartup(ApplicationProcessorContext* context)
    {
        if (context != null) context->Failed = 1;
        return false;
    }

    private static bool SendIpi(uint* localApic, byte apicId, uint command)
    {
        for (int spin = 0; spin < 1000000; spin++)
        {
            if ((localApic[LocalApicIcrLow / 4] & IcrDeliveryPending) == 0) break;
            if (spin == 999999) return false;
            SpinLock.CpuPauseThunk();
        }
        localApic[LocalApicIcrHigh / 4] = (uint)apicId << 24;
        localApic[LocalApicIcrLow / 4] = command;
        for (int spin = 0; spin < 1000000; spin++)
        {
            if ((localApic[LocalApicIcrLow / 4] & IcrDeliveryPending) == 0) return true;
            SpinLock.CpuPauseThunk();
        }
        return false;
    }

    private static int WaitForProcessorSignal(
        ApplicationProcessorContext* context,
        uint timeoutMicroseconds)
    {
        uint remaining = timeoutMicroseconds;
        while (remaining != 0)
        {
            if (context->Online != 0) return 1;
            if (context->Failed != 0) return -1;

            uint window = remaining > MaximumPitWindowMicroseconds
                ? MaximumPitWindowMicroseconds
                : remaining;
            int state = PollProcessorWithPit(context, window);
            if (state == -2)
            {
                for (int spin = 0; spin < 1000000; spin++)
                {
                    if (context->Online != 0) return 1;
                    if (context->Failed != 0) return -1;
                    SpinLock.CpuPauseThunk();
                }
                return 0;
            }
            if (state != 0) return state;
            remaining -= window;
        }
        return 0;
    }

    private static int PollProcessorWithPit(
        ApplicationProcessorContext* context,
        uint microseconds)
    {
        byte port61 = BeginPitWindow(microseconds);
        int guard = 4000000;
        while (!PitWindowExpired() && guard-- > 0)
        {
            if (context->Online != 0)
            {
                EndPitWindow(port61);
                return 1;
            }
            if (context->Failed != 0)
            {
                EndPitWindow(port61);
                return -1;
            }
            SpinLock.CpuPauseThunk();
        }
        EndPitWindow(port61);

        if (context->Online != 0) return 1;
        if (context->Failed != 0) return -1;
        return guard > 0 ? 0 : -2;
    }

    private static void DelayMicroseconds(uint microseconds)
    {
        byte port61 = BeginPitWindow(microseconds);
        int guard = 4000000;
        while (!PitWindowExpired() && guard-- > 0)
            SpinLock.CpuPauseThunk();
        EndPitWindow(port61);

        if (guard <= 0)
            for (int spin = 0; spin < 250000; spin++) SpinLock.CpuPauseThunk();
    }

    private static byte BeginPitWindow(uint microseconds)
    {
        ushort count = PitCountForMicroseconds(microseconds);
        byte port61 = Kernel.PortIn8(PitSpeakerPort);
        Kernel.PortOut8(PitSpeakerPort, (byte)(port61 & 0xFC));
        Kernel.PortOut8(PitCommandPort, PitChannel2OneShot);
        Kernel.PortOut8(PitChannel2Port, (byte)count);
        Kernel.PortOut8(PitChannel2Port, (byte)(count >> 8));
        Kernel.PortOut8(PitSpeakerPort, (byte)((port61 & 0xFC) | 0x01));
        return port61;
    }

    private static bool PitWindowExpired() =>
        (Kernel.PortIn8(PitSpeakerPort) & 0x20) != 0;

    private static void EndPitWindow(byte port61) =>
        Kernel.PortOut8(PitSpeakerPort, port61);

    private static ushort PitCountForMicroseconds(uint microseconds)
    {
        ulong ticks = ((ulong)microseconds * PitFrequency + 999999UL) / 1000000UL;
        if (ticks == 0) ticks = 1;
        if (ticks > 65535UL) ticks = 65535UL;
        return (ushort)ticks;
    }

    private static void BuildStartupTrampoline(
        byte* page,
        uint cr3,
        ulong stackTop,
        delegate* unmanaged<void*, void> entry,
        ApplicationProcessorContext* context)
    {
        Zero(page, 4096);
        int cursor = 0;
        Emit1(page, ref cursor, 0xFA);                                               // cli
        Emit1(page, ref cursor, 0xFC);                                               // cld
        Emit2(page, ref cursor, 0x8C,0xC8);                                         // mov ax,cs
        Emit2(page, ref cursor, 0x8E,0xD8);                                         // mov ds,ax
        Emit5(page, ref cursor, 0x0F,0x01,0x16,0xF0,0x02);                           // lgdt [0x2f0]
        Emit3(page, ref cursor, 0x0F,0x20,0xC0);                                    // mov eax,cr0
        Emit4(page, ref cursor, 0x66,0x83,0xC8,0x01);                               // or eax,1
        Emit3(page, ref cursor, 0x0F,0x22,0xC0);                                    // mov cr0,eax
        // Operand-size override selects a 32-bit offset from real mode.
        // The temporary GDT uses flat descriptors, so the protected-mode
        // target must be the trampoline's absolute physical address.
        Emit2(page, ref cursor, 0x66,0xEA);
        WriteUInt32(page + cursor, (uint)(s_trampolinePage + 0x40)); cursor += 4;
        WriteUInt16(page + cursor, 0x08); cursor += 2;

        cursor = 0x40;
        Emit4(page, ref cursor, 0x66,0xB8,0x10,0x00);
        Emit2(page, ref cursor, 0x8E,0xD8); Emit2(page, ref cursor, 0x8E,0xC0); Emit2(page, ref cursor, 0x8E,0xD0);
        Emit3(page, ref cursor, 0x0F,0x20,0xC0);
        Emit5(page, ref cursor, 0x25,0xF3,0xFF,0xFF,0xFF);
        Emit3(page, ref cursor, 0x83,0xC8,0x02);
        Emit3(page, ref cursor, 0x0F,0x22,0xC0);
        Emit3(page, ref cursor, 0x0F,0x20,0xE0);
        Emit5(page, ref cursor, 0x0D,0x20,0x06,0x00,0x00);
        Emit3(page, ref cursor, 0x0F,0x22,0xE0);
        Emit1(page, ref cursor, 0xB8); WriteUInt32(page + cursor, cr3); cursor += 4;
        Emit3(page, ref cursor, 0x0F,0x22,0xD8);
        Emit1(page, ref cursor, 0xB9); WriteUInt32(page + cursor, 0xC0000080U); cursor += 4;
        Emit2(page, ref cursor, 0x0F,0x32);
        Emit5(page, ref cursor, 0x0D,0x00,0x01,0x00,0x00);
        Emit2(page, ref cursor, 0x0F,0x30);
        Emit3(page, ref cursor, 0x0F,0x20,0xC0);
        Emit5(page, ref cursor, 0x0D,0x01,0x00,0x00,0x80);
        Emit3(page, ref cursor, 0x0F,0x22,0xC0);
        Emit1(page, ref cursor, 0xEA);
        WriteUInt32(page + cursor, (uint)(s_trampolinePage + 0xA0)); cursor += 4;
        WriteUInt16(page + cursor, 0x18); cursor += 2;

        cursor = 0xA0;
        Emit4(page, ref cursor, 0x66,0xB8,0x20,0x00);
        Emit2(page, ref cursor, 0x8E,0xD8); Emit2(page, ref cursor, 0x8E,0xC0); Emit2(page, ref cursor, 0x8E,0xD0);
        Emit2(page, ref cursor, 0xDB,0xE3);
        Emit2(page, ref cursor, 0x48,0xBC); WriteUInt64(page + cursor, stackTop); cursor += 8;
        Emit4(page, ref cursor, 0x48,0x83,0xE4,0xF0);
        Emit4(page, ref cursor, 0x48,0x83,0xEC,0x20);
        Emit2(page, ref cursor, 0x48,0xB9); WriteUInt64(page + cursor, (ulong)context); cursor += 8;
        Emit2(page, ref cursor, 0x48,0xB8); WriteUInt64(page + cursor, (ulong)(nuint)entry); cursor += 8;
        Emit2(page, ref cursor, 0xFF,0xD0);
        Emit1(page, ref cursor, 0xFA); Emit1(page, ref cursor, 0xF4); Emit2(page, ref cursor, 0xEB,0xFD);

        WriteUInt16(page + 0x2F0, 5 * 8 - 1);
        WriteUInt32(page + 0x2F2, (uint)(s_trampolinePage + 0x300));
        ulong* gdt = (ulong*)(page + 0x300);
        gdt[0] = 0;
        gdt[1] = 0x00CF9A000000FFFFUL;
        gdt[2] = 0x00CF92000000FFFFUL;
        gdt[3] = 0x00AF9A000000FFFFUL;
        gdt[4] = 0x00CF92000000FFFFUL;
    }

    private static void Zero(byte* destination, nuint length)
    {
        for (nuint index = 0; index < length; index++) destination[index] = 0;
    }

    private static void WriteUInt16(byte* target, int value) { target[0]=(byte)value; target[1]=(byte)(value>>8); }
    private static void WriteUInt32(byte* target, uint value) { for(int i=0;i<4;i++) target[i]=(byte)(value>>(i*8)); }
    private static void WriteUInt64(byte* target, ulong value) { for(int i=0;i<8;i++) target[i]=(byte)(value>>(i*8)); }
    private static void Emit1(byte* p, ref int c, byte a) { p[c++]=a; }
    private static void Emit2(byte* p, ref int c, byte a, byte b) { p[c++]=a;p[c++]=b; }
    private static void Emit3(byte* p, ref int c, byte a, byte b, byte d) { p[c++]=a;p[c++]=b;p[c++]=d; }
    private static void Emit4(byte* p, ref int c, byte a, byte b, byte d, byte e) { p[c++]=a;p[c++]=b;p[c++]=d;p[c++]=e; }
    private static void Emit5(byte* p, ref int c, byte a, byte b, byte d, byte e, byte f) { p[c++]=a;p[c++]=b;p[c++]=d;p[c++]=e;p[c++]=f; }
    private static void Emit7(byte* p, ref int c, byte a, byte b, byte d, byte e, byte f, byte g, byte h) { p[c++]=a;p[c++]=b;p[c++]=d;p[c++]=e;p[c++]=f;p[c++]=g;p[c++]=h; }
}
