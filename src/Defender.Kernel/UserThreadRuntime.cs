using System;
using System.Runtime.InteropServices;

internal enum UserThreadState : byte
{
    Empty = 0,
    Created = 1,
    Ready = 2,
    Running = 3,
    Blocked = 4,
    Exiting = 5,
    Exited = 6,
    Faulted = 7
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct UserThreadRecord
{
    internal byte Used;
    internal UserThreadState State;
    internal byte Detached;
    internal byte TerminationRequested;
    internal uint ThreadId;
    internal uint Generation;
    internal int SchedulerSlot;
    internal uint Reserved;
    internal ulong UserStackBase;
    internal ulong UserStackTop;
    internal ulong FsBase;
    internal ulong SignalMask;
    internal ulong ClearTidAddress;
    internal ulong RobustListHead;
    internal ulong RobustListLength;
    internal ulong ReturnValue;
    internal ulong WaitObject;
    internal SystemCallCpuContext* CpuContext;
}

[StructLayout(LayoutKind.Sequential)]
internal struct LinuxCloneArguments
{
    internal ulong Flags;
    internal ulong PidFileDescriptor;
    internal ulong ChildTid;
    internal ulong ParentTid;
    internal ulong ExitSignal;
    internal ulong Stack;
    internal ulong StackSize;
    internal ulong Tls;
    internal ulong SetTid;
    internal ulong SetTidSize;
    internal ulong Cgroup;
}

[StructLayout(LayoutKind.Sequential)]
internal struct RobustListHead64
{
    internal ulong Next;
    internal long FutexOffset;
    internal ulong Pending;
}

internal static unsafe class UserThreadRuntime
{
    internal const int MaximumThreadsPerProcess = 16;
    internal const ulong MinimumStackBytes = 64UL * 1024UL;
    internal const ulong StackGuardBytes = 4096UL;

    private const ulong CloneVm = 0x00000100UL;
    private const ulong CloneFs = 0x00000200UL;
    private const ulong CloneFiles = 0x00000400UL;
    private const ulong CloneSighand = 0x00000800UL;
    private const ulong CloneThread = 0x00010000UL;
    private const ulong CloneSysvsem = 0x00040000UL;
    private const ulong CloneSetTls = 0x00080000UL;
    private const ulong CloneParentSetTid = 0x00100000UL;
    private const ulong CloneChildClearTid = 0x00200000UL;
    private const ulong CloneDetached = 0x00400000UL;
    private const ulong CloneChildSetTid = 0x01000000UL;
    private const ulong RequiredThreadFlags = CloneVm | CloneFs | CloneFiles |
        CloneSighand | CloneThread | CloneSysvsem;
    private const ulong OptionalThreadFlags = CloneSetTls | CloneParentSetTid |
        CloneChildClearTid | CloneDetached | CloneChildSetTid;
    private const uint FutexOwnerDied = 0x40000000U;
    private const uint FutexWaiters = 0x80000000U;
    private const uint FutexTidMask = 0x3FFFFFFFU;
    private const int MaximumRobustNodes = 64;

    private static uint s_nextThreadId = 0x10000U;

    internal static bool NativeSchedulerReady => ProtectedExecution.IsInitialized &&
        Kernel.IsNativeServiceSchedulerReady;
    internal static bool NativeExecutionReady => NativeSchedulerReady &&
        Kernel.IsPreemptiveSchedulingActive;

    internal static void InitializeProcess(UserProcess* process, ulong reusableTableAddress)
    {
        if (process == null) return;
        UserThreadRecord* table = reusableTableAddress == 0
            ? (UserThreadRecord*)Kernel.AllocateKernelMemory(
                (nuint)(sizeof(UserThreadRecord) * MaximumThreadsPerProcess), 16)
            : (UserThreadRecord*)reusableTableAddress;
        process->ThreadTableAddress = (ulong)table;
        process->ThreadTableBytes = table == null ? 0U : (uint)(sizeof(UserThreadRecord) * MaximumThreadsPerProcess);
        process->ThreadRuntimeGeneration++;
        if (process->ThreadRuntimeGeneration == 0) process->ThreadRuntimeGeneration = 1;
        process->NextThreadId = 0;
        process->SupervisorSchedulerSlot = -1;
        process->ProcessWaitObject = 0;
        process->TerminationRequested = 0;
        process->ThreadRuntimeReady = table == null ? (byte)0 : (byte)1;
        process->MainThreadId = 0;
        process->LiveThreadCount = 0;
        process->ThreadLimit = 1;
        if (table != null)
        {
            for (int index = 0; index < MaximumThreadsPerProcess; index++) table[index] = default;
        }
    }

    internal static void SealForRole(UserProcess* process, ushort limit)
    {
        if (process == null) return;
        if (limit == 0) limit = 1;
        if (limit > MaximumThreadsPerProcess) limit = MaximumThreadsPerProcess;
        if (process->LiveThreadCount > limit) return;
        process->ThreadLimit = limit;
    }

    internal static bool StartProcess(UserProcess* process)
    {
        if (!NativeExecutionReady || process == null || process->ThreadRuntimeReady == 0 ||
            process->ThreadTableAddress == 0 || process->State != UserProcessState.Ready) return false;
        process->SupervisorSchedulerSlot = Kernel.CurrentKernelThreadSlot;
        process->ProcessWaitObject = ((ulong)(nuint)process ^
            ((ulong)process->ThreadRuntimeGeneration << 32) ^ 0x5548524457414954UL) | 1UL;
        process->TerminationRequested = 0;
        process->ExitCode = 0;
        process->State = UserProcessState.Running;

        uint tid = AllocateThreadId();
        UserThreadRecord* record = ReserveRecord(process, tid);
        if (record == null)
        {
            process->State = UserProcessState.Faulted;
            process->ExitCode = 0xE1;
            return false;
        }
        record->UserStackBase = process->AddressSpace.StackBase;
        record->UserStackTop = process->AddressSpace.StackTop;
        record->FsBase = process->UserFsBase;
        record->State = UserThreadState.Created;
        if (!CreateSchedulerThread(process, record, process->EntryPoint, process->UserStackPointer, null))
        {
            ReleaseRecordAllocation(record);
            process->State = UserProcessState.Faulted;
            process->ExitCode = 0xE2;
            return false;
        }
        process->MainThreadId = tid;
        process->LiveThreadCount = 1;
        return true;
    }

    internal static bool StartForkedProcess(UserProcess* process, SystemCallFrame* parentFrame)
    {
        if (!NativeExecutionReady || process == null || parentFrame == null ||
            process->ThreadRuntimeReady == 0 || process->ThreadTableAddress == 0) return false;
        process->SupervisorSchedulerSlot = Kernel.CurrentKernelThreadSlot;
        process->ProcessWaitObject = ((ulong)(nuint)process ^
            ((ulong)process->ThreadRuntimeGeneration << 32) ^ 0x5548524457414954UL) | 1UL;
        process->TerminationRequested = 0;
        process->ExitCode = 0;
        process->State = UserProcessState.Running;
        uint tid = AllocateThreadId();
        UserThreadRecord* record = ReserveRecord(process, tid);
        if (record == null) return false;
        record->UserStackBase = process->AddressSpace.StackBase;
        record->UserStackTop = process->AddressSpace.StackTop;
        record->FsBase = process->UserFsBase;
        record->State = UserThreadState.Created;
        SystemCallFrame childFrame = *parentFrame;
        childFrame.Result = 0;
        if (!CreateSchedulerThread(process, record, parentFrame->UserInstructionPointer,
            parentFrame->UserStackPointer, &childFrame))
        {
            ReleaseRecordAllocation(record);
            return false;
        }
        process->MainThreadId = tid;
        process->LiveThreadCount = 1;
        return true;
    }

    internal static void ResetCurrentForExec(UserProcess* process)
    {
        UserThreadRecord* record = CurrentRecord(process);
        if (process == null || record == null) return;
        record->UserStackBase = process->AddressSpace.StackBase;
        record->UserStackTop = process->AddressSpace.StackTop;
        record->FsBase = process->UserFsBase;
        record->ClearTidAddress = 0;
        record->RobustListHead = 0;
        record->RobustListLength = 0;
        record->WaitObject = 0;
        record->TerminationRequested = 0;
        if (record->CpuContext != null)
        {
            record->CpuContext->ResumeInstructionPointer = process->EntryPoint;
            record->CpuContext->ResumeStackPointer = process->UserStackPointer;
        }
    }

    internal static long Clone(UserProcess* process, SystemCallFrame* frame)
    {
        if (process == null || frame == null) return -22;
        if (!ChromiumSyscallPolicy.IsAllowed(process, 56)) return -1;
        return CloneCore(process, frame, frame->Argument1, frame->Argument2,
            frame->Argument3, frame->Argument4, frame->Argument5);
    }

    internal static long Clone3(UserProcess* process, SystemCallFrame* frame)
    {
        if (process == null || frame == null || frame->Argument2 < 64 ||
            frame->Argument2 > (ulong)sizeof(LinuxCloneArguments)) return -22;
        LinuxCloneArguments arguments = default;
        nuint copy = (nuint)frame->Argument2;
        if (!UserMemoryAccess.CopyFromUser(process, &arguments, frame->Argument1, copy)) return -14;
        if (arguments.PidFileDescriptor != 0 || arguments.ExitSignal != 0 || arguments.SetTid != 0 ||
            arguments.SetTidSize != 0 || arguments.Cgroup != 0 || arguments.StackSize < MinimumStackBytes ||
            arguments.Stack + arguments.StackSize < arguments.Stack) return -95;
        if (!ChromiumSyscallPolicy.IsAllowed(process, 435)) return -1;
        ulong childStack = arguments.Stack + arguments.StackSize;
        return CloneCore(process, frame, arguments.Flags, childStack,
            arguments.ParentTid, arguments.ChildTid, arguments.Tls);
    }

    private static long CloneCore(UserProcess* process, SystemCallFrame* frame, ulong flags,
        ulong childStack, ulong parentTidAddress, ulong childTidAddress, ulong tls)
    {
        if (!NativeExecutionReady ||
            !ChromiumSandboxManager.HasCapability(process, ProcessCapability.ThreadCreate)) return -1;
        if ((flags & RequiredThreadFlags) != RequiredThreadFlags ||
            (flags & ~(RequiredThreadFlags | OptionalThreadFlags)) != 0) return -95;
        if (process->TerminationRequested != 0 || process->State != UserProcessState.Running) return -11;
        if (process->LiveThreadCount >= process->ThreadLimit ||
            process->LiveThreadCount >= MaximumThreadsPerProcess) return -11;
        if ((childStack & 0xFUL) != 0 || childStack < MinimumStackBytes + StackGuardBytes) return -22;
        ulong stackBase = childStack - MinimumStackBytes;
        if (!UserAddressSpaceManager.IsMapped(process, stackBase, (nuint)MinimumStackBytes, true) ||
            UserAddressSpaceManager.IsMapped(process, stackBase - StackGuardBytes, 1, false) ||
            StackOverlaps(process, stackBase, childStack)) return -12;
        if ((flags & CloneSetTls) != 0 && tls != 0 && !UserPointerValidator.IsRangeValid(tls, 0)) return -22;
        if ((flags & CloneParentSetTid) != 0 &&
            !UserAddressSpaceManager.IsMapped(process, parentTidAddress, 4, true)) return -14;
        if (((flags & CloneChildSetTid) != 0 || (flags & CloneChildClearTid) != 0) &&
            !UserAddressSpaceManager.IsMapped(process, childTidAddress, 4, true)) return -14;

        uint tid = AllocateThreadId();
        UserThreadRecord* record = ReserveRecord(process, tid);
        if (record == null) return -11;
        record->UserStackBase = stackBase;
        record->UserStackTop = childStack;
        record->FsBase = (flags & CloneSetTls) != 0 ? tls : GetCurrentFsBase(process);
        record->ClearTidAddress = (flags & CloneChildClearTid) != 0 ? childTidAddress : 0;
        record->Detached = (flags & CloneDetached) != 0 ? (byte)1 : (byte)0;
        record->State = UserThreadState.Created;

        if ((flags & CloneChildSetTid) != 0 &&
            !UserAddressSpaceManager.WriteUserUInt32(process, childTidAddress, tid))
        {
            ReleaseRecordAllocation(record);
            return -14;
        }
        if (!CreateSchedulerThread(process, record, frame->UserInstructionPointer, childStack, frame))
        {
            if ((flags & CloneChildSetTid) != 0)
                UserAddressSpaceManager.WriteUserUInt32(process, childTidAddress, 0);
            ReleaseRecordAllocation(record);
            return -11;
        }
        if ((flags & CloneParentSetTid) != 0 &&
            !UserAddressSpaceManager.WriteUserUInt32(process, parentTidAddress, tid))
        {
            Kernel.RequestUserSchedulerThreadTermination(record->SchedulerSlot,
                process->ProcessId, process->ThreadRuntimeGeneration);
            if ((flags & CloneChildSetTid) != 0)
                UserAddressSpaceManager.WriteUserUInt32(process, childTidAddress, 0);
            ReleaseRecordAllocation(record);
            return -14;
        }
        process->LiveThreadCount++;
        return tid;
    }

    internal static uint GetCurrentThreadId(UserProcess* process)
    {
        UserThreadRecord* record = CurrentRecord(process);
        return record != null ? record->ThreadId : process == null ? 0U : process->MainThreadId;
    }

    internal static long SetTidAddress(UserProcess* process, ulong address)
    {
        UserThreadRecord* record = CurrentRecord(process);
        if (record == null)
        {
            if (process == null) return -22;
            return process->MainThreadId;
        }
        if (address != 0 && !UserAddressSpaceManager.IsMapped(process, address, 4, true)) return -14;
        record->ClearTidAddress = address;
        return record->ThreadId;
    }

    internal static long SetRobustList(UserProcess* process, ulong head, ulong length)
    {
        if (length != (ulong)sizeof(RobustListHead64)) return -22;
        UserThreadRecord* record = CurrentRecord(process);
        if (record == null) return -38;
        if (head != 0 && !UserAddressSpaceManager.IsMapped(process, head, (nuint)sizeof(RobustListHead64), true))
            return -14;
        record->RobustListHead = head;
        record->RobustListLength = length;
        return 0;
    }

    internal static long GetRobustList(UserProcess* process, long tid, ulong headPointer, ulong lengthPointer)
    {
        if (process == null || headPointer == 0 || lengthPointer == 0) return -22;
        UserThreadRecord* record = tid == 0 ? CurrentRecord(process) : FindByTid(process, (uint)tid);
        if (record == null) return -3;
        ulong head = record->RobustListHead;
        ulong length = (ulong)sizeof(RobustListHead64);
        if (!UserAddressSpaceManager.WriteUserUInt64(process, headPointer, head) ||
            !UserAddressSpaceManager.WriteUserUInt64(process, lengthPointer, length)) return -14;
        return 0;
    }

    internal static long SetFsBase(UserProcess* process, ulong value)
    {
        if (value != 0 && !UserPointerValidator.IsRangeValid(value, 0)) return -22;
        UserThreadRecord* record = CurrentRecord(process);
        if (record == null)
        {
            if (process == null) return -22;
            process->UserFsBase = value;
        }
        else
        {
            record->FsBase = value;
            Kernel.SetCurrentUserThreadFsBase(value);
        }
        Kernel.WriteModelSpecificRegister(0xC0000100U, value);
        return 0;
    }

    internal static ulong GetCurrentFsBase(UserProcess* process)
    {
        UserThreadRecord* record = CurrentRecord(process);
        return record != null ? record->FsBase : process == null ? 0 : process->UserFsBase;
    }

    internal static long ExitCurrent(UserProcess* process, ulong code, bool exitGroup)
    {
        if (process == null) return -22;
        UserThreadRecord* current = CurrentRecord(process);
        if (current == null)
        {
            process->ExitCode = (byte)code;
            process->State = UserProcessState.Exited;
            return process->ExitCode;
        }
        if (current->State == UserThreadState.Exiting || current->State == UserThreadState.Exited)
            return process->ExitCode;

        if (exitGroup)
        {
            BeginProcessTermination(process, (byte)code, false, current);
        }
        else
        {
            CleanupThread(process, current, false);
            current->State = UserThreadState.Exiting;
            current->TerminationRequested = 1;
            if (process->LiveThreadCount != 0) process->LiveThreadCount--;
            if (current->ThreadId == process->MainThreadId) process->ExitCode = (byte)code;
            if (process->LiveThreadCount == 0)
                FinalizeProcess(process, process->ExitCode == 0 ? (byte)code : process->ExitCode, false, false);
        }
        PrepareCurrentThreadExitContext(process, current);
        return (long)(byte)code;
    }

    internal static void FaultCurrent(UserProcess* process, byte exitCode)
    {
        if (process == null) return;
        UserThreadRecord* current = CurrentRecord(process);
        BeginProcessTermination(process, exitCode, true, current);
        if (current != null) PrepareCurrentThreadExitContext(process, current);
    }

    internal static bool TerminateProcess(UserProcess* process, byte exitCode)
    {
        if (process == null || process->State != UserProcessState.Running || process->ThreadRuntimeReady == 0)
            return false;
        BeginProcessTermination(process, exitCode, false, null);
        return true;
    }

    internal static bool ShouldExitCurrent(UserProcess* process)
    {
        UserThreadRecord* record = CurrentRecord(process);
        return record != null && (record->TerminationRequested != 0 ||
            record->State == UserThreadState.Exiting || record->State == UserThreadState.Faulted);
    }

    internal static SystemCallCpuContext* CurrentCpuContext()
    {
        ulong address = Kernel.CurrentUserSystemCallContextAddress;
        return address == 0 ? null : (SystemCallCpuContext*)address;
    }

    internal static UserThreadRecord* CurrentRecord(UserProcess* process)
    {
        if (process == null || Kernel.CurrentUserProcessAddress != (ulong)process) return null;
        ulong address = Kernel.CurrentUserThreadRecordAddress;
        if (address == 0) return null;
        UserThreadRecord* record = (UserThreadRecord*)address;
        if (record->Used == 0 || record->Generation != process->ThreadRuntimeGeneration) return null;
        return record;
    }

    [UnmanagedCallersOnly]
    internal static void CompleteCurrentExitAndPark()
    {
        UserProcess* process = (UserProcess*)Kernel.CurrentUserProcessAddress;
        UserThreadRecord* record = process == null ? null : CurrentRecord(process);
        SystemCallCpuContext* context = null;
        int supervisorSlot = -1;
        bool signalSupervisor = false;
        if (record != null)
        {
            context = record->CpuContext;
            record->CpuContext = null;
            record->State = UserThreadState.Exited;
            record->SchedulerSlot = -1;
            // pthread join synchronization is provided by clear_child_tid and
            // the userspace TCB. The kernel record can therefore be recycled
            // immediately after architectural teardown completes.
            *record = default;
        }
        if (process != null)
        {
            if (process->TerminationRequested != 0) process->LiveThreadCount = 0;
            signalSupervisor = process->LiveThreadCount == 0 &&
                (process->State == UserProcessState.Exited || process->State == UserProcessState.Faulted);
            supervisorSlot = process->SupervisorSchedulerSlot;
        }
        ProtectedExecution.ClearScheduledUserContext();
        if (context != null)
        {
            if (context->KernelFxState != null) Kernel.FreeKernelMemory(context->KernelFxState);
            if (context->UserFxState != null) Kernel.FreeKernelMemory(context->UserFxState);
            Kernel.FreeKernelMemory(context);
        }
        // The supervisor is made runnable only after the last executing user
        // thread has stopped using its syscall/FPU context. Interrupts remain
        // disabled until the scheduler marks this slot Terminated below.
        if (signalSupervisor && supervisorSlot >= 0) Kernel.WakeKernelThread(supervisorSlot);
        Kernel.TerminateCurrentUserSchedulerThreadAndPark();
    }

    internal static void ReleaseProcess(UserProcess* process)
    {
        if (process == null || process->ThreadTableAddress == 0) return;
        UserThreadRecord* table = (UserThreadRecord*)process->ThreadTableAddress;
        for (int index = 0; index < MaximumThreadsPerProcess; index++)
        {
            UserThreadRecord* record = &table[index];
            if (record->Used == 0) continue;
            UserFutexManager.CancelThread(process, record->ThreadId, record->SchedulerSlot);
            if (record->CpuContext != null)
            {
                if (record->CpuContext->KernelFxState != null)
                    Kernel.FreeKernelMemory(record->CpuContext->KernelFxState);
                if (record->CpuContext->UserFxState != null)
                    Kernel.FreeKernelMemory(record->CpuContext->UserFxState);
                Kernel.FreeKernelMemory(record->CpuContext);
            }
            *record = default;
        }
        process->LiveThreadCount = 0;
        process->MainThreadId = 0;
        process->SupervisorSchedulerSlot = -1;
        process->ProcessWaitObject = 0;
        process->TerminationRequested = 0;
    }

    private static bool CreateSchedulerThread(UserProcess* process, UserThreadRecord* record,
        ulong entry, ulong stackPointer, SystemCallFrame* parentFrame)
    {
        SystemCallCpuContext* context = ProtectedExecution.AllocateUserThreadContext(process);
        if (context == null) return false;
        record->CpuContext = context;
        int schedulerSlot = Kernel.CreateUserSchedulerThread(
            process->AddressSpace.PageTablePhysicalAddress, (ulong)process, (ulong)record,
            (ulong)context, record->ThreadId, entry, stackPointer, record->FsBase,
            parentFrame, out ulong kernelStackTop, out byte* userFxState);
        if (schedulerSlot < 0)
        {
            if (context->KernelFxState != null) Kernel.FreeKernelMemory(context->KernelFxState);
            if (context->UserFxState != null) Kernel.FreeKernelMemory(context->UserFxState);
            Kernel.FreeKernelMemory(context);
            record->CpuContext = null;
            return false;
        }
        record->SchedulerSlot = schedulerSlot;
        record->State = UserThreadState.Ready;
        ProtectedExecution.CompleteUserThreadContext(context, process, kernelStackTop, userFxState);
        return true;
    }

    private static void PrepareCurrentThreadExitContext(UserProcess* process, UserThreadRecord* record)
    {
        if (process == null || record == null || record->CpuContext == null) return;
        record->CpuContext->ExitCode = process->ExitCode;
        record->CpuContext->ResumeInstructionPointer = ProtectedExecution.UserThreadExitTrampolineAddress;
        record->CpuContext->ResumeStackPointer = Kernel.CurrentKernelEntryStack;
    }

    private static void BeginProcessTermination(UserProcess* process, byte exitCode,
        bool faulted, UserThreadRecord* current)
    {
        if (process == null) return;
        if (process->TerminationRequested == 0)
        {
            process->TerminationRequested = 1;
            process->ExitCode = exitCode;
        }
        UserThreadRecord* table = (UserThreadRecord*)process->ThreadTableAddress;
        if (table != null)
        {
            for (int index = 0; index < MaximumThreadsPerProcess; index++)
            {
                UserThreadRecord* record = &table[index];
                if (record->Used == 0 || record->State == UserThreadState.Exited ||
                    record->State == UserThreadState.Faulted) continue;
                CleanupThread(process, record, faulted);
                record->TerminationRequested = 1;
                record->State = record == current
                    ? (faulted ? UserThreadState.Faulted : UserThreadState.Exiting)
                    : (faulted ? UserThreadState.Faulted : UserThreadState.Exited);
                if (record != current && record->SchedulerSlot >= 0)
                {
                    Kernel.RequestUserSchedulerThreadTermination(record->SchedulerSlot,
                        process->ProcessId, process->ThreadRuntimeGeneration);
                    record->SchedulerSlot = -1;
                }
            }
        }
        process->LiveThreadCount = current == null ? (ushort)0 : (ushort)1;
        FinalizeProcess(process, exitCode, faulted, current == null);
    }

    private static void FinalizeProcess(UserProcess* process, byte exitCode, bool faulted,
        bool signalSupervisor)
    {
        if (process == null) return;
        process->ExitCode = exitCode;
        process->State = faulted ? UserProcessState.Faulted : UserProcessState.Exited;
        UserDescriptorTable.CloseAll(process);
        ChromiumCompatibilityRuntime.ReleaseProcess(process);
        IpcManager.CloseProcessPorts(process->ProcessId);
        LinuxProcessRuntime.OnProcessExit(process);
        // External termination has no executing target thread and may signal
        // immediately. In-process exit and faults defer the wake until the
        // current thread reaches CompleteCurrentExitAndPark.
        if (signalSupervisor && process->SupervisorSchedulerSlot >= 0)
            Kernel.WakeKernelThread(process->SupervisorSchedulerSlot);
    }

    private static void CleanupThread(UserProcess* process, UserThreadRecord* record, bool faulted)
    {
        if (process == null || record == null || record->Used == 0) return;
        RobustFutexCleanup(process, record);
        if (record->ClearTidAddress != 0)
        {
            UserAddressSpaceManager.WriteUserUInt32(process, record->ClearTidAddress, 0);
            UserFutexManager.Wake(process, record->ClearTidAddress, 1, 0xFFFFFFFFU);
            record->ClearTidAddress = 0;
        }
        UserFutexManager.CancelThread(process, record->ThreadId, record->SchedulerSlot);
        if (faulted) record->State = UserThreadState.Faulted;
    }

    private static void RobustFutexCleanup(UserProcess* process, UserThreadRecord* record)
    {
        if (record->RobustListHead == 0 || record->RobustListLength != (ulong)sizeof(RobustListHead64)) return;
        RobustListHead64 head;
        if (!UserAddressSpaceManager.ReadUserBytes(process, record->RobustListHead,
            (byte*)&head, (nuint)sizeof(RobustListHead64))) return;
        ulong node = head.Next;
        int visited = 0;
        while (node != 0 && node != record->RobustListHead && visited++ < MaximumRobustNodes)
        {
            if (!MarkRobustOwnerDied(process, record, node, head.FutexOffset)) break;
            if (!UserAddressSpaceManager.ReadUserUInt64(process, node, out node)) break;
        }
        if (head.Pending != 0 && head.Pending != record->RobustListHead)
            MarkRobustOwnerDied(process, record, head.Pending, head.FutexOffset);
        record->RobustListHead = 0;
        record->RobustListLength = 0;
    }

    private static bool MarkRobustOwnerDied(UserProcess* process, UserThreadRecord* record,
        ulong node, long futexOffset)
    {
        ulong futexAddress;
        if (futexOffset >= 0)
        {
            if (node > ulong.MaxValue - (ulong)futexOffset) return false;
            futexAddress = node + (ulong)futexOffset;
        }
        else
        {
            ulong magnitude = (ulong)(-futexOffset);
            if (node < magnitude) return false;
            futexAddress = node - magnitude;
        }
        if ((futexAddress & 3UL) != 0 ||
            !UserAddressSpaceManager.ReadUserUInt32(process, futexAddress, out uint current)) return false;
        if ((current & FutexTidMask) != record->ThreadId) return true;
        uint updated = (current & FutexWaiters) | FutexOwnerDied;
        if (!UserAddressSpaceManager.WriteUserUInt32(process, futexAddress, updated)) return false;
        UserFutexManager.Wake(process, futexAddress, 1, 0xFFFFFFFFU);
        return true;
    }

    private static UserThreadRecord* ReserveRecord(UserProcess* process, uint tid)
    {
        if (process == null || process->ThreadTableAddress == 0) return null;
        UserThreadRecord* table = (UserThreadRecord*)process->ThreadTableAddress;
        for (int index = 0; index < MaximumThreadsPerProcess; index++)
        {
            UserThreadRecord* record = &table[index];
            if (record->Used != 0) continue;
            *record = default;
            record->Used = 1;
            record->State = UserThreadState.Created;
            record->ThreadId = tid;
            record->Generation = process->ThreadRuntimeGeneration;
            record->SchedulerSlot = -1;
            return record;
        }
        return null;
    }

    private static void ReleaseRecordAllocation(UserThreadRecord* record)
    {
        if (record == null) return;
        if (record->CpuContext != null)
        {
            if (record->CpuContext->KernelFxState != null)
                Kernel.FreeKernelMemory(record->CpuContext->KernelFxState);
            if (record->CpuContext->UserFxState != null)
                Kernel.FreeKernelMemory(record->CpuContext->UserFxState);
            Kernel.FreeKernelMemory(record->CpuContext);
        }
        *record = default;
    }

    private static UserThreadRecord* FindByTid(UserProcess* process, uint tid)
    {
        if (process == null || tid == 0 || process->ThreadTableAddress == 0) return null;
        UserThreadRecord* table = (UserThreadRecord*)process->ThreadTableAddress;
        for (int index = 0; index < MaximumThreadsPerProcess; index++)
        {
            UserThreadRecord* record = &table[index];
            if (record->Used != 0 && record->ThreadId == tid &&
                record->Generation == process->ThreadRuntimeGeneration) return record;
        }
        return null;
    }

    private static bool StackOverlaps(UserProcess* process, ulong start, ulong end)
    {
        if (process == null || process->ThreadTableAddress == 0) return true;
        UserThreadRecord* table = (UserThreadRecord*)process->ThreadTableAddress;
        for (int index = 0; index < MaximumThreadsPerProcess; index++)
        {
            UserThreadRecord* record = &table[index];
            if (record->Used == 0 || record->UserStackTop <= record->UserStackBase) continue;
            if (start < record->UserStackTop && end > record->UserStackBase) return true;
        }
        return false;
    }

    private static uint AllocateThreadId()
    {
        ulong flags = Kernel.EnterSchedulerCritical();
        uint value = s_nextThreadId++;
        if (s_nextThreadId < 0x10000U) s_nextThreadId = 0x10000U;
        Kernel.ExitSchedulerCritical(flags);
        return value;
    }
}

[StructLayout(LayoutKind.Sequential)]
internal struct FutexWaitRecord
{
    internal byte Used;
    internal byte Woken;
    internal ushort Reserved;
    internal int ProcessId;
    internal uint ThreadId;
    internal int SchedulerSlot;
    internal uint BitSet;
    internal ulong Address;
    internal ulong WaitObject;
    internal ulong DeadlineTick;
}

internal static unsafe class UserFutexManager
{
    private const int MaximumWaiters = 64;
    private static FutexWaitRecord* s_waiters;
    private static ulong s_nextWaitObject = 0x4655544558000001UL;

    private static bool EnsureInitialized()
    {
        if (s_waiters != null) return true;
        s_waiters = (FutexWaitRecord*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(FutexWaitRecord) * MaximumWaiters), 16);
        if (s_waiters == null) return false;
        for (int index = 0; index < MaximumWaiters; index++) s_waiters[index] = default;
        return true;
    }

    internal static long Wait(UserProcess* process, ulong address, uint expected,
        ulong timeoutPointer, uint bitSet, bool absoluteTimeout)
    {
        _ = absoluteTimeout;
        if (!UserThreadRuntime.NativeExecutionReady || process == null || (address & 3UL) != 0) return -38;
        if (!UserAddressSpaceManager.ReadUserUInt32(process, address, out uint value)) return -14;
        if (value != expected) return -11;
        if (bitSet == 0) return -22;
        ulong deadline = 0;
        if (timeoutPointer != 0)
        {
            PosixTimespec timeout;
            if (!UserMemoryAccess.CopyFromUser(process, &timeout, timeoutPointer,
                (nuint)sizeof(PosixTimespec))) return -14;
            if (timeout.Seconds < 0 || timeout.Nanoseconds < 0 ||
                timeout.Nanoseconds >= 1000000000L || timeout.Seconds > 86400) return -22;
            ulong milliseconds = (ulong)timeout.Seconds * 1000UL +
                (ulong)(timeout.Nanoseconds + 999999L) / 1000000UL;
            if (milliseconds == 0) return -110;
            deadline = Kernel.ClockTicks + (milliseconds + 9UL) / 10UL;
        }
        if (!EnsureInitialized()) return -12;
        UserThreadRecord* thread = UserThreadRuntime.CurrentRecord(process);
        if (thread == null || thread->SchedulerSlot < 0) return -38;

        ulong critical = Kernel.EnterSchedulerCritical();
        int slot = -1;
        for (int index = 0; index < MaximumWaiters; index++)
        {
            if (s_waiters[index].Used == 0) { slot = index; break; }
        }
        if (slot < 0)
        {
            Kernel.ExitSchedulerCritical(critical);
            return -11;
        }
        FutexWaitRecord* waiter = &s_waiters[slot];
        *waiter = default;
        waiter->Used = 1;
        waiter->ProcessId = process->ProcessId;
        waiter->ThreadId = thread->ThreadId;
        waiter->SchedulerSlot = thread->SchedulerSlot;
        waiter->Address = address;
        waiter->BitSet = bitSet;
        waiter->DeadlineTick = deadline;
        waiter->WaitObject = s_nextWaitObject++ | 1UL;
        thread->WaitObject = waiter->WaitObject;
        if (deadline == 0)
            Kernel.MarkCurrentThreadBlocked(waiter->WaitObject);
        else
            Kernel.MarkCurrentThreadBlockedUntil(waiter->WaitObject, deadline);
        Kernel.ExitSchedulerCritical(critical);

        Kernel.EnableInterrupts();
        Kernel.ParkCurrentThread();
        Kernel.DisableInterrupts();

        bool woken;
        critical = Kernel.EnterSchedulerCritical();
        woken = waiter->Woken != 0;
        *waiter = default;
        thread->WaitObject = 0;
        Kernel.ExitSchedulerCritical(critical);
        return woken ? 0 : -110;
    }

    internal static int Wake(UserProcess* process, ulong address, int maximum, uint bitSet)
    {
        if (process == null || maximum <= 0 || s_waiters == null) return 0;
        ulong critical = Kernel.EnterSchedulerCritical();
        int count = 0;
        for (int index = 0; index < MaximumWaiters && count < maximum; index++)
        {
            FutexWaitRecord* waiter = &s_waiters[index];
            if (waiter->Used == 0 || waiter->ProcessId != process->ProcessId ||
                waiter->Address != address || (waiter->BitSet & bitSet) == 0) continue;
            if (Kernel.WakeKernelThread(waiter->SchedulerSlot))
            {
                waiter->Woken = 1;
                count++;
            }
        }
        Kernel.ExitSchedulerCritical(critical);
        return count;
    }

    internal static void CancelThread(UserProcess* process, uint threadId, int schedulerSlot)
    {
        if (process == null || s_waiters == null) return;
        ulong critical = Kernel.EnterSchedulerCritical();
        for (int index = 0; index < MaximumWaiters; index++)
        {
            FutexWaitRecord* waiter = &s_waiters[index];
            if (waiter->Used != 0 && waiter->ProcessId == process->ProcessId &&
                (waiter->ThreadId == threadId || waiter->SchedulerSlot == schedulerSlot))
                *waiter = default;
        }
        Kernel.ExitSchedulerCritical(critical);
    }
}
