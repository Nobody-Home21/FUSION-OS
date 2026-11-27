using System;
using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal struct LinuxSignalFileObject
{
    internal byte Used;
    internal byte NonBlocking;
    internal ushort References;
    internal int OwnerProcessId;
    internal ulong Mask;
}

internal static unsafe class LinuxSignalFileRuntime
{
    private const int MaximumSignalFiles = 32;
    private const ulong CloseOnExec = 0x80000UL;
    private const ulong NonBlocking = 0x800UL;
    private const ulong SupportedFlags = CloseOnExec | NonBlocking;
    private const ulong SignalSetBytes = 8;
    private const ulong SignalInfoBytes = 128;
    private static LinuxSignalFileObject* s_objects;
    private static SpinLock s_guard;

    internal static long CreateOrUpdate(UserProcess* process, long descriptor,
        ulong maskPointer, ulong maskBytes, ulong flags)
    {
        if (process == null || maskPointer == 0 || maskBytes != SignalSetBytes ||
            (flags & ~SupportedFlags) != 0 ||
            !ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc)) return -22;
        ulong mask;
        if (!UserMemoryAccess.CopyFromUser(process, &mask, maskPointer, (nuint)SignalSetBytes)) return -14;
        // SIGKILL and SIGSTOP cannot be consumed through signalfd.
        mask &= ~((1UL << (9 - 1)) | (1UL << (19 - 1)));
        if (descriptor >= 0)
        {
            if (!TryResolve(process, (int)descriptor, out LinuxSignalFileObject* existing)) return -9;
            existing->Mask = mask;
            existing->NonBlocking = (flags & NonBlocking) != 0 ? (byte)1 : (byte)0;
            UserDescriptorTable.ApplyLinuxFlags(process, (int)descriptor, flags);
            return descriptor;
        }
        if (descriptor != -1) return -22;
        EnsureStorage();
        if (s_objects == null) return -12;
        s_guard.Enter();
        int slot = -1;
        for (int index = 0; index < MaximumSignalFiles; index++)
            if (s_objects[index].Used == 0) { slot = index; break; }
        if (slot < 0) { s_guard.Exit(); return -24; }
        LinuxSignalFileObject* item = &s_objects[slot];
        *item = default;
        item->Used = 1;
        item->NonBlocking = (flags & NonBlocking) != 0 ? (byte)1 : (byte)0;
        item->References = 1;
        item->OwnerProcessId = process->ProcessId;
        item->Mask = mask;
        s_guard.Exit();
        int allocated = UserDescriptorTable.AllocateSpecial(process,
            UserDescriptorTable.SignalFlag, (uint)slot);
        if (allocated < 0)
        {
            s_guard.Enter(); *item = default; s_guard.Exit();
            return allocated;
        }
        UserDescriptorTable.ApplyLinuxFlags(process, allocated, flags);
        return allocated;
    }

    internal static long Read(UserProcess* process, int descriptor, ulong destination, ulong length)
    {
        if (length < SignalInfoBytes || !TryResolve(process, descriptor,
            out LinuxSignalFileObject* item)) return -22;
        byte* info = stackalloc byte[(int)SignalInfoBytes];
        while (true)
        {
            if (LinuxProcessRuntime.TryConsumePendingSignal(process, item->Mask, out int signal))
            {
                for (int index = 0; index < (int)SignalInfoBytes; index++) info[index] = 0;
                *(uint*)(info + 0) = (uint)signal;
                *(int*)(info + 8) = 0;
                *(uint*)(info + 12) = (uint)process->ParentProcessId;
                *(uint*)(info + 16) = process->RealUserId;
                return UserMemoryAccess.CopyToUser(process, destination, info,
                    (nuint)SignalInfoBytes) ? (long)SignalInfoBytes : -14;
            }
            if (item->NonBlocking != 0 ||
                (UserDescriptorTable.GetOpenFlags(process, descriptor) & 0x0800) != 0) return -11;
            Kernel.EnableInterrupts();
            Kernel.SleepKernelThread(1);
            Kernel.DisableInterrupts();
            if (process->State != UserProcessState.Running) return -4;
        }
    }

    internal static long Fstat(UserProcess* process, int descriptor, ulong destination)
    {
        if (!UserDescriptorTable.TryGetSpecial(process, descriptor,
            UserDescriptorTable.SignalFlag, out uint handle) || Get((int)handle) == null) return -9;
        byte* value = stackalloc byte[144];
        for (int index = 0; index < 144; index++) value[index] = 0;
        *(ulong*)(value + 0) = 1;
        *(ulong*)(value + 8) = (ulong)(descriptor + 1);
        *(ulong*)(value + 16) = 1;
        *(uint*)(value + 24) = 0x2000U | 0x180U;
        *(uint*)(value + 28) = process->EffectiveUserId;
        *(uint*)(value + 32) = process->EffectiveGroupId;
        return UserMemoryAccess.CopyToUser(process, destination, value, 144) ? 0 : -14;
    }

    internal static bool IsReadable(UserProcess* process, int handle)
    {
        LinuxSignalFileObject* item = Get(handle);
        return item != null && LinuxProcessRuntime.HasPendingSignal(process, item->Mask);
    }

    internal static bool AddReference(int handle)
    {
        LinuxSignalFileObject* item = Get(handle);
        if (item == null || item->References == ushort.MaxValue) return false;
        s_guard.Enter();
        bool valid = item->Used != 0 && item->References != ushort.MaxValue;
        if (valid) item->References++;
        s_guard.Exit();
        return valid;
    }

    internal static bool Close(int handle)
    {
        LinuxSignalFileObject* item = Get(handle);
        if (item == null) return false;
        s_guard.Enter();
        if (item->Used == 0 || item->References == 0) { s_guard.Exit(); return false; }
        item->References--;
        if (item->References == 0) *item = default;
        s_guard.Exit();
        return true;
    }

    private static bool TryResolve(UserProcess* process, int descriptor,
        out LinuxSignalFileObject* item)
    {
        item = null;
        if (!UserDescriptorTable.TryGetSpecial(process, descriptor,
            UserDescriptorTable.SignalFlag, out uint handle)) return false;
        item = Get((int)handle);
        return item != null;
    }

    private static LinuxSignalFileObject* Get(int handle)
    {
        EnsureStorage();
        return s_objects == null || handle < 0 || handle >= MaximumSignalFiles ||
            s_objects[handle].Used == 0 ? null : &s_objects[handle];
    }

    private static void EnsureStorage()
    {
        if (s_objects != null) return;
        s_guard.Enter();
        if (s_objects == null)
        {
            s_objects = (LinuxSignalFileObject*)Kernel.AllocateKernelMemory(
                (nuint)(MaximumSignalFiles * sizeof(LinuxSignalFileObject)), 16);
            if (s_objects != null)
                for (int index = 0; index < MaximumSignalFiles; index++) s_objects[index] = default;
        }
        s_guard.Exit();
    }
}
