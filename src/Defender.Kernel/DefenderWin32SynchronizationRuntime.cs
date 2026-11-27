using System.Runtime.InteropServices;

// First-party, single-Windows-thread Win32 synchronization bootstrap.
// TLS uses per-process bounded storage; it deliberately rejects a second
// Windows thread until per-thread TEB/TLS and genuine contention waits exist.
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderWin32TlsRecord
{
    internal int ProcessId;
    internal uint OwnerThreadId;
    internal ulong UsedSlots;
    internal fixed ulong Values[64];
}

[StructLayout(LayoutKind.Sequential, Size = UserProcessLimits.MaximumProcesses * 544)]
internal unsafe struct DefenderWin32ApiTlsStorage
{
    internal fixed byte Bytes[UserProcessLimits.MaximumProcesses * 544];
}

internal static unsafe class DefenderWin32SynchronizationRuntime
{
    private const int MaxProcesses = UserProcessLimits.MaximumProcesses;
    private const int RecordBytes = 544; // >= sizeof(DefenderWin32TlsRecord)
    private const uint ErrorInvalidParameter = 87;
    private const uint ErrorNotSupported = 50;
    private const uint ErrorNotEnoughMemory = 8;
    private const uint TlsOutOfIndexes = 0xFFFFFFFFU;
    private static DefenderWin32ApiTlsStorage s_storage;
    private static KernelMutex s_mutex;

    private static DefenderWin32TlsRecord* Find(UserProcess* process, bool create)
    {
        if (process == null) return null;
        DefenderWin32TlsRecord* free = null;
        fixed (byte* bytes = s_storage.Bytes)
        {
            for (int i = 0; i < MaxProcesses; i++)
            {
                DefenderWin32TlsRecord* record = (DefenderWin32TlsRecord*)(bytes + i * RecordBytes);
                if (record->ProcessId == process->ProcessId) return record;
                if (free == null && record->ProcessId == 0) free = record;
            }
        }
        if (!create || free == null) return null;
        *free = default;
        free->ProcessId = process->ProcessId;
        free->OwnerThreadId = process->MainThreadId != 0 ? process->MainThreadId : UserThreadRuntime.GetCurrentThreadId(process);
        return free;
    }

    private static bool HasMainThread(UserProcess* process, DefenderWin32ProcessState* state,
        DefenderWin32TlsRecord* record)
    {
        uint tid = UserThreadRuntime.GetCurrentThreadId(process);
        if (record == null || tid == 0 || tid != record->OwnerThreadId)
        {
            state->LastError = ErrorNotSupported;
            return false;
        }
        return true;
    }

    internal static long TlsAlloc(UserProcess* process, DefenderWin32ProcessState* state)
    {
        s_mutex.Acquire();
        DefenderWin32TlsRecord* record = Find(process, true);
        if (!HasMainThread(process, state, record))
        {
            if (record == null) state->LastError = ErrorNotEnoughMemory;
            s_mutex.Release();
            return TlsOutOfIndexes;
        }
        for (int i = 0; i < 64; i++)
        {
            ulong bit = 1UL << i;
            if ((record->UsedSlots & bit) != 0) continue;
            record->UsedSlots |= bit;
            record->Values[i] = 0;
            s_mutex.Release();
            return i;
        }
        state->LastError = ErrorNotEnoughMemory;
        s_mutex.Release();
        return TlsOutOfIndexes;
    }

    internal static long TlsFree(UserProcess* process, DefenderWin32ProcessState* state, uint index)
    {
        s_mutex.Acquire();
        DefenderWin32TlsRecord* record = Find(process, false);
        bool sameThread = HasMainThread(process, state, record);
        bool valid = sameThread && index < 64 &&
            (record->UsedSlots & (1UL << (int)index)) != 0;
        if (valid)
        {
            record->UsedSlots &= ~(1UL << (int)index);
            record->Values[(int)index] = 0;
        }
        else if (sameThread || record == null) state->LastError = ErrorInvalidParameter;
        s_mutex.Release();
        return valid ? 1 : 0;
    }

    internal static ulong TlsGetValue(UserProcess* process, DefenderWin32ProcessState* state, uint index)
    {
        s_mutex.Acquire();
        DefenderWin32TlsRecord* record = Find(process, false);
        bool sameThread = HasMainThread(process, state, record);
        bool valid = sameThread && index < 64 &&
            (record->UsedSlots & (1UL << (int)index)) != 0;
        ulong value = valid ? record->Values[(int)index] : 0;
        if (valid) state->LastError = 0; // Win32 TlsGetValue clears the last-error on success.
        else if (sameThread || record == null) state->LastError = ErrorInvalidParameter;
        s_mutex.Release();
        return value;
    }

    internal static long TlsSetValue(UserProcess* process, DefenderWin32ProcessState* state, uint index, ulong value)
    {
        s_mutex.Acquire();
        DefenderWin32TlsRecord* record = Find(process, false);
        bool sameThread = HasMainThread(process, state, record);
        bool valid = sameThread && index < 64 &&
            (record->UsedSlots & (1UL << (int)index)) != 0;
        if (valid) record->Values[(int)index] = value;
        else if (sameThread || record == null) state->LastError = ErrorInvalidParameter;
        s_mutex.Release();
        return valid ? 1 : 0;
    }

    internal static void ReleaseProcess(UserProcess* process)
    {
        if (process == null) return;
        s_mutex.Acquire();
        DefenderWin32TlsRecord* record = Find(process, false);
        if (record != null) *record = default;
        s_mutex.Release();
    }

    // RTL_CRITICAL_SECTION on x64: DebugInfo[0], LockCount[8], RecursionCount[12],
    // OwningThread[16], LockSemaphore[24], SpinCount[32]. User address is validated
    // before any writes; user memory is not directly dereferenced in kernel space.
    private const int CriticalBytes = 40;
    private static KernelMutex s_criticalMutex;

    internal static bool Initialize(UserProcess* process, DefenderWin32ProcessState* state,
        ulong address, uint spinCount)
    {
        if (!UserAddressSpaceManager.IsMapped(process, address, (nuint)CriticalBytes, true))
        { state->LastError = ErrorInvalidParameter; return false; }
        byte* bytes = stackalloc byte[40];
        for (int i = 0; i < 40; i++) bytes[i] = 0;
        bytes[8] = 0xFF; bytes[9] = 0xFF; bytes[10] = 0xFF; bytes[11] = 0xFF;
        for (int i = 0; i < 4; i++) bytes[32+i] = (byte)(spinCount >> (i*8));
        return UserAddressSpaceManager.WriteUserBytes(process, address, bytes, (nuint)CriticalBytes);
    }

    internal static bool Delete(UserProcess* process, DefenderWin32ProcessState* state, ulong address)
    {
        s_criticalMutex.Acquire();
        bool valid = ReadCritical(process, address, out uint count, out uint recursion, out ulong owner) &&
            owner == 0 && recursion == 0 && count == uint.MaxValue;
        if (valid)
        {
            byte* empty = stackalloc byte[40];
            for (int i = 0; i < 40; i++) empty[i] = 0;
            valid = UserAddressSpaceManager.WriteUserBytes(process, address, empty, (nuint)CriticalBytes);
        }
        if (!valid) state->LastError = ErrorInvalidParameter;
        s_criticalMutex.Release();
        return valid;
    }

    internal static bool Enter(UserProcess* process, DefenderWin32ProcessState* state, ulong address) =>
        Acquire(process, state, address, false);

    internal static bool TryEnter(UserProcess* process, DefenderWin32ProcessState* state, ulong address) =>
        Acquire(process, state, address, true);

    private static bool Acquire(UserProcess* process, DefenderWin32ProcessState* state,
        ulong address, bool nonblocking)
    {
        uint tid = UserThreadRuntime.GetCurrentThreadId(process);
        if (tid == 0) { state->LastError = ErrorNotSupported; return false; }
        s_criticalMutex.Acquire();
        if (!ReadCritical(process, address, out uint count, out uint recursion, out ulong owner))
        {
            state->LastError = ErrorInvalidParameter;
            s_criticalMutex.Release();
            return false;
        }
        if (owner != 0 && owner != tid)
        {
            // No working Windows thread wait primitive in this milestone.
            // Do not misrepresent a contended lock as acquired.
            if (!nonblocking) state->LastError = ErrorNotSupported;
            s_criticalMutex.Release();
            return false;
        }
        if (recursion == uint.MaxValue || (owner == 0 && (count != uint.MaxValue || recursion != 0)) ||
            (owner != 0 && (recursion == 0 || count != recursion - 1)))
        {
            state->LastError = ErrorInvalidParameter;
            s_criticalMutex.Release();
            return false;
        }
        ulong ownerNew = tid;
        uint recursionNew = recursion + 1;
        uint countNew = recursionNew - 1;
        bool success = UserAddressSpaceManager.WriteUserUInt64(process, address + 16, ownerNew) &&
            UserAddressSpaceManager.WriteUserUInt32(process, address + 12, recursionNew) &&
            UserAddressSpaceManager.WriteUserUInt32(process, address + 8, countNew);
        if (!success) state->LastError = ErrorInvalidParameter;
        s_criticalMutex.Release();
        return success;
    }

    internal static bool Leave(UserProcess* process, DefenderWin32ProcessState* state, ulong address)
    {
        uint tid = UserThreadRuntime.GetCurrentThreadId(process);
        s_criticalMutex.Acquire();
        if (!ReadCritical(process, address, out uint count, out uint recursion, out ulong owner) ||
            tid == 0 || owner != tid || recursion == 0 || count != recursion - 1)
        {
            state->LastError = ErrorInvalidParameter;
            s_criticalMutex.Release();
            return false;
        }
        uint remaining = recursion - 1;
        bool success = UserAddressSpaceManager.WriteUserUInt32(process, address + 12, remaining) &&
            UserAddressSpaceManager.WriteUserUInt32(process, address + 8, remaining == 0 ? uint.MaxValue : remaining - 1) &&
            (remaining != 0 || UserAddressSpaceManager.WriteUserUInt64(process, address + 16, 0));
        if (!success) state->LastError = ErrorInvalidParameter;
        s_criticalMutex.Release();
        return success;
    }

    private static bool ReadCritical(UserProcess* process, ulong address, out uint count,
        out uint recursion, out ulong owner)
    {
        count = 0; recursion = 0; owner = 0;
        return UserAddressSpaceManager.IsMapped(process, address, (nuint)CriticalBytes, true) &&
            UserAddressSpaceManager.ReadUserUInt32(process, address + 8, out count) &&
            UserAddressSpaceManager.ReadUserUInt32(process, address + 12, out recursion) &&
            UserAddressSpaceManager.ReadUserUInt64(process, address + 16, out owner);
    }
}
