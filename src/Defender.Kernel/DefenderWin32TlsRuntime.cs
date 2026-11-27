using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderWin32TlsProcessRecord
{
    internal int ProcessId;
    internal uint CallbackCount;
    internal fixed ulong Callback[32];
    internal fixed ulong ModuleBase[32];
}

[StructLayout(LayoutKind.Sequential, Size = UserProcessLimits.MaximumProcesses * 520)]
internal unsafe struct DefenderWin32TlsStorage
{
    internal fixed byte Bytes[UserProcessLimits.MaximumProcesses * 520];
}

internal static unsafe class DefenderWin32TlsRuntime
{
    private const int MaximumProcesses = UserProcessLimits.MaximumProcesses;
    private const int RecordBytes = 520;
    private const int MaximumCallbacks = 32;
    private const ulong StartupOffset = 16384;
    private static DefenderWin32TlsStorage s_storage;
    private static KernelMutex s_mutex;

    internal static bool ValidateImageCallbacks(UserProcess* process, DefenderWin32PeImage* image, ulong loadBase)
    {
        if (process == null || image == null) return false;
        if (image->TlsBytes == 0 && image->TlsRva == 0) return true;
        if (image->TlsRva == 0 || image->TlsBytes < 40 ||
            image->SizeOfImage < 40 || image->TlsRva > image->SizeOfImage - 40) return false;
        ulong callbackArray;
        if (!UserAddressSpaceManager.ReadUserUInt64(process, loadBase + image->TlsRva + 24, out callbackArray))
            return false;
        if (callbackArray == 0) return true;
        if (callbackArray < loadBase || callbackArray >= loadBase + image->SizeOfImage) return false;
        for (int index = 0; index < MaximumCallbacks; index++)
        {
            if (callbackArray + (ulong)index * 8UL > loadBase + image->SizeOfImage - 8) return false;
            ulong callback;
            if (!UserAddressSpaceManager.ReadUserUInt64(process, callbackArray + (ulong)index * 8UL,
                    out callback)) return false;
            if (callback == 0) return true;
            if (callback < loadBase || callback >= loadBase + image->SizeOfImage ||
                !UserAddressSpaceManager.IsMapped(process, callback, 1, false)) return false;
        }
        return false; // callbacks must be zero-terminated
    }

    internal static bool RegisterImageCallbacks(UserProcess* process, DefenderWin32PeImage* image, ulong loadBase)
    {
        if (process == null || image == null || image->TlsBytes == 0 || image->TlsRva == 0) return true;
        if (image->TlsBytes < 40 || image->SizeOfImage < 40 ||
            image->TlsRva > image->SizeOfImage - 40) return false;
        ulong callbackArray;
        if (!UserAddressSpaceManager.ReadUserUInt64(process, loadBase + image->TlsRva + 24, out callbackArray)) return false;
        if (callbackArray == 0) return true;
        DefenderWin32TlsProcessRecord* record = GetOrCreate(process);
        if (record == null) return false;
        for (int index = 0; index < MaximumCallbacks; index++)
        {
            ulong callback;
            if (!UserAddressSpaceManager.ReadUserUInt64(process, callbackArray + (ulong)index * 8UL, out callback)) return false;
            if (callback == 0) return true;
            if (!UserAddressSpaceManager.IsMapped(process, callback, 1, false) || record->CallbackCount >= MaximumCallbacks) return false;
            int slot = (int)record->CallbackCount++;
            record->Callback[slot] = callback;
            record->ModuleBase[slot] = loadBase;
        }
        return false;
    }

    internal static ulong BuildStartupTrampoline(UserProcess* process, DefenderWin32ProcessState* state, ulong entryPoint)
    {
        if (process == null || state == null || entryPoint == 0) return 0;
        DefenderWin32TlsProcessRecord* record = Find(process);
        ulong* dllCalls = stackalloc ulong[256];
        int dllCount = DefenderWin32DynamicLibraryRuntime.CollectPendingAttachThunks(
            process, state, dllCalls, 256);
        if (dllCount < 0) return 0;
        if (dllCount == 0 && (record == null || record->CallbackCount == 0)) return entryPoint;
        byte* code = stackalloc byte[6144]; int cursor = 0;
        Emit4(code, ref cursor, 0x48, 0x83, 0xEC, 0x28); // sub rsp,40 - shadow space and alignment
        for (int index = 0; index < dllCount; index++)
        {
            if (cursor + 16 >= 6144) return 0;
            Emit2(code, ref cursor, 0x48, 0xB8); Write64(code + cursor, dllCalls[index]); cursor += 8;
            Emit2(code, ref cursor, 0xFF, 0xD0);
        }
        for (uint index = 0; record != null && index < record->CallbackCount; index++)
        {
            Emit2(code, ref cursor, 0x48, 0xB9); Write64(code + cursor, record->ModuleBase[(int)index]); cursor += 8;
            code[cursor++] = 0xBA; Write32(code + cursor, 1); cursor += 4;
            Emit3(code, ref cursor, 0x45, 0x31, 0xC0); // xor r8d,r8d
            Emit2(code, ref cursor, 0x48, 0xB8); Write64(code + cursor, record->Callback[(int)index]); cursor += 8;
            Emit2(code, ref cursor, 0xFF, 0xD0); // call rax
            if (cursor > 6064) return 0;
        }
        Emit4(code, ref cursor, 0x48, 0x83, 0xC4, 0x28);
        Emit2(code, ref cursor, 0x48, 0xB8); Write64(code + cursor, entryPoint); cursor += 8;
        Emit2(code, ref cursor, 0xFF, 0xE0); // jmp rax
        ulong address = state->RuntimeBase + StartupOffset;
        if (!UserAddressSpaceManager.WriteVirtual(process, address, code, (nuint)cursor)) return 0;
        DefenderWin32DynamicLibraryRuntime.MarkScheduledAttachThunks(process, dllCalls, dllCount);
        return address;
    }

    internal static void ReleaseProcess(UserProcess* process)
    {
        DefenderWin32TlsProcessRecord* record = Find(process);
        if (record == null) return; s_mutex.Acquire(); *record = default; s_mutex.Release();
    }

    private static DefenderWin32TlsProcessRecord* GetOrCreate(UserProcess* process)
    {
        DefenderWin32TlsProcessRecord* found = Find(process); if (found != null) return found;
        s_mutex.Acquire(); DefenderWin32TlsProcessRecord* result = null;
        fixed (byte* bytes = s_storage.Bytes)
        {
            for (int index=0; index<MaximumProcesses; index++)
            {
                DefenderWin32TlsProcessRecord* record=(DefenderWin32TlsProcessRecord*)(bytes+index*RecordBytes);
                if(record->ProcessId!=0)continue; *record=default; record->ProcessId=process->ProcessId; result=record; break;
            }
        }
        s_mutex.Release(); return result;
    }

    private static DefenderWin32TlsProcessRecord* Find(UserProcess* process)
    {
        if(process==null)return null; fixed(byte* bytes=s_storage.Bytes){for(int i=0;i<MaximumProcesses;i++){DefenderWin32TlsProcessRecord* r=(DefenderWin32TlsProcessRecord*)(bytes+i*RecordBytes);if(r->ProcessId==process->ProcessId)return r;}} return null;
    }
    private static void Emit2(byte* c,ref int p,byte a,byte b){c[p++]=a;c[p++]=b;}
    private static void Emit3(byte* c,ref int p,byte a,byte b,byte d){c[p++]=a;c[p++]=b;c[p++]=d;}
    private static void Emit4(byte* c,ref int p,byte a,byte b,byte d,byte e){c[p++]=a;c[p++]=b;c[p++]=d;c[p++]=e;}
    private static void Write32(byte* d,uint v){d[0]=(byte)v;d[1]=(byte)(v>>8);d[2]=(byte)(v>>16);d[3]=(byte)(v>>24);}
    private static void Write64(byte* d,ulong v){Write32(d,(uint)v);Write32(d+4,(uint)(v>>32));}
}
