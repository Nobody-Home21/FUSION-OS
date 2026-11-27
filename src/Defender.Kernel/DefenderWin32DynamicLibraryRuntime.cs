using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderWin32ModuleRecord
{
    internal int ProcessId;
    internal uint ReferenceCount;
    internal ulong BaseAddress;
    internal uint ImageBytes;
    internal uint ExportRva;
    internal uint ExportBytes;
    internal uint InitializationOrder; // occupies pre-existing 4-byte alignment padding; record stays 104 bytes
    internal ulong AttachThunk;
    internal fixed byte Name[64];
}

[StructLayout(LayoutKind.Sequential, Size = 256 * 104)]
internal unsafe struct DefenderWin32ModuleStorage
{
    internal fixed byte Bytes[256 * 104];
}

internal static unsafe class DefenderWin32DynamicLibraryRuntime
{
    private const int MaximumModules = 256;
    private const int ModuleRecordBytes = 104;
    private const int MaximumLibraryBytes = 48 * 1024 * 1024;
    private const int MaximumForwardDepth = 8;
    private static DefenderWin32ModuleStorage s_storage;
    private static KernelMutex s_mutex;

    internal static void ReleaseProcess(UserProcess* process)
    {
        if (process == null) return;
        s_mutex.Acquire();
        fixed (byte* bytes = s_storage.Bytes)
        {
            for (int index = 0; index < MaximumModules; index++)
            {
                DefenderWin32ModuleRecord* record = (DefenderWin32ModuleRecord*)(bytes + index * ModuleRecordBytes);
                if (record->ProcessId == process->ProcessId) *record = default;
            }
        }
        s_mutex.Release();
    }

    internal static ulong LoadLibrary(UserProcess* process, DefenderWin32ProcessState* state,
        byte* imagePath, int imagePathLength, byte* libraryName, int libraryNameLength, int depth)
    {
        if (process == null || state == null || libraryName == null || libraryNameLength <= 0 ||
            libraryNameLength >= 64 || depth > MaximumForwardDepth || !SafeLibraryName(libraryName, libraryNameLength)) return 0;
        ulong builtIn = DefenderWin32SystemLibraries.FindHandle(libraryName, libraryNameLength);
        if (builtIn != 0) return builtIn;
        ulong existing = FindModuleBase(process, libraryName, libraryNameLength);
        if (existing != 0) { IncrementReference(process, existing); return existing; }

        byte* path = stackalloc byte[256];
        int pathLength = BuildLibraryPath(imagePath, imagePathLength, libraryName, libraryNameLength, path, 256, false);
        uint fileBytes, cluster; byte attributes;
        if (pathLength <= 0 || !StorageStack.GetFileInfo(path, pathLength, out fileBytes, out cluster, out attributes) ||
            (attributes & 0x10) != 0 || fileBytes < 256 || fileBytes > MaximumLibraryBytes)
        {
            pathLength = BuildLibraryPath(imagePath, imagePathLength, libraryName, libraryNameLength, path, 256, true);
            if (pathLength <= 0 || !StorageStack.GetFileInfo(path, pathLength, out fileBytes, out cluster, out attributes) ||
                (attributes & 0x10) != 0 || fileBytes < 256 || fileBytes > MaximumLibraryBytes) return 0;
        }
        byte* file = (byte*)Kernel.AllocateKernelMemory(fileBytes, 16);
        if (file == null) return 0;
        int read;
        if (!StorageStack.ReadFile(path, pathLength, file, (int)fileBytes, out read) || read != (int)fileBytes)
        { Kernel.FreeKernelMemory(file); return 0; }
        DefenderWin32PeImage image = default;
        if (!DefenderWin32PeReader.ParseLibrary(file, fileBytes, &image) || image.CliBytes != 0)
        { Kernel.FreeKernelMemory(file); return 0; }

        ulong imageBytes = DefenderWin32Loader.AlignUp(image.SizeOfImage, 4096);
        ulong loadBase = DefenderWin32Loader.AlignUp(state->VirtualCursor, 65536);
        if (loadBase == 0 || loadBase > UserPointerValidator.UserMaximum - imageBytes)
        { Kernel.FreeKernelMemory(file); return 0; }
        state->VirtualCursor = DefenderWin32Loader.AlignUp(loadBase + imageBytes, 65536);
        if (!UserAddressSpaceManager.MapZeroRange(process, loadBase, imageBytes, true, false) ||
            !DefenderWin32Loader.MapImage(process, file, fileBytes, &image, loadBase) ||
            !DefenderWin32Loader.ApplyRelocations(process, file, fileBytes, &image, loadBase))
        { Kernel.FreeKernelMemory(file); return 0; }

        DefenderWin32ModuleRecord* record = AllocateRecord(process, libraryName, libraryNameLength, loadBase,
            image.SizeOfImage, image.ExportRva, image.ExportBytes);
        if (record == null) { Kernel.FreeKernelMemory(file); return 0; }
        bool imported = DefenderWin32ImportResolver.ResolveImageImports(process, file, fileBytes, &image,
            loadBase, state, imagePath, imagePathLength, depth + 1);
        // DLL TLS executes in the DLL's attach thunk. Do not also enqueue it in
        // the EXE TLS startup list (which would invoke the same callbacks twice).
        bool tls = imported && DefenderWin32TlsRuntime.ValidateImageCallbacks(process, &image, loadBase);
        bool protectedImage = tls && DefenderWin32Loader.ApplyFinalProtections(process, file, fileBytes, &image, loadBase);
        if (protectedImage) record->AttachThunk = BuildAttachThunk(process, state, &image, loadBase);
        Kernel.FreeKernelMemory(file);
        if (!protectedImage || (image.EntryRva != 0 && record->AttachThunk == 0))
        {
            RemoveRecord(record);
            return 0;
        }
        // Dependencies receive lower initialization orders than their importers.
        // The startup trampoline calls each DLL attach once, before the EXE TLS/entry.
        if (state->DllInitializationOrder >= 0x7FFFFFFFU) { RemoveRecord(record); return 0; }
        record->InitializationOrder = ++state->DllInitializationOrder;
        return loadBase;
    }

    internal static ulong ResolveExportByName(UserProcess* process, DefenderWin32ProcessState* state,
        byte* imagePath, int imagePathLength, ulong moduleBase, byte* name, int nameLength, int depth)
    {
        DefenderWin32ModuleRecord* record = FindRecord(process, moduleBase);
        if (record == null || name == null || nameLength <= 0 || nameLength > 127) return 0;
        uint ordinalBase, functionCount, nameCount, functionsRva, namesRva, ordinalsRva;
        if (!ReadExportDirectory(process, record, out ordinalBase, out functionCount, out nameCount,
            out functionsRva, out namesRva, out ordinalsRva)) return 0;
        byte* candidate = stackalloc byte[128];
        uint limit = nameCount > 8192 ? 8192 : nameCount;
        for (uint index = 0; index < limit; index++)
        {
            uint nameRva;
            if (!UserAddressSpaceManager.ReadUserUInt32(process, moduleBase + namesRva + index * 4U, out nameRva) ||
                nameRva >= record->ImageBytes ||
                !ReadModuleAscii(process, record, nameRva, candidate, 128, out int candidateLength)) return 0;
            if (!BytesEqual(candidate, candidateLength, name, nameLength)) continue;
            ushort ordinalIndex;
            if (!ReadUserUInt16(process, moduleBase + ordinalsRva + index * 2U, out ordinalIndex) ||
                ordinalIndex >= functionCount) return 0;
            return ResolveFunctionRva(process, state, imagePath, imagePathLength, record,
                functionsRva, ordinalIndex, depth);
        }
        return 0;
    }

    internal static ulong ResolveExportByOrdinal(UserProcess* process, DefenderWin32ProcessState* state,
        byte* imagePath, int imagePathLength, ulong moduleBase, ushort ordinal, int depth)
    {
        DefenderWin32ModuleRecord* record = FindRecord(process, moduleBase);
        if (record == null) return 0;
        uint ordinalBase, functionCount, nameCount, functionsRva, namesRva, ordinalsRva;
        if (!ReadExportDirectory(process, record, out ordinalBase, out functionCount, out nameCount,
            out functionsRva, out namesRva, out ordinalsRva) || ordinal < ordinalBase) return 0;
        uint index = (uint)ordinal - ordinalBase;
        return index < functionCount ? ResolveFunctionRva(process, state, imagePath, imagePathLength,
            record, functionsRva, index, depth) : 0;
    }

    internal static ulong FindModuleBase(UserProcess* process, byte* name, int nameLength)
    {
        if (process == null || name == null || nameLength <= 0) return 0;
        s_mutex.Acquire();
        ulong result = 0;
        fixed (byte* bytes = s_storage.Bytes)
        {
            for (int index = 0; index < MaximumModules; index++)
            {
                DefenderWin32ModuleRecord* record = (DefenderWin32ModuleRecord*)(bytes + index * ModuleRecordBytes);
                if (record->ProcessId != process->ProcessId) continue;
                int storedLength = Length(record->Name, 64);
                if (EqualsIgnoreCase(record->Name, storedLength, name, nameLength)) { result = record->BaseAddress; break; }
            }
        }
        s_mutex.Release();
        return result;
    }

    // 0x80000000 marks an attach thunk already scheduled for execution. Modules
    // are never unmapped from a live process (avoids stale function-pointer UAF).
    private const uint AttachScheduled = 0x80000000U;

    internal static int CopyLoadedModuleName(UserProcess* process, ulong moduleBase,
        byte* destination, int capacity)
    {
        if (process == null || destination == null || capacity < 2) return 0;
        DefenderWin32ModuleRecord* record = FindRecord(process, moduleBase);
        if (record == null) return 0;
        int length = Length(record->Name, 64);
        if (length <= 0 || length >= capacity) return 0;
        for (int i = 0; i < length; i++) destination[i] = record->Name[i];
        destination[length] = 0;
        return length;
    }

    internal static ulong GetAttachThunk(UserProcess* process, ulong moduleBase)
    { DefenderWin32ModuleRecord* record = FindRecord(process, moduleBase); return record == null ? 0 : record->AttachThunk; }

    internal static int CollectPendingAttachThunks(UserProcess* process, DefenderWin32ProcessState* state,
        ulong* calls, int capacity)
    {
        if (process == null || state == null || calls == null || capacity < 0) return -1;
        int count = 0;
        s_mutex.Acquire();
        fixed (byte* bytes = s_storage.Bytes)
        {
            for (uint order = 1; order <= state->DllInitializationOrder; order++)
                for (int index = 0; index < MaximumModules; index++)
                {
                    DefenderWin32ModuleRecord* record = (DefenderWin32ModuleRecord*)(bytes + index * ModuleRecordBytes);
                    if (record->ProcessId != process->ProcessId ||
                        (record->InitializationOrder & ~AttachScheduled) != order ||
                        (record->InitializationOrder & AttachScheduled) != 0 || record->AttachThunk == 0) continue;
                    if (count >= capacity) { s_mutex.Release(); return -1; }
                    calls[count++] = record->AttachThunk;
                }
        }
        s_mutex.Release();
        return count;
    }

    internal static void MarkScheduledAttachThunks(UserProcess* process, ulong* calls, int count)
    {
        if (process == null || calls == null || count <= 0) return;
        s_mutex.Acquire();
        fixed (byte* bytes = s_storage.Bytes)
            for (int index = 0; index < MaximumModules; index++)
            {
                DefenderWin32ModuleRecord* record = (DefenderWin32ModuleRecord*)(bytes + index * ModuleRecordBytes);
                if (record->ProcessId != process->ProcessId || record->AttachThunk == 0) continue;
                for (int call = 0; call < count; call++)
                    if (record->AttachThunk == calls[call])
                    { record->InitializationOrder |= AttachScheduled; break; }
            }
        s_mutex.Release();
    }

    internal static ulong BuildPendingAttachThunk(UserProcess* process, DefenderWin32ProcessState* state)
    {
        if (process == null || state == null) return 0;
        ulong* calls = stackalloc ulong[MaximumModules];
        int count = CollectPendingAttachThunks(process, state, calls, MaximumModules);
        if (count <= 0) return 0;
        // 256 calls * 12 instruction bytes + prologue/epilogue fit in 4096.
        byte* code = stackalloc byte[4096];
        int cursor = 0;
        code[cursor++] = 0x48; code[cursor++] = 0x83; code[cursor++] = 0xEC; code[cursor++] = 0x28;
        for (int index = 0; index < count; index++)
        {
            if (cursor + 16 > 4096) return 0;
            code[cursor++] = 0x48; code[cursor++] = 0xB8;
            Write64(code + cursor, calls[index]); cursor += 8;
            code[cursor++] = 0xFF; code[cursor++] = 0xD0;
        }
        code[cursor++] = 0x48; code[cursor++] = 0x83; code[cursor++] = 0xC4; code[cursor++] = 0x28;
        code[cursor++] = 0xC3;
        ulong address = DefenderWin32Loader.AlignUp(state->VirtualCursor, 4096);
        if (address == 0 || address > UserPointerValidator.UserMaximum - 4096 ||
            !UserAddressSpaceManager.MapZeroRange(process, address, 4096, true, false) ||
            !UserAddressSpaceManager.WriteVirtual(process, address, code, (nuint)cursor) ||
            !UserAddressSpaceManager.ProtectRange(process, address, 4096, false, true)) return 0;
        state->VirtualCursor = address + 4096;
        MarkScheduledAttachThunks(process, calls, count);
        return address;
    }

    internal static bool FreeLibrary(UserProcess* process, ulong moduleBase)
    {
        DefenderWin32ModuleRecord* record = FindRecord(process, moduleBase);
        if (record == null) return false;
        s_mutex.Acquire();
        if (record->ReferenceCount > 1) record->ReferenceCount--;
        else *record = default;
        s_mutex.Release();
        return true;
    }

    private static ulong BuildAttachThunk(UserProcess* process, DefenderWin32ProcessState* state,
        DefenderWin32PeImage* image, ulong moduleBase)
    {
        if (process == null || state == null || image == null) return 0;
        ulong address = DefenderWin32Loader.AlignUp(state->VirtualCursor, 4096);
        if (address == 0 || address > UserPointerValidator.UserMaximum - 4096 ||
            !UserAddressSpaceManager.MapZeroRange(process, address, 4096, true, false)) return 0;
        state->VirtualCursor = address + 4096;
        byte* code = stackalloc byte[2048]; int cursor = 0;
        code[cursor++] = 0x48; code[cursor++] = 0x83; code[cursor++] = 0xEC; code[cursor++] = 0x28;
        if (image->TlsRva != 0 && image->TlsBytes >= 40)
        {
            ulong callbacks;
            if (!UserAddressSpaceManager.ReadUserUInt64(process, moduleBase + image->TlsRva + 24, out callbacks)) return 0;
            bool terminated = callbacks == 0;
            for (int index = 0; index < 32 && callbacks != 0; index++)
            {
                ulong callback;
                if (!UserAddressSpaceManager.ReadUserUInt64(process, callbacks + (ulong)index * 8UL, out callback)) return 0;
                if (callback == 0) { terminated = true; break; }
                if (!EmitCall(code, 2048, ref cursor, moduleBase, callback, 1)) return 0;
            }
            if (!terminated) return 0;
        }
        if (image->EntryRva != 0 && !EmitCall(code, 2048, ref cursor, moduleBase, moduleBase + image->EntryRva, 1)) return 0;
        if (cursor + 6 > 2048) return 0;
        code[cursor++] = 0x48; code[cursor++] = 0x83; code[cursor++] = 0xC4; code[cursor++] = 0x28;
        code[cursor++] = 0xC3;
        if (!UserAddressSpaceManager.WriteVirtual(process, address, code, (nuint)cursor) ||
            !UserAddressSpaceManager.ProtectRange(process, address, 4096, false, true)) return 0;
        return address;
    }

    private static bool EmitCall(byte* code, int capacity, ref int cursor, ulong module, ulong target, uint reason)
    {
        if (cursor + 31 > capacity) return false;
        code[cursor++] = 0x48; code[cursor++] = 0xB9; Write64(code + cursor, module); cursor += 8;
        code[cursor++] = 0xBA; Write32(code + cursor, reason); cursor += 4;
        code[cursor++] = 0x45; code[cursor++] = 0x31; code[cursor++] = 0xC0;
        code[cursor++] = 0x48; code[cursor++] = 0xB8; Write64(code + cursor, target); cursor += 8;
        code[cursor++] = 0xFF; code[cursor++] = 0xD0; return true;
    }

    private static ulong ResolveFunctionRva(UserProcess* process, DefenderWin32ProcessState* state,
        byte* imagePath, int imagePathLength, DefenderWin32ModuleRecord* record,
        uint functionsRva, uint ordinalIndex, int depth)
    {
        if (record == null || depth > MaximumForwardDepth) return 0;
        uint functionRva;
        if (!UserAddressSpaceManager.ReadUserUInt32(process,
            record->BaseAddress + functionsRva + ordinalIndex * 4U, out functionRva) || functionRva == 0) return 0;
        if (functionRva >= record->ExportRva && (ulong)functionRva < (ulong)record->ExportRva + record->ExportBytes)
        {
            byte* forwarder = stackalloc byte[160];
            if (!ReadModuleAscii(process, record, functionRva, forwarder, 160, out int forwarderLength)) return 0;
            int separator = -1;
            for (int index = 0; index < forwarderLength; index++) if (forwarder[index] == (byte)'.') separator = index;
            if (separator <= 0 || separator >= forwarderLength - 1) return 0;
            byte* dll = stackalloc byte[72]; int dllLength = 0;
            for (int index = 0; index < separator && dllLength < 67; index++) dll[dllLength++] = forwarder[index];
            if (dllLength < 4 || !EndsWithDll(dll, dllLength))
            { dll[dllLength++] = (byte)'.'; dll[dllLength++] = (byte)'D'; dll[dllLength++] = (byte)'L'; dll[dllLength++] = (byte)'L'; }
            dll[dllLength] = 0;
            ulong target = LoadLibrary(process, state, imagePath, imagePathLength, dll, dllLength, depth + 1);
            if (target == 0) return 0;
            byte* symbol = forwarder + separator + 1; int symbolLength = forwarderLength - separator - 1;
            if (DefenderWin32SystemLibraries.IsBuiltInHandle(target))
            {
                DefenderWin32Api api = default;
                bool mapped = false;
                if (symbolLength > 1 && symbol[0] == (byte)'#')
                {
                    uint ordinal = ParseUnsigned(symbol + 1, symbolLength - 1);
                    mapped = ordinal <= ushort.MaxValue &&
                        DefenderWin32SystemLibraries.TryMapOrdinal(target, (ushort)ordinal, out api);
                }
                else mapped = DefenderWin32SystemLibraries.TryMapApi(target, symbol, symbolLength, out api);
                return mapped ? DefenderWin32ImportResolver.GetOrCreateThunk(process, state, api) : 0;
            }
            if (symbolLength > 1 && symbol[0] == (byte)'#')
            {
                uint ordinal = ParseUnsigned(symbol + 1, symbolLength - 1);
                return ordinal <= ushort.MaxValue ? ResolveExportByOrdinal(process, state, imagePath, imagePathLength,
                    target, (ushort)ordinal, depth + 1) : 0;
            }
            return ResolveExportByName(process, state, imagePath, imagePathLength,
                target, symbol, symbolLength, depth + 1);
        }
        return functionRva < record->ImageBytes ? record->BaseAddress + functionRva : 0;
    }

    private static bool ReadExportDirectory(UserProcess* process, DefenderWin32ModuleRecord* record,
        out uint ordinalBase, out uint functionCount, out uint nameCount, out uint functionsRva,
        out uint namesRva, out uint ordinalsRva)
    {
        ordinalBase = functionCount = nameCount = functionsRva = namesRva = ordinalsRva = 0;
        if (record == null || record->ExportRva == 0 || record->ExportBytes < 40) return false;
        byte* directory = stackalloc byte[40];
        if (!UserAddressSpaceManager.ReadUserBytes(process, record->BaseAddress + record->ExportRva, directory, 40)) return false;
        ordinalBase = Read32(directory + 16); functionCount = Read32(directory + 20); nameCount = Read32(directory + 24);
        functionsRva = Read32(directory + 28); namesRva = Read32(directory + 32); ordinalsRva = Read32(directory + 36);
        // Every export array must lie completely within this PE module. Also reject
        // wraparound or forged RVAs before issuing user-address-space reads.
        return functionCount > 0 && functionCount <= 65536 && nameCount <= functionCount &&
            functionsRva < record->ImageBytes && (ulong)functionsRva + (ulong)functionCount * 4UL <= record->ImageBytes &&
            namesRva < record->ImageBytes && (ulong)namesRva + (ulong)nameCount * 4UL <= record->ImageBytes &&
            ordinalsRva < record->ImageBytes && (ulong)ordinalsRva + (ulong)nameCount * 2UL <= record->ImageBytes;
    }

    private static DefenderWin32ModuleRecord* AllocateRecord(UserProcess* process, byte* name, int nameLength,
        ulong loadBase, uint imageBytes, uint exportRva, uint exportBytes)
    {
        s_mutex.Acquire(); DefenderWin32ModuleRecord* result = null;
        fixed (byte* bytes = s_storage.Bytes)
        {
            for (int index = 0; index < MaximumModules; index++)
            {
                DefenderWin32ModuleRecord* record = (DefenderWin32ModuleRecord*)(bytes + index * ModuleRecordBytes);
                if (record->ProcessId != 0) continue;
                *record = default; record->ProcessId = process->ProcessId; record->ReferenceCount = 1;
                record->BaseAddress = loadBase; record->ImageBytes = imageBytes;
                record->ExportRva = exportRva; record->ExportBytes = exportBytes;
                CopyUpper(record->Name, 64, name, nameLength); result = record; break;
            }
        }
        s_mutex.Release(); return result;
    }

    private static DefenderWin32ModuleRecord* FindRecord(UserProcess* process, ulong moduleBase)
    {
        if (process == null || moduleBase == 0) return null;
        fixed (byte* bytes = s_storage.Bytes)
        {
            for (int index = 0; index < MaximumModules; index++)
            {
                DefenderWin32ModuleRecord* record = (DefenderWin32ModuleRecord*)(bytes + index * ModuleRecordBytes);
                if (record->ProcessId == process->ProcessId && record->BaseAddress == moduleBase) return record;
            }
        }
        return null;
    }

    private static void IncrementReference(UserProcess* process, ulong moduleBase)
    { DefenderWin32ModuleRecord* record = FindRecord(process, moduleBase); if (record != null && record->ReferenceCount != uint.MaxValue) record->ReferenceCount++; }
    private static void RemoveRecord(DefenderWin32ModuleRecord* record) { if (record == null) return; s_mutex.Acquire(); *record = default; s_mutex.Release(); }

    private static int BuildLibraryPath(byte* imagePath, int imagePathLength, byte* library, int libraryLength,
        byte* destination, int capacity, bool system)
    {
        int position = 0;
        if (system)
        {
            position = CopyLiteral(destination, capacity, "SYSTEM/COMPAT/WINDOWS/SYSTEM32/");
        }
        else
        {
            int slash = -1;
            for (int index = 0; index < imagePathLength; index++) if (imagePath[index] == (byte)'/') slash = index;
            for (int index = 0; index <= slash && position < capacity - 1; index++) destination[position++] = imagePath[index];
        }
        if (position + libraryLength >= capacity) return 0;
        for (int index = 0; index < libraryLength; index++) destination[position++] = library[index];
        destination[position] = 0; return position;
    }

    private static bool SafeLibraryName(byte* name, int length)
    {
        for (int index = 0; index < length; index++)
        {
            byte value = name[index];
            if (value == 0 || value == (byte)'/' || value == (byte)'\\' || value == (byte)':') return false;
            if (value == (byte)'.' && index + 1 < length && name[index + 1] == (byte)'.') return false;
        }
        return true;
    }

    private static bool ReadModuleAscii(UserProcess* process, DefenderWin32ModuleRecord* record,
        uint rva, byte* destination, int capacity, out int length)
    {
        length = 0;
        if (record == null || rva >= record->ImageBytes) return false;
        uint remaining = record->ImageBytes - rva;
        if (remaining < (uint)capacity) capacity = (int)remaining;
        return capacity >= 2 && ReadUserAscii(process, record->BaseAddress + rva, destination, capacity, out length);
    }

    private static bool ReadUserAscii(UserProcess* process, ulong address, byte* destination, int capacity, out int length)
    {
        length = 0;
        for (int index = 0; index < capacity - 1; index++)
        {
            byte value;
            if (!UserAddressSpaceManager.ReadUserBytes(process, address + (ulong)index, &value, 1)) return false;
            destination[index] = value;
            if (value == 0) { length = index; return true; }
        }
        destination[capacity - 1] = 0; return false;
    }

    private static bool ReadUserUInt16(UserProcess* process, ulong address, out ushort value)
    { byte* bytes = stackalloc byte[2]; value = 0; if (!UserAddressSpaceManager.ReadUserBytes(process, address, bytes, 2)) return false; value = (ushort)(bytes[0] | (bytes[1] << 8)); return true; }
    private static uint Read32(byte* value) => (uint)(value[0] | (value[1] << 8) | (value[2] << 16) | (value[3] << 24));
    private static void Write32(byte* value, uint number) { value[0]=(byte)number; value[1]=(byte)(number>>8); value[2]=(byte)(number>>16); value[3]=(byte)(number>>24); }
    private static void Write64(byte* value, ulong number) { Write32(value,(uint)number); Write32(value+4,(uint)(number>>32)); }
    private static uint ParseUnsigned(byte* value, int length) { uint result = 0; for (int i=0;i<length;i++){ if(value[i]<'0'||value[i]>'9') return uint.MaxValue; uint d=(uint)(value[i]-'0'); if(result>(uint.MaxValue-d)/10U)return uint.MaxValue; result=result*10U+d;} return result; }
    private static bool EndsWithDll(byte* value, int length) => length >= 4 && value[length-4] == (byte)'.' &&
        Upper(value[length-3]) == (byte)'D' && Upper(value[length-2]) == (byte)'L' && Upper(value[length-1]) == (byte)'L';
    private static byte Upper(byte value) => value >= (byte)'a' && value <= (byte)'z' ? (byte)(value - 32) : value;
    private static int Length(byte* value, int capacity) { int length=0; while(length<capacity && value[length]!=0) length++; return length; }
    private static bool BytesEqual(byte* left,int leftLength,byte* right,int rightLength){ if(leftLength!=rightLength)return false; for(int i=0;i<leftLength;i++)if(left[i]!=right[i])return false;return true; }
    private static bool EqualsIgnoreCase(byte* left,int leftLength,byte* right,int rightLength){ if(leftLength!=rightLength)return false;for(int i=0;i<leftLength;i++)if(Upper(left[i])!=Upper(right[i]))return false;return true; }
    private static void CopyUpper(byte* destination,int capacity,byte* source,int length){ int copy=length<capacity-1?length:capacity-1;for(int i=0;i<copy;i++)destination[i]=Upper(source[i]);destination[copy]=0; }
    private static int CopyLiteral(byte* destination,int capacity,string text){int position=0;fixed(char* chars=text){int length=*(int*)((byte*)chars-sizeof(int));for(int i=0;i<length&&position<capacity-1;i++)destination[position++]=(byte)chars[i];}destination[position]=0;return position;}
}
