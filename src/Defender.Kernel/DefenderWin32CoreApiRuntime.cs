// High-frequency KERNEL32/KERNELBASE API subset used by native Win64 startup.
// User memory is always validated through the process address-space manager;
// ASCII-only text conversion is intentional until a real UTF-16/UTF-8 layer exists.
internal static unsafe class DefenderWin32CoreApiRuntime
{
    private const uint ErrorInvalidFunction = 1;
    private const uint ErrorFileNotFound = 2;
    private const uint ErrorInvalidHandle = 6;
    private const uint ErrorInvalidParameter = 87;
    private const uint ErrorInsufficientBuffer = 122;
    private const uint ErrorEnvironmentVariableNotFound = 203;
    private const uint FileTypeUnknown = 0;
    private const uint FileTypeDisk = 1;
    private const uint FileTypeChar = 2;

    internal static long GetFileType(UserProcess* process, DefenderWin32ProcessState* state, ulong handle)
    {
        if (handle <= 2) { state->LastError = 0; return FileTypeChar; }
        if (DefenderWin32FileApiRuntime.HasOpenHandle(process, handle))
        { state->LastError = 0; return FileTypeDisk; }
        state->LastError = ErrorInvalidHandle;
        return FileTypeUnknown;
    }

    internal static void GetSystemInfo(UserProcess* process, DefenderWin32ProcessState* state, ulong address)
    {
        // Win64 SYSTEM_INFO: 48 bytes. dwPageSize=4096, AMD64 level 6,
        // one virtual processor until SMP scheduler topology is exported.
        byte* info = stackalloc byte[48];
        for (int i = 0; i < 48; i++) info[i] = 0;
        Put32(info, 0, 9); // PROCESSOR_ARCHITECTURE_AMD64
        Put32(info, 4, 4096);
        Put64(info, 8, 0x10000UL);
        Put64(info, 16, UserPointerValidator.UserMaximum);
        Put64(info, 24, 1);
        Put32(info, 32, 1);
        Put32(info, 36, 8664);
        Put32(info, 40, 65536);
        info[44] = 6;
        state->LastError = address != 0 && UserAddressSpaceManager.WriteUserBytes(process, address, info, 48)
            ? 0U : ErrorInvalidParameter;
    }

    internal static long GetModuleFileName(UserProcess* process, DefenderWin32ProcessState* state,
        ulong module, ulong buffer, uint capacity, bool wide)
    {
        byte* value = stackalloc byte[256];
        int length = 0;
        if (module == 0 || module == state->ModuleBase)
        {
            int pathLength = 0;
            while (pathLength < 191 && state->ImagePath[pathLength] != 0) pathLength++;
            // Expose a DOS C: path while retaining the actual VFS image pathname.
            if (pathLength < 2 || state->ImagePath[1] != (byte)':')
            {
                value[length++] = (byte)'C'; value[length++] = (byte)':'; value[length++] = (byte)'\\';
            }
            if (pathLength + length >= 255) return Fail(state, ErrorInvalidParameter);
            for (int i = 0; i < pathLength; i++)
                value[length++] = state->ImagePath[i] == (byte)'/' ? (byte)'\\' : state->ImagePath[i];
        }
        else
        {
            // Virtual system DLLs have stable DOS module names. External DLLs
            // report a basename only until the loader tracks canonical paths.
            length = DefenderWin32SystemLibraries.IsBuiltInHandle(module)
                ? DefenderWin32SystemLibraries.CopyModuleName(module, value, 256)
                : DefenderWin32DynamicLibraryRuntime.CopyLoadedModuleName(process, module, value, 256);
            if (length <= 0) return Fail(state, ErrorInvalidHandle);
        }
        // GetModuleFileName is special: unlike GetEnvironmentVariable it
        // returns nSize on truncation and sets ERROR_INSUFFICIENT_BUFFER.
        if (buffer == 0 || capacity == 0) return Fail(state, ErrorInvalidParameter);
        if ((ulong)length >= capacity)
        {
            int copy = (int)capacity - 1;
            if (!WriteExact(process, buffer, value, copy, wide, true))
                return Fail(state, ErrorInvalidParameter);
            state->LastError = ErrorInsufficientBuffer;
            return capacity;
        }
        return WriteText(process, state, buffer, capacity, value, length, wide);
    }

    internal static long GetFixedPath(UserProcess* process, DefenderWin32ProcessState* state,
        ulong capacity, ulong buffer, string path, bool wide)
    {
        byte* text = stackalloc byte[96];
        if (path.Length >= 96) return Fail(state, ErrorInvalidParameter);
        for (int i = 0; i < path.Length; i++) text[i] = (byte)path[i];
        return WriteText(process, state, buffer, (uint)capacity, text, path.Length, wide);
    }

    internal static long GetEnvironmentVariable(UserProcess* process, DefenderWin32ProcessState* state,
        ulong namePointer, ulong buffer, uint capacity, bool wide)
    {
        byte* key = stackalloc byte[64];
        int keyLength = ReadText(process, namePointer, key, 64, wide);
        if (keyLength <= 0) return Fail(state, ErrorInvalidParameter);
        ulong env = wide ? state->EnvironmentW : state->EnvironmentA;
        byte* candidate = stackalloc byte[256];
        byte* value = stackalloc byte[256];
        int pos = 0;
        while (pos < 4096)
        {
            int entryLength = ReadText(process, env + (ulong)pos * (wide ? 2UL : 1UL), candidate, 256, wide);
            if (entryLength <= 0) break;
            int equals = 0;
            while (equals < entryLength && candidate[equals] != (byte)'=') equals++;
            if (equals == keyLength && SameIgnoreCase(candidate, key, keyLength))
            {
                int valueLength = entryLength - equals - 1;
                for (int i = 0; i < valueLength; i++) value[i] = candidate[equals + 1 + i];
                return WriteText(process, state, buffer, capacity, value, valueLength, wide);
            }
            pos += entryLength + 1;
        }
        return Fail(state, ErrorEnvironmentVariableNotFound);
    }

    internal static long GetComputerName(UserProcess* process, DefenderWin32ProcessState* state,
        ulong buffer, ulong capacityPointer, bool wide)
    {
        uint capacity;
        if (capacityPointer == 0 || !UserAddressSpaceManager.ReadUserUInt32(process, capacityPointer, out capacity))
            return Fail(state, ErrorInvalidParameter);
        const string name = "FUSIONOS"; // Valid NetBIOS computer name; product branding remains FUSION OS.
        byte* value = stackalloc byte[16];
        for (int i = 0; i < name.Length; i++) value[i] = (byte)name[i];
        if (buffer == 0 || capacity <= name.Length)
        {
            UserAddressSpaceManager.WriteUserUInt32(process, capacityPointer, (uint)name.Length + 1U);
            return Fail(state, ErrorInsufficientBuffer);
        }
        if (!WriteExact(process, buffer, value, name.Length, wide, true) ||
            !UserAddressSpaceManager.WriteUserUInt32(process, capacityPointer, (uint)name.Length))
            return Fail(state, ErrorInvalidParameter);
        state->LastError = 0;
        return 1;
    }

    private static long WriteText(UserProcess* process, DefenderWin32ProcessState* state,
        ulong buffer, uint capacity, byte* data, int length, bool wide)
    {
        // GetTempPath/GetSystemDirectory/GetCurrentDirectory and environment APIs
        // return the needed capacity INCLUDING NUL if the supplied buffer is short.
        if (capacity <= (uint)length)
        {
            state->LastError = ErrorInsufficientBuffer;
            return length + 1;
        }
        if (buffer == 0 || !WriteExact(process, buffer, data, length, wide, true))
            return Fail(state, ErrorInvalidParameter);
        state->LastError = 0;
        return length;
    }

    private static bool WriteExact(UserProcess* process, ulong buffer, byte* data, int length,
        bool wide, bool nul)
    {
        if (buffer == 0 || length < 0 || length > 256) return false;
        byte* pair = stackalloc byte[2]; pair[1] = 0;
        for (int i = 0; i < length + (nul ? 1 : 0); i++)
        {
            byte c = i < length ? data[i] : (byte)0;
            if (wide)
            {
                pair[0] = c;
                if (!UserAddressSpaceManager.WriteUserBytes(process, buffer + (ulong)i * 2UL, pair, 2)) return false;
            }
            else if (!UserAddressSpaceManager.WriteUserBytes(process, buffer + (ulong)i, &c, 1)) return false;
        }
        return true;
    }

    private static int ReadText(UserProcess* process, ulong address, byte* value, int capacity, bool wide)
    {
        if (process == null || address == 0 || value == null || capacity <= 1) return -1;
        byte* pair = stackalloc byte[2];
        for (int i = 0; i < capacity - 1; i++)
        {
            if (!UserAddressSpaceManager.ReadUserBytes(process, address + (ulong)i * (wide ? 2UL : 1UL),
                    pair, (nuint)(wide ? 2 : 1))) return -1;
            if (wide && pair[1] != 0) return -1;
            if (pair[0] == 0) { value[i] = 0; return i; }
            value[i] = pair[0];
        }
        return -1; // reject unterminated names, never invent a truncated export
    }

    private static bool SameIgnoreCase(byte* left, byte* right, int length)
    {
        for (int i = 0; i < length; i++)
        {
            byte a = left[i], b = right[i];
            if (a >= 'a' && a <= 'z') a = (byte)(a - 32);
            if (b >= 'a' && b <= 'z') b = (byte)(b - 32);
            if (a != b) return false;
        }
        return true;
    }
    private static void Put32(byte* data, int index, uint number)
    { data[index] = (byte)number; data[index+1] = (byte)(number>>8); data[index+2] = (byte)(number>>16); data[index+3] = (byte)(number>>24); }
    private static void Put64(byte* data, int index, ulong number)
    { Put32(data,index,(uint)number); Put32(data,index+4,(uint)(number>>32)); }
    private static long Fail(DefenderWin32ProcessState* state, uint error)
    { state->LastError = error; return 0; }
}
