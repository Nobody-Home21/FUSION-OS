// Minimal user-owned Win64 PEB/TEB scaffolding for the first-party PE32+ loader.
// This provides documented initial offsets used by x64 startup code, not a
// replacement for the complete Windows loader/NTDLL thread environment.
internal static unsafe class DefenderWin32PebTebRuntime
{
    private const ulong Page = 4096;
    private const ulong RegionBytes = 6 * Page;
    private const ulong ProcessHeapHandle = 0x00000000DEF10001UL;

    internal static bool Initialize(UserProcess* process, DefenderWin32ProcessState* state,
        ulong imageBase, ulong entryPoint, uint imageBytes)
    {
        if (process == null || state == null || state->VirtualCursor == 0) return false;
        ulong first = DefenderWin32Loader.AlignUp(state->VirtualCursor, 65536);
        if (first == 0 || first > UserPointerValidator.UserMaximum - 65536UL ||
            !UserAddressSpaceManager.MapZeroRange(process, first, RegionBytes, true, false)) return false;
        // Allocate the entire 64-KiB address reservation, not just the mapped pages.
        state->VirtualCursor = first + 65536UL;
        ulong teb = first, peb = first + 2 * Page, ldr = first + 3 * Page;
        ulong parameters = first + 4 * Page, strings = first + 5 * Page;
        state->PebAddress = peb;
        state->TebAddress = teb;

        // NT_TIB: exception chain end, stack bounds, and GS:[0x30] self pointer.
        if (!Put64(process, teb + 0x00, ulong.MaxValue) ||
            !Put64(process, teb + 0x08, process->AddressSpace.StackTop) ||
            !Put64(process, teb + 0x10, process->AddressSpace.StackBase) ||
            !Put64(process, teb + 0x30, teb) ||
            !Put64(process, teb + 0x40, (uint)process->ProcessId) ||
            !Put64(process, teb + 0x48, process->MainThreadId != 0 ? process->MainThreadId : (uint)process->ProcessId) ||
            !Put64(process, teb + 0x60, peb) ||
            !Put32(process, teb + 0x68, state->LastError)) return false;

        if (!Put64(process, peb + 0x10, imageBase) ||
            !Put64(process, peb + 0x18, ldr) ||
            !Put64(process, peb + 0x20, parameters) ||
            !Put64(process, peb + 0x30, ProcessHeapHandle)) return false;

        // RTL_USER_PROCESS_PARAMETERS: lengths/normalized flag, standard stream
        // handles, current directory, image path, command line, environment.
        if (!Put32(process, parameters, 0x100) ||
            !Put32(process, parameters + 4, 0x100) ||
            !Put32(process, parameters + 8, 1) ||
            !Put64(process, parameters + 0x20, 0) ||
            !Put64(process, parameters + 0x28, 1) ||
            !Put64(process, parameters + 0x30, 2) ||
            !Put64(process, parameters + 0x80, state->EnvironmentW)) return false;

        byte* path = stackalloc byte[256];
        int length = 0;
        int stored = 0;
        while (stored < 191 && state->ImagePath[stored] != 0) stored++;
        if (stored < 2 || state->ImagePath[1] != ':')
        {
            path[length++] = (byte)'C'; path[length++] = (byte)':'; path[length++] = (byte)'\\';
        }
        for (int i = 0; i < stored && length < 254; i++)
            path[length++] = state->ImagePath[i] == '/' ? (byte)'\\' : state->ImagePath[i];
        int basename = 0;
        for (int i = 0; i < length; i++) if (path[i] == (byte)'\\') basename = i + 1;
        ulong pathAddress = strings;
        ulong basenameAddress = strings + 0x400;
        ulong directoryAddress = strings + 0x600;
        if (!PutWideAscii(process, pathAddress, path, length) ||
            !PutWideAscii(process, basenameAddress, path + basename, length - basename)) return false;
        byte* cwd = stackalloc byte[3]; cwd[0] = (byte)'C'; cwd[1] = (byte)':'; cwd[2] = (byte)'\\';
        if (!PutWideAscii(process, directoryAddress, cwd, 3)) return false;
        if (!UnicodeString(process, parameters + 0x38, directoryAddress, 3) ||
            !UnicodeString(process, parameters + 0x60, pathAddress, length)) return false;
        // CommandLineW is the UTF-16 copy already prepared in the data region.
        int commandLength = 0; ushort codeUnit;
        while (commandLength < 4095 && Read16(process, state->CommandLineW + (ulong)commandLength * 2, out codeUnit) && codeUnit != 0)
            commandLength++;
        if (commandLength >= 4095 ||
            !UnicodeString(process, parameters + 0x70, state->CommandLineW, commandLength)) return false;

        // One self-contained LDR_DATA_TABLE_ENTRY for the main executable.
        // Additional dynamic DLL LDR list insertion is not implemented yet.
        ulong module = ldr + 0x100;
        if (!Put32(process, ldr, 0x58) || !Put32(process, ldr + 4, 1)) return false;
        for (int index = 0; index < 3; index++)
        {
            ulong head = ldr + 0x10UL + (ulong)index * 0x10UL;
            ulong link = module + (ulong)index * 0x10UL;
            if (!Put64(process, head, link) || !Put64(process, head + 8, link) ||
                !Put64(process, link, head) || !Put64(process, link + 8, head)) return false;
        }
        return Put64(process, module + 0x30, imageBase) &&
            Put64(process, module + 0x38, entryPoint) &&
            Put32(process, module + 0x40, imageBytes) &&
            UnicodeString(process, module + 0x48, pathAddress, length) &&
            UnicodeString(process, module + 0x58, basenameAddress, length - basename);
    }

    internal static void UpdateLastError(UserProcess* process)
    {
        DefenderWin32ProcessState* state = DefenderWin32RuntimeState.Find(process);
        if (state == null || state->TebAddress == 0) return;
        Put32(process, state->TebAddress + 0x68, state->LastError);
        // Synchronize the TEB's current-thread ID for the initial native thread.
        uint thread = UserThreadRuntime.GetCurrentThreadId(process);
        if (thread != 0) Put64(process, state->TebAddress + 0x48, thread);
    }

    private static bool UnicodeString(UserProcess* process, ulong descriptor, ulong buffer, int characters)
    {
        if (characters < 0 || characters >= 32767) return false;
        ushort length = (ushort)(characters * 2);
        ushort maximum = (ushort)(length + 2);
        return Put16(process, descriptor, length) && Put16(process, descriptor + 2, maximum) &&
            Put64(process, descriptor + 8, buffer);
    }
    private static bool PutWideAscii(UserProcess* process, ulong address, byte* ascii, int length)
    {
        if (length < 0 || length > 256) return false;
        byte* wide = stackalloc byte[(256 + 1) * 2];
        for (int i = 0; i < length; i++) { wide[2 * i] = ascii[i]; wide[2 * i + 1] = 0; }
        wide[2 * length] = 0; wide[2 * length + 1] = 0;
        return UserAddressSpaceManager.WriteUserBytes(process, address, wide, (nuint)((length + 1) * 2));
    }
    private static bool Put64(UserProcess* process, ulong address, ulong value) =>
        UserAddressSpaceManager.WriteUserUInt64(process, address, value);
    private static bool Put32(UserProcess* process, ulong address, uint value) =>
        UserAddressSpaceManager.WriteUserUInt32(process, address, value);
    private static bool Put16(UserProcess* process, ulong address, ushort value) =>
        UserAddressSpaceManager.WriteUserBytes(process, address, (byte*)&value, 2);
    private static bool Read16(UserProcess* process, ulong address, out ushort value)
    {
        ushort data = 0;
        bool valid = UserAddressSpaceManager.ReadUserBytes(process, address, (byte*)&data, 2);
        value = valid ? data : (ushort)0;
        return valid;
    }
}
