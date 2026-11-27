using System.Runtime.InteropServices;

internal enum DefenderWin32Api : uint
{
    ExitProcess = 1,
    GetStdHandle = 2,
    WriteFile = 3,
    ReadFile = 4,
    CloseHandle = 5,
    GetLastError = 6,
    SetLastError = 7,
    GetCurrentProcessId = 8,
    GetCurrentThreadId = 9,
    GetCurrentProcess = 10,
    GetCurrentThread = 11,
    Sleep = 12,
    GetTickCount = 13,
    GetTickCount64 = 14,
    QueryPerformanceCounter = 15,
    QueryPerformanceFrequency = 16,
    GetCommandLineA = 17,
    GetCommandLineW = 18,
    GetModuleHandleA = 19,
    GetModuleHandleW = 20,
    LoadLibraryA = 21,
    LoadLibraryW = 22,
    GetProcAddress = 23,
    FreeLibrary = 24,
    GetProcessHeap = 25,
    HeapAlloc = 26,
    HeapFree = 27,
    HeapReAlloc = 28,
    VirtualAlloc = 29,
    VirtualFree = 30,
    VirtualProtect = 31,
    TerminateProcess = 32,
    IsDebuggerPresent = 33,
    GetStartupInfoA = 34,
    GetStartupInfoW = 35,
    GetSystemTimeAsFileTime = 36,
    InitializeCriticalSection = 37,
    InitializeCriticalSectionAndSpinCount = 38,
    DeleteCriticalSection = 39,
    EnterCriticalSection = 40,
    LeaveCriticalSection = 41,
    SetUnhandledExceptionFilter = 42,
    UnhandledExceptionFilter = 43,
    OutputDebugStringA = 44,
    OutputDebugStringW = 45,
    GetACP = 46,
    GetOEMCP = 47,
    GetConsoleMode = 48,
    SetConsoleMode = 49,
    FlushFileBuffers = 50,
    MessageBoxA = 51,
    MessageBoxW = 52,
    RtlGetLastWin32Error = 53,
    RtlSetLastWin32Error = 54,
    RtlExitUserProcess = 55,
    RtlAllocateHeap = 56,
    RtlFreeHeap = 57,
    NtTerminateProcess = 58,
    MemSet = 59,
    MemCpy = 60,
    MemMove = 61,
    StrLen = 62,
    WcsLen = 63,
    Malloc = 64,
    Free = 65,
    Calloc = 66,
    Realloc = 67,
    GetEnvironmentStringsW = 68,
    FreeEnvironmentStringsW = 69,
    GetEnvironmentStringsA = 70,
    FreeEnvironmentStringsA = 71,
    GetVersion = 72,
    GetVersionExA = 73,
    GetVersionExW = 74,
    RegOpenKeyExA = 75,
    RegOpenKeyExW = 76,
    RegQueryValueExA = 77,
    RegQueryValueExW = 78,
    RegSetValueExA = 79,
    RegSetValueExW = 80,
    RegCloseKey = 81,
    RegDeleteValueA = 82,
    RegDeleteValueW = 83,
    CoInitializeEx = 84,
    CoUninitialize = 85,
    CoTaskMemAlloc = 86,
    CoTaskMemFree = 87,
    CoCreateInstance = 88,
    PostQuitMessage = 89,
    GetMessageA = 90,
    GetMessageW = 91,
    TranslateMessage = 92,
    DispatchMessageA = 93,
    DispatchMessageW = 94,
    RegisterClassExA = 95,
    RegisterClassExW = 96,
    CreateWindowExA = 97,
    CreateWindowExW = 98,
    DestroyWindow = 99,
    ShowWindow = 100,
    UpdateWindow = 101,
    DefWindowProcA = 102,
    DefWindowProcW = 103,
    GetDC = 104,
    ReleaseDC = 105,
    BeginPaint = 106,
    EndPaint = 107,
    GetClientRect = 108,
    SetWindowTextA = 109,
    SetWindowTextW = 110,
    PostMessageA = 111,
    PostMessageW = 112,
    PeekMessageA = 113,
    PeekMessageW = 114,
    FillRect = 115,
    CreateSolidBrush = 116,
    CreatePen = 117,
    CreateFontA = 118,
    CreateFontW = 119,
    SelectObject = 120,
    DeleteObject = 121,
    Rectangle = 122,
    MoveToEx = 123,
    LineTo = 124,
    TextOutA = 125,
    TextOutW = 126,
    SetPixel = 127,
    GetPixel = 128,
    BitBlt = 129,
    CreateCompatibleDC = 130,
    DeleteDC = 131,
    CreateCompatibleBitmap = 132,
    SetTextColor = 133,
    SetBkColor = 134,
    D3D11CreateDevice = 135,
    CreateDXGIFactory1 = 136,
    ComQueryInterface = 137,
    ComAddRef = 138,
    ComRelease = 139,
    D3D11CreateRenderTargetView = 140,
    D3D11ClearRenderTargetView = 141,
    D3D11Draw = 142,
    DxgiPresent = 143,
    OpenSCManagerA = 144,
    OpenSCManagerW = 145,
    CreateServiceA = 146,
    CreateServiceW = 147,
    OpenServiceA = 148,
    OpenServiceW = 149,
    StartServiceA = 150,
    StartServiceW = 151,
    ControlService = 152,
    DeleteService = 153,
    CloseServiceHandle = 154,
    StartServiceCtrlDispatcherA = 155,
    StartServiceCtrlDispatcherW = 156,
    RegisterServiceCtrlHandlerA = 157,
    RegisterServiceCtrlHandlerW = 158,
    SetServiceStatus = 159,
    NtLoadDriver = 160,
    NtUnloadDriver = 161,
    ComNotImplemented = 162,
    GetDllAttachThunk = 163,
    D3D11CreateDeviceAndSwapChain = 164,
    Direct3DCreate9 = 165,
    D3D9CreateDevice = 166,
    D3D9Present = 167,
    D3D9Clear = 168,
    D3D10CreateDevice = 169,
    D3D10CreateDeviceAndSwapChain = 170,
    D3D12CreateDevice = 171,
    D3D12GetDebugInterface = 172,
    D3DCompile = 173,
    D3DReflect = 174,
    D2D1CreateFactory = 175,
    DWriteCreateFactory = 176,
    XAudio2Create = 177,
    D3D12CreateCommandQueue = 178,
    D3D12CreateCommandList = 179,
    D3D12ExecuteCommandLists = 180,
    DirectDrawCreateEx = 181,
    D3DBlobGetBufferPointer = 182,
    D3DBlobGetBufferSize = 183,
    GetModuleFileNameA = 184,
    GetModuleFileNameW = 185,
    GetSystemInfo = 186,
    GetNativeSystemInfo = 187,
    GetFileType = 188,
    GetEnvironmentVariableA = 189,
    GetEnvironmentVariableW = 190,
    GetTempPathA = 191,
    GetTempPathW = 192,
    GetSystemDirectoryA = 193,
    GetSystemDirectoryW = 194,
    GetWindowsDirectoryA = 195,
    GetWindowsDirectoryW = 196,
    GetCurrentDirectoryA = 197,
    GetCurrentDirectoryW = 198,
    GetLogicalDrives = 199,
    GetComputerNameA = 200,
    GetComputerNameW = 201,
    GetProcessId = 202,
    RtlGetCurrentPeb = 203,
    TryEnterCriticalSection = 204,
    TlsAlloc = 205,
    TlsFree = 206,
    TlsGetValue = 207,
    TlsSetValue = 208,
    RtlInitializeCriticalSection = 209,
    RtlDeleteCriticalSection = 210,
    RtlEnterCriticalSection = 211,
    RtlLeaveCriticalSection = 212,
    RtlTryEnterCriticalSection = 213,
    // Append only: stable thunk indices in existing PE images must never be renumbered.
    CreateFileA = 214,
    CreateFileW = 215,
    GetFileSize = 216,
    SetFilePointer = 217,
    CreateDirectoryA = 218,
    CreateDirectoryW = 219,
    RemoveDirectoryA = 220,
    RemoveDirectoryW = 221,
    DeleteFileA = 222,
    DeleteFileW = 223,
    GetFileAttributesA = 224,
    GetFileAttributesW = 225,
    GetFileSizeEx = 226,
    SetFilePointerEx = 227,
    GetFileAttributesExA = 228,
    GetFileAttributesExW = 229,
    HeapSize = 230,
    RtlSizeHeap = 231,
    RtlReAllocateHeap = 232,
    CoTaskMemRealloc = 233
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderWin32PeImage
{
    internal uint PeOffset;
    internal ushort Machine;
    internal ushort SectionCount;
    internal ushort OptionalHeaderBytes;
    internal ushort Characteristics;
    internal uint EntryRva;
    internal ulong PreferredBase;
    internal uint SectionAlignment;
    internal uint FileAlignment;
    internal uint SizeOfImage;
    internal uint SizeOfHeaders;
    internal ushort Subsystem;
    internal ushort DllCharacteristics;
    internal uint ExportRva;
    internal uint ExportBytes;
    internal uint ImportRva;
    internal uint ImportBytes;
    internal uint DelayImportRva;
    internal uint DelayImportBytes;
    internal uint ExceptionRva;
    internal uint ExceptionBytes;
    internal uint RelocationRva;
    internal uint RelocationBytes;
    internal uint TlsRva;
    internal uint TlsBytes;
    internal uint CliRva;
    internal uint CliBytes;
    internal uint SectionTableOffset;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderWin32PeSection
{
    internal uint VirtualSize;
    internal uint VirtualAddress;
    internal uint RawSize;
    internal uint RawOffset;
    internal uint Characteristics;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderWin32ProcessState
{
    internal int ProcessId;
    internal uint LastError;
    internal ulong ModuleBase;
    internal ulong CommandLineA;
    internal ulong CommandLineW;
    internal ulong EnvironmentA;
    internal ulong EnvironmentW;
    internal ulong HeapBase;
    internal ulong HeapCursor;
    internal ulong HeapLimit;
    internal ulong VirtualCursor;
    internal ulong RuntimeBase;
    internal ulong PebAddress;
    internal ulong TebAddress;
    internal uint ThunkCount;
    internal uint QuitPosted;
    internal int QuitCode;
    internal uint RegistryHandleCount;
    internal uint DllInitializationOrder;
    internal fixed ulong ThunkAddresses[256]; // internal fixed ulong ThunkAddresses[128]; v0.51 layout superseded
    internal fixed byte RegistryHandleUsed[16];
    internal fixed byte RegistryPaths[16 * 96];
    internal fixed byte ImagePath[192];
}

[StructLayout(LayoutKind.Sequential, Size = 32 * 4096)]
internal unsafe struct DefenderWin32StateStorage
{
    internal fixed byte Bytes[32 * 4096];
}

internal static unsafe class DefenderWin32PeReader
{
    internal const ushort MachineAmd64 = 0x8664;
    internal const ushort Pe32PlusMagic = 0x20B;
    internal const uint SectionExecutable = 0x20000000U;
    internal const uint SectionReadable = 0x40000000U;
    internal const uint SectionWritable = 0x80000000U;
    internal const uint RelocationDir64 = 10;
    internal const int MaximumSections = 96;
    internal const uint MaximumImageBytes = 48U * 1024U * 1024U;

    internal static bool Parse(byte* file, uint fileBytes, DefenderWin32PeImage* result) =>
        ParseCore(file, fileBytes, false, result);

    internal static bool ParseLibrary(byte* file, uint fileBytes, DefenderWin32PeImage* result) =>
        ParseCore(file, fileBytes, true, result);

    private static bool ParseCore(byte* file, uint fileBytes, bool allowDll, DefenderWin32PeImage* result)
    {
        if (file == null || result == null || fileBytes < 0x100 || file[0] != (byte)'M' || file[1] != (byte)'Z')
            return false;
        uint pe = Read32(file + 0x3C);
        if (!RangeInFile(pe, 24, fileBytes) || Read32(file + pe) != 0x00004550U) return false;
        ushort machine = Read16(file + pe + 4);
        ushort sectionCount = Read16(file + pe + 6);
        ushort optionalBytes = Read16(file + pe + 20);
        uint optionalOffset = pe + 24;
        if (machine != MachineAmd64 || sectionCount == 0 || sectionCount > MaximumSections ||
            optionalBytes < 0xF0 || !RangeInFile(optionalOffset, optionalBytes, fileBytes)) return false;
        byte* optional = file + optionalOffset;
        if (Read16(optional) != Pe32PlusMagic) return false;
        uint sectionTable = optionalOffset + optionalBytes;
        uint sectionTableBytes = (uint)sectionCount * 40U;
        if (!RangeInFile(sectionTable, sectionTableBytes, fileBytes)) return false;
        *result = default;
        result->PeOffset = pe;
        result->Machine = machine;
        result->SectionCount = sectionCount;
        result->OptionalHeaderBytes = optionalBytes;
        result->Characteristics = Read16(file + pe + 22);
        result->EntryRva = Read32(optional + 16);
        result->PreferredBase = Read64(optional + 24);
        result->SectionAlignment = Read32(optional + 32);
        result->FileAlignment = Read32(optional + 36);
        result->SizeOfImage = Read32(optional + 56);
        result->SizeOfHeaders = Read32(optional + 60);
        result->Subsystem = Read16(optional + 68);
        result->DllCharacteristics = Read16(optional + 70);
        result->SectionTableOffset = sectionTable;
        uint directoryCount = Read32(optional + 108);
        if (directoryCount > 16) directoryCount = 16;
        if (directoryCount > 0)
        {
            result->ExportRva = Read32(optional + 112);
            result->ExportBytes = Read32(optional + 116);
        }
        if (directoryCount > 1)
        {
            result->ImportRva = Read32(optional + 120);
            result->ImportBytes = Read32(optional + 124);
        }
        if (directoryCount > 3)
        {
            result->ExceptionRva = Read32(optional + 136);
            result->ExceptionBytes = Read32(optional + 140);
        }
        if (directoryCount > 5)
        {
            result->RelocationRva = Read32(optional + 152);
            result->RelocationBytes = Read32(optional + 156);
        }
        if (directoryCount > 9)
        {
            result->TlsRva = Read32(optional + 184);
            result->TlsBytes = Read32(optional + 188);
        }
        if (directoryCount > 13)
        {
            result->DelayImportRva = Read32(optional + 216);
            result->DelayImportBytes = Read32(optional + 220);
        }
        if (directoryCount > 14)
        {
            result->CliRva = Read32(optional + 224);
            result->CliBytes = Read32(optional + 228);
        }
        if (result->SectionAlignment < 4096 || (result->SectionAlignment & (result->SectionAlignment - 1)) != 0 ||
            result->FileAlignment < 512 || (result->FileAlignment & (result->FileAlignment - 1)) != 0 ||
            result->SizeOfImage == 0 || result->SizeOfImage > MaximumImageBytes ||
            result->SizeOfHeaders < sectionTable + sectionTableBytes || result->SizeOfHeaders > fileBytes ||
            result->EntryRva >= result->SizeOfImage || (!allowDll && (result->Characteristics & 0x2000) != 0) ||
            (allowDll && (result->Characteristics & 0x2000) == 0)) return false;
        if (!DirectoryRange(result->ExportRva, result->ExportBytes, result->SizeOfImage) ||
            !DirectoryRange(result->ImportRva, result->ImportBytes, result->SizeOfImage) ||
            !DirectoryRange(result->DelayImportRva, result->DelayImportBytes, result->SizeOfImage) ||
            !DirectoryRange(result->RelocationRva, result->RelocationBytes, result->SizeOfImage) ||
            !DirectoryRange(result->ExceptionRva, result->ExceptionBytes, result->SizeOfImage) ||
            !DirectoryRange(result->TlsRva, result->TlsBytes, result->SizeOfImage) ||
            !DirectoryRange(result->CliRva, result->CliBytes, result->SizeOfImage)) return false;
        bool entryExecutable = false;
        for (int index = 0; index < sectionCount; index++)
        {
            DefenderWin32PeSection section;
            if (!ReadSection(file, fileBytes, result, index, out section)) return false;
            uint mapped = section.VirtualSize > section.RawSize ? section.VirtualSize : section.RawSize;
            if (mapped == 0) continue;
            if (section.VirtualAddress >= result->SizeOfImage || mapped > result->SizeOfImage - section.VirtualAddress)
                return false;
            if (section.RawSize != 0 && !RangeInFile(section.RawOffset, section.RawSize, fileBytes)) return false;
            if ((section.Characteristics & SectionExecutable) != 0 && result->EntryRva >= section.VirtualAddress &&
                result->EntryRva < section.VirtualAddress + mapped) entryExecutable = true;
            for (int prior = 0; prior < index; prior++)
            {
                DefenderWin32PeSection other;
                if (!ReadSection(file, fileBytes, result, prior, out other)) return false;
                uint otherBytes = other.VirtualSize > other.RawSize ? other.VirtualSize : other.RawSize;
                if (otherBytes == 0) continue;
                ulong end = (ulong)section.VirtualAddress + mapped;
                ulong otherEnd = (ulong)other.VirtualAddress + otherBytes;
                if ((ulong)section.VirtualAddress < otherEnd && (ulong)other.VirtualAddress < end) return false;
            }
        }
        return entryExecutable || (allowDll && result->EntryRva == 0);
    }

    internal static bool ReadSection(byte* file, uint fileBytes, DefenderWin32PeImage* image,
        int index, out DefenderWin32PeSection section)
    {
        section = default;
        if (file == null || image == null || index < 0 || index >= image->SectionCount) return false;
        uint offset = image->SectionTableOffset + (uint)index * 40U;
        if (!RangeInFile(offset, 40, fileBytes)) return false;
        byte* raw = file + offset;
        section.VirtualSize = Read32(raw + 8);
        section.VirtualAddress = Read32(raw + 12);
        section.RawSize = Read32(raw + 16);
        section.RawOffset = Read32(raw + 20);
        section.Characteristics = Read32(raw + 36);
        return true;
    }

    internal static bool RvaToFileOffset(byte* file, uint fileBytes, DefenderWin32PeImage* image,
        uint rva, uint requiredBytes, out uint offset)
    {
        offset = 0;
        if (image == null || rva >= image->SizeOfImage) return false;
        if (rva < image->SizeOfHeaders)
        {
            if (requiredBytes > image->SizeOfHeaders - rva ||
                !RangeInFile(rva, requiredBytes, fileBytes)) return false;
            offset = rva;
            return true;
        }
        for (int index = 0; index < image->SectionCount; index++)
        {
            DefenderWin32PeSection section;
            if (!ReadSection(file, fileBytes, image, index, out section)) return false;
            uint mapped = section.VirtualSize > section.RawSize ? section.VirtualSize : section.RawSize;
            if (rva < section.VirtualAddress || rva >= section.VirtualAddress + mapped) continue;
            uint delta = rva - section.VirtualAddress;
            if (delta > section.RawSize || requiredBytes > section.RawSize - delta) return false;
            uint candidate = section.RawOffset + delta;
            if (!RangeInFile(candidate, requiredBytes, fileBytes)) return false;
            offset = candidate;
            return true;
        }
        return false;
    }

    internal static bool ReadAsciiAtRva(byte* file, uint fileBytes, DefenderWin32PeImage* image,
        uint rva, byte* destination, int capacity, out int length)
    {
        length = 0;
        if (destination == null || capacity <= 0) return false;
        for (int index = 0; index < capacity - 1; index++)
        {
            uint offset;
            if (!RvaToFileOffset(file, fileBytes, image, rva + (uint)index, 1, out offset)) return false;
            byte value = file[offset];
            destination[index] = value;
            if (value == 0) { length = index; return true; }
        }
        destination[capacity - 1] = 0;
        return false;
    }

    internal static ushort Read16(byte* value) => (ushort)(value[0] | (value[1] << 8));
    internal static uint Read32(byte* value) => (uint)(value[0] | (value[1] << 8) | (value[2] << 16) | (value[3] << 24));
    internal static ulong Read64(byte* value) => Read32(value) | ((ulong)Read32(value + 4) << 32);
    private static bool DirectoryRange(uint rva, uint bytes, uint imageBytes) =>
        (bytes == 0 && rva == 0) || (bytes != 0 && rva != 0 && rva < imageBytes && bytes <= imageBytes - rva);
    private static bool RangeInFile(uint offset, uint bytes, uint fileBytes) =>
        offset <= fileBytes && bytes <= fileBytes - offset;
}

internal static unsafe class DefenderWin32RuntimeState
{
    private const int MaximumStates = 32;
    private const int StateBytes = 4096;
    private static DefenderWin32StateStorage s_storage;
    private static KernelMutex s_mutex;

    internal static DefenderWin32ProcessState* Attach(UserProcess* process)
    {
        if (process == null) return null;
        s_mutex.Acquire();
        fixed (byte* storage = s_storage.Bytes)
        {
            DefenderWin32ProcessState* free = null;
            for (int index = 0; index < MaximumStates; index++)
            {
                DefenderWin32ProcessState* state = (DefenderWin32ProcessState*)(storage + index * StateBytes);
                if (state->ProcessId == process->ProcessId) { s_mutex.Release(); return state; }
                if (free == null && state->ProcessId == 0) free = state;
            }
            if (free != null) { *free = default; free->ProcessId = process->ProcessId; }
            s_mutex.Release();
            return free;
        }
    }

    internal static DefenderWin32ProcessState* Find(UserProcess* process)
    {
        if (process == null) return null;
        fixed (byte* storage = s_storage.Bytes)
            for (int index = 0; index < MaximumStates; index++)
            {
                DefenderWin32ProcessState* state = (DefenderWin32ProcessState*)(storage + index * StateBytes);
                if (state->ProcessId == process->ProcessId) return state;
            }
        return null;
    }

    internal static void Release(UserProcess* process)
    {
        if (process == null) return;
        DefenderWin32FileApiRuntime.ReleaseProcess(process);
        DefenderWin32SynchronizationRuntime.ReleaseProcess(process);
        s_mutex.Acquire();
        fixed (byte* storage = s_storage.Bytes)
            for (int index = 0; index < MaximumStates; index++)
            {
                DefenderWin32ProcessState* state = (DefenderWin32ProcessState*)(storage + index * StateBytes);
                if (state->ProcessId == process->ProcessId) { *state = default; break; }
            }
        s_mutex.Release();
    }
}

internal static unsafe class DefenderWin32ImportResolver
{
    internal const uint SystemCallBase = 0x0000D000U;
    internal const int ThunkSize = 64;
    internal const int MaximumThunks = 256;

    internal static bool ResolveImageImports(UserProcess* process, byte* file, uint fileBytes,
        DefenderWin32PeImage* image, ulong loadBase, DefenderWin32ProcessState* state) =>
        ResolveImageImports(process, file, fileBytes, image, loadBase, state, null, 0, 0);

    internal static bool ResolveImageImports(UserProcess* process, byte* file, uint fileBytes,
        DefenderWin32PeImage* image, ulong loadBase, DefenderWin32ProcessState* state,
        byte* imagePath, int imagePathLength, int depth)
    {
        if (process == null || file == null || image == null || state == null || depth > 8) return false;
        // Regular IMAGE_IMPORT_DESCRIPTOR is 20 bytes; delay descriptors are 32.
        // Delay-loaded modules are eagerly bound for now, so unsupported optional
        // dependencies fail admission rather than executing an unresolved IAT.
        return ResolveImportTable(process, file, fileBytes, image, loadBase, state,
                   imagePath, imagePathLength, depth, image->ImportRva, image->ImportBytes, false) &&
               ResolveImportTable(process, file, fileBytes, image, loadBase, state,
                   imagePath, imagePathLength, depth, image->DelayImportRva, image->DelayImportBytes, true);
    }

    private static bool ResolveImportTable(UserProcess* process, byte* file, uint fileBytes,
        DefenderWin32PeImage* image, ulong loadBase, DefenderWin32ProcessState* state,
        byte* imagePath, int imagePathLength, int depth, uint tableRva, uint tableBytes, bool delayed)
    {
        if (tableBytes == 0) return tableRva == 0;
        uint descriptorBytes = delayed ? 32U : 20U;
        if (tableRva == 0 || tableBytes < descriptorBytes || tableBytes % descriptorBytes != 0) return false;
        // Keep the import-library name buffer outside the descriptor loop;
        // repeated stackalloc in a large import table can exhaust the stack.
        byte* dll = stackalloc byte[96];
        uint consumed = 0;
        while (consumed <= tableBytes - descriptorBytes)
        {
            uint descriptorOffset;
            if (!DefenderWin32PeReader.RvaToFileOffset(file, fileBytes, image,
                    tableRva + consumed, descriptorBytes, out descriptorOffset)) return false;
            byte* descriptor = file + descriptorOffset;
            uint lookupRva, nameRva, firstThunk, handleRva = 0;
            if (delayed)
            {
                uint attributes = DefenderWin32PeReader.Read32(descriptor);
                nameRva = DefenderWin32PeReader.Read32(descriptor + 4);
                handleRva = DefenderWin32PeReader.Read32(descriptor + 8);
                firstThunk = DefenderWin32PeReader.Read32(descriptor + 12);
                lookupRva = DefenderWin32PeReader.Read32(descriptor + 16);
                if (attributes == 0 && nameRva == 0 && firstThunk == 0 && lookupRva == 0) return true;
                // Only RVA-based descriptors are supported (dlattrRva == 1).
                // VA descriptors would otherwise risk truncating 64-bit addresses.
                if (attributes != 1 || lookupRva == 0) return false;
            }
            else
            {
                lookupRva = DefenderWin32PeReader.Read32(descriptor);
                nameRva = DefenderWin32PeReader.Read32(descriptor + 12);
                firstThunk = DefenderWin32PeReader.Read32(descriptor + 16);
                if (lookupRva == 0 && nameRva == 0 && firstThunk == 0) return true;
                if (lookupRva == 0) lookupRva = firstThunk;
            }
            if (nameRva == 0 || firstThunk == 0) return false;
            if (!DefenderWin32PeReader.ReadAsciiAtRva(file, fileBytes, image, nameRva, dll, 96,
                    out int dllLength) || dllLength == 0) return false;
            bool builtIn = IsSupportedLibrary(dll, dllLength);
            ulong module = builtIn ? DefenderWin32SystemLibraries.FindHandle(dll, dllLength) :
                DefenderWin32DynamicLibraryRuntime.LoadLibrary(process, state,
                    imagePath, imagePathLength, dll, dllLength, depth + 1);
            if (module == 0) return false;
            if (delayed && handleRva != 0)
            {
                if (handleRva > image->SizeOfImage - 8 ||
                    !UserAddressSpaceManager.WriteUserUInt64(process, loadBase + handleRva, module)) return false;
            }
            if (!ResolveThunkArray(process, file, fileBytes, image, loadBase, state,
                    imagePath, imagePathLength, depth, dll, dllLength, module,
                    builtIn, lookupRva, firstThunk)) return false;
            consumed += descriptorBytes;
        }
        // Import descriptors must end with a zero descriptor *inside* the declared directory.
        return false;
    }

    private static bool ResolveThunkArray(UserProcess* process, byte* file, uint fileBytes,
        DefenderWin32PeImage* image, ulong loadBase, DefenderWin32ProcessState* state,
        byte* imagePath, int imagePathLength, int depth, byte* dll, int dllLength,
        ulong module, bool builtIn, uint lookupRva, uint firstThunk)
    {
        if (lookupRva >= image->SizeOfImage || firstThunk >= image->SizeOfImage) return false;
        uint lookupSlots = (image->SizeOfImage - lookupRva) / 8U;
        uint outputSlots = (image->SizeOfImage - firstThunk) / 8U;
        uint slots = lookupSlots < outputSlots ? lookupSlots : outputSlots;
        if (slots > 4096) slots = 4096;
        byte* function = stackalloc byte[128];
        for (uint index = 0; index < slots; index++)
        {
            uint lookupOffset;
            if (!DefenderWin32PeReader.RvaToFileOffset(file, fileBytes, image,
                    lookupRva + index * 8U, 8, out lookupOffset)) return false;
            ulong lookup = DefenderWin32PeReader.Read64(file + lookupOffset);
            if (lookup == 0) return true;
            ulong address = 0;
            if ((lookup & 0x8000000000000000UL) != 0)
            {
                // PE32+ ordinal imports reserve only low 16 bits of the lookup.
                if ((lookup & 0x7FFFFFFFFFFF0000UL) != 0) return false;
                ushort ordinal = (ushort)(lookup & 0xFFFFUL);
                DefenderWin32Api api;
                if (builtIn && TryMapOrdinal(dll, dllLength, ordinal, out api))
                    address = GetOrCreateThunk(process, state, api);
                else if (!builtIn)
                    address = DefenderWin32DynamicLibraryRuntime.ResolveExportByOrdinal(process, state,
                        imagePath, imagePathLength, module, ordinal, depth + 1);
            }
            else
            {
                // Hint/name RVAs must be representable without high-bit truncation.
                if (lookup > uint.MaxValue) return false;
                uint hintNameRva = (uint)lookup;
                uint hintOffset;
                if (!DefenderWin32PeReader.RvaToFileOffset(file, fileBytes, image,
                    hintNameRva, 2, out hintOffset)) return false;
                int functionLength = 0;
                bool foundTerminator = false;
                for (int n = 0; n < 127; n++)
                {
                    uint characterOffset;
                    if (!DefenderWin32PeReader.RvaToFileOffset(file, fileBytes, image,
                        hintNameRva + 2U + (uint)n, 1, out characterOffset)) return false;
                    byte value = file[characterOffset];
                    function[n] = value;
                    if (value == 0) { functionLength = n; foundTerminator = true; break; }
                }
                if (!foundTerminator || functionLength == 0) return false;
                DefenderWin32Api api;
                if (builtIn && TryMapApi(dll, dllLength, function, functionLength, out api))
                    address = GetOrCreateThunk(process, state, api);
                else if (!builtIn)
                    address = DefenderWin32DynamicLibraryRuntime.ResolveExportByName(process, state,
                        imagePath, imagePathLength, module, function, functionLength, depth + 1);
            }
            if (address == 0 || !UserAddressSpaceManager.WriteUserUInt64(process,
                loadBase + firstThunk + index * 8U, address)) return false;
        }
        return false; // no terminating lookup within both input and output bounds
    }

    internal static ulong GetOrCreateThunk(UserProcess* process, DefenderWin32ProcessState* state,
        DefenderWin32Api api)
    {
        if (process == null || state == null || (uint)api == 0 || (uint)api >= MaximumThunks) return 0;
        ulong existing = state->ThunkAddresses[(int)api];
        if (existing != 0) return existing;
        if (state->ThunkCount >= MaximumThunks) return 0;
        ulong address = state->RuntimeBase + (ulong)state->ThunkCount * ThunkSize;
        byte* code = stackalloc byte[ThunkSize];
        for (int index = 0; index < ThunkSize; index++) code[index] = 0x90;
        int cursor = 0;
        if (api == DefenderWin32Api.LoadLibraryA || api == DefenderWin32Api.LoadLibraryW)
        {
            // Win64 RBX and RDI are nonvolatile; the syscall ABI consumes RDI.
            // Keep the caller's register state intact across both system calls.
            code[cursor++] = 0x53; // push rbx
            code[cursor++] = 0x57; // push rdi
            Emit3(code, ref cursor, 0x48, 0x89, 0xCF);
            code[cursor++] = 0xB8; Write32(code + cursor, SystemCallBase + (uint)api); cursor += 4;
            Emit2(code, ref cursor, 0x0F, 0x05);
            Emit3(code, ref cursor, 0x48, 0x89, 0xC3); Emit3(code, ref cursor, 0x48, 0x89, 0xC7);
            code[cursor++] = 0xB8; Write32(code + cursor, SystemCallBase + (uint)DefenderWin32Api.GetDllAttachThunk); cursor += 4;
            Emit2(code, ref cursor, 0x0F, 0x05); Emit3(code, ref cursor, 0x48, 0x85, 0xC0);
            code[cursor++] = 0x74; int jump = cursor++; Emit4(code, ref cursor, 0x48, 0x83, 0xEC, 0x28); Emit2(code, ref cursor, 0xFF, 0xD0); Emit4(code, ref cursor, 0x48, 0x83, 0xC4, 0x28);
            code[jump] = (byte)(cursor - jump - 1); Emit3(code, ref cursor, 0x48, 0x89, 0xD8);
            code[cursor++] = 0x5F; // pop rdi
            code[cursor++] = 0x5B; // pop rbx
            code[cursor++] = 0xC3;
        }
        else
        {
            // Win64 nonvolatile registers RDI and RSI must survive every API
            // call. The DefenderOS syscall ABI uses both as input registers.
            code[cursor++] = 0x57; // push rdi
            code[cursor++] = 0x56; // push rsi
            Emit3(code, ref cursor, 0x48, 0x89, 0xCF);
            Emit3(code, ref cursor, 0x48, 0x89, 0xD6);
            Emit3(code, ref cursor, 0x4C, 0x89, 0xC2);
            Emit3(code, ref cursor, 0x4D, 0x89, 0xCA);
            // Two pushes move Win64 argument #5/#6 from +0x28/+0x30
            // to +0x38/+0x40. Pass the original RSP for extended APIs.
            Emit5(code, ref cursor, 0x4C, 0x8B, 0x44, 0x24, 0x38);
            if (RequiresStackContext(api)) Emit5(code, ref cursor, 0x4C, 0x8D, 0x4C, 0x24, 0x10);
            else Emit5(code, ref cursor, 0x4C, 0x8B, 0x4C, 0x24, 0x40);
            code[cursor++] = 0xB8; Write32(code + cursor, SystemCallBase + (uint)api); cursor += 4;
            Emit2(code, ref cursor, 0x0F, 0x05);
            code[cursor++] = 0x5E; // pop rsi
            code[cursor++] = 0x5F; // pop rdi
            code[cursor++] = 0xC3;
        }
        if (!UserAddressSpaceManager.WriteVirtual(process, address, code, ThunkSize)) return 0;
        state->ThunkAddresses[(int)api] = address;
        state->ThunkCount++;
        return address;
    }


    private static bool RequiresStackContext(DefenderWin32Api api)
    {
        return api == DefenderWin32Api.CreateWindowExA || api == DefenderWin32Api.CreateWindowExW ||
            api == DefenderWin32Api.CreateFontA || api == DefenderWin32Api.CreateFontW ||
            api == DefenderWin32Api.BitBlt || api == DefenderWin32Api.D3D11CreateDevice ||
            api == DefenderWin32Api.D3D11CreateDeviceAndSwapChain || api == DefenderWin32Api.D3D9CreateDevice ||
            api == DefenderWin32Api.D3D10CreateDevice || api == DefenderWin32Api.D3D10CreateDeviceAndSwapChain ||
            api == DefenderWin32Api.D3DCompile || api == DefenderWin32Api.D3D12CreateCommandList ||
            api == DefenderWin32Api.CreateServiceA || api == DefenderWin32Api.CreateServiceW;
    }

    internal static bool TryMapOrdinal(byte* dll, int dllLength, ushort ordinal, out DefenderWin32Api api)
    {
        api = 0;
        // Windows system-DLL ordinals are version-specific. Defender's virtual import library
        // deliberately uses stable ordinals equal to DefenderWin32Api identifiers.
        if (!EqualsIgnoreCase(dll, dllLength, "DEFENDER32.DLL") || ordinal == 0 ||
            ordinal > (ushort)DefenderWin32Api.RtlGetCurrentPeb)
            return false;
        api = (DefenderWin32Api)ordinal;
        return true;
    }

    internal static bool TryMapApi(byte* dll, int dllLength, byte* function, int functionLength,
        out DefenderWin32Api api)
    {
        api = 0;
        bool kernel = EqualsIgnoreCase(dll, dllLength, "KERNEL32.DLL") ||
            EqualsIgnoreCase(dll, dllLength, "KERNELBASE.DLL") ||
            (IsApiSet(dll, dllLength) && !IsCrtApiSet(dll, dllLength));
        bool ntdll = EqualsIgnoreCase(dll, dllLength, "NTDLL.DLL");
        bool user32 = EqualsIgnoreCase(dll, dllLength, "USER32.DLL");
        bool gdi32 = EqualsIgnoreCase(dll, dllLength, "GDI32.DLL");
        bool d3d9 = EqualsIgnoreCase(dll, dllLength, "D3D9.DLL");
        bool d3d10 = EqualsIgnoreCase(dll, dllLength, "D3D10.DLL") || EqualsIgnoreCase(dll, dllLength, "D3D10_1.DLL");
        bool d3d11 = EqualsIgnoreCase(dll, dllLength, "D3D11.DLL");
        bool d3d12 = EqualsIgnoreCase(dll, dllLength, "D3D12.DLL");
        bool d3dCompiler = StartsWithIgnoreCase(dll, dllLength, "D3DCOMPILER_");
        bool dxgi = EqualsIgnoreCase(dll, dllLength, "DXGI.DLL");
        bool d2d = EqualsIgnoreCase(dll, dllLength, "D2D1.DLL");
        bool dwrite = EqualsIgnoreCase(dll, dllLength, "DWRITE.DLL");
        bool xaudio = StartsWithIgnoreCase(dll, dllLength, "XAUDIO2_");
        bool ddraw = EqualsIgnoreCase(dll, dllLength, "DDRAW.DLL");
        bool advapi32 = EqualsIgnoreCase(dll, dllLength, "ADVAPI32.DLL");
        bool ole32 = EqualsIgnoreCase(dll, dllLength, "OLE32.DLL") || EqualsIgnoreCase(dll, dllLength, "COMBASE.DLL");
        bool crt = EqualsIgnoreCase(dll, dllLength, "MSVCRT.DLL") ||
            EqualsIgnoreCase(dll, dllLength, "UCRTBASE.DLL") || IsCrtApiSet(dll, dllLength);
        if (EqualsIgnoreCase(dll, dllLength, "DEFENDER32.DLL"))
            return MapDefender(function, functionLength, out api);
        if (kernel) return MapKernel(function, functionLength, out api);
        if (ntdll) return MapNtdll(function, functionLength, out api);
        if (user32) return MapUser32(function, functionLength, out api);
        if (gdi32) return MapGdi32(function, functionLength, out api);
        if (d3d9) return MapD3D9(function, functionLength, out api);
        if (d3d10) return MapD3D10(function, functionLength, out api);
        if (d3d11) return MapD3D11(function, functionLength, out api);
        if (d3d12) return MapD3D12(function, functionLength, out api);
        if (d3dCompiler) return MapD3DCompiler(function, functionLength, out api);
        if (dxgi) return MapDxgi(function, functionLength, out api);
        if (d2d) return MapD2D(function, functionLength, out api);
        if (dwrite) return MapDWrite(function, functionLength, out api);
        if (xaudio) return MapXAudio(function, functionLength, out api);
        if (ddraw) return MapDirectDraw(function, functionLength, out api);
        if (advapi32) return MapAdvapi32(function, functionLength, out api);
        if (ole32) return MapOle32(function, functionLength, out api);
        if (crt) return MapCrt(function, functionLength, out api);
        return false;
    }

    private static bool MapKernel(byte* name, int length, out DefenderWin32Api api)
    {
        api = 0;
        if (EqualsAscii(name, length, "ExitProcess")) api = DefenderWin32Api.ExitProcess;
        else if (EqualsAscii(name, length, "GetStdHandle")) api = DefenderWin32Api.GetStdHandle;
        else if (EqualsAscii(name, length, "WriteFile")) api = DefenderWin32Api.WriteFile;
        else if (EqualsAscii(name, length, "ReadFile")) api = DefenderWin32Api.ReadFile;
        else if (EqualsAscii(name, length, "CreateFileA")) api = DefenderWin32Api.CreateFileA;
        else if (EqualsAscii(name, length, "CreateFileW")) api = DefenderWin32Api.CreateFileW;
        else if (EqualsAscii(name, length, "GetFileSize")) api = DefenderWin32Api.GetFileSize;
        else if (EqualsAscii(name, length, "GetFileSizeEx")) api = DefenderWin32Api.GetFileSizeEx;
        else if (EqualsAscii(name, length, "SetFilePointer")) api = DefenderWin32Api.SetFilePointer;
        else if (EqualsAscii(name, length, "SetFilePointerEx")) api = DefenderWin32Api.SetFilePointerEx;
        else if (EqualsAscii(name, length, "CreateDirectoryA")) api = DefenderWin32Api.CreateDirectoryA;
        else if (EqualsAscii(name, length, "CreateDirectoryW")) api = DefenderWin32Api.CreateDirectoryW;
        else if (EqualsAscii(name, length, "RemoveDirectoryA")) api = DefenderWin32Api.RemoveDirectoryA;
        else if (EqualsAscii(name, length, "RemoveDirectoryW")) api = DefenderWin32Api.RemoveDirectoryW;
        else if (EqualsAscii(name, length, "DeleteFileA")) api = DefenderWin32Api.DeleteFileA;
        else if (EqualsAscii(name, length, "DeleteFileW")) api = DefenderWin32Api.DeleteFileW;
        else if (EqualsAscii(name, length, "GetFileAttributesA")) api = DefenderWin32Api.GetFileAttributesA;
        else if (EqualsAscii(name, length, "GetFileAttributesW")) api = DefenderWin32Api.GetFileAttributesW;
        else if (EqualsAscii(name, length, "GetFileAttributesExA")) api = DefenderWin32Api.GetFileAttributesExA;
        else if (EqualsAscii(name, length, "GetFileAttributesExW")) api = DefenderWin32Api.GetFileAttributesExW;
        else if (EqualsAscii(name, length, "CloseHandle")) api = DefenderWin32Api.CloseHandle;
        else if (EqualsAscii(name, length, "GetLastError")) api = DefenderWin32Api.GetLastError;
        else if (EqualsAscii(name, length, "SetLastError")) api = DefenderWin32Api.SetLastError;
        else if (EqualsAscii(name, length, "GetCurrentProcessId")) api = DefenderWin32Api.GetCurrentProcessId;
        else if (EqualsAscii(name, length, "GetCurrentThreadId")) api = DefenderWin32Api.GetCurrentThreadId;
        else if (EqualsAscii(name, length, "GetCurrentProcess")) api = DefenderWin32Api.GetCurrentProcess;
        else if (EqualsAscii(name, length, "GetCurrentThread")) api = DefenderWin32Api.GetCurrentThread;
        else if (EqualsAscii(name, length, "Sleep")) api = DefenderWin32Api.Sleep;
        else if (EqualsAscii(name, length, "GetTickCount")) api = DefenderWin32Api.GetTickCount;
        else if (EqualsAscii(name, length, "GetTickCount64")) api = DefenderWin32Api.GetTickCount64;
        else if (EqualsAscii(name, length, "QueryPerformanceCounter")) api = DefenderWin32Api.QueryPerformanceCounter;
        else if (EqualsAscii(name, length, "QueryPerformanceFrequency")) api = DefenderWin32Api.QueryPerformanceFrequency;
        else if (EqualsAscii(name, length, "GetCommandLineA")) api = DefenderWin32Api.GetCommandLineA;
        else if (EqualsAscii(name, length, "GetCommandLineW")) api = DefenderWin32Api.GetCommandLineW;
        else if (EqualsAscii(name, length, "GetModuleHandleA")) api = DefenderWin32Api.GetModuleHandleA;
        else if (EqualsAscii(name, length, "GetModuleHandleW")) api = DefenderWin32Api.GetModuleHandleW;
        else if (EqualsAscii(name, length, "GetModuleFileNameA")) api = DefenderWin32Api.GetModuleFileNameA;
        else if (EqualsAscii(name, length, "GetModuleFileNameW")) api = DefenderWin32Api.GetModuleFileNameW;
        else if (EqualsAscii(name, length, "GetSystemInfo")) api = DefenderWin32Api.GetSystemInfo;
        else if (EqualsAscii(name, length, "GetNativeSystemInfo")) api = DefenderWin32Api.GetNativeSystemInfo;
        else if (EqualsAscii(name, length, "GetFileType")) api = DefenderWin32Api.GetFileType;
        else if (EqualsAscii(name, length, "GetEnvironmentVariableA")) api = DefenderWin32Api.GetEnvironmentVariableA;
        else if (EqualsAscii(name, length, "GetEnvironmentVariableW")) api = DefenderWin32Api.GetEnvironmentVariableW;
        else if (EqualsAscii(name, length, "GetTempPathA")) api = DefenderWin32Api.GetTempPathA;
        else if (EqualsAscii(name, length, "GetTempPathW")) api = DefenderWin32Api.GetTempPathW;
        else if (EqualsAscii(name, length, "GetSystemDirectoryA")) api = DefenderWin32Api.GetSystemDirectoryA;
        else if (EqualsAscii(name, length, "GetSystemDirectoryW")) api = DefenderWin32Api.GetSystemDirectoryW;
        else if (EqualsAscii(name, length, "GetWindowsDirectoryA")) api = DefenderWin32Api.GetWindowsDirectoryA;
        else if (EqualsAscii(name, length, "GetWindowsDirectoryW")) api = DefenderWin32Api.GetWindowsDirectoryW;
        else if (EqualsAscii(name, length, "GetCurrentDirectoryA")) api = DefenderWin32Api.GetCurrentDirectoryA;
        else if (EqualsAscii(name, length, "GetCurrentDirectoryW")) api = DefenderWin32Api.GetCurrentDirectoryW;
        else if (EqualsAscii(name, length, "GetLogicalDrives")) api = DefenderWin32Api.GetLogicalDrives;
        else if (EqualsAscii(name, length, "GetComputerNameA")) api = DefenderWin32Api.GetComputerNameA;
        else if (EqualsAscii(name, length, "GetComputerNameW")) api = DefenderWin32Api.GetComputerNameW;
        else if (EqualsAscii(name, length, "GetProcessId")) api = DefenderWin32Api.GetProcessId;
        else if (EqualsAscii(name, length, "LoadLibraryA")) api = DefenderWin32Api.LoadLibraryA;
        else if (EqualsAscii(name, length, "LoadLibraryW")) api = DefenderWin32Api.LoadLibraryW;
        else if (EqualsAscii(name, length, "GetProcAddress")) api = DefenderWin32Api.GetProcAddress;
        else if (EqualsAscii(name, length, "FreeLibrary")) api = DefenderWin32Api.FreeLibrary;
        else if (EqualsAscii(name, length, "GetProcessHeap")) api = DefenderWin32Api.GetProcessHeap;
        else if (EqualsAscii(name, length, "HeapAlloc")) api = DefenderWin32Api.HeapAlloc;
        else if (EqualsAscii(name, length, "HeapFree")) api = DefenderWin32Api.HeapFree;
        else if (EqualsAscii(name, length, "HeapReAlloc")) api = DefenderWin32Api.HeapReAlloc;
        else if (EqualsAscii(name, length, "HeapSize")) api = DefenderWin32Api.HeapSize;
        else if (EqualsAscii(name, length, "VirtualAlloc")) api = DefenderWin32Api.VirtualAlloc;
        else if (EqualsAscii(name, length, "VirtualFree")) api = DefenderWin32Api.VirtualFree;
        else if (EqualsAscii(name, length, "VirtualProtect")) api = DefenderWin32Api.VirtualProtect;
        else if (EqualsAscii(name, length, "TerminateProcess")) api = DefenderWin32Api.TerminateProcess;
        else if (EqualsAscii(name, length, "IsDebuggerPresent")) api = DefenderWin32Api.IsDebuggerPresent;
        else if (EqualsAscii(name, length, "GetStartupInfoA")) api = DefenderWin32Api.GetStartupInfoA;
        else if (EqualsAscii(name, length, "GetStartupInfoW")) api = DefenderWin32Api.GetStartupInfoW;
        else if (EqualsAscii(name, length, "GetSystemTimeAsFileTime")) api = DefenderWin32Api.GetSystemTimeAsFileTime;
        else if (EqualsAscii(name, length, "TlsAlloc")) api = DefenderWin32Api.TlsAlloc;
        else if (EqualsAscii(name, length, "TlsFree")) api = DefenderWin32Api.TlsFree;
        else if (EqualsAscii(name, length, "TlsGetValue")) api = DefenderWin32Api.TlsGetValue;
        else if (EqualsAscii(name, length, "TlsSetValue")) api = DefenderWin32Api.TlsSetValue;
        else if (EqualsAscii(name, length, "TryEnterCriticalSection")) api = DefenderWin32Api.TryEnterCriticalSection;
        else if (EqualsAscii(name, length, "InitializeCriticalSection")) api = DefenderWin32Api.InitializeCriticalSection;
        else if (EqualsAscii(name, length, "InitializeCriticalSectionAndSpinCount")) api = DefenderWin32Api.InitializeCriticalSectionAndSpinCount;
        else if (EqualsAscii(name, length, "DeleteCriticalSection")) api = DefenderWin32Api.DeleteCriticalSection;
        else if (EqualsAscii(name, length, "EnterCriticalSection")) api = DefenderWin32Api.EnterCriticalSection;
        else if (EqualsAscii(name, length, "LeaveCriticalSection")) api = DefenderWin32Api.LeaveCriticalSection;
        else if (EqualsAscii(name, length, "SetUnhandledExceptionFilter")) api = DefenderWin32Api.SetUnhandledExceptionFilter;
        else if (EqualsAscii(name, length, "UnhandledExceptionFilter")) api = DefenderWin32Api.UnhandledExceptionFilter;
        else if (EqualsAscii(name, length, "OutputDebugStringA")) api = DefenderWin32Api.OutputDebugStringA;
        else if (EqualsAscii(name, length, "OutputDebugStringW")) api = DefenderWin32Api.OutputDebugStringW;
        else if (EqualsAscii(name, length, "GetACP")) api = DefenderWin32Api.GetACP;
        else if (EqualsAscii(name, length, "GetOEMCP")) api = DefenderWin32Api.GetOEMCP;
        else if (EqualsAscii(name, length, "GetConsoleMode")) api = DefenderWin32Api.GetConsoleMode;
        else if (EqualsAscii(name, length, "SetConsoleMode")) api = DefenderWin32Api.SetConsoleMode;
        else if (EqualsAscii(name, length, "FlushFileBuffers")) api = DefenderWin32Api.FlushFileBuffers;
        else if (EqualsAscii(name, length, "GetEnvironmentStringsW")) api = DefenderWin32Api.GetEnvironmentStringsW;
        else if (EqualsAscii(name, length, "FreeEnvironmentStringsW")) api = DefenderWin32Api.FreeEnvironmentStringsW;
        else if (EqualsAscii(name, length, "GetEnvironmentStrings")) api = DefenderWin32Api.GetEnvironmentStringsA;
        else if (EqualsAscii(name, length, "FreeEnvironmentStringsA")) api = DefenderWin32Api.FreeEnvironmentStringsA;
        else if (EqualsAscii(name, length, "GetVersion")) api = DefenderWin32Api.GetVersion;
        else if (EqualsAscii(name, length, "GetVersionExA")) api = DefenderWin32Api.GetVersionExA;
        else if (EqualsAscii(name, length, "GetVersionExW")) api = DefenderWin32Api.GetVersionExW;
        else return false;
        return true;
    }

    private static bool MapNtdll(byte* name, int length, out DefenderWin32Api api)
    {
        api = 0;
        if (EqualsAscii(name, length, "RtlInitializeCriticalSection")) api = DefenderWin32Api.RtlInitializeCriticalSection;
        else if (EqualsAscii(name, length, "RtlDeleteCriticalSection")) api = DefenderWin32Api.RtlDeleteCriticalSection;
        else if (EqualsAscii(name, length, "RtlEnterCriticalSection")) api = DefenderWin32Api.RtlEnterCriticalSection;
        else if (EqualsAscii(name, length, "RtlLeaveCriticalSection")) api = DefenderWin32Api.RtlLeaveCriticalSection;
        else if (EqualsAscii(name, length, "RtlTryEnterCriticalSection")) api = DefenderWin32Api.RtlTryEnterCriticalSection;
        else if (EqualsAscii(name, length, "RtlGetCurrentPeb")) api = DefenderWin32Api.RtlGetCurrentPeb;
        else if (EqualsAscii(name, length, "RtlGetLastWin32Error")) api = DefenderWin32Api.RtlGetLastWin32Error;
        else if (EqualsAscii(name, length, "RtlSetLastWin32Error")) api = DefenderWin32Api.RtlSetLastWin32Error;
        else if (EqualsAscii(name, length, "RtlExitUserProcess")) api = DefenderWin32Api.RtlExitUserProcess;
        else if (EqualsAscii(name, length, "RtlAllocateHeap")) api = DefenderWin32Api.RtlAllocateHeap;
        else if (EqualsAscii(name, length, "RtlFreeHeap")) api = DefenderWin32Api.RtlFreeHeap;
        else if (EqualsAscii(name, length, "RtlSizeHeap")) api = DefenderWin32Api.RtlSizeHeap;
        else if (EqualsAscii(name, length, "RtlReAllocateHeap")) api = DefenderWin32Api.RtlReAllocateHeap;
        else if (EqualsAscii(name, length, "NtTerminateProcess")) api = DefenderWin32Api.NtTerminateProcess;
        else if (EqualsAscii(name, length, "NtLoadDriver")) api = DefenderWin32Api.NtLoadDriver;
        else if (EqualsAscii(name, length, "NtUnloadDriver")) api = DefenderWin32Api.NtUnloadDriver;
        else return false;
        return true;
    }

    private static bool MapUser32(byte* name, int length, out DefenderWin32Api api)
    {
        api = 0;
        if (EqualsAscii(name, length, "MessageBoxA")) api = DefenderWin32Api.MessageBoxA;
        else if (EqualsAscii(name, length, "MessageBoxW")) api = DefenderWin32Api.MessageBoxW;
        else if (EqualsAscii(name, length, "PostQuitMessage")) api = DefenderWin32Api.PostQuitMessage;
        else if (EqualsAscii(name, length, "GetMessageA")) api = DefenderWin32Api.GetMessageA;
        else if (EqualsAscii(name, length, "GetMessageW")) api = DefenderWin32Api.GetMessageW;
        else if (EqualsAscii(name, length, "TranslateMessage")) api = DefenderWin32Api.TranslateMessage;
        else if (EqualsAscii(name, length, "DispatchMessageA")) api = DefenderWin32Api.DispatchMessageA;
        else if (EqualsAscii(name, length, "DispatchMessageW")) api = DefenderWin32Api.DispatchMessageW;
        else if (EqualsAscii(name, length, "RegisterClassExA")) api = DefenderWin32Api.RegisterClassExA;
        else if (EqualsAscii(name, length, "RegisterClassExW")) api = DefenderWin32Api.RegisterClassExW;
        else if (EqualsAscii(name, length, "CreateWindowExA")) api = DefenderWin32Api.CreateWindowExA;
        else if (EqualsAscii(name, length, "CreateWindowExW")) api = DefenderWin32Api.CreateWindowExW;
        else if (EqualsAscii(name, length, "DestroyWindow")) api = DefenderWin32Api.DestroyWindow;
        else if (EqualsAscii(name, length, "ShowWindow")) api = DefenderWin32Api.ShowWindow;
        else if (EqualsAscii(name, length, "UpdateWindow")) api = DefenderWin32Api.UpdateWindow;
        else if (EqualsAscii(name, length, "DefWindowProcA")) api = DefenderWin32Api.DefWindowProcA;
        else if (EqualsAscii(name, length, "DefWindowProcW")) api = DefenderWin32Api.DefWindowProcW;
        else if (EqualsAscii(name, length, "GetDC")) api = DefenderWin32Api.GetDC;
        else if (EqualsAscii(name, length, "ReleaseDC")) api = DefenderWin32Api.ReleaseDC;
        else if (EqualsAscii(name, length, "BeginPaint")) api = DefenderWin32Api.BeginPaint;
        else if (EqualsAscii(name, length, "EndPaint")) api = DefenderWin32Api.EndPaint;
        else if (EqualsAscii(name, length, "GetClientRect")) api = DefenderWin32Api.GetClientRect;
        else if (EqualsAscii(name, length, "SetWindowTextA")) api = DefenderWin32Api.SetWindowTextA;
        else if (EqualsAscii(name, length, "SetWindowTextW")) api = DefenderWin32Api.SetWindowTextW;
        else if (EqualsAscii(name, length, "PostMessageA")) api = DefenderWin32Api.PostMessageA;
        else if (EqualsAscii(name, length, "PostMessageW")) api = DefenderWin32Api.PostMessageW;
        else if (EqualsAscii(name, length, "PeekMessageA")) api = DefenderWin32Api.PeekMessageA;
        else if (EqualsAscii(name, length, "PeekMessageW")) api = DefenderWin32Api.PeekMessageW;
        else if (EqualsAscii(name, length, "FillRect")) api = DefenderWin32Api.FillRect;
        else return false;
        return true;
    }

    private static bool MapGdi32(byte* name, int length, out DefenderWin32Api api)
    {
        api = 0;
        if (EqualsAscii(name, length, "CreateSolidBrush")) api = DefenderWin32Api.CreateSolidBrush;
        else if (EqualsAscii(name, length, "CreatePen")) api = DefenderWin32Api.CreatePen;
        else if (EqualsAscii(name, length, "CreateFontA") || EqualsAscii(name, length, "CreateFontIndirectA")) api = DefenderWin32Api.CreateFontA;
        else if (EqualsAscii(name, length, "CreateFontW") || EqualsAscii(name, length, "CreateFontIndirectW")) api = DefenderWin32Api.CreateFontW;
        else if (EqualsAscii(name, length, "SelectObject")) api = DefenderWin32Api.SelectObject;
        else if (EqualsAscii(name, length, "DeleteObject")) api = DefenderWin32Api.DeleteObject;
        else if (EqualsAscii(name, length, "Rectangle")) api = DefenderWin32Api.Rectangle;
        else if (EqualsAscii(name, length, "MoveToEx")) api = DefenderWin32Api.MoveToEx;
        else if (EqualsAscii(name, length, "LineTo")) api = DefenderWin32Api.LineTo;
        else if (EqualsAscii(name, length, "TextOutA")) api = DefenderWin32Api.TextOutA;
        else if (EqualsAscii(name, length, "TextOutW")) api = DefenderWin32Api.TextOutW;
        else if (EqualsAscii(name, length, "SetPixel")) api = DefenderWin32Api.SetPixel;
        else if (EqualsAscii(name, length, "GetPixel")) api = DefenderWin32Api.GetPixel;
        else if (EqualsAscii(name, length, "BitBlt")) api = DefenderWin32Api.BitBlt;
        else if (EqualsAscii(name, length, "CreateCompatibleDC")) api = DefenderWin32Api.CreateCompatibleDC;
        else if (EqualsAscii(name, length, "DeleteDC")) api = DefenderWin32Api.DeleteDC;
        else if (EqualsAscii(name, length, "CreateCompatibleBitmap")) api = DefenderWin32Api.CreateCompatibleBitmap;
        else if (EqualsAscii(name, length, "SetTextColor")) api = DefenderWin32Api.SetTextColor;
        else if (EqualsAscii(name, length, "SetBkColor")) api = DefenderWin32Api.SetBkColor;
        else return false;
        return true;
    }

    private static bool MapD3D9(byte* name, int length, out DefenderWin32Api api)
    { api = EqualsAscii(name, length, "Direct3DCreate9") || EqualsAscii(name, length, "Direct3DCreate9Ex") ? DefenderWin32Api.Direct3DCreate9 : 0; return api != 0; }

    private static bool MapD3D10(byte* name, int length, out DefenderWin32Api api)
    {
        if (EqualsAscii(name, length, "D3D10CreateDevice") || EqualsAscii(name, length, "D3D10CreateDevice1")) api = DefenderWin32Api.D3D10CreateDevice;
        else if (EqualsAscii(name, length, "D3D10CreateDeviceAndSwapChain") || EqualsAscii(name, length, "D3D10CreateDeviceAndSwapChain1")) api = DefenderWin32Api.D3D10CreateDeviceAndSwapChain;
        else api = 0; return api != 0;
    }

    private static bool MapD3D11(byte* name, int length, out DefenderWin32Api api)
    {
        if (EqualsAscii(name, length, "D3D11CreateDevice")) api = DefenderWin32Api.D3D11CreateDevice;
        else if (EqualsAscii(name, length, "D3D11CreateDeviceAndSwapChain")) api = DefenderWin32Api.D3D11CreateDeviceAndSwapChain;
        else api = 0;
        return api != 0;
    }
    private static bool MapD3D12(byte* name, int length, out DefenderWin32Api api)
    {
        if (EqualsAscii(name, length, "D3D12CreateDevice")) api = DefenderWin32Api.D3D12CreateDevice;
        else if (EqualsAscii(name, length, "D3D12GetDebugInterface")) api = DefenderWin32Api.D3D12GetDebugInterface;
        else api = 0; return api != 0;
    }

    private static bool MapD3DCompiler(byte* name, int length, out DefenderWin32Api api)
    {
        if (EqualsAscii(name, length, "D3DCompile") || EqualsAscii(name, length, "D3DCompile2")) api = DefenderWin32Api.D3DCompile;
        else if (EqualsAscii(name, length, "D3DReflect") || EqualsAscii(name, length, "D3DReflectLibrary")) api = DefenderWin32Api.D3DReflect;
        else api = 0; return api != 0;
    }

    private static bool MapDxgi(byte* name, int length, out DefenderWin32Api api)
    { api = EqualsAscii(name, length, "CreateDXGIFactory1") || EqualsAscii(name, length, "CreateDXGIFactory") ? DefenderWin32Api.CreateDXGIFactory1 : 0; return api != 0; }
    private static bool MapD2D(byte* name, int length, out DefenderWin32Api api)
    { api = EqualsAscii(name, length, "D2D1CreateFactory") ? DefenderWin32Api.D2D1CreateFactory : 0; return api != 0; }
    private static bool MapDWrite(byte* name, int length, out DefenderWin32Api api)
    { api = EqualsAscii(name, length, "DWriteCreateFactory") ? DefenderWin32Api.DWriteCreateFactory : 0; return api != 0; }
    private static bool MapXAudio(byte* name, int length, out DefenderWin32Api api)
    { api = EqualsAscii(name, length, "XAudio2Create") ? DefenderWin32Api.XAudio2Create : 0; return api != 0; }
    private static bool MapDirectDraw(byte* name, int length, out DefenderWin32Api api)
    { api = EqualsAscii(name, length, "DirectDrawCreateEx") || EqualsAscii(name, length, "DirectDrawCreate") ? DefenderWin32Api.DirectDrawCreateEx : 0; return api != 0; }

    private static bool MapAdvapi32(byte* name, int length, out DefenderWin32Api api)
    {
        api = 0;
        if (EqualsAscii(name, length, "RegOpenKeyExA")) api = DefenderWin32Api.RegOpenKeyExA;
        else if (EqualsAscii(name, length, "RegOpenKeyExW")) api = DefenderWin32Api.RegOpenKeyExW;
        else if (EqualsAscii(name, length, "RegQueryValueExA")) api = DefenderWin32Api.RegQueryValueExA;
        else if (EqualsAscii(name, length, "RegQueryValueExW")) api = DefenderWin32Api.RegQueryValueExW;
        else if (EqualsAscii(name, length, "RegSetValueExA")) api = DefenderWin32Api.RegSetValueExA;
        else if (EqualsAscii(name, length, "RegSetValueExW")) api = DefenderWin32Api.RegSetValueExW;
        else if (EqualsAscii(name, length, "RegCloseKey")) api = DefenderWin32Api.RegCloseKey;
        else if (EqualsAscii(name, length, "RegDeleteValueA")) api = DefenderWin32Api.RegDeleteValueA;
        else if (EqualsAscii(name, length, "RegDeleteValueW")) api = DefenderWin32Api.RegDeleteValueW;
        else if (EqualsAscii(name, length, "OpenSCManagerA")) api = DefenderWin32Api.OpenSCManagerA;
        else if (EqualsAscii(name, length, "OpenSCManagerW")) api = DefenderWin32Api.OpenSCManagerW;
        else if (EqualsAscii(name, length, "CreateServiceA")) api = DefenderWin32Api.CreateServiceA;
        else if (EqualsAscii(name, length, "CreateServiceW")) api = DefenderWin32Api.CreateServiceW;
        else if (EqualsAscii(name, length, "OpenServiceA")) api = DefenderWin32Api.OpenServiceA;
        else if (EqualsAscii(name, length, "OpenServiceW")) api = DefenderWin32Api.OpenServiceW;
        else if (EqualsAscii(name, length, "StartServiceA")) api = DefenderWin32Api.StartServiceA;
        else if (EqualsAscii(name, length, "StartServiceW")) api = DefenderWin32Api.StartServiceW;
        else if (EqualsAscii(name, length, "ControlService")) api = DefenderWin32Api.ControlService;
        else if (EqualsAscii(name, length, "DeleteService")) api = DefenderWin32Api.DeleteService;
        else if (EqualsAscii(name, length, "CloseServiceHandle")) api = DefenderWin32Api.CloseServiceHandle;
        else if (EqualsAscii(name, length, "StartServiceCtrlDispatcherA")) api = DefenderWin32Api.StartServiceCtrlDispatcherA;
        else if (EqualsAscii(name, length, "StartServiceCtrlDispatcherW")) api = DefenderWin32Api.StartServiceCtrlDispatcherW;
        else if (EqualsAscii(name, length, "RegisterServiceCtrlHandlerA")) api = DefenderWin32Api.RegisterServiceCtrlHandlerA;
        else if (EqualsAscii(name, length, "RegisterServiceCtrlHandlerW")) api = DefenderWin32Api.RegisterServiceCtrlHandlerW;
        else if (EqualsAscii(name, length, "SetServiceStatus")) api = DefenderWin32Api.SetServiceStatus;
        else return false;
        return true;
    }

    private static bool MapOle32(byte* name, int length, out DefenderWin32Api api)
    {
        api = 0;
        if (EqualsAscii(name, length, "CoInitializeEx") || EqualsAscii(name, length, "CoInitialize")) api = DefenderWin32Api.CoInitializeEx;
        else if (EqualsAscii(name, length, "CoUninitialize")) api = DefenderWin32Api.CoUninitialize;
        else if (EqualsAscii(name, length, "CoTaskMemAlloc")) api = DefenderWin32Api.CoTaskMemAlloc;
        else if (EqualsAscii(name, length, "CoTaskMemFree")) api = DefenderWin32Api.CoTaskMemFree;
        else if (EqualsAscii(name, length, "CoTaskMemRealloc")) api = DefenderWin32Api.CoTaskMemRealloc;
        else if (EqualsAscii(name, length, "CoCreateInstance")) api = DefenderWin32Api.CoCreateInstance;
        else return false;
        return true;
    }

    private static bool MapDefender(byte* name, int length, out DefenderWin32Api api)
    {
        // Only explicitly supported exports; no implicit ordinal->API cast for arbitrary modules.
        return MapKernel(name, length, out api) || MapCrt(name, length, out api);
    }

    private static bool MapCrt(byte* name, int length, out DefenderWin32Api api)
    {
        api = 0;
        if (EqualsAscii(name, length, "memset")) api = DefenderWin32Api.MemSet;
        else if (EqualsAscii(name, length, "memcpy")) api = DefenderWin32Api.MemCpy;
        else if (EqualsAscii(name, length, "memmove")) api = DefenderWin32Api.MemMove;
        else if (EqualsAscii(name, length, "strlen")) api = DefenderWin32Api.StrLen;
        else if (EqualsAscii(name, length, "wcslen")) api = DefenderWin32Api.WcsLen;
        else if (EqualsAscii(name, length, "malloc")) api = DefenderWin32Api.Malloc;
        else if (EqualsAscii(name, length, "free")) api = DefenderWin32Api.Free;
        else if (EqualsAscii(name, length, "calloc")) api = DefenderWin32Api.Calloc;
        else if (EqualsAscii(name, length, "realloc")) api = DefenderWin32Api.Realloc;
        else return false;
        return true;
    }

    internal static bool IsSupportedLibrary(byte* name, int length) =>
        EqualsIgnoreCase(name, length, "KERNEL32.DLL") || EqualsIgnoreCase(name, length, "KERNELBASE.DLL") ||
        EqualsIgnoreCase(name, length, "NTDLL.DLL") || EqualsIgnoreCase(name, length, "USER32.DLL") ||
        EqualsIgnoreCase(name, length, "GDI32.DLL") || EqualsIgnoreCase(name, length, "D3D11.DLL") ||
        EqualsIgnoreCase(name, length, "DXGI.DLL") || EqualsIgnoreCase(name, length, "ADVAPI32.DLL") || EqualsIgnoreCase(name, length, "OLE32.DLL") ||
        EqualsIgnoreCase(name, length, "COMBASE.DLL") || EqualsIgnoreCase(name, length, "MSVCRT.DLL") ||
        EqualsIgnoreCase(name, length, "UCRTBASE.DLL") ||
        EqualsIgnoreCase(name, length, "DEFENDER32.DLL") ||
        EqualsIgnoreCase(name, length, "D3D9.DLL") ||
        EqualsIgnoreCase(name, length, "D3D10.DLL") || EqualsIgnoreCase(name, length, "D3D10_1.DLL") ||
        EqualsIgnoreCase(name, length, "D3D12.DLL") ||
        EqualsIgnoreCase(name, length, "D2D1.DLL") || EqualsIgnoreCase(name, length, "DWRITE.DLL") ||
        EqualsIgnoreCase(name, length, "DDRAW.DLL") ||
        StartsWithIgnoreCase(name, length, "D3DCOMPILER_") ||
        StartsWithIgnoreCase(name, length, "XAUDIO2_") || IsApiSet(name, length);
    private static bool IsApiSet(byte* name, int length) => length > 11 &&
        (StartsWithIgnoreCase(name, length, "API-MS-WIN-") || StartsWithIgnoreCase(name, length, "EXT-MS-WIN-"));
    private static bool IsCrtApiSet(byte* name, int length) => length > 15 && StartsWithIgnoreCase(name, length, "API-MS-WIN-CRT-");

    internal static bool EqualsAscii(byte* value, int length, string expected)
    {
        if (value == null) return false;
        fixed (char* characters = expected)
        {
            int expectedLength = expected.Length;
            if (length != expectedLength) return false;
            for (int index = 0; index < length; index++) if (value[index] != (byte)characters[index]) return false;
        }
        return true;
    }

    internal static bool EqualsIgnoreCase(byte* value, int length, string expected)
    {
        if (value == null) return false;
        fixed (char* characters = expected)
        {
            int expectedLength = expected.Length;
            if (length != expectedLength) return false;
            for (int index = 0; index < length; index++)
            {
                byte left = value[index]; byte right = (byte)characters[index];
                if (left >= (byte)'a' && left <= (byte)'z') left = (byte)(left - 32);
                if (right >= (byte)'a' && right <= (byte)'z') right = (byte)(right - 32);
                if (left != right) return false;
            }
        }
        return true;
    }

    private static bool StartsWithIgnoreCase(byte* value, int length, string expected)
    {
        if (value == null) return false;
        fixed (char* characters = expected)
        {
            int expectedLength = expected.Length;
            if (length < expectedLength) return false;
            for (int index = 0; index < expectedLength; index++)
            {
                byte left = value[index]; byte right = (byte)characters[index];
                if (left >= (byte)'a' && left <= (byte)'z') left = (byte)(left - 32);
                if (right >= (byte)'a' && right <= (byte)'z') right = (byte)(right - 32);
                if (left != right) return false;
            }
        }
        return true;
    }

    private static void Emit2(byte* code, ref int cursor, byte a, byte b) { code[cursor++] = a; code[cursor++] = b; }
    private static void Emit3(byte* code, ref int cursor, byte a, byte b, byte c) { code[cursor++] = a; code[cursor++] = b; code[cursor++] = c; }
    private static void Emit4(byte* code, ref int cursor, byte a, byte b, byte c, byte d) { code[cursor++] = a; code[cursor++] = b; code[cursor++] = c; code[cursor++] = d; }
    private static void Emit5(byte* code, ref int cursor, byte a, byte b, byte c, byte d, byte e)
    { code[cursor++] = a; code[cursor++] = b; code[cursor++] = c; code[cursor++] = d; code[cursor++] = e; }
    private static void Write32(byte* destination, uint value)
    { destination[0]=(byte)value; destination[1]=(byte)(value>>8); destination[2]=(byte)(value>>16); destination[3]=(byte)(value>>24); }
}

internal static unsafe class DefenderWin32Loader
{
    private const ulong RuntimeBytes = 32UL * 1024UL;
    private const ulong DataBytes = 16UL * 1024UL;
    private const ulong HeapReserveBytes = 8UL * 1024UL * 1024UL;
    private const ulong UserRegionBase = UserAddressSpaceManager.DefaultImageBase;

    internal static DefenderCompatibilityLaunchResult Validate(byte* path, int pathLength)
    {
        uint fileBytes, cluster; byte attributes;
        if (path == null || pathLength <= 0 || !StorageStack.GetFileInfo(path, pathLength,
            out fileBytes, out cluster, out attributes) || (attributes & 0x10) != 0 ||
            fileBytes < 256 || fileBytes > DefenderWin32PeReader.MaximumImageBytes)
            return DefenderCompatibilityLaunchResult.InvalidImage;
        byte* file = (byte*)Kernel.AllocateKernelMemory(fileBytes, 16);
        if (file == null) return DefenderCompatibilityLaunchResult.ResourceLimit;
        int read;
        bool loaded = StorageStack.ReadFile(path, pathLength, file, (int)fileBytes, out read) && read == (int)fileBytes;
        DefenderWin32PeImage image = default;
        bool valid = loaded && DefenderWin32PeReader.Parse(file, fileBytes, &image) && image.CliBytes == 0;
        Kernel.FreeKernelMemory(file);
        return valid ? DefenderCompatibilityLaunchResult.Success : DefenderCompatibilityLaunchResult.InvalidImage;
    }

    internal static DefenderCompatibilityLaunchResult Launch(byte* path, int pathLength,
        byte* commandLine, int commandLineLength, uint ownerProcessId)
    {
        uint fileBytes, cluster; byte attributes;
        if (path == null || pathLength <= 0 || !StorageStack.GetFileInfo(path, pathLength,
            out fileBytes, out cluster, out attributes) || (attributes & 0x10) != 0 ||
            fileBytes < 256 || fileBytes > DefenderWin32PeReader.MaximumImageBytes)
            return DefenderCompatibilityLaunchResult.InvalidImage;
        byte* file = (byte*)Kernel.AllocateKernelMemory(fileBytes, 16);
        if (file == null) return DefenderCompatibilityLaunchResult.ResourceLimit;
        int read;
        if (!StorageStack.ReadFile(path, pathLength, file, (int)fileBytes, out read) || read != (int)fileBytes)
        { Kernel.FreeKernelMemory(file); return DefenderCompatibilityLaunchResult.InvalidImage; }
        DefenderWin32PeImage image = default;
        if (!DefenderWin32PeReader.Parse(file, fileBytes, &image) || image.CliBytes != 0)
        { Kernel.FreeKernelMemory(file); return DefenderCompatibilityLaunchResult.InvalidImage; }
        byte* processName = stackalloc byte[32];
        int processNameLength = CopyBaseName(path, pathLength, processName, 31);
        UserProcess* process = ProtectedExecution.CreateProcess(processName, processNameLength,
            (int)ownerProcessId, UserProcessPersonality.Windows);
        if (process == null) { Kernel.FreeKernelMemory(file); return DefenderCompatibilityLaunchResult.ResourceLimit; }
        process->Capabilities |= (ulong)(ProcessCapability.FileRead | ProcessCapability.FileWrite |
            ProcessCapability.RegistryWrite | ProcessCapability.Graphics | ProcessCapability.ThreadCreate);
        DefenderWin32ProcessState* state = DefenderWin32RuntimeState.Attach(process);
        if (state == null) { Kernel.FreeKernelMemory(file); process->State = UserProcessState.Faulted; return DefenderCompatibilityLaunchResult.ResourceLimit; }
        ulong loadBase = UserRegionBase;
        ulong imageBytes = AlignUp(image.SizeOfImage, 4096);
        ulong runtimeBase = AlignUp(loadBase + imageBytes, 65536);
        ulong dataBase = runtimeBase + RuntimeBytes;
        ulong heapBase = AlignUp(dataBase + DataBytes, 65536);
        bool prepared = UserAddressSpaceManager.MapZeroRange(process, loadBase, imageBytes, true, false) &&
            UserAddressSpaceManager.MapZeroRange(process, runtimeBase, RuntimeBytes, true, false) &&
            UserAddressSpaceManager.MapZeroRange(process, dataBase, DataBytes, true, false) &&
            MapImage(process, file, fileBytes, &image, loadBase) &&
            ApplyRelocations(process, file, fileBytes, &image, loadBase) &&
            InitializeState(process, state, path, pathLength, commandLine, commandLineLength,
                loadBase, runtimeBase, dataBase, heapBase) &&
            DefenderWin32PebTebRuntime.Initialize(process, state, loadBase, loadBase + image.EntryRva, image.SizeOfImage) &&
            DefenderWin32ImportResolver.ResolveImageImports(process, file, fileBytes, &image, loadBase, state,
                path, pathLength, 0) &&
            DefenderWin32TlsRuntime.RegisterImageCallbacks(process, &image, loadBase) &&
            ApplyFinalProtections(process, file, fileBytes, &image, loadBase);
        Kernel.FreeKernelMemory(file);
        if (!prepared)
        {
            DefenderWin32RuntimeState.Release(process);
            process->State = UserProcessState.Faulted;
            return DefenderCompatibilityLaunchResult.ImportRejected;
        }
        process->AddressSpace.ImageBase = loadBase;
        process->AddressSpace.ImageEnd = loadBase + imageBytes;
        process->AddressSpace.HeapBase = heapBase;
        process->AddressSpace.HeapEnd = heapBase;
        ulong startup = DefenderWin32TlsRuntime.BuildStartupTrampoline(process, state, loadBase + image.EntryRva);
        if (startup == 0 || !PrepareWindowsEntryStack(process, state) ||
            !UserAddressSpaceManager.ProtectRange(process, runtimeBase, RuntimeBytes, false, true))
        {
            DefenderWin32TlsRuntime.ReleaseProcess(process);
            DefenderWin32DynamicLibraryRuntime.ReleaseProcess(process);
            DefenderWin32GdiRuntime.ReleaseProcess(process);
            DefenderWin32DirectXRuntime.ReleaseProcess(process);
            DefenderWin32ExtendedGraphicsRuntime.ReleaseProcess(process);
            DefenderWindowsServiceRuntime.ReleaseProcess(process);
            DefenderWin32RuntimeState.Release(process);
            process->State = UserProcessState.Faulted;
            return DefenderCompatibilityLaunchResult.LaunchFailure;
        }
        process->EntryPoint = startup;
        process->State = UserProcessState.Ready;
        int exitCode = ProtectedExecution.Enter(process);
        DefenderWin32TlsRuntime.ReleaseProcess(process);
        DefenderWin32DynamicLibraryRuntime.ReleaseProcess(process);
        DefenderWin32GdiRuntime.ReleaseProcess(process);
        DefenderWin32DirectXRuntime.ReleaseProcess(process);
            DefenderWin32ExtendedGraphicsRuntime.ReleaseProcess(process);
        DefenderWindowsServiceRuntime.ReleaseProcess(process);
        DefenderWin32RuntimeState.Release(process);
        return exitCode == 0 ? DefenderCompatibilityLaunchResult.Success : DefenderCompatibilityLaunchResult.LaunchFailure;
    }

    internal static DefenderCompatibilityLaunchResult LaunchDllExport(byte* path, int pathLength,
        byte* exportName, int exportNameLength, byte* commandLine, int commandLineLength, uint ownerProcessId)
    {
        if (path == null || pathLength <= 0 || exportName == null || exportNameLength <= 0 || exportNameLength > 127)
            return DefenderCompatibilityLaunchResult.InvalidImage;
        uint fileBytes, cluster; byte attributes;
        if (!StorageStack.GetFileInfo(path, pathLength, out fileBytes, out cluster, out attributes) ||
            (attributes & 0x10) != 0 || fileBytes < 256 || fileBytes > DefenderWin32PeReader.MaximumImageBytes)
            return DefenderCompatibilityLaunchResult.InvalidImage;
        byte* file = (byte*)Kernel.AllocateKernelMemory(fileBytes, 16);
        if (file == null) return DefenderCompatibilityLaunchResult.ResourceLimit;
        int read; DefenderWin32PeImage image = default;
        bool valid = StorageStack.ReadFile(path, pathLength, file, (int)fileBytes, out read) &&
            read == (int)fileBytes && DefenderWin32PeReader.ParseLibrary(file, fileBytes, &image) &&
            image.CliBytes == 0;
        Kernel.FreeKernelMemory(file);
        if (!valid) return DefenderCompatibilityLaunchResult.InvalidImage;

        byte* processName = stackalloc byte[32];
        int processNameLength = CopyBaseName(path, pathLength, processName, 31);
        UserProcess* process = ProtectedExecution.CreateProcess(processName, processNameLength,
            (int)ownerProcessId, UserProcessPersonality.Windows);
        if (process == null) return DefenderCompatibilityLaunchResult.ResourceLimit;
        process->Capabilities |= (ulong)(ProcessCapability.FileRead | ProcessCapability.FileWrite |
            ProcessCapability.RegistryWrite | ProcessCapability.Graphics | ProcessCapability.ThreadCreate);
        DefenderWin32ProcessState* state = DefenderWin32RuntimeState.Attach(process);
        if (state == null) { process->State = UserProcessState.Faulted; return DefenderCompatibilityLaunchResult.ResourceLimit; }

        ulong runtimeBase = UserRegionBase;
        ulong dataBase = runtimeBase + RuntimeBytes;
        ulong heapBase = AlignUp(dataBase + DataBytes, 65536);
        bool prepared = UserAddressSpaceManager.MapZeroRange(process, runtimeBase, RuntimeBytes, true, false) &&
            UserAddressSpaceManager.MapZeroRange(process, dataBase, DataBytes, true, false) &&
            InitializeState(process, state, path, pathLength, commandLine, commandLineLength,
                0, runtimeBase, dataBase, heapBase) &&
            DefenderWin32PebTebRuntime.Initialize(process, state, 0, 0, 0);
        state->ThunkCount = 2; // reserve the first 128 bytes for the custom-action startup stub
        byte* libraryName = stackalloc byte[96];
        int libraryNameLength = CopyBaseName(path, pathLength, libraryName, 95);
        ulong module = prepared ? DefenderWin32DynamicLibraryRuntime.LoadLibrary(process, state, path, pathLength,
            libraryName, libraryNameLength, 0) : 0;
        ulong export = module == 0 ? 0 : DefenderWin32DynamicLibraryRuntime.ResolveExportByName(process, state,
            path, pathLength, module, exportName, exportNameLength, 0);
        ulong attach = module == 0 ? 0 : DefenderWin32DynamicLibraryRuntime.GetAttachThunk(process, module);
        ulong exitProcess = export == 0 ? 0 : DefenderWin32ImportResolver.GetOrCreateThunk(process, state, DefenderWin32Api.ExitProcess);
        if (module == 0 || export == 0 || exitProcess == 0) prepared = false;

        byte* code = stackalloc byte[128]; int cursor = 0;
        if (prepared)
        {
            code[cursor++]=0x48; code[cursor++]=0x83; code[cursor++]=0xEC; code[cursor++]=0x28;
            if (attach != 0)
            {
                code[cursor++]=0x48; code[cursor++]=0xB8; DefenderPortablePeRuntime.Write64(code+cursor,attach); cursor+=8;
                code[cursor++]=0xFF; code[cursor++]=0xD0;
            }
            code[cursor++]=0x31; code[cursor++]=0xC9; // MSIHANDLE zero for Defender's isolated action host
            code[cursor++]=0x48; code[cursor++]=0xB8; DefenderPortablePeRuntime.Write64(code+cursor,export); cursor+=8;
            code[cursor++]=0xFF; code[cursor++]=0xD0;
            code[cursor++]=0x89; code[cursor++]=0xC1;
            code[cursor++]=0x48; code[cursor++]=0xB8; DefenderPortablePeRuntime.Write64(code+cursor,exitProcess); cursor+=8;
            code[cursor++]=0xFF; code[cursor++]=0xD0; code[cursor++]=0xCC;
            prepared = UserAddressSpaceManager.WriteVirtual(process, runtimeBase, code, (nuint)cursor) &&
                PrepareWindowsEntryStack(process, state) &&
                UserAddressSpaceManager.ProtectRange(process, runtimeBase, RuntimeBytes, false, true);
        }
        if (!prepared)
        {
            DefenderWin32TlsRuntime.ReleaseProcess(process); DefenderWin32DynamicLibraryRuntime.ReleaseProcess(process);
            DefenderWin32GdiRuntime.ReleaseProcess(process); DefenderWin32DirectXRuntime.ReleaseProcess(process);
            DefenderWin32ExtendedGraphicsRuntime.ReleaseProcess(process);
            DefenderWindowsServiceRuntime.ReleaseProcess(process); DefenderWin32RuntimeState.Release(process);
            process->State = UserProcessState.Faulted; return DefenderCompatibilityLaunchResult.ImportRejected;
        }
        process->AddressSpace.ImageBase = module; process->AddressSpace.ImageEnd = module + image.SizeOfImage;
        process->AddressSpace.HeapBase = heapBase; process->AddressSpace.HeapEnd = heapBase;
        process->EntryPoint = runtimeBase; process->State = UserProcessState.Ready;
        int exitCode = ProtectedExecution.Enter(process);
        DefenderWin32TlsRuntime.ReleaseProcess(process); DefenderWin32DynamicLibraryRuntime.ReleaseProcess(process);
        DefenderWin32GdiRuntime.ReleaseProcess(process); DefenderWin32DirectXRuntime.ReleaseProcess(process);
            DefenderWin32ExtendedGraphicsRuntime.ReleaseProcess(process);
        DefenderWindowsServiceRuntime.ReleaseProcess(process); DefenderWin32RuntimeState.Release(process);
        return exitCode == 0 ? DefenderCompatibilityLaunchResult.Success : DefenderCompatibilityLaunchResult.LaunchFailure;
    }

    internal static bool MapImage(UserProcess* process, byte* file, uint fileBytes,
        DefenderWin32PeImage* image, ulong loadBase)
    {
        uint headers = image->SizeOfHeaders < fileBytes ? image->SizeOfHeaders : fileBytes;
        if (!UserAddressSpaceManager.WriteVirtual(process, loadBase, file, headers)) return false;
        for (int index = 0; index < image->SectionCount; index++)
        {
            DefenderWin32PeSection section;
            if (!DefenderWin32PeReader.ReadSection(file, fileBytes, image, index, out section)) return false;
            if (section.RawSize != 0 && !UserAddressSpaceManager.WriteVirtual(process,
                loadBase + section.VirtualAddress, file + section.RawOffset, section.RawSize)) return false;
        }
        return true;
    }

    internal static bool ApplyRelocations(UserProcess* process, byte* file, uint fileBytes,
        DefenderWin32PeImage* image, ulong loadBase)
    {
        if (loadBase == image->PreferredBase) return true;
        if (image->RelocationBytes == 0 || image->RelocationRva == 0) return false;
        long delta = unchecked((long)(loadBase - image->PreferredBase));
        uint consumed = 0;
        while (consumed < image->RelocationBytes)
        {
            uint blockOffset;
            if (!DefenderWin32PeReader.RvaToFileOffset(file, fileBytes, image,
                image->RelocationRva + consumed, 8, out blockOffset)) return false;
            uint pageRva = DefenderWin32PeReader.Read32(file + blockOffset);
            uint blockBytes = DefenderWin32PeReader.Read32(file + blockOffset + 4);
            if (blockBytes < 8 || blockBytes > image->RelocationBytes - consumed || (blockBytes & 1) != 0) return false;
            uint entries = (blockBytes - 8) / 2;
            for (uint index = 0; index < entries; index++)
            {
                uint entryOffset;
                if (!DefenderWin32PeReader.RvaToFileOffset(file, fileBytes, image,
                    image->RelocationRva + consumed + 8 + index * 2, 2, out entryOffset)) return false;
                ushort entry = DefenderWin32PeReader.Read16(file + entryOffset);
                uint type = (uint)(entry >> 12);
                uint targetRva = pageRva + (uint)(entry & 0x0FFF);
                if (type == 0) continue;
                if (type != DefenderWin32PeReader.RelocationDir64 || targetRva > image->SizeOfImage - 8) return false;
                ulong value;
                if (!UserAddressSpaceManager.ReadUserUInt64(process, loadBase + targetRva, out value) ||
                    !UserAddressSpaceManager.WriteUserUInt64(process, loadBase + targetRva,
                        unchecked((ulong)((long)value + delta)))) return false;
            }
            consumed += blockBytes;
        }
        return consumed == image->RelocationBytes;
    }

    internal static bool ApplyFinalProtections(UserProcess* process, byte* file, uint fileBytes,
        DefenderWin32PeImage* image, ulong loadBase)
    {
        ulong headers = AlignUp(image->SizeOfHeaders, 4096);
        if (!UserAddressSpaceManager.ProtectRange(process, loadBase, headers, false, false)) return false;
        for (int index = 0; index < image->SectionCount; index++)
        {
            DefenderWin32PeSection section;
            if (!DefenderWin32PeReader.ReadSection(file, fileBytes, image, index, out section)) return false;
            uint mapped = section.VirtualSize > section.RawSize ? section.VirtualSize : section.RawSize;
            if (mapped == 0) continue;
            ulong start = loadBase + ((ulong)section.VirtualAddress & ~4095UL);
            ulong end = AlignUp(loadBase + section.VirtualAddress + mapped, 4096);
            bool executable = (section.Characteristics & DefenderWin32PeReader.SectionExecutable) != 0;
            bool writable = (section.Characteristics & DefenderWin32PeReader.SectionWritable) != 0;
            if (executable && writable) return false;
            if (!UserAddressSpaceManager.ProtectRange(process, start, end - start, writable, executable)) return false;
        }
        return true;
    }

    private const ulong EntryReturnStubOffset = 24576UL;

    private static bool PrepareWindowsEntryStack(UserProcess* process, DefenderWin32ProcessState* state)
    {
        // A Windows x64 function is entered with RSP mod 16 == 8 and a
        // return address at [RSP]. Native ring-3 transitions do not execute
        // CALL; synthesize that caller frame explicitly. The return address
        // is a zero-exit trampoline rather than uninitialized stack memory.
        ulong exitThunk = DefenderWin32ImportResolver.GetOrCreateThunk(process, state, DefenderWin32Api.ExitProcess);
        if (exitThunk == 0 || state->RuntimeBase == 0 || process->AddressSpace.StackTop < 16) return false;
        byte* code = stackalloc byte[16]; int offset = 0;
        code[offset++] = 0x31; code[offset++] = 0xC9; // xor ecx,ecx
        code[offset++] = 0x48; code[offset++] = 0xB8; // movabs rax,ExitProcess
        DefenderPortablePeRuntime.Write64(code + offset, exitThunk); offset += 8;
        code[offset++] = 0xFF; code[offset++] = 0xE0; // jmp rax
        ulong stub = state->RuntimeBase + EntryReturnStubOffset;
        ulong stack = process->AddressSpace.StackTop - 8UL;
        if (!UserAddressSpaceManager.WriteVirtual(process, stub, code, (nuint)offset) ||
            !UserAddressSpaceManager.WriteUserUInt64(process, stack, stub)) return false;
        process->UserStackPointer = stack;
        return true;
    }

    internal static bool InitializeState(UserProcess* process, DefenderWin32ProcessState* state,
        byte* path, int pathLength, byte* commandLine, int commandLineLength, ulong loadBase,
        ulong runtimeBase, ulong dataBase, ulong heapBase)
    {
        state->ModuleBase = loadBase;
        state->RuntimeBase = runtimeBase;
        state->HeapBase = heapBase;
        state->HeapCursor = heapBase;
        state->HeapLimit = heapBase + HeapReserveBytes;
        state->VirtualCursor = AlignUp(state->HeapLimit, 65536);
        int storedPath = pathLength < 191 ? pathLength : 191;
        for (int index = 0; index < storedPath; index++) state->ImagePath[index] = path[index];
        state->ImagePath[storedPath] = 0;
        byte* ansi = stackalloc byte[4096];
        int position = 0;
        for (int index = 0; index < pathLength && position < 4094; index++) ansi[position++] = path[index];
        if (commandLine != null && commandLineLength > 0 && position < 4094)
        {
            ansi[position++] = (byte)' ';
            for (int index = 0; index < commandLineLength && position < 4094; index++) ansi[position++] = commandLine[index];
        }
        ansi[position++] = 0;
        state->CommandLineA = dataBase;
        if (!UserAddressSpaceManager.WriteVirtual(process, dataBase, ansi, (nuint)position)) return false;
        byte* wide = stackalloc byte[8192];
        int wideBytes = 0;
        for (int index = 0; index < position; index++) { wide[wideBytes++] = ansi[index]; wide[wideBytes++] = 0; }
        state->CommandLineW = dataBase + 4096;
        if (!UserAddressSpaceManager.WriteVirtual(process, state->CommandLineW, wide, (nuint)wideBytes)) return false;
        byte* environmentA = stackalloc byte[128];
        int envLength = CopyAscii(environmentA, 128, "OS=FusionOS\0PROCESSOR_ARCHITECTURE=AMD64\0\0");
        state->EnvironmentA = dataBase + 12288;
        if (!UserAddressSpaceManager.WriteVirtual(process, state->EnvironmentA, environmentA, (nuint)envLength)) return false;
        byte* environmentW = stackalloc byte[256];
        int envWideBytes = 0;
        for (int index = 0; index < envLength; index++) { environmentW[envWideBytes++] = environmentA[index]; environmentW[envWideBytes++] = 0; }
        state->EnvironmentW = dataBase + 12544;
        return UserAddressSpaceManager.WriteVirtual(process, state->EnvironmentW, environmentW, (nuint)envWideBytes);
    }

    private static int CopyAscii(byte* destination, int capacity, string text)
    {
        int position = 0;
        fixed (char* characters = text)
        {
            int length = text.Length;
            for (int index = 0; index < length && position < capacity; index++) destination[position++] = (byte)characters[index];
        }
        return position;
    }

    private static int CopyBaseName(byte* path, int pathLength, byte* destination, int capacity)
    {
        int start = 0;
        for (int index = 0; index < pathLength; index++) if (path[index] == (byte)'/' || path[index] == (byte)'\\') start = index + 1;
        int length = pathLength - start;
        if (length > capacity) length = capacity;
        for (int index = 0; index < length; index++) destination[index] = path[start + index];
        destination[length] = 0;
        return length;
    }

    internal static ulong AlignUp(ulong value, ulong alignment)
    {
        ulong mask = alignment - 1;
        return value > ulong.MaxValue - mask ? 0 : (value + mask) & ~mask;
    }
}

internal static unsafe class DefenderWin32SystemCallDispatcher
{
    private const uint ErrorInvalidFunction = 1;
    private const uint ErrorFileNotFound = 2;
    private const uint ErrorInvalidHandle = 6;
    private const uint ErrorNotEnoughMemory = 8;
    private const uint ErrorInvalidParameter = 87;
    private const uint ErrorMoreData = 234;
    private const uint PageNoAccess = 0x01;
    private const uint PageReadOnly = 0x02;
    private const uint PageReadWrite = 0x04;
    private const uint PageExecute = 0x10;
    private const uint PageExecuteRead = 0x20;
    private const uint PageExecuteReadWrite = 0x40;
    private const uint RegSz = 1;
    private const uint RegExpandSz = 2;
    private const uint RegBinary = 3;
    private const uint RegDword = 4;
    private const ulong HkeyClassesRoot = 0x80000000UL;
    private const ulong HkeyCurrentUser = 0x80000001UL;
    private const ulong HkeyLocalMachine = 0x80000002UL;
    private const ulong HkeyUsers = 0x80000003UL;
    private const ulong HkeyCurrentConfig = 0x80000005UL;
    private const ulong RegistryHandleBase = 0x00000000D3F10000UL;

    internal static long Dispatch(UserProcess* process, ulong number, ulong argument1, ulong argument2,
        ulong argument3, ulong argument4, ulong argument5, ulong argument6)
    {
        if (process == null || number < DefenderWin32ImportResolver.SystemCallBase) return -38;
        uint id = (uint)(number - DefenderWin32ImportResolver.SystemCallBase);
        DefenderWin32ProcessState* state = DefenderWin32RuntimeState.Find(process);
        if (state == null) return -38;
        switch ((DefenderWin32Api)id)
        {
            case DefenderWin32Api.ExitProcess:
            case DefenderWin32Api.RtlExitUserProcess: Exit(process, (byte)argument1); return unchecked((long)argument1);
            case DefenderWin32Api.NtTerminateProcess: Exit(process, (byte)argument2); return 0;
            case DefenderWin32Api.TerminateProcess: Exit(process, (byte)argument2); return 1;
            case DefenderWin32Api.GetStdHandle: return argument1 == unchecked((uint)-10) ? 0 : argument1 == unchecked((uint)-11) ? 1 : 2;
            case DefenderWin32Api.WriteFile: return WriteFile(process, state, argument1, argument2, argument3, argument4);
            case DefenderWin32Api.ReadFile: return ReadFile(process, state, argument1, argument2, argument3, argument4);
            case DefenderWin32Api.CloseHandle: return argument1 <= 2 ? 1 :
                DefenderWin32FileApiRuntime.Close(process, state, argument1);
            case DefenderWin32Api.CreateFileA:
            case DefenderWin32Api.CreateFileW:
                return DefenderWin32FileApiRuntime.Create(process, state, argument1,
                    (uint)argument2, (uint)argument3, (uint)argument5,
                    (DefenderWin32Api)id == DefenderWin32Api.CreateFileW);
            case DefenderWin32Api.CreateDirectoryA:
            case DefenderWin32Api.CreateDirectoryW:
                return DefenderWin32FileApiRuntime.MakeDirectory(process, state, argument1,
                    (DefenderWin32Api)id == DefenderWin32Api.CreateDirectoryW);
            case DefenderWin32Api.RemoveDirectoryA:
            case DefenderWin32Api.RemoveDirectoryW:
                return DefenderWin32FileApiRuntime.Remove(process, state, argument1,
                    (DefenderWin32Api)id == DefenderWin32Api.RemoveDirectoryW, true);
            case DefenderWin32Api.DeleteFileA:
            case DefenderWin32Api.DeleteFileW:
                return DefenderWin32FileApiRuntime.Remove(process, state, argument1,
                    (DefenderWin32Api)id == DefenderWin32Api.DeleteFileW, false);
            case DefenderWin32Api.GetFileAttributesA:
            case DefenderWin32Api.GetFileAttributesW:
                return DefenderWin32FileApiRuntime.GetAttributes(process, state, argument1,
                    (DefenderWin32Api)id == DefenderWin32Api.GetFileAttributesW);
            case DefenderWin32Api.GetFileSize:
                return DefenderWin32FileApiRuntime.GetSize(process, state, argument1, argument2);
            case DefenderWin32Api.GetFileSizeEx:
                return DefenderWin32FileApiRuntime.GetSizeEx(process, state, argument1, argument2);
            case DefenderWin32Api.SetFilePointer:
                return DefenderWin32FileApiRuntime.SetPointer(process, state, argument1,
                    (uint)argument2, argument3, (uint)argument4);
            case DefenderWin32Api.SetFilePointerEx:
                return DefenderWin32FileApiRuntime.SetPointerEx(process, state, argument1,
                    unchecked((long)argument2), argument3, (uint)argument4);
            case DefenderWin32Api.GetFileAttributesExA:
            case DefenderWin32Api.GetFileAttributesExW:
                return DefenderWin32FileApiRuntime.GetAttributesEx(process, state,
                    argument1, (uint)argument2, argument3,
                    (DefenderWin32Api)id == DefenderWin32Api.GetFileAttributesExW);
            case DefenderWin32Api.GetLastError:
            case DefenderWin32Api.RtlGetLastWin32Error: return state->LastError;
            case DefenderWin32Api.SetLastError:
            case DefenderWin32Api.RtlSetLastWin32Error: state->LastError = (uint)argument1; return 0;
            case DefenderWin32Api.GetCurrentProcessId: return process->ProcessId;
            case DefenderWin32Api.GetCurrentThreadId: return UserThreadRuntime.GetCurrentThreadId(process);
            case DefenderWin32Api.GetCurrentProcess: return -1;
            case DefenderWin32Api.GetCurrentThread: return -2;
            case DefenderWin32Api.RtlGetCurrentPeb: return unchecked((long)state->PebAddress);
            case DefenderWin32Api.Sleep: Kernel.EnableInterrupts(); Kernel.SleepKernelThread(argument1 == 0 ? 1UL : argument1); Kernel.DisableInterrupts(); return 0;
            case DefenderWin32Api.GetTickCount: return (uint)Kernel.ClockTicks;
            case DefenderWin32Api.GetTickCount64: return unchecked((long)Kernel.ClockTicks);
            case DefenderWin32Api.QueryPerformanceCounter: return WriteUInt64(process, argument1, Kernel.ClockTicks) ? 1 : 0;
            case DefenderWin32Api.QueryPerformanceFrequency: return WriteUInt64(process, argument1, 1000) ? 1 : 0;
            case DefenderWin32Api.GetCommandLineA: return unchecked((long)state->CommandLineA);
            case DefenderWin32Api.GetCommandLineW: return unchecked((long)state->CommandLineW);
            case DefenderWin32Api.GetModuleHandleA: return GetModuleHandle(process, state, argument1, false);
            case DefenderWin32Api.GetModuleHandleW: return GetModuleHandle(process, state, argument1, true);
            case DefenderWin32Api.GetModuleFileNameA: return DefenderWin32CoreApiRuntime.GetModuleFileName(process, state, argument1, argument2, (uint)argument3, false);
            case DefenderWin32Api.GetModuleFileNameW: return DefenderWin32CoreApiRuntime.GetModuleFileName(process, state, argument1, argument2, (uint)argument3, true);
            case DefenderWin32Api.GetSystemInfo:
            case DefenderWin32Api.GetNativeSystemInfo: DefenderWin32CoreApiRuntime.GetSystemInfo(process, state, argument1); return 0;
            case DefenderWin32Api.GetFileType: return DefenderWin32CoreApiRuntime.GetFileType(process, state, argument1);
            case DefenderWin32Api.GetEnvironmentVariableA: return DefenderWin32CoreApiRuntime.GetEnvironmentVariable(process, state, argument1, argument2, (uint)argument3, false);
            case DefenderWin32Api.GetEnvironmentVariableW: return DefenderWin32CoreApiRuntime.GetEnvironmentVariable(process, state, argument1, argument2, (uint)argument3, true);
            case DefenderWin32Api.GetTempPathA: return DefenderWin32CoreApiRuntime.GetFixedPath(process, state, argument1, argument2, "C:\\", false);
            case DefenderWin32Api.GetTempPathW: return DefenderWin32CoreApiRuntime.GetFixedPath(process, state, argument1, argument2, "C:\\", true);
            case DefenderWin32Api.GetSystemDirectoryA: return DefenderWin32CoreApiRuntime.GetFixedPath(process, state, argument1, argument2, "C:\\WINDOWS\\SYSTEM32", false);
            case DefenderWin32Api.GetSystemDirectoryW: return DefenderWin32CoreApiRuntime.GetFixedPath(process, state, argument1, argument2, "C:\\WINDOWS\\SYSTEM32", true);
            case DefenderWin32Api.GetWindowsDirectoryA: return DefenderWin32CoreApiRuntime.GetFixedPath(process, state, argument1, argument2, "C:\\WINDOWS", false);
            case DefenderWin32Api.GetWindowsDirectoryW: return DefenderWin32CoreApiRuntime.GetFixedPath(process, state, argument1, argument2, "C:\\WINDOWS", true);
            case DefenderWin32Api.GetCurrentDirectoryA: return DefenderWin32CoreApiRuntime.GetFixedPath(process, state, argument1, argument2, "C:\\", false);
            case DefenderWin32Api.GetCurrentDirectoryW: return DefenderWin32CoreApiRuntime.GetFixedPath(process, state, argument1, argument2, "C:\\", true);
            case DefenderWin32Api.GetLogicalDrives: return 1 << 2; // only DOS C: namespace currently mounted
            case DefenderWin32Api.GetComputerNameA: return DefenderWin32CoreApiRuntime.GetComputerName(process, state, argument1, argument2, false);
            case DefenderWin32Api.GetComputerNameW: return DefenderWin32CoreApiRuntime.GetComputerName(process, state, argument1, argument2, true);
            case DefenderWin32Api.GetProcessId: return argument1 == ulong.MaxValue ? process->ProcessId : Fail(state, ErrorInvalidHandle);
            case DefenderWin32Api.LoadLibraryA: return LoadLibrary(process, state, argument1, false);
            case DefenderWin32Api.LoadLibraryW: return LoadLibrary(process, state, argument1, true);
            case DefenderWin32Api.GetProcAddress: return GetProcAddress(process, state, argument1, argument2);
            case DefenderWin32Api.FreeLibrary: return DefenderWin32SystemLibraries.IsBuiltInHandle(argument1) ||
                argument1 == state->ModuleBase ||
                DefenderWin32DynamicLibraryRuntime.FreeLibrary(process, argument1) ? 1 : Fail(state, ErrorInvalidHandle);
            case DefenderWin32Api.GetProcessHeap: return unchecked((long)0x00000000DEF10001UL);
            case DefenderWin32Api.HeapAlloc:
            case DefenderWin32Api.RtlAllocateHeap:
                if (argument1 != 0x00000000DEF10001UL) return Fail(state, ErrorInvalidHandle);
                return unchecked((long)Allocate(process, state, argument3, (argument2 & 0x8UL) != 0));
            case DefenderWin32Api.HeapFree:
            case DefenderWin32Api.RtlFreeHeap:
                return argument1 == 0x00000000DEF10001UL ? FreeAllocation(process, state, argument3, false) : Fail(state, ErrorInvalidHandle);
            case DefenderWin32Api.Free:
                FreeAllocation(process, state, argument1, true); return 0;
            case DefenderWin32Api.HeapReAlloc:
            case DefenderWin32Api.RtlReAllocateHeap:
                if (argument1 != 0x00000000DEF10001UL) return Fail(state, ErrorInvalidHandle);
                return unchecked((long)Reallocate(process, state, argument3, argument4, (argument2 & 0x8UL) != 0));
            case DefenderWin32Api.HeapSize:
            case DefenderWin32Api.RtlSizeHeap:
                if (argument1 != 0x00000000DEF10001UL)
                { state->LastError = ErrorInvalidHandle; return -1; }
                return SizeOfAllocation(process, state, argument3);
            case DefenderWin32Api.Malloc: return unchecked((long)Allocate(process, state, argument1, false));
            case DefenderWin32Api.Calloc:
                if (argument1 != 0 && argument2 > ulong.MaxValue / argument1) return 0;
                return unchecked((long)Allocate(process, state, argument1 * argument2, true));
            case DefenderWin32Api.Realloc: return unchecked((long)Reallocate(process, state, argument1, argument2, false));
            case DefenderWin32Api.VirtualAlloc: return unchecked((long)VirtualAlloc(process, state, argument1, argument2, (uint)argument4));
            case DefenderWin32Api.VirtualFree: return VirtualFree(process, state, argument1, argument2, (uint)argument3);
            case DefenderWin32Api.VirtualProtect: return VirtualProtect(process, state, argument1, argument2, (uint)argument3, argument4);
            case DefenderWin32Api.IsDebuggerPresent: return 0;
            case DefenderWin32Api.GetStartupInfoA: InitializeStartupInfo(process, argument1, 104); return 0;
            case DefenderWin32Api.GetStartupInfoW: InitializeStartupInfo(process, argument1, 104); return 0;
            case DefenderWin32Api.GetSystemTimeAsFileTime: WriteSystemTime(process, argument1); return 0;
            case DefenderWin32Api.TlsAlloc: return DefenderWin32SynchronizationRuntime.TlsAlloc(process, state);
            case DefenderWin32Api.TlsFree: return DefenderWin32SynchronizationRuntime.TlsFree(process, state, (uint)argument1);
            case DefenderWin32Api.TlsGetValue: return unchecked((long)DefenderWin32SynchronizationRuntime.TlsGetValue(process, state, (uint)argument1));
            case DefenderWin32Api.TlsSetValue: return DefenderWin32SynchronizationRuntime.TlsSetValue(process, state, (uint)argument1, argument2);
            case DefenderWin32Api.InitializeCriticalSection:
            case DefenderWin32Api.RtlInitializeCriticalSection:
                return DefenderWin32SynchronizationRuntime.Initialize(process, state, argument1, 0)
                    ? 0 : (DefenderWin32Api)id == DefenderWin32Api.RtlInitializeCriticalSection ? unchecked((int)0xC000000DU) : 0;
            case DefenderWin32Api.InitializeCriticalSectionAndSpinCount:
                return DefenderWin32SynchronizationRuntime.Initialize(process, state, argument1, (uint)argument2) ? 1 : 0;
            case DefenderWin32Api.DeleteCriticalSection:
            case DefenderWin32Api.RtlDeleteCriticalSection:
                return DefenderWin32SynchronizationRuntime.Delete(process, state, argument1)
                    ? 0 : (DefenderWin32Api)id == DefenderWin32Api.RtlDeleteCriticalSection ? unchecked((int)0xC000000DU) : 0;
            case DefenderWin32Api.EnterCriticalSection:
            case DefenderWin32Api.RtlEnterCriticalSection:
                return DefenderWin32SynchronizationRuntime.Enter(process, state, argument1)
                    ? 0 : (DefenderWin32Api)id == DefenderWin32Api.RtlEnterCriticalSection ? unchecked((int)0xC0000002U) : 0;
            case DefenderWin32Api.LeaveCriticalSection:
            case DefenderWin32Api.RtlLeaveCriticalSection:
                return DefenderWin32SynchronizationRuntime.Leave(process, state, argument1)
                    ? 0 : (DefenderWin32Api)id == DefenderWin32Api.RtlLeaveCriticalSection ? unchecked((int)0xC000000DU) : 0;
            case DefenderWin32Api.TryEnterCriticalSection:
            case DefenderWin32Api.RtlTryEnterCriticalSection:
                return DefenderWin32SynchronizationRuntime.TryEnter(process, state, argument1) ? 1 : 0;
            case DefenderWin32Api.SetUnhandledExceptionFilter:
            case DefenderWin32Api.UnhandledExceptionFilter: return 0;
            case DefenderWin32Api.OutputDebugStringA: PrintAnsi(process, argument1, 1024); return 0;
            case DefenderWin32Api.OutputDebugStringW: PrintWide(process, argument1, 1024); return 0;
            case DefenderWin32Api.GetACP:
            case DefenderWin32Api.GetOEMCP: return 65001;
            case DefenderWin32Api.GetConsoleMode: return WriteUInt32(process, argument2, 3) ? 1 : Fail(state, ErrorInvalidParameter);
            case DefenderWin32Api.SetConsoleMode:
                return argument1 <= 2 ? 1 : Fail(state, ErrorInvalidHandle);
            case DefenderWin32Api.FlushFileBuffers:
                return argument1 <= 2 ? 1 :
                    DefenderWin32FileApiRuntime.Flush(process, state, argument1);
            case DefenderWin32Api.MessageBoxA: PrintAnsi(process, argument3, 128); Kernel.ConsoleWrite(": "); PrintAnsi(process, argument2, 1024); Kernel.ConsoleWriteLine(""); return 1;
            case DefenderWin32Api.MessageBoxW: PrintWide(process, argument3, 128); Kernel.ConsoleWrite(": "); PrintWide(process, argument2, 1024); Kernel.ConsoleWriteLine(""); return 1;
            case DefenderWin32Api.MemSet: return unchecked((long)MemorySet(process, argument1, (byte)argument2, argument3));
            case DefenderWin32Api.MemCpy: return unchecked((long)MemoryCopy(process, argument1, argument2, argument3, false));
            case DefenderWin32Api.MemMove: return unchecked((long)MemoryCopy(process, argument1, argument2, argument3, true));
            case DefenderWin32Api.StrLen: return StringLength(process, argument1, false);
            case DefenderWin32Api.WcsLen: return StringLength(process, argument1, true);
            case DefenderWin32Api.GetEnvironmentStringsW: return unchecked((long)state->EnvironmentW);
            case DefenderWin32Api.FreeEnvironmentStringsW: return 1;
            case DefenderWin32Api.GetEnvironmentStringsA: return unchecked((long)state->EnvironmentA);
            case DefenderWin32Api.FreeEnvironmentStringsA: return 1;
            case DefenderWin32Api.GetVersion: return unchecked((long)0x0000010500000006UL);
            case DefenderWin32Api.GetVersionExA: return WriteVersionInfo(process, argument1, false) ? 1 : 0;
            case DefenderWin32Api.GetVersionExW: return WriteVersionInfo(process, argument1, true) ? 1 : 0;
            case DefenderWin32Api.RegOpenKeyExA: return RegOpenKey(process, state, argument1, argument2, false, argument5);
            case DefenderWin32Api.RegOpenKeyExW: return RegOpenKey(process, state, argument1, argument2, true, argument5);
            case DefenderWin32Api.RegQueryValueExA: return RegQueryValue(process, state, argument1, argument2, false, argument4, argument5, argument6);
            case DefenderWin32Api.RegQueryValueExW: return RegQueryValue(process, state, argument1, argument2, true, argument4, argument5, argument6);
            case DefenderWin32Api.RegSetValueExA: return RegSetValue(process, state, argument1, argument2, false, (uint)argument4, argument5, argument6);
            case DefenderWin32Api.RegSetValueExW: return RegSetValue(process, state, argument1, argument2, true, (uint)argument4, argument5, argument6);
            case DefenderWin32Api.RegCloseKey: return RegCloseKey(state, argument1);
            case DefenderWin32Api.RegDeleteValueA: return RegDeleteValue(process, state, argument1, argument2, false);
            case DefenderWin32Api.RegDeleteValueW: return RegDeleteValue(process, state, argument1, argument2, true);
            case DefenderWin32Api.CoInitializeEx:
            case DefenderWin32Api.CoUninitialize: return 0;
            case DefenderWin32Api.CoTaskMemAlloc:
                return unchecked((long)Allocate(process, state, argument1));
            case DefenderWin32Api.CoTaskMemFree:
                // CoTaskMemFree is void, but it must actually release the allocation.
                FreeAllocation(process, state, argument1, true);
                return 0;
            case DefenderWin32Api.CoTaskMemRealloc:
                if (argument2 == 0)
                {
                    FreeAllocation(process, state, argument1, true);
                    return 0;
                }
                return unchecked((long)Reallocate(process, state, argument1, argument2, false));
            case DefenderWin32Api.CoCreateInstance: return unchecked((int)0x80040154U);
            case DefenderWin32Api.PostQuitMessage: state->QuitPosted = 1; state->QuitCode = (int)argument1; return 0;
            case DefenderWin32Api.GetMessageA:
            case DefenderWin32Api.GetMessageW: return WriteQuitMessage(process, state, argument1) ? 0 : -1;
            case DefenderWin32Api.TranslateMessage: return 1;
            case DefenderWin32Api.DispatchMessageA:
            case DefenderWin32Api.DispatchMessageW: return 0;
            case DefenderWin32Api.RegisterClassExA: return DefenderWin32GdiRuntime.RegisterClass(process, argument1, false);
            case DefenderWin32Api.RegisterClassExW: return DefenderWin32GdiRuntime.RegisterClass(process, argument1, true);
            case DefenderWin32Api.CreateWindowExA: return DefenderWin32GdiRuntime.CreateWindow(process, argument3, false, (int)argument5, (int)ReadStackArgument(process, argument6, 6), (int)ReadStackArgument(process, argument6, 7), (int)ReadStackArgument(process, argument6, 8), (uint)argument4);
            case DefenderWin32Api.CreateWindowExW: return DefenderWin32GdiRuntime.CreateWindow(process, argument3, true, (int)argument5, (int)ReadStackArgument(process, argument6, 6), (int)ReadStackArgument(process, argument6, 7), (int)ReadStackArgument(process, argument6, 8), (uint)argument4);
            case DefenderWin32Api.DestroyWindow: return DefenderWin32GdiRuntime.DestroyWindow(process, (uint)argument1);
            case DefenderWin32Api.ShowWindow: return DefenderWin32GdiRuntime.ShowWindow(process, (uint)argument1, (int)argument2);
            case DefenderWin32Api.UpdateWindow: return DefenderWin32GdiRuntime.UpdateWindow(process, (uint)argument1);
            case DefenderWin32Api.DefWindowProcA:
            case DefenderWin32Api.DefWindowProcW: return 0;
            case DefenderWin32Api.GetDC: return DefenderWin32GdiRuntime.GetDc(process, (uint)argument1);
            case DefenderWin32Api.ReleaseDC: return DefenderWin32GdiRuntime.ReleaseDc(process, (uint)argument2);
            case DefenderWin32Api.BeginPaint: return DefenderWin32GdiRuntime.BeginPaint(process, (uint)argument1, argument2);
            case DefenderWin32Api.EndPaint: return DefenderWin32GdiRuntime.EndPaint(process, (uint)argument1, argument2);
            case DefenderWin32Api.GetClientRect: return DefenderWin32GdiRuntime.GetClientRect(process, (uint)argument1, argument2);
            case DefenderWin32Api.SetWindowTextA: return DefenderWin32GdiRuntime.SetWindowText(process, (uint)argument1, argument2, false);
            case DefenderWin32Api.SetWindowTextW: return DefenderWin32GdiRuntime.SetWindowText(process, (uint)argument1, argument2, true);
            case DefenderWin32Api.PostMessageA:
            case DefenderWin32Api.PostMessageW: return 1;
            case DefenderWin32Api.PeekMessageA:
            case DefenderWin32Api.PeekMessageW: return 0;
            case DefenderWin32Api.FillRect: return DefenderWin32GdiRuntime.FillRect(process, (uint)argument1, argument2, (uint)argument3);
            case DefenderWin32Api.CreateSolidBrush: return DefenderWin32GdiRuntime.CreateBrush(process, (uint)argument1);
            case DefenderWin32Api.CreatePen: return DefenderWin32GdiRuntime.CreatePen(process, (int)argument1, (int)argument2, (uint)argument3);
            case DefenderWin32Api.CreateFontA: return DefenderWin32GdiRuntime.CreateFont(process, (int)argument1, ReadStackArgument(process, argument6, 14), false);
            case DefenderWin32Api.CreateFontW: return DefenderWin32GdiRuntime.CreateFont(process, (int)argument1, ReadStackArgument(process, argument6, 14), true);
            case DefenderWin32Api.SelectObject: return DefenderWin32GdiRuntime.SelectObject(process, (uint)argument1, (uint)argument2);
            case DefenderWin32Api.DeleteObject: return DefenderWin32GdiRuntime.DeleteObject(process, (uint)argument1);
            case DefenderWin32Api.Rectangle: return DefenderWin32GdiRuntime.Rectangle(process, (uint)argument1, (int)argument2, (int)argument3, (int)argument4, (int)argument5);
            case DefenderWin32Api.MoveToEx: return DefenderWin32GdiRuntime.MoveTo(process, (uint)argument1, (int)argument2, (int)argument3, argument4);
            case DefenderWin32Api.LineTo: return DefenderWin32GdiRuntime.LineTo(process, (uint)argument1, (int)argument2, (int)argument3);
            case DefenderWin32Api.TextOutA: return DefenderWin32GdiRuntime.TextOut(process, (uint)argument1, (int)argument2, (int)argument3, argument4, (int)argument5, false);
            case DefenderWin32Api.TextOutW: return DefenderWin32GdiRuntime.TextOut(process, (uint)argument1, (int)argument2, (int)argument3, argument4, (int)argument5, true);
            case DefenderWin32Api.SetPixel: return DefenderWin32GdiRuntime.SetPixel(process, (uint)argument1, (int)argument2, (int)argument3, (uint)argument4);
            case DefenderWin32Api.GetPixel: return DefenderWin32GdiRuntime.GetPixel(process, (uint)argument1, (int)argument2, (int)argument3);
            case DefenderWin32Api.BitBlt: return DefenderWin32GdiRuntime.BitBlt(process, (uint)argument1, (int)argument2, (int)argument3, (int)argument4, (int)argument5, (uint)ReadStackArgument(process, argument6, 6), (int)ReadStackArgument(process, argument6, 7), (int)ReadStackArgument(process, argument6, 8), (uint)ReadStackArgument(process, argument6, 9));
            case DefenderWin32Api.CreateCompatibleDC: return DefenderWin32GdiRuntime.CreateCompatibleDc(process, (uint)argument1);
            case DefenderWin32Api.DeleteDC: return DefenderWin32GdiRuntime.DeleteDc(process, (uint)argument1);
            case DefenderWin32Api.CreateCompatibleBitmap: return DefenderWin32GdiRuntime.CreateBitmap(process, (int)argument2, (int)argument3);
            case DefenderWin32Api.SetTextColor: return DefenderWin32GdiRuntime.SetTextColor(process, (uint)argument1, (uint)argument2);
            case DefenderWin32Api.SetBkColor: return DefenderWin32GdiRuntime.SetBackgroundColor(process, (uint)argument1, (uint)argument2);
            case DefenderWin32Api.D3D11CreateDevice: return DefenderWin32DirectXRuntime.CreateDevice(process, state, argument1, argument2, argument3, argument4, argument5, argument6);
            case DefenderWin32Api.D3D11CreateDeviceAndSwapChain: return DefenderWin32DirectXRuntime.CreateDeviceAndSwapChain(process, state, argument1, argument2, argument3, argument4, argument5, argument6);
            case DefenderWin32Api.CreateDXGIFactory1: return DefenderWin32DirectXRuntime.CreateFactory(process, state, argument1, argument2);
            case DefenderWin32Api.ComQueryInterface: return DefenderWin32ComRouter.QueryInterface(process, argument1, argument2, argument3);
            case DefenderWin32Api.ComAddRef: return DefenderWin32ComRouter.AddRef(process, argument1);
            case DefenderWin32Api.ComRelease: return DefenderWin32ComRouter.Release(process, argument1);
            case DefenderWin32Api.D3D11CreateRenderTargetView: return DefenderWin32DirectXRuntime.CreateRenderTargetView(process, argument1, argument2, argument3, argument4);
            case DefenderWin32Api.D3D11ClearRenderTargetView: return DefenderWin32DirectXRuntime.ClearRenderTargetView(process, argument1, argument2, argument3);
            case DefenderWin32Api.D3D11Draw: return DefenderWin32DirectXRuntime.Draw(process, argument1, (uint)argument2, (uint)argument3);
            case DefenderWin32Api.DxgiPresent: return DefenderWin32DirectXRuntime.Present(process, argument1, (uint)argument2, (uint)argument3);
            case DefenderWin32Api.Direct3DCreate9: return DefenderWin32ExtendedGraphicsRuntime.Direct3DCreate9(process, state, argument1);
            case DefenderWin32Api.D3D9CreateDevice: return DefenderWin32ExtendedGraphicsRuntime.D3D9CreateDevice(process, state, argument1, argument2, argument3, argument4, argument5, argument6);
            case DefenderWin32Api.D3D9Present: return DefenderWin32ExtendedGraphicsRuntime.D3D9Present(process, argument1);
            case DefenderWin32Api.D3D9Clear: return DefenderWin32ExtendedGraphicsRuntime.D3D9Clear(process, argument1, argument2, argument3, argument4, argument5, argument6, 0);
            case DefenderWin32Api.D3D10CreateDevice: return DefenderWin32ExtendedGraphicsRuntime.D3D10CreateDevice(process, state, argument1, argument2, argument3, argument4, argument5, argument6);
            case DefenderWin32Api.D3D10CreateDeviceAndSwapChain: return DefenderWin32ExtendedGraphicsRuntime.D3D10CreateDeviceAndSwapChain(process, state, argument1, argument2, argument3, argument4, argument5, argument6);
            case DefenderWin32Api.D3D12CreateDevice: return DefenderWin32ExtendedGraphicsRuntime.D3D12CreateDevice(process, state, argument1, argument2, argument3, argument4);
            case DefenderWin32Api.D3D12GetDebugInterface: return DefenderWin32ExtendedGraphicsRuntime.D3D12GetDebugInterface(process, state, argument1, argument2);
            case DefenderWin32Api.D3D12CreateCommandQueue: return DefenderWin32ExtendedGraphicsRuntime.D3D12CreateCommandQueue(process, state, argument1, argument2, argument3, argument4);
            case DefenderWin32Api.D3D12CreateCommandList: return DefenderWin32ExtendedGraphicsRuntime.D3D12CreateCommandList(process, state, argument1, argument2, argument3, argument4, argument5, argument6);
            case DefenderWin32Api.D3D12ExecuteCommandLists: return DefenderWin32ExtendedGraphicsRuntime.D3D12ExecuteCommandLists(process, argument1, argument2, argument3);
            case DefenderWin32Api.D3DCompile: return DefenderWin32ExtendedGraphicsRuntime.D3DCompile(process, state, argument1, argument2, argument3, argument4, argument5, argument6);
            case DefenderWin32Api.D3DReflect: return DefenderWin32ExtendedGraphicsRuntime.D3DReflect(process, state, argument1, argument2, argument3, argument4);
            case DefenderWin32Api.D2D1CreateFactory: return DefenderWin32ExtendedGraphicsRuntime.CreateFactory(process, state, DefenderExtendedGraphicsObjectKind.D2DFactory, argument3);
            case DefenderWin32Api.DWriteCreateFactory: return DefenderWin32ExtendedGraphicsRuntime.CreateFactory(process, state, DefenderExtendedGraphicsObjectKind.DWriteFactory, argument3);
            case DefenderWin32Api.XAudio2Create: return DefenderWin32ExtendedGraphicsRuntime.CreateFactory(process, state, DefenderExtendedGraphicsObjectKind.XAudioEngine, argument1);
            case DefenderWin32Api.DirectDrawCreateEx: return DefenderWin32ExtendedGraphicsRuntime.DirectDrawCreateEx(process, state, argument1, argument2, argument3, argument4);
            case DefenderWin32Api.D3DBlobGetBufferPointer: return DefenderWin32ExtendedGraphicsRuntime.BlobGetBufferPointer(process, argument1);
            case DefenderWin32Api.D3DBlobGetBufferSize: return DefenderWin32ExtendedGraphicsRuntime.BlobGetBufferSize(process, argument1);
            case DefenderWin32Api.OpenSCManagerA: return DefenderWindowsServiceRuntime.OpenManager(process);
            case DefenderWin32Api.OpenSCManagerW: return DefenderWindowsServiceRuntime.OpenManager(process);
            case DefenderWin32Api.CreateServiceA: return DefenderWindowsServiceRuntime.CreateService(process, argument2, argument3, ReadStackArgument(process, argument6, 8), false);
            case DefenderWin32Api.CreateServiceW: return DefenderWindowsServiceRuntime.CreateService(process, argument2, argument3, ReadStackArgument(process, argument6, 8), true);
            case DefenderWin32Api.OpenServiceA: return DefenderWindowsServiceRuntime.OpenService(process, argument2, false);
            case DefenderWin32Api.OpenServiceW: return DefenderWindowsServiceRuntime.OpenService(process, argument2, true);
            case DefenderWin32Api.StartServiceA:
            case DefenderWin32Api.StartServiceW: return DefenderWindowsServiceRuntime.StartService(process, argument1);
            case DefenderWin32Api.ControlService: return DefenderWindowsServiceRuntime.ControlService(process, argument1, (uint)argument2, argument3);
            case DefenderWin32Api.DeleteService: return DefenderWindowsServiceRuntime.DeleteService(process, argument1);
            case DefenderWin32Api.CloseServiceHandle: return DefenderWindowsServiceRuntime.CloseHandle(process, argument1);
            case DefenderWin32Api.StartServiceCtrlDispatcherA: return DefenderWindowsServiceRuntime.StartDispatcher(process, argument1, false);
            case DefenderWin32Api.StartServiceCtrlDispatcherW: return DefenderWindowsServiceRuntime.StartDispatcher(process, argument1, true);
            case DefenderWin32Api.RegisterServiceCtrlHandlerA: return DefenderWindowsServiceRuntime.RegisterControlHandler(process, argument1, argument2, false);
            case DefenderWin32Api.RegisterServiceCtrlHandlerW: return DefenderWindowsServiceRuntime.RegisterControlHandler(process, argument1, argument2, true);
            case DefenderWin32Api.SetServiceStatus: return DefenderWindowsServiceRuntime.SetServiceStatus(process, argument1, argument2);
            case DefenderWin32Api.NtLoadDriver: return DefenderWindowsDriverRuntime.LoadDriver(process, argument1);
            case DefenderWin32Api.NtUnloadDriver: return DefenderWindowsDriverRuntime.UnloadDriver(process, argument1);
            case DefenderWin32Api.GetDllAttachThunk: return unchecked((long)
                DefenderWin32DynamicLibraryRuntime.BuildPendingAttachThunk(process, state));
            case DefenderWin32Api.ComNotImplemented: return unchecked((int)0x80004001U);
            default: state->LastError = ErrorInvalidFunction; return 0;
        }
    }

    internal static ulong ReadStackArgument(UserProcess* process, ulong stackPointer, int argumentIndex)
    {
        if (process == null || stackPointer == 0 || argumentIndex < 5 || argumentIndex > 32) return 0;
        ulong value;
        ulong offset = 0x28UL + (ulong)(argumentIndex - 5) * 8UL;
        return UserAddressSpaceManager.ReadUserUInt64(process, stackPointer + offset, out value) ? value : 0;
    }

    private static long WriteFile(UserProcess* process, DefenderWin32ProcessState* state,
        ulong handle, ulong buffer, ulong bytes, ulong writtenPointer)
    {
        if (handle != 1 && handle != 2)
            return DefenderWin32FileApiRuntime.Transfer(process, state, handle, buffer,
                bytes, writtenPointer, true);
        if (bytes > 4096 || !UserAddressSpaceManager.IsMapped(process, buffer, (nuint)bytes, false))
            return Fail(state, ErrorInvalidParameter);
        for (ulong index = 0; index < bytes; index++)
        {
            byte value;
            if (!UserAddressSpaceManager.ReadUserBytes(process, buffer + index, &value, 1)) return Fail(state, ErrorInvalidParameter);
            Kernel.ConsoleWriteByte(value);
        }
        if (writtenPointer != 0 && !WriteUInt32(process, writtenPointer, (uint)bytes)) return Fail(state, ErrorInvalidParameter);
        state->LastError = 0;
        return 1;
    }

    private static long ReadFile(UserProcess* process, DefenderWin32ProcessState* state,
        ulong handle, ulong buffer, ulong bytes, ulong readPointer)
    {
        _ = buffer; _ = bytes;
        if (handle > 2)
            return DefenderWin32FileApiRuntime.Transfer(process, state, handle, buffer,
                bytes, readPointer, false);
        if (readPointer != 0 && !WriteUInt32(process, readPointer, 0)) return Fail(state, ErrorInvalidParameter);
        state->LastError = 0;
        return 1;
    }

    private const ulong HeapHeaderBytes = 16UL;
    private const ulong HeapAllocated = 0xD3F2A110CA7EAB1EUL;
    private const ulong HeapFreed = 0xD3F2A110F2EED001UL;

    internal static ulong Allocate(UserProcess* process, DefenderWin32ProcessState* state, ulong bytes,
        bool zeroMemory = false)
    {
        if (bytes == 0) bytes = 1;
        if (bytes > state->HeapLimit - state->HeapBase || bytes > ulong.MaxValue - 31UL)
        { state->LastError = ErrorNotEnoughMemory; return 0; }
        ulong aligned = (bytes + 15UL) & ~15UL;
        ulong total = aligned + HeapHeaderBytes;
        // Reuse freed, properly bounded blocks rather than monotonically
        // consuming the process heap on every allocation/free cycle.
        ulong scan = state->HeapBase;
        while (scan < state->HeapCursor)
        {
            ulong marker, capacity;
            if (!UserAddressSpaceManager.ReadUserUInt64(process, scan, out marker) ||
                !UserAddressSpaceManager.ReadUserUInt64(process, scan + 8, out capacity) ||
                capacity == 0 || capacity % 16UL != 0 ||
                capacity > state->HeapCursor - scan - HeapHeaderBytes ||
                (marker != HeapAllocated && marker != HeapFreed))
            { state->LastError = ErrorInvalidParameter; return 0; }
            if (marker == HeapFreed && capacity >= aligned)
            {
                ulong address = scan + HeapHeaderBytes;
                if (!UserAddressSpaceManager.WriteUserUInt64(process, scan, HeapAllocated))
                { state->LastError = ErrorInvalidParameter; return 0; }
                if (zeroMemory && MemorySet(process, address, 0, bytes) != address)
                { UserAddressSpaceManager.WriteUserUInt64(process, scan, HeapFreed); state->LastError = ErrorInvalidParameter; return 0; }
                state->LastError = 0;
                return address;
            }
            scan += capacity + HeapHeaderBytes;
        }
        if (state->HeapCursor > state->HeapLimit || total > state->HeapLimit - state->HeapCursor)
        { state->LastError = ErrorNotEnoughMemory; return 0; }
        ulong start = state->HeapCursor;
        ulong end = start + total;
        ulong newEndPage = (end + 4095UL) & ~4095UL;
        ulong mappedEnd = process->AddressSpace.HeapEnd;
        if (newEndPage > mappedEnd)
        {
            ulong mapStart = mappedEnd < state->HeapBase ? state->HeapBase : mappedEnd;
            if (!UserAddressSpaceManager.MapZeroRange(process, mapStart, newEndPage - mapStart, true, false))
            { state->LastError = ErrorNotEnoughMemory; return 0; }
            process->AddressSpace.HeapEnd = newEndPage;
        }
        if (!UserAddressSpaceManager.WriteUserUInt64(process, start, HeapAllocated) ||
            !UserAddressSpaceManager.WriteUserUInt64(process, start + 8, aligned))
        { state->LastError = ErrorInvalidParameter; return 0; }
        state->HeapCursor = end;
        ulong allocation = start + HeapHeaderBytes;
        if (zeroMemory && MemorySet(process, allocation, 0, bytes) != allocation)
        { state->LastError = ErrorInvalidParameter; return 0; }
        state->LastError = 0;
        return allocation;
    }

    private static bool FindAllocation(UserProcess* process, DefenderWin32ProcessState* state,
        ulong address, out ulong start, out ulong length)
    {
        start = 0; length = 0;
        if (address < state->HeapBase + HeapHeaderBytes || address > state->HeapCursor ||
            (address & 15UL) != 0) return false;
        ulong scan = state->HeapBase;
        while (scan < state->HeapCursor)
        {
            ulong marker, capacity;
            if (!UserAddressSpaceManager.ReadUserUInt64(process, scan, out marker) ||
                !UserAddressSpaceManager.ReadUserUInt64(process, scan + 8, out capacity) ||
                capacity == 0 || capacity % 16UL != 0 ||
                capacity > state->HeapCursor - scan - HeapHeaderBytes ||
                (marker != HeapAllocated && marker != HeapFreed)) return false;
            if (scan + HeapHeaderBytes == address)
            {
                if (marker != HeapAllocated) return false;
                start = scan; length = capacity;
                return true;
            }
            scan += capacity + HeapHeaderBytes;
        }
        return false;
    }

    private static long SizeOfAllocation(UserProcess* process, DefenderWin32ProcessState* state, ulong address)
    {
        if (!FindAllocation(process, state, address, out ulong header, out ulong capacity))
        { state->LastError = ErrorInvalidParameter; return -1; }
        state->LastError = 0;
        return unchecked((long)capacity);
    }

    private static long FreeAllocation(UserProcess* process, DefenderWin32ProcessState* state,
        ulong address, bool allowNull)
    {
        if (address == 0 && allowNull) return 1;
        ulong header, length;
        if (!FindAllocation(process, state, address, out header, out length) ||
            !UserAddressSpaceManager.WriteUserUInt64(process, header, HeapFreed))
            return Fail(state, ErrorInvalidParameter);
        state->LastError = 0;
        return 1;
    }

    private static ulong Reallocate(UserProcess* process, DefenderWin32ProcessState* state,
        ulong oldAddress, ulong bytes, bool zeroMemory)
    {
        if (oldAddress == 0) return Allocate(process, state, bytes, zeroMemory);
        ulong header, oldLength;
        if (!FindAllocation(process, state, oldAddress, out header, out oldLength))
        { state->LastError = ErrorInvalidParameter; return 0; }
        if (bytes <= oldLength && bytes != 0) { state->LastError = 0; return oldAddress; }
        ulong replacement = Allocate(process, state, bytes, zeroMemory);
        if (replacement == 0) return 0;
        ulong copy = oldLength < bytes ? oldLength : bytes;
        if (copy != 0 && MemoryCopy(process, replacement, oldAddress, copy, true) != replacement)
        { FreeAllocation(process, state, replacement, false); state->LastError = ErrorInvalidParameter; return 0; }
        UserAddressSpaceManager.WriteUserUInt64(process, header, HeapFreed);
        state->LastError = 0;
        return replacement;
    }

    private static ulong VirtualAlloc(UserProcess* process, DefenderWin32ProcessState* state,
        ulong requested, ulong bytes, uint protection)
    {
        if (bytes == 0) { state->LastError = ErrorInvalidParameter; return 0; }
        bool writable = protection == PageReadWrite;
        bool executable = protection == PageExecute || protection == PageExecuteRead;
        if (protection == PageExecuteReadWrite || protection == PageNoAccess ||
            (!writable && !executable && protection != PageReadOnly)) { state->LastError = ErrorInvalidParameter; return 0; }
        ulong length = (bytes + 4095UL) & ~4095UL;
        ulong address = requested == 0 ? (state->VirtualCursor + 65535UL) & ~65535UL : requested & ~4095UL;
        if (!UserAddressSpaceManager.MapZeroRange(process, address, length, writable, executable))
        { state->LastError = ErrorNotEnoughMemory; return 0; }
        if (requested == 0) state->VirtualCursor = address + length;
        state->LastError = 0;
        return address;
    }

    private static long VirtualFree(UserProcess* process, DefenderWin32ProcessState* state,
        ulong address, ulong bytes, uint freeType)
    {
        _ = freeType;
        if (address == 0) return Fail(state, ErrorInvalidParameter);
        ulong length = bytes == 0 ? 4096 : (bytes + 4095UL) & ~4095UL;
        if (!UserAddressSpaceManager.RevokeRange(process, address & ~4095UL, length, true)) return Fail(state, ErrorInvalidParameter);
        state->LastError = 0;
        return 1;
    }

    private static long VirtualProtect(UserProcess* process, DefenderWin32ProcessState* state,
        ulong address, ulong bytes, uint protection, ulong oldProtectionPointer)
    {
        bool writable = protection == PageReadWrite;
        bool executable = protection == PageExecute || protection == PageExecuteRead;
        if (bytes == 0 || protection == PageExecuteReadWrite || protection == PageNoAccess ||
            (!writable && !executable && protection != PageReadOnly)) return Fail(state, ErrorInvalidParameter);
        if (oldProtectionPointer != 0 && !WriteUInt32(process, oldProtectionPointer, PageReadWrite)) return Fail(state, ErrorInvalidParameter);
        ulong start = address & ~4095UL;
        ulong end = (address + bytes + 4095UL) & ~4095UL;
        if (end <= start || !UserAddressSpaceManager.ProtectRange(process, start, end - start, writable, executable))
            return Fail(state, ErrorInvalidParameter);
        state->LastError = 0;
        return 1;
    }

    private static long GetModuleHandle(UserProcess* process, DefenderWin32ProcessState* state,
        ulong namePointer, bool wide)
    {
        if (namePointer == 0) { state->LastError = 0; return unchecked((long)state->ModuleBase); }
        byte* name = stackalloc byte[64];
        int length = wide ? ReadWide(process, namePointer, name, 64) : ReadAnsi(process, namePointer, name, 64);
        if (length <= 0) return Fail(state, ErrorInvalidParameter);
        ulong builtIn = DefenderWin32SystemLibraries.FindHandle(name, length);
        if (builtIn != 0) { state->LastError = 0; return unchecked((long)builtIn); }
        int pathLength = Length(state->ImagePath, 192);
        int baseName = 0;
        for (int i = 0; i < pathLength; i++)
            if (state->ImagePath[i] == (byte)'/' || state->ImagePath[i] == (byte)'\\') baseName = i + 1;
        if (DefenderWin32SystemLibraries.SameName(name, length, state->ImagePath + baseName, pathLength - baseName))
        { state->LastError = 0; return unchecked((long)state->ModuleBase); }
        ulong external = DefenderWin32DynamicLibraryRuntime.FindModuleBase(process, name, length);
        if (external == 0) return Fail(state, ErrorFileNotFound);
        state->LastError = 0;
        return unchecked((long)external);
    }

    private static long LoadLibrary(UserProcess* process, DefenderWin32ProcessState* state,
        ulong namePointer, bool wide)
    {
        byte* name = stackalloc byte[64];
        int length = wide ? ReadWide(process, namePointer, name, 64) : ReadAnsi(process, namePointer, name, 64);
        if (length <= 0) return Fail(state, ErrorInvalidParameter);
        ulong builtIn = DefenderWin32SystemLibraries.FindHandle(name, length);
        if (builtIn != 0) { state->LastError = 0; return unchecked((long)builtIn); }
        int imagePathLength = Length(state->ImagePath, 192);
        ulong module = DefenderWin32DynamicLibraryRuntime.LoadLibrary(process, state,
            state->ImagePath, imagePathLength, name, length, 0);
        if (module == 0) return Fail(state, ErrorFileNotFound);
        state->LastError = 0;
        return unchecked((long)module);
    }

    private static long GetProcAddress(UserProcess* process, DefenderWin32ProcessState* state,
        ulong moduleHandle, ulong namePointer)
    {
        if (moduleHandle == 0) return Fail(state, ErrorInvalidHandle);
        ulong address = 0;
        if (DefenderWin32SystemLibraries.IsBuiltInHandle(moduleHandle))
        {
            DefenderWin32Api api;
            if (namePointer <= ushort.MaxValue)
            {
                // Only DEFENDER32.DLL defines a stable, first-party ordinal contract.
                if (!DefenderWin32SystemLibraries.TryMapOrdinal(moduleHandle, (ushort)namePointer, out api))
                    return Fail(state, ErrorInvalidFunction);
            }
            else
            {
                byte* name = stackalloc byte[128];
                int length = ReadAnsi(process, namePointer, name, 128);
                if (length <= 0 || !DefenderWin32SystemLibraries.TryMapApi(moduleHandle, name, length, out api))
                    return Fail(state, ErrorInvalidFunction);
            }
            address = DefenderWin32ImportResolver.GetOrCreateThunk(process, state, api);
        }
        else
        {
            // The EXE module handle must not pretend to export arbitrary system APIs.
            // Runtime-loaded PE DLLs resolve their own actual named/ordinal exports.
            if (moduleHandle == state->ModuleBase) return Fail(state, ErrorInvalidFunction);
            int pathLength = Length(state->ImagePath, 192);
            if (namePointer <= ushort.MaxValue)
                address = DefenderWin32DynamicLibraryRuntime.ResolveExportByOrdinal(process, state,
                    state->ImagePath, pathLength, moduleHandle, (ushort)namePointer, 0);
            else
            {
                byte* name = stackalloc byte[128];
                int length = ReadAnsi(process, namePointer, name, 128);
                if (length <= 0) return Fail(state, ErrorInvalidParameter);
                address = DefenderWin32DynamicLibraryRuntime.ResolveExportByName(process, state,
                    state->ImagePath, pathLength, moduleHandle, name, length, 0);
            }
        }
        if (address == 0) return Fail(state, ErrorInvalidFunction);
        state->LastError = 0;
        return unchecked((long)address);
    }

    private static ulong MemorySet(UserProcess* process, ulong destination, byte value, ulong bytes)
    {
        if (bytes > 16UL * 1024UL * 1024UL || !UserAddressSpaceManager.IsMapped(process, destination, (nuint)bytes, true)) return 0;
        for (ulong index = 0; index < bytes; index++) if (!UserAddressSpaceManager.WriteUserBytes(process, destination + index, &value, 1)) return 0;
        return destination;
    }

    private static ulong MemoryCopy(UserProcess* process, ulong destination, ulong source, ulong bytes, bool overlapSafe)
    {
        if (bytes > 16UL * 1024UL * 1024UL || !UserAddressSpaceManager.IsMapped(process, source, (nuint)bytes, false) ||
            !UserAddressSpaceManager.IsMapped(process, destination, (nuint)bytes, true)) return 0;
        if (overlapSafe && destination > source && destination < source + bytes)
        {
            for (ulong index = bytes; index != 0; index--)
            {
                byte value;
                if (!UserAddressSpaceManager.ReadUserBytes(process, source + index - 1, &value, 1) ||
                    !UserAddressSpaceManager.WriteUserBytes(process, destination + index - 1, &value, 1)) return 0;
            }
        }
        else
            for (ulong index = 0; index < bytes; index++)
            {
                byte value;
                if (!UserAddressSpaceManager.ReadUserBytes(process, source + index, &value, 1) ||
                    !UserAddressSpaceManager.WriteUserBytes(process, destination + index, &value, 1)) return 0;
            }
        return destination;
    }

    private static long StringLength(UserProcess* process, ulong address, bool wide)
    {
        int step = wide ? 2 : 1;
        for (int index = 0; index < 1024 * 1024; index++)
        {
            byte low;
            if (!UserAddressSpaceManager.ReadUserBytes(process, address + (ulong)(index * step), &low, 1)) return 0;
            if (low != 0) continue;
            if (!wide) return index;
            byte high;
            if (!UserAddressSpaceManager.ReadUserBytes(process, address + (ulong)(index * step + 1), &high, 1)) return 0;
            if (high == 0) return index;
        }
        return 0;
    }

    private static bool InitializeStartupInfo(UserProcess* process, ulong address, uint bytes)
    {
        if (address == 0 || !UserAddressSpaceManager.IsMapped(process, address, bytes, true)) return false;
        byte zero = 0;
        for (uint index = 0; index < bytes; index++) if (!UserAddressSpaceManager.WriteUserBytes(process, address + index, &zero, 1)) return false;
        return WriteUInt32(process, address, bytes);
    }

    private static bool WriteSystemTime(UserProcess* process, ulong address)
    {
        if (!RtcClock.Read(out int year, out int month, out int day, out int hour, out int minute, out int second))
            return WriteUInt64(process, address, 0);
        ulong days = DaysSince1601(year, month, day);
        ulong ticks = days * 864000000000UL + (ulong)hour * 36000000000UL +
            (ulong)minute * 600000000UL + (ulong)second * 10000000UL;
        return WriteUInt64(process, address, ticks);
    }

    private static ulong DaysSince1601(int year, int month, int day)
    {
        ulong days = 0;
        for (int current = 1601; current < year; current++) days += IsLeap(current) ? 366UL : 365UL;
        for (int current = 1; current < month; current++) days += (ulong)DaysInMonth(year, current);
        return days + (ulong)(day - 1);
    }
    private static bool IsLeap(int year) => year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    private static int DaysInMonth(int year, int month) => month == 2 ? (IsLeap(year) ? 29 : 28) :
        month == 4 || month == 6 || month == 9 || month == 11 ? 30 : 31;

    private static bool WriteVersionInfo(UserProcess* process, ulong address, bool wide)
    {
        uint size;
        if (!UserAddressSpaceManager.ReadUserUInt32(process, address, out size) || size < (wide ? 284U : 148U)) return false;
        return WriteUInt32(process, address + 4, 6) && WriteUInt32(process, address + 8, 1) &&
            WriteUInt32(process, address + 12, 7601) && WriteUInt32(process, address + 16, 2);
    }

    private static long RegOpenKey(UserProcess* process, DefenderWin32ProcessState* state,
        ulong rootHandle, ulong subKeyPointer, bool wide, ulong resultPointer)
    {
        if (resultPointer == 0) return ErrorInvalidParameter;
        byte* path = stackalloc byte[96]; int pathLength;
        if (!BuildRegistryPath(process, state, rootHandle, subKeyPointer, wide, path, 96, out pathLength)) return ErrorInvalidHandle;
        int slot = -1;
        for (int index = 0; index < 16; index++) if (state->RegistryHandleUsed[index] == 0) { slot = index; break; }
        if (slot < 0) return ErrorNotEnoughMemory;
        byte* stored = state->RegistryPaths + slot * 96;
        for (int index = 0; index < pathLength; index++) stored[index] = path[index];
        stored[pathLength] = 0;
        state->RegistryHandleUsed[slot] = 1; state->RegistryHandleCount++;
        ulong handle = RegistryHandleBase + (ulong)slot + 1UL;
        if (!WriteUInt64(process, resultPointer, handle)) { state->RegistryHandleUsed[slot] = 0; return ErrorInvalidParameter; }
        return 0;
    }

    private static long RegQueryValue(UserProcess* process, DefenderWin32ProcessState* state,
        ulong handle, ulong valueNamePointer, bool wide, ulong typePointer, ulong dataPointer, ulong dataSizePointer)
    {
        if (dataSizePointer == 0) return ErrorInvalidParameter;
        byte* key = stackalloc byte[96]; int keyLength;
        if (!ResolveRegistryHandle(state, handle, key, 96, out keyLength)) return ErrorInvalidHandle;
        byte* name = stackalloc byte[40];
        int nameLength = ReadRegistryName(process, valueNamePointer, wide, name, 40);
        if (nameLength <= 0) nameLength = CopyLiteral(name, 40, "(Default)");
        RegistryEntrySnapshot* entry = stackalloc RegistryEntrySnapshot[1]; *entry = default;
        if (!SystemRegistry.TryGetValue(key, keyLength, name, nameLength, entry)) return ErrorFileNotFound;
        uint windowsType = entry->Type == RegistryValueType.Dword ? RegDword :
            entry->Type == RegistryValueType.Binary ? RegBinary : RegSz;
        if (typePointer != 0 && !WriteUInt32(process, typePointer, windowsType)) return ErrorInvalidParameter;
        int storedLength = PlatformText.Length(entry->Value, 160);
        uint required = windowsType == RegDword ? 4U : windowsType == RegSz ? (uint)((storedLength + 1) * (wide ? 2 : 1)) : (uint)storedLength;
        uint supplied;
        if (!UserAddressSpaceManager.ReadUserUInt32(process, dataSizePointer, out supplied) || !WriteUInt32(process, dataSizePointer, required))
            return ErrorInvalidParameter;
        if (dataPointer == 0) return 0;
        if (supplied < required) return ErrorMoreData;
        if (windowsType == RegDword)
        {
            int parsed = PlatformText.ParseUnsigned(entry->Value, storedLength);
            return parsed >= 0 && WriteUInt32(process, dataPointer, (uint)parsed) ? 0 : ErrorInvalidParameter;
        }
        if (windowsType == RegSz)
        {
            if (wide)
            {
                byte* pair = stackalloc byte[2];
                for (int index = 0; index <= storedLength; index++)
                {
                    pair[0] = index < storedLength ? entry->Value[index] : (byte)0; pair[1] = 0;
                    if (!UserAddressSpaceManager.WriteUserBytes(process, dataPointer + (ulong)index * 2UL, pair, 2)) return ErrorInvalidParameter;
                }
            }
            else if (!UserAddressSpaceManager.WriteUserBytes(process, dataPointer, entry->Value, (nuint)required)) return ErrorInvalidParameter;
            return 0;
        }
        return storedLength == 0 || UserAddressSpaceManager.WriteUserBytes(process, dataPointer, entry->Value, (nuint)storedLength)
            ? 0 : ErrorInvalidParameter;
    }

    private static long RegSetValue(UserProcess* process, DefenderWin32ProcessState* state,
        ulong handle, ulong valueNamePointer, bool wide, uint type, ulong dataPointer, ulong dataBytes)
    {
        byte* key = stackalloc byte[96]; int keyLength;
        if (!ResolveRegistryHandle(state, handle, key, 96, out keyLength)) return ErrorInvalidHandle;
        byte* name = stackalloc byte[40];
        int nameLength = ReadRegistryName(process, valueNamePointer, wide, name, 40);
        if (nameLength <= 0) nameLength = CopyLiteral(name, 40, "(Default)");
        byte* value = stackalloc byte[160]; int valueLength = 0; RegistryValueType registryType;
        if (type == RegDword)
        {
            uint number;
            if (dataPointer == 0 || dataBytes < 4 || !UserAddressSpaceManager.ReadUserUInt32(process, dataPointer, out number))
                return ErrorInvalidParameter;
            valueLength = WriteUnsignedAscii(value, 160, number); registryType = RegistryValueType.Dword;
        }
        else if (type == RegSz || type == RegExpandSz)
        {
            if (dataPointer == 0) return ErrorInvalidParameter;
            if (wide)
            {
                ulong characters = dataBytes / 2UL; if (characters > 159) characters = 159;
                byte* pair = stackalloc byte[2];
                for (ulong index = 0; index < characters; index++)
                {
                    if (!UserAddressSpaceManager.ReadUserBytes(process, dataPointer + index * 2UL, pair, 2)) return ErrorInvalidParameter;
                    if (pair[0] == 0 && pair[1] == 0) break;
                    value[valueLength++] = pair[1] == 0 ? pair[0] : (byte)'?';
                }
            }
            else
            {
                ulong copy = dataBytes > 159 ? 159 : dataBytes;
                for (ulong index = 0; index < copy; index++)
                {
                    byte character;
                    if (!UserAddressSpaceManager.ReadUserBytes(process, dataPointer + index, &character, 1)) return ErrorInvalidParameter;
                    if (character == 0) break;
                    value[valueLength++] = character;
                }
            }
            registryType = RegistryValueType.String;
        }
        else if (type == RegBinary) return ErrorInvalidParameter;
        else return ErrorInvalidParameter;
        value[valueLength] = 0;
        return SystemRegistry.SetValue(key, keyLength, name, nameLength, registryType, value, valueLength)
            ? 0 : ErrorNotEnoughMemory;
    }

    private static long RegCloseKey(DefenderWin32ProcessState* state, ulong handle)
    {
        if (IsPredefinedRegistryHandle(handle)) return 0;
        if (handle <= RegistryHandleBase || handle > RegistryHandleBase + 16UL) return ErrorInvalidHandle;
        int slot = (int)(handle - RegistryHandleBase - 1UL);
        if (state->RegistryHandleUsed[slot] == 0) return ErrorInvalidHandle;
        state->RegistryHandleUsed[slot] = 0;
        byte* stored = state->RegistryPaths + slot * 96;
        for (int index = 0; index < 96; index++) stored[index] = 0;
        if (state->RegistryHandleCount > 0) state->RegistryHandleCount--;
        return 0;
    }

    private static long RegDeleteValue(UserProcess* process, DefenderWin32ProcessState* state,
        ulong handle, ulong valueNamePointer, bool wide)
    {
        byte* key = stackalloc byte[96]; int keyLength;
        if (!ResolveRegistryHandle(state, handle, key, 96, out keyLength)) return ErrorInvalidHandle;
        byte* name = stackalloc byte[40];
        int nameLength = ReadRegistryName(process, valueNamePointer, wide, name, 40);
        if (nameLength <= 0) nameLength = CopyLiteral(name, 40, "(Default)");
        return SystemRegistry.DeleteValue(key, keyLength, name, nameLength) ? 0 : ErrorFileNotFound;
    }

    private static bool BuildRegistryPath(UserProcess* process, DefenderWin32ProcessState* state,
        ulong rootHandle, ulong subKeyPointer, bool wide, byte* destination, int capacity, out int length)
    {
        if (!ResolveRegistryHandle(state, rootHandle, destination, capacity, out length)) return false;
        if (subKeyPointer == 0) return true;
        byte* subKey = stackalloc byte[96];
        int subKeyLength = wide ? ReadWide(process, subKeyPointer, subKey, 96) : ReadAnsi(process, subKeyPointer, subKey, 96);
        if (subKeyLength <= 0) return true;
        if (length >= capacity - 1) return false;
        destination[length++] = (byte)'\\';
        for (int index = 0; index < subKeyLength && length < capacity - 1; index++)
            destination[length++] = subKey[index] == (byte)'/' ? (byte)'\\' : subKey[index];
        destination[length] = 0;
        return length > 0;
    }

    private static bool ResolveRegistryHandle(DefenderWin32ProcessState* state, ulong handle,
        byte* destination, int capacity, out int length)
    {
        length = 0;
        string root = handle == HkeyClassesRoot ? "HKCR" : handle == HkeyCurrentUser ? "HKCU" :
            handle == HkeyLocalMachine ? "HKLM" : handle == HkeyUsers ? "HKU" :
            handle == HkeyCurrentConfig ? "HKCC" : null;
        if (root != null) { length = CopyLiteral(destination, capacity, root); return length > 0; }
        if (handle <= RegistryHandleBase || handle > RegistryHandleBase + 16UL) return false;
        int slot = (int)(handle - RegistryHandleBase - 1UL);
        if (state->RegistryHandleUsed[slot] == 0) return false;
        byte* stored = state->RegistryPaths + slot * 96;
        while (length < capacity - 1 && length < 95 && stored[length] != 0) { destination[length] = stored[length]; length++; }
        destination[length] = 0;
        return length > 0;
    }

    private static bool IsPredefinedRegistryHandle(ulong handle) => handle == HkeyClassesRoot ||
        handle == HkeyCurrentUser || handle == HkeyLocalMachine || handle == HkeyUsers || handle == HkeyCurrentConfig;
    private static int ReadRegistryName(UserProcess* process, ulong address, bool wide, byte* destination, int capacity) =>
        address == 0 ? 0 : wide ? ReadWide(process, address, destination, capacity) : ReadAnsi(process, address, destination, capacity);

    private static bool WriteQuitMessage(UserProcess* process, DefenderWin32ProcessState* state, ulong messagePointer)
    {
        if (messagePointer == 0 || !UserAddressSpaceManager.IsMapped(process, messagePointer, 48, true)) return false;
        byte zero = 0;
        for (uint index = 0; index < 48; index++) if (!UserAddressSpaceManager.WriteUserBytes(process, messagePointer + index, &zero, 1)) return false;
        if (!WriteUInt32(process, messagePointer + 8, 0x0012U) || !WriteUInt64(process, messagePointer + 16, (ulong)(uint)state->QuitCode)) return false;
        state->QuitPosted = 0;
        return true;
    }

    private static void PrintAnsi(UserProcess* process, ulong address, int maximum)
    {
        byte* buffer = stackalloc byte[1024]; int capacity = maximum > 1024 ? 1024 : maximum;
        int length = ReadAnsi(process, address, buffer, capacity);
        if (length > 0) for (int index = 0; index < length; index++) Kernel.ConsoleWriteByte(buffer[index]);
    }

    private static void PrintWide(UserProcess* process, ulong address, int maximum)
    {
        int limit = maximum > 1024 ? 1024 : maximum;
        byte* value = stackalloc byte[2];
        for (int index = 0; index < limit; index++)
        {
            if (!UserAddressSpaceManager.ReadUserBytes(process, address + (ulong)index * 2UL, value, 2)) break;
            if (value[0] == 0 && value[1] == 0) break;
            Kernel.ConsoleWriteByte(value[1] == 0 ? value[0] : (byte)'?');
        }
    }

    private static int ReadAnsi(UserProcess* process, ulong address, byte* destination, int capacity)
    {
        if (process == null || destination == null || capacity <= 0 || address == 0) return 0;
        for (int index = 0; index < capacity - 1; index++)
        {
            byte value;
            if (!UserAddressSpaceManager.ReadUserBytes(process, address + (ulong)index, &value, 1)) return 0;
            destination[index] = value;
            if (value == 0) return index;
        }
        destination[capacity - 1] = 0;
        return capacity - 1;
    }

    private static int ReadWide(UserProcess* process, ulong address, byte* destination, int capacity)
    {
        if (process == null || destination == null || capacity <= 0 || address == 0) return 0;
        byte* pair = stackalloc byte[2];
        for (int index = 0; index < capacity - 1; index++)
        {
            if (!UserAddressSpaceManager.ReadUserBytes(process, address + (ulong)index * 2UL, pair, 2)) return 0;
            if (pair[0] == 0 && pair[1] == 0) { destination[index] = 0; return index; }
            destination[index] = pair[1] == 0 ? pair[0] : (byte)'?';
        }
        destination[capacity - 1] = 0;
        return capacity - 1;
    }

    private static int Length(byte* value, int capacity)
    {
        int length = 0;
        while (length < capacity && value[length] != 0) length++;
        return length;
    }

    private static int CopyLiteral(byte* destination, int capacity, string text)
    {
        int position = 0;
        fixed (char* characters = text)
        {
            int length = text.Length;
            while (position < length && position < capacity - 1) destination[position++] = (byte)characters[position];
        }
        destination[position] = 0;
        return position;
    }

    private static int WriteUnsignedAscii(byte* destination, int capacity, uint value)
    {
        byte* reverse = stackalloc byte[16]; int count = 0;
        do { reverse[count++] = (byte)('0' + value % 10); value /= 10; } while (value != 0 && count < 16);
        int length = count < capacity - 1 ? count : capacity - 1;
        for (int index = 0; index < length; index++) destination[index] = reverse[count - index - 1];
        destination[length] = 0;
        return length;
    }

    private static bool WriteUInt32(UserProcess* process, ulong address, uint value) =>
        address != 0 && UserAddressSpaceManager.WriteUserUInt32(process, address, value);
    private static bool WriteUInt64(UserProcess* process, ulong address, ulong value) =>
        address != 0 && UserAddressSpaceManager.WriteUserUInt64(process, address, value);
    private static long Fail(DefenderWin32ProcessState* state, uint error) { state->LastError = error; return 0; }
    private static void Exit(UserProcess* process, byte code)
    { process->ExitCode = code; process->State = UserProcessState.Exited; process->TerminationRequested = 1; }
}

