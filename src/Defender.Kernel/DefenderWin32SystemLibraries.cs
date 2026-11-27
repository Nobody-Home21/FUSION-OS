// Stable, per-process virtual HMODULE identities for first-party Win32 API providers.
// A virtual HMODULE is not a PE image base and is never executable or writable.
internal static unsafe class DefenderWin32SystemLibraries
{
    private const ulong Base = 0x00000000D3F20000UL;
    private const ulong Step = 0x1000UL;
    private const int LastId = 21;

    internal static bool IsBuiltInHandle(ulong handle) =>
        handle > Base && handle <= Base + (ulong)LastId * Step && (handle - Base) % Step == 0;

    internal static ulong FindHandle(byte* name, int length)
    {
        if (name == null || length <= 0) return 0;
        int id = 0;
        if (Same(name, length, "KERNEL32.DLL")) id = 1;
        else if (Same(name, length, "KERNELBASE.DLL")) id = 2;
        else if (Same(name, length, "NTDLL.DLL")) id = 3;
        else if (Same(name, length, "USER32.DLL")) id = 4;
        else if (Same(name, length, "GDI32.DLL")) id = 5;
        else if (Same(name, length, "ADVAPI32.DLL")) id = 6;
        else if (Same(name, length, "OLE32.DLL")) id = 7;
        else if (Same(name, length, "COMBASE.DLL")) id = 8;
        else if (Same(name, length, "MSVCRT.DLL")) id = 9;
        else if (Same(name, length, "UCRTBASE.DLL")) id = 10;
        else if (Same(name, length, "D3D9.DLL")) id = 11;
        else if (Same(name, length, "D3D10.DLL") || Same(name, length, "D3D10_1.DLL")) id = 12;
        else if (Same(name, length, "D3D11.DLL")) id = 13;
        else if (Same(name, length, "D3D12.DLL")) id = 14;
        else if (Same(name, length, "DXGI.DLL")) id = 15;
        else if (Same(name, length, "D2D1.DLL")) id = 16;
        else if (Same(name, length, "DWRITE.DLL")) id = 17;
        else if (Same(name, length, "DDRAW.DLL")) id = 18;
        else if (Starts(name, length, "D3DCOMPILER_")) id = 19;
        else if (Starts(name, length, "XAUDIO2_")) id = 20;
        else if (Same(name, length, "DEFENDER32.DLL")) id = 21;
        else if (Starts(name, length, "API-MS-WIN-CRT-")) id = 10;
        else if (Starts(name, length, "API-MS-WIN-") || Starts(name, length, "EXT-MS-WIN-")) id = 2;
        return id == 0 ? 0 : Base + (ulong)id * Step;
    }

    internal static int CopyModuleName(ulong handle, byte* destination, int capacity)
    {
        if (!IsBuiltInHandle(handle) || destination == null || capacity < 32) return 0;
        string name = handle == Base + 1 * Step ? "KERNEL32.DLL" :
            handle == Base + 2 * Step ? "KERNELBASE.DLL" :
            handle == Base + 3 * Step ? "NTDLL.DLL" :
            handle == Base + 4 * Step ? "USER32.DLL" :
            handle == Base + 5 * Step ? "GDI32.DLL" :
            handle == Base + 6 * Step ? "ADVAPI32.DLL" :
            handle == Base + 7 * Step ? "OLE32.DLL" :
            handle == Base + 8 * Step ? "COMBASE.DLL" :
            handle == Base + 9 * Step ? "MSVCRT.DLL" :
            handle == Base + 10 * Step ? "UCRTBASE.DLL" :
            handle == Base + 11 * Step ? "D3D9.DLL" :
            handle == Base + 12 * Step ? "D3D10.DLL" :
            handle == Base + 13 * Step ? "D3D11.DLL" :
            handle == Base + 14 * Step ? "D3D12.DLL" :
            handle == Base + 15 * Step ? "DXGI.DLL" :
            handle == Base + 16 * Step ? "D2D1.DLL" :
            handle == Base + 17 * Step ? "DWRITE.DLL" :
            handle == Base + 18 * Step ? "DDRAW.DLL" :
            handle == Base + 19 * Step ? "D3DCOMPILER_47.DLL" :
            handle == Base + 20 * Step ? "XAUDIO2_9.DLL" : "DEFENDER32.DLL";
        string prefix = "C:\\WINDOWS\\SYSTEM32\\";
        // Capacity is caller-controlled; never write a synthetic module path
        // beyond a short caller buffer.
        if (prefix.Length + name.Length + 1 > capacity) return 0;
        int position = 0;
        for (int i = 0; i < prefix.Length; i++) destination[position++] = (byte)prefix[i];
        for (int i = 0; i < name.Length; i++) destination[position++] = (byte)name[i];
        destination[position] = 0;
        return position;
    }

    internal static bool TryMapApi(ulong handle, byte* name, int length, out DefenderWin32Api api)
    {
        api = 0;
        if (!IsBuiltInHandle(handle) || name == null || length <= 0) return false;
        // Explicitly match the owner DLL; no cross-module resolution.
        string dll = handle == Base + 1 * Step ? "KERNEL32.DLL" :
            handle == Base + 2 * Step ? "KERNELBASE.DLL" :
            handle == Base + 3 * Step ? "NTDLL.DLL" :
            handle == Base + 4 * Step ? "USER32.DLL" :
            handle == Base + 5 * Step ? "GDI32.DLL" :
            handle == Base + 6 * Step ? "ADVAPI32.DLL" :
            handle == Base + 7 * Step ? "OLE32.DLL" :
            handle == Base + 8 * Step ? "COMBASE.DLL" :
            handle == Base + 9 * Step ? "MSVCRT.DLL" :
            handle == Base + 10 * Step ? "UCRTBASE.DLL" :
            handle == Base + 11 * Step ? "D3D9.DLL" :
            handle == Base + 12 * Step ? "D3D10.DLL" :
            handle == Base + 13 * Step ? "D3D11.DLL" :
            handle == Base + 14 * Step ? "D3D12.DLL" :
            handle == Base + 15 * Step ? "DXGI.DLL" :
            handle == Base + 16 * Step ? "D2D1.DLL" :
            handle == Base + 17 * Step ? "DWRITE.DLL" :
            handle == Base + 18 * Step ? "DDRAW.DLL" :
            handle == Base + 19 * Step ? "D3DCOMPILER_47.DLL" :
            handle == Base + 20 * Step ? "XAUDIO2_9.DLL" : "DEFENDER32.DLL";
        fixed (char* characters = dll)
        {
            byte* local = stackalloc byte[32];
            int n = dll.Length;
            for (int i = 0; i < n; i++) local[i] = (byte)characters[i];
            return DefenderWin32ImportResolver.TryMapApi(local, n, name, length, out api);
        }
    }

    internal static bool TryMapOrdinal(ulong handle, ushort ordinal, out DefenderWin32Api api)
    {
        api = 0;
        if (handle != Base + 21UL * Step) return false;
        byte* name = stackalloc byte[15];
        string literal = "DEFENDER32.DLL";
        for (int i = 0; i < literal.Length; i++) name[i] = (byte)literal[i];
        return ordinal <= (ushort)DefenderWin32Api.RtlGetCurrentPeb &&
            DefenderWin32ImportResolver.TryMapOrdinal(name, literal.Length, ordinal, out api);
    }

    internal static bool SameName(byte* left, int leftLength, byte* right, int rightLength)
    {
        if (left == null || right == null || leftLength != rightLength) return false;
        for (int i = 0; i < leftLength; i++)
        {
            byte a = left[i], b = right[i];
            if (a >= 'a' && a <= 'z') a = (byte)(a - 32);
            if (b >= 'a' && b <= 'z') b = (byte)(b - 32);
            if (a != b) return false;
        }
        return true;
    }
    private static bool Same(byte* value, int length, string text) =>
        DefenderWin32ImportResolver.EqualsIgnoreCase(value, length, text);
    private static bool Starts(byte* value, int length, string text)
    {
        if (length < text.Length) return false;
        fixed (char* chars = text)
            for (int i = 0; i < text.Length; i++)
            {
                byte a = value[i], b = (byte)chars[i];
                if (a >= 'a' && a <= 'z') a = (byte)(a - 32);
                if (b >= 'a' && b <= 'z') b = (byte)(b - 32);
                if (a != b) return false;
            }
        return true;
    }
}
