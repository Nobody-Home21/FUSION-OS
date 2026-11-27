using System;
using System.Runtime.InteropServices;

// Bounded Linux userspace compatibility required by dynamically linked Chromium.
// The kernel maps PT_INTERP and constructs the Linux initial stack; ld-linux
// remains responsible for DT_NEEDED resolution and ELF relocations.
internal static unsafe class LinuxRuntimePath
{
    internal const int MaximumPath = 192;

    internal static int CopyUserPath(UserProcess* process, ulong pointer, byte* destination, int capacity)
    {
        if (process == null || pointer == 0 || destination == null || capacity < 2) return -14;
        for (int index = 0; index < capacity - 1; index++)
        {
            byte value;
            if (!UserMemoryAccess.CopyFromUser(process, &value, pointer + (ulong)index, 1)) return -14;
            if (value == 0)
            {
                destination[index] = 0;
                return index == 0 ? -2 : index;
            }
            if (value < 0x20 || value == (byte)'\\') return -22;
            destination[index] = value;
        }
        destination[capacity - 1] = 0;
        return -36;
    }

    internal static int TranslateAbsolute(byte* source, int length, byte* destination, int capacity)
    {
        if (source == null || destination == null || length <= 0 || capacity < 2) return -22;
        int start = source[0] == (byte)'/' ? 1 : 0;
        if (start >= length) { destination[0] = 0; return 0; }

        int prefixLength;
        int consumed;
        if (Matches(source + start, length - start, "opt/defenderos/chromium/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "SYSTEM/BROWSER/CHROMIUM/");
        else if (Matches(source + start, length - start, "usr/lib/x86_64-linux-gnu/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "SYSTEM/RUNTIME/LINUX/USR/LIB/X86_64-LINUX-GNU/");
        else if (Matches(source + start, length - start, "lib/x86_64-linux-gnu/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "SYSTEM/RUNTIME/LINUX/LIB/X86_64-LINUX-GNU/");
        else if (Matches(source + start, length - start, "usr/lib64/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "SYSTEM/RUNTIME/LINUX/USR/LIB64/");
        else if (Matches(source + start, length - start, "lib64/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "SYSTEM/RUNTIME/LINUX/LIB64/");
        else if (Matches(source + start, length - start, "usr/lib/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "SYSTEM/RUNTIME/LINUX/USR/LIB/");
        else if (Matches(source + start, length - start, "lib/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "SYSTEM/RUNTIME/LINUX/LIB/");
        else if (Matches(source + start, length - start, "usr/bin/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "SYSTEM/RUNTIME/LINUX/USR/BIN/");
        else if (Matches(source + start, length - start, "usr/sbin/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "SYSTEM/RUNTIME/LINUX/USR/SBIN/");
        else if (Matches(source + start, length - start, "usr/local/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "SYSTEM/RUNTIME/LINUX/USR/LOCAL/");
        else if (Matches(source + start, length - start, "usr/share/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "SYSTEM/RUNTIME/LINUX/USR/SHARE/");
        else if (Matches(source + start, length - start, "bin/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "SYSTEM/RUNTIME/LINUX/BIN/");
        else if (Matches(source + start, length - start, "sbin/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "SYSTEM/RUNTIME/LINUX/SBIN/");
        else if (Matches(source + start, length - start, "etc/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "SYSTEM/RUNTIME/LINUX/ETC/");
        else if (Matches(source + start, length - start, "var/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "SYSTEM/RUNTIME/LINUX/VAR/");
        else if (Matches(source + start, length - start, "run/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "SYSTEM/RUNTIME/LINUX/RUN/");
        else if (Matches(source + start, length - start, "opt/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "SYSTEM/RUNTIME/LINUX/OPT/");
        else if (Matches(source + start, length - start, "shares/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "SHARES/");
        else if (Matches(source + start, length - start, "spool/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "SPOOL/");
        else if (Matches(source + start, length - start, "programs/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "PROGRAMS/");
        else if (Matches(source + start, length - start, "programdata/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "PROGRAMDATA/");
        else if (Matches(source + start, length - start, "home/defender/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "USERS/ADMIN/");
        else if (Matches(source + start, length - start, "home/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "USERS/");
        else if (Matches(source + start, length - start, "root/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "PROGRAMDATA/COMPAT/ROOT/");
        else if (Matches(source + start, length - start, "dev/shm/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "TEMP/SHM/");
        else if (Matches(source + start, length - start, "tmp/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "TEMP/");
        else if (Matches(source + start, length - start, "mnt/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "MOUNTS/");
        else if (Matches(source + start, length - start, "media/", out consumed))
            prefixLength = CopyLiteral(destination, capacity, "MEDIA/");
        else
        {
            // Unknown absolute Linux paths stay inside the compatibility root;
            // they can never escape into boot, firmware, or native program data.
            consumed = 0;
            prefixLength = CopyLiteral(destination, capacity, "SYSTEM/RUNTIME/LINUX/ROOT/");
        }

        int output = prefixLength;
        int sourceIndex = start + consumed;
        for (; sourceIndex < length; sourceIndex++)
        {
            if (output >= capacity - 1) return -36;
            byte value = source[sourceIndex];
            if (value >= (byte)'a' && value <= (byte)'z') value = (byte)(value - 32);
            destination[output++] = value;
        }
        destination[output] = 0;
        return output;
    }

    internal static bool IsApprovedInterpreter(byte* linuxPath, int linuxLength)
    {
        if (linuxPath == null || linuxLength <= 0) return false;
        int consumed;
        return Matches(linuxPath, linuxLength, "/lib64/ld-linux-x86-64.so.2", out consumed) &&
                consumed == linuxLength ||
            Matches(linuxPath, linuxLength, "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", out consumed) &&
                consumed == linuxLength;
    }

    internal static int NormalizeInterpreter(byte* linuxPath, int linuxLength, byte* destination, int capacity)
    {
        if (linuxPath == null || linuxLength <= 0 ||
            !IsApprovedInterpreter(linuxPath, linuxLength)) return -13;
        int translated = TranslateAbsolute(linuxPath, linuxLength, destination, capacity);
        if (translated <= 0) return translated;
        if (!Starts(destination, translated, "SYSTEM/RUNTIME/LINUX/LIB64/") &&
            !Starts(destination, translated, "SYSTEM/RUNTIME/LINUX/LIB/")) return -13;
        return translated;
    }

    internal static int TranslateKernelToLinux(byte* source, int length,
        byte* destination, int capacity)
    {
        if (source == null || destination == null || length <= 0 || capacity < 2) return -22;
        int consumed;
        string prefix;
        if (MatchesKernelPrefix(source, length, "USERS/ADMIN", out consumed)) prefix = "/home/defender";
        else if (MatchesKernelPrefix(source, length, "USERS", out consumed)) prefix = "/home";
        else if (MatchesKernelPrefix(source, length, "TEMP", out consumed)) prefix = "/tmp";
        else if (MatchesKernelPrefix(source, length, "MOUNTS", out consumed)) prefix = "/mnt";
        else if (MatchesKernelPrefix(source, length, "MEDIA", out consumed)) prefix = "/media";
        else if (MatchesKernelPrefix(source, length, "PROGRAMDATA/COMPAT/ROOT", out consumed)) prefix = "/root";
        else if (MatchesKernelPrefix(source, length, "SHARES", out consumed)) prefix = "/shares";
        else if (MatchesKernelPrefix(source, length, "SPOOL", out consumed)) prefix = "/spool";
        else if (MatchesKernelPrefix(source, length, "PROGRAMS", out consumed)) prefix = "/programs";
        else if (MatchesKernelPrefix(source, length, "PROGRAMDATA", out consumed)) prefix = "/programdata";
        else if (MatchesKernelPrefix(source, length, "SYSTEM/RUNTIME/LINUX/USR/LIB/X86_64-LINUX-GNU", out consumed))
            prefix = "/usr/lib/x86_64-linux-gnu";
        else if (MatchesKernelPrefix(source, length, "SYSTEM/RUNTIME/LINUX/LIB/X86_64-LINUX-GNU", out consumed))
            prefix = "/lib/x86_64-linux-gnu";
        else if (MatchesKernelPrefix(source, length, "SYSTEM/RUNTIME/LINUX/USR/LIB64", out consumed)) prefix = "/usr/lib64";
        else if (MatchesKernelPrefix(source, length, "SYSTEM/RUNTIME/LINUX/LIB64", out consumed)) prefix = "/lib64";
        else if (MatchesKernelPrefix(source, length, "SYSTEM/RUNTIME/LINUX/USR/LIB", out consumed)) prefix = "/usr/lib";
        else if (MatchesKernelPrefix(source, length, "SYSTEM/RUNTIME/LINUX/LIB", out consumed)) prefix = "/lib";
        else if (MatchesKernelPrefix(source, length, "SYSTEM/RUNTIME/LINUX/USR/BIN", out consumed)) prefix = "/usr/bin";
        else if (MatchesKernelPrefix(source, length, "SYSTEM/RUNTIME/LINUX/USR/SBIN", out consumed)) prefix = "/usr/sbin";
        else if (MatchesKernelPrefix(source, length, "SYSTEM/RUNTIME/LINUX/USR/LOCAL", out consumed)) prefix = "/usr/local";
        else if (MatchesKernelPrefix(source, length, "SYSTEM/RUNTIME/LINUX/USR/SHARE", out consumed)) prefix = "/usr/share";
        else if (MatchesKernelPrefix(source, length, "SYSTEM/RUNTIME/LINUX/BIN", out consumed)) prefix = "/bin";
        else if (MatchesKernelPrefix(source, length, "SYSTEM/RUNTIME/LINUX/SBIN", out consumed)) prefix = "/sbin";
        else if (MatchesKernelPrefix(source, length, "SYSTEM/RUNTIME/LINUX/ETC", out consumed)) prefix = "/etc";
        else if (MatchesKernelPrefix(source, length, "SYSTEM/RUNTIME/LINUX/VAR", out consumed)) prefix = "/var";
        else if (MatchesKernelPrefix(source, length, "SYSTEM/RUNTIME/LINUX/RUN", out consumed)) prefix = "/run";
        else if (MatchesKernelPrefix(source, length, "SYSTEM/RUNTIME/LINUX/OPT", out consumed)) prefix = "/opt";
        else if (MatchesKernelPrefix(source, length, "SYSTEM/RUNTIME/LINUX/ROOT", out consumed)) prefix = "/";
        else if (MatchesKernelPrefix(source, length, "SYSTEM/RUNTIME/LINUX", out consumed)) prefix = "/";
        else return -13;

        int output = CopyLiteral(destination, capacity, prefix);
        int sourceIndex = consumed;
        while (sourceIndex < length && source[sourceIndex] == (byte)'/') sourceIndex++;
        if (sourceIndex < length && output > 0 && destination[output - 1] != (byte)'/')
        {
            if (output >= capacity - 1) return -36;
            destination[output++] = (byte)'/';
        }
        for (; sourceIndex < length; sourceIndex++)
        {
            if (output >= capacity - 1) return -36;
            byte value = source[sourceIndex];
            if (value >= (byte)'A' && value <= (byte)'Z') value = (byte)(value + 32);
            destination[output++] = value;
        }
        if (output > 1 && destination[output - 1] == (byte)'/') output--;
        destination[output] = 0;
        return output;
    }

    private static bool MatchesKernelPrefix(byte* source, int length, string value,
        out int consumed)
    {
        if (!Matches(source, length, value, out consumed)) return false;
        return consumed == length || source[consumed] == (byte)'/';
    }

    private static bool Matches(byte* source, int length, string value, out int consumed)
    {
        consumed = 0;
        fixed (char* characters = value)
        {
            if (length < value.Length) return false;
            for (int index = 0; index < value.Length; index++)
            {
                byte current = source[index];
                char expected = characters[index];
                if (current >= (byte)'A' && current <= (byte)'Z') current = (byte)(current + 32);
                if (current != (byte)expected) return false;
            }
            consumed = value.Length;
            return true;
        }
    }

    private static bool Starts(byte* source, int length, string value)
    {
        fixed (char* characters = value)
        {
            if (length < value.Length) return false;
            for (int index = 0; index < value.Length; index++)
                if (source[index] != (byte)characters[index]) return false;
            return true;
        }
    }

    private static int CopyLiteral(byte* destination, int capacity, string value)
    {
        int output = 0;
        fixed (char* characters = value)
        {
            for (int index = 0; index < value.Length && output < capacity - 1; index++)
                destination[output++] = (byte)characters[index];
        }
        destination[output] = 0;
        return output;
    }
}

internal enum LinuxPseudoFileKind : byte
{
    None = 0,
    Null = 1,
    Zero = 2,
    Random = 3,
    ProcStatus = 4,
    ProcStat = 5,
    ProcMaps = 6,
    ProcCpuInfo = 7,
    ProcMemInfo = 8,
    ProcUptime = 9,
    ProcVersion = 10,
    Memfd = 11,
    ConsoleInput = 12,
    ConsoleOutput = 13,
    ProcFdDirectory = 14,
    Binder = 15,
    HwBinder = 16,
    VndBinder = 17,
    Ashmem = 18
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct LinuxPseudoFileObject
{
    internal byte Used;
    internal LinuxPseudoFileKind Kind;
    internal ushort References;
    internal int OwnerProcessId;
    internal uint OpenFlags;
    internal ulong Offset;
    internal ulong Length;
    internal ulong PhysicalAddress;
    internal fixed byte Name[48];
}

[StructLayout(LayoutKind.Sequential)]
internal struct LinuxPseudoMappingRecord
{
    internal byte Used;
    internal byte Reserved0;
    internal ushort Reserved1;
    internal int ProcessId;
    internal int Handle;
    internal ulong Address;
    internal ulong Length;
}

internal static unsafe class LinuxPseudoFileRuntime
{
    private const int MaximumObjects = 96;
    private const int MaximumMappings = 192;
    private const ulong PageSize = 4096;
    private const ulong MaximumMemfdBytes = 64UL * 1024UL * 1024UL;
    private const ulong OpenAccessMode = 3;
    private const ulong OpenWriteOnly = 1;
    private const ulong OpenReadWrite = 2;
    private const ulong MapShared = 1;
    private const ulong MapPrivate = 2;
    private const ulong MapFixed = 0x10;
    private const ulong MapFixedNoReplace = 0x100000;
    private const ulong ProtWrite = 2;
    private static LinuxPseudoFileObject* s_objects;
    private static LinuxPseudoMappingRecord* s_mappings;
    private static SpinLock s_guard;

    internal static bool TryOpen(UserProcess* process, byte* path, int pathLength,
        ulong flags, out long result)
    {
        result = 0;
        if (process == null || path == null || pathLength <= 0 || path[0] != (byte)'/') return false;
        LinuxPseudoFileKind kind = Match(path, pathLength, "/dev/null") ? LinuxPseudoFileKind.Null :
            Match(path, pathLength, "/dev/zero") ? LinuxPseudoFileKind.Zero :
            Match(path, pathLength, "/dev/urandom") || Match(path, pathLength, "/dev/random")
                ? LinuxPseudoFileKind.Random :
            Match(path, pathLength, "/proc/self/status") ? LinuxPseudoFileKind.ProcStatus :
            Match(path, pathLength, "/proc/self/stat") ? LinuxPseudoFileKind.ProcStat :
            Match(path, pathLength, "/proc/self/maps") ? LinuxPseudoFileKind.ProcMaps :
            Match(path, pathLength, "/proc/cpuinfo") ? LinuxPseudoFileKind.ProcCpuInfo :
            Match(path, pathLength, "/proc/meminfo") ? LinuxPseudoFileKind.ProcMemInfo :
            Match(path, pathLength, "/proc/uptime") ? LinuxPseudoFileKind.ProcUptime :
            Match(path, pathLength, "/proc/version") ? LinuxPseudoFileKind.ProcVersion :
            Match(path, pathLength, "/proc/self/fd") ? LinuxPseudoFileKind.ProcFdDirectory :
            Match(path, pathLength, "/dev/binder") ? LinuxPseudoFileKind.Binder :
            Match(path, pathLength, "/dev/hwbinder") ? LinuxPseudoFileKind.HwBinder :
            Match(path, pathLength, "/dev/vndbinder") ? LinuxPseudoFileKind.VndBinder :
            Match(path, pathLength, "/dev/ashmem") ? LinuxPseudoFileKind.Ashmem :
            LinuxPseudoFileKind.None;
        if (kind == LinuxPseudoFileKind.None) return false;
        bool androidDevice = kind == LinuxPseudoFileKind.Binder ||
            kind == LinuxPseudoFileKind.HwBinder || kind == LinuxPseudoFileKind.VndBinder ||
            kind == LinuxPseudoFileKind.Ashmem;
        if (androidDevice && (process->SandboxRole != ChromiumProcessRole.AndroidRuntimeService ||
            !ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc) ||
            !ChromiumSandboxManager.HasCapability(process, ProcessCapability.DeviceControl)))
        {
            result = -13;
            return true;
        }
        ulong access = flags & OpenAccessMode;
        bool writable = kind == LinuxPseudoFileKind.Null || androidDevice;
        if ((access == OpenWriteOnly || access == OpenReadWrite) && !writable)
        {
            result = -13;
            return true;
        }
        result = Allocate(process, kind, flags, null, 0);
        if (result >= 0 && androidDevice &&
            UserDescriptorTable.TryGetSpecial(process, (int)result, UserDescriptorTable.PseudoFileFlag, out uint rawHandle))
            AndroidDeviceRuntime.Open((int)rawHandle, process, kind);
        return true;
    }

    internal static int DuplicateStandardAt(UserProcess* process, int descriptor,
        bool input, bool closeOnExec)
    {
        if (process == null || descriptor < 3 ||
            descriptor >= UserDescriptorTable.DescriptorCount) return -22;
        LinuxPseudoFileKind kind = input ? LinuxPseudoFileKind.ConsoleInput :
            LinuxPseudoFileKind.ConsoleOutput;
        int handle = AllocateObject(process, kind, 0, null, 0);
        if (handle < 0) return handle;
        int allocated = UserDescriptorTable.AllocateSpecialAt(process, descriptor,
            UserDescriptorTable.PseudoFileFlag, (uint)handle);
        if (allocated < 0)
        {
            Close(handle);
            return allocated;
        }
        UserDescriptorTable.SetDescriptorFlags(process, descriptor, closeOnExec ? 1UL : 0UL);
        return descriptor;
    }

    internal static long MemfdCreate(UserProcess* process, ulong namePointer, ulong flags)
    {
        const ulong CloseOnExec = 1;
        const ulong AllowSealing = 2;
        if (process == null || (flags & ~(CloseOnExec | AllowSealing)) != 0 ||
            !ChromiumSandboxManager.HasCapability(process, ProcessCapability.SharedMemory) ||
            !ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc)) return -22;
        byte* name = stackalloc byte[48];
        int length = 0;
        if (namePointer != 0)
        {
            for (; length < 47; length++)
            {
                byte value;
                if (!UserMemoryAccess.CopyFromUser(process, &value, namePointer + (ulong)length, 1)) return -14;
                if (value == 0) break;
                if (value < 0x20 || value > 0x7E || value == (byte)'/') return -22;
                name[length] = value;
            }
            if (length == 47) name[length] = 0;
        }
        long descriptor = Allocate(process, LinuxPseudoFileKind.Memfd, 2, name, length);
        if (descriptor >= 0 && (flags & CloseOnExec) != 0)
            UserDescriptorTable.SetDescriptorFlags(process, (int)descriptor, 1);
        return descriptor;
    }

    internal static long Read(UserProcess* process, int descriptor, ulong destination, ulong length)
    {
        if (!TryResolve(process, descriptor, out LinuxPseudoFileObject* item)) return -9;
        if (length == 0) return 0;
        uint maximum = process->IoMaximumTransfer == 0 ? 4096U : process->IoMaximumTransfer;
        if (length > maximum) length = maximum;
        if (!UserAddressSpaceManager.IsMapped(process, destination, (nuint)length, true)) return -14;
        if (item->Kind == LinuxPseudoFileKind.ProcFdDirectory) return -21;
        if (item->Kind == LinuxPseudoFileKind.Null ||
            item->Kind == LinuxPseudoFileKind.ConsoleInput) return 0;
        if (length > 4096) length = 4096;
        byte* temporary = stackalloc byte[4096];
        int count = (int)length;
        if (item->Kind == LinuxPseudoFileKind.Zero)
        {
            for (int index = 0; index < count; index++) temporary[index] = 0;
        }
        else if (item->Kind == LinuxPseudoFileKind.Random)
        {
            if (!CryptographicEntropy.Fill(temporary, (nuint)count)) return -5;
        }
        else if (item->Kind == LinuxPseudoFileKind.Memfd ||
            item->Kind == LinuxPseudoFileKind.Ashmem)
        {
            if (item->Offset >= item->Length) return 0;
            ulong available = item->Length - item->Offset;
            if ((ulong)count > available) count = (int)available;
            byte* source = (byte*)(item->PhysicalAddress + item->Offset);
            for (int index = 0; index < count; index++) temporary[index] = source[index];
        }
        else
        {
            int produced = BuildProcContent(process, item->Kind, temporary, 4096);
            if (produced < 0) return produced;
            if (item->Offset >= (ulong)produced) return 0;
            int available = produced - (int)item->Offset;
            if (count > available) count = available;
            for (int index = 0; index < count; index++) temporary[index] = temporary[(int)item->Offset + index];
        }
        if (!UserMemoryAccess.CopyToUser(process, destination, temporary, (nuint)count)) return -14;
        item->Offset += (ulong)count;
        return count;
    }

    internal static long Write(UserProcess* process, int descriptor, ulong source, ulong length)
    {
        if (!TryResolve(process, descriptor, out LinuxPseudoFileObject* item)) return -9;
        if (length == 0) return 0;
        uint maximum = process->IoMaximumTransfer == 0 ? 4096U : process->IoMaximumTransfer;
        if (length > maximum) length = maximum;
        if (!UserAddressSpaceManager.IsMapped(process, source, (nuint)length, false)) return -14;
        if (item->Kind == LinuxPseudoFileKind.Null) return (long)length;
        if (item->Kind == LinuxPseudoFileKind.ConsoleOutput)
        {
            if (length > 4096) length = 4096;
            byte* temporary = stackalloc byte[4096];
            if (!UserMemoryAccess.CopyFromUser(process, temporary, source, (nuint)length)) return -14;
            for (ulong index = 0; index < length; index++) Kernel.ConsoleWriteByte(temporary[index]);
            return (long)length;
        }
        if (item->Kind != LinuxPseudoFileKind.Memfd &&
            item->Kind != LinuxPseudoFileKind.Ashmem) return -9;
        if (item->Offset > item->Length || length > item->Length - item->Offset) return -28;
        byte* destination = (byte*)(item->PhysicalAddress + item->Offset);
        if (!UserMemoryAccess.CopyFromUser(process, destination, source, (nuint)length)) return -14;
        item->Offset += length;
        return (long)length;
    }

    internal static long Pread(UserProcess* process, int descriptor, ulong destination,
        ulong length, ulong offset)
    {
        if (!TryResolve(process, descriptor, out LinuxPseudoFileObject* item)) return -9;
        ulong saved = item->Offset;
        item->Offset = offset;
        long result = Read(process, descriptor, destination, length);
        item->Offset = saved;
        return result;
    }

    internal static long Pwrite(UserProcess* process, int descriptor, ulong source,
        ulong length, ulong offset)
    {
        if (!TryResolve(process, descriptor, out LinuxPseudoFileObject* item)) return -9;
        ulong saved = item->Offset;
        item->Offset = offset;
        long result = Write(process, descriptor, source, length);
        item->Offset = saved;
        return result;
    }

    internal static long GetDirectoryEntries(UserProcess* process, int descriptor,
        ulong destination, ulong capacity)
    {
        if (!TryResolve(process, descriptor, out LinuxPseudoFileObject* item)) return -9;
        if (item->Kind != LinuxPseudoFileKind.ProcFdDirectory) return -20;
        if (capacity < 24) return -22;
        if (capacity > 4096) capacity = 4096;
        if (!UserAddressSpaceManager.IsMapped(process, destination, (nuint)capacity, true)) return -14;
        byte* output = stackalloc byte[4096];
        byte* digits = stackalloc byte[12];
        int written = 0;
        int current = item->Offset > (ulong)UserDescriptorTable.DescriptorCount
            ? UserDescriptorTable.DescriptorCount : (int)item->Offset;
        while (current < UserDescriptorTable.DescriptorCount)
        {
            int candidate = current++;
            if (candidate > 2 && !UserDescriptorTable.IsOpen(process, candidate)) continue;
            int digitCount = 0;
            int number = candidate;
            do { digits[digitCount++] = (byte)('0' + number % 10); number /= 10; }
            while (number != 0 && digitCount < 12);
            int recordLength = Align8(20 + digitCount);
            if (written + recordLength > (int)capacity) { current = candidate; break; }
            byte* record = output + written;
            for (int clear = 0; clear < recordLength; clear++) record[clear] = 0;
            Write64(record + 0, (ulong)(candidate + 1));
            Write64(record + 8, (ulong)current);
            Write16(record + 16, (ushort)recordLength);
            record[18] = 10;
            for (int index = 0; index < digitCount; index++) record[19 + index] = digits[digitCount - 1 - index];
            written += recordLength;
        }
        item->Offset = (ulong)current;
        return written == 0 || UserMemoryAccess.CopyToUser(process, destination, output, (nuint)written)
            ? written : -14;
    }

    private static int Align8(int value) => (value + 7) & ~7;

    private static void Write16(byte* target, ushort value)
    {
        target[0] = (byte)value;
        target[1] = (byte)(value >> 8);
    }

    private static void Write32(byte* target, uint value)
    {
        for (int index = 0; index < 4; index++) target[index] = (byte)(value >> (index * 8));
    }

    private static void Write64(byte* target, ulong value)
    {
        for (int index = 0; index < 8; index++) target[index] = (byte)(value >> (index * 8));
    }

    internal static long Seek(UserProcess* process, int descriptor, long offset, int origin)
    {
        if (!TryResolve(process, descriptor, out LinuxPseudoFileObject* item)) return -9;
        if (item->Kind == LinuxPseudoFileKind.ConsoleInput ||
            item->Kind == LinuxPseudoFileKind.ConsoleOutput ||
            IsBinder(item->Kind)) return -29;
        ulong size = item->Kind == LinuxPseudoFileKind.Memfd || item->Kind == LinuxPseudoFileKind.Ashmem
            ? item->Length :
            item->Kind == LinuxPseudoFileKind.ProcFdDirectory ? (ulong)UserDescriptorTable.DescriptorCount : 0;
        long baseline = origin == 0 ? 0 : origin == 1 ? (long)item->Offset : origin == 2 ? (long)size : long.MinValue;
        if (baseline == long.MinValue || offset < -baseline) return -22;
        ulong next = (ulong)(baseline + offset);
        if (item->Kind != LinuxPseudoFileKind.Memfd && item->Kind != LinuxPseudoFileKind.Ashmem &&
            item->Kind != LinuxPseudoFileKind.ProcFdDirectory && next != 0) return -22;
        item->Offset = next;
        return (long)next;
    }

    internal static long Truncate(UserProcess* process, int descriptor, ulong length)
    {
        if (!TryResolveHandle(process, descriptor, out int handle, out LinuxPseudoFileObject* item) ||
            item->Kind != LinuxPseudoFileKind.Memfd && item->Kind != LinuxPseudoFileKind.Ashmem) return -22;
        if (length > MaximumMemfdBytes) return -27;
        if (HasActiveMappings(handle) && length != item->Length) return -16;
        ulong rounded = AlignUp(length, PageSize);
        ulong oldRounded = AlignUp(item->Length, PageSize);
        if (rounded == oldRounded)
        {
            item->Length = length;
            if (item->Offset > length) item->Offset = length;
            return 0;
        }
        ulong physical = 0;
        if (rounded != 0)
        {
            physical = Kernel.AllocateContiguousPhysicalPagesForDma((nuint)(rounded / PageSize));
            if (physical == 0) return -12;
            byte* target = (byte*)physical;
            for (ulong index = 0; index < rounded; index++) target[index] = 0;
            ulong preserve = item->Length < rounded ? item->Length : rounded;
            if (item->PhysicalAddress != 0)
                for (ulong index = 0; index < preserve; index++)
                    target[index] = *((byte*)item->PhysicalAddress + index);
        }
        if (item->PhysicalAddress != 0 && item->Length != 0)
            Kernel.FreeContiguousPhysicalPages(item->PhysicalAddress,
                (nuint)(AlignUp(item->Length, PageSize) / PageSize));
        item->PhysicalAddress = physical;
        item->Length = length;
        if (item->Offset > length) item->Offset = length;
        return 0;
    }

    internal static bool TryMap(UserProcess* process, int descriptor, ulong requestedAddress,
        ulong length, ulong protection, ulong flags, ulong offset, out long result)
    {
        result = -9;
        if (!TryResolveHandle(process, descriptor, out int handle, out LinuxPseudoFileObject* item) ||
            (item->Kind != LinuxPseudoFileKind.Memfd && item->Kind != LinuxPseudoFileKind.Ashmem &&
             !IsBinder(item->Kind))) return false;
        if (IsBinder(item->Kind) && item->Length == 0 &&
            !EnsureBacking(item, AndroidDeviceRuntime.BinderMappingBytes))
        {
            result = -12;
            return true;
        }
        if (length == 0 || offset % PageSize != 0 || length > item->Length ||
            offset > item->Length - length || item->PhysicalAddress == 0)
        {
            result = -22;
            return true;
        }
        if ((flags & (MapShared | MapPrivate)) == 0 ||
            (flags & (MapShared | MapPrivate)) == (MapShared | MapPrivate))
        {
            result = -22;
            return true;
        }
        ulong address = requestedAddress;
        if (address == 0)
        {
            address = AlignUp(process->PosixMapCursor, PageSize);
            for (int attempt = 0; attempt < 256; attempt++)
            {
                if (UserAddressSpaceManager.IsRangeFree(process, address, length)) break;
                address += AlignUp(length, PageSize) + PageSize;
            }
        }
        else if ((flags & MapFixedNoReplace) != 0 &&
            !UserAddressSpaceManager.IsRangeFree(process, address, length))
        {
            result = -17;
            return true;
        }
        else if ((flags & MapFixed) == 0 && !UserAddressSpaceManager.IsRangeFree(process, address, length))
        {
            result = -12;
            return true;
        }
        bool writable = (protection & ProtWrite) != 0;
        ulong mappedLength = AlignUp(length, PageSize);
        if (!UserAddressSpaceManager.MapPhysicalRange(process, address,
            item->PhysicalAddress + offset, mappedLength, writable))
        {
            result = -12;
            return true;
        }
        if (!RegisterMapping(process->ProcessId, handle, address, mappedLength))
        {
            UserAddressSpaceManager.RevokeRange(process, address, mappedLength, true);
            result = -12;
            return true;
        }
        ulong end = address + mappedLength + PageSize;
        if (end > process->PosixMapCursor) process->PosixMapCursor = end;
        if (IsBinder(item->Kind))
            AndroidDeviceRuntime.Mapped(handle, process, address, item->PhysicalAddress, mappedLength);
        result = (long)address;
        return true;
    }

    internal static long Fstat(UserProcess* process, int descriptor, ulong destination)
    {
        if (!TryResolve(process, descriptor, out LinuxPseudoFileObject* item)) return -9;
        byte* value = stackalloc byte[144];
        for (int index = 0; index < 144; index++) value[index] = 0;
        ulong size = item->Kind == LinuxPseudoFileKind.Memfd || item->Kind == LinuxPseudoFileKind.Ashmem
            ? item->Length : 0;
        Write64(value + 0, 1);
        Write64(value + 8, (ulong)(descriptor + 1));
        Write64(value + 16, 1);
        bool character = item->Kind == LinuxPseudoFileKind.Null ||
            item->Kind == LinuxPseudoFileKind.Zero || item->Kind == LinuxPseudoFileKind.Random ||
            item->Kind == LinuxPseudoFileKind.ConsoleInput ||
            item->Kind == LinuxPseudoFileKind.ConsoleOutput || IsBinder(item->Kind) ||
            item->Kind == LinuxPseudoFileKind.Ashmem;
        uint fileType = item->Kind == LinuxPseudoFileKind.ProcFdDirectory ? 0x4000U :
            character ? 0x2000U : 0x8000U;
        uint permissions = item->Kind == LinuxPseudoFileKind.Memfd || item->Kind == LinuxPseudoFileKind.Ashmem
            ? 0x1B6U : 0x1A4U;
        Write32(value + 24, fileType | permissions);
        Write32(value + 28, 1000);
        Write32(value + 32, 1000);
        Write64(value + 48, size);
        Write64(value + 56, 4096);
        Write64(value + 64, (size + 511UL) / 512UL);
        return UserMemoryAccess.CopyToUser(process, destination, value, 144) ? 0 : -14;
    }

    internal static bool TryGetMetadata(UserProcess* process, int descriptor,
        out LinuxPseudoFileKind kind, out ulong size)
    {
        kind = LinuxPseudoFileKind.None; size = 0;
        if (!TryResolve(process, descriptor, out LinuxPseudoFileObject* item)) return false;
        kind = item->Kind;
        size = item->Kind == LinuxPseudoFileKind.Memfd || item->Kind == LinuxPseudoFileKind.Ashmem
            ? item->Length : 0;
        return true;
    }

    internal static long CopyDescriptorLink(UserProcess* process, int descriptor,
        ulong destination, ulong capacity)
    {
        if (capacity == 0 || !TryResolve(process, descriptor, out LinuxPseudoFileObject* item)) return -9;
        byte* value = stackalloc byte[96];
        int count = 0;
        if (item->Kind == LinuxPseudoFileKind.Memfd || item->Kind == LinuxPseudoFileKind.Ashmem)
        {
            count = Append(value, 96, count, item->Kind == LinuxPseudoFileKind.Ashmem ? "/dev/ashmem:" : "/memfd:");
            for (int index = 0; index < 47 && item->Name[index] != 0 && count < 96; index++)
                value[count++] = item->Name[index];
            count = Append(value, 96, count, " (deleted)");
        }
        else if (item->Kind == LinuxPseudoFileKind.ConsoleInput ||
            item->Kind == LinuxPseudoFileKind.ConsoleOutput)
            count = Append(value, 96, count, "/dev/console");
        else if (item->Kind == LinuxPseudoFileKind.Binder) count = Append(value, 96, count, "/dev/binder");
        else if (item->Kind == LinuxPseudoFileKind.HwBinder) count = Append(value, 96, count, "/dev/hwbinder");
        else if (item->Kind == LinuxPseudoFileKind.VndBinder) count = Append(value, 96, count, "/dev/vndbinder");
        else if (item->Kind == LinuxPseudoFileKind.Null) count = Append(value, 96, count, "/dev/null");
        else if (item->Kind == LinuxPseudoFileKind.Zero) count = Append(value, 96, count, "/dev/zero");
        else if (item->Kind == LinuxPseudoFileKind.Random) count = Append(value, 96, count, "/dev/urandom");
        else count = Append(value, 96, count, "/proc/self/status");
        if ((ulong)count > capacity) count = (int)capacity;
        return UserMemoryAccess.CopyToUser(process, destination, value, (nuint)count) ? count : -14;
    }

    internal static long PrepareUnmap(UserProcess* process, ulong address, ulong length)
    {
        if (process == null || length == 0) return -22;
        EnsureStorage();
        if (s_mappings == null) return 0;
        ulong end = address + length;
        if (end < address) return -22;
        for (int index = 0; index < MaximumMappings; index++)
        {
            LinuxPseudoMappingRecord* mapping = &s_mappings[index];
            if (mapping->Used == 0 || mapping->ProcessId != process->ProcessId) continue;
            ulong mappingEnd = mapping->Address + mapping->Length;
            bool overlaps = address < mappingEnd && mapping->Address < end;
            if (!overlaps) continue;
            if (address > mapping->Address || end < mappingEnd) return -22;
        }
        for (int index = 0; index < MaximumMappings; index++)
        {
            LinuxPseudoMappingRecord* mapping = &s_mappings[index];
            if (mapping->Used == 0 || mapping->ProcessId != process->ProcessId) continue;
            ulong mappingEnd = mapping->Address + mapping->Length;
            if (address <= mapping->Address && end >= mappingEnd)
            {
                int handle = mapping->Handle;
                *mapping = default;
                Close(handle);
            }
        }
        return 0;
    }

    internal static bool CloneMappingsForFork(int sourceProcessId, int destinationProcessId)
    {
        EnsureStorage();
        if (sourceProcessId <= 0 || destinationProcessId <= 0 || s_mappings == null) return false;
        for (int index = 0; index < MaximumMappings; index++)
        {
            LinuxPseudoMappingRecord* source = &s_mappings[index];
            if (source->Used == 0 || source->ProcessId != sourceProcessId) continue;
            if (!RegisterMapping(destinationProcessId, source->Handle, source->Address, source->Length))
            {
                ReleaseProcessMappings(destinationProcessId);
                return false;
            }
        }
        return true;
    }

    internal static void ReleaseProcessMappings(int processId)
    {
        EnsureStorage();
        if (processId <= 0 || s_mappings == null) return;
        for (int index = 0; index < MaximumMappings; index++)
        {
            LinuxPseudoMappingRecord* mapping = &s_mappings[index];
            if (mapping->Used == 0 || mapping->ProcessId != processId) continue;
            int handle = mapping->Handle;
            *mapping = default;
            Close(handle);
        }
    }

    internal static bool AddReference(int handle)
    {
        LinuxPseudoFileObject* item = Get(handle);
        if (item == null) return false;
        s_guard.Enter();
        if (item->Used == 0 || item->References == ushort.MaxValue)
        {
            s_guard.Exit();
            return false;
        }
        item->References++;
        s_guard.Exit();
        return true;
    }

    internal static bool CanInstall(UserProcess* process, int handle)
    {
        LinuxPseudoFileObject* item = Get(handle);
        if (process == null || item == null) return false;
        if (IsBinder(item->Kind))
            return process->ProcessId == item->OwnerProcessId &&
                process->SandboxRole == ChromiumProcessRole.AndroidRuntimeService &&
                ChromiumSandboxManager.HasCapability(process, ProcessCapability.SharedMemory) &&
                ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc);
        return (item->Kind != LinuxPseudoFileKind.Memfd && item->Kind != LinuxPseudoFileKind.Ashmem) ||
            ChromiumSandboxManager.HasCapability(process, ProcessCapability.SharedMemory);
    }

    internal static bool Close(int handle)
    {
        LinuxPseudoFileObject* item = Get(handle);
        if (item == null) return false;
        ulong physical = 0;
        ulong length = 0;
        s_guard.Enter();
        if (item->Used == 0 || item->References == 0)
        {
            s_guard.Exit();
            return false;
        }
        item->References--;
        if (item->References == 0)
        {
            AndroidDeviceRuntime.Close(handle, item->Kind);
            physical = item->PhysicalAddress;
            length = item->Length;
            *item = default;
        }
        s_guard.Exit();
        if (physical != 0 && length != 0)
            Kernel.FreeContiguousPhysicalPages(physical,
                (nuint)(AlignUp(length, PageSize) / PageSize));
        return true;
    }

    internal static bool IsReadable(int handle)
    {
        LinuxPseudoFileObject* item = Get(handle);
        return item != null && item->Kind != LinuxPseudoFileKind.ConsoleOutput;
    }
    internal static bool IsWritable(int handle)
    {
        LinuxPseudoFileObject* item = Get(handle);
        return item != null && (item->Kind == LinuxPseudoFileKind.Null ||
            item->Kind == LinuxPseudoFileKind.Memfd || item->Kind == LinuxPseudoFileKind.Ashmem ||
            IsBinder(item->Kind) || item->Kind == LinuxPseudoFileKind.ConsoleOutput);
    }

    internal static bool TryGetDevice(UserProcess* process, int descriptor, out int handle,
        out LinuxPseudoFileKind kind)
    {
        kind = LinuxPseudoFileKind.None;
        if (!TryResolveHandle(process, descriptor, out handle, out LinuxPseudoFileObject* item)) return false;
        kind = item->Kind;
        return IsBinder(kind) || kind == LinuxPseudoFileKind.Ashmem;
    }

    internal static bool SetDeviceLength(UserProcess* process, int descriptor, ulong length)
    {
        return Truncate(process, descriptor, length) == 0;
    }

    internal static bool IsBinder(LinuxPseudoFileKind kind)
    {
        return kind == LinuxPseudoFileKind.Binder || kind == LinuxPseudoFileKind.HwBinder ||
            kind == LinuxPseudoFileKind.VndBinder;
    }

    private static bool EnsureBacking(LinuxPseudoFileObject* item, ulong length)
    {
        if (item == null || length == 0 || length > MaximumMemfdBytes) return false;
        if (item->PhysicalAddress != 0 && item->Length >= length) return true;
        if (item->PhysicalAddress != 0 || item->Length != 0) return false;
        ulong rounded = AlignUp(length, PageSize);
        ulong physical = Kernel.AllocateContiguousPhysicalPagesForDma((nuint)(rounded / PageSize));
        if (physical == 0) return false;
        byte* bytes = (byte*)physical;
        for (ulong index = 0; index < rounded; index++) bytes[index] = 0;
        item->PhysicalAddress = physical;
        item->Length = length;
        return true;
    }

    private static long Allocate(UserProcess* process, LinuxPseudoFileKind kind,
        ulong flags, byte* name, int nameLength)
    {
        int slot = AllocateObject(process, kind, flags, name, nameLength);
        if (slot < 0) return slot;
        int descriptor = UserDescriptorTable.AllocateSpecial(process,
            UserDescriptorTable.PseudoFileFlag, (uint)slot);
        if (descriptor < 0)
        {
            Close(slot);
            return descriptor;
        }
        UserDescriptorTable.ApplyLinuxFlags(process, descriptor, flags);
        return descriptor;
    }

    private static int AllocateObject(UserProcess* process, LinuxPseudoFileKind kind,
        ulong flags, byte* name, int nameLength)
    {
        EnsureStorage();
        if (process == null || s_objects == null) return -12;
        s_guard.Enter();
        int slot = -1;
        for (int index = 0; index < MaximumObjects; index++)
            if (s_objects[index].Used == 0) { slot = index; break; }
        if (slot < 0) { s_guard.Exit(); return -24; }
        LinuxPseudoFileObject* item = &s_objects[slot];
        *item = default;
        item->Used = 1;
        item->Kind = kind;
        item->References = 1;
        item->OwnerProcessId = process->ProcessId;
        item->OpenFlags = (uint)flags;
        for (int index = 0; index < nameLength && index < 47; index++) item->Name[index] = name[index];
        s_guard.Exit();
        return slot;
    }

    private static bool RegisterMapping(int processId, int handle, ulong address, ulong length)
    {
        EnsureStorage();
        if (processId <= 0 || handle < 0 || length == 0 || s_mappings == null || !AddReference(handle))
            return false;
        s_guard.Enter();
        int slot = -1;
        for (int index = 0; index < MaximumMappings; index++)
            if (s_mappings[index].Used == 0) { slot = index; break; }
        if (slot < 0)
        {
            s_guard.Exit();
            Close(handle);
            return false;
        }
        LinuxPseudoMappingRecord* mapping = &s_mappings[slot];
        *mapping = default;
        mapping->Used = 1;
        mapping->ProcessId = processId;
        mapping->Handle = handle;
        mapping->Address = address;
        mapping->Length = length;
        s_guard.Exit();
        return true;
    }

    private static bool HasActiveMappings(int handle)
    {
        EnsureStorage();
        if (handle < 0 || s_mappings == null) return false;
        for (int index = 0; index < MaximumMappings; index++)
            if (s_mappings[index].Used != 0 && s_mappings[index].Handle == handle) return true;
        return false;
    }

    private static bool TryResolveHandle(UserProcess* process, int descriptor, out int handle,
        out LinuxPseudoFileObject* item)
    {
        handle = -1;
        item = null;
        if (!UserDescriptorTable.TryGetSpecial(process, descriptor,
            UserDescriptorTable.PseudoFileFlag, out uint rawHandle)) return false;
        handle = (int)rawHandle;
        item = Get(handle);
        return item != null;
    }

    private static bool TryResolve(UserProcess* process, int descriptor,
        out LinuxPseudoFileObject* item)
    {
        return TryResolveHandle(process, descriptor, out _, out item);
    }

    private static LinuxPseudoFileObject* Get(int handle)
    {
        EnsureStorage();
        if (s_objects == null || handle < 0 || handle >= MaximumObjects ||
            s_objects[handle].Used == 0) return null;
        return &s_objects[handle];
    }

    private static void EnsureStorage()
    {
        if (s_objects != null && s_mappings != null) return;
        s_guard.Enter();
        if (s_objects == null)
        {
            s_objects = (LinuxPseudoFileObject*)Kernel.AllocateKernelMemory(
                (nuint)(MaximumObjects * sizeof(LinuxPseudoFileObject)), 16);
            if (s_objects != null)
                for (int index = 0; index < MaximumObjects; index++) s_objects[index] = default;
        }
        if (s_mappings == null)
        {
            s_mappings = (LinuxPseudoMappingRecord*)Kernel.AllocateKernelMemory(
                (nuint)(MaximumMappings * sizeof(LinuxPseudoMappingRecord)), 16);
            if (s_mappings != null)
                for (int index = 0; index < MaximumMappings; index++) s_mappings[index] = default;
        }
        s_guard.Exit();
    }

    private static int BuildProcContent(UserProcess* process, LinuxPseudoFileKind kind,
        byte* destination, int capacity)
    {
        int position = 0;
        if (kind == LinuxPseudoFileKind.ProcStatus)
        {
            position = Append(destination, capacity, position, "Name:\tcontent_shell\nState:\tR (running)\nPid:\t");
            position = AppendNumber(destination, capacity, position, process->ProcessId);
            position = Append(destination, capacity, position, "\nPPid:\t");
            position = AppendNumber(destination, capacity, position, process->ParentProcessId);
            position = Append(destination, capacity, position,
                "\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nThreads:\t");
            position = AppendNumber(destination, capacity, position, (int)process->LiveThreadCount);
            uint seccompMode = LinuxProcessRuntime.GetSeccompMode(process->ProcessId);
            position = Append(destination, capacity, position, "\nNoNewPrivs:\t");
            position = AppendNumber(destination, capacity, position, process->NoNewPrivileges != 0 ? 1 : 0);
            position = Append(destination, capacity, position, "\nSeccomp:\t");
            position = AppendNumber(destination, capacity, position, (int)seccompMode);
            position = Append(destination, capacity, position, "\nCapEff:\t0000000000000000\n");
        }
        else if (kind == LinuxPseudoFileKind.ProcStat)
        {
            position = AppendNumber(destination, capacity, position, process->ProcessId);
            position = Append(destination, capacity, position, " (content_shell) R ");
            position = AppendNumber(destination, capacity, position, process->ParentProcessId);
            position = Append(destination, capacity, position, " 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 20 0 ");
            position = AppendNumber(destination, capacity, position, (int)process->LiveThreadCount);
            position = Append(destination, capacity, position, " 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n");
        }
        else if (kind == LinuxPseudoFileKind.ProcMaps)
        {
            position = Append(destination, capacity, position,
                "0000004000000000-0000005000000000 r-xp 00000000 00:00 0 /opt/defenderos/chromium/content_shell\n");
            position = Append(destination, capacity, position,
                "000000e000000000-000000e010000000 r-xp 00000000 00:00 0 /lib64/ld-linux-x86-64.so.2\n");
            position = Append(destination, capacity, position,
                "000000f000000000-000000f010000000 rw-p 00000000 00:00 0 [heap]\n");
            position = Append(destination, capacity, position,
                "000000ffff000000-000000ffff800000 rw-p 00000000 00:00 0 [stack]\n");
        }
        else if (kind == LinuxPseudoFileKind.ProcCpuInfo)
            position = Append(destination, capacity, position,
                "processor\t: 0\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel name\t: Fusion OS x86-64 virtual CPU\nflags\t\t: fpu sse sse2 ssse3 sse4_1 sse4_2 cx16 xsave avx\n");
        else if (kind == LinuxPseudoFileKind.ProcMemInfo)
            position = Append(destination, capacity, position,
                "MemTotal:        1048576 kB\nMemFree:          524288 kB\nMemAvailable:     524288 kB\nShmem:                 0 kB\n");
        else if (kind == LinuxPseudoFileKind.ProcUptime)
        {
            position = AppendNumber(destination, capacity, position, (int)(Kernel.ClockTicks / 100UL));
            position = Append(destination, capacity, position, ".00 0.00\n");
        }
        else if (kind == LinuxPseudoFileKind.ProcVersion)
            position = Append(destination, capacity, position,
                "Linux version 6.1.0-fusionos (Fusion OS Linux ABI) #1 SMP x86_64 GNU/Linux\n");
        return position;
    }

    private static bool Match(byte* source, int sourceLength, string expected)
    {
        if (sourceLength != expected.Length) return false;
        fixed (char* characters = expected)
            for (int index = 0; index < sourceLength; index++)
                if (source[index] != (byte)characters[index]) return false;
        return true;
    }

    private static int Append(byte* destination, int capacity, int position, string value)
    {
        fixed (char* characters = value)
            for (int index = 0; index < value.Length && position < capacity; index++)
                destination[position++] = (byte)characters[index];
        return position;
    }

    private static int AppendNumber(byte* destination, int capacity, int position, int value)
    {
        uint number = value < 0 ? (uint)(-value) : (uint)value;
        if (value < 0 && position < capacity) destination[position++] = (byte)'-';
        byte* digits = stackalloc byte[12];
        int count = 0;
        do { digits[count++] = (byte)('0' + number % 10); number /= 10; } while (number != 0 && count < 12);
        while (count > 0 && position < capacity) destination[position++] = digits[--count];
        return position;
    }

    private static ulong AlignUp(ulong value, ulong alignment)
    {
        ulong mask = alignment - 1;
        return value > ulong.MaxValue - mask ? 0 : (value + mask) & ~mask;
    }

}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct LinuxTimerFileObject
{
    internal byte Used;
    internal byte ClockId;
    internal ushort References;
    internal int OwnerProcessId;
    internal uint Flags;
    internal ulong ExpirationTick;
    internal ulong IntervalTicks;
}

internal static unsafe class LinuxTimerFileRuntime
{
    private const int MaximumTimers = 64;
    private const ulong TicksPerSecond = 100;
    private static LinuxTimerFileObject* s_timers;
    private static SpinLock s_guard;

    internal static long Create(UserProcess* process, ulong clockId, ulong flags)
    {
        const ulong NonBlocking = 0x800;
        const ulong CloseOnExec = 0x80000;
        if (process == null || (clockId != 0 && clockId != 1) ||
            (flags & ~(NonBlocking | CloseOnExec)) != 0 ||
            !ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc)) return -22;
        EnsureStorage();
        if (s_timers == null) return -12;
        s_guard.Enter();
        int slot = -1;
        for (int index = 0; index < MaximumTimers; index++)
            if (s_timers[index].Used == 0) { slot = index; break; }
        if (slot < 0) { s_guard.Exit(); return -24; }
        LinuxTimerFileObject* item = &s_timers[slot];
        *item = default;
        item->Used = 1;
        item->ClockId = (byte)clockId;
        item->References = 1;
        item->OwnerProcessId = process->ProcessId;
        item->Flags = (uint)flags;
        s_guard.Exit();
        int descriptor = UserDescriptorTable.AllocateSpecial(process,
            UserDescriptorTable.TimerFlag, (uint)slot);
        if (descriptor < 0)
        {
            s_guard.Enter(); *item = default; s_guard.Exit();
            return descriptor;
        }
        UserDescriptorTable.ApplyLinuxFlags(process, descriptor, flags);
        return descriptor;
    }

    internal static long SetTime(UserProcess* process, int descriptor, ulong flags,
        ulong newValuePointer, ulong oldValuePointer)
    {
        const ulong Absolute = 1;
        if ((flags & ~Absolute) != 0 || newValuePointer == 0 ||
            !TryResolve(process, descriptor, out LinuxTimerFileObject* item)) return -22;
        if (oldValuePointer != 0)
        {
            long oldResult = WriteCurrent(process, item, oldValuePointer);
            if (oldResult < 0) return oldResult;
        }
        PosixTimespec* values = stackalloc PosixTimespec[2];
        if (!UserMemoryAccess.CopyFromUser(process, values, newValuePointer,
            (nuint)(2 * sizeof(PosixTimespec)))) return -14;
        if (!Valid(values[0]) || !Valid(values[1])) return -22;
        ulong interval = ToTicks(values[0]);
        ulong first = ToTicks(values[1]);
        if (first == ulong.MaxValue || interval == ulong.MaxValue) return -75;
        if (first == 0)
        {
            item->ExpirationTick = 0;
            item->IntervalTicks = interval;
            return 0;
        }
        ulong now = Kernel.ClockTicks;
        if ((flags & Absolute) != 0)
        {
            if (item->ClockId != 1) return -95;
            item->ExpirationTick = first;
        }
        else
        {
            if (now > ulong.MaxValue - first) return -75;
            item->ExpirationTick = now + first;
        }
        item->IntervalTicks = interval;
        return 0;
    }

    internal static long GetTime(UserProcess* process, int descriptor, ulong destination)
    {
        return TryResolve(process, descriptor, out LinuxTimerFileObject* item)
            ? WriteCurrent(process, item, destination) : -9;
    }

    internal static long Read(UserProcess* process, int descriptor, ulong destination, ulong length)
    {
        if (length < 8 || !TryResolve(process, descriptor, out LinuxTimerFileObject* item)) return -22;
        while (!IsReady(item))
        {
            if ((item->Flags & 0x800U) != 0) return -11;
            Kernel.EnableInterrupts();
            Kernel.SleepKernelThread(1);
            Kernel.DisableInterrupts();
            if (process->State != UserProcessState.Running) return -4;
        }
        ulong now = Kernel.ClockTicks;
        ulong expirations = 1;
        if (item->IntervalTicks != 0 && now > item->ExpirationTick)
            expirations += (now - item->ExpirationTick) / item->IntervalTicks;
        if (item->IntervalTicks == 0) item->ExpirationTick = 0;
        else
        {
            ulong advance = expirations > ulong.MaxValue / item->IntervalTicks
                ? ulong.MaxValue : expirations * item->IntervalTicks;
            item->ExpirationTick = advance == ulong.MaxValue ||
                item->ExpirationTick > ulong.MaxValue - advance
                ? ulong.MaxValue : item->ExpirationTick + advance;
        }
        return UserMemoryAccess.CopyToUser(process, destination, &expirations, 8) ? 8 : -14;
    }

    internal static bool IsReadable(int handle)
    {
        LinuxTimerFileObject* item = Get(handle);
        return item != null && IsReady(item);
    }

    internal static bool AddReference(int handle)
    {
        LinuxTimerFileObject* item = Get(handle);
        if (item == null || item->References == ushort.MaxValue) return false;
        s_guard.Enter();
        bool valid = item->Used != 0 && item->References != ushort.MaxValue;
        if (valid) item->References++;
        s_guard.Exit();
        return valid;
    }

    internal static bool Close(int handle)
    {
        LinuxTimerFileObject* item = Get(handle);
        if (item == null) return false;
        s_guard.Enter();
        if (item->Used == 0 || item->References == 0) { s_guard.Exit(); return false; }
        item->References--;
        if (item->References == 0) *item = default;
        s_guard.Exit();
        return true;
    }

    internal static long Fstat(UserProcess* process, int descriptor, ulong destination)
    {
        if (!UserDescriptorTable.TryGetSpecial(process, descriptor,
            UserDescriptorTable.TimerFlag, out uint handle) || Get((int)handle) == null) return -9;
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

    private static long WriteCurrent(UserProcess* process, LinuxTimerFileObject* item, ulong destination)
    {
        if (destination == 0) return -22;
        PosixTimespec* values = stackalloc PosixTimespec[2];
        *values = FromTicks(item->IntervalTicks);
        ulong now = Kernel.ClockTicks;
        ulong remaining = item->ExpirationTick == 0 || item->ExpirationTick <= now
            ? 0 : item->ExpirationTick - now;
        values[1] = FromTicks(remaining);
        return UserMemoryAccess.CopyToUser(process, destination, values,
            (nuint)(2 * sizeof(PosixTimespec))) ? 0 : -14;
    }

    private static bool IsReady(LinuxTimerFileObject* item)
    {
        return item != null && item->ExpirationTick != 0 && Kernel.ClockTicks >= item->ExpirationTick;
    }

    private static bool Valid(PosixTimespec value)
    {
        return value.Seconds >= 0 && value.Nanoseconds >= 0 && value.Nanoseconds < 1000000000L;
    }

    private static ulong ToTicks(PosixTimespec value)
    {
        if ((ulong)value.Seconds > ulong.MaxValue / TicksPerSecond) return ulong.MaxValue;
        ulong ticks = (ulong)value.Seconds * TicksPerSecond;
        ulong fractional = (ulong)(value.Nanoseconds + 9999999L) / 10000000UL;
        return ticks > ulong.MaxValue - fractional ? ulong.MaxValue : ticks + fractional;
    }

    private static PosixTimespec FromTicks(ulong ticks)
    {
        PosixTimespec value = default;
        ulong seconds = ticks / TicksPerSecond;
        value.Seconds = seconds > (ulong)long.MaxValue ? long.MaxValue : (long)seconds;
        value.Nanoseconds = (long)(ticks % TicksPerSecond) * 10000000L;
        return value;
    }

    private static bool TryResolve(UserProcess* process, int descriptor, out LinuxTimerFileObject* item)
    {
        item = null;
        if (!UserDescriptorTable.TryGetSpecial(process, descriptor, UserDescriptorTable.TimerFlag,
            out uint handle)) return false;
        item = Get((int)handle);
        return item != null;
    }

    private static LinuxTimerFileObject* Get(int handle)
    {
        EnsureStorage();
        return s_timers == null || handle < 0 || handle >= MaximumTimers ||
            s_timers[handle].Used == 0 ? null : &s_timers[handle];
    }

    private static void EnsureStorage()
    {
        if (s_timers != null) return;
        s_guard.Enter();
        if (s_timers == null)
        {
            s_timers = (LinuxTimerFileObject*)Kernel.AllocateKernelMemory(
                (nuint)(MaximumTimers * sizeof(LinuxTimerFileObject)), 16);
            if (s_timers != null)
                for (int index = 0; index < MaximumTimers; index++) s_timers[index] = default;
        }
        s_guard.Exit();
    }
}

internal static unsafe class LinuxRuntimeFileSystem
{
    internal static long OpenAt(UserProcess* process, long directoryDescriptor,
        ulong pathPointer, ulong flags, ulong mode)
    {
        byte* raw = stackalloc byte[LinuxRuntimePath.MaximumPath];
        int rawLength = LinuxRuntimePath.CopyUserPath(process, pathPointer, raw,
            LinuxRuntimePath.MaximumPath);
        if (rawLength < 0) return rawLength;
        if (LinuxPseudoFileRuntime.TryOpen(process, raw, rawLength, flags, out long pseudo))
            return pseudo;
        if (raw[0] == (byte)'/')
        {
            byte* translated = stackalloc byte[LinuxRuntimePath.MaximumPath];
            int translatedLength = LinuxRuntimePath.TranslateAbsolute(raw, rawLength,
                translated, LinuxRuntimePath.MaximumPath);
            if (translatedLength <= 0) return translatedLength;
            return PosixRegularFileManager.OpenKernelPath(process, translated,
                translatedLength, flags, mode);
        }
        return PosixRegularFileManager.OpenAt(process, directoryDescriptor,
            pathPointer, flags, mode);
    }

    internal static long GetDirectoryEntries(UserProcess* process, int descriptor,
        ulong destination, ulong capacity)
    {
        return UserDescriptorTable.GetType(process, descriptor) == UserDescriptorTable.PseudoFileFlag
            ? LinuxPseudoFileRuntime.GetDirectoryEntries(process, descriptor, destination, capacity)
            : PosixRegularFileManager.GetDirectoryEntries(process, descriptor, destination, capacity);
    }

    internal static long Fstat(UserProcess* process, int descriptor, ulong destination)
    {
        byte type = UserDescriptorTable.GetType(process, descriptor);
        if (type == UserDescriptorTable.PseudoFileFlag)
            return LinuxPseudoFileRuntime.Fstat(process, descriptor, destination);
        if (type == UserDescriptorTable.SignalFlag)
            return LinuxSignalFileRuntime.Fstat(process, descriptor, destination);
        if (type == UserDescriptorTable.TimerFlag)
            return LinuxTimerFileRuntime.Fstat(process, descriptor, destination);
        return PosixRegularFileManager.Fstat(process, descriptor, destination);
    }

    internal static long FstatAt(UserProcess* process, long directoryDescriptor,
        ulong pathPointer, ulong destination, ulong flags)
    {
        byte* raw = stackalloc byte[LinuxRuntimePath.MaximumPath];
        int rawLength = LinuxRuntimePath.CopyUserPath(process, pathPointer, raw,
            LinuxRuntimePath.MaximumPath);
        if (rawLength < 0) return rawLength;
        if (LinuxPseudoFileRuntime.TryOpen(process, raw, rawLength, 0, out long pseudo))
        {
            if (pseudo < 0) return pseudo;
            long result = LinuxPseudoFileRuntime.Fstat(process, (int)pseudo, destination);
            UserDescriptorTable.Close(process, (int)pseudo);
            return result;
        }
        if (raw[0] == (byte)'/')
        {
            byte* translated = stackalloc byte[LinuxRuntimePath.MaximumPath];
            int translatedLength = LinuxRuntimePath.TranslateAbsolute(raw, rawLength,
                translated, LinuxRuntimePath.MaximumPath);
            if (translatedLength <= 0) return translatedLength;
            long descriptor = PosixRegularFileManager.OpenKernelPath(process, translated,
                translatedLength, 0, 0);
            if (descriptor < 0) return descriptor;
            long result = PosixRegularFileManager.Fstat(process, (int)descriptor, destination);
            UserDescriptorTable.Close(process, (int)descriptor);
            return result;
        }
        return PosixRegularFileManager.FstatAt(process, directoryDescriptor,
            pathPointer, destination, flags);
    }

    internal static long Statx(UserProcess* process, long directoryDescriptor, ulong pathPointer,
        ulong flags, ulong mask, ulong destination)
    {
        const ulong AtSymlinkNoFollow = 0x100;
        const ulong AtEmptyPath = 0x1000;
        const ulong AtStatxForceSync = 0x2000;
        const ulong AtStatxDontSync = 0x4000;
        const ulong Supported = AtSymlinkNoFollow | AtEmptyPath | AtStatxForceSync | AtStatxDontSync;
        _ = mask;
        if (process == null || destination == 0 || (flags & ~Supported) != 0 ||
            (flags & AtStatxForceSync) != 0 && (flags & AtStatxDontSync) != 0) return -22;
        long descriptor;
        if ((flags & AtEmptyPath) != 0 && pathPointer != 0)
        {
            byte firstByte;
            if (!UserMemoryAccess.CopyFromUser(process, &firstByte, pathPointer, 1)) return -14;
            if (firstByte == 0) descriptor = directoryDescriptor;
            else descriptor = OpenAt(process, directoryDescriptor, pathPointer, 0, 0);
        }
        else descriptor = OpenAt(process, directoryDescriptor, pathPointer, 0, 0);
        if (descriptor < 0) return descriptor;
        bool temporary = descriptor != directoryDescriptor || (flags & AtEmptyPath) == 0;
        bool directory = false;
        bool writable = false;
        ulong size = 0;
        byte type = UserDescriptorTable.GetType(process, (int)descriptor);
        bool valid = false;
        if (type == UserDescriptorTable.RegularFileFlag)
            valid = PosixRegularFileManager.TryGetMetadata(process, (int)descriptor,
                out directory, out size, out writable);
        else if (type == UserDescriptorTable.PseudoFileFlag &&
            LinuxPseudoFileRuntime.TryGetMetadata(process, (int)descriptor,
                out LinuxPseudoFileKind kind, out size))
        {
            directory = kind == LinuxPseudoFileKind.ProcFdDirectory;
            writable = kind == LinuxPseudoFileKind.Memfd || kind == LinuxPseudoFileKind.Null ||
                kind == LinuxPseudoFileKind.ConsoleOutput;
            valid = true;
        }
        if (temporary && descriptor >= 3) UserDescriptorTable.Close(process, (int)descriptor);
        if (!valid) return -9;
        byte* statBuffer = stackalloc byte[256];
        for (int index = 0; index < 256; index++) statBuffer[index] = 0;
        Write32(statBuffer + 0, 0x7FFU);
        Write32(statBuffer + 4, 4096);
        Write32(statBuffer + 16, 1);
        Write32(statBuffer + 20, process->EffectiveUserId);
        Write32(statBuffer + 24, process->EffectiveGroupId);
        *(ushort*)(statBuffer + 28) = (ushort)((directory ? 0x4000U : 0x8000U) |
            (writable ? 0x1B6U : 0x124U));
        Write64(statBuffer + 32, (ulong)(descriptor + 1));
        Write64(statBuffer + 40, size);
        Write64(statBuffer + 48, (size + 511UL) / 512UL);
        return UserMemoryAccess.CopyToUser(process, destination, statBuffer, 256) ? 0 : -14;
    }

    internal static long AccessAt(UserProcess* process, long directoryDescriptor,
        ulong pathPointer, ulong mode, ulong flags)
    {
        if ((mode & ~7UL) != 0 || flags != 0) return -22;
        byte* raw = stackalloc byte[LinuxRuntimePath.MaximumPath];
        int rawLength = LinuxRuntimePath.CopyUserPath(process, pathPointer, raw,
            LinuxRuntimePath.MaximumPath);
        if (rawLength < 0) return rawLength;
        if (LinuxPseudoFileRuntime.TryOpen(process, raw, rawLength,
            (mode & 2UL) != 0 ? 2UL : 0UL, out long pseudo))
        {
            if (pseudo >= 0) UserDescriptorTable.Close(process, (int)pseudo);
            return pseudo < 0 ? pseudo : 0;
        }
        if (raw[0] == (byte)'/')
        {
            byte* translated = stackalloc byte[LinuxRuntimePath.MaximumPath];
            int translatedLength = LinuxRuntimePath.TranslateAbsolute(raw, rawLength,
                translated, LinuxRuntimePath.MaximumPath);
            if (translatedLength <= 0) return translatedLength;
            ulong openFlags = (mode & 2UL) != 0 ? 2UL : 0UL;
            long descriptor = PosixRegularFileManager.OpenKernelPath(process, translated,
                translatedLength, openFlags, 0);
            if (descriptor >= 0) UserDescriptorTable.Close(process, (int)descriptor);
            return descriptor < 0 ? descriptor : 0;
        }
        return PosixRegularFileManager.AccessAt(process, directoryDescriptor,
            pathPointer, mode, flags);
    }

    internal static long MkdirAt(UserProcess* process, long directoryDescriptor,
        ulong pathPointer, ulong mode)
    {
        if ((mode & ~0xFFFUL) != 0 || !StorageStack.IsWritable) return -22;
        byte* path = stackalloc byte[LinuxRuntimePath.MaximumPath];
        int pathLength = ResolveKernelPath(process, directoryDescriptor, pathPointer, path);
        if (pathLength < 0) return pathLength;
        if (!PosixRegularFileManager.CanMutateKernelPath(process, path, pathLength, true)) return -13;
        return PosixRegularFileManager.MapStorageResult(
            StorageStack.CreateDirectory(path, pathLength));
    }

    internal static long UnlinkAt(UserProcess* process, long directoryDescriptor,
        ulong pathPointer, ulong flags)
    {
        const ulong AtRemoveDirectory = 0x200;
        if ((flags & ~AtRemoveDirectory) != 0 || !StorageStack.IsWritable) return -22;
        byte* path = stackalloc byte[LinuxRuntimePath.MaximumPath];
        int pathLength = ResolveKernelPath(process, directoryDescriptor, pathPointer, path);
        if (pathLength < 0) return pathLength;
        uint size; uint cluster; byte attributes;
        if (!StorageStack.GetFileInfo(path, pathLength, out size, out cluster, out attributes)) return -2;
        _ = size; _ = cluster;
        bool directory = (attributes & 0x10) != 0;
        if ((flags & AtRemoveDirectory) != 0 && !directory) return -20;
        if ((flags & AtRemoveDirectory) == 0 && directory) return -21;
        if (!PosixRegularFileManager.CanMutateKernelPath(process, path, pathLength, directory)) return -13;
        if (PosixRegularFileManager.IsPathOpen(path, pathLength)) return -16;
        return PosixRegularFileManager.MapStorageResult(
            StorageStack.DeletePath(path, pathLength, false));
    }

    internal static long RenameAt2(UserProcess* process, long oldDirectoryDescriptor,
        ulong oldPathPointer, long newDirectoryDescriptor, ulong newPathPointer, ulong flags)
    {
        const ulong RenameNoReplace = 1;
        if ((flags & ~RenameNoReplace) != 0 || !StorageStack.IsWritable) return -22;
        byte* oldPath = stackalloc byte[LinuxRuntimePath.MaximumPath];
        byte* newPath = stackalloc byte[LinuxRuntimePath.MaximumPath];
        int oldLength = ResolveKernelPath(process, oldDirectoryDescriptor, oldPathPointer, oldPath);
        int newLength = ResolveKernelPath(process, newDirectoryDescriptor, newPathPointer, newPath);
        if (oldLength < 0) return oldLength;
        if (newLength < 0) return newLength;
        uint size; uint cluster; byte attributes;
        if (!StorageStack.GetFileInfo(oldPath, oldLength, out size, out cluster, out attributes)) return -2;
        _ = size; _ = cluster;
        bool directory = (attributes & 0x10) != 0;
        if (!PosixRegularFileManager.CanMutateKernelPath(process, oldPath, oldLength, directory) ||
            !PosixRegularFileManager.CanMutateKernelPath(process, newPath, newLength, directory)) return -13;
        if (PosixRegularFileManager.IsPathOpen(oldPath, oldLength) ||
            PosixRegularFileManager.IsPathOpen(newPath, newLength)) return -16;
        int separator = LastSeparator(newPath, newLength);
        int nameStart = separator + 1;
        int nameLength = newLength - nameStart;
        if (nameLength <= 0) return -22;
        int parentLength = separator < 0 ? 0 : separator;
        byte* parent = stackalloc byte[LinuxRuntimePath.MaximumPath];
        for (int index = 0; index < parentLength; index++) parent[index] = newPath[index];
        bool replace = (flags & RenameNoReplace) == 0;
        StorageOperationResult result = StorageStack.MoveAndRenamePath(oldPath, oldLength,
            parent, parentLength, newPath + nameStart, nameLength, replace);
        return PosixRegularFileManager.MapStorageResult(result);
    }

    internal static long TruncatePath(UserProcess* process, ulong pathPointer, ulong length)
    {
        if (length > uint.MaxValue || !StorageStack.IsWritable) return -22;
        byte* path = stackalloc byte[LinuxRuntimePath.MaximumPath];
        int pathLength = ResolveKernelPath(process, -100, pathPointer, path);
        if (pathLength < 0) return pathLength;
        if (!PosixRegularFileManager.CanMutateKernelPath(process, path, pathLength, false)) return -13;
        if (PosixRegularFileManager.IsPathOpen(path, pathLength)) return -16;
        return PosixRegularFileManager.MapStorageResult(
            StorageStack.ResizeFile(path, pathLength, (uint)length));
    }

    internal static long Chdir(UserProcess* process, ulong pathPointer)
    {
        byte* path = stackalloc byte[LinuxRuntimePath.MaximumPath];
        int pathLength = ResolveKernelPath(process, -100, pathPointer, path);
        if (pathLength < 0) return pathLength;
        uint size; uint cluster; byte attributes;
        if (!StorageStack.GetFileInfo(path, pathLength, out size, out cluster, out attributes)) return -2;
        _ = size; _ = cluster;
        if ((attributes & 0x10) == 0) return -20;
        if (!PosixRegularFileManager.CanReadKernelPath(process, path, pathLength, true)) return -13;
        return LinuxProcessRuntime.SetWorkingDirectory(process, path, pathLength) ? 0 : -12;
    }

    private static int ResolveKernelPath(UserProcess* process, long directoryDescriptor,
        ulong pathPointer, byte* destination)
    {
        byte* raw = stackalloc byte[LinuxRuntimePath.MaximumPath];
        int rawLength = LinuxRuntimePath.CopyUserPath(process, pathPointer, raw,
            LinuxRuntimePath.MaximumPath);
        if (rawLength < 0) return rawLength;
        if (raw[0] == (byte)'/')
            return LinuxRuntimePath.TranslateAbsolute(raw, rawLength, destination,
                LinuxRuntimePath.MaximumPath);
        return PosixRegularFileManager.NormalizeAtPath(process, directoryDescriptor,
            raw, rawLength, destination);
    }

    private static int LastSeparator(byte* path, int length)
    {
        for (int index = length - 1; index >= 0; index--)
            if (path[index] == (byte)'/') return index;
        return -1;
    }

    internal static long Seek(UserProcess* process, int descriptor, long offset, int origin)
    {
        return UserDescriptorTable.GetType(process, descriptor) == UserDescriptorTable.PseudoFileFlag
            ? LinuxPseudoFileRuntime.Seek(process, descriptor, offset, origin)
            : PosixRegularFileManager.Seek(process, descriptor, offset, origin);
    }

    internal static long Pread(UserProcess* process, int descriptor, ulong destination,
        ulong length, ulong offset)
    {
        return UserDescriptorTable.GetType(process, descriptor) == UserDescriptorTable.PseudoFileFlag
            ? LinuxPseudoFileRuntime.Pread(process, descriptor, destination, length, offset)
            : PosixRegularFileManager.Pread(process, descriptor, destination, length, offset);
    }

    internal static long Pwrite(UserProcess* process, int descriptor, ulong source,
        ulong length, ulong offset)
    {
        return UserDescriptorTable.GetType(process, descriptor) == UserDescriptorTable.PseudoFileFlag
            ? LinuxPseudoFileRuntime.Pwrite(process, descriptor, source, length, offset)
            : PosixRegularFileManager.Pwrite(process, descriptor, source, length, offset);
    }

    private static void Write32(byte* target, uint value)
    {
        for (int index = 0; index < 4; index++) target[index] = (byte)(value >> (index * 8));
    }

    private static void Write64(byte* target, ulong value)
    {
        for (int index = 0; index < 8; index++) target[index] = (byte)(value >> (index * 8));
    }
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal unsafe struct LinuxProcessMetadata
{
    internal int ProcessId;
    internal int ParentProcessId;
    internal int ProcessGroupId;
    internal int SessionId;
    internal int ExitSignal;
    internal int ExitStatus;
    internal ulong ParentWaitObject;
    internal ulong AlternateSignalStack;
    internal ulong AlternateSignalStackSize;
    internal ulong PendingSignals;
    internal uint Reaped;
    internal uint Generation;
    internal uint SeccompMode;
    internal uint NamespaceFlags;
    internal uint SavedUserId;
    internal uint SavedGroupId;
    internal int NiceValue;
    internal ushort WorkingDirectoryLength;
    internal ushort Umask;
    internal fixed byte WorkingDirectory[LinuxRuntimePath.MaximumPath];
    internal fixed byte ExecutablePath[LinuxRuntimePath.MaximumPath];
}

internal static unsafe class LinuxProcessRuntime
{
    private const int MaximumProcesses = UserProcessTable.MaximumProcesses;
    private const ulong WaitObjectPrefix = 0x4C50524300000000UL;
    private const ulong CloneVm = 0x00000100UL;
    private const ulong CloneThread = 0x00010000UL;
    private const ulong WaitNoHang = 1UL;
    private const ulong PrSetPdeathsig = 1;
    private const ulong PrGetPdeathsig = 2;
    private const ulong PrSetName = 15;
    private const ulong PrGetName = 16;
    private const ulong PrGetSeccomp = 21;
    private const ulong PrSetSeccomp = 22;
    private const ulong PrSetNoNewPrivileges = 38;
    private const ulong PrGetNoNewPrivileges = 39;
    private const uint MaximumImageBytes = 512U * 1024U * 1024U;
    private static LinuxProcessMetadata* s_metadata;
    private static SpinLock s_guard;
    private static uint s_generation;

    internal static void InitializeProcess(UserProcess* process)
    {
        if (process == null || process->Personality != UserProcessPersonality.Linux) return;
        EnsureStorage();
        LinuxProcessMetadata* item = Find(process->ProcessId, true);
        if (item == null) return;
        bool existing = item->Generation != 0;
        int processGroupId = existing ? item->ProcessGroupId :
            (process->ParentProcessId > 0 ? process->ParentProcessId : process->ProcessId);
        int sessionId = existing ? item->SessionId : processGroupId;
        int exitSignal = existing ? item->ExitSignal : 17;
        ulong pendingSignals = existing ? item->PendingSignals : 0;
        uint seccompMode = existing ? item->SeccompMode : 0;
        uint namespaceFlags = existing ? item->NamespaceFlags : 0;
        uint savedUserId = existing ? item->SavedUserId : process->EffectiveUserId;
        uint savedGroupId = existing ? item->SavedGroupId : process->EffectiveGroupId;
        int niceValue = existing ? item->NiceValue : 0;
        ushort workingDirectoryLength = existing ? item->WorkingDirectoryLength : (ushort)0;
        ushort umask = existing ? item->Umask : (ushort)0x12; // Linux 0022.
        byte* savedWorkingDirectory = stackalloc byte[LinuxRuntimePath.MaximumPath];
        if (existing && workingDirectoryLength > 0 &&
            workingDirectoryLength < LinuxRuntimePath.MaximumPath)
        {
            for (int index = 0; index < workingDirectoryLength; index++)
                savedWorkingDirectory[index] = item->WorkingDirectory[index];
        }
        *item = default;
        item->ProcessId = process->ProcessId;
        item->ParentProcessId = process->ParentProcessId;
        item->ProcessGroupId = processGroupId;
        item->SessionId = sessionId;
        item->ExitSignal = exitSignal;
        item->ParentWaitObject = WaitObjectPrefix | (uint)process->ProcessId;
        item->PendingSignals = pendingSignals;
        item->SeccompMode = seccompMode;
        item->NamespaceFlags = namespaceFlags;
        item->SavedUserId = savedUserId;
        item->SavedGroupId = savedGroupId;
        item->NiceValue = niceValue;
        item->Umask = umask;
        if (workingDirectoryLength > 0)
        {
            item->WorkingDirectoryLength = workingDirectoryLength;
            for (int index = 0; index < workingDirectoryLength; index++)
                item->WorkingDirectory[index] = savedWorkingDirectory[index];
            item->WorkingDirectory[workingDirectoryLength] = 0;
        }
        else
            SetDefaultWorkingDirectory(process, item);
        item->Generation = ++s_generation;
    }

    private static void SetDefaultWorkingDirectory(UserProcess* process,
        LinuxProcessMetadata* item)
    {
        if (process == null || item == null) return;
        string value = process->SandboxRole == ChromiumProcessRole.LinuxApplication
            ? "USERS/ADMIN" : "SYSTEM/RUNTIME/LINUX";
        int count = value.Length;
        fixed (char* characters = value)
            for (int index = 0; index < count; index++)
                item->WorkingDirectory[index] = (byte)characters[index];
        item->WorkingDirectory[count] = 0;
        item->WorkingDirectoryLength = (ushort)count;
    }

    internal static bool SetWorkingDirectory(UserProcess* process, byte* path, int pathLength)
    {
        if (process == null || path == null || pathLength <= 0 ||
            pathLength >= LinuxRuntimePath.MaximumPath) return false;
        LinuxProcessMetadata* item = Find(process->ProcessId, false);
        if (item == null) return false;
        s_guard.Enter();
        for (int index = 0; index < pathLength; index++)
            item->WorkingDirectory[index] = path[index];
        item->WorkingDirectory[pathLength] = 0;
        item->WorkingDirectoryLength = (ushort)pathLength;
        s_guard.Exit();
        return true;
    }

    internal static int CopyWorkingDirectory(UserProcess* process, byte* destination,
        int capacity)
    {
        if (process == null || destination == null || capacity < 2) return -22;
        LinuxProcessMetadata* item = Find(process->ProcessId, false);
        if (item == null) return -2;
        s_guard.Enter();
        int length = item->WorkingDirectoryLength;
        if (length == 0)
        {
            s_guard.Exit();
            return -2;
        }
        if (length >= capacity)
        {
            s_guard.Exit();
            return -36;
        }
        for (int index = 0; index < length; index++)
            destination[index] = item->WorkingDirectory[index];
        destination[length] = 0;
        s_guard.Exit();
        return length;
    }

    internal static long GetWorkingDirectory(UserProcess* process, ulong destination,
        ulong capacity)
    {
        if (process == null || destination == 0 || capacity < 2) return -22;
        byte* kernelPath = stackalloc byte[LinuxRuntimePath.MaximumPath];
        int kernelLength = CopyWorkingDirectory(process, kernelPath,
            LinuxRuntimePath.MaximumPath);
        if (kernelLength < 0) return kernelLength;
        byte* linuxPath = stackalloc byte[LinuxRuntimePath.MaximumPath];
        int linuxLength = LinuxRuntimePath.TranslateKernelToLinux(kernelPath, kernelLength,
            linuxPath, LinuxRuntimePath.MaximumPath);
        if (linuxLength < 0) return linuxLength;
        if ((ulong)(linuxLength + 1) > capacity) return -34;
        linuxPath[linuxLength] = 0;
        return UserMemoryAccess.CopyToUser(process, destination, linuxPath,
            (nuint)(linuxLength + 1)) ? (long)destination : -14;
    }

    internal static long SetUmask(UserProcess* process, ulong value)
    {
        if (process == null) return -22;
        LinuxProcessMetadata* item = Find(process->ProcessId, false);
        if (item == null) return -22;
        s_guard.Enter();
        ushort previous = item->Umask;
        item->Umask = (ushort)(value & 0x1FFUL);
        s_guard.Exit();
        return previous;
    }

    internal static void RegisterExecutable(UserProcess* process, byte* path, int pathLength)
    {
        if (process == null || path == null || pathLength <= 0) return;
        EnsureStorage();
        LinuxProcessMetadata* item = Find(process->ProcessId, true);
        if (item == null) return;
        int count = pathLength > LinuxRuntimePath.MaximumPath - 1
            ? LinuxRuntimePath.MaximumPath - 1 : pathLength;
        for (int index = 0; index < count; index++) item->ExecutablePath[index] = path[index];
        item->ExecutablePath[count] = 0;
    }

    internal static long CloneOrFork(UserProcess* process, SystemCallFrame* frame)
    {
        if (process == null || frame == null) return -22;
        ulong flags = frame->Argument1;
        if ((flags & (CloneVm | CloneThread)) == (CloneVm | CloneThread))
            return UserThreadRuntime.Clone(process, frame);
        return Fork(process, frame, flags);
    }

    internal static long Clone3OrFork(UserProcess* process, SystemCallFrame* frame)
    {
        if (process == null || frame == null || frame->Argument2 < 64 ||
            frame->Argument2 > (ulong)sizeof(LinuxCloneArguments)) return -22;
        LinuxCloneArguments arguments = default;
        if (!UserMemoryAccess.CopyFromUser(process, &arguments, frame->Argument1,
            (nuint)frame->Argument2)) return -14;
        if ((arguments.Flags & (CloneVm | CloneThread)) == (CloneVm | CloneThread))
            return UserThreadRuntime.Clone3(process, frame);
        return Fork(process, frame, arguments.Flags);
    }

    private static long Fork(UserProcess* parent, SystemCallFrame* frame, ulong flags)
    {
        const ulong AllowedProcessFlags = 0x000000FFUL | 0x00000800UL | 0x00004000UL |
            0x00008000UL | 0x00100000UL | 0x00200000UL | 0x00400000UL |
            0x00800000UL | 0x01000000UL | 0x02000000UL;
        if (!UserThreadRuntime.NativeExecutionReady || parent->LiveThreadCount != 1) return -11;
        if ((flags & CloneVm) != 0 || (flags & CloneThread) != 0 ||
            (flags & ~AllowedProcessFlags) != 0) return -95;

        byte* name = stackalloc byte[32];
        int nameLength = 0;
        while (nameLength < 31 && parent->Name[nameLength] != 0)
        {
            name[nameLength] = parent->Name[nameLength];
            nameLength++;
        }
        name[nameLength] = 0;
        ChromiumProcessRole childRole = parent->SandboxRole;
        UserProcess* child = ProtectedExecution.CreateChromiumProcess(name, nameLength,
            parent->ProcessId, childRole);
        if (child == null) return -11;
        child->MemoryQuotaPages = parent->MemoryQuotaPages;
        child->RealUserId = parent->RealUserId;
        child->EffectiveUserId = parent->EffectiveUserId;
        child->RealGroupId = parent->RealGroupId;
        child->EffectiveGroupId = parent->EffectiveGroupId;
        child->SupplementaryGroups = parent->SupplementaryGroups;
        child->NoNewPrivileges = parent->NoNewPrivileges;
        child->SignalMask = parent->SignalMask;
        child->UserFsBase = parent->UserFsBase;

        if (!UserAddressSpaceManager.CloneProcessAddressSpace(parent, child) ||
            !UserDescriptorTable.CloneForFork(parent, child) ||
            !LinuxPseudoFileRuntime.CloneMappingsForFork(parent->ProcessId, child->ProcessId))
        {
            ProtectedExecution.TerminateProcess(child->ProcessId);
            return -12;
        }
        InitializeProcess(child);
        if (!CloneMetadataForFork(parent, child))
        {
            ProtectedExecution.TerminateProcess(child->ProcessId);
            return -12;
        }
        frame->Result = 0;
        if (!UserThreadRuntime.StartForkedProcess(child, frame))
        {
            ProtectedExecution.TerminateProcess(child->ProcessId);
            return -11;
        }
        return child->ProcessId;
    }

    private static bool CloneMetadataForFork(UserProcess* parent, UserProcess* child)
    {
        LinuxProcessMetadata* source = Find(parent->ProcessId, false);
        LinuxProcessMetadata* destination = Find(child->ProcessId, false);
        if (source == null || destination == null) return false;
        destination->ParentProcessId = parent->ProcessId;
        destination->ProcessGroupId = source->ProcessGroupId;
        destination->SessionId = source->SessionId;
        destination->ExitSignal = source->ExitSignal;
        destination->AlternateSignalStack = source->AlternateSignalStack;
        destination->AlternateSignalStackSize = source->AlternateSignalStackSize;
        destination->SeccompMode = source->SeccompMode;
        destination->NamespaceFlags = source->NamespaceFlags;
        destination->SavedUserId = source->SavedUserId;
        destination->SavedGroupId = source->SavedGroupId;
        destination->NiceValue = source->NiceValue;
        destination->WorkingDirectoryLength = source->WorkingDirectoryLength;
        destination->Umask = source->Umask;
        byte* sourceWorkingDirectory = source->WorkingDirectory;
        byte* destinationWorkingDirectory = destination->WorkingDirectory;
        for (int index = 0; index < LinuxRuntimePath.MaximumPath; index++)
            destinationWorkingDirectory[index] = sourceWorkingDirectory[index];
        byte* sourcePath = source->ExecutablePath;
        byte* destinationPath = destination->ExecutablePath;
        for (int index = 0; index < LinuxRuntimePath.MaximumPath; index++)
            destinationPath[index] = sourcePath[index];
        return true;
    }

    internal static long Execve(UserProcess* process, SystemCallFrame* frame)
    {
        if (process == null || frame == null) return -22;
        byte* rawPath = stackalloc byte[LinuxRuntimePath.MaximumPath];
        int rawLength = LinuxRuntimePath.CopyUserPath(process, frame->Argument1,
            rawPath, LinuxRuntimePath.MaximumPath);
        if (rawLength < 0) return rawLength;
        byte* normalized = stackalloc byte[LinuxRuntimePath.MaximumPath];
        int normalizedLength = LinuxRuntimePath.TranslateAbsolute(rawPath, rawLength,
            normalized, LinuxRuntimePath.MaximumPath);
        if (normalizedLength <= 0) return normalizedLength;

        byte* command = stackalloc byte[2048];
        int commandLength = BuildCommandLine(process, frame->Argument2, command, 2048);
        if (commandLength < 0) return commandLength;
        if (!TryLoad(normalized, normalizedLength, out byte* image, out uint imageBytes)) return -2;
        if (!DefenderLinuxExecutableRuntime.ValidateImage(image, imageBytes))
        {
            Kernel.FreeKernelMemory(image);
            return -8;
        }

        ulong pml4 = process->AddressSpace.PageTablePhysicalAddress;
        ulong kernelStack = process->KernelStackPointer;
        UserDescriptorTable.CloseOnExec(process);
        if (!UserAddressSpaceManager.Reset(process, pml4, kernelStack))
        {
            Kernel.FreeKernelMemory(image);
            return -12;
        }
        process->State = UserProcessState.Created;
        process->UserFsBase = 0;
        bool prepared = ProtectedExecution.PrepareElfProcess(process, image, imageBytes,
            normalized, normalizedLength, command, commandLength);
        Kernel.FreeKernelMemory(image);
        if (!prepared) return -8;
        process->State = UserProcessState.Running;
        RegisterExecutable(process, normalized, normalizedLength);
        UserThreadRuntime.ResetCurrentForExec(process);
        frame->UserInstructionPointer = process->EntryPoint;
        frame->UserStackPointer = process->UserStackPointer;
        frame->SavedRbx = frame->SavedRbp = frame->SavedR12 = frame->SavedR13 = 0;
        frame->SavedR14 = frame->SavedR15 = 0;
        frame->Result = 0;
        return 0;
    }

    private static bool ContainsLiteral(byte* source, int length, string value)
    {
        if (source == null || length <= 0 || value == null || value.Length == 0 ||
            value.Length > length) return false;
        fixed (char* characters = value)
        {
            for (int start = 0; start <= length - value.Length; start++)
            {
                bool match = true;
                for (int index = 0; index < value.Length; index++)
                    if (source[start + index] != (byte)characters[index]) { match = false; break; }
                if (match) return true;
            }
        }
        return false;
    }

    private static bool IsLiteral(byte* source, int length, string value)
    {
        if (source == null || value == null || length != value.Length) return false;
        fixed (char* characters = value)
            for (int index = 0; index < length; index++)
                if (source[index] != (byte)characters[index]) return false;
        return true;
    }

    internal static long Wait4(UserProcess* process, long requestedPid, ulong statusPointer,
        ulong options, ulong usagePointer)
    {
        _ = usagePointer;
        if (process == null || (options & ~WaitNoHang) != 0) return -22;
        while (true)
        {
            UserProcess* child = FindWaitableChild(process->ProcessId, requestedPid);
            if (child != null)
            {
                LinuxProcessMetadata* metadata = Find(child->ProcessId, false);
                int status = child->State == UserProcessState.Faulted
                    ? ((child->ExitCode & 0x7F) | 0x80) : (child->ExitCode << 8);
                if (statusPointer != 0 && !UserMemoryAccess.CopyToUser(process, statusPointer,
                    &status, 4)) return -14;
                if (metadata != null) metadata->Reaped = 1;
                return child->ProcessId;
            }
            if (!HasChild(process->ProcessId, requestedPid)) return -10;
            if ((options & WaitNoHang) != 0) return 0;
            LinuxProcessMetadata* parentMetadata = Find(process->ProcessId, false);
            if (parentMetadata == null) return -10;
            Kernel.MarkCurrentThreadBlocked(parentMetadata->ParentWaitObject);
            Kernel.EnableInterrupts();
            Kernel.ParkCurrentThread();
            Kernel.DisableInterrupts();
        }
    }

    internal static long GetParentProcessId(UserProcess* process)
    {
        return process == null ? -22 : process->ParentProcessId;
    }

    internal static long SetProcessGroup(UserProcess* process, long processId, long groupId)
    {
        if (process == null || processId < 0 || groupId < 0) return -22;
        if (processId == 0) processId = process->ProcessId;
        if (groupId == 0) groupId = processId;
        UserProcess* target = ProtectedExecution.FindProcessById((int)processId);
        if (target == null || target->ParentProcessId != process->ProcessId &&
            target->ProcessId != process->ProcessId) return -3;
        LinuxProcessMetadata* metadata = Find(target->ProcessId, false);
        LinuxProcessMetadata* callerMetadata = Find(process->ProcessId, false);
        if (metadata == null || callerMetadata == null ||
            metadata->SessionId != callerMetadata->SessionId) return -1;
        metadata->ProcessGroupId = (int)groupId;
        return 0;
    }

    internal static long GetProcessGroup(UserProcess* process, long processId)
    {
        if (process == null || processId < 0) return -22;
        if (processId == 0) processId = process->ProcessId;
        LinuxProcessMetadata* metadata = Find((int)processId, false);
        return metadata == null ? -3 : metadata->ProcessGroupId;
    }

    internal static long SetSession(UserProcess* process)
    {
        if (process == null) return -22;
        LinuxProcessMetadata* metadata = Find(process->ProcessId, false);
        if (metadata == null || metadata->ProcessGroupId == process->ProcessId) return -1;
        metadata->SessionId = process->ProcessId;
        metadata->ProcessGroupId = process->ProcessId;
        return process->ProcessId;
    }

    internal static long GetSession(UserProcess* process, long processId)
    {
        if (process == null || processId < 0) return -22;
        if (processId == 0) processId = process->ProcessId;
        LinuxProcessMetadata* metadata = Find((int)processId, false);
        return metadata == null ? -3 : metadata->SessionId;
    }

    internal static long Unshare(UserProcess* process, ulong flags)
    {
        const ulong CloneNewMount = 0x00020000UL;
        const ulong CloneNewCgroup = 0x02000000UL;
        const ulong CloneNewUts = 0x04000000UL;
        const ulong CloneNewIpc = 0x08000000UL;
        const ulong CloneNewUser = 0x10000000UL;
        const ulong CloneNewPid = 0x20000000UL;
        const ulong CloneNewNet = 0x40000000UL;
        const ulong Supported = CloneNewMount | CloneNewCgroup | CloneNewUts | CloneNewIpc |
            CloneNewUser | CloneNewPid | CloneNewNet;
        if (process == null || flags == 0 || (flags & ~Supported) != 0) return -22;
        LinuxProcessMetadata* metadata = Find(process->ProcessId, false);
        if (metadata == null) return -22;
        // DefenderOS process, mount, IPC, credential, and network objects are
        // already namespaced by process identity and sandbox role. Record the
        // requested Linux namespace view without weakening those boundaries.
        metadata->NamespaceFlags |= (uint)(flags >> 16);
        return 0;
    }

    internal static long Seccomp(UserProcess* process, ulong operation, ulong flags, ulong argument)
    {
        const ulong SetModeStrict = 0;
        const ulong SetModeFilter = 1;
        const ulong GetActionAvailable = 2;
        const ulong FilterFlagTsync = 1;
        const ulong FilterFlagLog = 2;
        const ulong FilterFlagSpecAllow = 4;
        if (process == null) return -22;
        LinuxProcessMetadata* metadata = Find(process->ProcessId, false);
        if (metadata == null) return -22;
        if (operation == SetModeStrict)
        {
            if (flags != 0 || argument != 0) return -22;
            metadata->SeccompMode = 1;
            return 0;
        }
        if (operation == SetModeFilter)
        {
            if (process->NoNewPrivileges == 0 ||
                (flags & ~(FilterFlagTsync | FilterFlagLog | FilterFlagSpecAllow)) != 0 ||
                argument == 0) return -13;
            byte* program = stackalloc byte[16];
            if (!UserMemoryAccess.CopyFromUser(process, program, argument, 16)) return -14;
            ushort instructionCount = *(ushort*)program;
            ulong instructions = *(ulong*)(program + 8);
            if (instructionCount == 0 || instructionCount > 4096 || instructions == 0 ||
                !UserAddressSpaceManager.IsMapped(process, instructions,
                    (nuint)(instructionCount * 8U), false)) return -22;
            // The fixed per-role DefenderOS policy is the enforcing filter. The
            // userspace BPF program is validated as bounded input but cannot
            // broaden the kernel policy.
            metadata->SeccompMode = 2;
            return 0;
        }
        if (operation == GetActionAvailable)
        {
            if (flags != 0 || argument == 0 ||
                !UserAddressSpaceManager.IsMapped(process, argument, 4, true)) return -22;
            return 0;
        }
        return -95;
    }

    internal static bool HasPendingSignal(UserProcess* process, ulong mask)
    {
        if (process == null || mask == 0) return false;
        LinuxProcessMetadata* metadata = Find(process->ProcessId, false);
        return metadata != null && (metadata->PendingSignals & mask) != 0;
    }

    internal static bool TryConsumePendingSignal(UserProcess* process, ulong mask, out int signal)
    {
        signal = 0;
        if (process == null || mask == 0) return false;
        LinuxProcessMetadata* metadata = Find(process->ProcessId, false);
        if (metadata == null) return false;
        s_guard.Enter();
        ulong pending = metadata->PendingSignals & mask;
        if (pending != 0)
        {
            int index = 0;
            while (index < 64 && (pending & (1UL << index)) == 0) index++;
            if (index < 64)
            {
                metadata->PendingSignals &= ~(1UL << index);
                signal = index + 1;
            }
        }
        s_guard.Exit();
        return signal != 0;
    }

    internal static long Kill(UserProcess* process, long processId, int signal)
    {
        if (process == null || signal < 0 || signal > 64) return -22;
        if (processId == 0) processId = process->ProcessId;
        UserProcess* target = ProtectedExecution.FindProcessById((int)processId);
        if (target == null) return -3;
        if (signal == 0) return 0;
        LinuxProcessMetadata* metadata = Find(target->ProcessId, false);
        if (metadata != null && signal <= 64) metadata->PendingSignals |= 1UL << (signal - 1);
        if (signal == 9 || signal == 15)
            return ProtectedExecution.TerminateProcess(target->ProcessId) ? 0 : -3;
        return 0;
    }

    internal static long RtSigaction(UserProcess* process, int signal, ulong actionPointer,
        ulong oldActionPointer, ulong signalSetSize)
    {
        if (process == null || signal <= 0 || signal > 64 || signalSetSize != 8) return -22;
        byte* empty = stackalloc byte[32];
        for (int index = 0; index < 32; index++) empty[index] = 0;
        if (oldActionPointer != 0 && !UserMemoryAccess.CopyToUser(process,
            oldActionPointer, empty, 32)) return -14;
        if (actionPointer != 0 && !UserAddressSpaceManager.IsMapped(process,
            actionPointer, 32, false)) return -14;
        return 0;
    }

    internal static long RtSigprocmask(UserProcess* process, int operation, ulong setPointer,
        ulong oldSetPointer, ulong signalSetSize)
    {
        if (process == null || signalSetSize != 8 || operation < 0 || operation > 2) return -22;
        ulong old = process->SignalMask;
        if (oldSetPointer != 0 && !UserMemoryAccess.CopyToUser(process, oldSetPointer, &old, 8)) return -14;
        if (setPointer != 0)
        {
            ulong set;
            if (!UserMemoryAccess.CopyFromUser(process, &set, setPointer, 8)) return -14;
            set &= ~((1UL << 8) | (1UL << 18)); // SIGKILL and SIGSTOP are unblockable.
            if (operation == 0) process->SignalMask |= set;
            else if (operation == 1) process->SignalMask &= ~set;
            else process->SignalMask = set;
        }
        return 0;
    }

    internal static long SignalAlternateStack(UserProcess* process, ulong newPointer, ulong oldPointer)
    {
        if (process == null) return -22;
        LinuxProcessMetadata* metadata = Find(process->ProcessId, false);
        if (metadata == null) return -22;
        ulong* value = stackalloc ulong[3];
        value[0] = metadata->AlternateSignalStack;
        value[1] = 0;
        value[2] = metadata->AlternateSignalStackSize;
        if (oldPointer != 0 && !UserMemoryAccess.CopyToUser(process, oldPointer, value, 24)) return -14;
        if (newPointer != 0)
        {
            if (!UserMemoryAccess.CopyFromUser(process, value, newPointer, 24)) return -14;
            if (value[2] != 0 && value[2] < 8192) return -12;
            metadata->AlternateSignalStack = value[0];
            metadata->AlternateSignalStackSize = value[2];
        }
        return 0;
    }

    internal static long Prctl(UserProcess* process, ulong option, ulong argument2,
        ulong argument3, ulong argument4, ulong argument5)
    {
        _ = argument3; _ = argument4; _ = argument5;
        if (process == null) return -22;
        switch (option)
        {
            case PrSetPdeathsig:
                return argument2 <= 64 ? 0 : -22;
            case PrGetPdeathsig:
            {
                int zero = 0;
                return UserMemoryAccess.CopyToUser(process, argument2, &zero, 4) ? 0 : -14;
            }
            case PrSetName:
            {
                byte* name = stackalloc byte[16];
                if (!UserMemoryAccess.CopyFromUser(process, name, argument2, 16)) return -14;
                for (int index = 0; index < 15; index++) process->Name[index] = name[index];
                process->Name[15] = 0;
                return 0;
            }
            case PrGetName:
                return UserMemoryAccess.CopyToUser(process, argument2, process->Name, 16) ? 0 : -14;
            case PrGetSeccomp:
            {
                LinuxProcessMetadata* metadata = Find(process->ProcessId, false);
                return metadata == null ? 0 : metadata->SeccompMode;
            }
            case PrSetSeccomp:
                return Seccomp(process, argument2, 0, argument3);
            case PrSetNoNewPrivileges:
                if (argument2 != 1) return -22;
                process->NoNewPrivileges = 1;
                return 0;
            case PrGetNoNewPrivileges:
                return process->NoNewPrivileges != 0 ? 1 : 0;
            default:
                return -22;
        }
    }

    internal static long Sysinfo(UserProcess* process, ulong destination)
    {
        if (process == null || destination == 0) return -22;
        byte* value = stackalloc byte[112];
        for (int index = 0; index < 112; index++) value[index] = 0;
        ulong uptime = Kernel.ClockTicks / 100UL;
        *(long*)(value + 0) = (long)uptime;
        *(ulong*)(value + 8) = 1;
        *(ulong*)(value + 16) = 1;
        *(ulong*)(value + 24) = 1;
        ulong totalRam = (ulong)process->MemoryQuotaPages * 4096UL;
        ulong usedRam = (ulong)process->CommittedPages * 4096UL;
        *(ulong*)(value + 32) = totalRam;
        *(ulong*)(value + 40) = totalRam > usedRam ? totalRam - usedRam : 0;
        ProcessSnapshot* snapshots = stackalloc ProcessSnapshot[UserProcessTable.MaximumProcesses];
        *(ushort*)(value + 80) = (ushort)ProtectedExecution.CopyProcessSnapshots(
            snapshots, UserProcessTable.MaximumProcesses);
        *(uint*)(value + 104) = 1;
        return UserMemoryAccess.CopyToUser(process, destination, value, 112) ? 0 : -14;
    }

    internal static long GetRusage(UserProcess* process, long who, ulong destination)
    {
        if (process == null || destination == 0 || (who != 0 && who != -1)) return -22;
        byte* value = stackalloc byte[144];
        for (int index = 0; index < 144; index++) value[index] = 0;
        if (who == 0) *(long*)(value + 32) = (long)process->CommittedPages * 4L;
        return UserMemoryAccess.CopyToUser(process, destination, value, 144) ? 0 : -14;
    }

    internal static long Times(UserProcess* process, ulong destination)
    {
        if (process == null) return -22;
        if (destination != 0)
        {
            ulong* value = stackalloc ulong[4];
            value[0] = value[1] = value[2] = value[3] = 0;
            if (!UserMemoryAccess.CopyToUser(process, destination, value, 32)) return -14;
        }
        return Kernel.ClockTicks > (ulong)long.MaxValue ? long.MaxValue : (long)Kernel.ClockTicks;
    }

    internal static long SetResUser(UserProcess* process, ulong real, ulong effective, ulong saved)
    {
        if (process == null) return -22;
        LinuxProcessMetadata* metadata = Find(process->ProcessId, false);
        if (metadata == null) return -22;
        uint oldReal = process->RealUserId;
        uint oldEffective = process->EffectiveUserId;
        uint oldSaved = metadata->SavedUserId;
        if (!AllowedIdentity(real, oldReal, oldEffective, oldSaved) ||
            !AllowedIdentity(effective, oldReal, oldEffective, oldSaved) ||
            !AllowedIdentity(saved, oldReal, oldEffective, oldSaved)) return -1;
        if (real != ulong.MaxValue) process->RealUserId = (uint)real;
        if (effective != ulong.MaxValue) process->EffectiveUserId = (uint)effective;
        if (saved != ulong.MaxValue) metadata->SavedUserId = (uint)saved;
        return 0;
    }

    internal static long GetResUser(UserProcess* process, ulong real, ulong effective, ulong saved)
    {
        if (process == null || real == 0 || effective == 0 || saved == 0) return -22;
        LinuxProcessMetadata* metadata = Find(process->ProcessId, false);
        if (metadata == null) return -22;
        uint value = process->RealUserId;
        if (!UserMemoryAccess.CopyToUser(process, real, &value, 4)) return -14;
        value = process->EffectiveUserId;
        if (!UserMemoryAccess.CopyToUser(process, effective, &value, 4)) return -14;
        value = metadata->SavedUserId;
        return UserMemoryAccess.CopyToUser(process, saved, &value, 4) ? 0 : -14;
    }

    internal static long SetResGroup(UserProcess* process, ulong real, ulong effective, ulong saved)
    {
        if (process == null) return -22;
        LinuxProcessMetadata* metadata = Find(process->ProcessId, false);
        if (metadata == null) return -22;
        uint oldReal = process->RealGroupId;
        uint oldEffective = process->EffectiveGroupId;
        uint oldSaved = metadata->SavedGroupId;
        if (!AllowedIdentity(real, oldReal, oldEffective, oldSaved) ||
            !AllowedIdentity(effective, oldReal, oldEffective, oldSaved) ||
            !AllowedIdentity(saved, oldReal, oldEffective, oldSaved)) return -1;
        if (real != ulong.MaxValue) process->RealGroupId = (uint)real;
        if (effective != ulong.MaxValue) process->EffectiveGroupId = (uint)effective;
        if (saved != ulong.MaxValue) metadata->SavedGroupId = (uint)saved;
        return 0;
    }

    internal static long GetResGroup(UserProcess* process, ulong real, ulong effective, ulong saved)
    {
        if (process == null || real == 0 || effective == 0 || saved == 0) return -22;
        LinuxProcessMetadata* metadata = Find(process->ProcessId, false);
        if (metadata == null) return -22;
        uint value = process->RealGroupId;
        if (!UserMemoryAccess.CopyToUser(process, real, &value, 4)) return -14;
        value = process->EffectiveGroupId;
        if (!UserMemoryAccess.CopyToUser(process, effective, &value, 4)) return -14;
        value = metadata->SavedGroupId;
        return UserMemoryAccess.CopyToUser(process, saved, &value, 4) ? 0 : -14;
    }

    internal static long CapGet(UserProcess* process, ulong headerPointer, ulong dataPointer)
    {
        const uint Version3 = 0x20080522U;
        if (process == null || headerPointer == 0) return -22;
        uint* header = stackalloc uint[2];
        if (!UserMemoryAccess.CopyFromUser(process, header, headerPointer, 8)) return -14;
        if (header[0] == 0)
        {
            header[0] = Version3;
            if (!UserMemoryAccess.CopyToUser(process, headerPointer, header, 8)) return -14;
            return -22;
        }
        if (header[0] != Version3 || (header[1] != 0 && header[1] != (uint)process->ProcessId)) return -22;
        if (dataPointer != 0)
        {
            uint* data = stackalloc uint[6];
            for (int index = 0; index < 6; index++) data[index] = 0;
            if (!UserMemoryAccess.CopyToUser(process, dataPointer, data, 24)) return -14;
        }
        return 0;
    }

    internal static long CapSet(UserProcess* process, ulong headerPointer, ulong dataPointer)
    {
        const uint Version3 = 0x20080522U;
        if (process == null || headerPointer == 0 || dataPointer == 0) return -22;
        uint* header = stackalloc uint[2];
        uint* data = stackalloc uint[6];
        if (!UserMemoryAccess.CopyFromUser(process, header, headerPointer, 8) ||
            !UserMemoryAccess.CopyFromUser(process, data, dataPointer, 24)) return -14;
        if (header[0] != Version3 || (header[1] != 0 && header[1] != (uint)process->ProcessId)) return -22;
        for (int index = 0; index < 6; index++) if (data[index] != 0) return -1;
        return 0;
    }

    internal static long Personality(UserProcess* process, ulong value)
    {
        if (process == null) return -22;
        if (value == 0xFFFFFFFFUL) return 0;
        return value == 0 ? 0 : -22;
    }

    internal static long GetPriority(UserProcess* process, int which, long who)
    {
        if (process == null || which != 0 || (who != 0 && who != process->ProcessId)) return -3;
        LinuxProcessMetadata* metadata = Find(process->ProcessId, false);
        return metadata == null ? 20 : 20 - metadata->NiceValue;
    }

    internal static long SetPriority(UserProcess* process, int which, long who, int priority)
    {
        if (process == null || which != 0 || (who != 0 && who != process->ProcessId)) return -3;
        if (priority < -20) priority = -20;
        if (priority > 19) priority = 19;
        LinuxProcessMetadata* metadata = Find(process->ProcessId, false);
        if (metadata == null) return -22;
        if (priority < metadata->NiceValue) return -13;
        metadata->NiceValue = priority;
        return 0;
    }

    internal static long Scheduler(UserProcess* process, int operation, long processId,
        ulong parameterPointer, int policy)
    {
        if (process == null || (processId != 0 && processId != process->ProcessId)) return -3;
        switch (operation)
        {
            case 0: // setparam
            case 2: // setscheduler
                if (parameterPointer == 0 || (operation == 2 && policy != 0)) return -22;
                int requested;
                if (!UserMemoryAccess.CopyFromUser(process, &requested, parameterPointer, 4)) return -14;
                return requested == 0 ? 0 : -22;
            case 1: // getparam
                if (parameterPointer == 0) return -22;
                int zero = 0;
                return UserMemoryAccess.CopyToUser(process, parameterPointer, &zero, 4) ? 0 : -14;
            case 3: // getscheduler
                return 0;
            case 4: // priority max
            case 5: // priority min
                return policy == 0 ? 0 : -22;
            case 6: // rr interval
                if (parameterPointer == 0) return -22;
                long* interval = stackalloc long[2];
                interval[0] = 0;
                interval[1] = 10000000L;
                return UserMemoryAccess.CopyToUser(process, parameterPointer, interval, 16) ? 0 : -14;
            default:
                return -22;
        }
    }

    private static bool AllowedIdentity(ulong requested, uint real, uint effective, uint saved)
    {
        return requested == ulong.MaxValue || requested == real ||
            requested == effective || requested == saved;
    }

    internal static long SchedSetAffinity(UserProcess* process, ulong processId,
        ulong size, ulong maskPointer)
    {
        if (process == null || size < 8 || maskPointer == 0) return -22;
        if (processId != 0 && processId != (ulong)process->ProcessId) return -3;
        ulong mask;
        if (!UserMemoryAccess.CopyFromUser(process, &mask, maskPointer, 8)) return -14;
        return (mask & 1UL) != 0 ? 0 : -22;
    }

    internal static long ClockNanosleep(UserProcess* process, ulong clockId, ulong flags,
        ulong requestPointer, ulong remainingPointer)
    {
        if (clockId != 0 && clockId != 1) return -22;
        if ((flags & ~1UL) != 0) return -22;
        return PosixCompatibility.Nanosleep(process, requestPointer, remainingPointer);
    }

    internal static long GetCpu(UserProcess* process, ulong cpuPointer, ulong nodePointer)
    {
        if (process == null) return -22;
        uint zero = 0;
        if (cpuPointer != 0 && !UserMemoryAccess.CopyToUser(process, cpuPointer, &zero, 4)) return -14;
        if (nodePointer != 0 && !UserMemoryAccess.CopyToUser(process, nodePointer, &zero, 4)) return -14;
        return 0;
    }

    internal static long MemoryBarrier(int command, ulong flags)
    {
        _ = flags;
        // MEMBARRIER_CMD_QUERY and PRIVATE_EXPEDITED are sufficient for the
        // bounded single-BSP Chromium runtime.
        if (command == 0) return 1 << 3;
        if (command == 1 << 3 || command == 1 << 4) return 0;
        return -22;
    }

    internal static long CloseRange(UserProcess* process, ulong first, ulong last, ulong flags)
    {
        const ulong CloseRangeUnshare = 2;
        const ulong CloseRangeCloseOnExec = 4;
        if (process == null || first > last || (flags & ~(CloseRangeUnshare | CloseRangeCloseOnExec)) != 0)
            return -22;
        if (first < 3) first = 3;
        if (last >= UserDescriptorTable.DescriptorCount) last = UserDescriptorTable.DescriptorCount - 1;
        for (ulong descriptor = first; descriptor <= last; descriptor++)
        {
            if ((flags & CloseRangeCloseOnExec) != 0)
                UserDescriptorTable.SetDescriptorFlags(process, (int)descriptor, 1);
            else if (UserDescriptorTable.IsOpen(process, (int)descriptor))
                UserDescriptorTable.Close(process, (int)descriptor);
        }
        return 0;
    }

    internal static long EpollPwait2(UserProcess* process, ulong epollDescriptor,
        ulong eventsPointer, ulong maximumEvents, ulong timeoutPointer, ulong signalMaskPointer)
    {
        if (signalMaskPointer != 0) return -95;
        int timeoutMilliseconds = -1;
        if (timeoutPointer != 0)
        {
            PosixTimespec timeout;
            if (!UserMemoryAccess.CopyFromUser(process, &timeout, timeoutPointer,
                (nuint)sizeof(PosixTimespec))) return -14;
            if (timeout.Seconds < 0 || timeout.Nanoseconds < 0 || timeout.Nanoseconds >= 1000000000L)
                return -22;
            long milliseconds = timeout.Seconds > int.MaxValue / 1000
                ? int.MaxValue : timeout.Seconds * 1000 + (timeout.Nanoseconds + 999999) / 1000000;
            timeoutMilliseconds = (int)milliseconds;
        }
        return PosixEventMultiplexer.Wait(process, (int)epollDescriptor, eventsPointer,
            (int)maximumEvents, timeoutMilliseconds);
    }

    internal static long ReadLinkAt(UserProcess* process, ulong pathPointer, ulong destination, ulong capacity)
    {
        if (process == null || destination == 0 || capacity == 0) return -22;
        byte* raw = stackalloc byte[64];
        int length = LinuxRuntimePath.CopyUserPath(process, pathPointer, raw, 64);
        if (length < 0) return length;
        int descriptor = ParseProcSelfDescriptor(raw, length);
        if (descriptor >= 0)
        {
            if (descriptor <= 2) return CopyLiteralToUser(process, destination, capacity,
                descriptor == 0 ? "/dev/stdin" : descriptor == 1 ? "/dev/stdout" : "/dev/stderr");
            byte type = UserDescriptorTable.GetType(process, descriptor);
            if (type == UserDescriptorTable.RegularFileFlag)
                return PosixRegularFileManager.CopyDescriptorPath(process, descriptor, destination, capacity);
            if (type == UserDescriptorTable.PseudoFileFlag)
                return LinuxPseudoFileRuntime.CopyDescriptorLink(process, descriptor, destination, capacity);
            if (type == UserDescriptorTable.NetworkFlag || type == UserDescriptorTable.LocalSocketFlag)
                return CopyLiteralToUser(process, destination, capacity, "socket:[Fusion OS]");
            if (type == UserDescriptorTable.PipeReadFlag || type == UserDescriptorTable.PipeWriteFlag)
                return CopyLiteralToUser(process, destination, capacity, "pipe:[Fusion OS]");
            if (type == UserDescriptorTable.EventFlag)
                return CopyLiteralToUser(process, destination, capacity, "anon_inode:[eventfd]");
            if (type == UserDescriptorTable.EpollFlag)
                return CopyLiteralToUser(process, destination, capacity, "anon_inode:[eventpoll]");
            if (type == UserDescriptorTable.SignalFlag)
                return CopyLiteralToUser(process, destination, capacity, "anon_inode:[signalfd]");
            if (type == UserDescriptorTable.TimerFlag)
                return CopyLiteralToUser(process, destination, capacity, "anon_inode:[timerfd]");
            return -2;
        }
        if (!IsProcSelfExe(raw, length)) return -2;
        LinuxProcessMetadata* metadata = Find(process->ProcessId, false);
        if (metadata == null) return -2;
        byte* path = metadata->ExecutablePath;
        int pathLength = StringLength(path, LinuxRuntimePath.MaximumPath);
        if ((ulong)pathLength > capacity) pathLength = (int)capacity;
        return UserMemoryAccess.CopyToUser(process, destination, path, (nuint)pathLength)
            ? pathLength : -14;
    }

    private static int ParseProcSelfDescriptor(byte* path, int length)
    {
        const string Prefix = "/proc/self/fd/";
        if (path == null || length <= Prefix.Length) return -1;
        fixed (char* prefix = Prefix)
            for (int index = 0; index < Prefix.Length; index++)
                if (path[index] != (byte)prefix[index]) return -1;
        int value = 0;
        for (int index = Prefix.Length; index < length; index++)
        {
            byte digit = path[index];
            if (digit < (byte)'0' || digit > (byte)'9' || value > 999) return -1;
            value = value * 10 + digit - (byte)'0';
        }
        return value < UserDescriptorTable.DescriptorCount ? value : -1;
    }

    private static long CopyLiteralToUser(UserProcess* process, ulong destination,
        ulong capacity, string value)
    {
        if (value == null || capacity == 0) return -22;
        int count = value.Length;
        if ((ulong)count > capacity) count = (int)capacity;
        byte* bytes = stackalloc byte[64];
        if (count > 64) count = 64;
        fixed (char* characters = value)
            for (int index = 0; index < count; index++) bytes[index] = (byte)characters[index];
        return UserMemoryAccess.CopyToUser(process, destination, bytes, (nuint)count) ? count : -14;
    }

    internal static void OnProcessExit(UserProcess* process)
    {
        if (process == null || process->Personality != UserProcessPersonality.Linux) return;
        LinuxProcessMetadata* item = Find(process->ProcessId, false);
        if (item != null) item->ExitStatus = process->ExitCode;
        LinuxProcessMetadata* parent = Find(process->ParentProcessId, false);
        if (parent != null) Kernel.WakeAllKernelWaiters(parent->ParentWaitObject);
    }

    private static bool HasChild(int parentProcessId, long requestedPid)
    {
        ProcessSnapshot* snapshots = stackalloc ProcessSnapshot[UserProcessTable.MaximumProcesses];
        int count = ProtectedExecution.CopyProcessSnapshots(snapshots, UserProcessTable.MaximumProcesses);
        for (int index = 0; index < count; index++)
            if (snapshots[index].ParentProcessId == parentProcessId &&
                (requestedPid <= 0 || snapshots[index].ProcessId == requestedPid)) return true;
        return false;
    }

    private static UserProcess* FindWaitableChild(int parentProcessId, long requestedPid)
    {
        ProcessSnapshot* snapshots = stackalloc ProcessSnapshot[UserProcessTable.MaximumProcesses];
        int count = ProtectedExecution.CopyProcessSnapshots(snapshots, UserProcessTable.MaximumProcesses);
        for (int index = 0; index < count; index++)
        {
            ProcessSnapshot* snapshot = &snapshots[index];
            if (snapshot->ParentProcessId != parentProcessId ||
                (requestedPid > 0 && snapshot->ProcessId != requestedPid) ||
                (snapshot->State != UserProcessState.Exited && snapshot->State != UserProcessState.Faulted)) continue;
            LinuxProcessMetadata* metadata = Find(snapshot->ProcessId, false);
            if (metadata == null || metadata->Reaped == 0)
                return ProtectedExecution.FindProcessById(snapshot->ProcessId);
        }
        return null;
    }

    private static int BuildCommandLine(UserProcess* process, ulong argvPointer, byte* destination, int capacity)
    {
        if (destination == null || capacity < 2) return -22;
        destination[0] = 0;
        if (argvPointer == 0) return 0;
        int output = 0;
        byte* text = stackalloc byte[512];
        for (int argument = 1; argument < 64; argument++)
        {
            ulong pointer;
            if (!UserAddressSpaceManager.ReadUserUInt64(process,
                argvPointer + (ulong)argument * 8UL, out pointer)) return -14;
            if (pointer == 0) break;
            int length = LinuxRuntimePath.CopyUserPath(process, pointer, text, 512);
            if (length < 0) return length;
            if (output != 0)
            {
                if (output >= capacity - 1) return -7;
                destination[output++] = (byte)' ';
            }
            bool quote = ContainsSpace(text, length);
            if (quote) destination[output++] = (byte)'\"';
            for (int index = 0; index < length; index++)
            {
                if (output >= capacity - 2) return -7;
                byte value = text[index];
                if (value == (byte)'\"' || value == (byte)'\\') destination[output++] = (byte)'\\';
                destination[output++] = value;
            }
            if (quote) destination[output++] = (byte)'\"';
        }
        destination[output] = 0;
        return output;
    }

    internal static bool TryLoad(byte* path, int pathLength, out byte* image, out uint imageBytes)
    {
        image = null; imageBytes = 0;
        uint cluster; byte attributes;
        if (!StorageStack.GetFileInfo(path, pathLength, out imageBytes, out cluster, out attributes) ||
            (attributes & 0x10) != 0 || imageBytes < 64 || imageBytes > MaximumImageBytes) return false;
        image = (byte*)Kernel.AllocateKernelMemory(imageBytes, 16);
        if (image == null) return false;
        if (!StorageStack.ReadFile(path, pathLength, image, (int)imageBytes, out int read) ||
            read != (int)imageBytes)
        {
            Kernel.FreeKernelMemory(image); image = null; imageBytes = 0; return false;
        }
        return true;
    }

    private static bool IsProcSelfExe(byte* path, int length)
    {
        byte* expected = stackalloc byte[14]
        {
            (byte)'/',(byte)'p',(byte)'r',(byte)'o',(byte)'c',(byte)'/',(byte)'s',(byte)'e',
            (byte)'l',(byte)'f',(byte)'/',(byte)'e',(byte)'x',(byte)'e'
        };
        if (length != 14) return false;
        for (int index = 0; index < length; index++)
        {
            byte value = path[index];
            if (value >= (byte)'A' && value <= (byte)'Z') value = (byte)(value + 32);
            if (value != expected[index]) return false;
        }
        return true;
    }

    private static bool ContainsSpace(byte* value, int length)
    {
        for (int index = 0; index < length; index++)
            if (value[index] == (byte)' ' || value[index] == (byte)'\t') return true;
        return false;
    }

    private static int StringLength(byte* value, int capacity)
    {
        int length = 0;
        while (length < capacity && value[length] != 0) length++;
        return length;
    }

    internal static uint GetSeccompMode(int processId)
    {
        LinuxProcessMetadata* metadata = Find(processId, false);
        return metadata == null ? 0U : metadata->SeccompMode;
    }

    internal static void ReleaseProcess(int processId)
    {
        LinuxProcessMetadata* metadata = Find(processId, false);
        if (metadata != null) *metadata = default;
    }

    private static void EnsureStorage()
    {
        if (s_metadata != null) return;
        s_metadata = (LinuxProcessMetadata*)Kernel.AllocateKernelMemory(
            (nuint)(MaximumProcesses * sizeof(LinuxProcessMetadata)), 16);
        if (s_metadata != null)
            for (int index = 0; index < MaximumProcesses; index++) s_metadata[index] = default;
    }

    private static LinuxProcessMetadata* Find(int processId, bool create)
    {
        if (processId <= 0) return null;
        EnsureStorage();
        if (s_metadata == null) return null;
        s_guard.Enter();
        LinuxProcessMetadata* empty = null;
        LinuxProcessMetadata* found = null;
        for (int index = 0; index < MaximumProcesses; index++)
        {
            LinuxProcessMetadata* item = &s_metadata[index];
            if (item->ProcessId == processId) { found = item; break; }
            if (empty == null && item->ProcessId == 0) empty = item;
        }
        if (found == null && create && empty != null)
        {
            *empty = default;
            empty->ProcessId = processId;
            found = empty;
        }
        s_guard.Exit();
        return found;
    }
}
