using System.Runtime.InteropServices;

// First-party Win32 file handles backed by the same permission-checked VFS
// descriptors used by DefenderOS native and Linux applications.
// Deliberate scope: local DOS C: paths, ASCII file names, regular-file I/O,
// Win32 read/write/share semantics, seek, and file-size queries. No overlapped
// I/O, NT object namespaces, devices, oplocks, or byte-range locking.
internal static unsafe class DefenderWin32FileApiRuntime
{
    internal const ulong HandleBase = 0x00000000DF000000UL;
    private const ulong InvalidHandle = ulong.MaxValue;
    private const int MaximumRecords = 128;
    private const int PathCapacity = PosixRegularFileManager.MaximumPathBytes;
    private const uint GenericRead = 0x80000000U;
    private const uint GenericWrite = 0x40000000U;
    private const uint FileShareRead = 1;
    private const uint FileShareWrite = 2;
    private const uint FileShareDelete = 4;
    private const uint ErrorInvalidHandle = 6;
    private const uint ErrorAccessDenied = 5;
    private const uint ErrorFileNotFound = 2;
    private const uint ErrorInvalidParameter = 87;
    private const uint ErrorSharingViolation = 32;
    private const uint ErrorNotEnoughMemory = 8;
    private const uint ErrorNotSupported = 50;

    [StructLayout(LayoutKind.Sequential)]
    private struct HandleRecord
    {
        internal int ProcessId;
        internal int Descriptor;
        internal uint Desired;
        internal uint Share;
        internal int PathLength;
        internal fixed byte Path[PathCapacity];
    }

    private static HandleRecord* s_handles;
    private static KernelMutex s_mutex;

    private static bool EnsureRecords()
    {
        if (s_handles != null) return true;
        s_handles = (HandleRecord*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(HandleRecord) * MaximumRecords), 16);
        if (s_handles == null) return false;
        for (int index = 0; index < MaximumRecords; index++) s_handles[index] = default;
        return true;
    }

    internal static long Create(UserProcess* process, DefenderWin32ProcessState* state,
        ulong pathPointer, uint desiredAccess, uint shareMode, uint creationDisposition, bool wide)
    {
        if (process == null || state == null || (shareMode & ~7U) != 0 ||
            (desiredAccess & ~(GenericRead | GenericWrite)) != 0 ||
            creationDisposition < 1 || creationDisposition > 5)
            return FailCreate(state, ErrorInvalidParameter);
        uint desired = (desiredAccess & GenericRead) != 0 ? FileShareRead : 0;
        if ((desiredAccess & GenericWrite) != 0) desired |= FileShareWrite;
        // Delete sharing remains unsupported. Reject rather than silently
        // weakening an application's requested Windows sharing contract.
        if ((shareMode & FileShareDelete) != 0) return FailCreate(state, ErrorNotSupported);
        byte* path = stackalloc byte[PathCapacity];
        int pathLength = ReadPath(process, pathPointer, wide, path);
        if (pathLength <= 0) return FailCreate(state, ErrorInvalidParameter);
        ulong flags = desired == FileShareWrite ? 1UL : desired == (FileShareRead | FileShareWrite) ? 2UL : 0UL;
        if (creationDisposition == 1) flags |= 0x40UL | 0x80UL;       // CREATE_NEW
        else if (creationDisposition == 2) flags |= 0x40UL | 0x200UL; // CREATE_ALWAYS
        else if (creationDisposition == 4) flags |= 0x40UL;          // OPEN_ALWAYS
        else if (creationDisposition == 5) flags |= 0x200UL;        // TRUNCATE_EXISTING
        if ((flags & 0x200UL) != 0 && desired == FileShareRead)
            return FailCreate(state, ErrorAccessDenied);
        s_mutex.Acquire();
        if (!EnsureRecords()) { s_mutex.Release(); return FailCreate(state, ErrorNotEnoughMemory); }
        int free = -1;
        for (int index = 0; index < MaximumRecords; index++)
        {
            HandleRecord* item = &s_handles[index];
            if (item->ProcessId == 0) { if (free < 0) free = index; continue; }
            if (item->PathLength != pathLength || !SamePath(item, path, pathLength)) continue;
            if ((desired & ~item->Share) != 0 || (item->Desired & ~shareMode) != 0)
            { s_mutex.Release(); return FailCreate(state, ErrorSharingViolation); }
        }
        if (free < 0) { s_mutex.Release(); return FailCreate(state, ErrorNotEnoughMemory); }
        long descriptor = PosixRegularFileManager.OpenKernelPath(process,
            path, pathLength, flags, 0);
        if (descriptor < 3 || descriptor >= UserProcessLimits.DescriptorCount)
        {
            s_mutex.Release();
            return FailCreate(state, descriptor == -2 ? ErrorFileNotFound :
                descriptor == -13 ? ErrorAccessDenied : ErrorInvalidParameter);
        }
        HandleRecord* record = &s_handles[free];
        *record = default;
        record->ProcessId = process->ProcessId;
        record->Descriptor = (int)descriptor;
        record->Desired = desired;
        record->Share = shareMode;
        record->PathLength = pathLength;
        for (int index = 0; index < pathLength; index++) record->Path[index] = path[index];
        s_mutex.Release();
        state->LastError = 0;
        return unchecked((long)(HandleBase + (ulong)descriptor));
    }

    internal static long Close(UserProcess* process, DefenderWin32ProcessState* state, ulong handle)
    {
        if (process == null || state == null || handle < HandleBase ||
            handle >= HandleBase + UserProcessLimits.DescriptorCount)
            return Fail(state, ErrorInvalidHandle);
        int descriptor = (int)(handle - HandleBase);
        s_mutex.Acquire();
        HandleRecord* record = Find(process, descriptor);
        if (record == null) { s_mutex.Release(); return Fail(state, ErrorInvalidHandle); }
        bool closed = UserDescriptorTable.Close(process, descriptor);
        *record = default;
        s_mutex.Release();
        state->LastError = closed ? 0U : ErrorInvalidHandle;
        return closed ? 1 : 0;
    }

    internal static long Transfer(UserProcess* process, DefenderWin32ProcessState* state,
        ulong handle, ulong buffer, ulong length, ulong transferred, bool write)
    {
        if (length > int.MaxValue || process == null || state == null)
            return Fail(state, ErrorInvalidParameter);
        if (handle < HandleBase || handle >= HandleBase + UserProcessLimits.DescriptorCount)
            return Fail(state, ErrorInvalidHandle);
        int descriptor = (int)(handle - HandleBase);
        s_mutex.Acquire();
        HandleRecord* record = Find(process, descriptor);
        bool exists = record != null;
        bool allowed = exists && (record->Desired & (write ? FileShareWrite : FileShareRead)) != 0;
        s_mutex.Release();
        if (!allowed) return Fail(state, exists ? ErrorAccessDenied : ErrorInvalidHandle);
        long transferredCount = write ? PosixRegularFileManager.Write(process, descriptor, buffer, length) :
            PosixRegularFileManager.Read(process, descriptor, buffer, length);
        if (transferredCount < 0) return Fail(state, ErrorInvalidParameter);
        if (transferred != 0 && !UserAddressSpaceManager.WriteUserUInt32(process,
            transferred, (uint)transferredCount)) return Fail(state, ErrorInvalidParameter);
        state->LastError = 0;
        return 1;
    }

    internal static long Flush(UserProcess* process, DefenderWin32ProcessState* state, ulong handle)
    {
        if (!ValidHandle(process, handle)) return Fail(state, ErrorInvalidHandle);
        int descriptor = (int)(handle - HandleBase);
        if (PosixRegularFileManager.Sync(process, descriptor) != 0)
            return Fail(state, ErrorAccessDenied);
        // Report success only after a supported underlying device flush.
        // Synchronous VFS writes alone do not guarantee persistence through
        // a storage-controller power loss.
        if (!StorageStack.Sync()) return Fail(state, ErrorNotSupported);
        state->LastError = 0;
        return 1;
    }

    internal static long GetSize(UserProcess* process, DefenderWin32ProcessState* state,
        ulong handle, ulong highPointer)
    {
        if (!ValidHandle(process, handle)) return FailPosition(state, ErrorInvalidHandle);
        int descriptor = (int)(handle - HandleBase);
        long current = PosixRegularFileManager.Seek(process, descriptor, 0, 1);
        if (current < 0) return FailPosition(state, ErrorInvalidHandle);
        long size = PosixRegularFileManager.Seek(process, descriptor, 0, 2);
        // Restore the caller's current file pointer even on a failed size read.
        PosixRegularFileManager.Seek(process, descriptor, current, 0);
        if (size < 0) return FailPosition(state, ErrorInvalidParameter);
        if (highPointer != 0 && !UserAddressSpaceManager.WriteUserUInt32(process,
            highPointer, (uint)((ulong)size >> 32))) return FailPosition(state, ErrorInvalidParameter);
        state->LastError = 0;
        return (uint)size;
    }

    // Win32 BOOL GetFileSizeEx(HANDLE, PLARGE_INTEGER); the 64-bit output is
    // mandatory and user-buffer validation happens before changing the file offset.
    internal static long GetSizeEx(UserProcess* process, DefenderWin32ProcessState* state,
        ulong handle, ulong sizePointer)
    {
        if (sizePointer == 0 || !UserAddressSpaceManager.IsMapped(process, sizePointer, 8, true))
            return Fail(state, ErrorInvalidParameter);
        if (!ValidHandle(process, handle)) return Fail(state, ErrorInvalidHandle);
        int descriptor = (int)(handle - HandleBase);
        long position = PosixRegularFileManager.Seek(process, descriptor, 0, 1);
        if (position < 0) return Fail(state, ErrorInvalidHandle);
        long length = PosixRegularFileManager.Seek(process, descriptor, 0, 2);
        long restored = PosixRegularFileManager.Seek(process, descriptor, position, 0);
        if (length < 0 || restored != position) return Fail(state, ErrorInvalidParameter);
        if (!UserAddressSpaceManager.WriteUserUInt64(process, sizePointer, (ulong)length))
            return Fail(state, ErrorInvalidParameter);
        state->LastError = 0;
        return 1;
    }

    // LARGE_INTEGER distance is passed by value in the second Win64 register.
    // Unlike SetFilePointer, this API does not use a high-dword in/out pointer.
    internal static long SetPointerEx(UserProcess* process, DefenderWin32ProcessState* state,
        ulong handle, long distance, ulong newPositionPointer, uint moveMethod)
    {
        if (moveMethod > 2) return Fail(state, ErrorInvalidParameter);
        if (!ValidHandle(process, handle)) return Fail(state, ErrorInvalidHandle);
        if (newPositionPointer != 0 &&
            !UserAddressSpaceManager.IsMapped(process, newPositionPointer, 8, true))
            return Fail(state, ErrorInvalidParameter);
        long position = PosixRegularFileManager.Seek(process, (int)(handle - HandleBase),
            distance, (int)moveMethod);
        if (position < 0) return Fail(state, ErrorInvalidParameter);
        if (newPositionPointer != 0 &&
            !UserAddressSpaceManager.WriteUserUInt64(process, newPositionPointer, (ulong)position))
            return Fail(state, ErrorInvalidParameter);
        state->LastError = 0;
        return 1;
    }

    internal static long SetPointer(UserProcess* process, DefenderWin32ProcessState* state,
        ulong handle, uint distanceLow, ulong distanceHighPointer, uint moveMethod)
    {
        if (!ValidHandle(process, handle) || moveMethod > 2)
            return FailPosition(state, ErrorInvalidHandle);
        long distance = unchecked((int)distanceLow);
        if (distanceHighPointer != 0)
        {
            if (!UserAddressSpaceManager.ReadUserUInt32(process, distanceHighPointer,
                out uint high)) return FailPosition(state, ErrorInvalidParameter);
            distance = unchecked((long)(((ulong)high << 32) | distanceLow));
        }
        long position = PosixRegularFileManager.Seek(process, (int)(handle - HandleBase),
            distance, (int)moveMethod);
        if (position < 0) return FailPosition(state, ErrorInvalidParameter);
        if (distanceHighPointer != 0 && !UserAddressSpaceManager.WriteUserUInt32(process,
            distanceHighPointer, (uint)((ulong)position >> 32))) return FailPosition(state, ErrorInvalidParameter);
        state->LastError = 0;
        return (uint)position;
    }

    internal static long GetAttributes(UserProcess* process, DefenderWin32ProcessState* state,
        ulong pathPointer, bool wide)
    {
        byte* path = stackalloc byte[PathCapacity];
        int length = ReadPath(process, pathPointer, wide, path);
        if (length <= 0) return FailPosition(state, ErrorInvalidParameter);
        if (!StorageStack.GetFileInfo(path, length, out uint size,
            out uint cluster, out byte attributes)) return FailPosition(state, ErrorFileNotFound);
        _ = size; _ = cluster;
        if (!PosixRegularFileManager.CanReadKernelPath(process, path, length,
            (attributes & 0x10) != 0)) return FailPosition(state, ErrorAccessDenied);
        state->LastError = 0;
        uint flags = (uint)(attributes & (0x10 | 0x01 | 0x20));
        return flags == 0 ? 0x80 : flags; // FILE_ATTRIBUTE_NORMAL
    }

    // WIN32_FILE_ATTRIBUTE_DATA: 36 bytes (DWORD attributes, three FILETIMEs,
    // high/low file size). The VFS currently does not expose timestamps, so
    // zero FILETIMEs explicitly indicate missing metadata rather than guessed times.
    internal static long GetAttributesEx(UserProcess* process, DefenderWin32ProcessState* state,
        ulong pathPointer, uint infoLevel, ulong destination, bool wide)
    {
        if (infoLevel != 0 || destination == 0 ||
            !UserAddressSpaceManager.IsMapped(process, destination, 36, true))
            return Fail(state, ErrorInvalidParameter);
        byte* path = stackalloc byte[PathCapacity];
        int length = ReadPath(process, pathPointer, wide, path);
        if (length <= 0) return Fail(state, ErrorInvalidParameter);
        if (!StorageStack.GetFileInfo(path, length, out uint size,
            out uint cluster, out byte attributes)) return Fail(state, ErrorFileNotFound);
        _ = cluster;
        if (!PosixRegularFileManager.CanReadKernelPath(process, path, length, (attributes & 0x10) != 0))
            return Fail(state, ErrorAccessDenied);
        uint flags = (uint)(attributes & (0x10 | 0x01 | 0x20));
        if (flags == 0) flags = 0x80;
        byte* result = stackalloc byte[36];
        for (int index = 0; index < 36; index++) result[index] = 0;
        for (int index = 0; index < 4; index++)
        {
            result[index] = (byte)(flags >> (index * 8));
            result[32 + index] = (byte)(size >> (index * 8));
        }
        if (!UserAddressSpaceManager.WriteUserBytes(process, destination, result, 36))
            return Fail(state, ErrorInvalidParameter);
        state->LastError = 0;
        return 1;
    }

    internal static long MakeDirectory(UserProcess* process, DefenderWin32ProcessState* state,
        ulong pathPointer, bool wide)
    {
        byte* path = stackalloc byte[PathCapacity];
        int length = ReadPath(process, pathPointer, wide, path);
        if (length <= 0) return Fail(state, ErrorInvalidParameter);
        long result = PosixRegularFileManager.CreateDirectoryKernelPath(process,
            path, length, 0);
        state->LastError = result == 0 ? 0U : result == -13 ? ErrorAccessDenied : ErrorInvalidParameter;
        return result == 0 ? 1 : 0;
    }

    internal static long Remove(UserProcess* process, DefenderWin32ProcessState* state,
        ulong pathPointer, bool wide, bool directory)
    {
        byte* path = stackalloc byte[PathCapacity];
        int length = ReadPath(process, pathPointer, wide, path);
        if (length <= 0) return Fail(state, ErrorInvalidParameter);
        // Do not delete an open file or directory. POSIX unlink semantics
        // are not Win32 sharing semantics, so fail closed on active handles.
        if (PosixRegularFileManager.IsPathOpen(path, length))
            return Fail(state, ErrorSharingViolation);
        long result = PosixRegularFileManager.UnlinkKernelPath(process, path,
            length, directory ? 0x200UL : 0UL);
        state->LastError = result == 0 ? 0U :
            result == -2 ? ErrorFileNotFound :
            result == -13 ? ErrorAccessDenied : ErrorInvalidParameter;
        return result == 0 ? 1 : 0;
    }

    internal static void ReleaseProcess(UserProcess* process)
    {
        if (process == null) return;
        s_mutex.Acquire();
        if (s_handles != null)
            for (int index = 0; index < MaximumRecords; index++)
                if (s_handles[index].ProcessId == process->ProcessId)
                    s_handles[index] = default; // descriptor teardown owned by process manager
        s_mutex.Release();
    }

    internal static bool HasOpenHandle(UserProcess* process, ulong handle) => ValidHandle(process, handle);

    private static bool ValidHandle(UserProcess* process, ulong handle)
    {
        if (process == null || handle < HandleBase ||
            handle >= HandleBase + UserProcessLimits.DescriptorCount) return false;
        s_mutex.Acquire();
        bool valid = Find(process, (int)(handle - HandleBase)) != null;
        s_mutex.Release();
        return valid;
    }

    private static HandleRecord* Find(UserProcess* process, int descriptor)
    {
        if (s_handles == null) return null;
        for (int index = 0; index < MaximumRecords; index++)
            if (s_handles[index].ProcessId == process->ProcessId &&
                s_handles[index].Descriptor == descriptor) return &s_handles[index];
        return null;
    }

    private static bool SamePath(HandleRecord* item, byte* path, int length)
    {
        for (int index = 0; index < length; index++)
        {
            byte a = item->Path[index], b = path[index];
            if (a >= 'a' && a <= 'z') a = (byte)(a - 32);
            if (b >= 'a' && b <= 'z') b = (byte)(b - 32);
            if (a != b) return false;
        }
        return true;
    }

    private static int ReadPath(UserProcess* process, ulong address, bool wide, byte* output)
    {
        if (address == 0 || process == null || output == null) return -1;
        byte* raw = stackalloc byte[PathCapacity];
        int size = 0;
        for (; size < PathCapacity; size++)
        {
            byte low;
            if (!UserAddressSpaceManager.ReadUserBytes(process,
                address + (ulong)size * (wide ? 2UL : 1UL), &low, 1)) return -1;
            if (wide)
            {
                byte high;
                if (!UserAddressSpaceManager.ReadUserBytes(process,
                    address + (ulong)size * 2UL + 1UL, &high, 1) || high != 0) return -1;
            }
            if (low == 0) break;
            if (low < 0x20 || low >= 0x7F || low == '"' || low == '<' || low == '>' ||
                low == '|' || low == '?' || low == '*') return -1;
            raw[size] = low;
        }
        if (size == 0 || size == PathCapacity) return -1;
        int start = 0;
        if (size >= 3 && (raw[0] == 'C' || raw[0] == 'c') && raw[1] == ':' &&
            (raw[2] == '\\' || raw[2] == '/')) start = 3;
        int outputLength = 0, segmentStart = 0;
        for (int i = start; i <= size; i++)
        {
            bool separator = i == size || raw[i] == '\\' || raw[i] == '/';
            if (!separator)
            {
                if (raw[i] == ':') return -1;
                if (outputLength >= PathCapacity - 1) return -1;
                output[outputLength++] = raw[i];
                continue;
            }
            int segmentLength = outputLength - segmentStart;
            if (segmentLength <= 0 || (segmentLength == 1 && output[segmentStart] == '.') ||
                (segmentLength == 2 && output[segmentStart] == '.' &&
                    output[segmentStart + 1] == '.')) return -1;
            if (i < size)
            {
                if (outputLength >= PathCapacity - 1) return -1;
                output[outputLength++] = (byte)'/';
                segmentStart = outputLength;
            }
        }
        return outputLength;
    }

    private static long FailCreate(DefenderWin32ProcessState* state, uint error)
    {
        if (state != null) state->LastError = error;
        return -1; // INVALID_HANDLE_VALUE, not NULL
    }

    private static long FailPosition(DefenderWin32ProcessState* state, uint error)
    {
        if (state != null) state->LastError = error;
        return 0xFFFFFFFFL; // INVALID_SET_FILE_POINTER / INVALID_FILE_SIZE
    }

    private static long Fail(DefenderWin32ProcessState* state, uint error)
    {
        if (state != null) state->LastError = error;
        return 0;
    }
}
