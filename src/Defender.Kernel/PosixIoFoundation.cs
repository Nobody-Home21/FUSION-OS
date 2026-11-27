using System;
using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal struct PosixIoVector
{
    internal ulong Base;
    internal ulong Length;
}

[StructLayout(LayoutKind.Sequential)]
internal struct PosixPollDescriptor
{
    internal int Descriptor;
    internal short Events;
    internal short ReturnedEvents;
}

[StructLayout(LayoutKind.Sequential)]
internal struct PosixIoPolicyInfo
{
    internal uint PolicySealed;
    internal uint MaximumVectorCount;
    internal uint MaximumPollDescriptors;
    internal uint MaximumTransferBytes;
    internal ulong BytesRead;
    internal ulong BytesWritten;
    internal uint Operations;
    internal uint Errors;
    internal uint DirectFileRead;
    internal uint DirectFileWrite;
    internal uint NativeAsyncReady;
    internal uint Reserved;
}

internal static unsafe class PosixIoFoundation
{
    internal const int MaximumVectorCount = 16;
    internal const int MaximumPollDescriptors = UserDescriptorTable.DescriptorCount;
    internal const uint AbsoluteMaximumTransferBytes = 64U * 1024U;
    private const short PollInput = 0x001;
    private const short PollOutput = 0x004;
    private const short PollError = 0x008;
    private const short PollHangup = 0x010;
    private const short PollInvalid = 0x020;
    private const short SupportedPollEvents = PollInput | PollOutput;
    private const ulong Tiocgwinsz = 0x5413;
    private const ulong Fionbio = 0x5421;

    internal const bool NativeAsyncReady = false;

    internal static void InitializeProcess(UserProcess* process)
    {
        if (process == null) return;
        process->IoMaximumTransfer = 4096;
        process->IoBytesRead = 0;
        process->IoBytesWritten = 0;
        process->IoOperations = 0;
        process->IoErrors = 0;
        process->IoPolicySealed = 0;
    }

    internal static void SealForRole(UserProcess* process, ChromiumProcessRole role)
    {
        if (process == null) return;
        uint maximum;
        switch (role)
        {
            case ChromiumProcessRole.Browser:
            case ChromiumProcessRole.NetworkService:
            case ChromiumProcessRole.StorageService:
            case ChromiumProcessRole.SecureShellService:
            case ChromiumProcessRole.MediaService:
            case ChromiumProcessRole.LinuxApplication:
            case ChromiumProcessRole.NetworkDiscoveryService:
            case ChromiumProcessRole.FileSharingService:
            case ChromiumProcessRole.FileTransferService:
            case ChromiumProcessRole.PrintService:
            case ChromiumProcessRole.WindowsRuntimeService:
            case ChromiumProcessRole.MacRuntimeService:
            case ChromiumProcessRole.AndroidRuntimeService:
            case ChromiumProcessRole.DarwinRuntimeService:
            case ChromiumProcessRole.CompatibilityService:
            case ChromiumProcessRole.GraphicsRuntimeService:
            case ChromiumProcessRole.AudioRuntimeService:
            case ChromiumProcessRole.CameraRuntimeService:
            case ChromiumProcessRole.UsbRuntimeService:
            case ChromiumProcessRole.EnterpriseIdentityService:
            case ChromiumProcessRole.NativeApplication:
                maximum = AbsoluteMaximumTransferBytes;
                break;
            case ChromiumProcessRole.Utility:
            case ChromiumProcessRole.FontService:
                maximum = 32U * 1024U;
                break;
            default:
                maximum = 16U * 1024U;
                break;
        }
        process->IoMaximumTransfer = maximum;
        process->IoPolicySealed = 1;
    }

    internal static long QueryPolicy(UserProcess* process, ulong destination, ulong capacity)
    {
        if (process == null) return -22;
        if (capacity < (ulong)sizeof(PosixIoPolicyInfo)) return -28;
        PosixIoPolicyInfo info = default;
        info.PolicySealed = process->IoPolicySealed;
        info.MaximumVectorCount = MaximumVectorCount;
        info.MaximumPollDescriptors = MaximumPollDescriptors;
        info.MaximumTransferBytes = process->IoMaximumTransfer;
        info.BytesRead = process->IoBytesRead;
        info.BytesWritten = process->IoBytesWritten;
        info.Operations = process->IoOperations;
        info.Errors = process->IoErrors;
        info.DirectFileRead = ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileRead) ? 1U : 0U;
        info.DirectFileWrite = ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileWrite) ? 1U : 0U;
        info.NativeAsyncReady = NativeAsyncReady ? 1U : 0U;
        return UserMemoryAccess.CopyToUser(process, destination, &info, (nuint)sizeof(PosixIoPolicyInfo))
            ? sizeof(PosixIoPolicyInfo) : -14;
    }

    internal static long ReadVector(UserProcess* process, int descriptor, ulong vectorsPointer, int vectorCount)
    {
        return VectorTransfer(process, descriptor, vectorsPointer, vectorCount, false);
    }

    internal static long WriteVector(UserProcess* process, int descriptor, ulong vectorsPointer, int vectorCount)
    {
        return VectorTransfer(process, descriptor, vectorsPointer, vectorCount, true);
    }

    internal static long PreadVector(UserProcess* process, int descriptor, ulong vectorsPointer,
        int vectorCount, ulong offset, ulong flags)
    {
        if (flags != 0) return Complete(process, -95, false, 0);
        return PositionedVectorTransfer(process, descriptor, vectorsPointer, vectorCount, offset, false);
    }

    internal static long PwriteVector(UserProcess* process, int descriptor, ulong vectorsPointer,
        int vectorCount, ulong offset, ulong flags)
    {
        if (flags != 0) return Complete(process, -95, true, 0);
        return PositionedVectorTransfer(process, descriptor, vectorsPointer, vectorCount, offset, true);
    }

    internal static long Poll(UserProcess* process, ulong descriptorsPointer, ulong descriptorCount,
        long timeoutMilliseconds)
    {
        if (process == null) return -22;
        if (descriptorCount > MaximumPollDescriptors || timeoutMilliseconds < -1 || timeoutMilliseconds > 60000)
            return Complete(process, -22, false, 0);
        if (descriptorCount == 0)
        {
            if (timeoutMilliseconds > 0)
            {
                Kernel.EnableInterrupts();
                Kernel.SleepKernelThread((ulong)(timeoutMilliseconds + 9) / 10UL);
                Kernel.DisableInterrupts();
            }
            return Complete(process, 0, false, 0);
        }
        nuint bytes = (nuint)(descriptorCount * (ulong)sizeof(PosixPollDescriptor));
        if (!UserAddressSpaceManager.IsMapped(process, descriptorsPointer, bytes, true))
            return Complete(process, -14, false, 0);
        PosixPollDescriptor* descriptors = stackalloc PosixPollDescriptor[MaximumPollDescriptors];
        if (!UserMemoryAccess.CopyFromUser(process, descriptors, descriptorsPointer, bytes))
            return Complete(process, -14, false, 0);
        for (int index = 0; index < (int)descriptorCount; index++)
        {
            if ((descriptors[index].Events & ~SupportedPollEvents) != 0)
                return Complete(process, -22, false, 0);
            descriptors[index].ReturnedEvents = 0;
        }

        ulong startTick = Kernel.ClockTicks;
        ulong timeoutTicks = timeoutMilliseconds < 0 ? 0 : ((ulong)timeoutMilliseconds + 9UL) / 10UL;
        while (true)
        {
            int readyCount = 0;
            for (int index = 0; index < (int)descriptorCount; index++)
            {
                PosixPollDescriptor* item = &descriptors[index];
                uint ready = PosixEventMultiplexer.QueryReadyEvents(process, item->Descriptor);
                short returned = 0;
                if (ready == 0xFFFFFFFFU) returned = PollInvalid;
                else
                {
                    if ((item->Events & PollInput) != 0 && (ready & 0x001U) != 0) returned |= PollInput;
                    if ((item->Events & PollOutput) != 0 && (ready & 0x004U) != 0) returned |= PollOutput;
                    if ((ready & 0x008U) != 0) returned |= PollError;
                    if ((ready & 0x010U) != 0) returned |= PollHangup;
                }
                item->ReturnedEvents = returned;
                if (returned != 0) readyCount++;
            }
            if (readyCount != 0 || timeoutMilliseconds == 0)
            {
                if (!UserMemoryAccess.CopyToUser(process, descriptorsPointer, descriptors, bytes))
                    return Complete(process, -14, false, 0);
                return Complete(process, readyCount, false, 0);
            }
            if (timeoutMilliseconds > 0 && Kernel.ClockTicks - startTick >= timeoutTicks)
            {
                if (!UserMemoryAccess.CopyToUser(process, descriptorsPointer, descriptors, bytes))
                    return Complete(process, -14, false, 0);
                return Complete(process, 0, false, 0);
            }
            NetworkStack.Poll();
            Kernel.EnableInterrupts();
            Kernel.SleepKernelThread(1);
            Kernel.DisableInterrupts();
        }
    }

    internal static long Ppoll(UserProcess* process, ulong descriptorsPointer, ulong descriptorCount,
        ulong timeoutPointer, ulong signalMaskPointer)
    {
        if (signalMaskPointer != 0) return Complete(process, -95, false, 0);
        long timeout = -1;
        if (timeoutPointer != 0)
        {
            PosixTimespec value;
            if (!UserMemoryAccess.CopyFromUser(process, &value, timeoutPointer, (nuint)sizeof(PosixTimespec)))
                return Complete(process, -14, false, 0);
            if (value.Seconds < 0 || value.Nanoseconds < 0 || value.Nanoseconds >= 1000000000L ||
                value.Seconds > 60) return Complete(process, -22, false, 0);
            timeout = value.Seconds * 1000L + (value.Nanoseconds + 999999L) / 1000000L;
        }
        return Poll(process, descriptorsPointer, descriptorCount, timeout);
    }

    internal static long Ioctl(UserProcess* process, int descriptor, ulong request, ulong argumentPointer)
    {
        if (process == null || descriptor < 0 || descriptor >= UserDescriptorTable.DescriptorCount ||
            !UserDescriptorTable.IsOpen(process, descriptor)) return Complete(process, -9, false, 0);
        long androidResult = AndroidDeviceRuntime.Ioctl(process, descriptor, request, argumentPointer,
            out bool androidHandled);
        if (androidHandled) return Complete(process, androidResult, false, 0);
        if (request == Tiocgwinsz)
        {
            if (descriptor != 0 && descriptor != 1 && descriptor != 2)
                return Complete(process, -25, false, 0);
            ushort* window = stackalloc ushort[4];
            window[0] = 25;
            window[1] = 80;
            window[2] = 0;
            window[3] = 0;
            long result = UserMemoryAccess.CopyToUser(process, argumentPointer, window, 8) ? 0 : -14;
            return Complete(process, result, false, 0);
        }
        if (request == Fionbio)
        {
            int enabled;
            if (!UserMemoryAccess.CopyFromUser(process, &enabled, argumentPointer, 4))
                return Complete(process, -14, false, 0);
            ushort current = UserDescriptorTable.GetOpenFlags(process, descriptor);
            if (enabled != 0) current |= 0x0800; else current = (ushort)(current & ~0x0800);
            long result = UserDescriptorTable.SetOpenFlags(process, descriptor, current) ? 0 : -9;
            return Complete(process, result, false, 0);
        }
        return Complete(process, -25, false, 0);
    }

    internal static long RecordReadResult(UserProcess* process, long result)
    {
        return Complete(process, result, false, result > 0 ? (ulong)result : 0);
    }

    internal static long RecordWriteResult(UserProcess* process, long result)
    {
        return Complete(process, result, true, result > 0 ? (ulong)result : 0);
    }

    internal static long RecordControlResult(UserProcess* process, long result)
    {
        if (result < 0) AccountError(process); else if (process != null) process->IoOperations++;
        return result;
    }

    internal static void AccountRead(UserProcess* process, ulong count)
    {
        if (process == null) return;
        process->IoOperations++;
        process->IoBytesRead += count;
    }

    internal static void AccountWrite(UserProcess* process, ulong count)
    {
        if (process == null) return;
        process->IoOperations++;
        process->IoBytesWritten += count;
    }

    internal static void AccountError(UserProcess* process)
    {
        if (process == null) return;
        process->IoOperations++;
        process->IoErrors++;
    }

    private static long VectorTransfer(UserProcess* process, int descriptor, ulong vectorsPointer,
        int vectorCount, bool write)
    {
        PosixIoVector* vectors = stackalloc PosixIoVector[MaximumVectorCount];
        long validation = LoadVectors(process, vectorsPointer, vectorCount, write, vectors, out ulong total);
        if (validation < 0) return Complete(process, validation, write, 0);
        if (total == 0) return Complete(process, 0, write, 0);
        long completed = 0;
        for (int index = 0; index < vectorCount; index++)
        {
            ulong length = vectors[index].Length;
            if (length == 0) continue;
            long result = write
                ? PosixCompatibility.Write(process, (ulong)descriptor, vectors[index].Base, length)
                : PosixCompatibility.Read(process, (ulong)descriptor, vectors[index].Base, length);
            if (result < 0) return completed != 0 ? Complete(process, completed, write, (ulong)completed) :
                Complete(process, result, write, 0);
            completed += result;
            if ((ulong)result < length) break;
        }
        return Complete(process, completed, write, (ulong)completed);
    }

    private static long PositionedVectorTransfer(UserProcess* process, int descriptor, ulong vectorsPointer,
        int vectorCount, ulong offset, bool write)
    {
        PosixIoVector* vectors = stackalloc PosixIoVector[MaximumVectorCount];
        long validation = LoadVectors(process, vectorsPointer, vectorCount, write, vectors, out ulong total);
        if (validation < 0) return Complete(process, validation, write, 0);
        if (total == 0) return Complete(process, 0, write, 0);
        long completed = 0;
        for (int index = 0; index < vectorCount; index++)
        {
            ulong length = vectors[index].Length;
            if (length == 0) continue;
            ulong completedOffset = (ulong)completed;
            if (completedOffset > ulong.MaxValue - offset)
                return completed != 0 ? Complete(process, completed, write, completedOffset) :
                    Complete(process, -75, write, 0);
            ulong currentOffset = offset + completedOffset;
            long result = write
                ? PosixRegularFileManager.Pwrite(process, descriptor, vectors[index].Base, length,
                    currentOffset)
                : PosixRegularFileManager.Pread(process, descriptor, vectors[index].Base, length,
                    currentOffset);
            if (result < 0) return completed != 0 ? Complete(process, completed, write, (ulong)completed) :
                Complete(process, result, write, 0);
            completed += result;
            if ((ulong)result < length) break;
        }
        return Complete(process, completed, write, (ulong)completed);
    }

    private static long LoadVectors(UserProcess* process, ulong pointer, int count, bool write,
        PosixIoVector* vectors, out ulong total)
    {
        total = 0;
        if (process == null || count < 0 || count > MaximumVectorCount) return -22;
        if (count == 0) return 0;
        nuint bytes = (nuint)(count * sizeof(PosixIoVector));
        if (!UserMemoryAccess.CopyFromUser(process, vectors, pointer, bytes)) return -14;
        uint maximum = process->IoMaximumTransfer == 0 ? 4096U : process->IoMaximumTransfer;
        for (int index = 0; index < count; index++)
        {
            ulong length = vectors[index].Length;
            if (length > maximum || total > maximum - length) return -22;
            if (length != 0 && !UserAddressSpaceManager.IsMapped(process, vectors[index].Base,
                (nuint)length, !write)) return -14;
            total += length;
        }
        return 0;
    }

    private static long Complete(UserProcess* process, long result, bool write, ulong transferred)
    {
        if (result < 0) AccountError(process);
        else if (write) AccountWrite(process, transferred);
        else AccountRead(process, transferred);
        return result;
    }
}

internal static unsafe class PosixRegularFileManager
{
    internal const int MaximumOpenObjects = 96;
    internal const int MaximumPathBytes = 192;
    private const int MaximumTransferChunk = 4096;
    private const int AtCurrentWorkingDirectory = -100;
    private const ulong OpenReadOnly = 0x0;
    private const ulong OpenAccessMode = 0x3;
    private const ulong OpenWriteOnly = 0x1;
    private const ulong OpenReadWrite = 0x2;
    private const ulong OpenCreate = 0x40;
    private const ulong OpenExclusive = 0x80;
    private const ulong OpenTruncate = 0x200;
    private const ulong OpenAppend = 0x400;
    private const ulong OpenNonBlocking = 0x800;
    private const ulong OpenDirectory = 0x10000;
    private const ulong OpenCloseOnExec = 0x80000;
    private const ulong SupportedOpenFlags = OpenAccessMode | OpenCreate | OpenExclusive |
        OpenTruncate | OpenAppend | OpenNonBlocking | OpenDirectory | OpenCloseOnExec;

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct FileObject
    {
        internal byte Used;
        internal byte Directory;
        internal byte AccessMode;
        internal byte Append;
        internal ushort References;
        internal ushort PathLength;
        internal int OwnerProcessId;
        internal uint Size;
        internal ulong Offset;
        internal fixed byte Path[MaximumPathBytes];
    }

    private static FileObject* s_objects;
    private static SpinLock s_guard;
    private static KernelMutex s_fileIoMutex;

    internal static long OpenAt(UserProcess* process, long directoryDescriptor, ulong pathPointer,
        ulong flags, ulong mode)
    {
        _ = mode;
        long validation = ValidateOpenRequest(process, flags, out byte accessMode);
        if (validation < 0) return validation;
        byte* raw = stackalloc byte[MaximumPathBytes];
        int rawLength = CopyUserPath(process, pathPointer, raw);
        if (rawLength < 0) return rawLength;
        byte* normalized = stackalloc byte[MaximumPathBytes];
        int normalizedLength = NormalizePath(process, directoryDescriptor, raw, rawLength, normalized);
        if (normalizedLength < 0) return normalizedLength;
        return OpenNormalized(process, normalized, normalizedLength, flags, accessMode);
    }

    internal static long OpenKernelPath(UserProcess* process, byte* normalized,
        int normalizedLength, ulong flags, ulong mode)
    {
        _ = mode;
        long validation = ValidateOpenRequest(process, flags, out byte accessMode);
        if (validation < 0) return validation;
        if (normalized == null || normalizedLength <= 0 || normalizedLength >= MaximumPathBytes)
            return -36;
        return OpenNormalized(process, normalized, normalizedLength, flags, accessMode);
    }

    private static long ValidateOpenRequest(UserProcess* process, ulong flags, out byte accessMode)
    {
        accessMode = 0;
        if (process == null) return -22;
        if ((flags & ~SupportedOpenFlags) != 0) return -95;
        accessMode = (byte)(flags & OpenAccessMode);
        if (accessMode > OpenReadWrite) return -22;
        if ((flags & OpenExclusive) != 0 && (flags & OpenCreate) == 0) return -22;
        if ((flags & OpenTruncate) != 0 && accessMode == OpenReadOnly) return -22;
        if ((accessMode == 0 || accessMode == OpenReadWrite) &&
            !ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileRead)) return -13;
        if ((accessMode == OpenWriteOnly || accessMode == OpenReadWrite) &&
            !ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileWrite)) return -13;
        if ((flags & (OpenCreate | OpenTruncate)) != 0 &&
            !ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileWrite)) return -13;
        return StorageStack.IsMounted ? 0 : -19;
    }

    private static long OpenNormalized(UserProcess* process, byte* normalized,
        int normalizedLength, ulong flags, byte accessMode)
    {
        uint size = 0;
        uint cluster = 0;
        byte attributes = 0;
        bool isRoot = normalizedLength == 0;
        bool exists = isRoot || StorageStack.GetFileInfo(normalized, normalizedLength,
            out size, out cluster, out attributes);
        _ = cluster;
        bool create = (flags & OpenCreate) != 0;
        bool truncate = (flags & OpenTruncate) != 0;
        bool exclusive = (flags & OpenExclusive) != 0;
        if (exists && create && exclusive) return -17;
        if (!exists && !create) return -2;
        if (!exists)
        {
            if ((flags & OpenDirectory) != 0 || normalizedLength == 0) return -2;
            if (!IsPathAllowed(process, normalized, normalizedLength, (byte)OpenWriteOnly, false)) return -13;
            s_fileIoMutex.Acquire();
            StorageOperationResult created = StorageStack.CreateFile(normalized, normalizedLength,
                null, 0, false);
            s_fileIoMutex.Release();
            if (created != StorageOperationResult.Success) return MapStorageError(created);
            exists = true;
            size = 0;
            attributes = 0x20;
        }
        bool directory = isRoot || (attributes & 0x10) != 0;
        if ((flags & OpenDirectory) != 0 && !directory) return -20;
        if (directory && (accessMode != 0 || truncate)) return -21;
        byte policyAccess = truncate ? (byte)OpenWriteOnly : accessMode;
        if (!IsPathAllowed(process, normalized, normalizedLength, policyAccess, directory)) return -13;
        if (truncate && !directory && size != 0)
        {
            s_fileIoMutex.Acquire();
            StorageOperationResult resized = StorageStack.ResizeFile(normalized, normalizedLength, 0);
            s_fileIoMutex.Release();
            if (resized != StorageOperationResult.Success) return MapStorageError(resized);
            size = 0;
        }

        EnsureStorage();
        if (s_objects == null) return -12;
        s_guard.Enter();
        int slot = -1;
        for (int index = 0; index < MaximumOpenObjects; index++)
        {
            if (s_objects[index].Used == 0) { slot = index; break; }
        }
        if (slot < 0)
        {
            s_guard.Exit();
            return -24;
        }
        FileObject* item = &s_objects[slot];
        *item = default;
        item->Used = 1;
        item->Directory = directory ? (byte)1 : (byte)0;
        item->AccessMode = accessMode;
        item->Append = (flags & OpenAppend) != 0 ? (byte)1 : (byte)0;
        item->References = 1;
        item->PathLength = (ushort)normalizedLength;
        item->OwnerProcessId = process->ProcessId;
        item->Size = size;
        item->Offset = item->Append != 0 ? size : 0;
        for (int index = 0; index < normalizedLength; index++) item->Path[index] = normalized[index];
        s_guard.Exit();

        int descriptor = UserDescriptorTable.AllocateSpecial(process,
            UserDescriptorTable.RegularFileFlag, (uint)slot);
        if (descriptor < 0)
        {
            s_guard.Enter();
            *item = default;
            s_guard.Exit();
            return descriptor;
        }
        UserDescriptorTable.ApplyLinuxFlags(process, descriptor, flags);
        return descriptor;
    }

    internal static long Read(UserProcess* process, int descriptor, ulong destination, ulong length)
    {
        if (!TryResolve(process, descriptor, out FileObject* item)) return -9;
        s_fileIoMutex.Acquire();
        RefreshMetadata(item);
        long result = ReadAtLocked(process, item, destination, length, item->Offset);
        if (result > 0) item->Offset += (ulong)result;
        s_fileIoMutex.Release();
        return result;
    }

    internal static long Write(UserProcess* process, int descriptor, ulong source, ulong length)
    {
        if (!TryResolve(process, descriptor, out FileObject* item)) return -9;
        s_fileIoMutex.Acquire();
        RefreshMetadata(item);
        ulong start = item->Append != 0 ? item->Size : item->Offset;
        long result = WriteAtLocked(process, item, source, length, start);
        if (result > 0) item->Offset = start + (ulong)result;
        s_fileIoMutex.Release();
        return result;
    }

    internal static long Pread(UserProcess* process, int descriptor, ulong destination, ulong length, ulong offset)
    {
        if (!TryResolve(process, descriptor, out FileObject* item)) return -9;
        s_fileIoMutex.Acquire();
        RefreshMetadata(item);
        long result = ReadAtLocked(process, item, destination, length, offset);
        s_fileIoMutex.Release();
        return result;
    }

    internal static long Pwrite(UserProcess* process, int descriptor, ulong source, ulong length, ulong offset)
    {
        if (!TryResolve(process, descriptor, out FileObject* item)) return -9;
        s_fileIoMutex.Acquire();
        RefreshMetadata(item);
        long result = WriteAtLocked(process, item, source, length, offset);
        s_fileIoMutex.Release();
        return result;
    }

    internal static long Seek(UserProcess* process, int descriptor, long offset, int origin)
    {
        if (!TryResolve(process, descriptor, out FileObject* item)) return -9;
        s_fileIoMutex.Acquire();
        RefreshMetadata(item);
        if (item->Directory != 0 && origin != 0) { s_fileIoMutex.Release(); return -22; }
        long basis;
        if (origin == 0) basis = 0;
        else if (origin == 1) basis = item->Offset > 0x7FFFFFFFFFFFFFFFUL ? long.MaxValue : (long)item->Offset;
        else if (origin == 2) basis = item->Size;
        else { s_fileIoMutex.Release(); return -22; }
        if (offset > 0 && basis > long.MaxValue - offset) { s_fileIoMutex.Release(); return -75; }
        if (offset < 0 && basis < -offset) { s_fileIoMutex.Release(); return -22; }
        long target = basis + offset;
        if (target < 0 || (ulong)target > uint.MaxValue) { s_fileIoMutex.Release(); return -75; }
        item->Offset = (ulong)target;
        s_fileIoMutex.Release();
        return target;
    }

    internal static long GetDirectoryEntries(UserProcess* process, int descriptor, ulong destination,
        ulong capacity)
    {
        if (!TryResolve(process, descriptor, out FileObject* item)) return -9;
        if (item->Directory == 0) return -20;
        if (capacity < 24) return -22;
        if (capacity > 4096) capacity = 4096;
        if (!UserAddressSpaceManager.IsMapped(process, destination, (nuint)capacity, true)) return -14;
        StorageDirectoryEntry* entries = stackalloc StorageDirectoryEntry[32];
        int start = item->Offset > int.MaxValue ? int.MaxValue : (int)item->Offset;
        bool listed;
        int count, total;
        { byte* path = item->Path; listed = StorageStack.ListDirectoryPage(path, item->PathLength,
            entries, 32, start, out count, out total, out _); }
        if (!listed) return -5;
        if (start >= total) return 0;
        byte* output = stackalloc byte[4096];
        int written = 0;
        int index = 0;
        while (index < count)
        {
            int nameLength = 0;
            while (nameLength < 63 && entries[index].Name[nameLength] != 0) nameLength++;
            int recordLength = Align8(20 + nameLength);
            if (written + recordLength > (int)capacity) break;
            byte* record = output + written;
            for (int clear = 0; clear < recordLength; clear++) record[clear] = 0;
            ulong inode = entries[index].FirstCluster == 0 ? (ulong)(start + index + 1) : entries[index].FirstCluster;
            Write64(record, inode);
            Write64(record + 8, (ulong)(start + index + 1));
            Write16(record + 16, (ushort)recordLength);
            record[18] = (entries[index].Attributes & 0x10) != 0 ? (byte)4 : (byte)8;
            for (int name = 0; name < nameLength; name++) record[19 + name] = entries[index].Name[name];
            record[19 + nameLength] = 0;
            written += recordLength;
            index++;
        }
        if (written == 0) return -22;
        if (!UserMemoryAccess.CopyToUser(process, destination, output, (nuint)written)) return -14;
        item->Offset = (ulong)(start + index);
        return written;
    }

    internal static long Fstat(UserProcess* process, int descriptor, ulong destination)
    {
        if (!TryResolve(process, descriptor, out FileObject* item)) return -9;
        s_fileIoMutex.Acquire();
        RefreshMetadata(item);
        long result = WriteStat(process, destination, item->Directory != 0, item->Size,
            item->AccessMode != 0 && StorageStack.IsWritable);
        s_fileIoMutex.Release();
        return result;
    }

    internal static bool TryGetMetadata(UserProcess* process, int descriptor,
        out bool directory, out ulong size, out bool writable)
    {
        directory = false; size = 0; writable = false;
        if (!TryResolve(process, descriptor, out FileObject* item)) return false;
        s_fileIoMutex.Acquire();
        RefreshMetadata(item);
        directory = item->Directory != 0;
        size = item->Size;
        writable = item->AccessMode != 0 && StorageStack.IsWritable;
        s_fileIoMutex.Release();
        return true;
    }

    internal static long CopyDescriptorPath(UserProcess* process, int descriptor,
        ulong destination, ulong capacity)
    {
        if (capacity == 0 || !TryResolve(process, descriptor, out FileObject* item)) return -9;
        int count = item->PathLength;
        if ((ulong)count > capacity) count = (int)capacity;
        return UserMemoryAccess.CopyToUser(process, destination, item->Path, (nuint)count)
            ? count : -14;
    }

    internal static long FstatAt(UserProcess* process, long directoryDescriptor, ulong pathPointer,
        ulong destination, ulong flags)
    {
        const ulong AtSymlinkNoFollow = 0x100;
        if ((flags & ~AtSymlinkNoFollow) != 0) return -22;
        if (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileRead)) return -13;
        byte* raw = stackalloc byte[MaximumPathBytes];
        int rawLength = CopyUserPath(process, pathPointer, raw);
        if (rawLength < 0) return rawLength;
        byte* normalized = stackalloc byte[MaximumPathBytes];
        int normalizedLength = NormalizePath(process, directoryDescriptor, raw, rawLength, normalized);
        if (normalizedLength < 0) return normalizedLength;
        if (normalizedLength == 0)
            return IsPathAllowed(process, normalized, 0, 0, true)
                ? WriteStat(process, destination, true, 0, false) : -13;
        if (!StorageStack.GetFileInfo(normalized, normalizedLength, out uint size, out uint cluster,
            out byte attributes)) return -2;
        _ = cluster;
        bool directory = (attributes & 0x10) != 0;
        if (!IsPathAllowed(process, normalized, normalizedLength, 0, directory)) return -13;
        return WriteStat(process, destination, directory, size,
            ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileWrite) && StorageStack.IsWritable);
    }

    internal static long AccessAt(UserProcess* process, long directoryDescriptor, ulong pathPointer,
        ulong mode, ulong flags)
    {
        if (flags != 0 || (mode & ~7UL) != 0) return -22;
        byte* raw = stackalloc byte[MaximumPathBytes];
        int rawLength = CopyUserPath(process, pathPointer, raw);
        if (rawLength < 0) return rawLength;
        byte* normalized = stackalloc byte[MaximumPathBytes];
        int normalizedLength = NormalizePath(process, directoryDescriptor, raw, rawLength, normalized);
        if (normalizedLength < 0) return normalizedLength;
        bool directory = normalizedLength == 0;
        if (normalizedLength != 0)
        {
            if (!StorageStack.GetFileInfo(normalized, normalizedLength,
                out uint size, out uint cluster, out byte attributes)) return -2;
            _ = size;
            _ = cluster;
            directory = (attributes & 0x10) != 0;
        }
        byte requestedAccess = (mode & 2UL) != 0 ? (byte)OpenWriteOnly : (byte)0;
        if (!IsPathAllowed(process, normalized, normalizedLength, requestedAccess, directory)) return -13;
        if ((mode & 4UL) != 0 && !ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileRead)) return -13;
        if ((mode & 2UL) != 0 && (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileWrite) ||
            !StorageStack.IsWritable)) return -13;
        if ((mode & 1UL) != 0) return -13;
        return 0;
    }

    internal static long Duplicate(UserProcess* process, int sourceDescriptor, int minimumDescriptor,
        int exactDescriptor, bool closeOnExec, bool rejectSame)
    {
        if (!UserDescriptorTable.TryGetSpecial(process, sourceDescriptor, UserDescriptorTable.RegularFileFlag,
            out uint rawHandle)) return -9;
        if (minimumDescriptor < 0 || minimumDescriptor >= UserDescriptorTable.DescriptorCount) return -22;
        int target = exactDescriptor;
        if (target >= 0)
        {
            if (target >= UserDescriptorTable.DescriptorCount) return -9;
            if (target == sourceDescriptor) return rejectSame ? -22 : sourceDescriptor;
            if (target < 3) return -9;
            if (UserDescriptorTable.IsOpen(process, target)) UserDescriptorTable.Close(process, target);
        }
        else
        {
            target = UserDescriptorTable.FindFreeDescriptor(process, minimumDescriptor);
            if (target < 0) return target;
        }
        if (!AddReference((int)rawHandle)) return -9;
        int allocated = UserDescriptorTable.AllocateSpecialAt(process, target,
            UserDescriptorTable.RegularFileFlag, rawHandle);
        if (allocated < 0)
        {
            ReleaseReference((int)rawHandle);
            return allocated;
        }
        ushort openFlags = UserDescriptorTable.GetOpenFlags(process, sourceDescriptor);
        UserDescriptorTable.SetOpenFlags(process, target, openFlags);
        UserDescriptorTable.SetDescriptorFlags(process, target, closeOnExec ? 1UL : 0UL);
        return target;
    }

    internal static bool CloneToProcess(UserProcess* source, UserProcess* destination,
        int sourceDescriptor, int destinationDescriptor)
    {
        if (source == null || destination == null || destinationDescriptor < 3 ||
            destinationDescriptor >= UserDescriptorTable.DescriptorCount) return false;
        if (!UserDescriptorTable.TryGetSpecial(source, sourceDescriptor,
            UserDescriptorTable.RegularFileFlag, out uint rawHandle) ||
            !AddReference((int)rawHandle)) return false;
        int allocated = UserDescriptorTable.AllocateSpecialAt(destination, destinationDescriptor,
            UserDescriptorTable.RegularFileFlag, rawHandle);
        if (allocated < 0)
        {
            ReleaseReference((int)rawHandle);
            return false;
        }
        return true;
    }

    internal static long ReadKernelRange(UserProcess* process, int descriptor, ulong offset,
        byte* destination, int capacity)
    {
        if (destination == null || capacity < 0) return -22;
        if (!TryResolve(process, descriptor, out FileObject* item)) return -9;
        if (item->Directory != 0 || item->AccessMode == OpenWriteOnly) return -9;
        if (offset >= item->Size || capacity == 0) return 0;
        int requested = capacity;
        ulong available = item->Size - offset;
        if ((ulong)requested > available) requested = (int)available;
        int completed = 0;
        byte* path = item->Path;
        while (completed < requested)
        {
            int chunk = requested - completed > MaximumTransferChunk
                ? MaximumTransferChunk : requested - completed;
            if (!StorageStack.ReadFileRange(path, item->PathLength,
                (uint)(offset + (ulong)completed), destination + completed, chunk, out int read))
                return completed == 0 ? -5 : completed;
            if (read <= 0) break;
            completed += read;
            if (read < chunk) break;
        }
        return completed;
    }

    internal static long Sync(UserProcess* process, int descriptor)
    {
        if (!TryResolve(process, descriptor, out FileObject* item)) return -9;
        _ = item;
        // FAT32 writes currently reach the VirtIO block device synchronously;
        // there is no deferred page cache to flush.
        return 0;
    }

    internal static bool IsReadable(UserProcess* process, int descriptor)
    {
        if (!TryResolve(process, descriptor, out FileObject* item)) return false;
        return item->Directory == 0 ? item->AccessMode != OpenWriteOnly : true;
    }

    internal static bool IsWritable(UserProcess* process, int descriptor)
    {
        if (!TryResolve(process, descriptor, out FileObject* item)) return false;
        return item->Directory == 0 && item->AccessMode != 0 && StorageStack.IsWritable;
    }

    internal static bool CanRetain(UserProcess* process, uint handle)
    {
        FileObject* item = Get((int)handle);
        if (item == null || process == null) return false;
        if (item->AccessMode == 0)
            return ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileRead);
        if (item->AccessMode == OpenWriteOnly)
            return ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileWrite);
        return ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileRead) &&
            ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileWrite);
    }

    internal static bool Close(UserProcess* process, uint handle)
    {
        if (process == null || Get((int)handle) == null) return false;
        ReleaseReference((int)handle);
        return true;
    }

    internal static void ReleaseProcess(int processId)
    {
        _ = processId;
        // File-object references are owned by descriptors and pending SCM_RIGHTS
        // messages. UserDescriptorTable.CloseAll releases the process references.
    }

    private static long ReadAtLocked(UserProcess* process, FileObject* item, ulong destination, ulong length,
        ulong offset)
    {
        if (item->Directory != 0) return -21;
        if (item->AccessMode == OpenWriteOnly) return -9;
        if (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileRead)) return -13;
        uint maximum = process->IoMaximumTransfer == 0 ? 4096U : process->IoMaximumTransfer;
        if (length > maximum) return -22;
        if (length == 0) return 0;
        if (offset > uint.MaxValue) return -75;
        if (!UserAddressSpaceManager.IsMapped(process, destination, (nuint)length, true)) return -14;
        if (offset >= item->Size) return 0;
        ulong available = item->Size - offset;
        if (length > available) length = available;
        byte* buffer = stackalloc byte[MaximumTransferChunk];
        ulong completed = 0;
        { byte* path = item->Path; {
            while (completed < length)
            {
                int chunk = (int)(length - completed > MaximumTransferChunk
                    ? MaximumTransferChunk : length - completed);
                if (!StorageStack.ReadFileRange(path, item->PathLength, (uint)(offset + completed),
                    buffer, chunk, out int read)) return completed == 0 ? -5 : (long)completed;
                if (read == 0) break;
                if (!UserMemoryAccess.CopyToUser(process, destination + completed, buffer, (nuint)read))
                    return completed == 0 ? -14 : (long)completed;
                completed += (ulong)read;
                if (read < chunk) break;
            }
        } }
        return (long)completed;
    }

    private static long WriteAtLocked(UserProcess* process, FileObject* item, ulong source, ulong length,
        ulong offset)
    {
        if (item->Directory != 0) return -21;
        if (item->AccessMode == 0) return -9;
        if (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileWrite) ||
            !StorageStack.IsWritable) return -13;
        uint maximum = process->IoMaximumTransfer == 0 ? 4096U : process->IoMaximumTransfer;
        if (length > maximum) return -22;
        if (length == 0) return 0;
        if (offset > uint.MaxValue || length > uint.MaxValue - offset) return -75;
        if (!UserAddressSpaceManager.IsMapped(process, source, (nuint)length, false)) return -14;
        byte* buffer = stackalloc byte[MaximumTransferChunk];
        ulong completed = 0;
        { byte* path = item->Path; {
            while (completed < length)
            {
                int chunk = (int)(length - completed > MaximumTransferChunk
                    ? MaximumTransferChunk : length - completed);
                if (!UserMemoryAccess.CopyFromUser(process, buffer, source + completed, (nuint)chunk))
                    return completed == 0 ? -14 : (long)completed;
                ulong chunkEnd = offset + completed + (ulong)chunk;
                if (chunkEnd > item->Size)
                {
                    StorageOperationResult resized = StorageStack.ResizeFile(path, item->PathLength,
                        (uint)chunkEnd);
                    if (resized != StorageOperationResult.Success)
                        return completed == 0 ? MapStorageError(resized) : (long)completed;
                    item->Size = (uint)chunkEnd;
                }
                if (!StorageStack.WriteFileRange(path, item->PathLength, (uint)(offset + completed),
                    buffer, chunk, out int written)) return completed == 0 ? -5 : (long)completed;
                if (written == 0) break;
                completed += (ulong)written;
                if (written < chunk) break;
            }
        } }
        return (long)completed;
    }

    internal static long Truncate(UserProcess* process, int descriptor, ulong length)
    {
        if (!TryResolve(process, descriptor, out FileObject* item)) return -9;
        if (length > uint.MaxValue) return -75;
        if (item->Directory != 0 || item->AccessMode == OpenReadOnly) return -22;
        if (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileWrite) ||
            !StorageStack.IsWritable) return -13;
        s_fileIoMutex.Acquire();
        byte* path = item->Path;
        StorageOperationResult result = StorageStack.ResizeFile(path, item->PathLength, (uint)length);
        if (result == StorageOperationResult.Success)
        {
            item->Size = (uint)length;
            if (item->Offset > length) item->Offset = length;
        }
        s_fileIoMutex.Release();
        return result == StorageOperationResult.Success ? 0 : MapStorageError(result);
    }

    internal static long TruncateAt(UserProcess* process, long directoryDescriptor,
        ulong pathPointer, ulong length)
    {
        if (length > uint.MaxValue) return -75;
        long descriptor = OpenAt(process, directoryDescriptor, pathPointer, OpenWriteOnly, 0);
        if (descriptor < 0) return descriptor;
        long result = Truncate(process, (int)descriptor, length);
        UserDescriptorTable.Close(process, (int)descriptor);
        return result;
    }

    internal static long TruncateKernelPath(UserProcess* process, byte* normalized,
        int normalizedLength, ulong length)
    {
        if (length > uint.MaxValue) return -75;
        long descriptor = OpenKernelPath(process, normalized, normalizedLength, OpenWriteOnly, 0);
        if (descriptor < 0) return descriptor;
        long result = Truncate(process, (int)descriptor, length);
        UserDescriptorTable.Close(process, (int)descriptor);
        return result;
    }

    internal static long CreateDirectoryAt(UserProcess* process, long directoryDescriptor,
        ulong pathPointer, ulong mode)
    {
        _ = mode;
        byte* raw = stackalloc byte[MaximumPathBytes];
        int rawLength = CopyUserPath(process, pathPointer, raw);
        if (rawLength < 0) return rawLength;
        byte* normalized = stackalloc byte[MaximumPathBytes];
        int normalizedLength = NormalizePath(process, directoryDescriptor, raw, rawLength, normalized);
        if (normalizedLength < 0) return normalizedLength;
        return CreateDirectoryNormalized(process, normalized, normalizedLength);
    }

    internal static long CreateDirectoryKernelPath(UserProcess* process, byte* normalized,
        int normalizedLength, ulong mode)
    {
        _ = mode;
        return CreateDirectoryNormalized(process, normalized, normalizedLength);
    }

    private static long CreateDirectoryNormalized(UserProcess* process, byte* normalized,
        int normalizedLength)
    {
        if (process == null || normalized == null || normalizedLength <= 0 ||
            normalizedLength >= MaximumPathBytes) return -22;
        if (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileWrite) ||
            !StorageStack.IsWritable) return -13;
        if (!IsPathAllowed(process, normalized, normalizedLength, (byte)OpenWriteOnly, true)) return -13;
        s_fileIoMutex.Acquire();
        StorageOperationResult result = StorageStack.CreateDirectory(normalized, normalizedLength);
        s_fileIoMutex.Release();
        return MapStorageError(result);
    }

    internal static long UnlinkAt(UserProcess* process, long directoryDescriptor,
        ulong pathPointer, ulong flags)
    {
        byte* raw = stackalloc byte[MaximumPathBytes];
        int rawLength = CopyUserPath(process, pathPointer, raw);
        if (rawLength < 0) return rawLength;
        byte* normalized = stackalloc byte[MaximumPathBytes];
        int normalizedLength = NormalizePath(process, directoryDescriptor, raw, rawLength, normalized);
        if (normalizedLength < 0) return normalizedLength;
        return UnlinkNormalized(process, normalized, normalizedLength, flags);
    }

    internal static long UnlinkKernelPath(UserProcess* process, byte* normalized,
        int normalizedLength, ulong flags) =>
        UnlinkNormalized(process, normalized, normalizedLength, flags);

    private static long UnlinkNormalized(UserProcess* process, byte* normalized,
        int normalizedLength, ulong flags)
    {
        const ulong AtRemoveDirectory = 0x200;
        if (process == null || normalized == null || normalizedLength <= 0 ||
            normalizedLength >= MaximumPathBytes || (flags & ~AtRemoveDirectory) != 0) return -22;
        if (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileWrite) ||
            !StorageStack.IsWritable) return -13;
        if (!StorageStack.GetFileInfo(normalized, normalizedLength,
            out uint size, out uint cluster, out byte attributes)) return -2;
        _ = size; _ = cluster;
        bool directory = (attributes & 0x10) != 0;
        if ((flags & AtRemoveDirectory) != 0 && !directory) return -20;
        if ((flags & AtRemoveDirectory) == 0 && directory) return -21;
        if (!IsPathAllowed(process, normalized, normalizedLength, (byte)OpenWriteOnly, directory)) return -13;
        s_fileIoMutex.Acquire();
        StorageOperationResult result = StorageStack.DeletePath(normalized, normalizedLength, false);
        s_fileIoMutex.Release();
        return MapStorageError(result);
    }

    internal static long RenameAt(UserProcess* process, long oldDirectoryDescriptor,
        ulong oldPathPointer, long newDirectoryDescriptor, ulong newPathPointer, ulong flags)
    {
        byte* oldRaw = stackalloc byte[MaximumPathBytes];
        int oldRawLength = CopyUserPath(process, oldPathPointer, oldRaw);
        if (oldRawLength < 0) return oldRawLength;
        byte* newRaw = stackalloc byte[MaximumPathBytes];
        int newRawLength = CopyUserPath(process, newPathPointer, newRaw);
        if (newRawLength < 0) return newRawLength;
        byte* oldNormalized = stackalloc byte[MaximumPathBytes];
        int oldLength = NormalizePath(process, oldDirectoryDescriptor, oldRaw, oldRawLength, oldNormalized);
        if (oldLength < 0) return oldLength;
        byte* newNormalized = stackalloc byte[MaximumPathBytes];
        int newLength = NormalizePath(process, newDirectoryDescriptor, newRaw, newRawLength, newNormalized);
        if (newLength < 0) return newLength;
        return RenameNormalized(process, oldNormalized, oldLength, newNormalized, newLength, flags);
    }

    internal static long RenameKernelPaths(UserProcess* process, byte* oldNormalized,
        int oldLength, byte* newNormalized, int newLength, ulong flags) =>
        RenameNormalized(process, oldNormalized, oldLength, newNormalized, newLength, flags);

    private static long RenameNormalized(UserProcess* process, byte* oldNormalized,
        int oldLength, byte* newNormalized, int newLength, ulong flags)
    {
        const ulong RenameNoReplace = 1;
        if (process == null || oldNormalized == null || newNormalized == null ||
            oldLength <= 0 || newLength <= 0 || oldLength >= MaximumPathBytes ||
            newLength >= MaximumPathBytes || (flags & ~RenameNoReplace) != 0) return -22;
        if (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileWrite) ||
            !StorageStack.IsWritable) return -13;
        if (!StorageStack.GetFileInfo(oldNormalized, oldLength,
            out uint sourceSize, out uint sourceCluster, out byte sourceAttributes)) return -2;
        _ = sourceSize; _ = sourceCluster;
        bool sourceDirectory = (sourceAttributes & 0x10) != 0;
        if (!IsPathAllowed(process, oldNormalized, oldLength, (byte)OpenWriteOnly, sourceDirectory) ||
            !IsPathAllowed(process, newNormalized, newLength, (byte)OpenWriteOnly, sourceDirectory)) return -13;
        if (!SplitDestination(newNormalized, newLength, out byte* newName,
            out int newNameLength, out int parentLength)) return -22;
        bool replace = (flags & RenameNoReplace) == 0;
        s_fileIoMutex.Acquire();
        StorageOperationResult result = StorageStack.MoveAndRenamePath(oldNormalized, oldLength,
            newNormalized, parentLength, newName, newNameLength, replace);
        s_fileIoMutex.Release();
        return MapStorageError(result);
    }

    private static bool SplitDestination(byte* path, int length, out byte* name,
        out int nameLength, out int parentLength)
    {
        name = null; nameLength = 0; parentLength = 0;
        if (path == null || length <= 0) return false;
        int separator = -1;
        for (int index = 0; index < length; index++) if (path[index] == (byte)'/') separator = index;
        parentLength = separator < 0 ? 0 : separator;
        int start = separator + 1;
        nameLength = length - start;
        if (nameLength <= 0) return false;
        name = path + start;
        return true;
    }

    private static void RefreshMetadata(FileObject* item)
    {
        if (item == null || item->Used == 0) return;
        if (item->PathLength == 0)
        {
            item->Directory = 1;
            item->Size = 0;
            return;
        }
        byte* path = item->Path;
        if (!StorageStack.GetFileInfo(path, item->PathLength,
            out uint size, out uint cluster, out byte attributes)) return;
        _ = cluster;
        item->Directory = (attributes & 0x10) != 0 ? (byte)1 : (byte)0;
        item->Size = size;
        if (item->Offset > size && item->Append != 0) item->Offset = size;
    }

    private static long WriteStat(UserProcess* process, ulong destination, bool directory, uint size,
        bool writable)
    {
        byte* value = stackalloc byte[144];
        for (int index = 0; index < 144; index++) value[index] = 0;
        Write64(value + 0, 1);
        Write64(value + 8, size == 0 ? 1UL : size);
        Write64(value + 16, 1);
        uint mode = directory ? 0x4000U | 0x16DU : 0x8000U | (writable ? 0x1B6U : 0x124U);
        Write32(value + 24, mode);
        Write32(value + 28, 1000);
        Write32(value + 32, 1000);
        Write64(value + 48, size);
        Write64(value + 56, 512);
        Write64(value + 64, ((ulong)size + 511UL) / 512UL);
        return UserMemoryAccess.CopyToUser(process, destination, value, 144) ? 0 : -14;
    }

    private static int CopyUserPath(UserProcess* process, ulong pointer, byte* destination)
    {
        if (pointer == 0) return -14;
        for (int index = 0; index < MaximumPathBytes; index++)
        {
            byte value;
            if (!UserMemoryAccess.CopyFromUser(process, &value, pointer + (ulong)index, 1)) return -14;
            if (value == 0) return index == 0 ? -2 : index;
            if (value < 0x20 || value == (byte)'\\') return -22;
            destination[index] = value;
        }
        return -36;
    }

    internal static int NormalizeBrokerReadPath(UserProcess* process, byte* raw, int rawLength,
        byte* destination, int capacity)
    {
        if (process == null || raw == null || destination == null || rawLength <= 0 ||
            rawLength >= MaximumPathBytes || capacity < MaximumPathBytes) return -22;
        for (int index = 0; index < rawLength; index++)
            if (raw[index] < 0x20 || raw[index] == (byte)'\\') return -22;
        int normalizedLength = NormalizePath(process, AtCurrentWorkingDirectory, raw, rawLength, destination);
        if (normalizedLength < 0) return normalizedLength;
        return IsPathAllowed(process, destination, normalizedLength, (byte)OpenReadOnly, false)
            ? normalizedLength : -13;
    }

    private static int NormalizePath(UserProcess* process, long directoryDescriptor, byte* raw,
        int rawLength, byte* destination)
    {
        byte* combined = stackalloc byte[MaximumPathBytes];
        int combinedLength = 0;
        bool absolute = rawLength > 0 && raw[0] == (byte)'/';
        if (!absolute && directoryDescriptor == AtCurrentWorkingDirectory)
        {
            int workingLength = LinuxProcessRuntime.CopyWorkingDirectory(process, combined,
                MaximumPathBytes);
            if (workingLength < 0) return workingLength;
            combinedLength = workingLength;
            if (combinedLength != 0)
            {
                if (combinedLength + 1 >= MaximumPathBytes) return -36;
                combined[combinedLength++] = (byte)'/';
            }
        }
        else if (!absolute)
        {
            if (!TryResolve(process, (int)directoryDescriptor, out FileObject* directory) || directory->Directory == 0)
                return -20;
            if (directory->PathLength != 0)
            {
                if (directory->PathLength + 1 >= MaximumPathBytes) return -36;
                for (int index = 0; index < directory->PathLength; index++) combined[combinedLength++] = directory->Path[index];
                combined[combinedLength++] = (byte)'/';
            }
        }
        for (int index = 0; index < rawLength; index++)
        {
            if (combinedLength >= MaximumPathBytes - 1) return -36;
            combined[combinedLength++] = raw[index];
        }

        int output = 0;
        int cursor = 0;
        while (cursor < combinedLength)
        {
            while (cursor < combinedLength && combined[cursor] == (byte)'/') cursor++;
            if (cursor >= combinedLength) break;
            int start = cursor;
            while (cursor < combinedLength && combined[cursor] != (byte)'/') cursor++;
            int length = cursor - start;
            if (length == 1 && combined[start] == (byte)'.') continue;
            if (length == 2 && combined[start] == (byte)'.' && combined[start + 1] == (byte)'.') return -13;
            if (output != 0) destination[output++] = (byte)'/';
            if (output + length >= MaximumPathBytes) return -36;
            for (int index = 0; index < length; index++) destination[output++] = combined[start + index];
        }
        return output;
    }

    private static bool IsPathAllowed(UserProcess* process, byte* path, int length,
        byte accessMode, bool directory)
    {
        if (process == null || process->PolicySealed == 0 || process->SandboxLocked == 0) return false;
        bool write = accessMode == OpenWriteOnly || accessMode == OpenReadWrite;
        ChromiumProcessRole role = process->SandboxRole;
        if (write)
        {
            if (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileWrite)) return false;
            bool namespaceAllowed;
            switch (role)
            {
                case ChromiumProcessRole.StorageService:
                    namespaceAllowed = HasTopLevel(path, length, "USERS") ||
                        HasTopLevel(path, length, "PUBLIC") || HasTopLevel(path, length, "TEMP");
                    break;
                case ChromiumProcessRole.LinuxApplication:
                    namespaceAllowed = HasTopLevel(path, length, "USERS") ||
                        HasTopLevel(path, length, "PUBLIC") || HasTopLevel(path, length, "TEMP") ||
                        HasTopLevel(path, length, "PROGRAMDATA");
                    break;
                case ChromiumProcessRole.NetworkDiscoveryService:
                    namespaceAllowed = HasTopLevel(path, length, "TEMP") ||
                        HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX/RUN") ||
                        HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX/VAR");
                    break;
                case ChromiumProcessRole.FileSharingService:
                    namespaceAllowed = HasTopLevel(path, length, "SHARES") ||
                        HasTopLevel(path, length, "USERS") || HasTopLevel(path, length, "PUBLIC") ||
                        HasTopLevel(path, length, "TEMP") || HasTopLevel(path, length, "PROGRAMDATA/FILESHARING") ||
                        HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX/RUN") ||
                        HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX/VAR");
                    break;
                case ChromiumProcessRole.FileTransferService:
                    namespaceAllowed = HasTopLevel(path, length, "SHARES") ||
                        HasTopLevel(path, length, "USERS") || HasTopLevel(path, length, "PUBLIC") ||
                        HasTopLevel(path, length, "TEMP") || HasTopLevel(path, length, "PROGRAMDATA/FTP") ||
                        HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX/RUN") ||
                        HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX/VAR");
                    break;
                case ChromiumProcessRole.PrintService:
                    namespaceAllowed = HasTopLevel(path, length, "SPOOL") ||
                        HasTopLevel(path, length, "TEMP") || HasTopLevel(path, length, "PROGRAMDATA/PRINT") ||
                        HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX/ETC/CUPS") ||
                        HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX/RUN") ||
                        HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX/VAR");
                    break;
                case ChromiumProcessRole.UsbRuntimeService:
                    namespaceAllowed = HasTopLevel(path, length, "TEMP") ||
                        HasTopLevel(path, length, "PROGRAMDATA/USB") ||
                        HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX/ETC/USBGUARD/RULES.CONF") ||
                        HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX/RUN") ||
                        HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX/VAR");
                    break;
                case ChromiumProcessRole.EnterpriseIdentityService:
                    namespaceAllowed = HasTopLevel(path, length, "USERS") ||
                        HasTopLevel(path, length, "TEMP") || HasTopLevel(path, length, "PROGRAMDATA/IDENTITY") ||
                        HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX/ETC/KRB5.KEYTAB") ||
                        HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX/ETC/SSSD") ||
                        HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX/RUN") ||
                        HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX/VAR");
                    break;
                case ChromiumProcessRole.NativeApplication:
                    namespaceAllowed = HasTopLevel(path, length, "USERS") ||
                        HasTopLevel(path, length, "PUBLIC") || HasTopLevel(path, length, "TEMP") ||
                        HasTopLevel(path, length, "PROGRAMDATA");
                    break;
                case ChromiumProcessRole.WindowsRuntimeService:
                case ChromiumProcessRole.MacRuntimeService:
                case ChromiumProcessRole.AndroidRuntimeService:
                case ChromiumProcessRole.DarwinRuntimeService:
                case ChromiumProcessRole.CompatibilityService:
                case ChromiumProcessRole.GraphicsRuntimeService:
                case ChromiumProcessRole.AudioRuntimeService:
                case ChromiumProcessRole.CameraRuntimeService:
                    namespaceAllowed = HasTopLevel(path, length, "USERS") ||
                        HasTopLevel(path, length, "PUBLIC") || HasTopLevel(path, length, "TEMP") ||
                        HasTopLevel(path, length, "PROGRAMDATA") || HasTopLevel(path, length, "SHARES") ||
                        HasTopLevel(path, length, "SPOOL") ||
                        HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX/RUN") ||
                        HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX/VAR");
                    break;
                default:
                    namespaceAllowed = false;
                    break;
            }
            return namespaceAllowed && SecurityIdentityFoundation.CanAccessPath(process, path, length, true, directory);
        }
        if (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileRead)) return false;
        if (length == 0) return directory;
        if (!SecurityIdentityFoundation.CanAccessPath(process, path, length, false, directory)) return false;
        switch (role)
        {
            case ChromiumProcessRole.StorageService:
                return true;
            case ChromiumProcessRole.FontService:
                return HasTopLevel(path, length, "FONTS");
            case ChromiumProcessRole.Utility:
                return HasTopLevel(path, length, "USERS") || HasTopLevel(path, length, "PUBLIC") ||
                    HasTopLevel(path, length, "TEMP");
            case ChromiumProcessRole.SecureShellService:
                return HasTopLevel(path, length, "CONFIG/SSH") || HasTopLevel(path, length, "USERS");
            case ChromiumProcessRole.Browser:
                return HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX") ||
                    HasTopLevel(path, length, "SYSTEM/BROWSER/CHROMIUM") ||
                    HasTopLevel(path, length, "FONTS") || HasTopLevel(path, length, "CONFIG") ||
                    HasTopLevel(path, length, "USERS") || HasTopLevel(path, length, "PUBLIC") ||
                    HasTopLevel(path, length, "TEMP");
            case ChromiumProcessRole.Renderer:
            case ChromiumProcessRole.Gpu:
            case ChromiumProcessRole.NetworkService:
                return HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX") ||
                    HasTopLevel(path, length, "SYSTEM/BROWSER/CHROMIUM") ||
                    HasTopLevel(path, length, "FONTS") || HasTopLevel(path, length, "CONFIG") ||
                    HasTopLevel(path, length, "TEMP");
            case ChromiumProcessRole.MediaService:
                return HasTopLevel(path, length, "USERS") || HasTopLevel(path, length, "PUBLIC") ||
                    HasTopLevel(path, length, "TEMP") || HasTopLevel(path, length, "MEDIA") ||
                    HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX");
            case ChromiumProcessRole.LinuxApplication:
                return HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX") ||
                    HasTopLevel(path, length, "FONTS") || HasTopLevel(path, length, "CONFIG") ||
                    HasTopLevel(path, length, "USERS") || HasTopLevel(path, length, "PUBLIC") ||
                    HasTopLevel(path, length, "TEMP") || HasTopLevel(path, length, "PROGRAMDATA") ||
                    HasTopLevel(path, length, "SHARES") || HasTopLevel(path, length, "SPOOL");
            case ChromiumProcessRole.NetworkDiscoveryService:
                return HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX") ||
                    HasTopLevel(path, length, "CONFIG") || HasTopLevel(path, length, "TEMP");
            case ChromiumProcessRole.FileSharingService:
                return HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX") ||
                    HasTopLevel(path, length, "CONFIG") || HasTopLevel(path, length, "SHARES") ||
                    HasTopLevel(path, length, "USERS") || HasTopLevel(path, length, "PUBLIC") ||
                    HasTopLevel(path, length, "TEMP") || HasTopLevel(path, length, "PROGRAMDATA/FILESHARING");
            case ChromiumProcessRole.FileTransferService:
                return HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX") ||
                    HasTopLevel(path, length, "CONFIG") || HasTopLevel(path, length, "SHARES") ||
                    HasTopLevel(path, length, "USERS") || HasTopLevel(path, length, "PUBLIC") ||
                    HasTopLevel(path, length, "TEMP") || HasTopLevel(path, length, "PROGRAMDATA/FTP");
            case ChromiumProcessRole.PrintService:
                return HasTopLevel(path, length, "SYSTEM/RUNTIME/LINUX") ||
                    HasTopLevel(path, length, "CONFIG") || HasTopLevel(path, length, "SPOOL") ||
                    HasTopLevel(path, length, "TEMP") || HasTopLevel(path, length, "PROGRAMDATA/PRINT") ||
                    HasTopLevel(path, length, "FONTS");
            case ChromiumProcessRole.NativeApplication:
                return HasTopLevel(path, length, "PROGRAMS") ||
                    HasTopLevel(path, length, "SYSTEM/SDK") ||
                    HasTopLevel(path, length, "CONFIG") || HasTopLevel(path, length, "FONTS") ||
                    HasTopLevel(path, length, "USERS") || HasTopLevel(path, length, "PUBLIC") ||
                    HasTopLevel(path, length, "TEMP") || HasTopLevel(path, length, "PROGRAMDATA");
            case ChromiumProcessRole.WindowsRuntimeService:
            case ChromiumProcessRole.MacRuntimeService:
            case ChromiumProcessRole.AndroidRuntimeService:
            case ChromiumProcessRole.DarwinRuntimeService:
            case ChromiumProcessRole.CompatibilityService:
            case ChromiumProcessRole.GraphicsRuntimeService:
            case ChromiumProcessRole.AudioRuntimeService:
            case ChromiumProcessRole.CameraRuntimeService:
            case ChromiumProcessRole.UsbRuntimeService:
            case ChromiumProcessRole.EnterpriseIdentityService:
                return HasTopLevel(path, length, "SYSTEM/RUNTIME") ||
                    HasTopLevel(path, length, "CONFIG") || HasTopLevel(path, length, "FONTS") ||
                    HasTopLevel(path, length, "USERS") || HasTopLevel(path, length, "PUBLIC") ||
                    HasTopLevel(path, length, "TEMP") || HasTopLevel(path, length, "PROGRAMDATA") ||
                    HasTopLevel(path, length, "SHARES") || HasTopLevel(path, length, "SPOOL");
            default:
                return false;
        }
    }

    private static bool HasTopLevel(byte* path, int length, string topLevel)
    {
        if (path == null || length <= 0) return false;
        fixed (char* characters = topLevel)
        {
            int expectedLength = topLevel.Length;
            if (length < expectedLength) return false;
            for (int index = 0; index < expectedLength; index++)
            {
                byte value = path[index];
                if (value >= (byte)'a' && value <= (byte)'z') value = (byte)(value - 32);
                byte expected = (byte)characters[index];
                if (expected >= (byte)'a' && expected <= (byte)'z') expected = (byte)(expected - 32);
                if (value != expected) return false;
            }
            return length == expectedLength || path[expectedLength] == (byte)'/';
        }
    }


    internal static int NormalizeAtPath(UserProcess* process, long directoryDescriptor,
        byte* raw, int rawLength, byte* destination)
    {
        if (process == null || raw == null || rawLength <= 0 || destination == null) return -22;
        return NormalizePath(process, directoryDescriptor, raw, rawLength, destination);
    }

    internal static bool CanMutateKernelPath(UserProcess* process, byte* path, int length,
        bool directory)
    {
        return IsPathAllowed(process, path, length, (byte)OpenWriteOnly, directory);
    }

    internal static bool CanReadKernelPath(UserProcess* process, byte* path, int length,
        bool directory)
    {
        return IsPathAllowed(process, path, length, (byte)OpenReadOnly, directory);
    }

    internal static bool IsPathOpen(byte* path, int pathLength)
    {
        if (path == null || pathLength <= 0 || s_objects == null) return false;
        bool open = false;
        s_guard.Enter();
        for (int index = 0; index < MaximumOpenObjects; index++)
        {
            FileObject* item = &s_objects[index];
            if (item->Used == 0 || item->PathLength != pathLength) continue;
            bool match = true;
            for (int position = 0; position < pathLength; position++)
            {
                byte left = item->Path[position];
                byte right = path[position];
                if (left >= (byte)'a' && left <= (byte)'z') left = (byte)(left - 32);
                if (right >= (byte)'a' && right <= (byte)'z') right = (byte)(right - 32);
                if (left != right) { match = false; break; }
            }
            if (match) { open = true; break; }
        }
        s_guard.Exit();
        return open;
    }

    internal static long MapStorageResult(StorageOperationResult result)
    {
        return result switch
        {
            StorageOperationResult.Success => 0,
            StorageOperationResult.NotMounted => -19,
            StorageOperationResult.InvalidPath => -22,
            StorageOperationResult.SourceMissing => -2,
            StorageOperationResult.DestinationMissing => -2,
            StorageOperationResult.DestinationExists => -17,
            StorageOperationResult.NotDirectory => -20,
            StorageOperationResult.DirectoryNotEmpty => -39,
            StorageOperationResult.ProtectedPath => -13,
            StorageOperationResult.NoSpace => -28,
            StorageOperationResult.NameTooLong => -36,
            StorageOperationResult.InvalidName => -22,
            StorageOperationResult.RecursiveOperation => -40,
            StorageOperationResult.JournalUnavailable => -5,
            StorageOperationResult.IoFailure => -5,
            StorageOperationResult.Unsupported => -95,
            _ => -5
        };
    }

    private static long MapStorageError(StorageOperationResult result) => MapStorageResult(result);

    private static bool TryResolve(UserProcess* process, int descriptor, out FileObject* item)
    {
        item = null;
        if (!UserDescriptorTable.TryGetSpecial(process, descriptor, UserDescriptorTable.RegularFileFlag,
            out uint rawHandle)) return false;
        item = Get((int)rawHandle);
        return item != null;
    }

    internal static bool AddReference(int handle)
    {
        FileObject* item = Get(handle);
        if (item == null || item->References == ushort.MaxValue) return false;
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

    internal static void ReleaseReference(int handle)
    {
        FileObject* item = Get(handle);
        if (item == null) return;
        s_guard.Enter();
        if (item->Used != 0 && item->References != 0)
        {
            item->References--;
            if (item->References == 0) *item = default;
        }
        s_guard.Exit();
    }

    private static void EnsureStorage()
    {
        if (s_objects != null) return;
        s_guard.Enter();
        if (s_objects == null)
        {
            s_objects = (FileObject*)Kernel.AllocateKernelMemory(
                (nuint)(MaximumOpenObjects * sizeof(FileObject)), 16);
            if (s_objects != null)
                for (int index = 0; index < MaximumOpenObjects; index++) s_objects[index] = default;
        }
        s_guard.Exit();
    }

    private static FileObject* Get(int handle)
    {
        EnsureStorage();
        if (s_objects == null || handle < 0 || handle >= MaximumOpenObjects || s_objects[handle].Used == 0)
            return null;
        return &s_objects[handle];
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
}
