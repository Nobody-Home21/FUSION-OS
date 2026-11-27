using System;
using System.Runtime.InteropServices;

internal enum UserProcessPersonality : byte
{
    Defender,
    Linux,
    Windows,
    Android,
    Darwin
}

internal enum UserProcessState : byte
{
    Empty,
    Created,
    Ready,
    Running,
    Blocked,
    Exited,
    Faulted
}

internal enum ProcessCapability : ulong
{
    None = 0,
    BasicIo = 1UL << 0,
    Network = 1UL << 1,
    Ipc = 1UL << 2,
    ServiceControl = 1UL << 3,
    RegistryWrite = 1UL << 4,
    PackageManagement = 1UL << 5,
    DeviceControl = 1UL << 6,
    SharedMemory = 1UL << 7,
    Graphics = 1UL << 8,
    FontAccess = 1UL << 9,
    Tls = 1UL << 10,
    SandboxBroker = 1UL << 11,
    ThreadCreate = 1UL << 12,
    FileRead = 1UL << 13,
    FileWrite = 1UL << 14,
    System = 1UL << 63
}

internal static class UserProcessLimits
{
    // Compatibility runtimes and protocol servers use supervised helper
    // processes. Thirty-two slots were exhausted by a single desktop session
    // plus Samba/CUPS/Wine/ART workers, so the production table is sized for
    // concurrent services while retaining a fixed, auditable allocation.
    internal const int MaximumProcesses = 128;
    internal const int DescriptorCount = 128;
    internal const int DescriptorStride = 16;
    internal const int ProcessSlotSize = 4096;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct UserAddressSpace
{
    internal ulong PageTablePhysicalAddress;
    internal ulong ImageBase;
    internal ulong ImageEnd;
    internal ulong HeapBase;
    internal ulong HeapEnd;
    internal ulong StackBase;
    internal ulong StackTop;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct UserFileDescriptor
{
    internal byte Used;
    internal byte Flags;
    internal ushort Reserved;
    internal uint VfsHandle;
    internal ulong Offset;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct UserProcess
{
    internal int ProcessId;
    internal int ParentProcessId;
    internal UserProcessState State;
    internal UserProcessPersonality Personality;
    internal byte ExitCode;
    internal byte Reserved;
    internal ulong Capabilities;
    internal UserAddressSpace AddressSpace;
    internal ulong EntryPoint;
    internal ulong UserStackPointer;
    internal ulong KernelStackPointer;
    internal ChromiumProcessRole SandboxRole;
    internal byte SandboxLocked;
    internal ushort SandboxReserved;
    internal ulong PosixMapCursor;
    internal ulong PosixBreakBase;
    internal ulong PosixBreakEnd;
    internal ulong UserFsBase;
    internal ulong SignalMask;
    internal uint MemoryQuotaPages;
    internal uint CommittedPages;
    internal uint PolicyGeneration;
    internal uint RealUserId;
    internal uint EffectiveUserId;
    internal uint RealGroupId;
    internal uint EffectiveGroupId;
    internal ulong SupplementaryGroups;
    internal ulong UserNameHash;
    internal uint CredentialGeneration;
    internal byte NoNewPrivileges;
    internal byte ElevationState;
    internal ushort CredentialReserved;
    internal uint ElevationGeneration;
    internal ulong ElevationExpiresAt;
    internal uint MainThreadId;
    internal ushort ThreadLimit;
    internal ushort LiveThreadCount;
    internal uint IoMaximumTransfer;
    internal ulong IoBytesRead;
    internal ulong IoBytesWritten;
    internal uint IoOperations;
    internal uint IoErrors;
    internal byte IoPolicySealed;
    internal byte IoReserved0;
    internal ushort IoReserved1;
    internal byte SyscallPolicyId;
    internal byte PolicySealed;
    internal ushort SecurityReserved;
    internal ulong ThreadTableAddress;
    internal uint ThreadTableBytes;
    internal uint NextThreadId;
    internal int SupervisorSchedulerSlot;
    internal uint ThreadRuntimeGeneration;
    internal ulong ProcessWaitObject;
    internal byte TerminationRequested;
    internal byte ThreadRuntimeReady;
    internal ushort ThreadRuntimeReserved;
    internal fixed byte Name[32];
    internal fixed byte FileDescriptors[UserProcessLimits.DescriptorCount * UserProcessLimits.DescriptorStride];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct ProcessSnapshot
{
    internal int ProcessId;
    internal int ParentProcessId;
    internal UserProcessState State;
    internal UserProcessPersonality Personality;
    internal byte ExitCode;
    internal byte Reserved;
    internal ulong Capabilities;
    internal ulong ImageBytes;
    internal ulong HeapBytes;
    internal ChromiumProcessRole SandboxRole;
    internal byte SandboxLocked;
    internal ushort SandboxReserved;
    internal uint PolicyGeneration;
    internal uint CommittedPages;
    internal uint MemoryQuotaPages;
    internal ushort ThreadLimit;
    internal ushort LiveThreadCount;
    internal fixed byte Name[32];
}

internal enum DefenderSystemCall : ulong
{
    Exit = 0,
    Write = 1,
    Read = 2,
    Open = 3,
    Close = 4,
    Stat = 5,
    GetDirectoryEntries = 6,
    Break = 7,
    Yield = 8,
    GetProcessId = 9,
    Sleep = 10,
    Spawn = 11,
    Wait = 12,
    Socket = 13,
    Bind = 14,
    Connect = 15,
    Send = 16,
    Receive = 17,
    SendTo = 18,
    ReceiveFrom = 19,
    Shutdown = 20,
    Listen = 21,
    Accept = 22,
    ResolveName = 23,
    GetNetworkInfo = 24,
    CreatePort = 25,
    ConnectPort = 26,
    SendMessage = 27,
    ReceiveMessage = 28,
    ReplyMessage = 29,
    QueryAbi = 30,
    RegisterWindowsRuntimeService = 31,
    RegisterMacRuntimeService = 32
}

internal static unsafe class Elf64Loader
{
    internal const uint Magic = 0x464C457F;
    internal const ushort MachineX64 = 0x003E;
    internal const ushort ExecutableType = 2;
    internal const ushort SharedObjectType = 3;
    internal const uint CurrentVersion = 1;
    internal const byte DefenderOsAbi = 0xDF;
    internal const byte DefenderAbiVersion = 1;
    internal const uint LoadSegment = 1;
    internal const uint DynamicSegment = 2;
    internal const uint InterpreterSegment = 3;
    internal const uint ExecutableFlag = 1;
    internal const uint WritableFlag = 2;
    internal const uint ReadableFlag = 4;
    internal const ushort MaximumProgramHeaders = 128;
    internal const ulong MaximumImageBytes = 512UL * 1024UL * 1024UL;

    [StructLayout(LayoutKind.Sequential)]
    internal struct Header
    {
        internal fixed byte Identity[16];
        internal ushort Type;
        internal ushort Machine;
        internal uint Version;
        internal ulong Entry;
        internal ulong ProgramHeaderOffset;
        internal ulong SectionHeaderOffset;
        internal uint Flags;
        internal ushort HeaderSize;
        internal ushort ProgramHeaderEntrySize;
        internal ushort ProgramHeaderCount;
        internal ushort SectionHeaderEntrySize;
        internal ushort SectionHeaderCount;
        internal ushort SectionNameIndex;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct ProgramHeader
    {
        internal uint Type;
        internal uint Flags;
        internal ulong Offset;
        internal ulong VirtualAddress;
        internal ulong PhysicalAddress;
        internal ulong FileSize;
        internal ulong MemorySize;
        internal ulong Alignment;
    }

    internal static bool HasDefenderIdentity(byte* image, nuint length)
    {
        return image != null && length >= 16 && image[7] == DefenderOsAbi &&
            image[8] == DefenderAbiVersion;
    }

    internal static bool Validate(byte* image, nuint length, out Header* header)
    {
        header = null;
        if (image == null || length < (nuint)sizeof(Header)) return false;
        Header* candidate = (Header*)image;
        if (*(uint*)candidate->Identity != Magic || candidate->Machine != MachineX64) return false;
        if (candidate->Identity[4] != 2 || candidate->Identity[5] != 1 ||
            candidate->Identity[6] != CurrentVersion) return false;
        if ((candidate->Type != ExecutableType && candidate->Type != SharedObjectType) ||
            candidate->Version != CurrentVersion) return false;
        if (candidate->HeaderSize < sizeof(Header) ||
            (ulong)candidate->HeaderSize > (ulong)length ||
            candidate->ProgramHeaderEntrySize < sizeof(ProgramHeader) ||
            candidate->ProgramHeaderCount == 0 ||
            candidate->ProgramHeaderCount > MaximumProgramHeaders) return false;
        ulong tableBytes = (ulong)candidate->ProgramHeaderEntrySize * candidate->ProgramHeaderCount;
        if (candidate->ProgramHeaderOffset < candidate->HeaderSize ||
            candidate->ProgramHeaderOffset > (ulong)length ||
            tableBytes > (ulong)length - candidate->ProgramHeaderOffset) return false;

        bool hasLoadSegment = false;
        ulong totalMemory = 0;
        for (ushort index = 0; index < candidate->ProgramHeaderCount; index++)
        {
            ProgramHeader* segment = (ProgramHeader*)(image + candidate->ProgramHeaderOffset +
                (ulong)index * candidate->ProgramHeaderEntrySize);
            if (segment->Type == InterpreterSegment) continue;
            if (segment->Type != LoadSegment) continue;
            hasLoadSegment = true;
            if (segment->MemorySize < segment->FileSize) return false;
            if (segment->Offset > (ulong)length ||
                segment->FileSize > (ulong)length - segment->Offset) return false;
            if (segment->VirtualAddress + segment->MemorySize < segment->VirtualAddress) return false;
            ulong segmentEnd = segment->VirtualAddress + segment->MemorySize;
            for (ushort priorIndex = 0; priorIndex < index; priorIndex++)
            {
                ProgramHeader* prior = (ProgramHeader*)(image + candidate->ProgramHeaderOffset +
                    (ulong)priorIndex * candidate->ProgramHeaderEntrySize);
                if (prior->Type != LoadSegment || prior->MemorySize == 0) continue;
                ulong priorEnd = prior->VirtualAddress + prior->MemorySize;
                if (segment->VirtualAddress < priorEnd && prior->VirtualAddress < segmentEnd)
                    return false;
            }
            if (segment->MemorySize > MaximumImageBytes ||
                totalMemory > MaximumImageBytes - segment->MemorySize) return false;
            totalMemory += segment->MemorySize;
            if ((segment->Flags & ~(ExecutableFlag | WritableFlag | ReadableFlag)) != 0) return false;
            if ((segment->Flags & (ExecutableFlag | WritableFlag)) ==
                (ExecutableFlag | WritableFlag)) return false;
            ulong alignment = segment->Alignment;
            if (alignment > 1)
            {
                if (alignment > MaximumImageBytes || (alignment & (alignment - 1)) != 0) return false;
                ulong mask = alignment - 1;
                if ((segment->VirtualAddress & mask) != (segment->Offset & mask)) return false;
            }
        }
        // ET_DYN with PT_INTERP is the normal PIE executable form used by modern
        // Linux applications, including Chromium. Launch-specific validators
        // decide whether an interpreter is required or forbidden.
        if (!hasLoadSegment || totalMemory == 0) return false;
        header = candidate;
        return true;
    }
}

internal static unsafe class UserPointerValidator
{
    // User mappings occupy PML4 slot 1. PML4 slot 0 remains supervisor-only
    // and contains the kernel's physical identity map.
    internal const ulong UserMinimum = 0x0000008000000000UL;
    internal const ulong UserMaximum = 0x000000FFFFFFFFFFUL;

    internal static bool IsRangeValid(ulong address, nuint length)
    {
        if (address < UserMinimum || address > UserMaximum) return false;
        ulong end = address + (ulong)length;
        return end >= address && end <= UserMaximum + 1;
    }
}

internal static unsafe class UserProcessTable
{
    internal const int MaximumProcesses = UserProcessLimits.MaximumProcesses;
    private static int s_nextProcessId = 1;

    internal static int AllocateProcessId()
    {
        int value = s_nextProcessId++;
        if (s_nextProcessId <= 0) s_nextProcessId = 1;
        return value;
    }
}

internal static unsafe class UserAddressSpaceManager
{
    private const ulong PageSize = 4096;
    private const ulong Present = 1UL;
    private const ulong Writable = 1UL << 1;
    private const ulong User = 1UL << 2;
    private const ulong LargePage = 1UL << 7;
    private const ulong NoExecute = 1UL << 63;
    private const ulong OwnedPage = 1UL << 9;
    private const ulong AddressMask = 0x000FFFFFFFFFF000UL;
    private const nuint UserStackPages = 16;
    private const nuint KernelStackPages = 8;
    internal const uint DefaultMemoryQuotaPages = 16384;

    internal const ulong DefaultImageBase = 0x0000008000400000UL;
    internal const ulong DefaultStackTop = 0x000000FFF0000000UL;

    internal static bool Create(UserProcess* process)
    {
        if (process == null) return false;
        ulong pml4Address = Kernel.AllocatePhysicalPageForPageTable();
        ulong kernelStack = Kernel.AllocateContiguousPhysicalPagesForKernelStack(KernelStackPages);
        if (pml4Address == 0 || kernelStack == 0)
        {
            if (pml4Address != 0) Kernel.FreePhysicalPage(pml4Address);
            if (kernelStack != 0) Kernel.FreeContiguousPhysicalPages(kernelStack, KernelStackPages);
            return false;
        }

        ulong* destination = (ulong*)pml4Address;
        ulong* source = (ulong*)(Kernel.KernelPageTableRoot & AddressMask);
        for (nuint index = 0; index < 512; index++) destination[index] = source[index];
        destination[1] = 0;

        process->AddressSpace.PageTablePhysicalAddress = pml4Address;
        process->CommittedPages = 0;
        if (process->MemoryQuotaPages == 0) process->MemoryQuotaPages = DefaultMemoryQuotaPages;
        process->KernelStackPointer = kernelStack + (ulong)KernelStackPages * PageSize;
        process->AddressSpace.StackTop = DefaultStackTop;
        process->AddressSpace.StackBase = DefaultStackTop - (ulong)UserStackPages * PageSize;
        if (!MapZeroRange(process, process->AddressSpace.StackBase, (ulong)UserStackPages * PageSize, true)) return false;
        process->UserStackPointer = (DefaultStackTop - 16) & ~0xFUL;
        return true;
    }

    internal static bool Reset(UserProcess* process, ulong pml4Address, ulong kernelStackTop)
    {
        if (process == null || pml4Address == 0 || kernelStackTop == 0) return false;
        ulong* pml4 = (ulong*)(pml4Address & AddressMask);
        ClearUserMappingPages(pml4[1]);
        ulong kernelStackBase = kernelStackTop - (ulong)KernelStackPages * PageSize;
        for (ulong offset = 0; offset < (ulong)KernelStackPages * PageSize; offset += 8)
            *(ulong*)(kernelStackBase + offset) = 0;
        process->AddressSpace.PageTablePhysicalAddress = pml4Address;
        process->CommittedPages = 0;
        if (process->MemoryQuotaPages == 0) process->MemoryQuotaPages = DefaultMemoryQuotaPages;
        process->KernelStackPointer = kernelStackTop;
        process->AddressSpace.StackTop = DefaultStackTop;
        process->AddressSpace.StackBase = DefaultStackTop - (ulong)UserStackPages * PageSize;
        if (!MapZeroRange(process, process->AddressSpace.StackBase,
            (ulong)UserStackPages * PageSize, true)) return false;
        process->UserStackPointer = (DefaultStackTop - 16) & ~0xFUL;
        return true;
    }

    private static void ClearUserMappingPages(ulong pdptEntry)
    {
        if ((pdptEntry & Present) == 0 || (pdptEntry & LargePage) != 0) return;
        ulong* pdpt = (ulong*)(pdptEntry & AddressMask);
        for (nuint pdptIndex = 0; pdptIndex < 512; pdptIndex++)
        {
            ulong pdEntryValue = pdpt[pdptIndex];
            if ((pdEntryValue & Present) == 0 || (pdEntryValue & LargePage) != 0) continue;
            ulong* pd = (ulong*)(pdEntryValue & AddressMask);
            for (nuint pdIndex = 0; pdIndex < 512; pdIndex++)
            {
                ulong ptEntryValue = pd[pdIndex];
                if ((ptEntryValue & Present) == 0 || (ptEntryValue & LargePage) != 0) continue;
                ulong* pt = (ulong*)(ptEntryValue & AddressMask);
                for (nuint ptIndex = 0; ptIndex < 512; ptIndex++)
                {
                    ulong pageEntry = pt[ptIndex];
                    if ((pageEntry & Present) == 0) continue;
                    // Anonymous/image pages carry the software-owned marker and
                    // are returned to the reclaimable allocator. Shared/device
                    // mappings are revoked without freeing memory owned elsewhere.
                    ulong physical = pageEntry & AddressMask;
                    if ((pageEntry & OwnedPage) != 0)
                    {
                        ZeroPage(pageEntry & AddressMask);
                        Kernel.FreePhysicalPage(physical);
                    }
                    pt[ptIndex] = 0;
                }
            }
        }
    }

    internal static bool MapZeroRange(UserProcess* process, ulong virtualAddress, ulong length, bool writable)
    {
        return MapZeroRange(process, virtualAddress, length, writable, false);
    }

    internal static bool MapZeroRange(UserProcess* process, ulong virtualAddress, ulong length,
        bool writable, bool executable)
    {
        if (process == null || length == 0 || (writable && executable) ||
            !UserPointerValidator.IsRangeValid(virtualAddress, (nuint)length)) return false;
        ulong start = virtualAddress & ~(PageSize - 1);
        ulong end = AlignUp(virtualAddress + length, PageSize);
        if (end == 0 || end < start) return false;
        ulong pageCount = (end - start) / PageSize;
        if (pageCount > process->MemoryQuotaPages ||
            process->CommittedPages > process->MemoryQuotaPages - (uint)pageCount) return false;
        // New anonymous/image ranges are transactional and may not replace an
        // existing mapping. Protection changes belong exclusively to ProtectRange.
        for (ulong current = start; current < end; current += PageSize)
        {
            ulong* entry = FindPageEntry(process->AddressSpace.PageTablePhysicalAddress, current);
            if (entry != null && (*entry & Present) != 0) return false;
        }
        ulong mappedEnd = start;
        for (ulong current = start; current < end; current += PageSize)
        {
            ulong physical = Kernel.AllocatePhysicalPageForUserMemory();
            if (physical == 0)
            {
                if (mappedEnd > start) RevokeRange(process, start, mappedEnd - start, true);
                return false;
            }
            ZeroPage(physical);
            if (!MapPage(process->AddressSpace.PageTablePhysicalAddress, current,
                physical, writable, executable, true))
            {
                Kernel.FreePhysicalPage(physical);
                if (mappedEnd > start) RevokeRange(process, start, mappedEnd - start, true);
                return false;
            }
            process->CommittedPages++;
            mappedEnd = current + PageSize;
            InvalidateIfActive(process, current);
        }
        return true;
    }

    internal static bool IsRangeFree(UserProcess* process, ulong virtualAddress, ulong length)
    {
        if (process == null || length == 0 || !UserPointerValidator.IsRangeValid(virtualAddress, (nuint)length)) return false;
        ulong start = virtualAddress & ~(PageSize - 1);
        ulong end = AlignUp(virtualAddress + length, PageSize);
        if (end == 0 || end < start) return false;
        for (ulong current = start; current < end; current += PageSize)
        {
            ulong* entry = FindPageEntry(process->AddressSpace.PageTablePhysicalAddress, current);
            if (entry != null && (*entry & Present) != 0) return false;
        }
        return true;
    }

    internal static bool ProtectRange(UserProcess* process, ulong virtualAddress, ulong length, bool writable)
    {
        return ProtectRange(process, virtualAddress, length, writable, false);
    }

    internal static bool ProtectRange(UserProcess* process, ulong virtualAddress, ulong length,
        bool writable, bool executable)
    {
        if (process == null || length == 0 || (writable && executable) ||
            !UserPointerValidator.IsRangeValid(virtualAddress, (nuint)length)) return false;
        ulong start = virtualAddress & ~(PageSize - 1);
        ulong end = AlignUp(virtualAddress + length, PageSize);
        if (end == 0 || end < start) return false;
        for (ulong current = start; current < end; current += PageSize)
        {
            ulong* entry = FindPageEntry(process->AddressSpace.PageTablePhysicalAddress, current);
            if (entry == null || (*entry & Present) == 0) return false;
        }
        for (ulong current = start; current < end; current += PageSize)
        {
            ulong* entry = FindPageEntry(process->AddressSpace.PageTablePhysicalAddress, current);
            ApplyProtection(entry, writable, executable);
            InvalidateIfActive(process, current);
        }
        return true;
    }

    internal static bool RevokeRange(UserProcess* process, ulong virtualAddress, ulong length, bool scrub)
    {
        if (process == null || length == 0 || !UserPointerValidator.IsRangeValid(virtualAddress, (nuint)length)) return false;
        ulong start = virtualAddress & ~(PageSize - 1);
        ulong end = AlignUp(virtualAddress + length, PageSize);
        if (end == 0 || end < start) return false;
        bool revoked = false;
        for (ulong current = start; current < end; current += PageSize)
        {
            ulong* entry = FindPageEntry(process->AddressSpace.PageTablePhysicalAddress, current);
            if (entry == null || (*entry & Present) == 0) continue;
            ulong pageEntry = *entry;
            ulong physical = pageEntry & AddressMask;
            if ((pageEntry & OwnedPage) != 0)
            {
                if (scrub) ZeroPage(physical);
                Kernel.FreePhysicalPage(physical);
            }
            *entry = 0;
            if (process->CommittedPages != 0) process->CommittedPages--;
            InvalidateIfActive(process, current);
            revoked = true;
        }
        return revoked;
    }

    internal static bool MapPhysicalRange(UserProcess* process, ulong virtualAddress, ulong physicalAddress,
        ulong length, bool writable)
    {
        if (process == null || length == 0 || (physicalAddress & (PageSize - 1)) != 0 ||
            (virtualAddress & (PageSize - 1)) != 0 ||
            !UserPointerValidator.IsRangeValid(virtualAddress, (nuint)length) ||
            !IsRangeFree(process, virtualAddress, length)) return false;
        ulong pageCount = (length + PageSize - 1) / PageSize;
        if (pageCount > process->MemoryQuotaPages ||
            process->CommittedPages > process->MemoryQuotaPages - (uint)pageCount) return false;
        for (ulong page = 0; page < pageCount; page++)
        {
            ulong current = virtualAddress + page * PageSize;
            if (!MapPage(process->AddressSpace.PageTablePhysicalAddress, current,
                physicalAddress + page * PageSize, writable, false, false))
            {
                if (page != 0) RevokeRange(process, virtualAddress, page * PageSize, false);
                return false;
            }
            process->CommittedPages++;
            InvalidateIfActive(process, current);
        }
        return true;
    }

    internal static bool CloneProcessAddressSpace(UserProcess* source, UserProcess* destination)
    {
        if (source == null || destination == null ||
            source->AddressSpace.PageTablePhysicalAddress == 0 ||
            destination->AddressSpace.PageTablePhysicalAddress == 0) return false;
        ulong* destinationPml4 = (ulong*)(destination->AddressSpace.PageTablePhysicalAddress & AddressMask);
        ClearUserMappingPages(destinationPml4[1]);
        destination->CommittedPages = 0;
        ulong* sourcePml4 = (ulong*)(source->AddressSpace.PageTablePhysicalAddress & AddressMask);
        ulong sourcePml4Entry = sourcePml4[1];
        if ((sourcePml4Entry & Present) == 0) return false;
        ulong* sourcePdpt = (ulong*)(sourcePml4Entry & AddressMask);
        for (ulong pdptIndex = 0; pdptIndex < 512; pdptIndex++)
        {
            ulong pdEntryValue = sourcePdpt[pdptIndex];
            if ((pdEntryValue & Present) == 0 || (pdEntryValue & LargePage) != 0) continue;
            ulong* sourcePd = (ulong*)(pdEntryValue & AddressMask);
            for (ulong pdIndex = 0; pdIndex < 512; pdIndex++)
            {
                ulong ptEntryValue = sourcePd[pdIndex];
                if ((ptEntryValue & Present) == 0 || (ptEntryValue & LargePage) != 0) continue;
                ulong* sourcePt = (ulong*)(ptEntryValue & AddressMask);
                for (ulong ptIndex = 0; ptIndex < 512; ptIndex++)
                {
                    ulong pageEntry = sourcePt[ptIndex];
                    if ((pageEntry & Present) == 0) continue;
                    if (destination->CommittedPages >= destination->MemoryQuotaPages) return false;
                    ulong virtualAddress = UserPointerValidator.UserMinimum +
                        (pdptIndex << 30) + (pdIndex << 21) + (ptIndex << 12);
                    bool writable = (pageEntry & Writable) != 0;
                    bool executable = (pageEntry & NoExecute) == 0;
                    bool owned = (pageEntry & OwnedPage) != 0;
                    ulong physical;
                    if (owned)
                    {
                        physical = Kernel.AllocatePhysicalPageForUserMemory();
                        if (physical == 0) return false;
                        byte* sourceBytes = (byte*)(pageEntry & AddressMask);
                        byte* destinationBytes = (byte*)physical;
                        for (nuint offset = 0; offset < PageSize; offset++)
                            destinationBytes[offset] = sourceBytes[offset];
                    }
                    else physical = pageEntry & AddressMask;
                    if (!MapPage(destination->AddressSpace.PageTablePhysicalAddress, virtualAddress,
                        physical, writable, executable, owned))
                    {
                        if (owned) Kernel.FreePhysicalPage(physical);
                        return false;
                    }
                    destination->CommittedPages++;
                }
            }
        }
        destination->AddressSpace.ImageBase = source->AddressSpace.ImageBase;
        destination->AddressSpace.ImageEnd = source->AddressSpace.ImageEnd;
        destination->AddressSpace.HeapBase = source->AddressSpace.HeapBase;
        destination->AddressSpace.HeapEnd = source->AddressSpace.HeapEnd;
        destination->AddressSpace.StackBase = source->AddressSpace.StackBase;
        destination->AddressSpace.StackTop = source->AddressSpace.StackTop;
        destination->EntryPoint = source->EntryPoint;
        destination->UserStackPointer = source->UserStackPointer;
        destination->PosixMapCursor = source->PosixMapCursor;
        destination->PosixBreakBase = source->PosixBreakBase;
        destination->PosixBreakEnd = source->PosixBreakEnd;
        destination->UserFsBase = source->UserFsBase;
        return true;
    }

    private static void InvalidateIfActive(UserProcess* process, ulong virtualAddress)
    {
        if (process == null || process->AddressSpace.PageTablePhysicalAddress == 0) return;
        if ((Kernel.ReadPageTableRoot() & AddressMask) !=
            (process->AddressSpace.PageTablePhysicalAddress & AddressMask)) return;
        Kernel.InvalidateVirtualPage(virtualAddress);
    }

    internal static bool WriteVirtual(UserProcess* process, ulong destination, byte* source, nuint length)
    {
        if (process == null || source == null || !UserPointerValidator.IsRangeValid(destination, length)) return false;
        for (nuint index = 0; index < length; index++)
        {
            ulong virtualAddress = destination + (ulong)index;
            if (!TryTranslate(process, virtualAddress, out ulong physical, false)) return false;
            *(byte*)physical = source[index];
        }
        return true;
    }

    internal static bool ReadUserBytes(UserProcess* process, ulong source, byte* destination, nuint length)
    {
        if (process == null || destination == null || !UserPointerValidator.IsRangeValid(source, length)) return false;
        for (nuint index = 0; index < length; index++)
        {
            if (!TryTranslate(process, source + (ulong)index, out ulong physical, false)) return false;
            destination[index] = *(byte*)physical;
        }
        return true;
    }

    internal static bool WriteUserBytes(UserProcess* process, ulong destination, byte* source, nuint length)
    {
        if (process == null || source == null || !UserPointerValidator.IsRangeValid(destination, length)) return false;
        for (nuint index = 0; index < length; index++)
        {
            if (!TryTranslate(process, destination + (ulong)index, out ulong physical, true)) return false;
            *(byte*)physical = source[index];
        }
        return true;
    }

    internal static bool ReadUserUInt32(UserProcess* process, ulong source, out uint value)
    {
        uint readValue = 0;
        bool success = ReadUserBytes(process, source, (byte*)&readValue, 4);
        value = success ? readValue : 0;
        return success;
    }

    internal static bool WriteUserUInt32(UserProcess* process, ulong destination, uint value)
    {
        return WriteUserBytes(process, destination, (byte*)&value, 4);
    }

    internal static bool ReadUserUInt64(UserProcess* process, ulong source, out ulong value)
    {
        ulong readValue = 0;
        bool success = ReadUserBytes(process, source, (byte*)&readValue, 8);
        value = success ? readValue : 0;
        return success;
    }

    internal static bool WriteUserUInt64(UserProcess* process, ulong destination, ulong value)
    {
        return WriteUserBytes(process, destination, (byte*)&value, 8);
    }

    internal static bool IsMapped(UserProcess* process, ulong address, nuint length, bool requireWritable)
    {
        if (process == null || !UserPointerValidator.IsRangeValid(address, length)) return false;
        if (length == 0) return true;
        ulong last = address + (ulong)length - 1;
        ulong current = address & ~(PageSize - 1);
        while (true)
        {
            if (!TryTranslate(process, current, out _, requireWritable)) return false;
            if (current >= (last & ~(PageSize - 1))) break;
            current += PageSize;
        }
        return true;
    }

    internal static bool TryTranslate(UserProcess* process, ulong virtualAddress, out ulong physicalAddress, bool requireWritable)
    {
        physicalAddress = 0;
        if (process == null || process->AddressSpace.PageTablePhysicalAddress == 0) return false;
        ulong* pml4 = (ulong*)(process->AddressSpace.PageTablePhysicalAddress & AddressMask);
        ulong pml4Entry = pml4[(virtualAddress >> 39) & 0x1FF];
        if (!ValidateEntry(pml4Entry, requireWritable)) return false;
        ulong* pdpt = (ulong*)(pml4Entry & AddressMask);
        ulong pdptEntry = pdpt[(virtualAddress >> 30) & 0x1FF];
        if (!ValidateEntry(pdptEntry, requireWritable)) return false;
        ulong* pd = (ulong*)(pdptEntry & AddressMask);
        ulong pdEntry = pd[(virtualAddress >> 21) & 0x1FF];
        if (!ValidateEntry(pdEntry, requireWritable) || (pdEntry & LargePage) != 0) return false;
        ulong* pt = (ulong*)(pdEntry & AddressMask);
        ulong ptEntry = pt[(virtualAddress >> 12) & 0x1FF];
        if (!ValidateEntry(ptEntry, requireWritable)) return false;
        physicalAddress = (ptEntry & AddressMask) | (virtualAddress & (PageSize - 1));
        return true;
    }

    private static ulong* FindPageEntry(ulong pml4Address, ulong virtualAddress)
    {
        ulong* pml4 = (ulong*)(pml4Address & AddressMask);
        ulong pml4Entry = pml4[(virtualAddress >> 39) & 0x1FF];
        if ((pml4Entry & Present) == 0 || (pml4Entry & LargePage) != 0) return null;
        ulong* pdpt = (ulong*)(pml4Entry & AddressMask);
        ulong pdptEntry = pdpt[(virtualAddress >> 30) & 0x1FF];
        if ((pdptEntry & Present) == 0 || (pdptEntry & LargePage) != 0) return null;
        ulong* pd = (ulong*)(pdptEntry & AddressMask);
        ulong pdEntry = pd[(virtualAddress >> 21) & 0x1FF];
        if ((pdEntry & Present) == 0 || (pdEntry & LargePage) != 0) return null;
        ulong* pt = (ulong*)(pdEntry & AddressMask);
        return &pt[(virtualAddress >> 12) & 0x1FF];
    }

    private static bool MapPage(ulong pml4Address, ulong virtualAddress, ulong physicalAddress,
        bool writable, bool executable, bool owned)
    {
        ulong* pml4 = (ulong*)(pml4Address & AddressMask);
        ulong* pdpt = EnsureTable(&pml4[(virtualAddress >> 39) & 0x1FF]);
        if (pdpt == null) return false;
        ulong* pd = EnsureTable(&pdpt[(virtualAddress >> 30) & 0x1FF]);
        if (pd == null) return false;
        ulong* pt = EnsureTable(&pd[(virtualAddress >> 21) & 0x1FF]);
        if (pt == null) return false;
        ulong flags = Present | User | (writable ? Writable : 0UL) |
            (executable ? 0UL : NoExecute) | (owned ? OwnedPage : 0UL);
        pt[(virtualAddress >> 12) & 0x1FF] = (physicalAddress & AddressMask) | flags;
        return true;
    }

    private static ulong* EnsureTable(ulong* entry)
    {
        if ((*entry & Present) != 0)
        {
            if ((*entry & LargePage) != 0) return null;
            *entry |= User | Writable;
            return (ulong*)(*entry & AddressMask);
        }
        ulong tableAddress = Kernel.AllocatePhysicalPageForPageTable();
        if (tableAddress == 0) return null;
        ZeroPage(tableAddress);
        *entry = tableAddress | Present | Writable | User;
        return (ulong*)tableAddress;
    }

    private static void ApplyProtection(ulong* entry, bool writable, bool executable)
    {
        if (writable) *entry |= Writable; else *entry &= ~Writable;
        if (executable) *entry &= ~NoExecute; else *entry |= NoExecute;
    }

    private static bool ValidateEntry(ulong entry, bool requireWritable)
    {
        if ((entry & (Present | User)) != (Present | User)) return false;
        return !requireWritable || (entry & Writable) != 0;
    }

    private static void ZeroPage(ulong address)
    {
        ulong* words = (ulong*)address;
        for (nuint index = 0; index < PageSize / 8; index++) words[index] = 0;
    }

    private static ulong AlignUp(ulong value, ulong alignment)
    {
        ulong mask = alignment - 1;
        if (value > 0xFFFFFFFFFFFFFFFFUL - mask) return 0;
        return (value + mask) & ~mask;
    }
}

[StructLayout(LayoutKind.Sequential)]
internal struct UserDescriptorTransfer
{
    internal byte Type;
    internal byte Reserved0;
    internal ushort StoredFlags;
    internal uint Handle;
    internal ulong Offset;
}

internal static unsafe class UserDescriptorTable
{
    internal const byte NetworkFlag = 0x80;
    internal const byte EpollFlag = 0x40;
    internal const byte EventFlag = 0x20;
    internal const byte PipeReadFlag = 0x10;
    internal const byte PipeWriteFlag = 0x08;
    internal const byte LocalSocketFlag = 0x04;
    internal const byte CapabilityHandleFlag = 0x02;
    internal const byte RegularFileFlag = 0x01;
    internal const byte PseudoFileFlag = 0x03;
    internal const byte SignalFlag = 0x05;
    internal const byte TimerFlag = 0x06;
    internal const int DescriptorCount = UserProcessLimits.DescriptorCount;

    internal static int AllocateNetwork(UserProcess* process, int socketHandle)
    {
        return AllocateSpecial(process, NetworkFlag, (uint)socketHandle);
    }

    internal static int AllocateCapability(UserProcess* process, uint objectToken, ulong address, ushort rights)
    {
        int descriptor = AllocateSpecial(process, CapabilityHandleFlag, objectToken);
        if (descriptor < 0) return descriptor;
        UserFileDescriptor* descriptors = (UserFileDescriptor*)process->FileDescriptors;
        descriptors[descriptor].Offset = (address & 0x0000FFFFFFFFFFFFUL) | ((ulong)rights << 48);
        return descriptor;
    }

    internal static int AllocateCapabilityAt(UserProcess* process, int descriptor,
        uint objectToken, ulong address, ushort rights)
    {
        int allocated = AllocateSpecialAt(process, descriptor, CapabilityHandleFlag, objectToken);
        if (allocated < 0) return allocated;
        UserFileDescriptor* descriptors = (UserFileDescriptor*)process->FileDescriptors;
        descriptors[allocated].Offset = (address & 0x0000FFFFFFFFFFFFUL) | ((ulong)rights << 48);
        return allocated;
    }

    internal static bool TryGetCapability(UserProcess* process, int descriptor, out uint objectToken,
        out ulong address, out ushort rights)
    {
        objectToken = 0;
        address = 0;
        rights = 0;
        if (!TryGetSpecial(process, descriptor, CapabilityHandleFlag, out objectToken)) return false;
        UserFileDescriptor* descriptors = (UserFileDescriptor*)process->FileDescriptors;
        address = descriptors[descriptor].Offset & 0x0000FFFFFFFFFFFFUL;
        rights = (ushort)(descriptors[descriptor].Offset >> 48);
        return true;
    }

    internal static int AllocateSpecial(UserProcess* process, byte typeFlag, uint handle)
    {
        int descriptor = FindFreeDescriptor(process, 3);
        return descriptor < 0 ? descriptor : AllocateSpecialAt(process, descriptor, typeFlag, handle);
    }

    internal static int FindFreeDescriptor(UserProcess* process, int minimumDescriptor)
    {
        if (process == null || minimumDescriptor < 0 || minimumDescriptor >= DescriptorCount) return -22;
        if (minimumDescriptor < 3) minimumDescriptor = 3;
        UserFileDescriptor* descriptors = (UserFileDescriptor*)process->FileDescriptors;
        for (int index = minimumDescriptor; index < DescriptorCount; index++)
            if (descriptors[index].Used == 0) return index;
        return -24;
    }

    internal static int AllocateSpecialAt(UserProcess* process, int descriptor, byte typeFlag, uint handle)
    {
        if (process == null || descriptor < 3 || descriptor >= DescriptorCount || typeFlag == 0) return -22;
        UserFileDescriptor* descriptors = (UserFileDescriptor*)process->FileDescriptors;
        if (descriptors[descriptor].Used != 0) return -16;
        descriptors[descriptor].Used = 1;
        descriptors[descriptor].Flags = typeFlag;
        descriptors[descriptor].Reserved = 0;
        descriptors[descriptor].VfsHandle = handle;
        descriptors[descriptor].Offset = 0;
        return descriptor;
    }

    internal static bool TryGetNetwork(UserProcess* process, int descriptor, out int socketHandle)
    {
        socketHandle = -1;
        if (!TryGetSpecial(process, descriptor, NetworkFlag, out uint handle)) return false;
        socketHandle = (int)handle;
        return NetworkSocketManager.Get(socketHandle) != null;
    }

    internal static bool TryGetSpecial(UserProcess* process, int descriptor, byte typeFlag, out uint handle)
    {
        handle = 0;
        if (process == null || descriptor < 3 || descriptor >= DescriptorCount) return false;
        UserFileDescriptor* descriptors = (UserFileDescriptor*)process->FileDescriptors;
        UserFileDescriptor* entry = &descriptors[descriptor];
        if (entry->Used == 0 || entry->Flags != typeFlag) return false;
        handle = entry->VfsHandle;
        return true;
    }

    internal static byte GetType(UserProcess* process, int descriptor)
    {
        if (process == null || descriptor < 0 || descriptor >= DescriptorCount) return 0;
        UserFileDescriptor* descriptors = (UserFileDescriptor*)process->FileDescriptors;
        return descriptors[descriptor].Used == 0 ? (byte)0 : descriptors[descriptor].Flags;
    }

    internal static bool IsOpen(UserProcess* process, int descriptor)
    {
        if (process == null || descriptor < 0 || descriptor >= DescriptorCount) return false;
        UserFileDescriptor* descriptors = (UserFileDescriptor*)process->FileDescriptors;
        return descriptors[descriptor].Used != 0;
    }

    internal static ushort GetOpenFlags(UserProcess* process, int descriptor)
    {
        if (process == null || descriptor < 0 || descriptor >= DescriptorCount) return 0;
        UserFileDescriptor* descriptors = (UserFileDescriptor*)process->FileDescriptors;
        return descriptors[descriptor].Used == 0 ? (ushort)0 : (ushort)(descriptors[descriptor].Reserved & 0x0800);
    }

    internal static bool SetOpenFlags(UserProcess* process, int descriptor, ushort flags)
    {
        if (process == null || descriptor < 0 || descriptor >= DescriptorCount) return false;
        UserFileDescriptor* descriptors = (UserFileDescriptor*)process->FileDescriptors;
        if (descriptors[descriptor].Used == 0) return false;
        descriptors[descriptor].Reserved = (ushort)((descriptors[descriptor].Reserved & 0x0001) |
            (flags & 0x0800));
        return true;
    }

    internal static int GetDescriptorFlags(UserProcess* process, int descriptor)
    {
        if (process == null || descriptor < 0 || descriptor >= DescriptorCount) return -9;
        UserFileDescriptor* descriptors = (UserFileDescriptor*)process->FileDescriptors;
        if (descriptors[descriptor].Used == 0) return -9;
        return descriptors[descriptor].Reserved & 0x0001;
    }

    internal static bool SetDescriptorFlags(UserProcess* process, int descriptor, ulong flags)
    {
        if (process == null || descriptor < 0 || descriptor >= DescriptorCount || (flags & ~1UL) != 0) return false;
        UserFileDescriptor* descriptors = (UserFileDescriptor*)process->FileDescriptors;
        if (descriptors[descriptor].Used == 0) return false;
        descriptors[descriptor].Reserved = (ushort)((descriptors[descriptor].Reserved & 0x0800) |
            (ushort)flags);
        return true;
    }

    internal static bool ApplyLinuxFlags(UserProcess* process, int descriptor, ulong flags)
    {
        if (process == null || descriptor < 0 || descriptor >= DescriptorCount) return false;
        UserFileDescriptor* descriptors = (UserFileDescriptor*)process->FileDescriptors;
        if (descriptors[descriptor].Used == 0) return false;
        ushort stored = 0;
        if ((flags & 0x800UL) != 0) stored |= 0x0800;
        if ((flags & 0x80000UL) != 0) stored |= 0x0001;
        descriptors[descriptor].Reserved = stored;
        return true;
    }

    internal static bool CaptureForTransfer(UserProcess* source, int descriptor,
        out UserDescriptorTransfer transfer)
    {
        transfer = default;
        if (source == null || descriptor < 3 || descriptor >= DescriptorCount) return false;
        UserFileDescriptor* descriptors = (UserFileDescriptor*)source->FileDescriptors;
        UserFileDescriptor* entry = &descriptors[descriptor];
        if (entry->Used == 0) return false;
        byte type = entry->Flags;
        bool retained = false;
        if (type == RegularFileFlag)
            retained = PosixRegularFileManager.AddReference((int)entry->VfsHandle);
        else if (type == EventFlag)
            retained = PosixEventCounter.AddReference((int)entry->VfsHandle);
        else if (type == PipeReadFlag || type == PipeWriteFlag)
            retained = PosixPipeManager.AddReference((int)entry->VfsHandle, type == PipeReadFlag);
        else if (type == LocalSocketFlag)
            retained = PosixLocalSocketManager.AddReference((int)entry->VfsHandle);
        else if (type == NetworkFlag)
            retained = NetworkSocketManager.AddReference((int)entry->VfsHandle);
        else if (type == EpollFlag)
            retained = PosixEventMultiplexer.AddReference((int)entry->VfsHandle);
        else if (type == PseudoFileFlag)
            retained = LinuxPseudoFileRuntime.AddReference((int)entry->VfsHandle);
        else if (type == SignalFlag)
            retained = LinuxSignalFileRuntime.AddReference((int)entry->VfsHandle);
        else if (type == TimerFlag)
            retained = LinuxTimerFileRuntime.AddReference((int)entry->VfsHandle);
        else if (type == CapabilityHandleFlag)
        {
            retained = SecureHandleManager.RetainForDescriptorTransfer(source, descriptor,
                out uint objectToken, out ulong address, out ushort rights);
            if (retained)
            {
                transfer.Handle = objectToken;
                transfer.Offset = (address & 0x0000FFFFFFFFFFFFUL) | ((ulong)rights << 48);
            }
        }
        if (!retained) return false;
        transfer.Type = type;
        // File status flags (for example O_NONBLOCK) follow the open file
        // description. FD_CLOEXEC is per-descriptor and is controlled by
        // MSG_CMSG_CLOEXEC on recvmsg, not inherited from the sender.
        transfer.StoredFlags = (ushort)(entry->Reserved & 0x0800);
        if (type != CapabilityHandleFlag)
        {
            transfer.Handle = entry->VfsHandle;
            transfer.Offset = entry->Offset;
        }
        return true;
    }

    internal static int InstallTransferred(UserProcess* destination,
        UserDescriptorTransfer* transfer)
    {
        int descriptor = FindFreeDescriptor(destination, 3);
        return descriptor < 0 ? descriptor : InstallTransferredAt(destination, transfer, descriptor);
    }

    private static int InstallTransferredAt(UserProcess* destination,
        UserDescriptorTransfer* transfer, int descriptor)
    {
        if (destination == null || transfer == null || transfer->Type == 0 ||
            descriptor < 3 || descriptor >= DescriptorCount) return -22;
        byte type = transfer->Type;
        if (type == NetworkFlag &&
            !ChromiumSandboxManager.HasCapability(destination, ProcessCapability.Network)) return -13;
        bool ipcType = type == EpollFlag || type == EventFlag || type == PipeReadFlag ||
            type == PipeWriteFlag || type == LocalSocketFlag || type == SignalFlag ||
            type == TimerFlag;
        if (ipcType && !ChromiumSandboxManager.HasCapability(destination, ProcessCapability.Ipc)) return -13;
        if (type == CapabilityHandleFlag &&
            (!ChromiumSandboxManager.HasCapability(destination, ProcessCapability.Ipc) ||
             !ChromiumSandboxManager.HasCapability(destination, ProcessCapability.SharedMemory))) return -13;
        if (type == RegularFileFlag && !PosixRegularFileManager.CanRetain(destination, transfer->Handle))
            return -13;
        if (type == PseudoFileFlag && !LinuxPseudoFileRuntime.CanInstall(destination,
            (int)transfer->Handle)) return -13;
        if (IsOpen(destination, descriptor)) return -16;

        if (type == CapabilityHandleFlag)
        {
            ulong address = transfer->Offset & 0x0000FFFFFFFFFFFFUL;
            ushort rights = (ushort)(transfer->Offset >> 48);
            if (!SecureHandleManager.InstallTransferredDescriptor(destination, descriptor,
                transfer->Handle, address, rights)) return -12;
        }
        else if (AllocateSpecialAt(destination, descriptor, type, transfer->Handle) < 0)
            return -24;
        UserFileDescriptor* descriptors = (UserFileDescriptor*)destination->FileDescriptors;
        descriptors[descriptor].Offset = transfer->Offset;
        descriptors[descriptor].Reserved = transfer->StoredFlags;
        return descriptor;
    }

    internal static int Duplicate(UserProcess* process, int sourceDescriptor,
        int minimumDescriptor, int exactDescriptor, bool closeOnExec, bool rejectSame)
    {
        if (process == null || sourceDescriptor < 0 || sourceDescriptor >= DescriptorCount) return -9;
        bool standardSource = sourceDescriptor <= 2;
        if (!standardSource && !IsOpen(process, sourceDescriptor)) return -9;
        int target = exactDescriptor;
        if (target >= 0)
        {
            if (target < 0 || target >= DescriptorCount) return -9;
            if (target == sourceDescriptor) return rejectSame ? -22 : target;
            if (target < 3)
            {
                // DefenderOS exposes the three conventional console streams as
                // immutable kernel descriptors. Duplicating another console
                // stream onto them is semantically equivalent; replacing them
                // with arbitrary IPC objects is intentionally unsupported.
                return standardSource ? target : -95;
            }
        }
        else
        {
            target = FindFreeDescriptor(process, minimumDescriptor < 3 ? 3 : minimumDescriptor);
            if (target < 0) return target;
        }

        if (standardSource)
        {
            if (IsOpen(process, target)) Close(process, target);
            return LinuxPseudoFileRuntime.DuplicateStandardAt(process, target,
                sourceDescriptor == 0, closeOnExec);
        }

        UserDescriptorTransfer transfer;
        if (!CaptureForTransfer(process, sourceDescriptor, out transfer)) return -9;
        transfer.StoredFlags = (ushort)((transfer.StoredFlags & 0x0800) |
            (closeOnExec ? 0x0001 : 0));
        if (IsOpen(process, target)) Close(process, target);
        int result = InstallTransferredAt(process, &transfer, target);
        if (result < 0) ReleaseTransferred(&transfer);
        return result;
    }

    internal static void ReleaseTransferred(UserDescriptorTransfer* transfer)
    {
        if (transfer == null || transfer->Type == 0) return;
        if (transfer->Type == RegularFileFlag)
            PosixRegularFileManager.ReleaseReference((int)transfer->Handle);
        else if (transfer->Type == EventFlag)
            PosixEventCounter.Close((int)transfer->Handle);
        else if (transfer->Type == PipeReadFlag || transfer->Type == PipeWriteFlag)
            PosixPipeManager.CloseEndpoint((int)transfer->Handle, transfer->Type == PipeReadFlag);
        else if (transfer->Type == LocalSocketFlag)
            PosixLocalSocketManager.CloseEndpoint((int)transfer->Handle);
        else if (transfer->Type == NetworkFlag)
            NetworkSocketManager.Close((int)transfer->Handle);
        else if (transfer->Type == EpollFlag)
            PosixEventMultiplexer.Close((int)transfer->Handle);
        else if (transfer->Type == PseudoFileFlag)
            LinuxPseudoFileRuntime.Close((int)transfer->Handle);
        else if (transfer->Type == SignalFlag)
            LinuxSignalFileRuntime.Close((int)transfer->Handle);
        else if (transfer->Type == TimerFlag)
            LinuxTimerFileRuntime.Close((int)transfer->Handle);
        else if (transfer->Type == CapabilityHandleFlag)
            SecureHandleManager.ReleaseTransferredDescriptor(transfer->Handle);
        *transfer = default;
    }

    internal static bool CloneForFork(UserProcess* source, UserProcess* destination)
    {
        if (source == null || destination == null) return false;
        UserFileDescriptor* sourceDescriptors = (UserFileDescriptor*)source->FileDescriptors;
        for (int descriptor = 3; descriptor < DescriptorCount; descriptor++)
        {
            UserFileDescriptor* entry = &sourceDescriptors[descriptor];
            if (entry->Used == 0) continue;
            bool retained = false;
            if (entry->Flags == RegularFileFlag)
                retained = PosixRegularFileManager.CloneToProcess(source, destination, descriptor, descriptor);
            else if (entry->Flags == EventFlag)
                retained = PosixEventCounter.AddReference((int)entry->VfsHandle) &&
                    AllocateSpecialAt(destination, descriptor, EventFlag, entry->VfsHandle) >= 0;
            else if (entry->Flags == PipeReadFlag || entry->Flags == PipeWriteFlag)
                retained = PosixPipeManager.AddReference((int)entry->VfsHandle, entry->Flags == PipeReadFlag) &&
                    AllocateSpecialAt(destination, descriptor, entry->Flags, entry->VfsHandle) >= 0;
            else if (entry->Flags == LocalSocketFlag)
                retained = PosixLocalSocketManager.AddReference((int)entry->VfsHandle) &&
                    AllocateSpecialAt(destination, descriptor, LocalSocketFlag, entry->VfsHandle) >= 0;
            else if (entry->Flags == NetworkFlag)
                retained = NetworkSocketManager.AddReference((int)entry->VfsHandle) &&
                    AllocateSpecialAt(destination, descriptor, NetworkFlag, entry->VfsHandle) >= 0;
            else if (entry->Flags == PseudoFileFlag)
                retained = LinuxPseudoFileRuntime.AddReference((int)entry->VfsHandle) &&
                    AllocateSpecialAt(destination, descriptor, PseudoFileFlag, entry->VfsHandle) >= 0;
            else if (entry->Flags == SignalFlag)
                retained = LinuxSignalFileRuntime.AddReference((int)entry->VfsHandle) &&
                    AllocateSpecialAt(destination, descriptor, SignalFlag, entry->VfsHandle) >= 0;
            else if (entry->Flags == TimerFlag)
                retained = LinuxTimerFileRuntime.AddReference((int)entry->VfsHandle) &&
                    AllocateSpecialAt(destination, descriptor, TimerFlag, entry->VfsHandle) >= 0;
            else if (entry->Flags == CapabilityHandleFlag)
                retained = SecureHandleManager.CloneForFork(source, destination, descriptor, descriptor);
            else if (entry->Flags == EpollFlag)
                retained = PosixEventMultiplexer.AddReference((int)entry->VfsHandle) &&
                    AllocateSpecialAt(destination, descriptor, EpollFlag, entry->VfsHandle) >= 0;
            if (!retained)
            {
                CloseAll(destination);
                return false;
            }
            UserFileDescriptor* destinationDescriptors = (UserFileDescriptor*)destination->FileDescriptors;
            destinationDescriptors[descriptor].Offset = entry->Offset;
            destinationDescriptors[descriptor].Reserved = entry->Reserved;
        }
        return true;
    }

    internal static void CloseOnExec(UserProcess* process)
    {
        if (process == null) return;
        UserFileDescriptor* descriptors = (UserFileDescriptor*)process->FileDescriptors;
        for (int descriptor = 3; descriptor < DescriptorCount; descriptor++)
            if (descriptors[descriptor].Used != 0 &&
                (descriptors[descriptor].Reserved & 0x0001) != 0) Close(process, descriptor);
    }

    internal static bool Close(UserProcess* process, int descriptor)
    {
        if (process == null || descriptor < 3 || descriptor >= DescriptorCount) return false;
        UserFileDescriptor* descriptors = (UserFileDescriptor*)process->FileDescriptors;
        UserFileDescriptor* entry = &descriptors[descriptor];
        if (entry->Used == 0) return false;
        bool closed;
        if (entry->Flags == NetworkFlag) closed = NetworkSocketManager.Close((int)entry->VfsHandle);
        else if (entry->Flags == EpollFlag) closed = PosixEventMultiplexer.Close((int)entry->VfsHandle);
        else if (entry->Flags == EventFlag) closed = PosixEventCounter.Close((int)entry->VfsHandle);
        else if (entry->Flags == PipeReadFlag || entry->Flags == PipeWriteFlag)
            closed = PosixPipeManager.CloseEndpoint((int)entry->VfsHandle, entry->Flags == PipeReadFlag);
        else if (entry->Flags == LocalSocketFlag)
            closed = PosixLocalSocketManager.CloseEndpoint((int)entry->VfsHandle);
        else if (entry->Flags == PseudoFileFlag)
            closed = LinuxPseudoFileRuntime.Close((int)entry->VfsHandle);
        else if (entry->Flags == SignalFlag)
            closed = LinuxSignalFileRuntime.Close((int)entry->VfsHandle);
        else if (entry->Flags == TimerFlag)
            closed = LinuxTimerFileRuntime.Close((int)entry->VfsHandle);
        else if (entry->Flags == CapabilityHandleFlag)
        {
            ulong address = entry->Offset & 0x0000FFFFFFFFFFFFUL;
            ushort rights = (ushort)(entry->Offset >> 48);
            closed = SecureHandleManager.Close(process, entry->VfsHandle, address, rights);
        }
        else if (entry->Flags == RegularFileFlag)
            closed = PosixRegularFileManager.Close(process, entry->VfsHandle);
        else closed = false;
        *entry = default;
        return closed;
    }

    internal static void EnforceCapabilities(UserProcess* process)
    {
        if (process == null) return;
        bool networkAllowed = (process->Capabilities & (ulong)ProcessCapability.Network) != 0;
        bool ipcAllowed = (process->Capabilities & (ulong)ProcessCapability.Ipc) != 0;
        bool sharedMemoryAllowed = (process->Capabilities & (ulong)ProcessCapability.SharedMemory) != 0;
        for (int index = 3; index < DescriptorCount; index++)
        {
            byte type = GetType(process, index);
            bool ipcDescriptor = type == EpollFlag || type == EventFlag ||
                type == PipeReadFlag || type == PipeWriteFlag || type == LocalSocketFlag ||
                type == SignalFlag || type == TimerFlag;
            if ((!networkAllowed && type == NetworkFlag) ||
                (!ipcAllowed && ipcDescriptor) ||
                ((!ipcAllowed || !sharedMemoryAllowed) && type == CapabilityHandleFlag) ||
                (type == RegularFileFlag && !PosixRegularFileManager.CanRetain(process,
                    ((UserFileDescriptor*)process->FileDescriptors)[index].VfsHandle)))
                Close(process, index);
        }
    }

    internal static void CloseAll(UserProcess* process)
    {
        if (process == null) return;
        for (int index = 3; index < DescriptorCount; index++)
            if (GetType(process, index) != 0) Close(process, index);
        // A Win32 process can be terminated without calling ExitProcess. Release
        // its share-mode records from the common descriptor teardown path.
        if (process->Personality == UserProcessPersonality.Windows)
            DefenderWin32FileApiRuntime.ReleaseProcess(process);
    }
}

[StructLayout(LayoutKind.Sequential)]
internal struct PosixMessageHeader
{
    internal ulong Name;
    internal uint NameLength;
    internal uint Reserved0;
    internal ulong Vectors;
    internal ulong VectorCount;
    internal ulong Control;
    internal ulong ControlLength;
    internal int Flags;
    internal uint Reserved1;
}

internal static unsafe class UserSocketApi
{
    private const ulong LinuxOpenNonBlocking = 0x0800UL;
    private const ulong SocketLevel = 1;
    private const ulong SocketReceiveTimeout = 20;
    private const ulong SocketSendTimeout = 21;
    private const int AddressFamilyInternet = 2;
    private const int AddressFamilyAppleTalk = 5;
    private const int AddressFamilyInternet6 = 10;
    private const int SocketStream = 1;
    private const int SocketDatagram = 2;
    private const int InternetProtocolTcp = 6;
    private const int InternetProtocolUdp = 17;
    private const int MaximumDatagramBytes = 1400;
    private const int MaximumReceiveBytes = 4096;
    private const int SocketAddressIpv4Bytes = 16;
    private const int SocketAddressAppleTalkBytes = 16;
    private const int SocketAddressIpv6Bytes = 28;

    internal static long Socket(UserProcess* process, ulong domain, ulong type, ulong protocol)
    {
        if (process == null || (domain != AddressFamilyInternet && domain != AddressFamilyInternet6 &&
            domain != AddressFamilyAppleTalk)) return -97;
        bool appleTalk = domain == AddressFamilyAppleTalk;
        int baseType = (int)(type & 0x0FUL);
        NetworkSocketType networkType;
        byte networkProtocol;
        if (baseType == SocketStream)
        {
            if (appleTalk) return -94;
            if (protocol != 0 && protocol != InternetProtocolTcp) return -93;
            networkType = NetworkSocketType.Stream;
            networkProtocol = InternetProtocolTcp;
        }
        else if (baseType == SocketDatagram)
        {
            if (appleTalk)
            {
                if (protocol > 255) return -93;
                networkType = NetworkSocketType.Datagram;
                networkProtocol = protocol == 0 ? (byte)1 : (byte)protocol;
            }
            else
            {
                if (protocol != 0 && protocol != InternetProtocolUdp) return -93;
                networkType = NetworkSocketType.Datagram;
                networkProtocol = InternetProtocolUdp;
            }
        }
        else return -94;

        NetworkAddressFamily family = domain == AddressFamilyInternet6
            ? NetworkAddressFamily.IPv6 : domain == AddressFamilyAppleTalk
                ? NetworkAddressFamily.AppleTalk : NetworkAddressFamily.IPv4;
        int handle = NetworkSocketManager.Open(networkType, networkProtocol, family,
            process->ProcessId, process->Personality);
        if (handle < 0) return handle;
        int descriptor = UserDescriptorTable.AllocateNetwork(process, handle);
        if (descriptor < 0)
        {
            NetworkSocketManager.Close(handle);
            return descriptor;
        }
        return descriptor;
    }

    internal static long Bind(UserProcess* process, ulong descriptor, ulong addressPointer, ulong addressLength)
    {
        if (!UserDescriptorTable.TryGetNetwork(process, (int)descriptor, out int handle)) return -9;
        byte* addressV6 = stackalloc byte[16];
        if (!ReadSocketAddress(process, addressPointer, addressLength, out NetworkAddressFamily family,
            out uint address, addressV6, out ushort port)) return -14;
        if (family != NetworkSocketManager.GetFamily(handle)) return -97;
        bool bound = family == NetworkAddressFamily.IPv6
            ? NetworkSocketManager.BindV6(handle, addressV6, port)
            : family == NetworkAddressFamily.AppleTalk
                ? NetworkSocketManager.BindAppleTalk(handle, address, port)
                : NetworkSocketManager.Bind(handle, address, port);
        return bound ? 0 : -98;
    }

    internal static long Connect(UserProcess* process, ulong descriptor, ulong addressPointer, ulong addressLength)
    {
        if (!UserDescriptorTable.TryGetNetwork(process, (int)descriptor, out int handle)) return -9;
        byte* addressV6 = stackalloc byte[16];
        if (!ReadSocketAddress(process, addressPointer, addressLength, out NetworkAddressFamily family,
            out uint address, addressV6, out ushort port)) return -14;
        if (family != NetworkSocketManager.GetFamily(handle) || port == 0) return -22;
        uint connectTimeout = NetworkSocketManager.GetSendTimeout(handle);
        if (connectTimeout == 0) connectTimeout = 1500;
        ulong interruptFlags = Kernel.BeginInterruptibleIo();
        bool connected = family == NetworkAddressFamily.IPv6
            ? !Ipv6AddressUtility.IsZero(addressV6) &&
                NetworkSocketManager.ConnectV6(handle, addressV6, port, connectTimeout)
            : family == NetworkAddressFamily.AppleTalk
                ? NetworkSocketManager.ConnectAppleTalk(handle, address, port)
                : address != 0 && NetworkSocketManager.Connect(handle, address, port, connectTimeout);
        Kernel.EndInterruptibleIo(interruptFlags);
        return connected ? 0 : -111;
    }

    internal static long Send(UserProcess* process, ulong descriptor, ulong bufferPointer, ulong length)
    {
        if (!UserDescriptorTable.TryGetNetwork(process, (int)descriptor, out int handle)) return -9;
        int socketType = NetworkSocketManager.GetSocketType(handle);
        if (socketType == 0) return -9;
        if (socketType == SocketDatagram && length > MaximumDatagramBytes) return -90;
        if (socketType == SocketStream && length > 65536UL) return -90;
        if (length == 0) return 0;

        byte* buffer = stackalloc byte[MaximumDatagramBytes];
        bool nonBlocking = (UserDescriptorTable.GetOpenFlags(process, (int)descriptor) &
            LinuxOpenNonBlocking) != 0;
        uint timeout = nonBlocking ? 0U : NetworkSocketManager.GetSendTimeout(handle);
        int total = 0;
        long result = 0;
        ushort maximumSegment = NetworkSocketManager.GetMaximumSegmentSize(handle);
        if (socketType == SocketStream &&
            (maximumSegment == 0 || maximumSegment > MaximumDatagramBytes))
            maximumSegment = MaximumDatagramBytes;

        ulong interruptFlags = Kernel.BeginInterruptibleIo();
        while ((ulong)total < length)
        {
            int remaining = (int)(length - (ulong)total);
            int chunk = socketType == SocketDatagram ? remaining :
                (remaining > maximumSegment ? maximumSegment : remaining);
            if (!UserMemoryAccess.CopyFromUser(process, buffer, bufferPointer + (ulong)total,
                (nuint)chunk))
            {
                result = total > 0 ? total : -14;
                break;
            }
            int sent = nonBlocking
                ? NetworkSocketManager.Send(handle, buffer, chunk)
                : NetworkSocketManager.SendBlocking(handle, buffer, chunk, timeout);
            if (sent <= 0)
            {
                result = total > 0 ? total : sent;
                break;
            }
            total += sent;
            if (socketType == SocketDatagram) break;
        }
        if (result == 0) result = total;
        Kernel.EndInterruptibleIo(interruptFlags);
        return result;
    }

    internal static long Receive(UserProcess* process, ulong descriptor, ulong bufferPointer, ulong length)
    {
        if (!UserDescriptorTable.TryGetNetwork(process, (int)descriptor, out int handle)) return -9;
        if (length == 0) return 0;
        int requested = length > MaximumReceiveBytes ? MaximumReceiveBytes : (int)length;
        byte* buffer = stackalloc byte[MaximumReceiveBytes];
        bool nonBlocking = (UserDescriptorTable.GetOpenFlags(process, (int)descriptor) &
            LinuxOpenNonBlocking) != 0;
        uint timeout = nonBlocking ? 0U : NetworkSocketManager.GetReceiveTimeout(handle);
        ulong interruptFlags = Kernel.BeginInterruptibleIo();
        int read = NetworkSocketManager.Receive(handle, buffer, requested, timeout);
        Kernel.EndInterruptibleIo(interruptFlags);
        if (read <= 0) return read;
        return UserMemoryAccess.CopyToUser(process, bufferPointer, buffer, (nuint)read) ? read : -14;
    }

    internal static long SendTo(UserProcess* process, ulong descriptor, ulong bufferPointer, ulong length,
        ulong addressPointer, ulong addressLength)
    {
        if (addressPointer == 0 && addressLength == 0)
            return Send(process, descriptor, bufferPointer, length);
        if (!UserDescriptorTable.TryGetNetwork(process, (int)descriptor, out int handle)) return -9;
        if (length > MaximumDatagramBytes) return -90;
        byte* addressV6 = stackalloc byte[16];
        if (!ReadSocketAddress(process, addressPointer, addressLength, out NetworkAddressFamily family,
            out uint address, addressV6, out ushort port)) return -14;
        if (family != NetworkSocketManager.GetFamily(handle) || port == 0) return -22;
        byte* buffer = stackalloc byte[MaximumDatagramBytes];
        if (length != 0 && !UserMemoryAccess.CopyFromUser(process, buffer, bufferPointer,
            (nuint)length)) return -14;
        ulong interruptFlags = Kernel.BeginInterruptibleIo();
        long result;
        if (family == NetworkAddressFamily.IPv6)
            result = Ipv6AddressUtility.IsZero(addressV6) ? -22 :
                NetworkSocketManager.SendToV6(handle, addressV6, port, buffer, (int)length);
        else
            result = address == 0 ? -22 :
                NetworkSocketManager.SendTo(handle, address, port, buffer, (int)length);
        Kernel.EndInterruptibleIo(interruptFlags);
        return result;
    }

    internal static long ReceiveFrom(UserProcess* process, ulong descriptor, ulong bufferPointer, ulong length,
        ulong addressPointer, ulong addressLengthPointer)
    {
        if (addressPointer == 0 && addressLengthPointer == 0)
            return Receive(process, descriptor, bufferPointer, length);
        if (!UserDescriptorTable.TryGetNetwork(process, (int)descriptor, out int handle)) return -9;
        if (length == 0) return 0;
        int requested = length > MaximumReceiveBytes ? MaximumReceiveBytes : (int)length;
        byte* buffer = stackalloc byte[MaximumReceiveBytes];
        NetworkAddressFamily family = NetworkSocketManager.GetFamily(handle);
        bool nonBlocking = (UserDescriptorTable.GetOpenFlags(process, (int)descriptor) &
            LinuxOpenNonBlocking) != 0;
        uint timeout = nonBlocking ? 0U : NetworkSocketManager.GetReceiveTimeout(handle);
        int read;
        uint sourceAddress = 0;
        ushort sourcePort;
        byte* sourceAddressV6 = stackalloc byte[16];
        ulong interruptFlags = Kernel.BeginInterruptibleIo();
        if (family == NetworkAddressFamily.IPv6)
            read = NetworkSocketManager.ReceiveFromV6(handle, buffer, requested, timeout,
                sourceAddressV6, out sourcePort);
        else
            read = NetworkSocketManager.ReceiveFrom(handle, buffer, requested, timeout,
                out sourceAddress, out sourcePort);
        Kernel.EndInterruptibleIo(interruptFlags);
        if (read <= 0) return read;
        if (!UserMemoryAccess.CopyToUser(process, bufferPointer, buffer, (nuint)read)) return -14;
        int socketAddressBytes = family == NetworkAddressFamily.IPv6
            ? SocketAddressIpv6Bytes : SocketAddressIpv4Bytes;
        if (addressPointer != 0)
        {
            byte* socketAddress = stackalloc byte[SocketAddressIpv6Bytes];
            WriteSocketAddress(socketAddress, family, sourceAddress, sourceAddressV6, sourcePort);
            if (!UserMemoryAccess.CopyToUser(process, addressPointer, socketAddress,
                (nuint)socketAddressBytes)) return -14;
        }
        if (addressLengthPointer != 0)
        {
            uint lengthValue = (uint)socketAddressBytes;
            if (!UserMemoryAccess.CopyToUser(process, addressLengthPointer, &lengthValue,
                (nuint)sizeof(uint))) return -14;
        }
        return read;
    }

    internal static long Listen(UserProcess* process, ulong descriptor, ulong backlog)
    {
        if (!UserDescriptorTable.TryGetNetwork(process, (int)descriptor, out int handle)) return -9;
        if (backlog > 16) backlog = 16;
        return NetworkSocketManager.Listen(handle, (int)backlog) ? 0 : -22;
    }

    internal static long Accept(UserProcess* process, ulong descriptor, ulong addressPointer,
        ulong addressLengthPointer)
    {
        if (!UserDescriptorTable.TryGetNetwork(process, (int)descriptor, out int listenerHandle)) return -9;
        int childHandle = NetworkSocketManager.Accept(listenerHandle, 0);
        if (childHandle < 0) return childHandle;
        int childDescriptor = UserDescriptorTable.AllocateNetwork(process, childHandle);
        if (childDescriptor < 0)
        {
            NetworkSocketManager.Close(childHandle);
            return childDescriptor;
        }
        NetworkAddressFamily family = NetworkSocketManager.GetFamily(childHandle);
        int socketAddressBytes = family == NetworkAddressFamily.IPv6
            ? SocketAddressIpv6Bytes : SocketAddressIpv4Bytes;
        if (addressPointer != 0)
        {
            bool hasPeer;
            uint address = 0;
            ushort port;
            byte* addressV6 = stackalloc byte[16];
            if (family == NetworkAddressFamily.IPv6)
                hasPeer = NetworkSocketManager.GetPeerV6(childHandle, addressV6, out port);
            else
                hasPeer = NetworkSocketManager.GetPeer(childHandle, out address, out port);
            if (hasPeer)
            {
                byte* socketAddress = stackalloc byte[SocketAddressIpv6Bytes];
                WriteSocketAddress(socketAddress, family, address, addressV6, port);
                if (!UserMemoryAccess.CopyToUser(process, addressPointer, socketAddress, (nuint)socketAddressBytes))
                {
                    UserDescriptorTable.Close(process, childDescriptor);
                    return -14;
                }
            }
        }
        if (addressLengthPointer != 0)
        {
            uint lengthValue = (uint)socketAddressBytes;
            if (!UserMemoryAccess.CopyToUser(process, addressLengthPointer, &lengthValue, (nuint)sizeof(uint)))
            {
                UserDescriptorTable.Close(process, childDescriptor);
                return -14;
            }
        }
        return childDescriptor;
    }

    internal static long SendMessage(UserProcess* process, ulong descriptor, ulong messagePointer,
        ulong flags)
    {
        if (flags != 0) return -95;
        if (!UserDescriptorTable.TryGetNetwork(process, (int)descriptor, out int handle)) return -9;
        PosixMessageHeader message;
        if (!UserMemoryAccess.CopyFromUser(process, &message, messagePointer,
            (nuint)sizeof(PosixMessageHeader))) return -14;
        if (message.VectorCount == 0 || message.VectorCount > PosixIoFoundation.MaximumVectorCount ||
            message.Control != 0 || message.ControlLength != 0) return -95;
        PosixIoVector* vectors = stackalloc PosixIoVector[PosixIoFoundation.MaximumVectorCount];
        nuint vectorBytes = (nuint)(message.VectorCount * (ulong)sizeof(PosixIoVector));
        if (!UserMemoryAccess.CopyFromUser(process, vectors, message.Vectors, vectorBytes)) return -14;
        ulong total = 0;
        for (int index = 0; index < (int)message.VectorCount; index++)
        {
            if (vectors[index].Length > MaximumReceiveBytes || total > MaximumReceiveBytes - vectors[index].Length)
                return -90;
            total += vectors[index].Length;
        }
        byte* payload = stackalloc byte[MaximumReceiveBytes];
        ulong cursor = 0;
        for (int index = 0; index < (int)message.VectorCount; index++)
        {
            if (vectors[index].Length != 0 && !UserMemoryAccess.CopyFromUser(process, payload + cursor,
                vectors[index].Base, (nuint)vectors[index].Length)) return -14;
            cursor += vectors[index].Length;
        }
        if (message.Name == 0)
        {
            int type = NetworkSocketManager.GetSocketType(handle);
            if (type == SocketDatagram) return NetworkSocketManager.Send(handle, payload, (int)total);
            ushort maximumSegment = NetworkSocketManager.GetMaximumSegmentSize(handle);
            if (maximumSegment == 0 || maximumSegment > MaximumDatagramBytes) maximumSegment = MaximumDatagramBytes;
            bool nonBlocking = (UserDescriptorTable.GetOpenFlags(process, (int)descriptor) & LinuxOpenNonBlocking) != 0;
            uint timeout = nonBlocking ? 0U : NetworkSocketManager.GetSendTimeout(handle);
            int sentTotal = 0;
            long sendResult = 0;
            ulong interruptFlags = Kernel.BeginInterruptibleIo();
            while (sentTotal < (int)total)
            {
                int remaining = (int)total - sentTotal;
                int chunk = remaining > maximumSegment ? maximumSegment : remaining;
                int sent = nonBlocking
                    ? NetworkSocketManager.Send(handle, payload + sentTotal, chunk)
                    : NetworkSocketManager.SendBlocking(handle, payload + sentTotal, chunk, timeout);
                if (sent <= 0)
                {
                    sendResult = sentTotal > 0 ? sentTotal : sent;
                    break;
                }
                sentTotal += sent;
            }
            if (sendResult == 0) sendResult = sentTotal;
            Kernel.EndInterruptibleIo(interruptFlags);
            return sendResult;
        }
        byte* addressV6 = stackalloc byte[16];
        if (!ReadSocketAddress(process, message.Name, message.NameLength,
            out NetworkAddressFamily family, out uint address, addressV6, out ushort port)) return -14;
        if (family != NetworkSocketManager.GetFamily(handle) || port == 0) return -22;
        return family == NetworkAddressFamily.IPv6
            ? NetworkSocketManager.SendToV6(handle, addressV6, port, payload, (int)total)
            : NetworkSocketManager.SendTo(handle, address, port, payload, (int)total);
    }

    internal static long ReceiveMessage(UserProcess* process, ulong descriptor, ulong messagePointer,
        ulong flags)
    {
        if (flags != 0) return -95;
        if (!UserDescriptorTable.TryGetNetwork(process, (int)descriptor, out int handle)) return -9;
        PosixMessageHeader message;
        if (!UserMemoryAccess.CopyFromUser(process, &message, messagePointer,
            (nuint)sizeof(PosixMessageHeader))) return -14;
        if (message.VectorCount == 0 || message.VectorCount > PosixIoFoundation.MaximumVectorCount ||
            message.Control != 0 || message.ControlLength != 0) return -95;
        PosixIoVector* vectors = stackalloc PosixIoVector[PosixIoFoundation.MaximumVectorCount];
        nuint vectorBytes = (nuint)(message.VectorCount * (ulong)sizeof(PosixIoVector));
        if (!UserMemoryAccess.CopyFromUser(process, vectors, message.Vectors, vectorBytes)) return -14;
        ulong total = 0;
        for (int index = 0; index < (int)message.VectorCount; index++)
        {
            if (vectors[index].Length > MaximumReceiveBytes || total > MaximumReceiveBytes - vectors[index].Length)
                return -90;
            if (vectors[index].Length != 0 &&
                !UserAddressSpaceManager.IsMapped(process, vectors[index].Base,
                    (nuint)vectors[index].Length, true)) return -14;
            total += vectors[index].Length;
        }
        if (!UserAddressSpaceManager.IsMapped(process, messagePointer,
                (nuint)sizeof(PosixMessageHeader), true)) return -14;
        if (message.Name != 0 && message.NameLength != 0 &&
            !UserAddressSpaceManager.IsMapped(process, message.Name, (nuint)message.NameLength, true)) return -14;
        byte* payload = stackalloc byte[MaximumReceiveBytes];
        NetworkAddressFamily family = NetworkSocketManager.GetFamily(handle);
        uint sourceAddress = 0;
        ushort sourcePort = 0;
        byte* sourceAddressV6 = stackalloc byte[16];
        bool nonBlocking = (UserDescriptorTable.GetOpenFlags(process, (int)descriptor) & LinuxOpenNonBlocking) != 0;
        uint timeout = nonBlocking ? 0U : NetworkSocketManager.GetReceiveTimeout(handle);
        ulong interruptFlags = Kernel.BeginInterruptibleIo();
        int read = family == NetworkAddressFamily.IPv6
            ? NetworkSocketManager.ReceiveFromV6(handle, payload, (int)total, timeout,
                sourceAddressV6, out sourcePort)
            : NetworkSocketManager.ReceiveFrom(handle, payload, (int)total, timeout,
                out sourceAddress, out sourcePort);
        Kernel.EndInterruptibleIo(interruptFlags);
        if (read <= 0) return read;
        int remaining = read;
        int offset = 0;
        for (int index = 0; index < (int)message.VectorCount && remaining > 0; index++)
        {
            int chunk = vectors[index].Length < (ulong)remaining ? (int)vectors[index].Length : remaining;
            if (chunk != 0 && !UserMemoryAccess.CopyToUser(process, vectors[index].Base,
                payload + offset, (nuint)chunk)) return -14;
            offset += chunk;
            remaining -= chunk;
        }
        if (message.Name != 0 && message.NameLength != 0)
        {
            int required = family == NetworkAddressFamily.IPv6 ? SocketAddressIpv6Bytes : SocketAddressIpv4Bytes;
            byte* socketAddress = stackalloc byte[SocketAddressIpv6Bytes];
            WriteSocketAddress(socketAddress, family, sourceAddress, sourceAddressV6, sourcePort);
            int copy = message.NameLength < (uint)required ? (int)message.NameLength : required;
            if (!UserMemoryAccess.CopyToUser(process, message.Name, socketAddress, (nuint)copy)) return -14;
            message.NameLength = (uint)required;
        }
        message.Flags = 0;
        return UserMemoryAccess.CopyToUser(process, messagePointer, &message,
            (nuint)sizeof(PosixMessageHeader)) ? read : -14;
    }

    internal static long GetSocketName(UserProcess* process, ulong descriptor, ulong addressPointer,
        ulong addressLengthPointer, bool peer)
    {
        if (!UserDescriptorTable.TryGetNetwork(process, (int)descriptor, out int handle)) return -9;
        if (addressPointer == 0 || addressLengthPointer == 0) return -14;
        uint suppliedLength;
        if (!UserMemoryAccess.CopyFromUser(process, &suppliedLength, addressLengthPointer,
            (nuint)sizeof(uint))) return -14;
        NetworkAddressFamily family = NetworkSocketManager.GetFamily(handle);
        uint address = 0;
        ushort port = 0;
        byte* addressV6 = stackalloc byte[16];
        bool available = peer
            ? (family == NetworkAddressFamily.IPv6
                ? NetworkSocketManager.GetPeerV6(handle, addressV6, out port)
                : NetworkSocketManager.GetPeer(handle, out address, out port))
            : (family == NetworkAddressFamily.IPv6
                ? NetworkSocketManager.GetLocalV6(handle, addressV6, out port)
                : NetworkSocketManager.GetLocal(handle, out address, out port));
        if (!available) return peer ? -107 : -22;
        int required = family == NetworkAddressFamily.IPv6 ? SocketAddressIpv6Bytes : SocketAddressIpv4Bytes;
        byte* socketAddress = stackalloc byte[SocketAddressIpv6Bytes];
        WriteSocketAddress(socketAddress, family, address, addressV6, port);
        int copy = suppliedLength < (uint)required ? (int)suppliedLength : required;
        if (copy != 0 && !UserMemoryAccess.CopyToUser(process, addressPointer, socketAddress, (nuint)copy)) return -14;
        uint requiredLength = (uint)required;
        return UserMemoryAccess.CopyToUser(process, addressLengthPointer, &requiredLength,
            (nuint)sizeof(uint)) ? 0 : -14;
    }

    internal static long SetSocketOption(UserProcess* process, ulong descriptor, ulong level,
        ulong option, ulong valuePointer, ulong valueLength)
    {
        if (!UserDescriptorTable.TryGetNetwork(process, (int)descriptor, out int handle)) return -9;
        if (valuePointer == 0) return -22;
        if (level == SocketLevel && (option == SocketReceiveTimeout || option == SocketSendTimeout))
        {
            if (valueLength < 16) return -22;
            long* value = stackalloc long[2];
            if (!UserMemoryAccess.CopyFromUser(process, value, valuePointer, 16)) return -14;
            if (value[0] < 0 || value[1] < 0 || value[1] >= 1000000L || value[0] > 3600L) return -22;
            ulong milliseconds = (ulong)value[0] * 1000UL + ((ulong)value[1] + 999UL) / 1000UL;
            uint ticks = milliseconds == 0 ? 0U :
                (uint)((milliseconds + 9UL) / 10UL > uint.MaxValue ? uint.MaxValue : (milliseconds + 9UL) / 10UL);
            return NetworkSocketManager.SetTimeout(handle, option == SocketReceiveTimeout, ticks) ? 0 : -9;
        }
        if (valueLength < 4) return -22;
        int scalar;
        if (!UserMemoryAccess.CopyFromUser(process, &scalar, valuePointer, 4)) return -14;
        if (level == 6 && option == 1) return scalar == 0 || scalar == 1 ? 0 : -22; // TCP_NODELAY
        return -92;
    }

    internal static long GetSocketOption(UserProcess* process, ulong descriptor, ulong level,
        ulong option, ulong valuePointer, ulong valueLengthPointer)
    {
        if (!UserDescriptorTable.TryGetNetwork(process, (int)descriptor, out int handle)) return -9;
        if (valuePointer == 0 || valueLengthPointer == 0) return -14;
        uint capacity;
        if (!UserMemoryAccess.CopyFromUser(process, &capacity, valueLengthPointer, 4)) return -14;
        if (level == SocketLevel && (option == SocketReceiveTimeout || option == SocketSendTimeout))
        {
            if (capacity < 16) return -22;
            uint ticks = option == SocketReceiveTimeout
                ? NetworkSocketManager.GetReceiveTimeout(handle)
                : NetworkSocketManager.GetSendTimeout(handle);
            ulong milliseconds = (ulong)ticks * 10UL;
            long* timeout = stackalloc long[2];
            timeout[0] = (long)(milliseconds / 1000UL);
            timeout[1] = (long)((milliseconds % 1000UL) * 1000UL);
            uint timeoutLength = 16;
            if (!UserMemoryAccess.CopyToUser(process, valuePointer, timeout, 16) ||
                !UserMemoryAccess.CopyToUser(process, valueLengthPointer, &timeoutLength, 4)) return -14;
            return 0;
        }
        if (capacity < 4) return -22;
        int value;
        if (level == 1 && option == 3) value = NetworkSocketManager.GetSocketType(handle); // SO_TYPE
        else if (level == 1 && option == 4) value = NetworkSocketManager.TakeLastError(handle); // SO_ERROR
        else if (level == 1 && option == 7) value = MaximumDatagramBytes; // SO_SNDBUF
        else if (level == 1 && option == 8) value = NetworkSocketLimits.ReceiveBufferCapacity; // SO_RCVBUF
        else if (level == 1 && option == 30) value = NetworkSocketManager.IsListening(handle) ? 1 : 0;
        else if (level == 6 && option == 1) value = 1; // immediate-send TCP path
        else return -92;
        uint resultLength = 4;
        if (!UserMemoryAccess.CopyToUser(process, valuePointer, &value, 4) ||
            !UserMemoryAccess.CopyToUser(process, valueLengthPointer, &resultLength, 4)) return -14;
        return 0;
    }

    internal static long Shutdown(UserProcess* process, ulong descriptor, ulong how)
    {
        if (how > 2) return -22;
        return UserDescriptorTable.Close(process, (int)descriptor) ? 0 : -9;
    }

    internal static long Close(UserProcess* process, ulong descriptor)
    {
        return UserDescriptorTable.Close(process, (int)descriptor) ? 0 : -9;
    }

    private static bool ReadSocketAddress(UserProcess* process, ulong pointer, ulong length,
        out NetworkAddressFamily family, out uint address, byte* addressV6, out ushort port)
    {
        family = (NetworkAddressFamily)0;
        address = 0;
        port = 0;
        Ipv6AddressUtility.Clear(addressV6);
        if (pointer == 0 || length < 2) return false;
        byte* socketAddress = stackalloc byte[SocketAddressIpv6Bytes];
        int copyLength = length >= SocketAddressIpv6Bytes ? SocketAddressIpv6Bytes : (int)length;
        for (int index = 0; index < SocketAddressIpv6Bytes; index++) socketAddress[index] = 0;
        if (!UserMemoryAccess.CopyFromUser(process, socketAddress, pointer, (nuint)copyLength)) return false;
        ushort rawFamily = (ushort)(socketAddress[0] | socketAddress[1] << 8);
        port = (ushort)((socketAddress[2] << 8) | socketAddress[3]);
        if (rawFamily == AddressFamilyInternet)
        {
            if (length < SocketAddressIpv4Bytes) return false;
            family = NetworkAddressFamily.IPv4;
            address = ((uint)socketAddress[4] << 24) | ((uint)socketAddress[5] << 16) |
                ((uint)socketAddress[6] << 8) | socketAddress[7];
            return true;
        }
        if (rawFamily == AddressFamilyAppleTalk)
        {
            if (length < SocketAddressAppleTalkBytes) return false;
            family = NetworkAddressFamily.AppleTalk;
            port = socketAddress[2];
            address = ((uint)((socketAddress[4] << 8) | socketAddress[5]) << 8) | socketAddress[6];
            return true;
        }
        if (rawFamily == AddressFamilyInternet6)
        {
            if (length < SocketAddressIpv6Bytes) return false;
            family = NetworkAddressFamily.IPv6;
            for (int index = 0; index < 16; index++) addressV6[index] = socketAddress[8 + index];
            return true;
        }
        return false;
    }

    private static void WriteSocketAddress(byte* socketAddress, NetworkAddressFamily family,
        uint address, byte* addressV6, ushort port)
    {
        for (int index = 0; index < SocketAddressIpv6Bytes; index++) socketAddress[index] = 0;
        int rawFamily = family == NetworkAddressFamily.IPv6
            ? AddressFamilyInternet6 : family == NetworkAddressFamily.AppleTalk
                ? AddressFamilyAppleTalk : AddressFamilyInternet;
        socketAddress[0] = (byte)rawFamily;
        socketAddress[1] = (byte)(rawFamily >> 8);
        if (family == NetworkAddressFamily.AppleTalk)
        {
            socketAddress[2] = (byte)port;
            ushort network = (ushort)(address >> 8);
            socketAddress[4] = (byte)(network >> 8);
            socketAddress[5] = (byte)network;
            socketAddress[6] = (byte)address;
        }
        else
        {
            socketAddress[2] = (byte)(port >> 8);
            socketAddress[3] = (byte)port;
            if (family == NetworkAddressFamily.IPv6)
            {
                for (int index = 0; index < 16; index++) socketAddress[8 + index] = addressV6[index];
            }
            else
            {
                socketAddress[4] = (byte)(address >> 24);
                socketAddress[5] = (byte)(address >> 16);
                socketAddress[6] = (byte)(address >> 8);
                socketAddress[7] = (byte)address;
            }
        }
    }
}

internal static unsafe class SystemCallDispatcher
{
    private const ulong MaximumTransfer = 4096;

    internal static long Dispatch(UserProcess* process, ulong number, ulong argument1, ulong argument2,
        ulong argument3, ulong argument4, ulong argument5, ulong argument6)
    {
        if (process == null) return -22;
        if (process->Personality != UserProcessPersonality.Defender)
            return CompatibilitySystemCallDispatcher.Dispatch(process, number, argument1, argument2,
                argument3, argument4, argument5, argument6);
        if (number >= (ulong)DefenderSystemCall.Socket && number <= (ulong)DefenderSystemCall.GetNetworkInfo &&
            (process->Capabilities & (ulong)ProcessCapability.Network) == 0) return -13;
        switch ((DefenderSystemCall)number)
        {
            case DefenderSystemCall.Exit:
                process->ExitCode = (byte)argument1;
                process->State = UserProcessState.Exited;
                UserDescriptorTable.CloseAll(process);
                ChromiumCompatibilityRuntime.ReleaseProcess(process);
                IpcManager.CloseProcessPorts(process->ProcessId);
                return process->ExitCode;
            case DefenderSystemCall.GetProcessId:
                return process->ProcessId;
            case DefenderSystemCall.Write:
                if (UserDescriptorTable.TryGetNetwork(process, (int)argument1, out _))
                    return UserSocketApi.Send(process, argument1, argument2, argument3);
                if (argument1 != 1 && argument1 != 2) return -9;
                if (argument3 > MaximumTransfer) return -7;
                if (!UserAddressSpaceManager.IsMapped(process, argument2, (nuint)argument3, false)) return -14;
                for (ulong index = 0; index < argument3; index++) Kernel.ConsoleWriteByte(*(byte*)(argument2 + index));
                return (long)argument3;
            case DefenderSystemCall.Read:
                return UserSocketApi.Receive(process, argument1, argument2, argument3);
            case DefenderSystemCall.Close:
                return UserSocketApi.Close(process, argument1);
            case DefenderSystemCall.Yield:
                Kernel.EnableInterrupts();
                Kernel.YieldKernelThread();
                Kernel.DisableInterrupts();
                return 0;
            case DefenderSystemCall.Sleep:
                if (argument1 > 60000UL) return -22;
                Kernel.EnableInterrupts();
                Kernel.SleepKernelThread(argument1 == 0 ? 1UL : argument1);
                Kernel.DisableInterrupts();
                return 0;
            case DefenderSystemCall.Socket:
                return UserSocketApi.Socket(process, argument1, argument2, argument3);
            case DefenderSystemCall.Bind:
                return UserSocketApi.Bind(process, argument1, argument2, argument3);
            case DefenderSystemCall.Connect:
                return UserSocketApi.Connect(process, argument1, argument2, argument3);
            case DefenderSystemCall.Send:
                return UserSocketApi.Send(process, argument1, argument2, argument3);
            case DefenderSystemCall.Receive:
                return UserSocketApi.Receive(process, argument1, argument2, argument3);
            case DefenderSystemCall.SendTo:
                return UserSocketApi.SendTo(process, argument1, argument2, argument3, argument5, argument6);
            case DefenderSystemCall.ReceiveFrom:
                return UserSocketApi.ReceiveFrom(process, argument1, argument2, argument3, argument5, argument6);
            case DefenderSystemCall.Shutdown:
                return UserSocketApi.Shutdown(process, argument1, argument2);
            case DefenderSystemCall.Listen:
                return UserSocketApi.Listen(process, argument1, argument2);
            case DefenderSystemCall.Accept:
                return UserSocketApi.Accept(process, argument1, argument2, argument3);
            case DefenderSystemCall.ResolveName:
                return UserNetworkServiceApi.ResolveIpv4(process, argument1, argument2, argument3);
            case DefenderSystemCall.GetNetworkInfo:
                return UserNetworkServiceApi.GetInterfaceInfo(process, argument1, argument2);
            case DefenderSystemCall.CreatePort:
                return DispatchCreatePort(process, argument1, argument2, argument3);
            case DefenderSystemCall.ConnectPort:
                return DispatchConnectPort(process, argument1, argument2);
            case DefenderSystemCall.SendMessage:
                return DispatchSendMessage(process, argument1, argument2, argument3, argument4);
            case DefenderSystemCall.ReplyMessage:
                return DispatchReplyMessage(process, argument1, argument2, argument3, argument4, argument5);
            case DefenderSystemCall.ReceiveMessage:
                return DispatchReceiveMessage(process, argument1, argument2, argument3, argument4);
            case DefenderSystemCall.QueryAbi:
                return unchecked((long)0x000000010000003FUL); // ABI 1.0; feature bits include VFS, network, IPC, services, packages, runtime providers.
            case DefenderSystemCall.RegisterWindowsRuntimeService:
                return DefenderWindowsRuntimeServiceProxy.Register(process, argument1, argument2);
            case DefenderSystemCall.RegisterMacRuntimeService:
                return DefenderMacRuntimeServiceProxy.Register(process, argument1, argument2);
            default:
                return -38;
        }
    }

    private static long DispatchCreatePort(UserProcess* process, ulong namePointer, ulong nameLength, ulong isPublic)
    {
        if ((process->Capabilities & (ulong)ProcessCapability.Ipc) == 0) return -13;
        if (nameLength == 0 || nameLength > 31) return -22;
        byte* name = stackalloc byte[32];
        if (!UserMemoryAccess.CopyFromUser(process, name, namePointer, (nuint)nameLength)) return -14;
        name[(int)nameLength] = 0;
        return IpcManager.CreatePort(process->ProcessId, name, (int)nameLength, isPublic != 0);
    }

    private static long DispatchConnectPort(UserProcess* process, ulong namePointer, ulong nameLength)
    {
        if ((process->Capabilities & (ulong)ProcessCapability.Ipc) == 0) return -13;
        if (nameLength == 0 || nameLength > 31) return -22;
        byte* name = stackalloc byte[32];
        if (!UserMemoryAccess.CopyFromUser(process, name, namePointer, (nuint)nameLength)) return -14;
        name[(int)nameLength] = 0;
        return IpcManager.ConnectPort(process->ProcessId, name, (int)nameLength);
    }

    private static long DispatchSendMessage(UserProcess* process, ulong handle, ulong bufferPointer,
        ulong length, ulong correlationId)
    {
        if ((process->Capabilities & (ulong)ProcessCapability.Ipc) == 0) return -13;
        if (length > 256) return -90;
        byte* payload = stackalloc byte[256];
        if (length != 0 && !UserMemoryAccess.CopyFromUser(process, payload, bufferPointer, (nuint)length)) return -14;
        return IpcManager.Send(process->ProcessId, (int)handle, payload, (int)length, (uint)correlationId);
    }

    private static long DispatchReplyMessage(UserProcess* process, ulong handle, ulong bufferPointer,
        ulong length, ulong correlationId, ulong recipientProcessId)
    {
        if ((process->Capabilities & (ulong)ProcessCapability.Ipc) == 0) return -13;
        if (length > 256 || recipientProcessId == 0 || recipientProcessId > 0x7FFFFFFFUL) return -22;
        byte* payload = stackalloc byte[256];
        if (length != 0 && !UserMemoryAccess.CopyFromUser(process, payload, bufferPointer, (nuint)length)) return -14;
        return IpcManager.Reply(process->ProcessId, (int)handle, (int)recipientProcessId,
            payload, (int)length, (uint)correlationId);
    }

    private static long DispatchReceiveMessage(UserProcess* process, ulong handle, ulong bufferPointer,
        ulong capacity, ulong metadataPointer)
    {
        if ((process->Capabilities & (ulong)ProcessCapability.Ipc) == 0) return -13;
        if (capacity > 256) capacity = 256;
        byte* payload = stackalloc byte[256];
        int sender;
        uint correlation;
        int result = IpcManager.Receive(process->ProcessId, (int)handle, payload, (int)capacity,
            out sender, out correlation);
        if (result < 0) return result;
        if (result > 0 && !UserMemoryAccess.CopyToUser(process, bufferPointer, payload, (nuint)result)) return -14;
        if (metadataPointer != 0)
        {
            uint* metadata = stackalloc uint[2];
            metadata[0] = (uint)sender;
            metadata[1] = correlation;
            if (!UserMemoryAccess.CopyToUser(process, metadataPointer, metadata, 8)) return -14;
        }
        return result;
    }
}

internal static unsafe class CompatibilitySystemCallDispatcher
{
    private const ulong SocketNonBlocking = 0x800;
    private const ulong SocketCloseOnExec = 0x80000;

    internal static long Dispatch(UserProcess* process, ulong number, ulong argument1, ulong argument2,
        ulong argument3, ulong argument4, ulong argument5, ulong argument6)
    {
        if (process == null) return -22;
        if (process->Personality == UserProcessPersonality.Windows)
        {
            long result = DefenderWin32SystemCallDispatcher.Dispatch(process, number, argument1, argument2,
                argument3, argument4, argument5, argument6);
            DefenderWin32PebTebRuntime.UpdateLastError(process);
            return result;
        }
        if (process->Personality != UserProcessPersonality.Linux &&
            process->Personality != UserProcessPersonality.Android) return -38;
        if (!ChromiumSyscallPolicy.IsAllowed(process, number)) return -1;
        if (number >= ChromiumCompatibilityRuntime.PlatformSystemCallBase &&
            number <= ChromiumCompatibilityRuntime.PlatformSystemCallLast)
            return ChromiumCompatibilityRuntime.Dispatch(process, number, argument1, argument2,
                argument3, argument4, argument5, argument6);

        switch (number)
        {
            case 0: // read
                return PosixIoFoundation.RecordReadResult(process,
                    PosixCompatibility.Read(process, argument1, argument2, argument3));
            case 1: // write
                return PosixIoFoundation.RecordWriteResult(process,
                    PosixCompatibility.Write(process, argument1, argument2, argument3));
            case 2: // open
                return PosixIoFoundation.RecordControlResult(process,
                    LinuxRuntimeFileSystem.OpenAt(process, -100, argument1, argument2, argument3));
            case 3: // close
                if (argument1 <= 2) return 0;
                return UserDescriptorTable.Close(process, (int)argument1) ? 0 : -9;
            case 4: // stat
                return PosixIoFoundation.RecordControlResult(process,
                    LinuxRuntimeFileSystem.FstatAt(process, -100, argument1, argument2, 0));
            case 5: // fstat
                return PosixIoFoundation.RecordControlResult(process,
                    LinuxRuntimeFileSystem.Fstat(process, (int)argument1, argument2));
            case 7: // poll
                return PosixIoFoundation.Poll(process, argument1, argument2, (long)argument3);
            case 8: // lseek
                return PosixIoFoundation.RecordControlResult(process,
                    LinuxRuntimeFileSystem.Seek(process, (int)argument1, (long)argument2, (int)argument3));
            case 9: // mmap
                return PosixMemoryManager.Mmap(process, argument1, argument2, argument3,
                    argument4, argument5, argument6);
            case 10: // mprotect
                return PosixMemoryManager.Mprotect(process, argument1, argument2, argument3);
            case 11: // munmap
                return PosixMemoryManager.Munmap(process, argument1, argument2);
            case 12: // brk
                return PosixMemoryManager.Break(process, argument1);
            case 16: // ioctl
                return PosixIoFoundation.Ioctl(process, (int)argument1, argument2, argument3);
            case 17: // pread64
                return PosixIoFoundation.RecordReadResult(process,
                    LinuxRuntimeFileSystem.Pread(process, (int)argument1, argument2, argument3, argument4));
            case 18: // pwrite64
                return PosixIoFoundation.RecordWriteResult(process,
                    LinuxRuntimeFileSystem.Pwrite(process, (int)argument1, argument2, argument3, argument4));
            case 19: // readv
                return PosixIoFoundation.ReadVector(process, (int)argument1, argument2, (int)argument3);
            case 20: // writev
                return PosixIoFoundation.WriteVector(process, (int)argument1, argument2, (int)argument3);
            case 21: // access
                return PosixIoFoundation.RecordControlResult(process,
                    LinuxRuntimeFileSystem.AccessAt(process, -100, argument1, argument2, 0));
            case 25: // mremap
                return PosixMemoryManager.Mremap(process, argument1, argument2, argument3, argument4, argument5);
            case 26: // msync
                return PosixMemoryManager.Msync(process, argument1, argument2, argument3);
            case 27: // mincore
                return PosixMemoryManager.Mincore(process, argument1, argument2, argument3);
            case 24: // sched_yield
                Kernel.EnableInterrupts();
                Kernel.YieldKernelThread();
                Kernel.DisableInterrupts();
                return 0;
            case 28: // madvise
                return UserAddressSpaceManager.IsMapped(process, argument1, (nuint)argument2, false) ? 0 : -12;
            case 32: // dup
                return PosixIoFoundation.RecordControlResult(process,
                    UserDescriptorTable.Duplicate(process, (int)argument1, 0, -1, false, false));
            case 33: // dup2
                return PosixIoFoundation.RecordControlResult(process,
                    UserDescriptorTable.Duplicate(process, (int)argument1, 0, (int)argument2, false, false));
            case 35: // nanosleep
                return PosixCompatibility.Nanosleep(process, argument1, argument2);
            case 39: // getpid
                return process->ProcessId;
            case 186: // gettid
                return UserThreadRuntime.GetCurrentThreadId(process);
            case 218: // set_tid_address
                return UserThreadRuntime.SetTidAddress(process, argument1);
            case 56: // clone/fork
                return -38; // frame-aware dispatch is handled by ProtectedExecution.
            case 13: // rt_sigaction
                return LinuxProcessRuntime.RtSigaction(process, (int)argument1, argument2, argument3, argument4);
            case 14: // rt_sigprocmask
                return LinuxProcessRuntime.RtSigprocmask(process, (int)argument1, argument2, argument3, argument4);
            case 57: // fork
            case 58: // vfork
            case 59: // execve
                return -38; // frame-aware dispatch is handled by ProtectedExecution.
            case 61: // wait4
                return LinuxProcessRuntime.Wait4(process, (long)argument1, argument2, argument3, argument4);
            case 62: // kill
                return LinuxProcessRuntime.Kill(process, (long)argument1, (int)argument2);
            case 89: // readlink
                return LinuxProcessRuntime.ReadLinkAt(process, argument1, argument2, argument3);
            case 95: // umask
                return LinuxProcessRuntime.SetUmask(process, argument1);
            case 99: // sysinfo
                return LinuxProcessRuntime.Sysinfo(process, argument1);
            case 109: // setpgid
                return LinuxProcessRuntime.SetProcessGroup(process, (long)argument1, (long)argument2);
            case 110: // getppid
                return LinuxProcessRuntime.GetParentProcessId(process);
            case 111: // getpgrp
                return LinuxProcessRuntime.GetProcessGroup(process, 0);
            case 112: // setsid
                return LinuxProcessRuntime.SetSession(process);
            case 121: // getpgid
                return LinuxProcessRuntime.GetProcessGroup(process, (long)argument1);
            case 124: // getsid
                return LinuxProcessRuntime.GetSession(process, (long)argument1);
            case 131: // sigaltstack
                return LinuxProcessRuntime.SignalAlternateStack(process, argument1, argument2);
            case 157: // prctl
                return LinuxProcessRuntime.Prctl(process, argument1, argument2, argument3, argument4, argument5);
            case 200: // tkill
                return LinuxProcessRuntime.Kill(process, process->ProcessId, (int)argument2);
            case 203: // sched_setaffinity
                return LinuxProcessRuntime.SchedSetAffinity(process, argument1, argument2, argument3);
            case 230: // clock_nanosleep
                return LinuxProcessRuntime.ClockNanosleep(process, argument1, argument2, argument3, argument4);
            case 234: // tgkill
                return LinuxProcessRuntime.Kill(process, (long)argument1, (int)argument3);
            case 41: // socket
            {
                if ((process->Capabilities & (ulong)ProcessCapability.Network) == 0) return -13;
                ulong allowedTypeBits = 0x0FUL | SocketNonBlocking | SocketCloseOnExec;
                if ((argument2 & ~allowedTypeBits) != 0) return -22;
                long descriptor = UserSocketApi.Socket(process, argument1, argument2, argument3);
                if (descriptor >= 0) UserDescriptorTable.ApplyLinuxFlags(process, (int)descriptor,
                    argument2 & (SocketNonBlocking | SocketCloseOnExec));
                return descriptor;
            }
            case 42: // connect
                if ((process->Capabilities & (ulong)ProcessCapability.Network) == 0) return -13;
                return UserSocketApi.Connect(process, argument1, argument2, argument3);
            case 43: // accept
                if ((process->Capabilities & (ulong)ProcessCapability.Network) == 0) return -13;
                return UserSocketApi.Accept(process, argument1, argument2, argument3);
            case 44: // sendto(fd,buf,len,flags,addr,addrlen)
                if ((process->Capabilities & (ulong)ProcessCapability.Network) == 0) return -13;
                if (argument4 != 0) return -95;
                return UserSocketApi.SendTo(process, argument1, argument2, argument3, argument5, argument6);
            case 45: // recvfrom(fd,buf,len,flags,addr,addrlen)
                if ((process->Capabilities & (ulong)ProcessCapability.Network) == 0) return -13;
                if (argument4 != 0) return -95;
                return UserSocketApi.ReceiveFrom(process, argument1, argument2, argument3, argument5, argument6);
            case 46: // sendmsg
                if (UserDescriptorTable.GetType(process, (int)argument1) == UserDescriptorTable.LocalSocketFlag)
                    return PosixLocalSocketManager.SendMessage(process, (int)argument1, argument2, argument3);
                if ((process->Capabilities & (ulong)ProcessCapability.Network) == 0) return -13;
                return UserSocketApi.SendMessage(process, argument1, argument2, argument3);
            case 47: // recvmsg
                if (UserDescriptorTable.GetType(process, (int)argument1) == UserDescriptorTable.LocalSocketFlag)
                    return PosixLocalSocketManager.ReceiveMessage(process, (int)argument1, argument2, argument3);
                if ((process->Capabilities & (ulong)ProcessCapability.Network) == 0) return -13;
                return UserSocketApi.ReceiveMessage(process, argument1, argument2, argument3);
            case 48: // shutdown
                if ((process->Capabilities & (ulong)ProcessCapability.Network) == 0) return -13;
                return UserSocketApi.Shutdown(process, argument1, argument2);
            case 49: // bind
                if ((process->Capabilities & (ulong)ProcessCapability.Network) == 0) return -13;
                return UserSocketApi.Bind(process, argument1, argument2, argument3);
            case 50: // listen
                if ((process->Capabilities & (ulong)ProcessCapability.Network) == 0) return -13;
                return UserSocketApi.Listen(process, argument1, argument2);
            case 51: // getsockname
                if ((process->Capabilities & (ulong)ProcessCapability.Network) == 0) return -13;
                return UserSocketApi.GetSocketName(process, argument1, argument2, argument3, false);
            case 52: // getpeername
                if ((process->Capabilities & (ulong)ProcessCapability.Network) == 0) return -13;
                return UserSocketApi.GetSocketName(process, argument1, argument2, argument3, true);
            case 53: // socketpair(AF_UNIX, SOCK_STREAM, 0, int[2])
                if (argument1 != 1 || (argument2 & 0xFUL) != 1 || argument3 != 0) return -97;
                if ((argument2 & ~(0x0FUL | SocketNonBlocking | SocketCloseOnExec)) != 0) return -22;
                return PosixLocalSocketManager.Create(process, argument4,
                    argument2 & (SocketNonBlocking | SocketCloseOnExec));
            case 54: // setsockopt
                if ((process->Capabilities & (ulong)ProcessCapability.Network) == 0) return -13;
                return UserSocketApi.SetSocketOption(process, argument1, argument2, argument3, argument4, argument5);
            case 55: // getsockopt
                if ((process->Capabilities & (ulong)ProcessCapability.Network) == 0) return -13;
                return UserSocketApi.GetSocketOption(process, argument1, argument2, argument3, argument4, argument5);
            case 60: // exit current thread
                return UserThreadRuntime.ExitCurrent(process, argument1, false);
            case 231: // exit_group
                return UserThreadRuntime.ExitCurrent(process, argument1, true);
            case 63: // uname
                return PosixCompatibility.Uname(process, argument1);
            case 72: // fcntl
                return PosixCompatibility.Fcntl(process, (int)argument1, argument2, argument3);
            case 74: // fsync
            case 75: // fdatasync
                return PosixIoFoundation.RecordControlResult(process,
                    PosixRegularFileManager.Sync(process, (int)argument1));
            case 76: // truncate
                return PosixIoFoundation.RecordControlResult(process,
                    LinuxRuntimeFileSystem.TruncatePath(process, argument1, argument2));
            case 82: // rename
                return PosixIoFoundation.RecordControlResult(process,
                    LinuxRuntimeFileSystem.RenameAt2(process, -100, argument1, -100, argument2, 0));
            case 83: // mkdir
                return PosixIoFoundation.RecordControlResult(process,
                    LinuxRuntimeFileSystem.MkdirAt(process, -100, argument1, argument2));
            case 84: // rmdir
                return PosixIoFoundation.RecordControlResult(process,
                    LinuxRuntimeFileSystem.UnlinkAt(process, -100, argument1, 0x200));
            case 87: // unlink
                return PosixIoFoundation.RecordControlResult(process,
                    LinuxRuntimeFileSystem.UnlinkAt(process, -100, argument1, 0));
            case 77: // ftruncate
            {
                byte descriptorType = UserDescriptorTable.GetType(process, (int)argument1);
                if (descriptorType == UserDescriptorTable.PseudoFileFlag)
                    return LinuxPseudoFileRuntime.Truncate(process, (int)argument1, argument2);
                if (descriptorType == UserDescriptorTable.RegularFileFlag)
                    return PosixRegularFileManager.Truncate(process, (int)argument1, argument2);
                return -22;
            }
            case 79: // getcwd
                return PosixCompatibility.GetCwd(process, argument1, argument2);
            case 80: // chdir
                return PosixIoFoundation.RecordControlResult(process,
                    LinuxRuntimeFileSystem.Chdir(process, argument1));
            case 96: // gettimeofday
                return PosixCompatibility.GetTimeOfDay(process, argument1);
            case 97: // getrlimit
                return PosixCompatibility.Prlimit64(process, 0, argument1, 0, argument2);
            case 98: // getrusage
                return LinuxProcessRuntime.GetRusage(process, (long)argument1, argument2);
            case 100: // times
                return LinuxProcessRuntime.Times(process, argument1);
            case 102: // getuid
                return process->RealUserId;
            case 104: // getgid
                return process->RealGroupId;
            case 105: // setuid
                return SecurityIdentityFoundation.SetUserId(process, (uint)argument1);
            case 106: // setgid
                return SecurityIdentityFoundation.SetGroupId(process, (uint)argument1);
            case 107: // geteuid
                return process->EffectiveUserId;
            case 108: // getegid
                return process->EffectiveGroupId;
            case 115: // getgroups
                return SecurityIdentityFoundation.GetGroups(process, argument1, argument2);
            case 116: // setgroups - immutable supplementary groups after sandbox activation
                return -1;
            case 117: // setresuid
                return LinuxProcessRuntime.SetResUser(process, argument1, argument2, argument3);
            case 118: // getresuid
                return LinuxProcessRuntime.GetResUser(process, argument1, argument2, argument3);
            case 119: // setresgid
                return LinuxProcessRuntime.SetResGroup(process, argument1, argument2, argument3);
            case 120: // getresgid
                return LinuxProcessRuntime.GetResGroup(process, argument1, argument2, argument3);
            case 125: // capget
                return LinuxProcessRuntime.CapGet(process, argument1, argument2);
            case 126: // capset
                return LinuxProcessRuntime.CapSet(process, argument1, argument2);
            case 135: // personality
                return LinuxProcessRuntime.Personality(process, argument1);
            case 140: // getpriority
                return LinuxProcessRuntime.GetPriority(process, (int)argument1, (long)argument2);
            case 141: // setpriority
                return LinuxProcessRuntime.SetPriority(process, (int)argument1, (long)argument2, (int)argument3);
            case 142: // sched_setparam
                return LinuxProcessRuntime.Scheduler(process, 0, (long)argument1, argument2, 0);
            case 143: // sched_getparam
                return LinuxProcessRuntime.Scheduler(process, 1, (long)argument1, argument2, 0);
            case 144: // sched_setscheduler
                return LinuxProcessRuntime.Scheduler(process, 2, (long)argument1, argument3, (int)argument2);
            case 145: // sched_getscheduler
                return LinuxProcessRuntime.Scheduler(process, 3, (long)argument1, 0, 0);
            case 146: // sched_get_priority_max
                return LinuxProcessRuntime.Scheduler(process, 4, 0, 0, (int)argument1);
            case 147: // sched_get_priority_min
                return LinuxProcessRuntime.Scheduler(process, 5, 0, 0, (int)argument1);
            case 148: // sched_rr_get_interval
                return LinuxProcessRuntime.Scheduler(process, 6, (long)argument1, argument2, 0);
            case 158: // arch_prctl
                return PosixCompatibility.ArchPrctl(process, argument1, argument2);
            case 201: // time
                return PosixCompatibility.Time(process, argument1);
            case 202: // futex
                return PosixCompatibility.Futex(process, argument1, argument2, argument3,
                    argument4, argument5, argument6);
            case 204: // sched_getaffinity
                return PosixCompatibility.SchedGetAffinity(process, argument2, argument3);
            case 217: // getdents64
                return PosixIoFoundation.RecordReadResult(process,
                    LinuxRuntimeFileSystem.GetDirectoryEntries(process, (int)argument1, argument2, argument3));
            case 228: // clock_gettime
                return PosixCompatibility.ClockGettime(process, argument1, argument2);
            case 229: // clock_getres
                return PosixCompatibility.ClockGetres(process, argument1, argument2);
            case 232: // epoll_wait
                return PosixEventMultiplexer.Wait(process, (int)argument1, argument2,
                    (int)argument3, (int)argument4);
            case 233: // epoll_ctl
                return PosixEventMultiplexer.Control(process, (int)argument1, (int)argument2,
                    (int)argument3, argument4);
            case 257: // openat
                return PosixIoFoundation.RecordControlResult(process,
                    LinuxRuntimeFileSystem.OpenAt(process, (long)argument1, argument2, argument3, argument4));
            case 258: // mkdirat
                return PosixIoFoundation.RecordControlResult(process,
                    LinuxRuntimeFileSystem.MkdirAt(process, (long)argument1, argument2, argument3));
            case 263: // unlinkat
                return PosixIoFoundation.RecordControlResult(process,
                    LinuxRuntimeFileSystem.UnlinkAt(process, (long)argument1, argument2, argument3));
            case 264: // renameat
                return PosixIoFoundation.RecordControlResult(process,
                    LinuxRuntimeFileSystem.RenameAt2(process, (long)argument1, argument2,
                        (long)argument3, argument4, 0));
            case 262: // newfstatat
                return PosixIoFoundation.RecordControlResult(process,
                    LinuxRuntimeFileSystem.FstatAt(process, (long)argument1, argument2, argument3, argument4));
            case 267: // readlinkat
                return argument1 == ulong.MaxValue - 99UL || (long)argument1 == -100
                    ? LinuxProcessRuntime.ReadLinkAt(process, argument2, argument3, argument4) : -2;
            case 269: // faccessat
                return PosixIoFoundation.RecordControlResult(process,
                    LinuxRuntimeFileSystem.AccessAt(process, (long)argument1, argument2, argument3, argument4));
            case 271: // ppoll
                return PosixIoFoundation.Ppoll(process, argument1, argument2, argument3, argument4);
            case 272: // unshare - mapped to DefenderOS per-process namespaces
                return LinuxProcessRuntime.Unshare(process, argument1);
            case 273: // set_robust_list
                return UserThreadRuntime.SetRobustList(process, argument1, argument2);
            case 274: // get_robust_list
                return UserThreadRuntime.GetRobustList(process, (long)argument1, argument2, argument3);
            case 281: // epoll_pwait
                if (argument5 != 0) return -95;
                return PosixEventMultiplexer.Wait(process, (int)argument1, argument2,
                    (int)argument3, (int)argument4);
            case 283: // timerfd_create
                return LinuxTimerFileRuntime.Create(process, argument1, argument2);
            case 286: // timerfd_settime
                return LinuxTimerFileRuntime.SetTime(process, (int)argument1, argument2,
                    argument3, argument4);
            case 287: // timerfd_gettime
                return LinuxTimerFileRuntime.GetTime(process, (int)argument1, argument2);
            case 289: // signalfd4
                return LinuxSignalFileRuntime.CreateOrUpdate(process, (long)argument1,
                    argument2, argument3, argument4);
            case 288: // accept4
            {
                if ((process->Capabilities & (ulong)ProcessCapability.Network) == 0) return -13;
                if ((argument4 & ~(SocketNonBlocking | SocketCloseOnExec)) != 0) return -22;
                long accepted = UserSocketApi.Accept(process, argument1, argument2, argument3);
                if (accepted >= 0) UserDescriptorTable.ApplyLinuxFlags(process, (int)accepted, argument4);
                return accepted;
            }
            case 290: // eventfd2
                return PosixEventCounter.Create(process, argument1, argument2);
            case 291: // epoll_create1
                return PosixEventMultiplexer.Create(process, argument1);
            case 292: // dup3
                if ((argument3 & ~0x80000UL) != 0) return -22;
                return PosixIoFoundation.RecordControlResult(process,
                    UserDescriptorTable.Duplicate(process, (int)argument1, 0, (int)argument2,
                        (argument3 & 0x80000UL) != 0, true));
            case 293: // pipe2
                return PosixPipeManager.Create(process, argument1, argument2);
            case 295: // preadv
                return PosixIoFoundation.PreadVector(process, (int)argument1, argument2, (int)argument3,
                    (argument4 & 0xFFFFFFFFUL) | ((argument5 & 0xFFFFFFFFUL) << 32), 0);
            case 296: // pwritev
                return PosixIoFoundation.PwriteVector(process, (int)argument1, argument2, (int)argument3,
                    (argument4 & 0xFFFFFFFFUL) | ((argument5 & 0xFFFFFFFFUL) << 32), 0);
            case 302: // prlimit64
                return PosixCompatibility.Prlimit64(process, argument1, argument2, argument3, argument4);
            case 309: // getcpu
                return LinuxProcessRuntime.GetCpu(process, argument1, argument2);
            case 316: // renameat2
                return PosixIoFoundation.RecordControlResult(process,
                    LinuxRuntimeFileSystem.RenameAt2(process, (long)argument1, argument2,
                        (long)argument3, argument4, argument5));
            case 317: // seccomp - translated to fixed DefenderOS role policy
                return LinuxProcessRuntime.Seccomp(process, argument1, argument2, argument3);
            case 318: // getrandom
                return CryptographicEntropy.GetRandom(process, argument1, argument2, argument3);
            case 319: // memfd_create
                return LinuxPseudoFileRuntime.MemfdCreate(process, argument1, argument2);
            case 324: // membarrier
                return LinuxProcessRuntime.MemoryBarrier((int)argument1, argument2);
            case 334: // rseq - static libc must fall back to non-rseq thread-local operations
                return -38;
            case 327: // preadv2
                return PosixIoFoundation.PreadVector(process, (int)argument1, argument2, (int)argument3,
                    (argument4 & 0xFFFFFFFFUL) | ((argument5 & 0xFFFFFFFFUL) << 32), argument6);
            case 328: // pwritev2
                return PosixIoFoundation.PwriteVector(process, (int)argument1, argument2, (int)argument3,
                    (argument4 & 0xFFFFFFFFUL) | ((argument5 & 0xFFFFFFFFUL) << 32), argument6);
            case 332: // statx
                return LinuxRuntimeFileSystem.Statx(process, (long)argument1, argument2, argument3,
                    argument4, argument5);
            case 435: // clone3/fork
                return -38; // frame-aware dispatch is handled by ProtectedExecution.
            case 436: // close_range
                return LinuxProcessRuntime.CloseRange(process, argument1, argument2, argument3);
            case 439: // faccessat2
                return LinuxRuntimeFileSystem.AccessAt(process, (long)argument1, argument2, argument3, argument4);
            case 441: // epoll_pwait2
                return LinuxProcessRuntime.EpollPwait2(process, argument1, argument2, argument3, argument4, argument5);
            default:
                return -38;
        }
    }
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct UserProcessStorage
{
    internal fixed byte Bytes[UserProcessLimits.MaximumProcesses * UserProcessLimits.ProcessSlotSize];
}

internal static unsafe class UserMemoryAccess
{
    internal static bool CopyFromUser(UserProcess* process, void* destination, ulong source, nuint length)
    {
        if (destination == null || !UserAddressSpaceManager.IsMapped(process, source, length, false)) return false;
        byte* dst = (byte*)destination;
        byte* src = (byte*)source;
        for (nuint i = 0; i < length; i++) dst[i] = src[i];
        return true;
    }

    internal static bool CopyToUser(UserProcess* process, ulong destination, void* source, nuint length)
    {
        if (source == null || !UserAddressSpaceManager.IsMapped(process, destination, length, true)) return false;
        byte* dst = (byte*)destination;
        byte* src = (byte*)source;
        for (nuint i = 0; i < length; i++) dst[i] = src[i];
        return true;
    }

    internal static bool CopyStringFromUser(UserProcess* process, ulong source, byte* destination, nuint capacity, out nuint length)
    {
        length = 0;
        if (destination == null || capacity == 0) return false;
        for (nuint i = 0; i + 1 < capacity; i++)
        {
            if (!UserAddressSpaceManager.IsMapped(process, source + (ulong)i, 1, false)) return false;
            byte value = *(byte*)(source + (ulong)i);
            destination[i] = value;
            if (value == 0) { length = i; return true; }
        }
        destination[capacity - 1] = 0;
        return false;
    }
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct SystemCallFrame
{
    internal ulong Number;
    internal ulong Argument1;
    internal ulong Argument2;
    internal ulong Argument3;
    internal ulong Argument4;
    internal ulong Argument5;
    internal ulong Argument6;
    internal ulong UserInstructionPointer;
    internal ulong UserFlags;
    internal ulong UserStackPointer;
    internal long Result;
    internal ulong Action;
    internal ulong SavedRbx;
    internal ulong SavedRbp;
    internal ulong SavedR12;
    internal ulong SavedR13;
    internal ulong SavedR14;
    internal ulong SavedR15;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct SystemCallCpuContext
{
    internal ulong Self;
    internal ulong KernelCr3;
    internal ulong ResumeStackPointer;
    internal ulong ResumeInstructionPointer;
    internal ulong UserStackPointer;
    internal ulong Process;
    internal ulong SystemCallStackTop;
    internal ulong ExitCode;
    internal ulong UserCr3;
    internal ulong UserEntryPoint;
    internal byte* KernelFxState;
    internal byte* UserFxState;
}

internal static unsafe class ProtectedExecution
{
    private const uint MsrEfer = 0xC0000080U;
    private const uint MsrStar = 0xC0000081U;
    private const uint MsrLstar = 0xC0000082U;
    private const uint MsrFmask = 0xC0000084U;
    private const uint MsrFsBase = 0xC0000100U;
    private const uint MsrGsBase = 0xC0000101U;
    private const uint MsrKernelGsBase = 0xC0000102U;
    private const ulong EferSystemCallEnable = 1UL;
    private const ulong EferNoExecuteEnable = 1UL << 11;
    private const ulong StarSelectors = (0x10UL << 48) | (0x08UL << 32);
    // Clear TF, IF, DF, IOPL, NT, and AC on entry. IF is restored only from
    // the kernel-sanitized return frame; hostile user flags must not leak into
    // the managed syscall dispatcher.
    private const ulong SystemCallFlagMask = 0x47700UL;
    private const ulong UserStatusFlagMask = 0x8D5UL;
    private const ulong SafeUserReturnFlags = 0x202UL;
    private const int MaximumProcesses = UserProcessLimits.MaximumProcesses;
    private const int ProcessSlotSize = UserProcessLimits.ProcessSlotSize;
    private const nuint SystemCallStackPages = 8;
    private const int EntryStateActiveContextOffset = 0x00;
    private const int EntryStateScratchRaxOffset = 0x08;
    private const int EntryStateScratchRdxOffset = 0x10;
    private const int EntryStateScratchRcxOffset = 0x18;
    private const int EntryStateScratchR11Offset = 0x20;
    private const long InvalidSystemCallContextResult = -38;

    private static delegate* unmanaged<uint, ulong, void> s_writeMsr;
    private static delegate* unmanaged<uint, ulong> s_readMsr;
    private static delegate* unmanaged<SystemCallCpuContext*, ulong> s_enterTransition;
    private static bool s_initialized;
    private static bool s_syscallMsrCapable;
    private static int s_processCount;
    private static UserProcessStorage s_processStorage;
    private static SystemCallCpuContext* s_context;
    private static ulong s_systemCallPage;
    private static ulong s_transitionPage;
    private static ulong s_userThreadExitTrampoline;
    private unsafe struct DetachedProcessStorage
    {
        internal fixed ulong Pointers[MaximumProcesses];
    }

    private unsafe struct DetachedWorkerStorage
    {
        internal fixed int Slots[MaximumProcesses];
        internal fixed ulong ThreadIds[MaximumProcesses];
    }

    private static KernelMutex s_executionMutex;
    private static KernelMutex s_processTableMutex;
    private static UserProcess* s_backgroundProcess;
    private static DetachedProcessStorage s_detachedProcesses;
    private static DetachedWorkerStorage s_detachedWorkers;
    private static int s_detachedProcessCount;
    private static bool s_nativeServiceSessionActive;

    internal static bool IsInitialized => s_initialized;
    internal static bool SystemCallMsrCapable => s_syscallMsrCapable;
    internal static bool DirectServiceExecutionReady => s_initialized && s_syscallMsrCapable &&
        Kernel.UserEntryReady && s_context != null && s_enterTransition != null;
    internal static bool HardwareNxEnforced => s_readMsr != null &&
        (s_readMsr(MsrEfer) & EferNoExecuteEnable) != 0;
    internal static int ProcessCount => s_processCount;
    internal static ulong KernelFxStateAddress =>
        s_context == null ? 0 : (ulong)s_context->KernelFxState;
    internal static ulong UserThreadExitTrampolineAddress => s_userThreadExitTrampoline;

    internal static bool Initialize(
        BootInfo* bootInfo,
        delegate* unmanaged<uint, ulong, void> writeMsr,
        delegate* unmanaged<uint, ulong> readMsr)
    {
        if (bootInfo == null || writeMsr == null || readMsr == null ||
            !CryptographicEntropy.HardwareNxAvailable ||
            !Kernel.UserEntryReady || Kernel.UserEntryStatePageAddress == 0 ||
            sizeof(UserProcess) > ProcessSlotSize || sizeof(UserFileDescriptor) != UserProcessLimits.DescriptorStride)
            return false;
        s_writeMsr = writeMsr;
        s_readMsr = readMsr;
        s_context = (SystemCallCpuContext*)Kernel.AllocateKernelMemory((nuint)sizeof(SystemCallCpuContext), 16);
        byte* kernelFxState = (byte*)Kernel.AllocateKernelMemory(FpuContext.FxStateSize, FpuContext.FxStateAlignment);
        byte* userFxState = (byte*)Kernel.AllocateKernelMemory(FpuContext.FxStateSize, FpuContext.FxStateAlignment);
        s_systemCallPage = Kernel.AllocatePhysicalPageForDma();
        s_transitionPage = Kernel.AllocatePhysicalPageForDma();
        ulong syscallStack = Kernel.AllocateContiguousPhysicalPagesForDma(SystemCallStackPages);
        if (s_context == null || kernelFxState == null || userFxState == null ||
            s_systemCallPage == 0 || s_transitionPage == 0 || syscallStack == 0) return false;

        Zero((byte*)s_context, (nuint)sizeof(SystemCallCpuContext));
        Zero((byte*)Kernel.UserEntryStatePageAddress, 64);
        Zero((byte*)s_systemCallPage, 4096);
        Zero((byte*)s_transitionPage, 4096);
        s_context->Self = (ulong)s_context;
        s_context->KernelCr3 = Kernel.KernelPageTableRoot;
        s_context->SystemCallStackTop = syscallStack + (ulong)SystemCallStackPages * 4096UL;
        s_context->KernelFxState = kernelFxState;
        s_context->UserFxState = userFxState;
        Zero(kernelFxState, FpuContext.FxStateSize);
        Zero(userFxState, FpuContext.FxStateSize);
        *(ushort*)(userFxState + 0) = 0x037F;
        *(uint*)(userFxState + 24) = 0x00001F80;
        *(uint*)(userFxState + 28) = 0x0000FFFF;
        BuildSystemCallEntry((byte*)s_systemCallPage);
        BuildUserTransition((byte*)s_transitionPage, s_transitionPage);
        s_userThreadExitTrampoline = s_transitionPage + 0x300UL;
        BuildUserThreadExitTrampoline((byte*)s_userThreadExitTrampoline);
        s_enterTransition = (delegate* unmanaged<SystemCallCpuContext*, ulong>)s_transitionPage;

        ulong efer = s_readMsr(MsrEfer);
        s_writeMsr(MsrEfer, efer | EferSystemCallEnable | EferNoExecuteEnable);
        s_writeMsr(MsrStar, StarSelectors);
        s_writeMsr(MsrLstar, s_systemCallPage);
        s_writeMsr(MsrFmask, SystemCallFlagMask);
        s_syscallMsrCapable =
            (s_readMsr(MsrEfer) & (EferSystemCallEnable | EferNoExecuteEnable)) ==
                (EferSystemCallEnable | EferNoExecuteEnable) &&
            s_readMsr(MsrLstar) == s_systemCallPage;

        s_processCount = 0;
        fixed (byte* storage = s_processStorage.Bytes)
            for (int i = 0; i < MaximumProcesses * ProcessSlotSize; i++) storage[i] = 0;
        fixed (ulong* pointers = s_detachedProcesses.Pointers)
        fixed (int* workerSlots = s_detachedWorkers.Slots)
        fixed (ulong* workerIds = s_detachedWorkers.ThreadIds)
        {
            for (int i = 0; i < MaximumProcesses; i++)
            {
                pointers[i] = 0;
                workerSlots[i] = -1;
                workerIds[i] = 0;
            }
        }
        s_detachedProcessCount = 0;
        s_nativeServiceSessionActive = false;
        s_initialized = s_syscallMsrCapable;
        return s_initialized;
    }

    internal static SystemCallCpuContext* AllocateUserThreadContext(UserProcess* process)
    {
        if (!s_initialized || process == null) return null;
        SystemCallCpuContext* context = (SystemCallCpuContext*)Kernel.AllocateKernelMemory(
            (nuint)sizeof(SystemCallCpuContext), 16);
        byte* kernelFxState = (byte*)Kernel.AllocateKernelMemory(
            FpuContext.FxStateSize, FpuContext.FxStateAlignment);
        byte* userFxState = (byte*)Kernel.AllocateKernelMemory(
            FpuContext.FxStateSize, FpuContext.FxStateAlignment);
        if (context == null || kernelFxState == null || userFxState == null)
        {
            if (kernelFxState != null) Kernel.FreeKernelMemory(kernelFxState);
            if (userFxState != null) Kernel.FreeKernelMemory(userFxState);
            if (context != null) Kernel.FreeKernelMemory(context);
            return null;
        }
        Zero((byte*)context, (nuint)sizeof(SystemCallCpuContext));
        InitializeFxImage(kernelFxState);
        InitializeFxImage(userFxState);
        context->Self = (ulong)context;
        context->KernelCr3 = Kernel.KernelPageTableRoot;
        context->Process = (ulong)process;
        context->UserCr3 = process->AddressSpace.PageTablePhysicalAddress;
        context->KernelFxState = kernelFxState;
        context->UserFxState = userFxState;
        return context;
    }

    internal static void CompleteUserThreadContext(SystemCallCpuContext* context,
        UserProcess* process, ulong kernelStackTop, byte* userFxState)
    {
        if (context == null || process == null || kernelStackTop == 0 || userFxState == null) return;
        context->Process = (ulong)process;
        context->KernelCr3 = Kernel.KernelPageTableRoot;
        context->UserCr3 = process->AddressSpace.PageTablePhysicalAddress;
        context->SystemCallStackTop = kernelStackTop;
        context->ResumeStackPointer = kernelStackTop;
        context->ResumeInstructionPointer = s_userThreadExitTrampoline;
        // The syscall-preserved user FPU image is intentionally separate from
        // the scheduler's interrupt save area supplied in userFxState.
        _ = userFxState;
    }

    private static void InitializeFxImage(byte* state)
    {
        if (state == null) return;
        Zero(state, FpuContext.FxStateSize);
        *(ushort*)(state + 0) = 0x037F;
        *(uint*)(state + 24) = 0x00001F80;
        *(uint*)(state + 28) = 0x0000FFFF;
    }

    internal static void ActivateScheduledUserContext(ulong contextAddress, ulong fsBase)
    {
        if (!s_initialized || s_writeMsr == null || Kernel.UserEntryStatePageAddress == 0) return;
        SystemCallCpuContext* context = (SystemCallCpuContext*)contextAddress;
        ulong validated = context != null && context->Self == contextAddress &&
            context->SystemCallStackTop != 0 ? contextAddress : 0;
        // The kernel-owned slot is the authoritative entry context. Publish it
        // before any transition to ring 3. GS/KERNEL_GS remain neutral; neither
        // SYSCALL nor interrupt entry depends on SWAPGS anymore.
        *(ulong*)(Kernel.UserEntryStatePageAddress + EntryStateActiveContextOffset) = validated;
        s_writeMsr(MsrFsBase, validated != 0 ? fsBase : 0);
        // Windows x64 accesses the TEB via GS:[0x30] (self) / GS:[0x60]
        // (PEB). Only a kernel-owned, initialized Win32 process may publish
        // a user GS base. Kernel entry intentionally does not use SWAPGS.
        ulong userGsBase = 0;
        if (validated != 0)
        {
            UserProcess* activeProcess = (UserProcess*)context->Process;
            if (activeProcess != null && activeProcess->Personality == UserProcessPersonality.Windows)
            {
                DefenderWin32ProcessState* win32 = DefenderWin32RuntimeState.Find(activeProcess);
                if (win32 != null) userGsBase = win32->TebAddress;
            }
        }
        s_writeMsr(MsrGsBase, userGsBase);
        s_writeMsr(MsrKernelGsBase, 0);
    }

    internal static void ClearScheduledUserContext()
    {
        if (!s_initialized || s_writeMsr == null || Kernel.UserEntryStatePageAddress == 0) return;
        *(ulong*)(Kernel.UserEntryStatePageAddress + EntryStateActiveContextOffset) = 0;
        s_writeMsr(MsrFsBase, 0);
        s_writeMsr(MsrGsBase, 0);
        s_writeMsr(MsrKernelGsBase, 0);
    }

    private static SystemCallCpuContext* GetCurrentSystemCallContext()
    {
        ulong active = Kernel.ActiveUserSystemCallContextAddress;
        if (active != 0)
        {
            SystemCallCpuContext* context = (SystemCallCpuContext*)active;
            if (context->Self == active) return context;
        }
        ulong scheduled = Kernel.CurrentUserSystemCallContextAddress;
        if (scheduled != 0)
        {
            SystemCallCpuContext* context = (SystemCallCpuContext*)scheduled;
            if (context->Self == scheduled) return context;
        }
        return s_context != null && s_context->Self == (ulong)s_context ? s_context : null;
    }

    internal static UserProcess* CreateProcess(byte* name, int nameLength, int parentProcessId)
    {
        return CreateProcess(name, nameLength, parentProcessId, UserProcessPersonality.Defender);
    }

    internal static UserProcess* CreateProcess(byte* name, int nameLength, int parentProcessId,
        UserProcessPersonality personality)
    {
        if (!s_initialized || nameLength < 0 || (nameLength > 0 && name == null)) return null;
        s_processTableMutex.Acquire();
        int slot = -1;
        fixed (byte* storage = s_processStorage.Bytes)
        {
            for (int index = 0; index < s_processCount; index++)
            {
                UserProcess* candidate = (UserProcess*)(storage + index * ProcessSlotSize);
                if (candidate->State == UserProcessState.Empty ||
                    candidate->State == UserProcessState.Exited ||
                    candidate->State == UserProcessState.Faulted)
                {
                    slot = index;
                    break;
                }
            }
            if (slot < 0)
            {
                if (s_processCount >= MaximumProcesses)
                {
                    s_processTableMutex.Release();
                    return null;
                }
                slot = s_processCount++;
            }
            UserProcess* process = (UserProcess*)(storage + slot * ProcessSlotSize);
            UserDescriptorTable.CloseAll(process);
            ChromiumCompatibilityRuntime.ReleaseProcess(process);
            ulong reusablePml4 = process->AddressSpace.PageTablePhysicalAddress;
            ulong reusableKernelStack = process->KernelStackPointer;
            ulong reusableThreadTable = process->ThreadTableAddress;
            uint reusableThreadGeneration = process->ThreadRuntimeGeneration;
            UserThreadRuntime.ReleaseProcess(process);
            *process = default;
            process->ThreadRuntimeGeneration = reusableThreadGeneration;
            process->ProcessId = UserProcessTable.AllocateProcessId();
            process->ParentProcessId = parentProcessId;
            process->State = UserProcessState.Created;
            process->Personality = personality;
            process->Capabilities = (ulong)(ProcessCapability.BasicIo | ProcessCapability.Ipc);
            if (personality == UserProcessPersonality.Defender || personality == UserProcessPersonality.Linux ||
                personality == UserProcessPersonality.Android)
                process->Capabilities |= (ulong)ProcessCapability.Network;
            int count = nameLength > 31 ? 31 : nameLength;
            for (int i = 0; i < count; i++) process->Name[i] = name[i];
            process->Name[count] = 0;
            InitializeStandardDescriptors(process);
            process->MemoryQuotaPages = UserAddressSpaceManager.DefaultMemoryQuotaPages;
            ChromiumCompatibilityRuntime.InitializeProcess(process);
            UserThreadRuntime.InitializeProcess(process, reusableThreadTable);
            if (process->ThreadRuntimeReady == 0)
            {
                process->State = UserProcessState.Faulted;
                s_processTableMutex.Release();
                return null;
            }
            UserThreadContainment.InitializeProcess(process);
            PosixIoFoundation.InitializeProcess(process);
            bool memoryReady = reusablePml4 != 0 && reusableKernelStack != 0
                ? UserAddressSpaceManager.Reset(process, reusablePml4, reusableKernelStack)
                : UserAddressSpaceManager.Create(process);
            if (!memoryReady)
            {
                process->State = UserProcessState.Faulted;
                s_processTableMutex.Release();
                return null;
            }
            s_processTableMutex.Release();
            return process;
        }
    }


    internal static UserProcess* CreateChromiumProcess(byte* name, int nameLength, int parentProcessId,
        ChromiumProcessRole role)
    {
        UserProcess* process = CreateProcess(name, nameLength, parentProcessId, UserProcessPersonality.Linux);
        if (process == null) return null;
        if (!ChromiumSandboxManager.ConfigureNewProcess(process, role))
        {
            process->State = UserProcessState.Faulted;
            return null;
        }
        return process;
    }


    private static bool FailPreparation(UserProcess* process)
    {
        if (process != null)
        {
            UserDescriptorTable.CloseAll(process);
            ChromiumCompatibilityRuntime.ReleaseProcess(process);
            UserThreadRuntime.ReleaseProcess(process);
            IpcManager.CloseProcessPorts(process->ProcessId);
            process->State = UserProcessState.Faulted;
        }
        return false;
    }

    internal static bool PrepareElfProcess(UserProcess* process, byte* image, nuint imageLength)
    {
        return PrepareElfProcess(process, image, imageLength, null, 0, null, 0);
    }

    internal static bool PrepareElfProcess(UserProcess* process, byte* image, nuint imageLength,
        byte* executableName, int executableNameLength, byte* commandLine, int commandLineLength)
    {
        const ulong InterpreterLoadBase = 0x000000E000000000UL;
        if (process == null || process->State != UserProcessState.Created || image == null ||
            (process->Personality == UserProcessPersonality.Defender && !Elf64Loader.HasDefenderIdentity(image, imageLength)) ||
            !Elf64Loader.Validate(image, imageLength, out Elf64Loader.Header* header))
            return FailPreparation(process);

        byte* interpreterPath = null;
        int interpreterPathLength = 0;
        for (ushort index = 0; index < header->ProgramHeaderCount; index++)
        {
            Elf64Loader.ProgramHeader* segment = (Elf64Loader.ProgramHeader*)(image +
                header->ProgramHeaderOffset + (ulong)index * header->ProgramHeaderEntrySize);
            if (segment->Type != Elf64Loader.InterpreterSegment) continue;
            if (process->Personality != UserProcessPersonality.Linux || interpreterPath != null ||
                segment->FileSize < 2 || segment->FileSize > LinuxRuntimePath.MaximumPath ||
                segment->Offset > (ulong)imageLength || segment->FileSize > (ulong)imageLength - segment->Offset)
                return FailPreparation(process);
            interpreterPath = image + segment->Offset;
            interpreterPathLength = (int)segment->FileSize;
            if (interpreterPath[interpreterPathLength - 1] != 0) return FailPreparation(process);
            interpreterPathLength--;
        }

        ulong loadBias = header->Type == Elf64Loader.SharedObjectType
            ? UserAddressSpaceManager.DefaultImageBase : 0UL;
        process->AddressSpace.ImageBase = ulong.MaxValue;
        process->AddressSpace.ImageEnd = 0;
        if (!MapElfImage(process, image, imageLength, header, loadBias, true,
            out ulong mainEntry, out ulong programHeaderAddress, out ulong mainImageEnd))
            return FailPreparation(process);

        ulong actualEntry = mainEntry;
        ulong interpreterBase = 0;
        if (interpreterPath != null)
        {
            byte* normalized = stackalloc byte[LinuxRuntimePath.MaximumPath];
            int normalizedLength = LinuxRuntimePath.NormalizeInterpreter(interpreterPath,
                interpreterPathLength, normalized, LinuxRuntimePath.MaximumPath);
            if (normalizedLength <= 0 ||
                !LinuxProcessRuntime.TryLoad(normalized, normalizedLength,
                    out byte* interpreterImage, out uint interpreterImageBytes))
                return FailPreparation(process);
            bool mapped = false;
            if (Elf64Loader.Validate(interpreterImage, interpreterImageBytes,
                out Elf64Loader.Header* interpreterHeader) &&
                interpreterHeader->Type == Elf64Loader.SharedObjectType)
            {
                interpreterBase = InterpreterLoadBase;
                mapped = MapElfImage(process, interpreterImage, interpreterImageBytes,
                    interpreterHeader, interpreterBase, false, out actualEntry, out _, out _);
            }
            Kernel.FreeKernelMemory(interpreterImage);
            if (!mapped) return FailPreparation(process);
        }

        process->EntryPoint = actualEntry;
        process->AddressSpace.HeapBase = AlignUp(mainImageEnd, 4096);
        if (process->AddressSpace.HeapBase == 0 ||
            process->AddressSpace.HeapBase >= process->AddressSpace.StackBase) return FailPreparation(process);
        process->AddressSpace.HeapEnd = process->AddressSpace.HeapBase;
        if (process->Personality == UserProcessPersonality.Linux &&
            !BuildLinuxInitialStack(process, executableName, executableNameLength,
                commandLine, commandLineLength, programHeaderAddress,
                header->ProgramHeaderEntrySize, header->ProgramHeaderCount,
                interpreterBase, mainEntry)) return FailPreparation(process);
        process->State = UserProcessState.Ready;
        LinuxProcessRuntime.InitializeProcess(process);
        if (executableName != null && executableNameLength > 0)
            LinuxProcessRuntime.RegisterExecutable(process, executableName, executableNameLength);
        return true;
    }

    private static bool MapElfImage(UserProcess* process, byte* image, nuint imageLength,
        Elf64Loader.Header* header, ulong loadBias, bool trackMainImage,
        out ulong entryPoint, out ulong programHeaderAddress, out ulong imageEnd)
    {
        entryPoint = 0;
        programHeaderAddress = 0;
        imageEnd = 0;
        if (process == null || image == null || header == null ||
            header->Entry + loadBias < header->Entry) return false;
        entryPoint = header->Entry + loadBias;
        bool entryIsExecutable = false;
        ulong mappedBytes = 0;
        for (ushort index = 0; index < header->ProgramHeaderCount; index++)
        {
            Elf64Loader.ProgramHeader* segment = (Elf64Loader.ProgramHeader*)(image +
                header->ProgramHeaderOffset + (ulong)index * header->ProgramHeaderEntrySize);
            if (segment->Type != Elf64Loader.LoadSegment || segment->MemorySize == 0) continue;
            if (segment->VirtualAddress + loadBias < segment->VirtualAddress ||
                segment->Offset > (ulong)imageLength ||
                segment->FileSize > (ulong)imageLength - segment->Offset) return false;
            ulong targetAddress = segment->VirtualAddress + loadBias;
            if (!UserPointerValidator.IsRangeValid(targetAddress, (nuint)segment->MemorySize)) return false;
            ulong end = targetAddress + segment->MemorySize;
            if (targetAddress < process->AddressSpace.StackTop &&
                end > process->AddressSpace.StackBase) return false;
            if (mappedBytes > Elf64Loader.MaximumImageBytes - segment->MemorySize) return false;
            mappedBytes += segment->MemorySize;
            bool writable = (segment->Flags & Elf64Loader.WritableFlag) != 0;
            bool executable = (segment->Flags & Elf64Loader.ExecutableFlag) != 0;
            if (writable && executable || !UserAddressSpaceManager.MapZeroRange(process,
                targetAddress, segment->MemorySize, writable, executable)) return false;
            if (segment->FileSize != 0 && !UserAddressSpaceManager.WriteVirtual(process,
                targetAddress, image + segment->Offset, (nuint)segment->FileSize)) return false;
            if (trackMainImage && targetAddress < process->AddressSpace.ImageBase)
                process->AddressSpace.ImageBase = targetAddress;
            if (end > process->AddressSpace.ImageEnd) process->AddressSpace.ImageEnd = end;
            if (end > imageEnd) imageEnd = end;
            if (executable && entryPoint >= targetAddress && entryPoint < end)
                entryIsExecutable = true;
            ulong phdrOffset = header->ProgramHeaderOffset;
            if (programHeaderAddress == 0 && phdrOffset >= segment->Offset &&
                phdrOffset < segment->Offset + segment->FileSize)
                programHeaderAddress = targetAddress + (phdrOffset - segment->Offset);
        }
        return entryIsExecutable && imageEnd != 0 &&
            (!trackMainImage || process->AddressSpace.ImageBase != ulong.MaxValue &&
             process->AddressSpace.ImageEnd >= process->AddressSpace.ImageBase);
    }

    private static bool BuildLinuxInitialStack(UserProcess* process, byte* executableName,
        int executableNameLength, byte* commandLine, int commandLineLength,
        ulong programHeaderAddress, ushort programHeaderEntrySize, ushort programHeaderCount,
        ulong interpreterBase, ulong mainEntryPoint)
    {
        const int MaximumArguments = 32;
        const int MaximumArgumentBytes = 4096;
        const int MaximumEnvironment = 16;
        const int MaximumEnvironmentBytes = 1024;
        const ulong AtNull = 0;
        const ulong AtPhdr = 3;
        const ulong AtPhent = 4;
        const ulong AtPhnum = 5;
        const ulong AtPageSize = 6;
        const ulong AtBase = 7;
        const ulong AtFlags = 8;
        const ulong AtEntry = 9;
        const ulong AtUid = 11;
        const ulong AtEuid = 12;
        const ulong AtGid = 13;
        const ulong AtEgid = 14;
        const ulong AtPlatform = 15;
        const ulong AtHwcap = 16;
        const ulong AtClockTicks = 17;
        const ulong AtSecure = 23;
        const ulong AtRandom = 25;
        const ulong AtHwcap2 = 26;
        const ulong AtExecFn = 31;
        const ulong AtSysinfoEhdr = 33;
        const ulong AtMinimumSignalStack = 51;

        if (process == null || process->AddressSpace.StackTop <= process->AddressSpace.StackBase)
            return false;
        byte* argumentBytes = stackalloc byte[MaximumArgumentBytes];
        int* argumentOffsets = stackalloc int[MaximumArguments];
        int* argumentLengths = stackalloc int[MaximumArguments];
        int argumentCount = 0;
        int usedBytes = 0;

        int nameLength = executableName != null && executableNameLength > 0
            ? executableNameLength : 7;
        if (nameLength > 511 || nameLength + 1 > MaximumArgumentBytes) return false;
        argumentOffsets[argumentCount] = usedBytes;
        argumentLengths[argumentCount] = nameLength;
        if (executableName != null && executableNameLength > 0)
        {
            for (int i = 0; i < nameLength; i++) argumentBytes[usedBytes++] = executableName[i];
        }
        else
        {
            byte* fallback = stackalloc byte[7] { (byte)'p', (byte)'r', (byte)'o', (byte)'g',
                (byte)'r', (byte)'a', (byte)'m' };
            for (int i = 0; i < 7; i++) argumentBytes[usedBytes++] = fallback[i];
        }
        argumentBytes[usedBytes++] = 0;
        argumentCount++;

        int position = 0;
        while (commandLine != null && position < commandLineLength)
        {
            while (position < commandLineLength &&
                (commandLine[position] == (byte)' ' || commandLine[position] == (byte)'\t')) position++;
            if (position >= commandLineLength) break;
            if (argumentCount >= MaximumArguments) return false;
            byte quote = 0;
            if (commandLine[position] == (byte)'"' || commandLine[position] == (byte)'\'')
                quote = commandLine[position++];
            int offset = usedBytes;
            while (position < commandLineLength)
            {
                byte value = commandLine[position];
                if (quote != 0)
                {
                    if (value == quote) { position++; break; }
                }
                else if (value == (byte)' ' || value == (byte)'\t') break;
                if (value == (byte)'\\' && position + 1 < commandLineLength)
                {
                    byte escaped = commandLine[position + 1];
                    if (escaped == (byte)'\\' || escaped == (byte)'"' || escaped == (byte)'\'')
                    {
                        value = escaped;
                        position += 2;
                    }
                    else position++;
                }
                else position++;
                if (usedBytes + 1 >= MaximumArgumentBytes) return false;
                argumentBytes[usedBytes++] = value;
            }
            int length = usedBytes - offset;
            if (length == 0 && quote == 0) continue;
            argumentOffsets[argumentCount] = offset;
            argumentLengths[argumentCount] = length;
            argumentBytes[usedBytes++] = 0;
            argumentCount++;
        }

        byte* environmentBytes = stackalloc byte[MaximumEnvironmentBytes];
        int* environmentOffsets = stackalloc int[MaximumEnvironment];
        int* environmentLengths = stackalloc int[MaximumEnvironment];
        int environmentCount = 0;
        int environmentUsed = 0;
        if (!AppendLinuxEnvironment(environmentBytes, MaximumEnvironmentBytes,
                environmentOffsets, environmentLengths, MaximumEnvironment, &environmentCount, &environmentUsed,
                "HOME=/home/defender") ||
            !AppendLinuxEnvironment(environmentBytes, MaximumEnvironmentBytes,
                environmentOffsets, environmentLengths, MaximumEnvironment, &environmentCount, &environmentUsed,
                "TMPDIR=/tmp") ||
            !AppendLinuxEnvironment(environmentBytes, MaximumEnvironmentBytes,
                environmentOffsets, environmentLengths, MaximumEnvironment, &environmentCount, &environmentUsed,
                "XDG_RUNTIME_DIR=/tmp/defender-runtime") ||
            !AppendLinuxEnvironment(environmentBytes, MaximumEnvironmentBytes,
                environmentOffsets, environmentLengths, MaximumEnvironment, &environmentCount, &environmentUsed,
                "XDG_CONFIG_HOME=/home/defender/.config") ||
            !AppendLinuxEnvironment(environmentBytes, MaximumEnvironmentBytes,
                environmentOffsets, environmentLengths, MaximumEnvironment, &environmentCount, &environmentUsed,
                "LANG=C.UTF-8") ||
            !AppendLinuxEnvironment(environmentBytes, MaximumEnvironmentBytes,
                environmentOffsets, environmentLengths, MaximumEnvironment, &environmentCount, &environmentUsed,
                "LC_ALL=C.UTF-8") ||
            !AppendLinuxEnvironment(environmentBytes, MaximumEnvironmentBytes,
                environmentOffsets, environmentLengths, MaximumEnvironment, &environmentCount, &environmentUsed,
                "LD_LIBRARY_PATH=/opt/defenderos/chromium:/lib64:/usr/lib64:/lib:/usr/lib") ||
            !AppendLinuxEnvironment(environmentBytes, MaximumEnvironmentBytes,
                environmentOffsets, environmentLengths, MaximumEnvironment, &environmentCount, &environmentUsed,
                "FONTCONFIG_PATH=/etc/fonts") ||
            !AppendLinuxEnvironment(environmentBytes, MaximumEnvironmentBytes,
                environmentOffsets, environmentLengths, MaximumEnvironment, &environmentCount, &environmentUsed,
                "FONTCONFIG_FILE=/etc/fonts/fonts.conf") ||
            !AppendLinuxEnvironment(environmentBytes, MaximumEnvironmentBytes,
                environmentOffsets, environmentLengths, MaximumEnvironment, &environmentCount, &environmentUsed,
                "VK_ICD_FILENAMES=/opt/defenderos/chromium/vk_swiftshader_icd.json")) return false;

        ulong cursor = process->AddressSpace.StackTop;
        byte* platform = stackalloc byte[7] { (byte)'x',(byte)'8',(byte)'6',(byte)'_',(byte)'6',(byte)'4',0 };
        cursor -= 7;
        ulong platformAddress = cursor;
        if (!UserAddressSpaceManager.WriteVirtual(process, cursor, platform, 7)) return false;
        byte* randomBytes = stackalloc byte[16];
        if (!CryptographicEntropy.Fill(randomBytes, 16)) return false;
        cursor -= 16;
        ulong randomAddress = cursor;
        if (!UserAddressSpaceManager.WriteVirtual(process, randomAddress, randomBytes, 16)) return false;
        for (int i = 0; i < 16; i++) randomBytes[i] = 0;

        ulong* environmentAddresses = stackalloc ulong[MaximumEnvironment];
        for (int i = environmentCount - 1; i >= 0; i--)
        {
            int length = environmentLengths[i] + 1;
            if ((ulong)length > cursor - process->AddressSpace.StackBase) return false;
            cursor -= (ulong)length;
            if (!UserAddressSpaceManager.WriteVirtual(process, cursor,
                environmentBytes + environmentOffsets[i], (nuint)length)) return false;
            environmentAddresses[i] = cursor;
        }

        ulong* argumentAddresses = stackalloc ulong[MaximumArguments];
        for (int i = argumentCount - 1; i >= 0; i--)
        {
            int length = argumentLengths[i] + 1;
            if ((ulong)length > cursor - process->AddressSpace.StackBase) return false;
            cursor -= (ulong)length;
            if (!UserAddressSpaceManager.WriteVirtual(process, cursor,
                argumentBytes + argumentOffsets[i], (nuint)length)) return false;
            argumentAddresses[i] = cursor;
        }
        cursor &= ~0xFUL;

        const int AuxiliaryPairs = 21;
        int vectorCount = 1 + argumentCount + 1 + environmentCount + 1 + AuxiliaryPairs * 2;
        ulong vectorBytes = (ulong)vectorCount * 8UL;
        if (cursor < process->AddressSpace.StackBase + vectorBytes) return false;
        ulong stackPointer = (cursor - vectorBytes) & ~0xFUL;
        ulong* vector = stackalloc ulong[MaximumArguments + MaximumEnvironment + 56];
        int vectorIndex = 0;
        vector[vectorIndex++] = (ulong)argumentCount;
        for (int i = 0; i < argumentCount; i++) vector[vectorIndex++] = argumentAddresses[i];
        vector[vectorIndex++] = 0;
        for (int i = 0; i < environmentCount; i++) vector[vectorIndex++] = environmentAddresses[i];
        vector[vectorIndex++] = 0;
        vector[vectorIndex++] = AtPhdr; vector[vectorIndex++] = programHeaderAddress;
        vector[vectorIndex++] = AtPhent; vector[vectorIndex++] = programHeaderEntrySize;
        vector[vectorIndex++] = AtPhnum; vector[vectorIndex++] = programHeaderCount;
        vector[vectorIndex++] = AtPageSize; vector[vectorIndex++] = 4096;
        vector[vectorIndex++] = AtBase; vector[vectorIndex++] = interpreterBase;
        vector[vectorIndex++] = AtFlags; vector[vectorIndex++] = 0;
        vector[vectorIndex++] = AtEntry; vector[vectorIndex++] = mainEntryPoint;
        vector[vectorIndex++] = AtUid; vector[vectorIndex++] = process->RealUserId;
        vector[vectorIndex++] = AtEuid; vector[vectorIndex++] = process->EffectiveUserId;
        vector[vectorIndex++] = AtGid; vector[vectorIndex++] = process->RealGroupId;
        vector[vectorIndex++] = AtEgid; vector[vectorIndex++] = process->EffectiveGroupId;
        vector[vectorIndex++] = AtPlatform; vector[vectorIndex++] = platformAddress;
        vector[vectorIndex++] = AtHwcap; vector[vectorIndex++] = 0;
        vector[vectorIndex++] = AtClockTicks; vector[vectorIndex++] = 100;
        vector[vectorIndex++] = AtSecure; vector[vectorIndex++] = process->NoNewPrivileges != 0 ? 1UL : 0UL;
        vector[vectorIndex++] = AtRandom; vector[vectorIndex++] = randomAddress;
        vector[vectorIndex++] = AtHwcap2; vector[vectorIndex++] = 0;
        vector[vectorIndex++] = AtExecFn; vector[vectorIndex++] = argumentAddresses[0];
        vector[vectorIndex++] = AtSysinfoEhdr; vector[vectorIndex++] = 0;
        vector[vectorIndex++] = AtMinimumSignalStack; vector[vectorIndex++] = 8192;
        vector[vectorIndex++] = AtNull; vector[vectorIndex++] = 0;
        if (vectorIndex != vectorCount ||
            !UserAddressSpaceManager.WriteVirtual(process, stackPointer, (byte*)vector,
                (nuint)vectorBytes)) return false;
        process->UserStackPointer = stackPointer;
        return true;
    }

    private static bool AppendLinuxEnvironment(byte* storage, int capacity,
        int* offsets, int* lengths, int maximumCount, int* count, int* used, string value)
    {
        if (storage == null || offsets == null || lengths == null || count == null ||
            used == null || value == null || maximumCount <= 0 || *count < 0 ||
            *count >= maximumCount || *used < 0) return false;
        if (value.Length + 1 > capacity - *used) return false;
        int slot = *count;
        offsets[slot] = *used;
        lengths[slot] = value.Length;
        fixed (char* characters = value)
            for (int index = 0; index < value.Length; index++)
                storage[(*used)++] = (byte)characters[index];
        storage[(*used)++] = 0;
        *count = slot + 1;
        return true;
    }

    internal static int CopyProcessSnapshots(ProcessSnapshot* destination, int capacity)
    {
        if (destination == null || capacity <= 0) return 0;
        int count = 0;
        s_processTableMutex.Acquire();
        fixed (byte* storage = s_processStorage.Bytes)
        {
            for (int index = 0; index < s_processCount && count < capacity; index++)
            {
                UserProcess* process = (UserProcess*)(storage + index * ProcessSlotSize);
                if (process->State == UserProcessState.Empty) continue;
                ProcessSnapshot* snapshot = &destination[count++];
                *snapshot = default;
                snapshot->ProcessId = process->ProcessId;
                snapshot->ParentProcessId = process->ParentProcessId;
                snapshot->State = process->State;
                snapshot->Personality = process->Personality;
                snapshot->ExitCode = process->ExitCode;
                snapshot->Capabilities = process->Capabilities;
                snapshot->ImageBytes = process->AddressSpace.ImageEnd >= process->AddressSpace.ImageBase
                    ? process->AddressSpace.ImageEnd - process->AddressSpace.ImageBase : 0;
                snapshot->HeapBytes = process->AddressSpace.HeapEnd >= process->AddressSpace.HeapBase
                    ? process->AddressSpace.HeapEnd - process->AddressSpace.HeapBase : 0;
                snapshot->SandboxRole = process->SandboxRole;
                snapshot->SandboxLocked = process->SandboxLocked;
                snapshot->PolicyGeneration = process->PolicyGeneration;
                snapshot->CommittedPages = process->CommittedPages;
                snapshot->MemoryQuotaPages = process->MemoryQuotaPages;
                snapshot->ThreadLimit = process->ThreadLimit;
                snapshot->LiveThreadCount = process->LiveThreadCount;
                for (int n = 0; n < 32; n++) snapshot->Name[n] = process->Name[n];
            }
        }
        s_processTableMutex.Release();
        return count;
    }

    internal static bool TerminateProcess(int processId)
    {
        if (processId <= 0) return false;
        bool terminated = false;
        s_processTableMutex.Acquire();
        fixed (byte* storage = s_processStorage.Bytes)
        {
            for (int index = 0; index < s_processCount; index++)
            {
                UserProcess* process = (UserProcess*)(storage + index * ProcessSlotSize);
                if (process->ProcessId != processId || process->State == UserProcessState.Empty ||
                    process->State == UserProcessState.Exited || process->State == UserProcessState.Faulted) continue;
                if (process->State == UserProcessState.Running)
                {
                    terminated = UserThreadRuntime.NativeExecutionReady &&
                        UserThreadRuntime.TerminateProcess(process, 0xE0);
                    break;
                }
                UserDescriptorTable.CloseAll(process);
                ChromiumCompatibilityRuntime.ReleaseProcess(process);
                IpcManager.CloseProcessPorts(processId);
                process->ExitCode = 0xE0;
                process->State = UserProcessState.Exited;
                terminated = true;
                break;
            }
        }
        s_processTableMutex.Release();
        return terminated;
    }

    internal static bool CanEnterUserMode(UserProcess* process)
    {
        return s_initialized && s_syscallMsrCapable && process != null &&
            process->State == UserProcessState.Ready &&
            UserAddressSpaceManager.IsMapped(process, process->EntryPoint, 1, false) &&
            UserAddressSpaceManager.IsMapped(process, process->UserStackPointer, 8, true) &&
            process->AddressSpace.PageTablePhysicalAddress != 0 && process->KernelStackPointer != 0;
    }

    internal static int Enter(UserProcess* process)
    {
        if (!CanEnterUserMode(process)) return -1;

        // DefenderOS direct-transition revision: native-gui-kernel-worker-v2
        // The HTTPS provider and Defender-native GUI applications are bounded,
        // single-process workloads. Their first Ring-3 entry must use the explicit
        // transition stub, which installs user data selectors before IRETQ. The
        // timer-driven user scheduler remains reserved for Linux/Android processes
        // that require clone/pthread semantics.
        if (process->SandboxRole == ChromiumProcessRole.TlsService ||
            process->SandboxRole == ChromiumProcessRole.NativeApplication ||
            process->Personality == UserProcessPersonality.Defender)
        {
            if (!DirectServiceExecutionReady) return -38;
            s_executionMutex.Acquire();
            int serviceResult = EnterDirect(process);
            s_executionMutex.Release();
            return serviceResult;
        }

        if (UserThreadRuntime.NativeSchedulerReady)
            return EnterThreaded(process);
        s_executionMutex.Acquire();
        int result = EnterDirect(process);
        s_executionMutex.Release();
        return result;
    }


    internal static bool StartBackground(UserProcess* process)
    {
        if (!CanEnterUserMode(process) || s_backgroundProcess != null ||
            Kernel.CurrentKernelThreadSlot != 0 || !UserThreadRuntime.NativeSchedulerReady) return false;
        Kernel.DisableInterrupts();
        if (!EnsureNativeServiceSession())
        {
            Kernel.EnableInterrupts();
            return false;
        }
        if (!UserThreadRuntime.StartProcess(process))
        {
            MaybeEndNativeServiceSession();
            Kernel.EnableInterrupts();
            UserThreadRuntime.ReleaseProcess(process);
            return false;
        }
        s_backgroundProcess = process;
        Kernel.EnableInterrupts();
        return true;
    }

    internal static bool StartNativeApplicationDetached(UserProcess* process, out int processId)
    {
        processId = 0;
        if (!CanEnterUserMode(process) || process->Personality != UserProcessPersonality.Defender ||
            process->SandboxRole != ChromiumProcessRole.NativeApplication ||
            Kernel.CurrentKernelThreadSlot != 0 || !UserThreadRuntime.NativeSchedulerReady ||
            s_detachedProcessCount >= MaximumProcesses) return false;

        Kernel.DisableInterrupts();
        int slot = -1;
        fixed (ulong* pointers = s_detachedProcesses.Pointers)
        {
            for (int index = 0; index < MaximumProcesses; index++)
                if (pointers[index] == 0) { slot = index; break; }
        }
        if (slot < 0 || !EnsureNativeServiceSession())
        {
            Kernel.EnableInterrupts();
            return false;
        }

        int workerSlot = Kernel.CreateKernelWorker(&RunNativeApplicationDirectWorker, process, 1);
        if (workerSlot < 0)
        {
            MaybeEndNativeServiceSession();
            Kernel.EnableInterrupts();
            return false;
        }
        ulong workerThreadId = Kernel.GetKernelWorkerThreadId(workerSlot);
        if (workerThreadId == 0)
        {
            MaybeEndNativeServiceSession();
            Kernel.EnableInterrupts();
            return false;
        }
        fixed (ulong* pointers = s_detachedProcesses.Pointers)
        fixed (int* workerSlots = s_detachedWorkers.Slots)
        fixed (ulong* workerIds = s_detachedWorkers.ThreadIds)
        {
            pointers[slot] = (ulong)process;
            workerSlots[slot] = workerSlot;
            workerIds[slot] = workerThreadId;
        }
        s_detachedProcessCount++;
        processId = process->ProcessId;
        Kernel.EnableInterrupts();
        return true;
    }

    [UnmanagedCallersOnly]
    private static void RunNativeApplicationDirectWorker(void* state)
    {
        UserProcess* process = (UserProcess*)state;
        if (process == null) return;
        s_executionMutex.Acquire();
        if (CanEnterUserMode(process))
        {
            _ = EnterDirect(process);
        }
        else if (process->State == UserProcessState.Ready)
        {
            process->ExitCode = 0xE3;
            process->State = UserProcessState.Faulted;
        }
        s_executionMutex.Release();
    }

    internal static bool StartDetached(UserProcess* process, out int processId)
    {
        processId = 0;
        // Defender-native images must use StartNativeApplicationDetached. The
        // synthetic initial IRET frame is retained only for Linux/Android thread
        // runtimes that require scheduler-owned clone/pthread execution.
        if (process != null && (process->Personality == UserProcessPersonality.Defender ||
            process->SandboxRole == ChromiumProcessRole.NativeApplication)) return false;
        if (!CanEnterUserMode(process) || Kernel.CurrentKernelThreadSlot != 0 ||
            !UserThreadRuntime.NativeSchedulerReady || s_detachedProcessCount >= MaximumProcesses) return false;
        Kernel.DisableInterrupts();
        int slot = -1;
        fixed (ulong* pointers = s_detachedProcesses.Pointers)
        {
            for (int index = 0; index < MaximumProcesses; index++)
                if (pointers[index] == 0) { slot = index; break; }
        }
        if (slot < 0)
        {
            Kernel.EnableInterrupts();
            return false;
        }
        if (!EnsureNativeServiceSession())
        {
            Kernel.EnableInterrupts();
            return false;
        }
        if (!UserThreadRuntime.StartProcess(process))
        {
            MaybeEndNativeServiceSession();
            Kernel.EnableInterrupts();
            return false;
        }
        fixed (ulong* pointers = s_detachedProcesses.Pointers)
        fixed (int* workerSlots = s_detachedWorkers.Slots)
        fixed (ulong* workerIds = s_detachedWorkers.ThreadIds)
        {
            pointers[slot] = (ulong)process;
            workerSlots[slot] = -1;
            workerIds[slot] = 0;
        }
        s_detachedProcessCount++;
        processId = process->ProcessId;
        Kernel.EnableInterrupts();
        return true;
    }

    internal static bool PollBackground(out int exitCode)
    {
        exitCode = 0;
        UserProcess* process = s_backgroundProcess;
        if (process == null || Kernel.CurrentKernelThreadSlot != 0) return false;
        if (process->State != UserProcessState.Exited && process->State != UserProcessState.Faulted)
            return false;
        exitCode = process->ExitCode;
        ReleaseCompletedProcess(process);
        s_backgroundProcess = null;
        MaybeEndNativeServiceSession();
        return true;
    }

    internal static int PollDetached()
    {
        if (Kernel.CurrentKernelThreadSlot != 0 || s_detachedProcessCount == 0) return 0;
        int completed = 0;
        fixed (ulong* pointers = s_detachedProcesses.Pointers)
        fixed (int* workerSlots = s_detachedWorkers.Slots)
        fixed (ulong* workerIds = s_detachedWorkers.ThreadIds)
        {
            for (int index = 0; index < MaximumProcesses; index++)
            {
                UserProcess* process = (UserProcess*)pointers[index];
                if (process == null || (process->State != UserProcessState.Exited &&
                    process->State != UserProcessState.Faulted)) continue;
                if (workerSlots[index] >= 0 &&
                    !Kernel.IsKernelWorkerComplete(workerSlots[index], workerIds[index])) continue;
                ReleaseCompletedProcess(process);
                pointers[index] = 0;
                workerSlots[index] = -1;
                workerIds[index] = 0;
                s_detachedProcessCount--;
                completed++;
            }
        }
        MaybeEndNativeServiceSession();
        return completed;
    }

    internal static bool TerminateBackground(byte exitCode)
    {
        UserProcess* process = s_backgroundProcess;
        return process != null && UserThreadRuntime.TerminateProcess(process, exitCode);
    }

    internal static bool BackgroundProcessActive => s_backgroundProcess != null;
    internal static int DetachedProcessCount => s_detachedProcessCount;

    private static bool EnsureNativeServiceSession()
    {
        if (s_nativeServiceSessionActive) return true;
        if (!Kernel.BeginNativeServiceSchedulerSession()) return false;
        s_nativeServiceSessionActive = true;
        return true;
    }

    private static void MaybeEndNativeServiceSession()
    {
        if (!s_nativeServiceSessionActive || s_backgroundProcess != null || s_detachedProcessCount != 0) return;
        Kernel.EndNativeServiceSchedulerSession();
        s_nativeServiceSessionActive = false;
    }

    private static void ReleaseCompletedProcess(UserProcess* process)
    {
        if (process == null) return;
        int processId = process->ProcessId;
        UserDescriptorTable.CloseAll(process);
        ChromiumCompatibilityRuntime.ReleaseProcess(process);
        IpcManager.CloseProcessPorts(processId);
        UserThreadRuntime.ReleaseProcess(process);
    }

    private static int EnterThreaded(UserProcess* process)
    {
        Kernel.DisableInterrupts();
        if (!Kernel.BeginNativeServiceSchedulerSession())
        {
            Kernel.EnableInterrupts();
            UserThreadRuntime.ReleaseProcess(process);
            return -1;
        }
        if (!UserThreadRuntime.StartProcess(process))
        {
            Kernel.EndNativeServiceSchedulerSession();
            Kernel.EnableInterrupts();
            UserThreadRuntime.ReleaseProcess(process);
            return -1;
        }
        ulong waitObject = process->ProcessWaitObject;
        Kernel.MarkCurrentThreadBlocked(waitObject);
        Kernel.EnableInterrupts();
        Kernel.ParkCurrentThread();
        Kernel.DisableInterrupts();
        Kernel.EndNativeServiceSchedulerSession();
        Kernel.EnableInterrupts();
        UserThreadRuntime.ReleaseProcess(process);
        UserDescriptorTable.CloseAll(process);
        ChromiumCompatibilityRuntime.ReleaseProcess(process);
        IpcManager.CloseProcessPorts(process->ProcessId);
        return process->ExitCode;
    }

    private static int EnterDirect(UserProcess* process)
    {
        // Every explicit Ring-3 transition is owned by this kernel continuation,
        // not by a scheduler-created user-thread frame. Keep the timer on the
        // clock-only path for the whole transition whenever preemption is active.
        // This includes TLS/service execution as well as native GUI applications.
        Kernel.DisableInterrupts();
        if (!Kernel.BeginNativeDirectTransitionExclusion())
        {
            process->ExitCode = 0xE4;
            process->State = UserProcessState.Faulted;
            Kernel.EnableInterrupts();
            return process->ExitCode;
        }
        process->State = UserProcessState.Running;
        process->MainThreadId = (uint)process->ProcessId;
        process->LiveThreadCount = 1;
        s_context->KernelCr3 = Kernel.KernelPageTableRoot;
        s_context->Process = (ulong)process;
        s_context->UserCr3 = process->AddressSpace.PageTablePhysicalAddress;
        s_context->UserEntryPoint = process->EntryPoint;
        s_context->UserStackPointer = process->UserStackPointer;
        s_context->ExitCode = 0;

        Kernel.ConfigureCurrentThreadAddressSpace(
            process->AddressSpace.PageTablePhysicalAddress,
            process->KernelStackPointer,
            (ulong)process,
            (ulong)s_context,
            process->UserFsBase,
            process->MainThreadId,
            0);
        ActivateScheduledUserContext((ulong)s_context, process->UserFsBase);
        FpuContext.SaveFxState(s_context->KernelFxState);
        ulong transitionResult = s_enterTransition(s_context);
        Kernel.WritePageTableRoot(Kernel.KernelPageTableRoot);
        Kernel.RestoreCurrentThreadKernelAddressSpace();
        ClearScheduledUserContext();
        bool exclusionReleased = Kernel.EndNativeDirectTransitionExclusion();
        if (!exclusionReleased)
        {
            process->ExitCode = 0xE5;
            process->State = UserProcessState.Faulted;
        }
        else if (process->State == UserProcessState.Running)
            process->State = UserProcessState.Exited;
        if (exclusionReleased) process->ExitCode = (byte)transitionResult;
        process->LiveThreadCount = 0;
        UserDescriptorTable.CloseAll(process);
        ChromiumCompatibilityRuntime.ReleaseProcess(process);
        IpcManager.CloseProcessPorts(process->ProcessId);
        s_context->Process = 0;
        Kernel.EnableInterrupts();
        return process->ExitCode;
    }

    internal static UserProcess* FindProcessById(int processId)
    {
        if (processId <= 0) return null;
        fixed (byte* storage = s_processStorage.Bytes)
        {
            for (int index = 0; index < s_processCount; index++)
            {
                UserProcess* process = (UserProcess*)(storage + index * ProcessSlotSize);
                if (process->ProcessId == processId && process->State != UserProcessState.Empty) return process;
            }
        }
        return null;
    }

    internal static UserProcess* GetProcess(int index)
    {
        if (index < 0 || index >= s_processCount) return null;
        fixed (byte* storage = s_processStorage.Bytes)
            return (UserProcess*)(storage + index * ProcessSlotSize);
    }

    [UnmanagedCallersOnly]
    internal static ulong HandleCpuException(
        ulong vector,
        ulong errorCode,
        ulong instructionPointer,
        ulong codeSelector)
    {
        _ = errorCode;
        _ = instructionPointer;
        SystemCallCpuContext* context = GetCurrentSystemCallContext();
        if ((codeSelector & 3UL) != 3UL || context == null || context->Process == 0)
        {
            Kernel.HandleFatalCpuException(vector, errorCode, instructionPointer);
            return 0;
        }
        UserProcess* process = (UserProcess*)context->Process;
        if (process->State != UserProcessState.Running) return 0;
        byte exitCode = (byte)(0x80U | ((uint)vector & 0x7FU));
        if (UserThreadRuntime.NativeExecutionReady && UserThreadRuntime.CurrentRecord(process) != null)
            UserThreadRuntime.FaultCurrent(process, exitCode);
        else
        {
            process->State = UserProcessState.Faulted;
            process->ExitCode = exitCode;
            UserDescriptorTable.CloseAll(process);
            ChromiumCompatibilityRuntime.ReleaseProcess(process);
            IpcManager.CloseProcessPorts(process->ProcessId);
            LinuxProcessRuntime.OnProcessExit(process);
        }
        context->ExitCode = exitCode;
        return (ulong)context;
    }

    [UnmanagedCallersOnly]
    private static void DispatchSystemCall(SystemCallFrame* frame)
    {
        SystemCallCpuContext* context = GetCurrentSystemCallContext();
        if (frame == null || context == null || context->Process == 0) return;
        UserProcess* process = (UserProcess*)context->Process;
        frame->Action = 0;
        if ((process->Personality == UserProcessPersonality.Linux ||
            process->Personality == UserProcessPersonality.Android) && frame->Number == 56)
            frame->Result = LinuxProcessRuntime.CloneOrFork(process, frame);
        else if (process->Personality == UserProcessPersonality.Linux &&
            (frame->Number == 57 || frame->Number == 58))
        {
            SystemCallFrame forkFrame = *frame;
            forkFrame.Argument1 = 17;
            frame->Result = LinuxProcessRuntime.CloneOrFork(process, &forkFrame);
        }
        else if (process->Personality == UserProcessPersonality.Linux && frame->Number == 59)
            frame->Result = LinuxProcessRuntime.Execve(process, frame);
        else if ((process->Personality == UserProcessPersonality.Linux ||
            process->Personality == UserProcessPersonality.Android) && frame->Number == 435)
            frame->Result = LinuxProcessRuntime.Clone3OrFork(process, frame);
        else
            frame->Result = SystemCallDispatcher.Dispatch(
                process, frame->Number, frame->Argument1, frame->Argument2, frame->Argument3,
                frame->Argument4, frame->Argument5, frame->Argument6);
        if (UserThreadRuntime.ShouldExitCurrent(process) ||
            process->State == UserProcessState.Exited || process->State == UserProcessState.Faulted)
        {
            frame->Action = 1;
            context->ExitCode = process->ExitCode;
            return;
        }

        // SYSRETQ faults at CPL0 when RCX or RSP is noncanonical. Validate the
        // complete return path in managed code and terminate only the user
        // process instead of allowing a crafted stack pointer to panic the OS.
        if (!UserPointerValidator.IsRangeValid(frame->UserInstructionPointer, 1) ||
            !UserAddressSpaceManager.IsMapped(process, frame->UserInstructionPointer, 1, false) ||
            !UserPointerValidator.IsRangeValid(frame->UserStackPointer, 0))
        {
            const byte GeneralProtectionExitCode = 0x8D;
            if (UserThreadRuntime.NativeExecutionReady && UserThreadRuntime.CurrentRecord(process) != null)
                UserThreadRuntime.FaultCurrent(process, GeneralProtectionExitCode);
            else
            {
                process->State = UserProcessState.Faulted;
                process->ExitCode = GeneralProtectionExitCode;
            }
            frame->Result = GeneralProtectionExitCode;
            frame->Action = 1;
            context->ExitCode = GeneralProtectionExitCode;
            return;
        }

        // Preserve arithmetic status flags, force the architectural reserved
        // bit and IF, and clear TF/DF/IOPL/NT/RF/VM/AC before SYSRETQ.
        frame->UserFlags = (frame->UserFlags & UserStatusFlagMask) | SafeUserReturnFlags;
    }

    private static void BuildSystemCallEntry(byte* code)
    {
        int cursor = 0;
        ulong state = Kernel.UserEntryStatePageAddress;

        // SYSCALL enters with RCX=user RIP, R11=user RFLAGS and RSP still the
        // user stack. Save every register we must temporarily clobber into a
        // kernel-owned page before loading the active context. Interrupts are
        // masked by IA32_FMASK, and production native services are BSP-owned,
        // so this scratch area cannot be concurrently reused.
        Emit2(code, ref cursor, 0x48,0xA3);                                        // mov [imm64],rax
        WriteUInt64(code + cursor, state + EntryStateScratchRaxOffset); cursor += 8;
        Emit2(code, ref cursor, 0x48,0xB8);                                        // mov rax,state
        WriteUInt64(code + cursor, state); cursor += 8;
        Emit4(code, ref cursor, 0x48,0x89,0x50,EntryStateScratchRdxOffset);         // save rdx
        Emit4(code, ref cursor, 0x48,0x89,0x48,EntryStateScratchRcxOffset);         // save rcx
        Emit4(code, ref cursor, 0x4C,0x89,0x58,EntryStateScratchR11Offset);         // save r11
        Emit3(code, ref cursor, 0x48,0x8B,0x00);                                   // rax=[active]
        Emit3(code, ref cursor, 0x48,0x85,0xC0);                                   // test rax,rax
        Emit2(code, ref cursor, 0x0F,0x84);                                        // jz invalid
        int invalidNullBranch = cursor; WriteUInt32(code + cursor, 0); cursor += 4;
        Emit3(code, ref cursor, 0x48,0x39,0x00);                                   // cmp [rax],rax
        Emit2(code, ref cursor, 0x0F,0x85);                                        // jne invalid
        int invalidCookieBranch = cursor; WriteUInt32(code + cursor, 0); cursor += 4;
        Emit4(code, ref cursor, 0x48,0x8B,0x50,0x30);                              // rdx=syscall stack
        Emit3(code, ref cursor, 0x48,0x85,0xD2);                                   // test rdx,rdx
        Emit2(code, ref cursor, 0x0F,0x84);                                        // jz invalid
        int invalidStackBranch = cursor; WriteUInt32(code + cursor, 0); cursor += 4;
        Emit4(code, ref cursor, 0x48,0x89,0x60,0x20);                              // context.UserRsp=rsp
        Emit3(code, ref cursor, 0x48,0x89,0xD4);                                   // rsp=rdx
        Emit4(code, ref cursor, 0x48,0x83,0xE4,0xF0);
        Emit7(code, ref cursor, 0x48,0x81,0xEC,0xC0,0,0,0);

        // Restore the temporary entry registers, then build the existing
        // SystemCallFrame on the trusted kernel stack.
        Emit2(code, ref cursor, 0x48,0xB8); WriteUInt64(code + cursor, state); cursor += 8;
        Emit4(code, ref cursor, 0x48,0x8B,0x50,EntryStateScratchRdxOffset);
        Emit4(code, ref cursor, 0x48,0x8B,0x48,EntryStateScratchRcxOffset);
        Emit4(code, ref cursor, 0x4C,0x8B,0x58,EntryStateScratchR11Offset);
        Emit4(code, ref cursor, 0x48,0x8B,0x40,EntryStateScratchRaxOffset);
        Emit4(code, ref cursor, 0x48,0x89,0x04,0x24);
        Emit5(code, ref cursor, 0x48,0x89,0x7C,0x24,0x08);
        Emit5(code, ref cursor, 0x48,0x89,0x74,0x24,0x10);
        Emit5(code, ref cursor, 0x48,0x89,0x54,0x24,0x18);
        Emit5(code, ref cursor, 0x4C,0x89,0x54,0x24,0x20);
        Emit5(code, ref cursor, 0x4C,0x89,0x44,0x24,0x28);
        Emit5(code, ref cursor, 0x4C,0x89,0x4C,0x24,0x30);
        Emit5(code, ref cursor, 0x48,0x89,0x4C,0x24,0x38);
        Emit5(code, ref cursor, 0x4C,0x89,0x5C,0x24,0x40);
        Emit2(code, ref cursor, 0x48,0xB8); WriteUInt64(code + cursor, state); cursor += 8;
        Emit3(code, ref cursor, 0x48,0x8B,0x00);                                   // rax=context
        Emit4(code, ref cursor, 0x48,0x8B,0x40,0x20);                              // rax=user rsp
        Emit5(code, ref cursor, 0x48,0x89,0x44,0x24,0x48);
        Emit5(code, ref cursor, 0x48,0x89,0x5C,0x24,0x60);
        Emit5(code, ref cursor, 0x48,0x89,0x6C,0x24,0x68);
        Emit5(code, ref cursor, 0x4C,0x89,0x64,0x24,0x70);
        Emit5(code, ref cursor, 0x4C,0x89,0x6C,0x24,0x78);
        Emit8(code, ref cursor, 0x4C,0x89,0xB4,0x24,0x80,0,0,0);
        Emit8(code, ref cursor, 0x4C,0x89,0xBC,0x24,0x88,0,0,0);
        Emit2(code, ref cursor, 0x48,0xB8); WriteUInt64(code + cursor, state); cursor += 8;
        Emit3(code, ref cursor, 0x48,0x8B,0x00);                                   // rax=context
        Emit4(code, ref cursor, 0x48,0x8B,0x50,0x58);                              // rdx=user FX
        Emit4(code, ref cursor, 0x48,0x0F,0xAE,0x02);                              // fxsave64 [rdx]
        Emit4(code, ref cursor, 0x48,0x8B,0x50,0x50);                              // rdx=kernel FX
        Emit4(code, ref cursor, 0x48,0x0F,0xAE,0x0A);                              // fxrstor64 [rdx]
        Emit4(code, ref cursor, 0x48,0x83,0xEC,0x20);
        Emit5(code, ref cursor, 0x48,0x8D,0x4C,0x24,0x20);
        Emit2(code, ref cursor, 0x48,0xB8);
        delegate* unmanaged<SystemCallFrame*, void> dispatcher = &DispatchSystemCall;
        WriteUInt64(code + cursor, (ulong)(nuint)dispatcher); cursor += 8;
        Emit2(code, ref cursor, 0xFF,0xD0);
        Emit4(code, ref cursor, 0x48,0x83,0xC4,0x20);
        Emit6(code, ref cursor, 0x48,0x83,0x7C,0x24,0x58,0x00);
        Emit2(code, ref cursor, 0x0F,0x85);                                      // jne exit
        int branchDisplacementOffset = cursor;
        WriteUInt32(code + cursor, 0); cursor += 4;

        Emit2(code, ref cursor, 0x48,0xBA); WriteUInt64(code + cursor, state); cursor += 8;
        Emit3(code, ref cursor, 0x48,0x8B,0x12);                                   // rdx=context
        Emit4(code, ref cursor, 0x48,0x8B,0x52,0x58);                              // rdx=user FX
        Emit4(code, ref cursor, 0x48,0x0F,0xAE,0x0A);                              // fxrstor64 [rdx]
        Emit5(code, ref cursor, 0x48,0x8B,0x44,0x24,0x50);
        Emit5(code, ref cursor, 0x48,0x8B,0x7C,0x24,0x08);
        Emit5(code, ref cursor, 0x48,0x8B,0x74,0x24,0x10);
        Emit5(code, ref cursor, 0x48,0x8B,0x54,0x24,0x18);
        Emit5(code, ref cursor, 0x4C,0x8B,0x54,0x24,0x20);
        Emit5(code, ref cursor, 0x4C,0x8B,0x44,0x24,0x28);
        Emit5(code, ref cursor, 0x4C,0x8B,0x4C,0x24,0x30);
        Emit5(code, ref cursor, 0x48,0x8B,0x4C,0x24,0x38);
        Emit5(code, ref cursor, 0x4C,0x8B,0x5C,0x24,0x40);
        Emit5(code, ref cursor, 0x48,0x8B,0x5C,0x24,0x60);
        Emit5(code, ref cursor, 0x48,0x8B,0x6C,0x24,0x68);
        Emit5(code, ref cursor, 0x4C,0x8B,0x64,0x24,0x70);
        Emit5(code, ref cursor, 0x4C,0x8B,0x6C,0x24,0x78);
        Emit8(code, ref cursor, 0x4C,0x8B,0xB4,0x24,0x80,0,0,0);
        Emit8(code, ref cursor, 0x4C,0x8B,0xBC,0x24,0x88,0,0,0);
        Emit5(code, ref cursor, 0x48,0x8B,0x64,0x24,0x48);
        Emit3(code, ref cursor, 0x48,0x0F,0x07);                                   // sysretq

        int exitOffset = cursor;
        WriteUInt32(code + branchDisplacementOffset,
            (uint)(exitOffset - (branchDisplacementOffset + 4)));
        Emit5(code, ref cursor, 0x48,0x8B,0x44,0x24,0x50);
        Emit2(code, ref cursor, 0x48,0xBB); WriteUInt64(code + cursor, state); cursor += 8;
        Emit3(code, ref cursor, 0x48,0x8B,0x1B);                                   // rbx=context
        Emit4(code, ref cursor, 0x48,0x8B,0x4B,0x08);
        Emit3(code, ref cursor, 0x0F,0x22,0xD9);
        Emit4(code, ref cursor, 0x48,0x8B,0x53,0x18);
        Emit4(code, ref cursor, 0x48,0x8B,0x63,0x10);
        Emit2(code, ref cursor, 0xFF,0xE2);

        int invalidOffset = cursor;
        WriteUInt32(code + invalidNullBranch,
            (uint)(invalidOffset - (invalidNullBranch + 4)));
        WriteUInt32(code + invalidCookieBranch,
            (uint)(invalidOffset - (invalidCookieBranch + 4)));
        WriteUInt32(code + invalidStackBranch,
            (uint)(invalidOffset - (invalidStackBranch + 4)));
        Emit2(code, ref cursor, 0x48,0xB8); WriteUInt64(code + cursor, state); cursor += 8;
        Emit4(code, ref cursor, 0x48,0x8B,0x50,EntryStateScratchRdxOffset);
        Emit4(code, ref cursor, 0x48,0x8B,0x48,EntryStateScratchRcxOffset);
        Emit4(code, ref cursor, 0x4C,0x8B,0x58,EntryStateScratchR11Offset);
        Emit2(code, ref cursor, 0x48,0xB8);
        WriteUInt64(code + cursor, unchecked((ulong)InvalidSystemCallContextResult)); cursor += 8;
        Emit3(code, ref cursor, 0x48,0x0F,0x07);                                   // fail closed to user
    }

    private static void BuildUserThreadExitTrampoline(byte* code)
    {
        int cursor = 0;
        Emit4(code, ref cursor, 0x48,0x83,0xEC,0x20);
        Emit2(code, ref cursor, 0x48,0xB8);
        delegate* unmanaged<void> completion = &UserThreadRuntime.CompleteCurrentExitAndPark;
        WriteUInt64(code + cursor, (ulong)(nuint)completion); cursor += 8;
        Emit2(code, ref cursor, 0xFF,0xD0);
        Emit1(code, ref cursor, 0xFA);
        Emit1(code, ref cursor, 0xF4);
        Emit2(code, ref cursor, 0xEB,0xFD);
    }

    private static void BuildUserTransition(byte* code, ulong codeAddress)
    {
        int cursor = 0;
        Emit1(code, ref cursor, 0x53); Emit1(code, ref cursor, 0x55);
        Emit1(code, ref cursor, 0x56); Emit1(code, ref cursor, 0x57);
        Emit2(code, ref cursor, 0x41,0x54); Emit2(code, ref cursor, 0x41,0x55);
        Emit2(code, ref cursor, 0x41,0x56); Emit2(code, ref cursor, 0x41,0x57);
        Emit3(code, ref cursor, 0x48,0x89,0xCB);
        Emit4(code, ref cursor, 0x48,0x89,0x63,0x10);
        Emit2(code, ref cursor, 0x48,0xB8);
        int resumeAddressOffset = cursor; cursor += 8;
        Emit4(code, ref cursor, 0x48,0x89,0x43,0x18);
        Emit4(code, ref cursor, 0x48,0x8B,0x43,0x40);
        Emit4(code, ref cursor, 0x48,0x8B,0x4B,0x58);
        Emit4(code, ref cursor, 0x48,0x0F,0xAE,0x09);
        Emit1(code, ref cursor, 0xFA);
        Emit3(code, ref cursor, 0x0F,0x22,0xD8);
        Emit4(code, ref cursor, 0x66,0xB8,0x1B,0x00);
        Emit2(code, ref cursor, 0x8E,0xD8); Emit2(code, ref cursor, 0x8E,0xC0);
        Emit2(code, ref cursor, 0x6A,0x1B);
        Emit3(code, ref cursor, 0xFF,0x73,0x20);
        Emit5(code, ref cursor, 0x68,0x02,0x02,0x00,0x00);
        Emit2(code, ref cursor, 0x6A,0x23);
        Emit3(code, ref cursor, 0xFF,0x73,0x48);
        Emit2(code, ref cursor, 0x48,0xCF);

        ulong resumeAddress = codeAddress + (ulong)cursor;
        WriteUInt64(code + resumeAddressOffset, resumeAddress);
        Emit4(code, ref cursor, 0x48,0x8B,0x4B,0x50);
        Emit4(code, ref cursor, 0x48,0x0F,0xAE,0x09);
        Emit4(code, ref cursor, 0x66,0xBA,0x10,0x00);
        Emit2(code, ref cursor, 0x8E,0xDA); Emit2(code, ref cursor, 0x8E,0xC2);
        Emit2(code, ref cursor, 0x41,0x5F); Emit2(code, ref cursor, 0x41,0x5E);
        Emit2(code, ref cursor, 0x41,0x5D); Emit2(code, ref cursor, 0x41,0x5C);
        Emit1(code, ref cursor, 0x5F); Emit1(code, ref cursor, 0x5E);
        Emit1(code, ref cursor, 0x5D); Emit1(code, ref cursor, 0x5B);
        Emit1(code, ref cursor, 0xC3);
    }

    private static void InitializeStandardDescriptors(UserProcess* process)
    {
        UserFileDescriptor* descriptors = (UserFileDescriptor*)process->FileDescriptors;
        for (int i = 0; i < 3; i++)
        {
            descriptors[i].Used = 1;
            descriptors[i].Flags = (byte)(i == 0 ? 1 : 2);
            descriptors[i].VfsHandle = (uint)i;
        }
    }

    private static void Zero(byte* destination, nuint length)
    {
        for (nuint index = 0; index < length; index++) destination[index] = 0;
    }

    private static ulong AlignUp(ulong value, ulong alignment) => (value + alignment - 1) & ~(alignment - 1);
    private static void WriteUInt32(byte* target, uint value) { for (int i = 0; i < 4; i++) target[i] = (byte)(value >> (i * 8)); }
    private static void WriteUInt64(byte* target, ulong value) { for (int i = 0; i < 8; i++) target[i] = (byte)(value >> (i * 8)); }
    private static void Emit1(byte* p, ref int c, byte a) { p[c++] = a; }
    private static void Emit2(byte* p, ref int c, byte a, byte b) { p[c++]=a;p[c++]=b; }
    private static void Emit3(byte* p, ref int c, byte a, byte b, byte d) { p[c++]=a;p[c++]=b;p[c++]=d; }
    private static void Emit4(byte* p, ref int c, byte a, byte b, byte d, byte e) { p[c++]=a;p[c++]=b;p[c++]=d;p[c++]=e; }
    private static void Emit5(byte* p, ref int c, byte a, byte b, byte d, byte e, byte f) { p[c++]=a;p[c++]=b;p[c++]=d;p[c++]=e;p[c++]=f; }
    private static void Emit6(byte* p, ref int c, byte a, byte b, byte d, byte e, byte f, byte g) { p[c++]=a;p[c++]=b;p[c++]=d;p[c++]=e;p[c++]=f;p[c++]=g; }
    private static void Emit7(byte* p, ref int c, byte a, byte b, byte d, byte e, byte f, byte g, byte h) { p[c++]=a;p[c++]=b;p[c++]=d;p[c++]=e;p[c++]=f;p[c++]=g;p[c++]=h; }
    private static void Emit8(byte* p, ref int c, byte a, byte b, byte d, byte e, byte f, byte g, byte h, byte i) { p[c++]=a;p[c++]=b;p[c++]=d;p[c++]=e;p[c++]=f;p[c++]=g;p[c++]=h;p[c++]=i; }
    private static void Emit9(byte* p, ref int c, byte a, byte b, byte d, byte e, byte f, byte g, byte h, byte i, byte j) { p[c++]=a;p[c++]=b;p[c++]=d;p[c++]=e;p[c++]=f;p[c++]=g;p[c++]=h;p[c++]=i;p[c++]=j; }
}
