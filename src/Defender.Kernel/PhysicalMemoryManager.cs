using System.Runtime.InteropServices;

internal enum PhysicalPageOwner : byte
{
    Free = 0,
    KernelGeneral = 1,
    PageTable = 2,
    KernelStack = 3,
    UserMemory = 4,
    Dma = 5,
    Driver = 6,
    FileCache = 7,
    InterruptStub = 8
}

[StructLayout(LayoutKind.Sequential)]
internal struct PhysicalMemorySnapshot
{
    internal ulong TotalPages;
    internal ulong AllocatedPages;
    internal ulong RemainingPages;
    internal ulong ReclaimedPages;
    internal ulong AllocationFailures;
    internal uint ActiveAllocations;
    internal uint FreeExtents;
    internal uint Generation;
    internal uint Reserved;
}

internal static class PhysicalMemoryManager
{
    internal static ulong AllocateContiguous(nuint pageCount, PhysicalPageOwner owner) =>
        Kernel.AllocateContiguousPhysicalPages(pageCount, owner);

    internal static bool TryGetSnapshot(out PhysicalMemorySnapshot snapshot) =>
        Kernel.TryGetPhysicalMemorySnapshot(out snapshot);

    internal static bool FreePage(ulong physicalAddress) =>
        Kernel.FreePhysicalPage(physicalAddress);

    internal static bool FreeContiguous(ulong physicalAddress, nuint pageCount) =>
        Kernel.FreeContiguousPhysicalPages(physicalAddress, pageCount);
}
