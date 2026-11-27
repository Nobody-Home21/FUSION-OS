using System.Runtime.InteropServices;

internal enum InterruptRouteState : byte
{
    Empty = 0,
    Reserved = 1,
    Active = 2,
    Masked = 3,
    Failed = 4
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct InterruptRouteSnapshot
{
    internal ulong OwnerId;
    internal ulong Generation;
    internal ulong InterruptCount;
    internal ulong StubAddress;
    internal byte Vector;
    internal byte IsaIrq;
    internal InterruptRouteState State;
    internal byte Reserved;
}

internal static unsafe class InterruptRouter
{
    private const byte FirstDeviceVector = 0x40;
    private const byte LastDeviceVector = 0xEF;
    private const int VectorCount = LastDeviceVector - FirstDeviceVector + 1;
    private const ulong PageSize = 4096;
    private const uint LocalApicEoiOffset = 0xB0;

    [StructLayout(LayoutKind.Sequential)]
    private struct InterruptRoute
    {
        internal delegate* unmanaged<void> Handler;
        internal ulong OwnerId;
        internal ulong Generation;
        internal ulong InterruptCount;
        internal ulong StubAddress;
        internal byte IsaIrq;
        internal PciAddress MsiPci;
        internal byte MsiCap;
        internal InterruptRouteState State;
        internal ushort Reserved;
    }

    private static InterruptRoute* s_routes;
    private static SpinLock s_guard;
    private static ulong s_generation;
    private static ulong s_localApicEoi;
    private static bool s_ready;

    internal static bool Ready => s_ready;

    internal static bool Initialize()
    {
        if (s_ready) return true;
        AcpiPlatformTopology* topology = PlatformManager.Topology;
        if (topology == null || topology->LocalApicAddress == 0) return false;
        s_routes = (InterruptRoute*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(InterruptRoute) * VectorCount), 16);
        if (s_routes == null) return false;
        Zero(s_routes, (nuint)(sizeof(InterruptRoute) * VectorCount));
        s_localApicEoi = topology->LocalApicAddress + LocalApicEoiOffset;
        s_ready = true;
        return true;
    }

    internal static bool RegisterIsa(byte irq, ulong ownerId,
        delegate* unmanaged<void> handler, out byte vector)
    {
        vector = 0;
        if (!Initialize() || ownerId == 0 || handler == null) return false;
        byte destinationApicId = FindBootstrapApicId();

        ulong flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        int index = FindFreeRoute();
        if (index < 0)
        {
            s_guard.Exit();
            Kernel.ExitSchedulerCritical(flags);
            return false;
        }
        vector = (byte)(FirstDeviceVector + index);
        InterruptRoute* route = &s_routes[index];
        *route = default;
        route->OwnerId = ownerId;
        route->Handler = handler;
        route->IsaIrq = irq;
        route->Generation = ++s_generation;
        route->State = InterruptRouteState.Reserved;
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);

        ulong stub = PhysicalMemoryManager.AllocateContiguous(1, PhysicalPageOwner.InterruptStub);
        bool gateInstalled = false;
        bool routed = false;
        if (stub != 0 && BuildStub((byte*)stub, vector))
        {
            gateInstalled = Kernel.InstallHardwareInterruptGate(vector, stub);
            if (gateInstalled)
                routed = IoApicController.RouteIsaIrq(PlatformManager.Topology, irq, vector, destinationApicId);
        }
        if (!routed)
        {
            // Once an IDT gate references a stub, retain that executable page.
            // Reclaiming it safely requires an all-CPU IDT rendezvous.
            if (stub != 0 && !gateInstalled) PhysicalMemoryManager.FreeContiguous(stub, 1);
            flags = Kernel.EnterSchedulerCritical();
            s_guard.Enter();
            route->StubAddress = gateInstalled ? stub : 0;
            route->State = InterruptRouteState.Failed;
            route->Handler = null;
            route->Generation = ++s_generation;
            s_guard.Exit();
            Kernel.ExitSchedulerCritical(flags);
            vector = 0;
            return false;
        }

        flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        route->StubAddress = stub;
        route->State = InterruptRouteState.Active;
        route->Generation = ++s_generation;
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);
        return true;
    }

    // PCI MSI route for virtual NICs. A device without MSI remains usable through
    // the network stack's bounded poll path. Do not program MSI until an IDT
    // gate is installed, and never claim a partially configured route.
    internal static bool RegisterMsi(PciAddress address, ulong ownerId,
        delegate* unmanaged<void> handler, out byte vector)
    {
        vector = 0;
        if (!Initialize() || ownerId == 0 || handler == null || address.Segment != 0) return false;
        byte capability = FindLegacyMsiCapability(address);
        if (capability == 0) return false;
        ulong flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        int index = FindFreeRoute();
        if (index < 0)
        {
            s_guard.Exit();
            Kernel.ExitSchedulerCritical(flags);
            return false;
        }
        byte requestedVector = (byte)(FirstDeviceVector + index);
        InterruptRoute* route = &s_routes[index];
        *route = default;
        route->OwnerId = ownerId;
        route->Handler = handler;
        route->IsaIrq = 0xFF;
        route->MsiCap = capability;
        route->MsiPci = address;
        route->Generation = ++s_generation;
        route->State = InterruptRouteState.Reserved;
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);

        ulong stub = PhysicalMemoryManager.AllocateContiguous(1, PhysicalPageOwner.InterruptStub);
        bool gateInstalled = stub != 0 && BuildStub((byte*)stub, requestedVector) &&
            Kernel.InstallHardwareInterruptGate(requestedVector, stub);
        if (!gateInstalled)
        {
            if (stub != 0) PhysicalMemoryManager.FreeContiguous(stub, 1);
            route->Handler = null;
            route->State = InterruptRouteState.Failed;
            return false;
        }
        route->StubAddress = stub;
        if (!ProgramLegacyMsi(address, capability, requestedVector, FindBootstrapApicId()))
        {
            DisableLegacyMsi(address, capability);
            route->Handler = null;
            route->State = InterruptRouteState.Failed;
            return false; // installed IDT gate retains its executable stub page
        }
        route->State = InterruptRouteState.Active;
        route->Generation = ++s_generation;
        vector = requestedVector;
        return true;
    }

    private static byte FindLegacyMsiCapability(PciAddress address)
    {
        uint status = ReadPciConfig32(address, 0x04);
        if ((status & (1U << 20)) == 0) return 0;
        byte cursor = (byte)(ReadPciConfig32(address, 0x34) & 0xFC);
        ulong seen = 0;
        for (int i = 0; i < 48 && cursor >= 0x40 && cursor <= 0xFC; i++)
        {
            uint header = ReadPciConfig32(address, cursor);
            byte id = (byte)header;
            if (id == 0x05) return cursor;
            byte next = (byte)((header >> 8) & 0xFC);
            if (next == cursor || next == 0) break;
            // Treat self-cycles and unreasonable capability offsets as invalid.
            if (i >= 47 || (seen & (1UL << ((cursor >> 2) & 63))) != 0) break;
            seen |= 1UL << ((cursor >> 2) & 63);
            cursor = next;
        }
        return 0;
    }

    private static bool ProgramLegacyMsi(PciAddress address, byte cap, byte vector, byte apicId)
    {
        uint header = ReadPciConfig32(address, cap);
        uint control = header >> 16;
        bool wide = (control & (1U << 7)) != 0;
        if (cap < 0x40 || (wide && cap > 0xEC) || (!wide && cap > 0xF0)) return false;
        // Disable while updating MSI target and request exactly one message.
        uint newControl = (control & ~0x71U);
        WritePciConfig32(address, cap, (header & 0xFFFFU) | (newControl << 16));
        WritePciConfig32(address, (ushort)(cap + 4), 0xFEE00000U | ((uint)apicId << 12));
        ushort dataOffset = (ushort)(cap + (wide ? 12 : 8));
        if (wide) WritePciConfig32(address, (ushort)(cap + 8), 0);
        uint oldData = ReadPciConfig32(address, dataOffset);
        WritePciConfig32(address, dataOffset, (oldData & 0xFFFF0000U) | vector);
        WritePciConfig32(address, cap, (header & 0xFFFFU) | ((newControl | 1U) << 16));
        return (ReadPciConfig32(address, cap) & 0x00010000U) != 0;
    }

    private static void DisableLegacyMsi(PciAddress address, byte cap)
    {
        uint header = ReadPciConfig32(address, cap);
        WritePciConfig32(address, cap, header & ~0x00010000U);
    }

    private static uint ReadPciConfig32(PciAddress address, ushort offset)
    {
        Kernel.PortOut32(0xCF8, 0x80000000U | ((uint)address.Bus << 16) |
            ((uint)address.Device << 11) | ((uint)address.Function << 8) | (uint)(offset & 0xFC));
        return Kernel.PortIn32(0xCFC);
    }

    private static void WritePciConfig32(PciAddress address, ushort offset, uint value)
    {
        Kernel.PortOut32(0xCF8, 0x80000000U | ((uint)address.Bus << 16) |
            ((uint)address.Device << 11) | ((uint)address.Function << 8) | (uint)(offset & 0xFC));
        Kernel.PortOut32(0xCFC, value);
    }

    internal static bool Unregister(byte vector, ulong ownerId)
    {
        int index = vector - FirstDeviceVector;
        if (!s_ready || index < 0 || index >= VectorCount || ownerId == 0) return false;
        ulong flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        InterruptRoute* route = &s_routes[index];
        if (route->OwnerId != ownerId || route->State == InterruptRouteState.Empty)
        {
            s_guard.Exit();
            Kernel.ExitSchedulerCritical(flags);
            return false;
        }
        byte irq = route->IsaIrq;
        byte msiCap = route->MsiCap;
        PciAddress msiPci = route->MsiPci;
        ulong stub = route->StubAddress;
        route->State = InterruptRouteState.Masked;
        route->Handler = null;
        route->Generation = ++s_generation;
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);

        if (irq == 0xFF && msiCap != 0) DisableLegacyMsi(msiPci, msiCap);
        else IoApicController.MaskIsaIrq(PlatformManager.Topology, irq);
        // The IDT gate remains mapped to a harmless stub page until shutdown.
        // Reclaiming executable interrupt memory while another CPU may have
        // fetched it would require a cross-CPU rendezvous and TLB protocol.
        _ = stub;
        return true;
    }

    internal static bool GetSnapshot(byte vector, InterruptRouteSnapshot* destination)
    {
        int index = vector - FirstDeviceVector;
        if (destination == null || !s_ready || index < 0 || index >= VectorCount) return false;
        ulong flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        InterruptRoute* route = &s_routes[index];
        destination->OwnerId = route->OwnerId;
        destination->Generation = route->Generation;
        destination->InterruptCount = route->InterruptCount;
        destination->StubAddress = route->StubAddress;
        destination->Vector = vector;
        destination->IsaIrq = route->IsaIrq;
        destination->State = route->State;
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);
        return true;
    }

    [UnmanagedCallersOnly]
    private static void Dispatch(byte vector)
    {
        int index = vector - FirstDeviceVector;
        if (!s_ready || index < 0 || index >= VectorCount) return;
        delegate* unmanaged<void> handler = null;
        ulong flags = Kernel.EnterSchedulerCritical();
        s_guard.Enter();
        InterruptRoute* route = &s_routes[index];
        if (route->State == InterruptRouteState.Active)
        {
            route->InterruptCount++;
            handler = route->Handler;
        }
        s_guard.Exit();
        Kernel.ExitSchedulerCritical(flags);
        if (handler != null) handler();
    }

    private static bool BuildStub(byte* page, byte vector)
    {
        if (page == null || s_localApicEoi == 0) return false;
        for (nuint index = 0; index < PageSize; index++) page[index] = 0;
        byte* cursor = page;
        Emit1(ref cursor, 0x50);                    // push rax
        Emit1(ref cursor, 0x51);                    // push rcx
        Emit1(ref cursor, 0x52);                    // push rdx
        Emit2(ref cursor, 0x41, 0x50);              // push r8
        Emit2(ref cursor, 0x41, 0x51);              // push r9
        Emit2(ref cursor, 0x41, 0x52);              // push r10
        Emit2(ref cursor, 0x41, 0x53);              // push r11
        Emit1(ref cursor, 0xFC);                    // cld
        Emit4(ref cursor, 0x48, 0x83, 0xEC, 0x20);  // shadow space
        Emit2(ref cursor, 0xB1, vector);            // mov cl, vector
        Emit2(ref cursor, 0x48, 0xB8);              // mov rax, dispatcher
        delegate* unmanaged<byte, void> dispatcher = &Dispatch;
        Write64(cursor, (ulong)(nuint)dispatcher); cursor += 8;
        Emit2(ref cursor, 0xFF, 0xD0);              // call rax
        Emit2(ref cursor, 0x48, 0xB8);              // mov rax, APIC EOI
        Write64(cursor, s_localApicEoi); cursor += 8;
        Emit6(ref cursor, 0xC7, 0x00, 0, 0, 0, 0);  // mov dword [rax],0
        Emit4(ref cursor, 0x48, 0x83, 0xC4, 0x20);
        Emit2(ref cursor, 0x41, 0x5B);              // pop r11
        Emit2(ref cursor, 0x41, 0x5A);              // pop r10
        Emit2(ref cursor, 0x41, 0x59);              // pop r9
        Emit2(ref cursor, 0x41, 0x58);              // pop r8
        Emit1(ref cursor, 0x5A); Emit1(ref cursor, 0x59); Emit1(ref cursor, 0x58);
        Emit2(ref cursor, 0x48, 0xCF);              // iretq
        return (nuint)(cursor - page) < PageSize;
    }

    private static byte FindBootstrapApicId()
    {
        AcpiPlatformTopology* topology = PlatformManager.Topology;
        if (topology == null) return 0;
        for (int index = 0; index < topology->ProcessorCount; index++)
            if (topology->Processors[index].Enabled) return (byte)topology->Processors[index].ApicId;
        return 0;
    }

    private static int FindFreeRoute()
    {
        for (int index = 0; index < VectorCount; index++)
            if (s_routes[index].State == InterruptRouteState.Empty ||
                s_routes[index].State == InterruptRouteState.Failed) return index;
        return -1;
    }

    private static void Zero(void* destination, nuint length)
    {
        byte* pointer = (byte*)destination;
        for (nuint index = 0; index < length; index++) pointer[index] = 0;
    }
    private static void Emit1(ref byte* p, byte a) { *p++ = a; }
    private static void Emit2(ref byte* p, byte a, byte b) { *p++ = a; *p++ = b; }
    private static void Emit4(ref byte* p, byte a, byte b, byte c, byte d)
    { *p++ = a; *p++ = b; *p++ = c; *p++ = d; }
    private static void Emit6(ref byte* p, byte a, byte b, byte c, byte d, byte e, byte f)
    { *p++ = a; *p++ = b; *p++ = c; *p++ = d; *p++ = e; *p++ = f; }
    private static void Write64(byte* p, ulong value)
    { for (int index = 0; index < 8; index++) p[index] = (byte)(value >> (index * 8)); }
}
