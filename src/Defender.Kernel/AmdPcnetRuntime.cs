using System;
using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal struct FusionPcnetDescriptor
{
    internal uint PhysicalAddress;
    internal ushort BufferCount;
    internal ushort Status;
    internal uint MessageLength;
    internal uint Reserved;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal struct FusionPcnetInitBlock
{
    internal uint ModeAndRingLengths;
    internal uint MacLow;
    internal uint MacHigh;
    internal uint MulticastLow;
    internal uint MulticastHigh;
    internal uint RxRingPhysical;
    internal uint TxRingPhysical;
}

// AMD PCnet-PCI II / PCnet-FAST III single-interface driver (1022:2000/2001).
// Uses 32-bit *descriptor style* with 16-bit CSR port accesses. The two modes
// are independent. Polling is deliberate until the interrupt vector is bound.
internal static unsafe class AmdPcnetDevice
{
    internal const ushort Vendor = 0x1022;
    private const ushort DevicePciII = 0x2000;
    private const ushort DevicePciIII = 0x2001;
    private const int ReceiveEntries = 32;
    private const int TransmitEntries = 8;
    private const int BufferBytes = 1536;
    private const ushort Ownership = 0x8000;
    private const ushort DescriptorError = 0x4000;
    private const ushort StartOfPacket = 0x0200;
    private const ushort EndOfPacket = 0x0100;
    private static ushort s_io;
    private static FusionPcnetDescriptor* s_receiveRing;
    private static FusionPcnetDescriptor* s_transmitRing;
    private static FusionPcnetInitBlock* s_initBlock;
    private static byte* s_receiveBuffers;
    private static byte* s_transmitBuffers;
    private static ulong s_receiveRingPhysical;
    private static ulong s_transmitRingPhysical;
    private static ulong s_initPhysical;
    private static ulong s_receivePhysical;
    private static ulong s_transmitPhysical;
    private static int s_receiveIndex;
    private static int s_transmitIndex;
    private static NetworkMacStorage s_mac;
    private static KernelMutex s_sendGuard;
    private static bool s_ready;

    internal static bool IsReady => s_ready;
    // PCnet CSR configuration alone cannot prove virtual cable/carrier state.
    // A successful 32-bit descriptor-mode start indicates the adapter is ready.
    internal static bool LinkUp => s_ready;
    internal static bool CarrierKnown => false;
    internal static bool Supports(PciDeviceDescriptor* pci) => pci != null &&
        pci->VendorId == Vendor && (pci->DeviceId == DevicePciII || pci->DeviceId == DevicePciIII);
    internal static bool Initialize(KernelDevice* device) => device != null && Initialize(&device->Pci);

    internal static bool Initialize(PciDeviceDescriptor* pci)
    {
        if (!Supports(pci) || pci->Address.Segment != 0) return false;
        if (s_ready) return true;
        Shutdown();
        for (int bar = 0; bar < 6; bar++)
        {
            if (pci->BarTypes[bar] != 1 || pci->Bars[bar] == 0 ||
                pci->Bars[bar] > 0xFF80UL ||
                (pci->BarSizes[bar] != 0 && pci->BarSizes[bar] < 0x20UL)) continue;
            s_io = (ushort)pci->Bars[bar];
            break;
        }
        if (s_io == 0) return false;
        ushort command = PlatformManager.ReadPci16(pci->Address, 4);
        PlatformManager.WritePci16(pci->Address, 4, (ushort)(command | 0x0005));
        if ((PlatformManager.ReadPci16(pci->Address, 4) & 0x0005) != 0x0005) return Fail();
        // Reset both DWIO and WIO interpretations before selecting SWSTYLE=2.
        _ = Kernel.PortIn32((ushort)(s_io + 0x18));
        _ = Kernel.PortIn16((ushort)(s_io + 0x14));
        for (int spin = 0; spin < 2000; spin++)
            if (SpinLock.CpuPauseThunk != null) SpinLock.CpuPauseThunk();
        // Use 16-bit RAP/RDP for all CSRs. SWSTYLE=2 selects 16-byte descriptors.
        WriteCsr(0, 0x0004); // STOP
        ushort style = ReadCsr(58);
        WriteCsr(58, (ushort)((style & 0xFF00) | 2));
        if ((ReadCsr(58) & 0x00FF) != 2) return Fail();
        WriteBcr(2, (ushort)(ReadBcr(2) | 2)); // automatic media selection
        WriteCsr(3, 0x0700); // mask RX/TX/IDON; IENA remains clear

        s_initBlock = (FusionPcnetInitBlock*)DmaAllocator.AllocatePages(1, out s_initPhysical);
        s_receiveRing = (FusionPcnetDescriptor*)DmaAllocator.AllocatePages(1, out s_receiveRingPhysical);
        s_transmitRing = (FusionPcnetDescriptor*)DmaAllocator.AllocatePages(1, out s_transmitRingPhysical);
        s_receiveBuffers = (byte*)DmaAllocator.AllocatePages(ReceiveEntries * BufferBytes / 4096, out s_receivePhysical);
        s_transmitBuffers = (byte*)DmaAllocator.AllocatePages(TransmitEntries * BufferBytes / 4096, out s_transmitPhysical);
        if (s_initBlock == null || s_receiveRing == null || s_transmitRing == null ||
            s_receiveBuffers == null || s_transmitBuffers == null ||
            !Physical32(s_initPhysical, 4096) ||
            !Physical32(s_receiveRingPhysical, 4096) || !Physical32(s_transmitRingPhysical, 4096) ||
            !Physical32(s_receivePhysical, ReceiveEntries * BufferBytes) ||
            !Physical32(s_transmitPhysical, TransmitEntries * BufferBytes)) return Fail();
        fixed (byte* mac = s_mac.Bytes)
        {
            bool any = false;
            bool allFF = true;
            for (int i = 0; i < 6; i++)
            {
                mac[i] = Kernel.PortIn8((ushort)(s_io + i));
                if (mac[i] != 0) any = true;
                if (mac[i] != 0xFF) allFF = false;
            }
            if (!any || allFF || (mac[0] & 1) != 0) return Fail();
            s_initBlock->MacLow = (uint)mac[0] | ((uint)mac[1] << 8) |
                ((uint)mac[2] << 16) | ((uint)mac[3] << 24);
            s_initBlock->MacHigh = (uint)mac[4] | ((uint)mac[5] << 8);
        }
        // 32 RX entries: exponent 5; 8 TX entries: exponent 3.
        s_initBlock->ModeAndRingLengths = (5U << 20) | (3U << 28);
        s_initBlock->MulticastLow = 0;
        s_initBlock->MulticastHigh = 0;
        s_initBlock->RxRingPhysical = (uint)s_receiveRingPhysical;
        s_initBlock->TxRingPhysical = (uint)s_transmitRingPhysical;
        for (int i = 0; i < ReceiveEntries; i++)
        {
            s_receiveRing[i].PhysicalAddress = (uint)(s_receivePhysical + (ulong)(i * BufferBytes));
            s_receiveRing[i].BufferCount = (ushort)(0xF000 | ((-BufferBytes) & 0xFFF));
            s_receiveRing[i].MessageLength = 0;
            s_receiveRing[i].Reserved = 0;
            s_receiveRing[i].Status = Ownership;
        }
        for (int i = 0; i < TransmitEntries; i++)
        {
            s_transmitRing[i].PhysicalAddress = (uint)(s_transmitPhysical + (ulong)(i * BufferBytes));
            s_transmitRing[i].BufferCount = 0xF000;
            s_transmitRing[i].Status = 0;
            s_transmitRing[i].MessageLength = 0;
            s_transmitRing[i].Reserved = 0;
        }
        s_receiveIndex = s_transmitIndex = 0;
        Kernel.PortOut8(0x80, 0);
        WriteCsr(1, (ushort)s_initPhysical);
        WriteCsr(2, (ushort)(s_initPhysical >> 16));
        WriteCsr(0, 0x0001); // INIT
        int guard;
        for (guard = 0; guard < 1000000; guard++)
        {
            ushort state = ReadCsr(0);
            if ((state & 0x8000) != 0) return Fail(); // ERR
            if ((state & 0x0100) != 0) break;         // IDON
            if (SpinLock.CpuPauseThunk != null) SpinLock.CpuPauseThunk();
        }
        if (guard == 1000000) return Fail();
        WriteCsr(0, 0x0102); // acknowledge IDON + START, with IENA clear
        if ((ReadCsr(0) & 0x0002) == 0) return Fail();
        s_ready = true;
        Kernel.ConsoleWriteLine("[PCNET] AMD 1022:2000/2001 DMA rings initialized (polling).");
        return true;
    }

    internal static void Shutdown()
    {
        s_ready = false;
        if (s_io != 0) { WriteCsr(0, 4); WriteCsr(3, 0x0700); }
        if (s_initPhysical != 0) DmaAllocator.FreePages(s_initPhysical, 1);
        if (s_receiveRingPhysical != 0) DmaAllocator.FreePages(s_receiveRingPhysical, 1);
        if (s_transmitRingPhysical != 0) DmaAllocator.FreePages(s_transmitRingPhysical, 1);
        if (s_receivePhysical != 0) DmaAllocator.FreePages(s_receivePhysical, ReceiveEntries * BufferBytes / 4096);
        if (s_transmitPhysical != 0) DmaAllocator.FreePages(s_transmitPhysical, TransmitEntries * BufferBytes / 4096);
        s_initPhysical = s_receiveRingPhysical = s_transmitRingPhysical = 0;
        s_receivePhysical = s_transmitPhysical = 0;
        s_initBlock = null; s_receiveRing = null; s_transmitRing = null;
        s_receiveBuffers = null; s_transmitBuffers = null;
        s_receiveIndex = s_transmitIndex = 0;
        s_io = 0;
    }

    internal static void CopyMac(byte* destination)
    {
        if (destination == null) return;
        fixed (byte* mac = s_mac.Bytes)
            for (int i = 0; i < 6; i++) destination[i] = mac[i];
    }

    internal static bool Send(byte* frame, int length)
    {
        if (!s_ready || frame == null || length < 14 || length > 1514) return false;
        s_sendGuard.Acquire();
        int index = s_transmitIndex;
        FusionPcnetDescriptor* desc = &s_transmitRing[index];
        if ((desc->Status & Ownership) != 0)
        {
            s_sendGuard.Release();
            return false;
        }
        for (int i = 0; i < length; i++)
            s_transmitBuffers[index * BufferBytes + i] = frame[i];
        desc->BufferCount = (ushort)(0xF000 | ((-length) & 0xFFF));
        desc->MessageLength = 0;
        Kernel.PortOut8(0x80, 0);
        desc->Status = Ownership | StartOfPacket | EndOfPacket;
        Kernel.PortOut8(0x80, 0);
        WriteCsr(0, 0x0008); // TDMD without unmasking interrupts
        s_transmitIndex = (index + 1) % TransmitEntries;
        bool ok = false;
        for (int spin = 0; spin < 1000000; spin++)
        {
            ushort status = desc->Status;
            if ((status & Ownership) == 0)
            {
                ok = (status & DescriptorError) == 0;
                break;
            }
            if (SpinLock.CpuPauseThunk != null) SpinLock.CpuPauseThunk();
        }
        s_sendGuard.Release();
        return ok;
    }

    internal static bool TryReceive(byte* destination, int capacity, out int length)
    {
        length = 0;
        if (!s_ready || destination == null || capacity < 14) return false;
        FusionPcnetDescriptor* desc = &s_receiveRing[s_receiveIndex];
        ushort status = desc->Status;
        if ((status & Ownership) != 0) return false;
        int bytes = (int)(desc->MessageLength & 0x0FFF);
        bool good = (status & (StartOfPacket | EndOfPacket)) == (StartOfPacket | EndOfPacket) &&
            (status & DescriptorError) == 0 && bytes >= 18 && bytes <= BufferBytes &&
            (bytes - 4) <= capacity;
        if (good)
        {
            length = bytes - 4; // CRC stripped from DMA packet before upper stack
            byte* source = s_receiveBuffers + s_receiveIndex * BufferBytes;
            for (int i = 0; i < length; i++) destination[i] = source[i];
        }
        desc->MessageLength = 0;
        desc->BufferCount = (ushort)(0xF000 | ((-BufferBytes) & 0xFFF));
        Kernel.PortOut8(0x80, 0);
        desc->Status = Ownership;
        s_receiveIndex = (s_receiveIndex + 1) % ReceiveEntries;
        return good;
    }

    private static bool Physical32(ulong physical, int bytes) => physical != 0 &&
        physical <= uint.MaxValue && physical + (ulong)bytes <= (ulong)uint.MaxValue + 1UL;
    private static bool Fail() { Shutdown(); return false; }
    private static ushort ReadCsr(ushort index)
    {
        Kernel.PortOut16((ushort)(s_io + 0x12), index);
        return Kernel.PortIn16((ushort)(s_io + 0x10));
    }
    private static void WriteCsr(ushort index, ushort value)
    {
        Kernel.PortOut16((ushort)(s_io + 0x12), index);
        Kernel.PortOut16((ushort)(s_io + 0x10), value);
    }
    private static ushort ReadBcr(ushort index)
    {
        Kernel.PortOut16((ushort)(s_io + 0x12), index);
        return Kernel.PortIn16((ushort)(s_io + 0x16));
    }
    private static void WriteBcr(ushort index, ushort value)
    {
        Kernel.PortOut16((ushort)(s_io + 0x12), index);
        Kernel.PortOut16((ushort)(s_io + 0x16), value);
    }
}
