using System;
using System.Runtime.InteropServices;

// FUSION OS native Realtek PCI Ethernet drivers. Each driver only claims an
// explicitly matched PCI device and never promotes an unknown revision to
// operational status. Both use the existing Ethernet/IPv4/IPv6 stack.
internal static unsafe class RealtekRtl8139Device
{
    internal const ushort Vendor = 0x10EC;
    internal const ushort Device = 0x8139;
    private const int RingBytes = 8192;
    private const int ReceiveAllocationPages = 3; // 8 KiB + 16 + max frame overflow (WRAP)
    private const int FrameBytes = 2048;
    private const int TransmitSlots = 4;
    private const int TransmitPages = 2;
    private const uint TxOk = 1U << 15;
    private const uint TxOwn = 1U << 13;
    private const uint TxError = (1U << 14) | (1U << 30);
    private static ushort s_io;
    private static byte* s_rx;
    private static byte* s_tx;
    private static ulong s_rxPhysical;
    private static ulong s_txPhysical;
    private static int s_rxOffset;
    private static int s_txIndex;
    private static NetworkMacStorage s_mac;
    private static KernelMutex s_sendGuard;
    private static bool s_ready;

    internal static bool IsReady => s_ready;
    // RTL8139 Media Status: LINKB is active-high for link lost.
    internal static bool LinkUp => s_ready && (Read8(0x58) & 0x04) == 0;
    internal static bool Supports(PciDeviceDescriptor* pci) => pci != null &&
        pci->VendorId == Vendor && pci->DeviceId == Device;
    internal static bool Initialize(KernelDevice* device) => device != null && Initialize(&device->Pci);

    internal static bool Initialize(PciDeviceDescriptor* pci)
    {
        if (!Supports(pci) || pci->Address.Segment != 0) return false;
        if (s_ready) return true;
        Shutdown();
        for (int index = 0; index < 6; index++)
        {
            if (pci->BarTypes[index] != 1 || pci->Bars[index] == 0 ||
                pci->Bars[index] > 0xFF00UL ||
                (pci->BarSizes[index] != 0 && pci->BarSizes[index] < 0x100UL)) continue;
            s_io = (ushort)pci->Bars[index];
            break;
        }
        if (s_io == 0) return false;
        ushort command = PlatformManager.ReadPci16(pci->Address, 4);
        PlatformManager.WritePci16(pci->Address, 4, (ushort)(command | 0x0005));
        if ((PlatformManager.ReadPci16(pci->Address, 4) & 0x0005) != 0x0005) return Fail();
        Write8(0x52, 0); // leave power management and enable MAC
        Write16(0x3C, 0); // polling; do not unmask unhandled interrupts
        Write8(0x37, 0x10);
        int spin;
        for (spin = 0; spin < 1000000; spin++)
        {
            if ((Read8(0x37) & 0x10) == 0) break;
            if (SpinLock.CpuPauseThunk != null) SpinLock.CpuPauseThunk();
        }
        if (spin == 1000000) return Fail();
        s_rx = (byte*)DmaAllocator.AllocatePages(ReceiveAllocationPages, out s_rxPhysical);
        s_tx = (byte*)DmaAllocator.AllocatePages(TransmitPages, out s_txPhysical);
        if (s_rx == null || s_tx == null ||
            s_rxPhysical > uint.MaxValue || s_txPhysical > uint.MaxValue ||
            s_rxPhysical + ReceiveAllocationPages * 4096UL > (ulong)uint.MaxValue + 1UL ||
            s_txPhysical + TransmitPages * 4096UL > (ulong)uint.MaxValue + 1UL) return Fail();
        fixed (byte* mac = s_mac.Bytes)
        {
            bool any = false;
            bool allFF = true;
            for (int index = 0; index < 6; index++)
            {
                mac[index] = Read8((ushort)index);
                if (mac[index] != 0) any = true;
                if (mac[index] != 0xFF) allFF = false;
            }
            if (!any || allFF || (mac[0] & 1) != 0) return Fail();
        }
        s_rxOffset = 0;
        s_txIndex = 0;
        Write32(0x30, (uint)s_rxPhysical); // RBSTART
        Write16(0x38, 0xFFF0);             // CAPR = read index - 16
        Write16(0x3E, 0xFFFF);             // acknowledge stale status
        // 8 KiB receive ring, WRAP=1; accept matching MAC, multicast, broadcast.
        Write32(0x44, 0x0000008EU);       // APM | AM | AB | WRAP
        Write32(0x40, 0x00000600U);       // transmit DMA burst
        Write8(0x37, 0x0C);               // RE | TE
        if ((Read8(0x37) & 0x0C) != 0x0C) return Fail();
        s_ready = true;
        Kernel.ConsoleWriteLine("[RTL8139] PCI 10EC:8139 packet DMA initialized (polling).");
        return true;
    }

    internal static void Shutdown()
    {
        s_ready = false;
        if (s_io != 0)
        {
            Write16(0x3C, 0);
            Write8(0x37, 0);
        }
        if (s_rxPhysical != 0) DmaAllocator.FreePages(s_rxPhysical, ReceiveAllocationPages);
        if (s_txPhysical != 0) DmaAllocator.FreePages(s_txPhysical, TransmitPages);
        s_rxPhysical = 0;
        s_txPhysical = 0;
        s_rx = null;
        s_tx = null;
        s_io = 0;
        s_rxOffset = 0;
        s_txIndex = 0;
    }

    internal static void CopyMac(byte* destination)
    {
        if (destination == null) return;
        fixed (byte* mac = s_mac.Bytes)
            for (int index = 0; index < 6; index++) destination[index] = mac[index];
    }

    internal static bool Send(byte* frame, int length)
    {
        if (!s_ready || frame == null || length < 14 || length > 1514) return false;
        s_sendGuard.Acquire();
        int slot = s_txIndex;
        uint before = Read32((ushort)(0x10 + slot * 4));
        // A descriptor can only be reused after a previous TX finished.
        if ((before & TxOwn) == 0 && (before & (TxOk | TxError)) == 0)
        {
            s_sendGuard.Release();
            return false;
        }
        byte* target = s_tx + slot * FrameBytes;
        for (int index = 0; index < length; index++) target[index] = frame[index];
        Kernel.PortOut8(0x80, 0); // DMA release barrier
        Write32((ushort)(0x20 + slot * 4), (uint)(s_txPhysical + (ulong)(slot * FrameBytes)));
        Write32((ushort)(0x10 + slot * 4), (uint)length | 0x00080000U);
        s_txIndex = (slot + 1) & 3;
        bool completed = false;
        for (int spin = 0; spin < 1000000; spin++)
        {
            uint value = Read32((ushort)(0x10 + slot * 4));
            if ((value & TxError) != 0) break;
            if ((value & TxOk) != 0) { completed = true; break; }
            if (SpinLock.CpuPauseThunk != null) SpinLock.CpuPauseThunk();
        }
        s_sendGuard.Release();
        return completed;
    }

    internal static bool TryReceive(byte* destination, int capacity, out int length)
    {
        length = 0;
        if (!s_ready || destination == null || capacity < 14 || s_rx == null) return false;
        // Bit 0 of CMD is RX FIFO empty. Never trust a packet length from DMA.
        if ((Read8(0x37) & 1) != 0) return false;
        int offset = s_rxOffset;
        ushort status = *(ushort*)(s_rx + offset);
        ushort wireLength = *(ushort*)(s_rx + offset + 2);
        // Include FCS in the hardware length; never expose it to the stack.
        if (wireLength < 18 || wireLength > 1536 || (status & 0x0001) == 0)
        {
            // A malformed ring cannot be safely advanced by an untrusted length.
            // Stop DMA instead of looping on corrupted state or exposing memory.
            Shutdown();
            return false;
        }
        int frameLength = wireLength - 4;
        // Do not supply a truncated Ethernet frame to IP/TCP parsers.
        bool fits = frameLength <= capacity;
        if (fits)
        {
            byte* source = s_rx + offset + 4;
            for (int index = 0; index < frameLength; index++) destination[index] = source[index];
        }
        s_rxOffset = (offset + wireLength + 4 + 3) & ~3;
        s_rxOffset &= RingBytes - 1;
        Kernel.PortOut8(0x80, 0);
        Write16(0x38, (ushort)(s_rxOffset - 16));
        Write16(0x3E, 0xFFFF);
        length = fits ? frameLength : 0;
        return fits;
    }

    private static bool Fail() { Shutdown(); return false; }
    private static byte Read8(ushort offset) => Kernel.PortIn8((ushort)(s_io + offset));
    private static uint Read32(ushort offset) => Kernel.PortIn32((ushort)(s_io + offset));
    private static void Write8(ushort offset, byte value) => Kernel.PortOut8((ushort)(s_io + offset), value);
    private static void Write16(ushort offset, ushort value) => Kernel.PortOut16((ushort)(s_io + offset), value);
    private static void Write32(ushort offset, uint value) => Kernel.PortOut32((ushort)(s_io + offset), value);
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal struct FusionRealtekGbeDescriptor
{
    internal uint Options1;
    internal uint Options2;
    internal ulong BufferAddress;
}

// Basic RTL8169 (10EC:8169) PCI gigabit descriptor-mode driver.
// RTL8168/8111, RTL8125/8126, and modern RTL8169 derivatives need separate
// PHY, firmware and MAC-version logic and are NOT claimed by this driver.
internal static unsafe class RealtekRtl8169Device
{
    internal const ushort Vendor = 0x10EC;
    internal const ushort Device = 0x8169;
    private const int ReceiveEntries = 32;
    private const int TransmitEntries = 8;
    private const int BufferBytes = 2048;
    private const uint Own = 1U << 31;
    private const uint EndOfRing = 1U << 30;
    private const uint First = 1U << 29;
    private const uint Last = 1U << 28;
    private const uint ReceiveError = 1U << 21;
    private const byte CommandReset = 0x10;
    private const byte CommandReceive = 0x08;
    private const byte CommandTransmit = 0x04;
    private static byte* s_mmio;
    private static FusionRealtekGbeDescriptor* s_rxRing;
    private static FusionRealtekGbeDescriptor* s_txRing;
    private static byte* s_rxBuffers;
    private static byte* s_txBuffers;
    private static ulong s_rxRingPhysical;
    private static ulong s_txRingPhysical;
    private static ulong s_rxBufferPhysical;
    private static ulong s_txBufferPhysical;
    private static int s_rxIndex;
    private static int s_txIndex;
    private static NetworkMacStorage s_mac;
    private static KernelMutex s_sendGuard;
    private static bool s_ready;

    internal static bool IsReady => s_ready;
    internal static bool LinkUp => s_ready && (Read8(0x6C) & 0x02) != 0;
    internal static bool Supports(PciDeviceDescriptor* pci) => pci != null &&
        pci->VendorId == Vendor && pci->DeviceId == Device;
    internal static bool Initialize(KernelDevice* device) => device != null && Initialize(&device->Pci);

    internal static bool Initialize(PciDeviceDescriptor* pci)
    {
        if (!Supports(pci)) return false;
        if (s_ready) return true;
        Shutdown();
        for (int bar = 0; bar < 6; bar++)
        {
            if ((pci->BarTypes[bar] != 2 && pci->BarTypes[bar] != 3) ||
                pci->Bars[bar] == 0 || (pci->BarSizes[bar] != 0 && pci->BarSizes[bar] < 0x100)) continue;
            if (Kernel.TryMapPhysicalMmio(pci->Bars[bar], 4096, out ulong virtualAddress))
            { s_mmio = (byte*)virtualAddress; break; }
        }
        if (s_mmio == null || !PlatformManager.EnablePciMemoryAndBusMaster(pci->Address)) return Fail();
        Write16(0x3C, 0); // hardware polling, no unhandled device IRQs
        Write16(0x3E, 0xFFFF);
        Write8(0x37, CommandReset);
        int spin;
        for (spin = 0; spin < 1000000; spin++)
        {
            if ((Read8(0x37) & CommandReset) == 0) break;
            if (SpinLock.CpuPauseThunk != null) SpinLock.CpuPauseThunk();
        }
        if (spin == 1000000) return Fail();
        s_rxRing = (FusionRealtekGbeDescriptor*)DmaAllocator.AllocatePages(1, out s_rxRingPhysical);
        s_txRing = (FusionRealtekGbeDescriptor*)DmaAllocator.AllocatePages(1, out s_txRingPhysical);
        s_rxBuffers = (byte*)DmaAllocator.AllocatePages(ReceiveEntries * BufferBytes / 4096, out s_rxBufferPhysical);
        s_txBuffers = (byte*)DmaAllocator.AllocatePages(TransmitEntries * BufferBytes / 4096, out s_txBufferPhysical);
        if (s_rxRing == null || s_txRing == null || s_rxBuffers == null || s_txBuffers == null) return Fail();
        fixed (byte* mac = s_mac.Bytes)
        {
            bool any = false;
            bool allFF = true;
            for (int i = 0; i < 6; i++)
            {
                mac[i] = Read8((ushort)i);
                if (mac[i] != 0) any = true;
                if (mac[i] != 0xFF) allFF = false;
            }
            if (!any || allFF || (mac[0] & 1) != 0) return Fail();
        }
        for (int i = 0; i < ReceiveEntries; i++)
        {
            s_rxRing[i].BufferAddress = s_rxBufferPhysical + (ulong)(i * BufferBytes);
            s_rxRing[i].Options2 = 0;
            s_rxRing[i].Options1 = Own | (i == ReceiveEntries - 1 ? EndOfRing : 0) | BufferBytes;
        }
        for (int i = 0; i < TransmitEntries; i++)
        {
            s_txRing[i].BufferAddress = s_txBufferPhysical + (ulong)(i * BufferBytes);
            s_txRing[i].Options2 = 0;
            s_txRing[i].Options1 = i == TransmitEntries - 1 ? EndOfRing : 0;
        }
        s_rxIndex = 0;
        s_txIndex = 0;
        Write32(0x20, (uint)s_txRingPhysical);
        Write32(0x24, (uint)(s_txRingPhysical >> 32));
        Write32(0xE4, (uint)s_rxRingPhysical);
        Write32(0xE8, (uint)(s_rxRingPhysical >> 32));
        Write16(0xDA, 1536);                  // physical Ethernet MTU + FCS
        Write32(0x44, 0x0000E70AU);          // DMA, physical/broadcast/multicast
        Write32(0x40, 0x03000700U);          // transmit interframe gap + DMA burst
        Write8(0xEC, 0x3F);                  // no early TX threshold
        Kernel.PortOut8(0x80, 0);
        Write8(0x37, CommandReceive | CommandTransmit);
        if ((Read8(0x37) & 0x0C) != 0x0C) return Fail();
        s_ready = true;
        Kernel.ConsoleWriteLine("[RTL8169] PCI 10EC:8169 descriptor DMA initialized (polling).");
        return true;
    }

    internal static void Shutdown()
    {
        s_ready = false;
        if (s_mmio != null)
        {
            Write16(0x3C, 0);
            Write8(0x37, 0);
        }
        if (s_rxRingPhysical != 0) DmaAllocator.FreePages(s_rxRingPhysical, 1);
        if (s_txRingPhysical != 0) DmaAllocator.FreePages(s_txRingPhysical, 1);
        if (s_rxBufferPhysical != 0) DmaAllocator.FreePages(s_rxBufferPhysical, ReceiveEntries * BufferBytes / 4096);
        if (s_txBufferPhysical != 0) DmaAllocator.FreePages(s_txBufferPhysical, TransmitEntries * BufferBytes / 4096);
        s_rxRingPhysical = s_txRingPhysical = s_rxBufferPhysical = s_txBufferPhysical = 0;
        s_rxRing = null; s_txRing = null; s_rxBuffers = null; s_txBuffers = null;
        s_mmio = null;
        s_rxIndex = 0; s_txIndex = 0;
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
        int index = s_txIndex;
        FusionRealtekGbeDescriptor* desc = &s_txRing[index];
        if ((desc->Options1 & Own) != 0)
        {
            s_sendGuard.Release();
            return false;
        }
        for (int i = 0; i < length; i++) s_txBuffers[index * BufferBytes + i] = frame[i];
        desc->Options2 = 0;
        Kernel.PortOut8(0x80, 0);
        desc->Options1 = Own | First | Last |
            (index == TransmitEntries - 1 ? EndOfRing : 0) | (uint)length;
        s_txIndex = (index + 1) % TransmitEntries;
        Kernel.PortOut8(0x80, 0);
        Write8(0x38, 0x40); // kick normal-priority TX queue
        bool complete = false;
        for (int spin = 0; spin < 1000000; spin++)
        {
            if ((desc->Options1 & Own) == 0) { complete = true; break; }
            if (SpinLock.CpuPauseThunk != null) SpinLock.CpuPauseThunk();
        }
        s_sendGuard.Release();
        return complete;
    }

    internal static bool TryReceive(byte* destination, int capacity, out int length)
    {
        length = 0;
        if (!s_ready || destination == null || capacity < 14) return false;
        FusionRealtekGbeDescriptor* desc = &s_rxRing[s_rxIndex];
        uint options = desc->Options1;
        if ((options & Own) != 0) return false;
        int bytes = (int)(options & 0x3FFF);
        bool good = (options & (First | Last)) == (First | Last) &&
            (options & ReceiveError) == 0 && bytes >= 18 && bytes <= BufferBytes &&
            (bytes - 4) <= capacity;
        if (good)
        {
            length = bytes - 4; // NIC DMA includes Ethernet FCS
            byte* source = s_rxBuffers + s_rxIndex * BufferBytes;
            for (int i = 0; i < length; i++) destination[i] = source[i];
        }
        desc->Options2 = 0;
        Kernel.PortOut8(0x80, 0);
        desc->Options1 = Own | (s_rxIndex == ReceiveEntries - 1 ? EndOfRing : 0) | BufferBytes;
        s_rxIndex = (s_rxIndex + 1) % ReceiveEntries;
        return good;
    }

    private static bool Fail() { Shutdown(); return false; }
    private static byte Read8(ushort offset) => Kernel.MmioRead8(s_mmio + offset);
    private static void Write8(ushort offset, byte value) => Kernel.MmioWrite8(s_mmio + offset, value);
    private static void Write16(ushort offset, ushort value) => Kernel.MmioWrite16(s_mmio + offset, value);
    private static void Write32(ushort offset, uint value) => Kernel.MmioWrite32(s_mmio + offset, value);
}
