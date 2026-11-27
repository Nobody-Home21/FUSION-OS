using System;
using System.Runtime.InteropServices;

// VMware VMXNET3 revision-1/UPT-1, single TX and RX queue, 1500-byte MTU.
// This is an independent freestanding driver. All device-facing structures are
// fixed-width and validated against the published VMXNET3 PCI/UPT ABI; no
// hosted runtime, GC, Linux module, or VMware tools are involved.
[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal struct FusionVmxnet3Descriptor
{
    internal ulong Address;
    internal uint Word2;
    internal uint Word3;
}

internal static unsafe class Vmxnet3Device
{
    internal const ushort Vendor = 0x15AD;
    internal const ushort Device = 0x07B0;
    private const int RingEntries = 64; // VMXNET3 rings must be multiples of 32.
    private const int FrameBytes = 2048;
    private const uint SharedMagic = 0xBABEFEE1U;
    private const uint Activate = 0xCAFE0000U;
    private const uint Quiesce = 0xCAFE0001U;
    private const uint Reset = 0xCAFE0002U;
    private const uint UpdateRxMode = 0xCAFE0003U;
    private const uint GetQueueStatus = 0xF00D0000U;
    private const uint GetLink = 0xF00D0002U;
    private const uint RegRevision = 0;
    private const uint RegUptVersion = 8;
    private const uint RegSharedLo = 0x10;
    private const uint RegSharedHi = 0x18;
    private const uint RegCommand = 0x20;
    private const uint RegMacLo = 0x28;
    private const uint RegMacHi = 0x30;
    private const uint RegEvent = 0x40;
    private const uint RegInterruptMask = 0;
    private const uint RegTxProducer = 0x600;
    private const uint RegRxProducer = 0x800;
    private const uint RegRxProducer2 = 0xA00;
    private const uint RxGeneration = 1U << 31;
    private const uint TxGeneration = 1U << 14;
    private const uint CompletionGeneration = 1U << 31;
    private const uint TxEopAndCompletion = (1U << 12) | (1U << 13);
    private const ulong InterruptOwner = 0x564D584E45543331UL; // VMXNET31

    // Shared area ABI offsets, padded to 8-byte boundaries; 800-byte v1 shared.
    private const int SharedBytes = 800;
    private const int SharedMisc = 8;
    private const int SharedInterrupt = 80;
    private const int SharedRxFilter = 120;
    private const int QueueDescriptorBytes = 256;
    private const int TxQueueConfig = 16;
    private const int RxQueueConfig = QueueDescriptorBytes + 16;

    private static byte* s_pt;
    private static byte* s_vd;
    private static byte* s_shared;
    private static byte* s_queues;
    private static FusionVmxnet3Descriptor* s_txRing;
    private static FusionVmxnet3Descriptor* s_rxRing0;
    private static FusionVmxnet3Descriptor* s_rxRing1;
    private static FusionVmxnet3Descriptor* s_txCompleted;
    private static FusionVmxnet3Descriptor* s_rxCompleted;
    private static byte* s_txBuffers;
    private static byte* s_rxBuffers0;
    private static byte* s_rxBuffers1;
    private static ulong s_sharedPhysical;
    private static ulong s_queuePhysical;
    private static ulong s_txRingPhysical;
    private static ulong s_rxRing0Physical;
    private static ulong s_rxRing1Physical;
    private static ulong s_txCompletePhysical;
    private static ulong s_rxCompletePhysical;
    private static ulong s_txBuffersPhysical;
    private static ulong s_rxBuffers0Physical;
    private static ulong s_rxBuffers1Physical;
    private static NetworkMacStorage s_macStorage;
    private static KernelMutex s_txMutex;
    private static byte s_ready;
    private static byte s_activated;
    private static byte s_link;
    private static byte s_irqVector;
    private static uint s_txNext;
    private static uint s_txGen;
    private static uint s_txOutstanding;
    private static uint s_txCompleteIndex;
    private static uint s_txCompleteGen;
    private static uint s_rxCompleteIndex;
    private static uint s_rxCompleteGen;
    private static ulong s_rxPackets;
    private static ulong s_txPackets;
    private static ulong s_rxErrors;
    private static ulong s_txErrors;
    private static ulong s_eventCount;
    private static ulong s_lastLinkPoll;
    private static uint s_lastCommandError;
    private static byte s_rejectReason;

    internal static bool IsReady => s_ready != 0;
    internal static bool LinkUp => s_ready != 0 && s_link != 0;
    internal static ulong ReceivedPackets => s_rxPackets;
    internal static ulong TransmittedPackets => s_txPackets;
    internal static ulong ReceiveErrors => s_rxErrors;
    internal static ulong TransmitErrors => s_txErrors;
    internal static ulong Events => s_eventCount;
    internal static uint LastCommandError => s_lastCommandError;
    internal static byte RejectionCode => s_rejectReason;
    internal static bool InterruptMode => s_irqVector != 0;

    internal static bool Initialize()
    {
        if (s_ready != 0) return true;
        PciDeviceCollection* devices = PlatformManager.PciDevices;
        if (devices == null) return false;
        for (int index = 0; index < devices->Count; index++)
        {
            PciDeviceDescriptor* pci = &devices->Devices[index];
            if (pci->VendorId == Vendor && pci->DeviceId == Device)
                return InitializeDescriptor(pci);
        }
        return false;
    }

    internal static bool Initialize(KernelDevice* device) =>
        device != null && device->Pci.VendorId == Vendor && device->Pci.DeviceId == Device &&
        InitializeDescriptor(&device->Pci);

    private static bool InitializeDescriptor(PciDeviceDescriptor* pci)
    {
        if (s_ready != 0) return true;
        if (pci == null || pci->Address.Segment != 0) return Reject(1);
        Shutdown();
        // BAR0 is the pass-through register page; BAR1 is device registers.
        if ((pci->BarTypes[0] != 2 && pci->BarTypes[0] != 3) ||
            (pci->BarTypes[1] != 2 && pci->BarTypes[1] != 3) ||
            pci->Bars[0] == 0 || pci->Bars[1] == 0 || pci->Bars[0] == pci->Bars[1] ||
            (pci->BarSizes[0] != 0 && pci->BarSizes[0] < 4096) ||
            (pci->BarSizes[1] != 0 && pci->BarSizes[1] < 4096)) return Reject(2);
        if (!Kernel.TryMapPhysicalMmio(pci->Bars[0], 4096, out ulong pt) ||
            !Kernel.TryMapPhysicalMmio(pci->Bars[1], 4096, out ulong vd)) return Reject(3);
        s_pt = (byte*)pt;
        s_vd = (byte*)vd;
        if (!EnablePciBusMaster(pci->Address)) return Reject(4);

        // Negotiate only revision 1 and UPT 1. Never select unimplemented
        // large-BAR, out-of-order completion, RSS, TSO, or checksum offloads.
        uint available = ReadDevice(RegRevision);
        if ((available & 1U) == 0) return Reject(5);
        WriteDevice(RegRevision, 1);
        if (ReadDevice(RegRevision) != 1U) return Reject(5);
        available = ReadDevice(RegUptVersion);
        if ((available & 1U) == 0) return Reject(6);
        WriteDevice(RegUptVersion, 1);
        if (ReadDevice(RegUptVersion) != 1U) return Reject(6);
        uint macLo = ReadDevice(RegMacLo);
        uint macHi = ReadDevice(RegMacHi);
        fixed (byte* mac = s_macStorage.Bytes)
        {
            for (int index = 0; index < 4; index++) mac[index] = (byte)(macLo >> (index * 8));
            mac[4] = (byte)macHi;
            mac[5] = (byte)(macHi >> 8);
            bool allZero = true;
            for (int index = 0; index < 6; index++) if (mac[index] != 0) allZero = false;
            if (allZero || (mac[0] & 1) != 0) return Reject(7);
        }
        if (!AllocateDma()) return Reject(8);
        PopulateShared();
        PopulateRings();
        WriteDevice(RegSharedLo, (uint)s_sharedPhysical);
        WriteDevice(RegSharedHi, (uint)(s_sharedPhysical >> 32));
        WriteDevice(RegCommand, Activate);
        s_lastCommandError = ReadDevice(RegCommand);
        if (s_lastCommandError != 0)
        {
            WriteDevice(RegCommand, Reset);
            return Reject(9);
        }
        s_activated = 1;
        // All RX descriptors have been prepared, with generation flags, before
        // publishing the producer ring. This code uses x86_64 coherent DMA.
        // All slots except the producer sentinel are ready for device consumption.
        WritePt(RegRxProducer, RingEntries - 1);
        WritePt(RegRxProducer2, RingEntries - 1);
        WriteDevice(RegCommand, UpdateRxMode);
        s_link = (byte)((ReadLink() & 1U) == 0 ? 0 : 1);
        s_txNext = 0;
        s_txGen = 1;
        s_txCompleteIndex = 0;
        s_txCompleteGen = 1;
        s_rxCompleteIndex = 0;
        s_rxCompleteGen = 1;
        s_txOutstanding = 0;
        s_lastLinkPoll = Kernel.ClockTicks;
        // Polling is always supported; MSI is optional and never required for
        // link readiness. ISR performs acknowledgment only; RX work is deferred.
        if (InterruptRouter.RegisterMsi(pci->Address, InterruptOwner, &HandleInterrupt,
            out byte vector))
        {
            s_irqVector = vector;
            s_shared[SharedInterrupt + 0] = 0; // no hardware automask
            *((uint*)(s_shared + SharedInterrupt + 28)) = 0;
            WritePt(RegInterruptMask, 0);
        }
        s_ready = 1;
        s_rejectReason = 0;
        Kernel.ConsoleWriteLine("[VMXNET3] PCI 15AD:07B0 rev1, DMA TX/RX rings armed.");
        return true;
    }

    internal static void Shutdown()
    {
        s_ready = 0;
        if (s_pt != null) WritePt(RegInterruptMask, 1);
        if (s_activated != 0 && s_vd != null)
        {
            WriteDevice(RegCommand, Quiesce);
            WriteDevice(RegSharedLo, 0);
            WriteDevice(RegSharedHi, 0);
            WriteDevice(RegCommand, Reset);
        }
        s_activated = 0;
        if (s_irqVector != 0) InterruptRouter.Unregister(s_irqVector, InterruptOwner);
        s_irqVector = 0;
        Free(ref s_sharedPhysical, 1);
        Free(ref s_queuePhysical, 1);
        Free(ref s_txRingPhysical, 1);
        Free(ref s_rxRing0Physical, 1);
        Free(ref s_rxRing1Physical, 1);
        Free(ref s_txCompletePhysical, 1);
        Free(ref s_rxCompletePhysical, 1);
        Free(ref s_txBuffersPhysical, 32);
        Free(ref s_rxBuffers0Physical, 32);
        Free(ref s_rxBuffers1Physical, 32);
        s_shared = null; s_queues = null;
        s_txRing = null; s_rxRing0 = null; s_rxRing1 = null;
        s_txCompleted = null; s_rxCompleted = null;
        s_txBuffers = null; s_rxBuffers0 = null; s_rxBuffers1 = null;
        s_pt = null; s_vd = null; s_link = 0;
    }

    internal static void Service()
    {
        if (s_ready == 0) return;
        // Reading/acknowledging ECR is independent of MSI delivery.
        uint events = ReadDevice(RegEvent);
        if (events != 0)
        {
            WriteDevice(RegEvent, events);
            s_eventCount++;
            if ((events & 4U) != 0) s_link = (byte)((ReadLink() & 1U) != 0 ? 1 : 0);
            if ((events & 3U) != 0)
            {
                WriteDevice(RegCommand, GetQueueStatus);
                s_lastCommandError = ReadDevice(RegCommand);
                s_txErrors++;
                Shutdown();
                return;
            }
        }
        // In polling mode a missed event must not permanently freeze link-down.
        ulong now = Kernel.ClockTicks;
        if (now - s_lastLinkPoll >= 100)
        {
            s_lastLinkPoll = now;
            s_link = (byte)((ReadLink() & 1U) != 0 ? 1 : 0);
        }
        s_txMutex.Acquire();
        PollTxCompletion();
        s_txMutex.Release();
    }

    internal static bool Send(byte* frame, int length)
    {
        if (frame == null || length < 14 || length > 1514 || s_ready == 0 || s_link == 0)
            return false;
        s_txMutex.Acquire();
        PollTxCompletion();
        if (s_txOutstanding >= RingEntries - 1)
        {
            s_txMutex.Release();
            s_txErrors++;
            return false;
        }
        uint index = s_txNext;
        byte* buffer = s_txBuffers + index * FrameBytes;
        for (int i = 0; i < length; i++) buffer[i] = frame[i];
        FusionVmxnet3Descriptor* descriptor = &s_txRing[index];
        descriptor->Address = s_txBuffersPhysical + index * FrameBytes;
        descriptor->Word3 = TxEopAndCompletion;
        descriptor->Word2 = (uint)length | (s_txGen != 0 ? TxGeneration : 0U);
        s_txNext = (index + 1) % RingEntries;
        if (s_txNext == 0) s_txGen ^= 1;
        s_txOutstanding++;
        WritePt(RegTxProducer, s_txNext);
        s_txMutex.Release();
        s_txPackets++;
        return true;
    }

    internal static bool TryReceive(byte* destination, int capacity, out int length)
    {
        length = 0;
        if (s_ready == 0 || destination == null || capacity < 60) return false;
        for (int attempt = 0; attempt < RingEntries; attempt++)
        {
            FusionVmxnet3Descriptor* completion = &s_rxCompleted[s_rxCompleteIndex];
            uint last = completion->Word3;
            if (((last & CompletionGeneration) != 0) != (s_rxCompleteGen != 0))
                return false;
            uint first = (uint)completion->Address;
            uint flags = completion->Word2;
            int ringIndex = (int)(first & 0xFFF);
            int ringId = (int)((first >> 16) & 0x3FF);
            int packetBytes = (int)(flags & 0x3FFF);
            bool fragment = (first & (3U << 14)) != (3U << 14);
            bool invalid = ringIndex >= RingEntries || ringId > 1 ||
                packetBytes < 14 || packetBytes > FrameBytes ||
                packetBytes > capacity || (flags & (1U << 14)) != 0 || fragment;
            if (!invalid)
            {
                byte* source = (ringId == 0 ? s_rxBuffers0 : s_rxBuffers1) + ringIndex * FrameBytes;
                for (int i = 0; i < packetBytes; i++) destination[i] = source[i];
                length = packetBytes;
                s_rxPackets++;
            }
            else s_rxErrors++;
            if (ringIndex < RingEntries && ringId <= 1)
            {
                FusionVmxnet3Descriptor* descriptor = ringId == 0 ?
                    &s_rxRing0[ringIndex] : &s_rxRing1[ringIndex];
                descriptor->Word2 ^= RxGeneration; // return ownership to the NIC
                WritePt(ringId == 0 ? RegRxProducer : RegRxProducer2,
                    (uint)((ringIndex + 1) % RingEntries));
            }
            s_rxCompleteIndex = (s_rxCompleteIndex + 1) % RingEntries;
            if (s_rxCompleteIndex == 0) s_rxCompleteGen ^= 1;
            if (!invalid) return true;
        }
        return false;
    }

    internal static void CopyMac(byte* destination)
    {
        if (destination == null) return;
        fixed (byte* mac = s_macStorage.Bytes)
            for (int index = 0; index < 6; index++) destination[index] = mac[index];
    }

    [UnmanagedCallersOnly]
    private static void HandleInterrupt()
    {
        if (s_vd != null) _ = ReadDevice(0x38); // hardware interrupt cause ACK
        // Never allocate, parse packets, or take a blocking mutex in an ISR.
    }

    private static bool AllocateDma()
    {
        s_shared = (byte*)DmaAllocator.AllocatePages(1, out s_sharedPhysical);
        s_queues = (byte*)DmaAllocator.AllocatePages(1, out s_queuePhysical);
        s_txRing = (FusionVmxnet3Descriptor*)DmaAllocator.AllocatePages(1, out s_txRingPhysical);
        s_rxRing0 = (FusionVmxnet3Descriptor*)DmaAllocator.AllocatePages(1, out s_rxRing0Physical);
        s_rxRing1 = (FusionVmxnet3Descriptor*)DmaAllocator.AllocatePages(1, out s_rxRing1Physical);
        s_txCompleted = (FusionVmxnet3Descriptor*)DmaAllocator.AllocatePages(1, out s_txCompletePhysical);
        s_rxCompleted = (FusionVmxnet3Descriptor*)DmaAllocator.AllocatePages(1, out s_rxCompletePhysical);
        s_txBuffers = (byte*)DmaAllocator.AllocatePages(32, out s_txBuffersPhysical);
        s_rxBuffers0 = (byte*)DmaAllocator.AllocatePages(32, out s_rxBuffers0Physical);
        s_rxBuffers1 = (byte*)DmaAllocator.AllocatePages(32, out s_rxBuffers1Physical);
        return s_shared != null && s_queues != null && s_txRing != null &&
            s_rxRing0 != null && s_rxRing1 != null && s_txCompleted != null &&
            s_rxCompleted != null && s_txBuffers != null && s_rxBuffers0 != null &&
            s_rxBuffers1 != null;
    }

    private static void PopulateShared()
    {
        *((uint*)(s_shared + 0)) = SharedMagic;
        *((uint*)(s_shared + 4)) = SharedBytes;
        // Vmxnet3_DriverInfo: version, guest bits 64/other, revision & UPT 1.
        *((uint*)(s_shared + SharedMisc)) = 0x00010000;
        *((uint*)(s_shared + SharedMisc + 4)) = 2U;
        *((uint*)(s_shared + SharedMisc + 8)) = 1;
        *((uint*)(s_shared + SharedMisc + 12)) = 1;
        *((ulong*)(s_shared + SharedMisc + 32)) = s_queuePhysical;
        *((uint*)(s_shared + SharedMisc + 44)) = 2 * QueueDescriptorBytes;
        *((uint*)(s_shared + SharedMisc + 48)) = 1500;
        *((ushort*)(s_shared + SharedMisc + 52)) = 1;
        s_shared[SharedMisc + 54] = 1;
        s_shared[SharedMisc + 55] = 1;
        // Poll-only until MSI configuration succeeds.
        s_shared[SharedInterrupt + 0] = 0;
        s_shared[SharedInterrupt + 1] = 1;
        s_shared[SharedInterrupt + 2] = 0;
        *((uint*)(s_shared + SharedInterrupt + 28)) = 1; // DisableAll
        *((uint*)(s_shared + SharedRxFilter)) = 0x01U | 0x04U | 0x08U;
        // VLAN 0 is accepted; no VLAN stripping/offload is requested.
        *((uint*)(s_shared + SharedRxFilter + 16)) = 1;
    }

    private static void PopulateRings()
    {
        WriteQueueU64(TxQueueConfig + 0, s_txRingPhysical);
        WriteQueueU64(TxQueueConfig + 8, 0);
        WriteQueueU64(TxQueueConfig + 16, s_txCompletePhysical);
        WriteQueueU64(TxQueueConfig + 24, 0); // no driver-private data
        WriteQueueU64(TxQueueConfig + 32, 0); // reserved
        WriteQueueU32(TxQueueConfig + 40, RingEntries);
        WriteQueueU32(TxQueueConfig + 44, 0);
        WriteQueueU32(TxQueueConfig + 48, RingEntries);
        s_queues[TxQueueConfig + 56] = 0;
        WriteQueueU64(RxQueueConfig + 0, s_rxRing0Physical);
        WriteQueueU64(RxQueueConfig + 8, s_rxRing1Physical);
        WriteQueueU64(RxQueueConfig + 16, s_rxCompletePhysical);
        WriteQueueU64(RxQueueConfig + 24, 0); // no driver-private data
        WriteQueueU64(RxQueueConfig + 32, 0); // unused RX data ring
        WriteQueueU32(RxQueueConfig + 40, RingEntries);
        WriteQueueU32(RxQueueConfig + 44, RingEntries);
        WriteQueueU32(RxQueueConfig + 48, RingEntries);
        s_queues[QueueDescriptorBytes] = 1; // RxQueueCtrl.updateRxProd
        s_queues[RxQueueConfig + 56] = 0;
        for (uint i = 0; i < RingEntries; i++)
        {
            s_rxRing0[i].Address = s_rxBuffers0Physical + i * FrameBytes;
            s_rxRing0[i].Word2 = (uint)FrameBytes | RxGeneration;
            s_rxRing0[i].Word3 = 0;
            s_rxRing1[i].Address = s_rxBuffers1Physical + i * FrameBytes;
            s_rxRing1[i].Word2 = (uint)FrameBytes | (1U << 14) | RxGeneration;
            s_rxRing1[i].Word3 = 0;
        }
    }

    private static void PollTxCompletion()
    {
        if (s_txCompleted == null) return;
        for (int i = 0; i < RingEntries; i++)
        {
            FusionVmxnet3Descriptor* completion = &s_txCompleted[s_txCompleteIndex];
            if (((completion->Word3 & CompletionGeneration) != 0) != (s_txCompleteGen != 0)) break;
            int endIndex = (int)(completion->Address & 0xFFF);
            if (endIndex >= RingEntries || s_txOutstanding == 0) s_txErrors++;
            else s_txOutstanding--;
            s_txCompleteIndex = (s_txCompleteIndex + 1) % RingEntries;
            if (s_txCompleteIndex == 0) s_txCompleteGen ^= 1;
        }
    }

    private static uint ReadLink()
    {
        WriteDevice(RegCommand, GetLink);
        return ReadDevice(RegCommand);
    }

    private static bool EnablePciBusMaster(PciAddress address)
    {
        uint register = 0x80000000U | ((uint)address.Bus << 16) |
            ((uint)address.Device << 11) | ((uint)address.Function << 8) | 4;
        Kernel.PortOut32(0xCF8, register);
        uint original = Kernel.PortIn32(0xCFC);
        Kernel.PortOut32(0xCF8, register);
        Kernel.PortOut32(0xCFC, original | 6U);
        Kernel.PortOut32(0xCF8, register);
        return (Kernel.PortIn32(0xCFC) & 6U) == 6U;
    }

    private static void WriteQueueU64(int offset, ulong value) => *((ulong*)(s_queues + offset)) = value;
    private static void WriteQueueU32(int offset, uint value) => *((uint*)(s_queues + offset)) = value;
    private static uint ReadDevice(uint offset) => Kernel.MmioRead32(s_vd + offset);
    private static void WriteDevice(uint offset, uint value) => Kernel.MmioWrite32(s_vd + offset, value);
    private static void WritePt(uint offset, uint value) => Kernel.MmioWrite32(s_pt + offset, value);
    private static void Free(ref ulong physical, int pages)
    {
        if (physical != 0) DmaAllocator.FreePages(physical, pages);
        physical = 0;
    }
    private static bool Reject(byte reason)
    {
        s_rejectReason = reason;
        Shutdown();
        Kernel.ConsoleWrite("[VMXNET3] Initialization rejected, stage ");
        Kernel.ConsoleWriteUnsigned(reason);
        Kernel.ConsoleWriteLine(": no network device was claimed.");
        return false;
    }
}
