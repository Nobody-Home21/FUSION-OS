using System;
using System.Runtime.InteropServices;

internal enum DefenderNetworkAdapterKind : byte
{
    None = 0,
    E1000 = 1,
    VirtioNet = 2,
    Vmxnet3 = 3,
    Realtek8139 = 4,
    Realtek8169 = 5,
    AmdPcnet = 6
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal struct VirtioNetHeader
{
    internal byte Flags;
    internal byte GsoType;
    internal ushort HeaderLength;
    internal ushort GsoSize;
    internal ushort ChecksumStart;
    internal ushort ChecksumOffset;
}

internal static unsafe class VirtioNetDevice
{
    private const ushort VirtioVendor = 0x1AF4;
    private const ushort TransitionalDevice = 0x1000;
    private const ushort ModernDevice = 0x1041;
    private const uint FeatureMac = 1U << 5;
    private const uint FeatureStatus = 1U << 16;
    private const uint FeatureVersion1 = 1U;
    private const byte StatusAcknowledge = 1;
    private const byte StatusDriver = 2;
    private const byte StatusDriverOk = 4;
    private const byte StatusFeaturesOk = 8;
    private const byte StatusDeviceNeedsReset = 64;
    private const byte StatusFailed = 128;
    private const ushort DescriptorNext = 1;
    private const ushort DescriptorWrite = 2;
    private const int PacketBytes = 2048;
    private const int HeaderBytes = 10;
    private const ushort ReceiveQueueIndex = 0;
    private const ushort TransmitQueueIndex = 1;
    private const ushort MaximumQueueSize = 64;

    private struct Queue
    {
        internal byte* Ring;
        internal ulong RingPhysical;
        internal int RingPages;
        internal VirtQueueDescriptor* Descriptors;
        internal ushort* Available;
        internal ushort* Used;
        internal ushort Size;
        internal ushort LastUsed;
        internal ushort NotifyOffset;
        internal byte* Buffers;
        internal ulong BuffersPhysical;
        internal int BufferPages;
        internal ushort NextDescriptor;
    }

    private static VirtioPciPortability.Layout s_layout;
    private static Queue s_receive;
    private static Queue s_transmit;
    private static NetworkMacStorage s_macStorage;
    private static bool s_ready;
    private static bool s_hasStatus;
    private static KernelMutex s_transmitMutex;

    internal static bool IsReady => s_ready;
    internal static bool HasLinkStatus => s_hasStatus;
    internal static bool LinkUp
    {
        get
        {
            if (!s_ready) return false;
            if (!s_hasStatus || s_layout.Device == null) return true;
            return (Kernel.MmioRead16(s_layout.Device + 6) & 1) != 0;
        }
    }

    internal static void CopyMac(byte* destination)
    {
        if (destination == null) return;
        fixed (byte* source = s_macStorage.Bytes)
            for (int index = 0; index < 6; index++) destination[index] = source[index];
    }

    internal static bool Initialize()
    {
        if (s_ready) return true;
        PciDeviceCollection* collection = PlatformManager.PciDevices;
        if (collection == null) return false;
        for (int index = 0; index < collection->Count; index++)
        {
            PciDeviceDescriptor* descriptor = &collection->Devices[index];
            if (IsSupportedDevice(descriptor)) return InitializeDescriptor(descriptor);
        }
        return false;
    }

    internal static bool Initialize(KernelDevice* device)
    {
        if (s_ready) return true;
        if (device == null || !IsSupportedDevice(&device->Pci)) return false;
        return InitializeDescriptor(&device->Pci);
    }

    private static bool IsSupportedDevice(PciDeviceDescriptor* descriptor)
    {
        return descriptor != null && descriptor->VendorId == VirtioVendor &&
            (descriptor->DeviceId == ModernDevice || descriptor->DeviceId == TransitionalDevice);
    }

    private static bool InitializeDescriptor(PciDeviceDescriptor* descriptor)
    {
        Shutdown();
        if (descriptor == null || !VirtioPciPortability.Inspect(descriptor, out s_layout)) return false;
        if (s_layout.CommonLength < 0x38U || s_layout.NotifyLength < 2U) return false;
        if (!PlatformManager.EnablePciMemoryAndBusMaster(descriptor->Address)) return false;

        Kernel.MmioWrite8(s_layout.Common + 0x14, 0);
        int resetGuard = 1000000;
        while (Kernel.MmioRead8(s_layout.Common + 0x14) != 0 && resetGuard-- > 0)
            if (SpinLock.CpuPauseThunk != null) SpinLock.CpuPauseThunk();
        if (resetGuard <= 0) return Fail();

        Kernel.MmioWrite8(s_layout.Common + 0x14, StatusAcknowledge);
        Kernel.MmioWrite8(s_layout.Common + 0x14, StatusAcknowledge | StatusDriver);

        Kernel.MmioWrite32(s_layout.Common + 0x00, 1);
        uint highFeatures = Kernel.MmioRead32(s_layout.Common + 0x04);
        if ((highFeatures & FeatureVersion1) == 0) return Fail();
        Kernel.MmioWrite32(s_layout.Common + 0x00, 0);
        uint lowFeatures = Kernel.MmioRead32(s_layout.Common + 0x04);
        uint acceptedLow = lowFeatures & (FeatureMac | FeatureStatus);
        s_hasStatus = (acceptedLow & FeatureStatus) != 0;
        Kernel.MmioWrite32(s_layout.Common + 0x08, 0);
        Kernel.MmioWrite32(s_layout.Common + 0x0C, acceptedLow);
        Kernel.MmioWrite32(s_layout.Common + 0x08, 1);
        Kernel.MmioWrite32(s_layout.Common + 0x0C, FeatureVersion1);

        byte status = StatusAcknowledge | StatusDriver | StatusFeaturesOk;
        Kernel.MmioWrite8(s_layout.Common + 0x14, status);
        status = Kernel.MmioRead8(s_layout.Common + 0x14);
        if ((status & StatusFeaturesOk) == 0 || (status & (StatusFailed | StatusDeviceNeedsReset)) != 0)
            return Fail();

        if (!InitializeQueue(ReceiveQueueIndex, ref s_receive, true) ||
            !InitializeQueue(TransmitQueueIndex, ref s_transmit, false)) return Fail();

        fixed (byte* mac = s_macStorage.Bytes)
        {
            if ((acceptedLow & FeatureMac) != 0 && s_layout.Device != null)
                for (int index = 0; index < 6; index++) mac[index] = Kernel.MmioRead8(s_layout.Device + index);
            else
            {
                mac[0] = 0x52; mac[1] = 0x54; mac[2] = 0x00;
                mac[3] = 0x59; mac[4] = 0x00; mac[5] = 0x01;
            }
        }

        status = StatusAcknowledge | StatusDriver | StatusFeaturesOk | StatusDriverOk;
        Kernel.MmioWrite8(s_layout.Common + 0x14, status);
        status = Kernel.MmioRead8(s_layout.Common + 0x14);
        if ((status & StatusDriverOk) == 0 || (status & (StatusFailed | StatusDeviceNeedsReset)) != 0)
            return Fail();

        PostReceiveBuffers();
        s_ready = true;
        Kernel.ConsoleWriteLine("[NET] VirtIO-net modern PCI queues initialized.");
        return true;
    }

    internal static void Shutdown()
    {
        s_ready = false;
        if (s_layout.Common != null) Kernel.MmioWrite8(s_layout.Common + 0x14, 0);
        ReleaseQueue(ref s_receive);
        ReleaseQueue(ref s_transmit);
        s_layout = default;
        s_hasStatus = false;
    }

    internal static bool TryReceive(byte* destination, int capacity, out int length)
    {
        length = 0;
        if (!s_ready || destination == null || capacity <= 0 || s_receive.Used == null) return false;
        ushort usedIndex = Kernel.MmioRead16(s_receive.Used + 1);
        if (s_receive.LastUsed == usedIndex) return false;
        if ((ushort)(usedIndex - s_receive.LastUsed) > s_receive.Size)
        {
            Fail();
            return false;
        }
        MemoryBarrier();
        uint* element = (uint*)((byte*)s_receive.Used + 4 + (s_receive.LastUsed % s_receive.Size) * 8);
        uint descriptorId = Kernel.MmioRead32((byte*)element);
        uint usedLength = Kernel.MmioRead32((byte*)(element + 1));
        s_receive.LastUsed++;
        if (descriptorId >= s_receive.Size || usedLength > PacketBytes)
        {
            Fail();
            return false;
        }
        if (usedLength <= HeaderBytes)
        {
            RepostReceive((ushort)descriptorId);
            return false;
        }
        int packetLength = (int)usedLength - HeaderBytes;
        if (packetLength > capacity) packetLength = capacity;
        byte* source = s_receive.Buffers + descriptorId * PacketBytes + HeaderBytes;
        for (int index = 0; index < packetLength; index++) destination[index] = source[index];
        length = packetLength;
        RepostReceive((ushort)descriptorId);
        return true;
    }

    internal static bool Send(byte* frame, int length)
    {
        if (!s_ready || frame == null || length <= 0 || length > PacketBytes - HeaderBytes) return false;
        s_transmitMutex.Acquire();
        ushort descriptorId = (ushort)(s_transmit.NextDescriptor++ % s_transmit.Size);
        byte* buffer = s_transmit.Buffers + descriptorId * PacketBytes;
        for (int index = 0; index < HeaderBytes; index++) buffer[index] = 0;
        for (int index = 0; index < length; index++) buffer[HeaderBytes + index] = frame[index];
        VirtQueueDescriptor* descriptor = &s_transmit.Descriptors[descriptorId];
        descriptor->Address = s_transmit.BuffersPhysical + (ulong)(descriptorId * PacketBytes);
        descriptor->Length = (uint)(HeaderBytes + length);
        descriptor->Flags = 0;
        descriptor->Next = 0;
        ushort availableIndex = Kernel.MmioRead16(s_transmit.Available + 1);
        s_transmit.Available[2 + (availableIndex % s_transmit.Size)] = descriptorId;
        MemoryBarrier();
        Kernel.MmioWrite16(s_transmit.Available + 1, (ushort)(availableIndex + 1));
        MemoryBarrier();
        Notify(ref s_transmit, TransmitQueueIndex);
        ulong deadline = Kernel.ClockTicks + 100;
        ushort observed = Kernel.MmioRead16(s_transmit.Used + 1);
        while (observed == s_transmit.LastUsed && Kernel.ClockTicks < deadline)
        {
            if (SpinLock.CpuPauseThunk != null) SpinLock.CpuPauseThunk();
            observed = Kernel.MmioRead16(s_transmit.Used + 1);
        }
        bool completed = observed != s_transmit.LastUsed && (ushort)(observed - s_transmit.LastUsed) == 1;
        if (completed)
        {
            MemoryBarrier();
            uint* usedElement = (uint*)((byte*)s_transmit.Used + 4 + (s_transmit.LastUsed % s_transmit.Size) * 8);
            uint completedDescriptor = Kernel.MmioRead32((byte*)usedElement);
            completed = completedDescriptor == descriptorId;
            s_transmit.LastUsed = observed;
        }
        s_transmitMutex.Release();
        if (!completed)
        {
            Fail();
            return false;
        }
        return true;
    }

    private static bool InitializeQueue(ushort queueIndex, ref Queue queue, bool receive)
    {
        Kernel.MmioWrite16(s_layout.Common + 0x16, queueIndex);
        ushort offered = Kernel.MmioRead16(s_layout.Common + 0x18);
        if (offered < 8 || Kernel.MmioRead16(s_layout.Common + 0x1C) != 0) return false;
        queue.Size = offered > MaximumQueueSize ? MaximumQueueSize : offered;
        Kernel.MmioWrite16(s_layout.Common + 0x18, queue.Size);
        if (Kernel.MmioRead16(s_layout.Common + 0x18) != queue.Size) return false;

        int descriptorBytes = queue.Size * sizeof(VirtQueueDescriptor);
        int availableOffset = descriptorBytes;
        int availableBytes = 4 + queue.Size * 2;
        int usedOffset = Align(availableOffset + availableBytes, 4);
        int usedBytes = 4 + queue.Size * 8;
        int ringBytes = usedOffset + usedBytes;
        queue.RingPages = (ringBytes + 4095) / 4096;
        queue.Ring = (byte*)DmaAllocator.AllocatePages(queue.RingPages, out queue.RingPhysical);
        queue.BufferPages = (queue.Size * PacketBytes + 4095) / 4096;
        queue.Buffers = (byte*)DmaAllocator.AllocatePages(queue.BufferPages, out queue.BuffersPhysical);
        if (queue.Ring == null || queue.Buffers == null) return false;
        Zero(queue.Ring, queue.RingPages * 4096);
        Zero(queue.Buffers, queue.BufferPages * 4096);
        queue.Descriptors = (VirtQueueDescriptor*)queue.Ring;
        queue.Available = (ushort*)(queue.Ring + availableOffset);
        queue.Used = (ushort*)(queue.Ring + usedOffset);
        queue.LastUsed = 0;
        queue.NextDescriptor = 0;

        Kernel.MmioWrite64(s_layout.Common + 0x20, queue.RingPhysical);
        Kernel.MmioWrite64(s_layout.Common + 0x28, queue.RingPhysical + (ulong)availableOffset);
        Kernel.MmioWrite64(s_layout.Common + 0x30, queue.RingPhysical + (ulong)usedOffset);
        queue.NotifyOffset = Kernel.MmioRead16(s_layout.Common + 0x1E);
        ulong notifyByteOffset = (ulong)queue.NotifyOffset * s_layout.NotifyMultiplier;
        if (notifyByteOffset > uint.MaxValue || notifyByteOffset + 2UL > s_layout.NotifyLength) return false;
        Kernel.MmioWrite16(s_layout.Common + 0x1C, 1);
        return Kernel.MmioRead16(s_layout.Common + 0x1C) == 1;
    }

    private static void PostReceiveBuffers()
    {
        for (ushort index = 0; index < s_receive.Size; index++)
        {
            VirtQueueDescriptor* descriptor = &s_receive.Descriptors[index];
            descriptor->Address = s_receive.BuffersPhysical + (ulong)(index * PacketBytes);
            descriptor->Length = PacketBytes;
            descriptor->Flags = DescriptorWrite;
            descriptor->Next = 0;
            s_receive.Available[2 + index] = index;
        }
        MemoryBarrier();
        Kernel.MmioWrite16(s_receive.Available + 1, s_receive.Size);
        MemoryBarrier();
        Notify(ref s_receive, ReceiveQueueIndex);
    }

    private static void RepostReceive(ushort descriptorId)
    {
        ushort availableIndex = Kernel.MmioRead16(s_receive.Available + 1);
        s_receive.Available[2 + (availableIndex % s_receive.Size)] = descriptorId;
        MemoryBarrier();
        Kernel.MmioWrite16(s_receive.Available + 1, (ushort)(availableIndex + 1));
        MemoryBarrier();
        Notify(ref s_receive, ReceiveQueueIndex);
    }

    private static void Notify(ref Queue queue, ushort queueIndex)
    {
        ulong offset = (ulong)queue.NotifyOffset * s_layout.NotifyMultiplier;
        Kernel.MmioWrite16(s_layout.Notify + (nuint)offset, queueIndex);
    }

    private static bool Fail()
    {
        Shutdown();
        return false;
    }

    private static void ReleaseQueue(ref Queue queue)
    {
        if (queue.BuffersPhysical != 0 && queue.BufferPages > 0)
            DmaAllocator.FreePages(queue.BuffersPhysical, queue.BufferPages);
        if (queue.RingPhysical != 0 && queue.RingPages > 0)
            DmaAllocator.FreePages(queue.RingPhysical, queue.RingPages);
        queue = default;
    }

    private static int Align(int value, int alignment) => (value + alignment - 1) & ~(alignment - 1);
    private static void MemoryBarrier() => Kernel.PortOut8(0x80, 0);
    private static void Zero(byte* pointer, int length)
    {
        for (int index = 0; index < length; index++) pointer[index] = 0;
    }
}

// PCI-native single-active-interface selector. The PCI inventory, not a
// hypervisor setting or preferred driver priority, chooses candidate families.
// Only the selected NIC receives a driver Start call; a failed/no-carrier probe
// is stopped before inspecting the next matching PCI function. The driverd
// inventory retains exact inactive/unsupported PCI hardware state.
internal static unsafe class NetworkDeviceRuntime
{
    private static DefenderNetworkAdapterKind s_kind;
    private static int s_selectedIndex = -1;
    private static ulong s_recoveryTick;
    private static int s_detectedSupported;
    private static int s_detectedUnsupported;

    internal static DefenderNetworkAdapterKind Kind => s_kind;
    internal static int SelectedPciIndex => s_selectedIndex;
    internal static int SupportedDetectedCount => s_detectedSupported;
    internal static int UnsupportedDetectedCount => s_detectedUnsupported;
    internal static bool Vmxnet3Detected => HasPciDevice(0x15AD, 0x07B0);
    internal static bool LinkUp => IsLinked(s_kind);
    internal static bool IsReady => DriverReady(s_kind);
    internal static string DeviceName => s_kind switch
    {
        DefenderNetworkAdapterKind.VirtioNet => "VIRTIO-NET ETHERNET ADAPTER",
        DefenderNetworkAdapterKind.E1000 => "INTEL E1000/E1000E ETHERNET ADAPTER",
        DefenderNetworkAdapterKind.Vmxnet3 => "VMWARE VMXNET3 ETHERNET ADAPTER",
        DefenderNetworkAdapterKind.Realtek8139 => "REALTEK RTL8139 ETHERNET ADAPTER",
        DefenderNetworkAdapterKind.Realtek8169 => "REALTEK RTL8169 GIGABIT ETHERNET ADAPTER",
        DefenderNetworkAdapterKind.AmdPcnet => "AMD PCNET PCI ETHERNET ADAPTER",
        _ => s_detectedSupported != 0 ? "SUPPORTED PCI NIC DETECTED - DRIVER NOT READY" :
            s_detectedUnsupported != 0 ? "UNSUPPORTED PCI NETWORK CONTROLLER DETECTED" :
            "NO PCI ETHERNET ADAPTER PRESENT"
    };

    internal static bool Initialize()
    {
        s_recoveryTick = 0;
        return SelectDetectedAdapter();
    }

    private static bool SelectDetectedAdapter()
    {
        s_kind = DefenderNetworkAdapterKind.None;
        s_selectedIndex = -1;
        s_detectedSupported = 0;
        s_detectedUnsupported = 0;
        PciDeviceCollection* collection = PlatformManager.PciDevices;
        DeviceManager* manager = PlatformManager.Devices;
        if (collection == null || manager == null) return false;

        int firstUsableIndex = -1;
        // Prefer an actually observed link. Do not claim PCI identification alone
        // makes an adapter functional, and do not initialize unmatched drivers.
        for (int index = 0; index < collection->Count; index++)
        {
            PciDeviceDescriptor* device = &collection->Devices[index];
            if (device->ClassCode != 0x02 || device->Subclass != 0) continue;
            DefenderNetworkAdapterKind kind = Identify(device);
            if (kind == DefenderNetworkAdapterKind.None)
            {
                s_detectedUnsupported++;
                LogUnsupportedPci(device);
                continue;
            }
            s_detectedSupported++;
            if (!manager->StartSelectedNetworkDevice(device))
            {
                Kernel.ConsoleWrite("[NET] Driver initialization failed for PCI ");
                Kernel.ConsoleWriteHexWidth(device->VendorId, 4);
                Kernel.ConsoleWrite(":");
                Kernel.ConsoleWriteHexWidth(device->DeviceId, 4);
                Kernel.ConsoleWriteLine("");
                continue;
            }
            if (firstUsableIndex < 0) firstUsableIndex = index;
            if (CarrierKnown(kind) && IsLinked(kind))
            {
                s_kind = kind;
                s_selectedIndex = index;
                LogSelection(device, kind);
                DefenderDriverService.NotifyNetworkSelectionChanged();
                return true;
            }
            manager->StopSelectedNetworkDevice(device);
        }
        // No carrier was observed. Bind the first usable NIC so DHCP can
        // retry when a cable is connected, without starting other NIC drivers.
        if (firstUsableIndex >= 0)
        {
            PciDeviceDescriptor* fallback = &collection->Devices[firstUsableIndex];
            if (manager->StartSelectedNetworkDevice(fallback))
            {
                s_kind = Identify(fallback);
                s_selectedIndex = firstUsableIndex;
                LogSelection(fallback, s_kind);
                DefenderDriverService.NotifyNetworkSelectionChanged();
                return true;
            }
        }
        DefenderDriverService.NotifyNetworkSelectionChanged();
        return false;
    }

    private static DefenderNetworkAdapterKind Identify(PciDeviceDescriptor* pci)
    {
        if (pci == null || pci->ClassCode != 0x02 || pci->Subclass != 0)
            return DefenderNetworkAdapterKind.None;
        if (pci->VendorId == 0x1AF4 && (pci->DeviceId == 0x1000 || pci->DeviceId == 0x1041))
            return DefenderNetworkAdapterKind.VirtioNet;
        if (pci->VendorId == 0x15AD && pci->DeviceId == 0x07B0)
            return DefenderNetworkAdapterKind.Vmxnet3;
        if (pci->VendorId == 0x8086 && (pci->DeviceId == 0x100E || pci->DeviceId == 0x100F ||
            pci->DeviceId == 0x10D3 || pci->DeviceId == 0x10EA || pci->DeviceId == 0x153A))
            return DefenderNetworkAdapterKind.E1000;
        if (RealtekRtl8139Device.Supports(pci)) return DefenderNetworkAdapterKind.Realtek8139;
        if (RealtekRtl8169Device.Supports(pci)) return DefenderNetworkAdapterKind.Realtek8169;
        if (AmdPcnetDevice.Supports(pci)) return DefenderNetworkAdapterKind.AmdPcnet;
        return DefenderNetworkAdapterKind.None;
    }

    private static bool CarrierKnown(DefenderNetworkAdapterKind kind) =>
        kind != DefenderNetworkAdapterKind.AmdPcnet &&
        (kind != DefenderNetworkAdapterKind.VirtioNet || VirtioNetDevice.HasLinkStatus);

    private static bool DriverReady(DefenderNetworkAdapterKind kind) => kind switch
    {
        DefenderNetworkAdapterKind.VirtioNet => VirtioNetDevice.IsReady,
        DefenderNetworkAdapterKind.E1000 => E1000NetworkDevice.IsReady,
        DefenderNetworkAdapterKind.Vmxnet3 => Vmxnet3Device.IsReady,
        DefenderNetworkAdapterKind.Realtek8139 => RealtekRtl8139Device.IsReady,
        DefenderNetworkAdapterKind.Realtek8169 => RealtekRtl8169Device.IsReady,
        DefenderNetworkAdapterKind.AmdPcnet => AmdPcnetDevice.IsReady,
        _ => false
    };

    private static bool IsLinked(DefenderNetworkAdapterKind kind) => kind switch
    {
        DefenderNetworkAdapterKind.VirtioNet => VirtioNetDevice.LinkUp,
        DefenderNetworkAdapterKind.E1000 => E1000NetworkDevice.LinkUp,
        DefenderNetworkAdapterKind.Vmxnet3 => Vmxnet3Device.LinkUp,
        DefenderNetworkAdapterKind.Realtek8139 => RealtekRtl8139Device.LinkUp,
        DefenderNetworkAdapterKind.Realtek8169 => RealtekRtl8169Device.LinkUp,
        DefenderNetworkAdapterKind.AmdPcnet => AmdPcnetDevice.LinkUp,
        _ => false
    };

    private static bool HasPciDevice(ushort vendor, ushort product)
    {
        PciDeviceCollection* devices = PlatformManager.PciDevices;
        if (devices == null) return false;
        for (int i = 0; i < devices->Count; i++)
            if (devices->Devices[i].VendorId == vendor && devices->Devices[i].DeviceId == product)
                return true;
        return false;
    }

    private static void LogUnsupportedPci(PciDeviceDescriptor* pci)
    {
        Kernel.ConsoleWrite("[NET] PCI ");
        Kernel.ConsoleWriteHexWidth(pci->VendorId, 4);
        Kernel.ConsoleWrite(":");
        Kernel.ConsoleWriteHexWidth(pci->DeviceId, 4);
        if (pci->VendorId == 0x10EC && (pci->DeviceId == 0x8168 || pci->DeviceId == 0x8125 ||
            pci->DeviceId == 0x8126 || pci->DeviceId == 0x8136))
            Kernel.ConsoleWriteLine(" Realtek revision needs a dedicated native driver (not claimed).");
        else if (pci->VendorId == 0x8086)
            Kernel.ConsoleWriteLine(" Intel NIC family not yet supported by this kernel (not claimed).");
        else if (pci->VendorId == 0x14E4)
            Kernel.ConsoleWriteLine(" Broadcom NIC detected; no verified native driver (not claimed).");
        else if (pci->VendorId == 0x15B3)
            Kernel.ConsoleWriteLine(" Mellanox/NVIDIA NIC detected; no verified native driver (not claimed).");
        else
            Kernel.ConsoleWriteLine(" unsupported NIC; no driver was started.");
    }

    private static void LogSelection(PciDeviceDescriptor* pci, DefenderNetworkAdapterKind kind)
    {
        Kernel.ConsoleWrite("[NET] Active PCI ");
        Kernel.ConsoleWriteHexWidth(pci->VendorId, 4);
        Kernel.ConsoleWrite(":");
        Kernel.ConsoleWriteHexWidth(pci->DeviceId, 4);
        Kernel.ConsoleWrite(" ");
        Kernel.ConsoleWrite(DeviceName);
        Kernel.ConsoleWrite(" link=");
        Kernel.ConsoleWriteLine(CarrierKnown(kind) ? (IsLinked(kind) ? "UP" : "DOWN") : "UNKNOWN");
    }

    internal static void PrintPciStatus()
    {
        PciDeviceCollection* collection = PlatformManager.PciDevices;
        if (collection == null) return;
        Kernel.ConsoleWrite("PCI NICs: supported=");
        Kernel.ConsoleWriteUnsigned((ulong)s_detectedSupported);
        Kernel.ConsoleWrite(" unsupported=");
        Kernel.ConsoleWriteUnsigned((ulong)s_detectedUnsupported);
        Kernel.ConsoleWriteLine("");
        for (int i = 0; i < collection->Count; i++)
        {
            PciDeviceDescriptor* pci = &collection->Devices[i];
            if (pci->ClassCode != 0x02 || pci->Subclass != 0) continue;
            Kernel.ConsoleWrite("  pci ");
            Kernel.ConsoleWriteHexWidth(pci->VendorId, 4);
            Kernel.ConsoleWrite(":");
            Kernel.ConsoleWriteHexWidth(pci->DeviceId, 4);
            Kernel.ConsoleWrite(i == s_selectedIndex ? " ACTIVE " : " INACTIVE ");
            Kernel.ConsoleWriteLine(Identify(pci) == DefenderNetworkAdapterKind.None ?
                "NO NATIVE DRIVER" : "DRIVER AVAILABLE");
        }
    }

    internal static void Service()
    {
        if (s_kind == DefenderNetworkAdapterKind.Vmxnet3 && Vmxnet3Device.IsReady)
            Vmxnet3Device.Service();
        if (DriverReady(s_kind)) return;
        ulong now = Kernel.ClockTicks;
        if (now < s_recoveryTick) return;
        s_recoveryTick = now + 100;
        // Do not silently promote a different NIC into an established TCP/IP
        // session: upper-layer DHCP/ARP/source-address state must be rebuilt.
        // A failed NIC is reported as unavailable until a controlled rebind.
    }

    internal static void CopyMac(byte* destination)
    {
        if (destination == null) return;
        switch (s_kind)
        {
            case DefenderNetworkAdapterKind.VirtioNet: VirtioNetDevice.CopyMac(destination); break;
            case DefenderNetworkAdapterKind.E1000: E1000NetworkDevice.CopyMac(destination); break;
            case DefenderNetworkAdapterKind.Vmxnet3: Vmxnet3Device.CopyMac(destination); break;
            case DefenderNetworkAdapterKind.Realtek8139: RealtekRtl8139Device.CopyMac(destination); break;
            case DefenderNetworkAdapterKind.Realtek8169: RealtekRtl8169Device.CopyMac(destination); break;
            case DefenderNetworkAdapterKind.AmdPcnet: AmdPcnetDevice.CopyMac(destination); break;
        }
    }

    internal static bool TryReceive(byte* destination, int capacity, out int length)
    {
        switch (s_kind)
        {
            case DefenderNetworkAdapterKind.VirtioNet:
                return VirtioNetDevice.TryReceive(destination, capacity, out length);
            case DefenderNetworkAdapterKind.E1000:
                return E1000NetworkDevice.TryReceive(destination, capacity, out length);
            case DefenderNetworkAdapterKind.Vmxnet3:
                return Vmxnet3Device.TryReceive(destination, capacity, out length);
            case DefenderNetworkAdapterKind.Realtek8139:
                return RealtekRtl8139Device.TryReceive(destination, capacity, out length);
            case DefenderNetworkAdapterKind.Realtek8169:
                return RealtekRtl8169Device.TryReceive(destination, capacity, out length);
            case DefenderNetworkAdapterKind.AmdPcnet:
                return AmdPcnetDevice.TryReceive(destination, capacity, out length);
            default: length = 0; return false;
        }
    }

    internal static bool Send(byte* frame, int length)
    {
        return s_kind switch
        {
            DefenderNetworkAdapterKind.VirtioNet => VirtioNetDevice.Send(frame, length),
            DefenderNetworkAdapterKind.E1000 => E1000NetworkDevice.Send(frame, length),
            DefenderNetworkAdapterKind.Vmxnet3 => Vmxnet3Device.Send(frame, length),
            DefenderNetworkAdapterKind.Realtek8139 => RealtekRtl8139Device.Send(frame, length),
            DefenderNetworkAdapterKind.Realtek8169 => RealtekRtl8169Device.Send(frame, length),
            DefenderNetworkAdapterKind.AmdPcnet => AmdPcnetDevice.Send(frame, length),
            _ => false
        };
    }
}
