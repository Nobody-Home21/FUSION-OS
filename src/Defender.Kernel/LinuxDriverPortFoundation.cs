using System;

internal enum LinuxDriverPortFamily : byte
{
    VirtioNet = 1,
    VirtioGpu = 2,
    XhciUsb = 3,
    IntelHda = 4,
    IntelE1000 = 5,
    AhciReference = 6,
    NvmeReference = 7,
    VirtioScsi = 8,
    VmwarePvscsi = 9,
    VmwareVmxnet3 = 10,
    VmwareSvga = 11,
    IntelGraphics = 12,
    AmdGpu = 13,
    NvidiaGpu = 14,
    RealtekR8169 = 15,
    RealtekR8139 = 16,
    AmdPcnet = 17
}

internal enum LinuxDriverPortStage : byte
{
    NotPresent = 0,
    ReferenceMapped = 1,
    TransportReady = 2,
    ProbeReady = 3,
    NativeOperational = 4,
    Blocked = 5
}

internal unsafe struct LinuxDriverPortSnapshot
{
    internal LinuxDriverPortFamily Family;
    internal LinuxDriverPortStage Stage;
    internal ushort VendorId;
    internal ushort DeviceId;
    internal byte ClassCode;
    internal byte Subclass;
    internal byte ProgrammingInterface;
    internal byte CapabilityCount;
}

internal static unsafe class VirtioPciPortability
{
    private const byte CommonConfiguration = 1;
    private const byte NotifyConfiguration = 2;
    private const byte IsrConfiguration = 3;
    private const byte DeviceConfiguration = 4;
    private const uint MaximumCapabilityLength = 16U * 1024U * 1024U;

    internal struct Layout
    {
        internal byte* Common;
        internal byte* Notify;
        internal byte* Isr;
        internal byte* Device;
        internal uint CommonLength;
        internal uint NotifyLength;
        internal uint IsrLength;
        internal uint DeviceLength;
        internal uint NotifyMultiplier;
        internal byte CapabilityCount;
    }

    internal static bool IsModernDevice(PciDeviceDescriptor* descriptor)
    {
        return descriptor != null && descriptor->VendorId == 0x1AF4 &&
            descriptor->DeviceId >= 0x1040 && descriptor->DeviceId <= 0x107F;
    }

    internal static bool Inspect(PciDeviceDescriptor* descriptor, out Layout layout)
    {
        layout = default;
        if (descriptor == null || descriptor->VendorId != 0x1AF4) return false;
        uint status = PlatformManager.ReadPci32(descriptor->Address, 0x04);
        if ((status & (1U << 20)) == 0) return false;
        byte offset = (byte)(PlatformManager.ReadPci32(descriptor->Address, 0x34) & 0xFCU);
        if (offset < 0x40) return false;
        ulong visited = 0;
        for (int count = 0; count < 48 && offset >= 0x40; count++)
        {
            int bit = (offset >> 2) & 63;
            ulong mask = 1UL << bit;
            if ((visited & mask) != 0) break;
            visited |= mask;
            byte id = PlatformManager.ReadPci8(descriptor->Address, offset);
            byte next = PlatformManager.ReadPci8(descriptor->Address, (ushort)(offset + 1));
            if (id == PciCapabilities.VendorSpecific)
            {
                byte length = PlatformManager.ReadPci8(descriptor->Address, (ushort)(offset + 2));
                byte type = PlatformManager.ReadPci8(descriptor->Address, (ushort)(offset + 3));
                byte bar = PlatformManager.ReadPci8(descriptor->Address, (ushort)(offset + 4));
                uint capabilityOffset = PlatformManager.ReadPci32(descriptor->Address, (ushort)(offset + 8));
                uint capabilityLength = PlatformManager.ReadPci32(descriptor->Address, (ushort)(offset + 12));
                uint minimumLength = type == CommonConfiguration ? 0x38U :
                    type == NotifyConfiguration ? 2U : 1U;
                byte* address;
                bool supportedType = type == CommonConfiguration || type == NotifyConfiguration ||
                    type == IsrConfiguration || type == DeviceConfiguration;
                if (supportedType && length >= 16 &&
                    (type != NotifyConfiguration || length >= 20) &&
                    capabilityLength >= minimumLength &&
                    TryMapCapabilityRegion(descriptor, bar, capabilityOffset, capabilityLength, out address))
                {
                    if (type == CommonConfiguration && layout.Common == null)
                    {
                        layout.Common = address;
                        layout.CommonLength = capabilityLength;
                    }
                    else if (type == NotifyConfiguration && layout.Notify == null)
                    {
                        layout.Notify = address;
                        layout.NotifyLength = capabilityLength;
                        layout.NotifyMultiplier = PlatformManager.ReadPci32(descriptor->Address,
                            (ushort)(offset + 16));
                    }
                    else if (type == IsrConfiguration && layout.Isr == null)
                    {
                        layout.Isr = address;
                        layout.IsrLength = capabilityLength;
                    }
                    else if (type == DeviceConfiguration && layout.Device == null)
                    {
                        layout.Device = address;
                        layout.DeviceLength = capabilityLength;
                    }
                    if (layout.CapabilityCount != byte.MaxValue) layout.CapabilityCount++;
                }
            }
            if (next == 0) break;
            byte nextOffset = (byte)(next & 0xFC);
            if (nextOffset < 0x40) break;
            offset = nextOffset;
        }
        return layout.Common != null && layout.CommonLength >= 0x38U &&
            layout.Notify != null && layout.NotifyLength >= 2U &&
            layout.NotifyMultiplier != 0;
    }

    private static bool TryMapCapabilityRegion(PciDeviceDescriptor* descriptor, byte bar,
        uint regionOffset, uint regionLength, out byte* regionAddress)
    {
        regionAddress = null;
        if (descriptor == null || bar >= 6 || regionLength == 0 ||
            regionLength > MaximumCapabilityLength ||
            regionOffset > MaximumCapabilityLength - regionLength) return false;
        ulong barBase;
        ulong barLength;
        if (!TryResolveMemoryBar(descriptor, bar, out barBase, out barLength)) return false;
        ulong requiredEnd = (ulong)regionOffset + regionLength;
        if (barBase > ulong.MaxValue - requiredEnd) return false;
        if (barLength == 0 || barLength < requiredEnd)
        {
            barLength = requiredEnd;
            descriptor->BarSizes[bar] = barLength;
        }
        ulong physical = barBase + regionOffset;
        ulong mappedVirtual;
        if (!Kernel.TryMapPhysicalMmio(physical, regionLength, out mappedVirtual))
        {
            Kernel.WriteMmioMappingFailureToConsole();
            return false;
        }
        regionAddress = (byte*)(nuint)mappedVirtual;
        return true;
    }

    private static bool TryResolveMemoryBar(PciDeviceDescriptor* descriptor, byte bar,
        out ulong barBase, out ulong barLength)
    {
        barBase = 0;
        barLength = 0;
        if (descriptor == null || bar >= 6 || descriptor->BarTypes[bar] == 0xFF) return false;
        byte recordedType = descriptor->BarTypes[bar];
        ulong recordedBase = descriptor->Bars[bar];
        if ((recordedType == 2 || recordedType == 3) && recordedBase != 0)
        {
            barBase = recordedBase;
            barLength = descriptor->BarSizes[bar];
            return true;
        }
        ushort barOffset = (ushort)(0x10 + bar * 4);
        uint low = PlatformManager.ReadPci32(descriptor->Address, barOffset);
        if (low == 0 || low == 0xFFFFFFFFU || (low & 1U) != 0) return false;
        bool is64Bit = ((low >> 1) & 3U) == 2U;
        barBase = low & 0xFFFFFFF0U;
        byte resolvedType = 2;
        if (is64Bit)
        {
            if (bar >= 5) return false;
            uint high = PlatformManager.ReadPci32(descriptor->Address, (ushort)(barOffset + 4));
            if (high == 0xFFFFFFFFU) return false;
            barBase |= (ulong)high << 32;
            resolvedType = 3;
            descriptor->BarTypes[bar + 1] = 0xFF;
        }
        if (barBase == 0) return false;
        descriptor->Bars[bar] = barBase;
        descriptor->BarTypes[bar] = resolvedType;
        barLength = descriptor->BarSizes[bar];
        return true;
    }
}

internal static unsafe class VmwarePciPortability
{
    internal struct Layout
    {
        internal ushort IoBase;
        internal ulong FramebufferBase;
        internal ulong FramebufferLength;
        internal ulong FifoBase;
        internal ulong FifoLength;
        internal byte IoBarIndex;
        internal byte FramebufferBarIndex;
        internal byte FifoBarIndex;
    }

    internal static bool Inspect(PciDeviceDescriptor* descriptor, out Layout layout)
    {
        layout = default;
        if (descriptor == null || descriptor->VendorId != 0x15AD) return false;
        for (byte bar = 0; bar < 6; bar++)
        {
            ulong address = descriptor->Bars[bar];
            ulong length = descriptor->BarSizes[bar];
            if (address == 0 || length == 0) continue;
            if (descriptor->BarTypes[bar] == 1)
            {
                if (layout.IoBase == 0 && address <= 0xFFF0UL && length >= 16)
                {
                    layout.IoBase = (ushort)address;
                    layout.IoBarIndex = bar;
                }
                continue;
            }
            // SVGA II conventionally exposes the framebuffer before the FIFO BAR.
            // Select by size while remaining tolerant of hypervisor BAR ordering.
            if (layout.FramebufferBase == 0 || length > layout.FramebufferLength)
            {
                if (layout.FramebufferBase != 0)
                {
                    layout.FifoBase = layout.FramebufferBase;
                    layout.FifoLength = layout.FramebufferLength;
                    layout.FifoBarIndex = layout.FramebufferBarIndex;
                }
                layout.FramebufferBase = address;
                layout.FramebufferLength = length;
                layout.FramebufferBarIndex = bar;
            }
            else if (layout.FifoBase == 0 || length < layout.FifoLength)
            {
                layout.FifoBase = address;
                layout.FifoLength = length;
                layout.FifoBarIndex = bar;
            }
        }
        return layout.IoBase != 0 && layout.FifoBase != 0 && layout.FifoLength >= 4096;
    }
}

internal static unsafe class LinuxDriverPortCatalog
{
    internal const int MaximumPorts = 16;
    private static LinuxDriverPortSnapshot* s_ports;
    private static int s_count;
    private static uint s_generation;

    internal static int Count => s_count;
    internal static uint Generation => s_generation;

    internal static bool Initialize()
    {
        if (s_ports == null)
        {
            s_ports = (LinuxDriverPortSnapshot*)Kernel.AllocateKernelMemory(
                (nuint)(sizeof(LinuxDriverPortSnapshot) * MaximumPorts), 16);
            if (s_ports == null) return false;
        }
        for (int i = 0; i < MaximumPorts; i++) s_ports[i] = default;
        s_count = 0;
        PciDeviceCollection* collection = PlatformManager.PciDevices;
        if (collection == null) return false;
        for (int index = 0; index < collection->Count && s_count < MaximumPorts; index++)
        {
            PciDeviceDescriptor* device = &collection->Devices[index];
            LinuxDriverPortFamily family;
            LinuxDriverPortStage stage;
            byte capabilities = 0;
            if (device->VendorId == 0x1AF4 && device->DeviceId == 0x1041)
            {
                family = LinuxDriverPortFamily.VirtioNet;
                VirtioPciPortability.Layout layout;
                stage = VirtioPciPortability.Inspect(device, out layout) ?
                    LinuxDriverPortStage.TransportReady : LinuxDriverPortStage.Blocked;
                capabilities = layout.CapabilityCount;
            }
            else if (device->VendorId == 0x1AF4 && device->DeviceId == 0x1050)
            {
                family = LinuxDriverPortFamily.VirtioGpu;
                VirtioPciPortability.Layout layout;
                stage = VirtioPciPortability.Inspect(device, out layout) ?
                    LinuxDriverPortStage.TransportReady : LinuxDriverPortStage.Blocked;
                capabilities = layout.CapabilityCount;
            }
            else if (device->VendorId == 0x1AF4 && device->DeviceId == 0x1048)
            {
                family = LinuxDriverPortFamily.VirtioScsi;
                VirtioPciPortability.Layout layout;
                stage = VirtioPciPortability.Inspect(device, out layout) ?
                    LinuxDriverPortStage.TransportReady : LinuxDriverPortStage.Blocked;
                capabilities = layout.CapabilityCount;
            }
            else if (device->VendorId == 0x15AD && device->DeviceId == 0x07C0)
            {
                family = LinuxDriverPortFamily.VmwarePvscsi;
                VmwarePciPortability.Layout layout;
                stage = VmwarePciPortability.Inspect(device, out layout) ?
                    LinuxDriverPortStage.ProbeReady : LinuxDriverPortStage.Blocked;
            }
            else if (device->VendorId == 0x15AD && device->DeviceId == 0x07B0)
            {
                family = LinuxDriverPortFamily.VmwareVmxnet3;
                VmwarePciPortability.Layout layout;
                stage = VmwarePciPortability.Inspect(device, out layout) ?
                    LinuxDriverPortStage.ProbeReady : LinuxDriverPortStage.Blocked;
            }
            else if (device->VendorId == 0x15AD && device->DeviceId == 0x0405)
            {
                family = LinuxDriverPortFamily.VmwareSvga;
                VmwarePciPortability.Layout layout;
                stage = VmwarePciPortability.Inspect(device, out layout) ?
                    LinuxDriverPortStage.ProbeReady : LinuxDriverPortStage.Blocked;
            }
            else if (device->ClassCode == 0x03 && device->VendorId == 0x8086)
            {
                family = LinuxDriverPortFamily.IntelGraphics;
                stage = LinuxDriverPortStage.ReferenceMapped;
            }
            else if (device->ClassCode == 0x03 && device->VendorId == 0x1002)
            {
                family = LinuxDriverPortFamily.AmdGpu;
                stage = LinuxDriverPortStage.ReferenceMapped;
            }
            else if (device->ClassCode == 0x03 && device->VendorId == 0x10DE)
            {
                family = LinuxDriverPortFamily.NvidiaGpu;
                stage = LinuxDriverPortStage.ReferenceMapped;
            }
            else if (device->ClassCode == 0x02 && device->VendorId == 0x10EC)
            {
                family = device->DeviceId == 0x8139 ? LinuxDriverPortFamily.RealtekR8139 :
                    LinuxDriverPortFamily.RealtekR8169;
                stage = (device->DeviceId == 0x8139 && RealtekRtl8139Device.IsReady) ||
                    (device->DeviceId == 0x8169 && RealtekRtl8169Device.IsReady) ?
                    LinuxDriverPortStage.NativeOperational : LinuxDriverPortStage.ReferenceMapped;
            }
            else if (device->ClassCode == 0x02 && device->VendorId == 0x1022 &&
                (device->DeviceId == 0x2000 || device->DeviceId == 0x2001))
            {
                family = LinuxDriverPortFamily.AmdPcnet;
                stage = AmdPcnetDevice.IsReady ? LinuxDriverPortStage.NativeOperational :
                    LinuxDriverPortStage.ProbeReady;
            }
            else if (device->ClassCode == 0x0C && device->Subclass == 0x03 && device->ProgrammingInterface == 0x30)
            {
                family = LinuxDriverPortFamily.XhciUsb;
                stage = LinuxDriverPortStage.ProbeReady;
            }
            else if (device->ClassCode == 0x04 && device->Subclass == 0x03)
            {
                family = LinuxDriverPortFamily.IntelHda;
                stage = LinuxDriverPortStage.ProbeReady;
            }
            else if (device->VendorId == 0x8086 && device->ClassCode == 0x02)
            {
                family = LinuxDriverPortFamily.IntelE1000;
                stage = E1000NetworkDevice.IsReady ? LinuxDriverPortStage.NativeOperational : LinuxDriverPortStage.ProbeReady;
            }
            else if (device->ClassCode == 0x01 && device->Subclass == 0x06 && device->ProgrammingInterface == 0x01)
            {
                family = LinuxDriverPortFamily.AhciReference;
                stage = AhciBlock.IsReady ? LinuxDriverPortStage.NativeOperational : LinuxDriverPortStage.ReferenceMapped;
            }
            else if (device->ClassCode == 0x01 && device->Subclass == 0x08 && device->ProgrammingInterface == 0x02)
            {
                family = LinuxDriverPortFamily.NvmeReference;
                stage = NvmeBlock.IsReady ? LinuxDriverPortStage.NativeOperational : LinuxDriverPortStage.ReferenceMapped;
            }
            else continue;
            LinuxDriverPortSnapshot* snapshot = &s_ports[s_count++];
            snapshot->Family = family;
            snapshot->Stage = stage;
            snapshot->VendorId = device->VendorId;
            snapshot->DeviceId = device->DeviceId;
            snapshot->ClassCode = device->ClassCode;
            snapshot->Subclass = device->Subclass;
            snapshot->ProgrammingInterface = device->ProgrammingInterface;
            snapshot->CapabilityCount = capabilities;
        }
        s_generation++;
        if (s_generation == 0) s_generation = 1;
        return true;
    }

    internal static bool GetSnapshot(int index, LinuxDriverPortSnapshot* destination)
    {
        if (destination == null || index < 0 || index >= s_count) return false;
        *destination = s_ports[index];
        return true;
    }

    internal static void PrintStatus()
    {
        Kernel.ConsoleWrite("[LINUX-PORT] Candidate/reference devices: ");
        Kernel.ConsoleWriteUnsigned((ulong)s_count);
        Kernel.ConsoleWriteLine("");
        for (int i = 0; i < s_count; i++)
        {
            Kernel.ConsoleWrite("[LINUX-PORT] ");
            Kernel.ConsoleWrite(FamilyName(s_ports[i].Family));
            Kernel.ConsoleWrite(" stage=");
            Kernel.ConsoleWrite(StageName(s_ports[i].Stage));
            Kernel.ConsoleWrite(" pci=");
            Kernel.ConsoleWriteHexWidth(s_ports[i].VendorId, 4);
            Kernel.ConsoleWrite(":");
            Kernel.ConsoleWriteHexWidth(s_ports[i].DeviceId, 4);
            Kernel.ConsoleWriteLine("");
        }
    }

    private static string FamilyName(LinuxDriverPortFamily family) => family switch
    {
        LinuxDriverPortFamily.VirtioNet => "virtio-net",
        LinuxDriverPortFamily.VirtioGpu => "virtio-gpu",
        LinuxDriverPortFamily.XhciUsb => "xhci-hcd",
        LinuxDriverPortFamily.IntelHda => "snd-hda-intel",
        LinuxDriverPortFamily.IntelE1000 => "e1000/e1000e",
        LinuxDriverPortFamily.AhciReference => "libata/ahci",
        LinuxDriverPortFamily.NvmeReference => "nvme",
        LinuxDriverPortFamily.VirtioScsi => "virtio-scsi",
        LinuxDriverPortFamily.VmwarePvscsi => "vmw-pvscsi",
        LinuxDriverPortFamily.VmwareVmxnet3 => "vmxnet3",
        LinuxDriverPortFamily.VmwareSvga => "vmwgfx-svga",
        LinuxDriverPortFamily.IntelGraphics => "drm/i915-xe",
        LinuxDriverPortFamily.AmdGpu => "drm/amdgpu",
        LinuxDriverPortFamily.NvidiaGpu => "drm/nouveau-nova",
        LinuxDriverPortFamily.RealtekR8169 => "r8169",
        LinuxDriverPortFamily.RealtekR8139 => "8139too",
        LinuxDriverPortFamily.AmdPcnet => "pcnet32",
        _ => "unknown"
    };

    private static string StageName(LinuxDriverPortStage stage) => stage switch
    {
        LinuxDriverPortStage.ReferenceMapped => "reference-mapped",
        LinuxDriverPortStage.TransportReady => "transport-ready",
        LinuxDriverPortStage.ProbeReady => "source-ready",
        LinuxDriverPortStage.NativeOperational => "native-operational",
        LinuxDriverPortStage.Blocked => "blocked",
        _ => "not-present"
    };
}
