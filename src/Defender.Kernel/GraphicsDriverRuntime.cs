using System.Runtime.InteropServices;

internal enum DefenderGraphicsVendor : byte
{
    FirmwareFramebuffer,
    Virtio,
    VMware,
    VirtualBox,
    Intel,
    Amd,
    Nvidia,
    Unknown
}

internal enum DefenderGraphicsStage : byte
{
    NotDetected,
    FirmwareFramebuffer,
    ProbeReady,
    FirmwareRequired,
    MemoryManagerRequired,
    CommandSubmissionRequired,
    KernelModesettingReady,
    Software3D,
    Hardware3D
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderGraphicsAdapter
{
    internal DefenderGraphicsVendor Vendor;
    internal DefenderGraphicsStage Stage;
    internal ushort VendorId;
    internal ushort DeviceId;
    internal byte Bus;
    internal byte Device;
    internal byte Function;
    internal byte Reserved;
    internal ulong FramebufferOrBar;
    internal ulong ApertureBytes;
    internal uint RequiredFirmwareCount;
    internal uint Flags;
}

internal static unsafe class GraphicsDriverRuntime
{
    private const int MaximumAdapters = 8;
    private static DefenderGraphicsAdapter* s_adapters;
    private static int s_count;
    private static bool s_initialized;
    private static bool s_software3d;

    internal static int AdapterCount => s_count;
    internal static bool Software3DReady => s_software3d;
    internal static bool Hardware3DReady
    {
        get
        {
            for (int index = 0; index < s_count; index++)
                if (s_adapters[index].Stage == DefenderGraphicsStage.Hardware3D) return true;
            return false;
        }
    }

    internal static bool Initialize(BootInfo* bootInfo)
    {
        if (s_initialized) return true;
        s_adapters = (DefenderGraphicsAdapter*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(DefenderGraphicsAdapter) * MaximumAdapters), 16);
        if (s_adapters == null) return false;
        for (int byteIndex = 0; byteIndex < sizeof(DefenderGraphicsAdapter) * MaximumAdapters; byteIndex++)
            ((byte*)s_adapters)[byteIndex] = 0;
        if (bootInfo != null && bootInfo->FramebufferBase != 0 && bootInfo->FramebufferWidth != 0 && bootInfo->FramebufferHeight != 0)
        {
            AddAdapter(DefenderGraphicsVendor.FirmwareFramebuffer, DefenderGraphicsStage.FirmwareFramebuffer,
                0, 0, bootInfo->FramebufferBase,
                (ulong)bootInfo->PixelsPerScanLine * bootInfo->FramebufferHeight * 4UL, 0);
        }
        PciDeviceCollection* collection = PlatformManager.PciDevices;
        if (collection != null)
        {
            for (int index = 0; index < collection->Count && s_count < MaximumAdapters; index++)
            {
                PciDeviceDescriptor* device = &collection->Devices[index];
                if (device->ClassCode != 0x03) continue;
                DefenderGraphicsVendor vendor = Vendor(device->VendorId);
                DefenderGraphicsStage stage = StageFor(vendor);
                uint firmware = vendor == DefenderGraphicsVendor.Amd ? 3U :
                    vendor == DefenderGraphicsVendor.Nvidia ? 1U :
                    vendor == DefenderGraphicsVendor.Intel ? 1U : 0U;
                AddAdapter(vendor, stage, device->VendorId, device->DeviceId,
                    device->Bars[0], device->BarSizes[0], firmware,
                    device->Address.Bus, device->Address.Device, device->Address.Function);
            }
        }
        // The bounded software triangle rasterizer is the built-in 3-D fallback.
        // It intentionally exposes no untrusted hardware command stream.
        s_software3d = Kernel.FramebufferWidth > 0 && Kernel.FramebufferHeight > 0;
        s_initialized = true;
        return true;
    }

    internal static bool TryGetAdapter(int index, out DefenderGraphicsAdapter adapter)
    {
        adapter = default;
        if (!s_initialized || index < 0 || index >= s_count) return false;
        adapter = s_adapters[index];
        return true;
    }

    internal static string VendorName(DefenderGraphicsVendor vendor) => vendor switch
    {
        DefenderGraphicsVendor.FirmwareFramebuffer => "UEFI GOP FRAMEBUFFER",
        DefenderGraphicsVendor.Virtio => "VIRTIO GPU",
        DefenderGraphicsVendor.VMware => "VMWARE / VMSVGA",
        DefenderGraphicsVendor.VirtualBox => "VIRTUALBOX VGA / VBOXSVGA",
        DefenderGraphicsVendor.Intel => "INTEL GRAPHICS",
        DefenderGraphicsVendor.Amd => "AMD RADEON/APU",
        DefenderGraphicsVendor.Nvidia => "NVIDIA GPU",
        _ => "UNKNOWN DISPLAY ADAPTER"
    };

    internal static string StageName(DefenderGraphicsStage stage) => stage switch
    {
        DefenderGraphicsStage.FirmwareFramebuffer => "FRAMEBUFFER OPERATIONAL",
        DefenderGraphicsStage.ProbeReady => "PROBE READY",
        DefenderGraphicsStage.FirmwareRequired => "SIGNED FIRMWARE REQUIRED",
        DefenderGraphicsStage.MemoryManagerRequired => "GEM/TTM MEMORY MANAGER REQUIRED",
        DefenderGraphicsStage.CommandSubmissionRequired => "COMMAND SUBMISSION AND RESET REQUIRED",
        DefenderGraphicsStage.KernelModesettingReady => "KERNEL MODESETTING READY",
        DefenderGraphicsStage.Software3D => "SOFTWARE 3D",
        DefenderGraphicsStage.Hardware3D => "HARDWARE 3D CERTIFIED",
        _ => "NOT DETECTED"
    };

    private static DefenderGraphicsVendor Vendor(ushort vendorId) => vendorId switch
    {
        0x1AF4 => DefenderGraphicsVendor.Virtio,
        0x15AD => DefenderGraphicsVendor.VMware,
        0x80EE => DefenderGraphicsVendor.VirtualBox,
        0x8086 => DefenderGraphicsVendor.Intel,
        0x1002 => DefenderGraphicsVendor.Amd,
        0x10DE => DefenderGraphicsVendor.Nvidia,
        _ => DefenderGraphicsVendor.Unknown
    };

    private static DefenderGraphicsStage StageFor(DefenderGraphicsVendor vendor) => vendor switch
    {
        DefenderGraphicsVendor.Virtio => DefenderGraphicsStage.CommandSubmissionRequired,
        DefenderGraphicsVendor.VMware => DefenderGraphicsStage.CommandSubmissionRequired,
        DefenderGraphicsVendor.VirtualBox => DefenderGraphicsStage.ProbeReady,
        DefenderGraphicsVendor.Intel => DefenderGraphicsStage.FirmwareRequired,
        DefenderGraphicsVendor.Amd => DefenderGraphicsStage.FirmwareRequired,
        DefenderGraphicsVendor.Nvidia => DefenderGraphicsStage.FirmwareRequired,
        _ => DefenderGraphicsStage.ProbeReady
    };

    private static void AddAdapter(DefenderGraphicsVendor vendor, DefenderGraphicsStage stage,
        ushort vendorId, ushort deviceId, ulong bar, ulong size, uint firmware,
        byte bus = 0, byte device = 0, byte function = 0)
    {
        if (s_count >= MaximumAdapters) return;
        DefenderGraphicsAdapter* adapter = &s_adapters[s_count++];
        adapter->Vendor = vendor; adapter->Stage = stage;
        adapter->VendorId = vendorId; adapter->DeviceId = deviceId;
        adapter->Bus = bus; adapter->Device = device; adapter->Function = function;
        adapter->FramebufferOrBar = bar; adapter->ApertureBytes = size;
        adapter->RequiredFirmwareCount = firmware;
    }
}
