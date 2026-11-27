using System.Runtime.InteropServices;

internal enum DefenderPlatformFamily : byte
{
    Unknown = 0,
    QemuKvm = 1,
    Proxmox = 2,
    Vmware = 3,
    HyperV = 4,
    BareMetalPc = 5,
    VirtualBox = 6
}

internal enum DefenderPlatformDriverStage : byte
{
    Missing = 0,
    ProbeReady = 1,
    TransportReady = 2,
    Operational = 3,
    Experimental = 4,
    Blocked = 5
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderPlatformDriverSnapshot
{
    internal ushort VendorId;
    internal ushort DeviceId;
    internal DefenderPlatformFamily Platform;
    internal DefenderPlatformDriverStage Stage;
    internal byte BootCritical;
    internal byte NetworkCritical;
    internal byte DisplayCritical;
    internal byte InputCritical;
    internal fixed byte Name[48];
    internal fixed byte Reference[64];
}

/// <summary>
/// Cross-platform compatibility catalog. Proxmox follows the QEMU/KVM VirtIO
/// path. VMware receives dedicated probes for PVSCSI, VMXNET3, and SVGA II.
/// Bare-metal priority is ACPI/APIC/PCI, NVMe/AHCI, E1000-class NICs,
/// GOP/VBE display, Intel HDA, and read-only USB controller inventory. Incomplete
/// USB, graphics, audio, and vendor-specific drivers are never bound.
/// </summary>
internal static unsafe class PlatformCompatibilityRuntime
{
    private const int MaximumDrivers = 24;
    private static DefenderPlatformDriverSnapshot* s_drivers;
    private static int s_count;
    private static DefenderPlatformFamily s_detected;
    private static bool s_hypervisorVendorConfirmed;

    internal static bool HypervisorVendorConfirmed => s_hypervisorVendorConfirmed;

    internal static int Count => s_count;
    internal static DefenderPlatformFamily DetectedPlatform => s_detected;

    internal static bool Initialize(ulong runtimeThunkPage)
    {
        if (s_drivers == null)
        {
            s_drivers = (DefenderPlatformDriverSnapshot*)Kernel.AllocateKernelMemory(
                (nuint)(sizeof(DefenderPlatformDriverSnapshot) * MaximumDrivers), 16);
            if (s_drivers == null) return false;
        }
        for (int index = 0; index < MaximumDrivers; index++) s_drivers[index] = default;
        s_count = 0;
        s_detected = DetectPlatform(runtimeThunkPage);

        Add(0x1AF4, 0x1000, DefenderPlatformFamily.QemuKvm, DefenderPlatformDriverStage.Operational,
            false, true, false, false, "VirtIO network (legacy)", "OASIS VirtIO 1.3 / Linux virtio_net");
        Add(0x1AF4, 0x1041, DefenderPlatformFamily.Proxmox, DefenderPlatformDriverStage.TransportReady,
            false, true, false, false, "VirtIO network (modern)", "OASIS VirtIO 1.3 / Linux virtio_net");
        Add(0x1AF4, 0x1050, DefenderPlatformFamily.Proxmox, DefenderPlatformDriverStage.TransportReady,
            false, false, true, false, "VirtIO GPU", "OASIS VirtIO 1.3 / Linux virtio_gpu");
        // VirtualBox's legacy graphics adapter has its own PCI ID. VMSVGA
        // deliberately emulates VMware SVGA (0x15AD:0x0405), so identify the
        // *hypervisor* with CPUID rather than assuming SVGA means VMware.
        Add(0x80EE, 0xBEEF, DefenderPlatformFamily.VirtualBox, DefenderPlatformDriverStage.ProbeReady,
            false, false, true, false, "VirtualBox VGA / VBoxSVGA", "VirtualBox UEFI GOP and VBE framebuffer");
        Add(0x15AD, 0x07C0, DefenderPlatformFamily.Vmware, DefenderPlatformDriverStage.ProbeReady,
            true, false, false, false, "VMware PVSCSI", "Linux vmw_pvscsi / VMware public headers");
        Add(0x15AD, 0x07B0, DefenderPlatformFamily.Vmware, DefenderPlatformDriverStage.ProbeReady,
            false, true, false, false, "VMware VMXNET3", "Linux vmxnet3 / open-vm-tools references");
        Add(0x15AD, 0x0405, DefenderPlatformFamily.Vmware, DefenderPlatformDriverStage.ProbeReady,
            false, false, true, false, "VMware SVGA II", "Linux vmwgfx / VMware SVGA device interface");
        Add(0x8086, 0x100E, DefenderPlatformFamily.BareMetalPc, DefenderPlatformDriverStage.Operational,
            false, true, false, false, "Intel 82540EM E1000", "Intel public datasheet / Linux e1000");
        Add(0x8086, 0x2922, DefenderPlatformFamily.BareMetalPc, DefenderPlatformDriverStage.Operational,
            true, false, false, false, "Intel AHCI SATA", "AHCI 1.3.1 / Linux libata-ahci");
        Add(0xFFFF, 0x0108, DefenderPlatformFamily.BareMetalPc, DefenderPlatformDriverStage.Operational,
            true, false, false, false, "NVMe controller class", "NVM Express specification / Linux nvme-host");
        Add(0xFFFF, 0x0C03, DefenderPlatformFamily.BareMetalPc, DefenderPlatformDriverStage.ProbeReady,
            false, false, false, false, "USB controller class (inventory only)", "xHCI specification / Linux xhci-hcd");
        Add(0xFFFF, 0x0403, DefenderPlatformFamily.BareMetalPc, DefenderPlatformDriverStage.ProbeReady,
            false, false, false, false, "High Definition Audio class", "Intel HDA specification / Linux snd-hda");
        return true;
    }

    internal static bool Get(int index, DefenderPlatformDriverSnapshot* destination)
    {
        if (destination == null || index < 0 || index >= s_count) return false;
        *destination = s_drivers[index];
        return true;
    }

    internal static string PlatformName(DefenderPlatformFamily platform)
    {
        return platform switch
        {
            DefenderPlatformFamily.QemuKvm => "QEMU/KVM",
            DefenderPlatformFamily.Proxmox => "Proxmox VE",
            DefenderPlatformFamily.Vmware => "VMware Workstation / SVGA hypervisor",
            DefenderPlatformFamily.VirtualBox => "Oracle VirtualBox",
            DefenderPlatformFamily.HyperV => "Microsoft Hyper-V",
            DefenderPlatformFamily.BareMetalPc => "Bare-metal PC",
            _ => "Unknown PC platform"
        };
    }

    // CPUID hypervisor vendor is the only reliable way to distinguish
    // VirtualBox/VMSVGA from VMware SVGA: both can expose 15AD:0405.
    // PCI-only classification is a fallback when the hypervisor vendor leaf
    // is unavailable, not an authoritative identification.
    private static DefenderPlatformFamily DetectPlatform(ulong runtimeThunkPage)
    {
        s_hypervisorVendorConfirmed = false;
        if (runtimeThunkPage != 0)
        {
            delegate* unmanaged<uint, uint, uint*, void> cpuid =
                (delegate* unmanaged<uint, uint, uint*, void>)(runtimeThunkPage + 0x6C0);
            uint* registers = stackalloc uint[4];
            cpuid(1, 0, registers);
            if ((registers[2] & (1U << 31)) != 0)
            {
                cpuid(0x40000000U, 0, registers);
                if (registers[0] >= 0x40000000U)
                {
                    byte* vendor = stackalloc byte[12];
                    for (int word = 0; word < 3; word++)
                    {
                        uint value = registers[word + 1];
                        for (int b = 0; b < 4; b++) vendor[word * 4 + b] = (byte)(value >> (b * 8));
                    }
                    if (SignatureEquals(vendor, "VBoxVBoxVBox"))
                    {
                        s_hypervisorVendorConfirmed = true;
                        return DefenderPlatformFamily.VirtualBox;
                    }
                    if (SignatureEquals(vendor, "VMwareVMware"))
                    {
                        s_hypervisorVendorConfirmed = true;
                        return DefenderPlatformFamily.Vmware;
                    }
                    if (SignatureEquals(vendor, "KVMKVMKVM\0\0\0"))
                    {
                        s_hypervisorVendorConfirmed = true;
                        return DefenderPlatformFamily.QemuKvm;
                    }
                }
            }
        }
        PciDeviceCollection* devices = PlatformManager.PciDevices;
        bool virtualBoxPci = false, vmwarePci = false, virtio = false;
        if (devices != null)
        {
            for (int index = 0; index < devices->Count; index++)
            {
                ushort vendor = devices->Devices[index].VendorId;
                if (vendor == 0x80EE) virtualBoxPci = true;
                else if (vendor == 0x15AD) vmwarePci = true;
                else if (vendor == 0x1AF4) virtio = true;
            }
        }
        if (virtualBoxPci) return DefenderPlatformFamily.VirtualBox;
        if (virtio) return DefenderPlatformFamily.QemuKvm;
        if (vmwarePci) return DefenderPlatformFamily.Vmware;
        return DefenderPlatformFamily.BareMetalPc;
    }

    private static bool SignatureEquals(byte* bytes, string literal)
    {
        if (bytes == null || literal.Length != 12) return false;
        for (int i = 0; i < 12; i++) if (bytes[i] != (byte)literal[i]) return false;
        return true;
    }

    private static void Add(ushort vendor, ushort device, DefenderPlatformFamily platform,
        DefenderPlatformDriverStage stage, bool boot, bool network, bool display, bool input,
        string name, string reference)
    {
        if (s_count >= MaximumDrivers) return;
        DefenderPlatformDriverSnapshot* snapshot = &s_drivers[s_count++];
        *snapshot = default;
        snapshot->VendorId = vendor;
        snapshot->DeviceId = device;
        snapshot->Platform = platform;
        snapshot->Stage = stage;
        snapshot->BootCritical = boot ? (byte)1 : (byte)0;
        snapshot->NetworkCritical = network ? (byte)1 : (byte)0;
        snapshot->DisplayCritical = display ? (byte)1 : (byte)0;
        snapshot->InputCritical = input ? (byte)1 : (byte)0;
        Copy(snapshot->Name, 48, name);
        Copy(snapshot->Reference, 64, reference);
    }

    private static void Copy(byte* destination, int capacity, string value)
    {
        fixed (char* characters = value)
        {
            int length = value.Length;
            int take = length < capacity - 1 ? length : capacity - 1;
            for (int index = 0; index < take; index++) destination[index] = (byte)characters[index];
            destination[take] = 0;
        }
    }
}
