using System;
using System.Runtime.InteropServices;

internal enum DefenderDeviceCategory : byte
{
    Other = 0,
    System = 1,
    Display = 2,
    Storage = 3,
    Network = 4,
    Audio = 5,
    Usb = 6,
    Input = 7,
    Security = 8
}

internal enum DefenderDeviceProblemCode : byte
{
    None = 0,
    NoDriver = 1,
    StartFailed = 2,
    Disabled = 3,
    ResourceConflict = 4,
    DriverRejected = 5,
    RestartRequired = 6,
    CriticalDevice = 7,
    Standby = 8 // detected compatible NIC deliberately left unstarted
}

internal enum DefenderDriverTrust : byte
{
    Unknown = 0,
    BuiltIn = 1,
    TrustedPackage = 2,
    Rejected = 3
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderDeviceSnapshot
{
    internal ulong DeviceId;
    internal DeviceState State;
    internal DefenderDeviceCategory Category;
    internal DefenderDeviceProblemCode Problem;
    internal DefenderDriverTrust Trust;
    internal byte Enabled;
    internal byte Critical;
    internal byte Synthetic;
    internal byte Reserved;
    internal ushort VendorId;
    internal ushort ProductId;
    internal byte ClassCode;
    internal byte Subclass;
    internal byte ProgrammingInterface;
    internal byte Revision;
    internal ulong Generation;
    internal fixed byte Name[48];
    internal fixed byte Driver[40];
    internal fixed byte Version[16];
    internal fixed byte Package[40];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderDriverPackageSnapshot
{
    internal uint PackageId;
    internal DefenderDriverTrust Trust;
    internal byte Installed;
    internal byte PendingUpdate;
    internal byte RollbackAvailable;
    internal ushort VendorId;
    internal ushort DeviceId;
    internal fixed byte Name[40];
    internal fixed byte Version[16];
    internal fixed byte Publisher[40];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderDeviceMetadata
{
    internal DefenderDeviceCategory Category;
    internal DefenderDeviceProblemCode Problem;
    internal DefenderDriverTrust Trust;
    internal byte Enabled;
    internal byte Critical;
    internal byte Synthetic;
    internal byte PendingUpdate;
    internal byte RollbackAvailable;
    internal ulong Generation;
    internal fixed byte Name[48];
    internal fixed byte Driver[40];
    internal fixed byte Version[16];
    internal fixed byte Package[40];
}

internal static unsafe class DefenderDriverService
{
    private const int MetadataCapacity = DeviceManager.MaximumDevices;
    private static DeviceManager* s_manager;
    private static DefenderDeviceMetadata* s_metadata;
    private static bool s_ready;
    private static ulong s_generation;
    // Freestanding NativeAOT has no managed GC/write barrier. Persist only a
    // blittable failure code, not a mutable static string reference, which would
    // make ILC emit the unavailable RhpAssignRef runtime helper.
    private enum StorageProbeFailureCode : byte
    {
        DriverRegistration = 0,
        PrimaryDiskNotReady = 1,
        DriverStartFailed = 2,
        UnsupportedController = 3,
        ControllerMissing = 4
    }
    private static StorageProbeFailureCode s_storageFailureCode;

    internal static bool Ready => s_ready;
    internal static string StorageFailureReason => s_storageFailureCode switch
    {
        StorageProbeFailureCode.PrimaryDiskNotReady => "BLOCK DEVICE REGISTERED BUT PRIMARY DISK IS NOT READY.",
        StorageProbeFailureCode.DriverStartFailed => "STORAGE DRIVER FAILED; CHECK VM DISK CONTROLLER.",
        StorageProbeFailureCode.UnsupportedController => "UNSUPPORTED STORAGE BUS; USE VIRTIO, SATA/AHCI, OR NVME.",
        StorageProbeFailureCode.ControllerMissing => "NO STORAGE CONTROLLER DETECTED; ATTACH A VIRTUAL DISK.",
        _ => "Built-in driver registration failed."
    };
    internal static int DeviceCount => s_manager == null ? 0 : s_manager->DeviceCount;
    internal static int DriverCount => s_manager == null ? 0 : s_manager->DriverCount;
    internal static ulong Generation => s_generation;

    internal static bool Initialize(DeviceManager* manager, bool installerSession)
    {
        s_ready = false;
        s_storageFailureCode = StorageProbeFailureCode.DriverRegistration;
        s_manager = manager;
        if (manager == null) return false;
        s_metadata = (DefenderDeviceMetadata*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(DefenderDeviceMetadata) * MetadataCapacity), 16);
        if (s_metadata == null) return false;
        Zero(s_metadata, (nuint)(sizeof(DefenderDeviceMetadata) * MetadataCapacity));

        if (!RegisterPciDriver(0x1AF4, 0x1042, DefenderDeviceCategory.Storage,
            "VIRTIO MODERN BLOCK DEVICE", "FUSION VIRTIO-BLK MODERN", "2.0.0", "builtin.virtio.modern.block",
            true, &ProbeVirtioModern, &StartVirtioModern, &StopVirtioModern)) return false;
        if (!RegisterClassDriver(0x01, 0x08, 0x02,
            &ProbeNvme, &StartNvme, &StopNvme)) return false;
        if (!RegisterClassDriver(0x01, 0x06, 0x01,
            &ProbeAhci, &StartAhci, &StopAhci)) return false;
        if (!RegisterPciDriver(0x1AF4, 0x1001, DefenderDeviceCategory.Storage,
            "VIRTIO LEGACY BLOCK DEVICE", "FUSION VIRTIO-BLK", "1.0.0", "builtin.virtio.block",
            true, &ProbeVirtioBlock, &StartVirtioBlock, &StopVirtioBlock)) return false;
        if (!RegisterPciDriver(0x1AF4, 0x1041, DefenderDeviceCategory.Network,
            "VIRTIO MODERN ETHERNET ADAPTER", "FUSION VIRTIO-NET", "2.0.0", "builtin.virtio.net",
            false, &ProbeVirtioNet, &StartVirtioNet, &StopVirtioNet)) return false;
        if (!RegisterPciDriver(0x1AF4, 0x1000, DefenderDeviceCategory.Network,
            "VIRTIO TRANSITIONAL ETHERNET ADAPTER", "FUSION VIRTIO-NET", "2.0.0", "builtin.virtio.net",
            false, &ProbeVirtioNet, &StartVirtioNet, &StopVirtioNet)) return false;
        if (!RegisterPciDriver(0x8086, 0x100E, DefenderDeviceCategory.Network,
            "INTEL 82540EM GIGABIT ETHERNET", "FUSION E1000/E1000E", "1.1.0", "builtin.intel.e1000",
            false, &ProbeE1000, &StartE1000, &StopE1000)) return false;
        if (!RegisterPciDriver(0x8086, 0x100F, DefenderDeviceCategory.Network,
            "INTEL E1000 GIGABIT ETHERNET", "FUSION E1000/E1000E", "1.1.0", "builtin.intel.e1000",
            false, &ProbeE1000, &StartE1000, &StopE1000)) return false;
        if (!RegisterPciDriver(0x8086, 0x10D3, DefenderDeviceCategory.Network,
            "INTEL 82574L GIGABIT ETHERNET", "FUSION E1000/E1000E", "1.1.0", "builtin.intel.e1000",
            false, &ProbeE1000, &StartE1000, &StopE1000)) return false;
        if (!RegisterPciDriver(0x8086, 0x10EA, DefenderDeviceCategory.Network,
            "INTEL E1000E PCH ETHERNET", "FUSION E1000/E1000E", "1.1.0", "builtin.intel.e1000",
            false, &ProbeE1000, &StartE1000, &StopE1000)) return false;
        if (!RegisterPciDriver(0x8086, 0x153A, DefenderDeviceCategory.Network,
            "INTEL I217 ETHERNET", "FUSION E1000/E1000E", "1.1.0", "builtin.intel.e1000",
            false, &ProbeE1000, &StartE1000, &StopE1000)) return false;

        if (!RegisterPciDriver(0x15AD, 0x07B0, DefenderDeviceCategory.Network,
            "VMWARE VMXNET3 ETHERNET ADAPTER", "FUSION VMXNET3", "1.0.0", "builtin.vmware.vmxnet3",
            false, &ProbeVmxnet3, &StartVmxnet3, &StopVmxnet3)) return false;
        if (!RegisterPciDriver(0x10EC, 0x8139, DefenderDeviceCategory.Network,
            "REALTEK RTL8139 ETHERNET ADAPTER", "FUSION RTL8139", "1.0.0", "builtin.realtek.rtl8139",
            false, &ProbeRtl8139, &StartRtl8139, &StopRtl8139)) return false;
        if (!RegisterPciDriver(0x10EC, 0x8169, DefenderDeviceCategory.Network,
            "REALTEK RTL8169 GIGABIT ADAPTER", "FUSION RTL8169", "1.0.0", "builtin.realtek.rtl8169",
            false, &ProbeRtl8169, &StartRtl8169, &StopRtl8169)) return false;
        if (!RegisterPciDriver(0x1022, 0x2000, DefenderDeviceCategory.Network,
            "AMD PCNET-PCI ETHERNET ADAPTER", "FUSION AMD PCNET", "1.0.0", "builtin.amd.pcnet",
            false, &ProbePcnet, &StartPcnet, &StopPcnet)) return false;
        if (!RegisterPciDriver(0x1022, 0x2001, DefenderDeviceCategory.Network,
            "AMD PCNET-FAST III ADAPTER", "FUSION AMD PCNET", "1.0.0", "builtin.amd.pcnet",
            false, &ProbePcnet, &StartPcnet, &StopPcnet)) return false;

        ClassifyPciDevices();
        if (!AddSynthetic(DefenderDeviceCategory.Display, "UEFI GOP FRAMEBUFFER", "FUSION GOP", "1.0.0", true)) return false;
        if (!AddSynthetic(DefenderDeviceCategory.Input, "PS/2 KEYBOARD", "FUSION I8042", "1.0.0", true)) return false;
        if (!AddSynthetic(DefenderDeviceCategory.Input, "PS/2 MOUSE", "FUSION I8042", "1.0.0", false)) return false;
        if (!AddSynthetic(DefenderDeviceCategory.Audio, "PC SPEAKER", "FUSION PIT AUDIO", "1.0.0", false)) return false;
        if (!AddSynthetic(DefenderDeviceCategory.System, "ACPI PLATFORM", "FUSION ACPI", "1.0.0", true)) return false;
        if (!AddSynthetic(DefenderDeviceCategory.System, "LOCAL APIC / IOAPIC", "FUSION INTERRUPTS", "1.0.0", true)) return false;
        if (!AddSynthetic(DefenderDeviceCategory.System, "SYSTEM CLOCK", "FUSION TIMER", "1.0.0", true)) return false;

        int active = manager->MatchAndStartBootCriticalDrivers();
        if (!BlockDeviceManager.PrimaryReady)
        {
            UpdateProblems();
            ReportStorageProbeFailure(manager);
            if (ModernVirtioBlock.Attempted)
            {
                Kernel.ReportBootProgress(63, ModernVirtioBlock.LastFailureStage);
                Kernel.ConsoleWrite("[VIRTIO] Initialization failure code: 0x");
                Kernel.ConsoleWriteHex((ulong)ModernVirtioBlock.LastFailure);
                Kernel.ConsoleWriteLine("");
                if (ModernVirtioBlock.LastFailure == ModernVirtioFailureCode.CapabilityLayout)
                    ModernVirtioBlock.WriteCapabilityFailureToConsole();
            }
            Kernel.ConsoleWriteLine("[DRIVERD] No boot-capable block device became ready.");
            if (!installerSession)
            {
                // Never silently continue installed-system boot without storage.
                s_ready = false;
                return false;
            }

            // ISO setup must reach its target-disk chooser even when a guest has
            // only a virtual optical drive or an unsupported target controller.
            // Do not declare source media verified or a target disk available.
            Kernel.ConsoleWriteLine("[INSTALL] Target disk unavailable; entering read-only installer setup.");
            Kernel.ConsoleWriteLine("[INSTALL] Attach a writable VirtIO, SATA/AHCI or NVMe disk to install.");
            active += manager->MatchAndStartNonStorageDrivers();
            UpdateProblems();
            s_generation = 1;
            s_ready = true;
            Kernel.ConsoleWrite("[DRIVERD] Installer-only active devices: ");
            Kernel.ConsoleWriteUnsigned((ulong)active);
            Kernel.ConsoleWriteLine("");
            return true;
        }
        // Storage must be available first, then bind non-boot devices such as the
        // QEMU E1000/E1000E adapter so Device Manager and NetworkStack share one
        // active driver state instead of reporting an unbound PCI controller.
        active += manager->MatchAndStartDrivers();
        UpdateProblems();
        s_generation = 1;
        s_ready = true;
        Kernel.ConsoleWrite("[DRIVERD] Bound devices: ");
        Kernel.ConsoleWriteUnsigned((ulong)active);
        Kernel.ConsoleWrite(" / ");
        Kernel.ConsoleWriteUnsigned((ulong)manager->DeviceCount);
        Kernel.ConsoleWriteLine("");
        return true;
    }

    private static void ReportStorageProbeFailure(DeviceManager* manager)
    {
        int storageControllers = 0;
        int supportedControllers = 0;
        int failedControllers = 0;
        if (manager != null)
        {
            for (int index = 0; index < manager->DeviceCount; index++)
            {
                KernelDevice* device = &manager->Devices[index];
                // Synthetic platform entries and unrelated devices are excluded.
                if (device->Pci.ClassCode != 0x01) continue;
                storageControllers++;
                bool supported = (device->Pci.VendorId == 0x1AF4 &&
                    (device->Pci.DeviceId == 0x1042 || device->Pci.DeviceId == 0x1001)) ||
                    (device->Pci.Subclass == 0x08 && device->Pci.ProgrammingInterface == 0x02) ||
                    (device->Pci.Subclass == 0x06 && device->Pci.ProgrammingInterface == 0x01);
                if (supported) supportedControllers++;
                if (device->State == DeviceState.Failed) failedControllers++;

                Kernel.ConsoleWrite("[STORAGE-PCI] vendor=0x");
                Kernel.ConsoleWriteHex(device->Pci.VendorId);
                Kernel.ConsoleWrite(" device=0x");
                Kernel.ConsoleWriteHex(device->Pci.DeviceId);
                Kernel.ConsoleWrite(" class=0x");
                Kernel.ConsoleWriteHex(device->Pci.ClassCode);
                Kernel.ConsoleWrite(" sub=0x");
                Kernel.ConsoleWriteHex(device->Pci.Subclass);
                Kernel.ConsoleWrite(" prog=0x");
                Kernel.ConsoleWriteHex(device->Pci.ProgrammingInterface);
                Kernel.ConsoleWrite(" state=0x");
                Kernel.ConsoleWriteHex((ulong)device->State);
                Kernel.ConsoleWriteLine(supported ? " supported=yes" : " supported=no");
            }
        }
        Kernel.ConsoleWrite("[STORAGE] PCI storage controllers: ");
        Kernel.ConsoleWriteUnsigned((ulong)storageControllers);
        Kernel.ConsoleWrite(" supported: ");
        Kernel.ConsoleWriteUnsigned((ulong)supportedControllers);
        Kernel.ConsoleWrite(" failed: ");
        Kernel.ConsoleWriteUnsigned((ulong)failedControllers);
        Kernel.ConsoleWriteLine("");

        if (BlockDeviceManager.DeviceCount != 0)
            s_storageFailureCode = StorageProbeFailureCode.PrimaryDiskNotReady;
        else if (supportedControllers > 0)
            s_storageFailureCode = StorageProbeFailureCode.DriverStartFailed;
        else if (storageControllers > 0)
            s_storageFailureCode = StorageProbeFailureCode.UnsupportedController;
        else
            s_storageFailureCode = StorageProbeFailureCode.ControllerMissing;
    }

    internal static void LoadPersistentState()
    {
        if (!s_ready || !DriverCatalogRuntime.Ready) return;
        for (int index = 0; index < s_manager->DeviceCount; index++)
        {
            KernelDevice* device = &s_manager->Devices[index];
            DefenderDeviceMetadata* metadata = &s_metadata[index];
            if (metadata->Synthetic != 0) continue;
            if (!DriverCatalogRuntime.TryGetDriverState(device->Pci.VendorId,
                device->Pci.DeviceId, out bool pending, out bool rollback)) continue;
            metadata->PendingUpdate = pending ? (byte)1 : (byte)0;
            metadata->RollbackAvailable = rollback ? (byte)1 : (byte)0;
        }
        UpdateProblems();
        s_generation++;
    }

    internal static bool GetSnapshot(int index, DefenderDeviceSnapshot* destination)
    {
        if (!s_ready || destination == null || index < 0 || index >= s_manager->DeviceCount) return false;
        *destination = default;
        KernelDevice* device = &s_manager->Devices[index];
        DefenderDeviceMetadata* metadata = &s_metadata[index];
        destination->DeviceId = device->Id;
        destination->State = device->State;
        destination->Category = metadata->Category;
        destination->Problem = metadata->Problem;
        destination->Trust = metadata->Trust;
        destination->Enabled = metadata->Enabled;
        destination->Critical = metadata->Critical;
        destination->Synthetic = metadata->Synthetic;
        destination->VendorId = device->Pci.VendorId;
        destination->ProductId = device->Pci.DeviceId;
        destination->ClassCode = device->Pci.ClassCode;
        destination->Subclass = device->Pci.Subclass;
        destination->ProgrammingInterface = device->Pci.ProgrammingInterface;
        destination->Revision = device->Pci.RevisionId;
        destination->Generation = metadata->Generation;
        CopyFixed(destination->Name, 48, metadata->Name, 48);
        CopyFixed(destination->Driver, 40, metadata->Driver, 40);
        CopyFixed(destination->Version, 16, metadata->Version, 16);
        CopyFixed(destination->Package, 40, metadata->Package, 40);
        return true;
    }

    internal static bool Rescan()
    {
        if (!s_ready) return false;
        for (int index = 0; index < s_manager->DeviceCount; index++)
        {
            DefenderDeviceMetadata* metadata = &s_metadata[index];
            KernelDevice* device = &s_manager->Devices[index];
            if (metadata->Synthetic != 0) continue;
            if (metadata->Enabled == 0) continue;
            if (device->State == DeviceState.Active) continue;
            device->State = DeviceState.Discovered;
            device->DriverIndex = -1;
        }
        s_manager->MatchAndStartDrivers();
        UpdateProblems();
        s_generation++;
        Kernel.PostSystemNotification("DRIVERD", "HARDWARE RESCAN COMPLETE",
            "DEVICE INVENTORY AND DRIVER BINDINGS WERE REFRESHED", false);
        return true;
    }

    internal static bool Disable(int index)
    {
        if (!s_ready || index < 0 || index >= s_manager->DeviceCount) return false;
        DefenderDeviceMetadata* metadata = &s_metadata[index];
        KernelDevice* device = &s_manager->Devices[index];
        if (metadata->Critical != 0)
        {
            metadata->Problem = DefenderDeviceProblemCode.CriticalDevice;
            return false;
        }
        if (metadata->Enabled == 0) return true;
        DeviceState previous = device->State;
        if (!DeviceLifecycleManager.Begin(device, metadata->Category,
            DeviceLifecycleOperation.Disable, false)) return false;
        if (metadata->Synthetic == 0 && previous == DeviceState.Active && device->DriverIndex >= 0)
        {
            KernelDriver* driver = &s_manager->Drivers[device->DriverIndex];
            if (driver->Stop != null) driver->Stop(device);
        }
        metadata->Enabled = 0;
        metadata->Problem = DefenderDeviceProblemCode.Disabled;
        metadata->Generation++;
        s_generation++;
        DeviceLifecycleManager.Complete(device, metadata->Category, DeviceState.Disabled, false);
        Kernel.PostSystemNotification("DRIVERD", "DEVICE DISABLED",
            "THE SELECTED NONCRITICAL DEVICE WAS QUIESCED AND STOPPED", false);
        return true;
    }

    internal static bool Enable(int index)
    {
        if (!s_ready || index < 0 || index >= s_manager->DeviceCount) return false;
        DefenderDeviceMetadata* metadata = &s_metadata[index];
        KernelDevice* device = &s_manager->Devices[index];
        if (!DeviceLifecycleManager.Begin(device, metadata->Category,
            DeviceLifecycleOperation.Enable, true)) return false;
        metadata->Enabled = 1;
        metadata->Problem = DefenderDeviceProblemCode.None;
        if (metadata->Synthetic != 0)
        {
            metadata->Generation++;
            s_generation++;
            DeviceLifecycleManager.Complete(device, metadata->Category, DeviceState.Active, true);
            Kernel.PostSystemNotification("DRIVERD", "DEVICE ENABLED",
                "THE SELECTED PLATFORM DEVICE IS ACTIVE", false);
            return true;
        }
        device->State = DeviceState.Discovered;
        device->DriverIndex = -1;
        s_manager->MatchAndStartDrivers();
        UpdateProblems();
        metadata->Generation++;
        s_generation++;
        bool active = device->State == DeviceState.Active;
        DeviceLifecycleManager.Complete(device, metadata->Category,
            active ? DeviceState.Active : DeviceState.Failed, active);
        Kernel.PostSystemNotification("DRIVERD", active ? "DEVICE ENABLED" : "DEVICE START FAILED",
            active ? "THE DEVICE DRIVER STARTED SUCCESSFULLY" : "THE DEVICE COULD NOT BE STARTED", !active);
        return active;
    }

    internal static bool Restart(int index)
    {
        if (!s_ready || index < 0 || index >= s_manager->DeviceCount) return false;
        DefenderDeviceMetadata* metadata = &s_metadata[index];
        if (metadata->Enabled == 0) return false;
        KernelDevice* device = &s_manager->Devices[index];
        if (metadata->Synthetic != 0)
        {
            if (!DeviceLifecycleManager.Begin(device, metadata->Category,
                DeviceLifecycleOperation.Restart, true)) return false;
            metadata->Generation++;
            s_generation++;
            DeviceLifecycleManager.Complete(device, metadata->Category, DeviceState.Active, true);
            Kernel.PostSystemNotification("DRIVERD", "DEVICE RESTARTED",
                "THE PLATFORM DEVICE STATE WAS REFRESHED", false);
            return true;
        }
        DeviceState previous = device->State;
        if (!DeviceLifecycleManager.Begin(device, metadata->Category,
            DeviceLifecycleOperation.Restart, false))
        {
            if (metadata->Category == DefenderDeviceCategory.Storage &&
                MountManager.HasMountedVolumes(device->Id))
                metadata->Problem = DefenderDeviceProblemCode.CriticalDevice;
            return false;
        }
        if (previous == DeviceState.Active && device->DriverIndex >= 0)
        {
            KernelDriver* driver = &s_manager->Drivers[device->DriverIndex];
            if (driver->Stop != null) driver->Stop(device);
        }
        device->State = DeviceState.Discovered;
        device->DriverIndex = -1;
        s_manager->MatchAndStartDrivers();
        UpdateProblems();
        metadata->Generation++;
        s_generation++;
        bool restarted = device->State == DeviceState.Active;
        DeviceLifecycleManager.Complete(device, metadata->Category,
            restarted ? DeviceState.Active : DeviceState.Failed, restarted);
        Kernel.PostSystemNotification("DRIVERD", restarted ? "DEVICE RESTARTED" : "DEVICE RESTART FAILED",
            restarted ? "THE DEVICE DRIVER WAS QUIESCED, RESET, AND REBOUND" :
                "THE DEVICE DRIVER DID NOT RETURN TO ACTIVE STATE", !restarted);
        return restarted;
    }

    internal static bool GetPackageSnapshot(int index, DefenderDriverPackageSnapshot* destination)
    {
        if (!s_ready || destination == null || index < 0 || index >= s_manager->DeviceCount) return false;
        *destination = default;
        DefenderDeviceMetadata* metadata = &s_metadata[index];
        KernelDevice* device = &s_manager->Devices[index];
        destination->PackageId = (uint)(index + 1);
        destination->Trust = metadata->Trust;
        destination->Installed = 1;
        destination->PendingUpdate = metadata->PendingUpdate;
        destination->RollbackAvailable = metadata->RollbackAvailable;
        destination->VendorId = device->Pci.VendorId;
        destination->DeviceId = device->Pci.DeviceId;
        CopyFixed(destination->Name, 40, metadata->Package, 40);
        CopyFixed(destination->Version, 16, metadata->Version, 16);
        CopyLiteral(destination->Publisher, 40, "FUSION OS PROJECT");
        return true;
    }

    internal static bool StageSignedUpdate(int index)
    {
        if (!s_ready || index < 0 || index >= s_manager->DeviceCount) return false;
        DefenderDeviceMetadata* metadata = &s_metadata[index];
        if (metadata->Synthetic != 0 || metadata->Trust != DefenderDriverTrust.BuiltIn) return false;
        // External executable driver loading is intentionally not permitted in v0.38.
        // Driver updates use the existing DPK2 trust chain: SHA-256 payload verification,
        // HMAC-SHA256 authentication with CONFIG/TRUSTKEY.BIN, and an exact hardware-bound
        // package identifier of DRIVER-<VENDOR>-<DEVICE>. v0.38 records the package as
        // verified/pending for a later trusted catalog rebuild; it never executes external
        // driver code or changes the active kernel image at runtime.
        byte* path = stackalloc byte[40];
        int length = PlatformText.Copy(path, 40, "PACKAGES/DRIVERS/UPDATE.DPK");
        KernelDevice* device = &s_manager->Devices[index];
        DefenderPackageResult result = NativePackageManager.InspectDriverPackage(path, length,
            device->Pci.VendorId, device->Pci.DeviceId);
        if (result != DefenderPackageResult.Success) return false;
        if (!DriverCatalogRuntime.Stage(device->Pci.VendorId, device->Pci.DeviceId)) return false;
        metadata->PendingUpdate = 1;
        metadata->RollbackAvailable = 1;
        metadata->Problem = DefenderDeviceProblemCode.RestartRequired;
        metadata->Generation++;
        s_generation++;
        Kernel.PostSystemNotification("DRIVERD", "DRIVER UPDATE STAGED",
            "PACKAGE VERIFIED FOR TRUSTED CATALOG INTEGRATION; EXTERNAL DRIVER CODE REMAINS DISABLED", false);
        return true;
    }

    internal static bool Rollback(int index)
    {
        if (!s_ready || index < 0 || index >= s_manager->DeviceCount) return false;
        DefenderDeviceMetadata* metadata = &s_metadata[index];
        if (metadata->PendingUpdate == 0 || metadata->RollbackAvailable == 0) return false;
        KernelDevice* device = &s_manager->Devices[index];
        if (!DriverCatalogRuntime.Rollback(device->Pci.VendorId, device->Pci.DeviceId)) return false;
        metadata->PendingUpdate = 0;
        metadata->RollbackAvailable = 0;
        metadata->Problem = DefenderDeviceProblemCode.None;
        metadata->Generation++;
        s_generation++;
        Kernel.PostSystemNotification("DRIVERD", "DRIVER UPDATE ROLLED BACK",
            "THE PENDING DRIVER UPDATE WAS CANCELLED", false);
        return true;
    }

    private static bool RegisterPciDriver(ushort vendor, ushort deviceId, DefenderDeviceCategory category,
        string deviceName, string driverName, string version, string package, bool critical,
        delegate* unmanaged<KernelDevice*, bool> probe,
        delegate* unmanaged<KernelDevice*, bool> start,
        delegate* unmanaged<KernelDevice*, void> stop)
    {
        KernelDriver driver = default;
        driver.Id = (ulong)(s_manager->DriverCount + 1);
        driver.Match = new DriverMatchRule
        {
            VendorId = vendor,
            DeviceId = deviceId,
            MatchMask = 3
        };
        driver.Probe = probe;
        driver.Start = start;
        driver.Stop = stop;
        if (!s_manager->RegisterDriver(&driver)) return false;
        return true;
    }

    private static bool RegisterClassDriver(byte classCode, byte subclass, byte programmingInterface,
        delegate* unmanaged<KernelDevice*, bool> probe,
        delegate* unmanaged<KernelDevice*, bool> start,
        delegate* unmanaged<KernelDevice*, void> stop)
    {
        KernelDriver driver = default;
        driver.Id = (ulong)(s_manager->DriverCount + 1);
        driver.Match = new DriverMatchRule
        {
            ClassCode = classCode,
            Subclass = subclass,
            ProgrammingInterface = programmingInterface,
            MatchMask = 4U | 8U | 16U
        };
        driver.Probe = probe;
        driver.Start = start;
        driver.Stop = stop;
        return s_manager->RegisterDriver(&driver);
    }

    private static void ClassifyPciDevices()
    {
        for (int index = 0; index < s_manager->DeviceCount; index++)
        {
            KernelDevice* device = &s_manager->Devices[index];
            DefenderDeviceMetadata* metadata = &s_metadata[index];
            metadata->Enabled = 1;
            metadata->Trust = DefenderDriverTrust.Unknown;
            metadata->Generation = 1;
            metadata->Category = Classify(device->Pci.ClassCode, device->Pci.Subclass);
            metadata->Problem = DefenderDeviceProblemCode.NoDriver;
            if (device->Pci.VendorId == 0x1AF4 && device->Pci.DeviceId == 0x1042)
            {
                SetBuiltInStorageMetadata(metadata, "VIRTIO MODERN BLOCK DEVICE",
                    "FUSION VIRTIO-BLK MODERN", "2.0.0", "builtin.virtio.modern.block");
            }
            else if (device->Pci.ClassCode == 0x01 && device->Pci.Subclass == 0x08 &&
                device->Pci.ProgrammingInterface == 0x02)
            {
                SetBuiltInStorageMetadata(metadata, "NVM EXPRESS CONTROLLER",
                    "FUSION NVME", "1.0.0", "builtin.nvme");
            }
            else if (device->Pci.ClassCode == 0x01 && device->Pci.Subclass == 0x06 &&
                device->Pci.ProgrammingInterface == 0x01)
            {
                SetBuiltInStorageMetadata(metadata, "AHCI SATA CONTROLLER",
                    "FUSION AHCI", "1.0.0", "builtin.ahci");
            }
            else if (device->Pci.VendorId == 0x1AF4 && device->Pci.DeviceId == 0x1001)
            {
                SetBuiltInStorageMetadata(metadata, "VIRTIO LEGACY BLOCK DEVICE",
                    "FUSION VIRTIO-BLK", "1.0.0", "builtin.virtio.block");
            }
            else if (device->Pci.VendorId == 0x1AF4 &&
                (device->Pci.DeviceId == 0x1041 || device->Pci.DeviceId == 0x1000))
            {
                metadata->Category = DefenderDeviceCategory.Network;
                metadata->Trust = DefenderDriverTrust.BuiltIn;
                CopyLiteral(metadata->Name, 48, device->Pci.DeviceId == 0x1041 ?
                    "VIRTIO MODERN ETHERNET ADAPTER" : "VIRTIO TRANSITIONAL ETHERNET ADAPTER");
                CopyLiteral(metadata->Driver, 40, "FUSION VIRTIO-NET");
                CopyLiteral(metadata->Version, 16, "2.0.0");
                CopyLiteral(metadata->Package, 40, "builtin.virtio.net");
            }
            else if (device->Pci.VendorId == 0x8086 &&
                (device->Pci.DeviceId == 0x100E || device->Pci.DeviceId == 0x100F ||
                 device->Pci.DeviceId == 0x10D3 || device->Pci.DeviceId == 0x10EA ||
                 device->Pci.DeviceId == 0x153A))
            {
                metadata->Category = DefenderDeviceCategory.Network;
                metadata->Trust = DefenderDriverTrust.BuiltIn;
                CopyLiteral(metadata->Name, 48, "INTEL E1000/E1000E GIGABIT ETHERNET");
                CopyLiteral(metadata->Driver, 40, "FUSION E1000/E1000E");
                CopyLiteral(metadata->Version, 16, "1.1.0");
                CopyLiteral(metadata->Package, 40, "builtin.intel.e1000");
            }
            else if (device->Pci.VendorId == Vmxnet3Device.Vendor &&
                device->Pci.DeviceId == Vmxnet3Device.Device)
            {
                metadata->Category = DefenderDeviceCategory.Network;
                metadata->Trust = DefenderDriverTrust.BuiltIn;
                CopyLiteral(metadata->Name, 48, "VMWARE VMXNET3 ETHERNET ADAPTER");
                CopyLiteral(metadata->Driver, 40, "FUSION VMXNET3");
                CopyLiteral(metadata->Version, 16, "1.0.0");
                CopyLiteral(metadata->Package, 40, "builtin.vmware.vmxnet3");
            }
            else if (device->Pci.ClassCode == 0x02 &&
                RealtekRtl8139Device.Supports(&device->Pci))
            {
                SetNetworkMetadata(metadata, "REALTEK RTL8139 ETHERNET", "FUSION RTL8139", "builtin.realtek.rtl8139");
            }
            else if (device->Pci.ClassCode == 0x02 &&
                RealtekRtl8169Device.Supports(&device->Pci))
            {
                SetNetworkMetadata(metadata, "REALTEK RTL8169 GIGABIT", "FUSION RTL8169", "builtin.realtek.rtl8169");
            }
            else if (device->Pci.ClassCode == 0x02 && AmdPcnetDevice.Supports(&device->Pci))
            {
                SetNetworkMetadata(metadata, "AMD PCNET PCI ETHERNET", "FUSION AMD PCNET", "builtin.amd.pcnet");
            }
            else
            {
                CopyPciName(metadata->Name, 48, device->Pci.ClassCode, device->Pci.Subclass);
                CopyLiteral(metadata->Driver, 40, "NO COMPATIBLE DRIVER");
                CopyLiteral(metadata->Version, 16, "-");
                CopyLiteral(metadata->Package, 40, "unbound");
            }
        }
    }

    private static void SetNetworkMetadata(DefenderDeviceMetadata* metadata,
        string name, string driver, string package)
    {
        metadata->Category = DefenderDeviceCategory.Network;
        metadata->Trust = DefenderDriverTrust.BuiltIn;
        CopyLiteral(metadata->Name, 48, name);
        CopyLiteral(metadata->Driver, 40, driver);
        CopyLiteral(metadata->Version, 16, "1.0.0");
        CopyLiteral(metadata->Package, 40, package);
    }

    internal static void NotifyNetworkSelectionChanged()
    {
        if (!s_ready) return;
        UpdateProblems();
        s_generation++;
    }

    private static void SetBuiltInStorageMetadata(DefenderDeviceMetadata* metadata,
        string name, string driver, string version, string package)
    {
        metadata->Category = DefenderDeviceCategory.Storage;
        metadata->Trust = DefenderDriverTrust.BuiltIn;
        metadata->Critical = 1;
        CopyLiteral(metadata->Name, 48, name);
        CopyLiteral(metadata->Driver, 40, driver);
        CopyLiteral(metadata->Version, 16, version);
        CopyLiteral(metadata->Package, 40, package);
    }

    private static bool AddSynthetic(DefenderDeviceCategory category, string name, string driver,
        string version, bool critical)
    {
        if (s_manager->DeviceCount >= DeviceManager.MaximumDevices) return false;
        int index = s_manager->DeviceCount++;
        KernelDevice* device = &s_manager->Devices[index];
        Zero(device, (nuint)sizeof(KernelDevice));
        device->Id = (ulong)(index + 1);
        device->State = DeviceState.Active;
        device->DriverIndex = -1;
        device->Pci.VendorId = 0xFFFF;
        device->Pci.DeviceId = (ushort)(0x8000 + index);
        DefenderDeviceMetadata* metadata = &s_metadata[index];
        metadata->Category = category;
        metadata->Problem = DefenderDeviceProblemCode.None;
        metadata->Trust = DefenderDriverTrust.BuiltIn;
        metadata->Enabled = 1;
        metadata->Critical = critical ? (byte)1 : (byte)0;
        metadata->Synthetic = 1;
        metadata->Generation = 1;
        CopyLiteral(metadata->Name, 48, name);
        CopyLiteral(metadata->Driver, 40, driver);
        CopyLiteral(metadata->Version, 16, version);
        CopyLiteral(metadata->Package, 40, "builtin.platform");
        return true;
    }

    private static void UpdateProblems()
    {
        for (int index = 0; index < s_manager->DeviceCount; index++)
        {
            DefenderDeviceMetadata* metadata = &s_metadata[index];
            KernelDevice* device = &s_manager->Devices[index];
            if (metadata->Enabled == 0) metadata->Problem = DefenderDeviceProblemCode.Disabled;
            else if (metadata->PendingUpdate != 0) metadata->Problem = DefenderDeviceProblemCode.RestartRequired;
            else if (metadata->Synthetic != 0) metadata->Problem = DefenderDeviceProblemCode.None;
            else if (device->State == DeviceState.Active) metadata->Problem = DefenderDeviceProblemCode.None;
            else if (device->State == DeviceState.Failed) metadata->Problem = DefenderDeviceProblemCode.StartFailed;
            else if (metadata->Category == DefenderDeviceCategory.Network &&
                metadata->Trust == DefenderDriverTrust.BuiltIn)
                metadata->Problem = DefenderDeviceProblemCode.Standby;
            else metadata->Problem = DefenderDeviceProblemCode.NoDriver;
        }
    }

    private static DefenderDeviceCategory Classify(byte classCode, byte subclass)
    {
        if (classCode == 0x01) return DefenderDeviceCategory.Storage;
        if (classCode == 0x02) return DefenderDeviceCategory.Network;
        if (classCode == 0x03) return DefenderDeviceCategory.Display;
        if (classCode == 0x04) return DefenderDeviceCategory.Audio;
        if (classCode == 0x0C && subclass == 0x03) return DefenderDeviceCategory.Usb;
        if (classCode == 0x06) return DefenderDeviceCategory.System;
        return DefenderDeviceCategory.Other;
    }

    private static void CopyPciName(byte* destination, int capacity, byte classCode, byte subclass)
    {
        if (classCode == 0x01) CopyLiteral(destination, capacity, "PCI STORAGE CONTROLLER");
        else if (classCode == 0x02) CopyLiteral(destination, capacity, "PCI NETWORK CONTROLLER");
        else if (classCode == 0x03) CopyLiteral(destination, capacity, "PCI DISPLAY CONTROLLER");
        else if (classCode == 0x04) CopyLiteral(destination, capacity, "PCI MULTIMEDIA CONTROLLER");
        else if (classCode == 0x0C && subclass == 0x03) CopyLiteral(destination, capacity, "USB HOST CONTROLLER");
        else CopyLiteral(destination, capacity, "PCI DEVICE");
    }

    [UnmanagedCallersOnly]
    private static bool ProbeVirtioModern(KernelDevice* device) =>
        device != null && device->Pci.VendorId == 0x1AF4 && device->Pci.DeviceId == 0x1042;

    [UnmanagedCallersOnly]
    private static bool StartVirtioModern(KernelDevice* device)
    {
        if (device == null || ModernVirtioBlock.IsReady || !ModernVirtioBlock.Initialize(device)) return false;
        BlockDeviceRegistration registration = default;
        registration.DeviceId = device->Id;
        registration.CapacitySectors = ModernVirtioBlock.CapacitySectors;
        registration.SectorSize = 512;
        registration.Capabilities = BlockDeviceCapabilities.Read | BlockDeviceCapabilities.Write;
        if (ModernVirtioBlock.SupportsFlush)
            registration.Capabilities |= BlockDeviceCapabilities.Flush;
        registration.Transport = BlockDeviceTransport.VirtioModern;
        registration.BootPriority = 70;
        registration.ReadSector = &ModernVirtioBlock.ReadSectorThunk;
        registration.ReadSectors = &ModernVirtioBlock.ReadSectorsThunk;
        registration.WriteSector = &ModernVirtioBlock.WriteSectorThunk;
        registration.Flush = &ModernVirtioBlock.FlushThunk;
        if (BlockDeviceManager.Register(&registration, false)) return true;
        ModernVirtioBlock.Shutdown();
        return false;
    }

    [UnmanagedCallersOnly]
    private static void StopVirtioModern(KernelDevice* device)
    {
        if (device != null) BlockDeviceManager.Unregister(device->Id);
        ModernVirtioBlock.Shutdown();
    }

    [UnmanagedCallersOnly]
    private static bool ProbeAhci(KernelDevice* device) => device != null &&
        device->Pci.ClassCode == 0x01 && device->Pci.Subclass == 0x06 &&
        device->Pci.ProgrammingInterface == 0x01;

    [UnmanagedCallersOnly]
    private static bool StartAhci(KernelDevice* device)
    {
        if (device == null || AhciBlock.IsReady || !AhciBlock.Initialize(device)) return false;
        BlockDeviceRegistration registration = default;
        registration.DeviceId = device->Id;
        registration.CapacitySectors = AhciBlock.CapacitySectors;
        registration.SectorSize = 512;
        registration.Capabilities = BlockDeviceCapabilities.Read | BlockDeviceCapabilities.Write |
            BlockDeviceCapabilities.Flush;
        registration.Transport = BlockDeviceTransport.Ahci;
        registration.BootPriority = 80;
        registration.ReadSector = &AhciBlock.ReadSectorThunk;
        registration.WriteSector = &AhciBlock.WriteSectorThunk;
        registration.Flush = &AhciBlock.FlushThunk;
        if (BlockDeviceManager.Register(&registration, false)) return true;
        AhciBlock.Shutdown();
        return false;
    }

    [UnmanagedCallersOnly]
    private static void StopAhci(KernelDevice* device)
    {
        if (device != null) BlockDeviceManager.Unregister(device->Id);
        AhciBlock.Shutdown();
    }

    [UnmanagedCallersOnly]
    private static bool ProbeNvme(KernelDevice* device) => device != null &&
        device->Pci.ClassCode == 0x01 && device->Pci.Subclass == 0x08 &&
        device->Pci.ProgrammingInterface == 0x02;

    [UnmanagedCallersOnly]
    private static bool StartNvme(KernelDevice* device)
    {
        if (device == null || NvmeBlock.IsReady || !NvmeBlock.Initialize(device)) return false;
        BlockDeviceRegistration registration = default;
        registration.DeviceId = device->Id;
        registration.CapacitySectors = NvmeBlock.CapacitySectors;
        registration.SectorSize = 512;
        registration.Capabilities = BlockDeviceCapabilities.Read | BlockDeviceCapabilities.Write |
            BlockDeviceCapabilities.Flush;
        registration.Transport = BlockDeviceTransport.Nvme;
        registration.BootPriority = 90;
        registration.ReadSector = &NvmeBlock.ReadSectorThunk;
        registration.WriteSector = &NvmeBlock.WriteSectorThunk;
        registration.Flush = &NvmeBlock.FlushThunk;
        if (BlockDeviceManager.Register(&registration, false)) return true;
        NvmeBlock.Shutdown();
        return false;
    }

    [UnmanagedCallersOnly]
    private static void StopNvme(KernelDevice* device)
    {
        if (device != null) BlockDeviceManager.Unregister(device->Id);
        NvmeBlock.Shutdown();
    }

    [UnmanagedCallersOnly]
    private static bool ProbeVirtioBlock(KernelDevice* device) =>
        device != null && device->Pci.VendorId == 0x1AF4 && device->Pci.DeviceId == 0x1001;

    [UnmanagedCallersOnly]
    private static bool StartVirtioBlock(KernelDevice* device)
    {
        if (device == null || !VirtioLegacyBlock.Initialize(device)) return false;
        if (BlockDeviceManager.RegisterVirtioLegacy(device->Id)) return true;
        VirtioLegacyBlock.Shutdown();
        return false;
    }

    [UnmanagedCallersOnly]
    private static void StopVirtioBlock(KernelDevice* device)
    {
        if (device != null)
            BlockDeviceManager.Unregister(device->Id);
        VirtioLegacyBlock.Shutdown();
    }

    [UnmanagedCallersOnly]
    private static bool ProbeVirtioNet(KernelDevice* device) =>
        device != null && device->Pci.VendorId == 0x1AF4 &&
        (device->Pci.DeviceId == 0x1041 || device->Pci.DeviceId == 0x1000);

    [UnmanagedCallersOnly]
    private static bool StartVirtioNet(KernelDevice* device) => VirtioNetDevice.Initialize(device);

    [UnmanagedCallersOnly]
    private static void StopVirtioNet(KernelDevice* device) => VirtioNetDevice.Shutdown();

    [UnmanagedCallersOnly]
    private static bool ProbeVmxnet3(KernelDevice* device) =>
        device != null && device->Pci.VendorId == Vmxnet3Device.Vendor &&
        device->Pci.DeviceId == Vmxnet3Device.Device;

    [UnmanagedCallersOnly]
    private static bool StartVmxnet3(KernelDevice* device) => Vmxnet3Device.Initialize(device);

    [UnmanagedCallersOnly]
    private static void StopVmxnet3(KernelDevice* device) => Vmxnet3Device.Shutdown();

    [UnmanagedCallersOnly]
    private static bool ProbeRtl8139(KernelDevice* device) =>
        device != null && RealtekRtl8139Device.Supports(&device->Pci);

    [UnmanagedCallersOnly]
    private static bool StartRtl8139(KernelDevice* device) => RealtekRtl8139Device.Initialize(device);

    [UnmanagedCallersOnly]
    private static void StopRtl8139(KernelDevice* device) => RealtekRtl8139Device.Shutdown();

    [UnmanagedCallersOnly]
    private static bool ProbeRtl8169(KernelDevice* device) =>
        device != null && RealtekRtl8169Device.Supports(&device->Pci);

    [UnmanagedCallersOnly]
    private static bool StartRtl8169(KernelDevice* device) => RealtekRtl8169Device.Initialize(device);

    [UnmanagedCallersOnly]
    private static void StopRtl8169(KernelDevice* device) => RealtekRtl8169Device.Shutdown();

    [UnmanagedCallersOnly]
    private static bool ProbePcnet(KernelDevice* device) =>
        device != null && AmdPcnetDevice.Supports(&device->Pci);

    [UnmanagedCallersOnly]
    private static bool StartPcnet(KernelDevice* device) => AmdPcnetDevice.Initialize(device);

    [UnmanagedCallersOnly]
    private static void StopPcnet(KernelDevice* device) => AmdPcnetDevice.Shutdown();

    [UnmanagedCallersOnly]
    private static bool ProbeE1000(KernelDevice* device) =>
        device != null && device->Pci.VendorId == 0x8086 &&
        (device->Pci.DeviceId == 0x100E || device->Pci.DeviceId == 0x100F ||
         device->Pci.DeviceId == 0x10D3 || device->Pci.DeviceId == 0x10EA ||
         device->Pci.DeviceId == 0x153A);

    [UnmanagedCallersOnly]
    private static bool StartE1000(KernelDevice* device) => E1000NetworkDevice.Initialize(device);

    [UnmanagedCallersOnly]
    private static void StopE1000(KernelDevice* device) => E1000NetworkDevice.Shutdown();

    private static bool StartsWith(byte* data, int length, string literal)
    {
        if (data == null || literal == null) return false;
        fixed (char* text = literal)
        {
            int literalLength = *(int*)((byte*)text - sizeof(int));
            if (literalLength > length) return false;
            for (int index = 0; index < literalLength; index++)
                if (data[index] != (byte)text[index]) return false;
            return true;
        }
    }

    private static void CopyLiteral(byte* destination, int capacity, string text)
    {
        if (destination == null || capacity <= 0) return;
        int copied = PlatformText.Copy(destination, capacity, text);
        for (int index = copied; index < capacity; index++) destination[index] = 0;
    }

    private static void CopyFixed(byte* destination, int destinationCapacity, byte* source, int sourceCapacity)
    {
        if (destination == null || source == null) return;
        int length = PlatformText.Length(source, sourceCapacity);
        if (length >= destinationCapacity) length = destinationCapacity - 1;
        for (int index = 0; index < length; index++) destination[index] = source[index];
        for (int index = length; index < destinationCapacity; index++) destination[index] = 0;
    }

    private static void Zero(void* destination, nuint length)
    {
        byte* bytes = (byte*)destination;
        for (nuint index = 0; index < length; index++) bytes[index] = 0;
    }
}

internal enum DefenderPartitionKind : byte
{
    Unknown = 0,
    EfiSystem = 1,
    Fat32 = 2,
    Ext4 = 3,
    Apfs = 4,
    LinuxFilesystem = 5,
    MicrosoftBasic = 6,
    Unallocated = 7,
    Iso9660 = 8,
    SquashFs = 9,
    Erofs = 10
}

internal enum DefenderPartitionHealth : byte
{
    Unknown = 0,
    Healthy = 1,
    ReadOnly = 2,
    Unformatted = 3,
    Unsupported = 4,
    Corrupt = 5,
    Mounted = 6,
    System = 7
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderPartitionSnapshot
{
    internal int Index;
    internal DefenderPartitionKind Kind;
    internal DefenderPartitionHealth Health;
    internal byte Mounted;
    internal byte SystemPartition;
    internal byte ReadOnly;
    internal byte Reserved;
    internal ulong FirstLba;
    internal ulong LastLba;
    internal ulong SectorCount;
    internal ulong SizeBytes;
    internal fixed byte Name[48];
    internal fixed byte FileSystem[16];
}

internal static unsafe class PartitionManagerRuntime
{
    internal const int MaximumPartitions = 128;
    private const int SectorSize = 512;
    private const int MaximumEntryBytes = 32768;
    private static DefenderPartitionSnapshot* s_partitions;
    private static int s_count;
    private static bool s_primaryValid;
    private static bool s_backupValid;
    private static ulong s_generation;
    private static ulong s_primaryHeaderLba;
    private static ulong s_backupHeaderLba;
    private static ulong s_firstUsable;
    private static ulong s_lastUsable;
    private static ulong s_entryLba;
    private static ulong s_backupEntryLba;
    private static uint s_entryCount;
    private static uint s_entrySize;
    private static ulong s_diskGuidLow;
    private static ulong s_diskGuidHigh;
    private static KernelMutex s_transactionMutex;

    internal static int Count => s_count;
    internal static bool PrimaryValid => s_primaryValid;
    internal static bool BackupValid => s_backupValid;
    internal static ulong Generation => s_generation;
    internal static ulong DiskSectors => BlockDeviceManager.PrimaryCapacitySectors;
    internal static bool Ready => s_partitions != null && BlockDeviceManager.PrimaryReady;

    internal static bool Initialize()
    {
        if (s_partitions == null)
        {
            s_partitions = (DefenderPartitionSnapshot*)Kernel.AllocateKernelMemory(
                (nuint)(sizeof(DefenderPartitionSnapshot) * MaximumPartitions), 16);
            if (s_partitions == null) return false;
        }
        return Scan();
    }

    internal static bool Scan()
    {
        if (s_partitions == null || !BlockDeviceManager.PrimaryReady) return false;
        Zero(s_partitions, (nuint)(sizeof(DefenderPartitionSnapshot) * MaximumPartitions));
        if (!MountManager.BeginInventory()) return false;
        s_count = 0;
        s_primaryValid = false;
        s_backupValid = false;
        ulong capacity = BlockDeviceManager.PrimaryCapacitySectors;
        if (capacity < 34) return AbortScan();

        byte* primary = stackalloc byte[SectorSize];
        byte* backup = stackalloc byte[SectorSize];
        if (!BlockDeviceManager.ReadPrimarySector(1, primary)) return AbortScan();

        ulong primaryEntries = 0, primaryAlternate = 0, primaryFirst = 0, primaryLast = 0;
        uint primaryCount = 0, primarySize = 0;
        ulong primaryGuidLow = 0, primaryGuidHigh = 0;
        bool primaryHeaderValid = ValidateHeader(primary, 1, out primaryEntries, out primaryCount, out primarySize,
            out primaryAlternate, out primaryFirst, out primaryLast, out primaryGuidLow, out primaryGuidHigh);

        ulong backupHeaderLba = primaryHeaderValid ? primaryAlternate : capacity - 1;
        ulong backupEntries = 0, backupAlternate = 0, backupFirst = 0, backupLast = 0;
        uint backupCount = 0, backupSize = 0;
        ulong backupGuidLow = 0, backupGuidHigh = 0;
        bool backupHeaderValid = backupHeaderLba < capacity &&
            BlockDeviceManager.ReadPrimarySector(backupHeaderLba, backup) &&
            ValidateHeader(backup, backupHeaderLba, out backupEntries, out backupCount, out backupSize,
                out backupAlternate, out backupFirst, out backupLast, out backupGuidLow, out backupGuidHigh);

        if (primaryHeaderValid && backupHeaderValid &&
            (primaryAlternate != backupHeaderLba || backupAlternate != 1 ||
             primaryCount != backupCount || primarySize != backupSize ||
             primaryFirst != backupFirst || primaryLast != backupLast ||
             primaryGuidLow != backupGuidLow || primaryGuidHigh != backupGuidHigh))
            backupHeaderValid = false;

        uint candidateCount = primaryHeaderValid ? primaryCount : backupCount;
        uint candidateSize = primaryHeaderValid ? primarySize : backupSize;
        if ((!primaryHeaderValid && !backupHeaderValid) || candidateCount == 0 || candidateSize == 0) return AbortScan();
        ulong totalEntryBytes = (ulong)candidateCount * candidateSize;
        if (totalEntryBytes == 0 || totalEntryBytes > MaximumEntryBytes) return AbortScan();
        int entryBytes = (int)totalEntryBytes;
        byte* entries = (byte*)Kernel.AllocateKernelMemory((nuint)entryBytes, 16);
        if (entries == null) return AbortScan();

        if (primaryHeaderValid)
            s_primaryValid = ReadBytes(primaryEntries, entries, entryBytes) &&
                Crc32(entries, entryBytes) == Read32(primary + 88);
        if (backupHeaderValid)
            s_backupValid = ReadBytes(backupEntries, entries, entryBytes) &&
                Crc32(entries, entryBytes) == Read32(backup + 88);
        if (!s_primaryValid && !s_backupValid)
        {
            Kernel.FreeKernelMemory(entries);
            return AbortScan();
        }

        bool usePrimary = s_primaryValid;
        byte* selectedHeader = usePrimary ? primary : backup;
        ulong selectedEntries = usePrimary ? primaryEntries : backupEntries;
        if (!ReadBytes(selectedEntries, entries, entryBytes) ||
            Crc32(entries, entryBytes) != Read32(selectedHeader + 88))
        {
            Kernel.FreeKernelMemory(entries);
            return AbortScan();
        }

        s_primaryHeaderLba = 1;
        s_backupHeaderLba = usePrimary ? primaryAlternate : backupHeaderLba;
        s_firstUsable = usePrimary ? primaryFirst : backupFirst;
        s_lastUsable = usePrimary ? primaryLast : backupLast;
        s_entryCount = candidateCount;
        s_entrySize = candidateSize;
        s_diskGuidLow = usePrimary ? primaryGuidLow : backupGuidLow;
        s_diskGuidHigh = usePrimary ? primaryGuidHigh : backupGuidHigh;
        ulong entrySectors = (totalEntryBytes + SectorSize - 1) / SectorSize;
        if (s_firstUsable <= entrySectors || s_backupHeaderLba <= entrySectors)
        {
            Kernel.FreeKernelMemory(entries);
            return AbortScan();
        }
        // Preserve the entry-array LBAs from the headers that actually passed
        // validation. Only reconstruct a missing mirror from GPT geometry.
        s_entryLba = s_primaryValid ? primaryEntries : s_firstUsable - entrySectors;
        s_backupEntryLba = s_backupValid ? backupEntries : s_backupHeaderLba - entrySectors;

        byte* alias = stackalloc byte[32];
        for (uint index = 0; index < s_entryCount && s_count < MaximumPartitions; index++)
        {
            byte* entry = entries + index * s_entrySize;
            if (IsZero(entry, 16)) continue;
            ulong first = Read64(entry + 32);
            ulong last = Read64(entry + 40);
            if (first < s_firstUsable || last < first || last > s_lastUsable) continue;
            DefenderPartitionSnapshot* snapshot = &s_partitions[s_count++];
            *snapshot = default;
            snapshot->Index = (int)index;
            snapshot->FirstLba = first;
            snapshot->LastLba = last;
            snapshot->SectorCount = last - first + 1;
            snapshot->SizeBytes = snapshot->SectorCount * SectorSize;
            CopyUtf16Name(snapshot->Name, 48, entry + 56, (int)s_entrySize - 56);
            snapshot->Kind = RecognizeType(entry);
            if (snapshot->Kind == DefenderPartitionKind.EfiSystem)
            {
                snapshot->SystemPartition = 1;
                snapshot->Health = DefenderPartitionHealth.System;
            }
            ProbeFilesystem(snapshot);
            if (snapshot->Kind == DefenderPartitionKind.EfiSystem ||
                snapshot->FirstLba == StorageStack.SystemPartitionStart)
            {
                snapshot->SystemPartition = 1;
                if (snapshot->Mounted != 0) snapshot->Health = DefenderPartitionHealth.System;
            }
            int aliasLength = PlatformText.Copy(alias, 32,
                snapshot->Kind == DefenderPartitionKind.Ext4 ? "EXT4" :
                snapshot->Kind == DefenderPartitionKind.Apfs ? "APFS" :
                snapshot->Kind == DefenderPartitionKind.Iso9660 ? "ISO9660" :
                snapshot->Kind == DefenderPartitionKind.SquashFs ? "SQUASHFS" :
                snapshot->Kind == DefenderPartitionKind.Erofs ? "EROFS" :
                snapshot->Kind == DefenderPartitionKind.EfiSystem ? "SYSTEM" : "VOLUME");
            MountManager.RegisterPartition(BlockDeviceManager.PrimaryDeviceId, snapshot->Index,
                snapshot->FirstLba, snapshot->SectorCount, snapshot->Kind,
                snapshot->ReadOnly != 0, snapshot->SystemPartition != 0, alias, aliasLength);
        }
        Kernel.FreeKernelMemory(entries);
        MountManager.EndInventory(BlockDeviceManager.PrimaryDeviceId);
        s_generation++;
        return true;
    }

    private static bool AbortScan()
    {
        MountManager.AbortInventory();
        return false;
    }

    internal static bool GetSnapshot(int index, DefenderPartitionSnapshot* destination)
    {
        if (destination == null || index < 0 || index >= s_count) return false;
        *destination = s_partitions[index];
        return true;
    }

    internal static int FindFirst(DefenderPartitionKind kind)
    {
        for (int index = 0; index < s_count; index++)
            if (s_partitions[index].Kind == kind) return index;
        return -1;
    }

    internal static bool MountReadOnly(int index)
    {
        if (index < 0 || index >= s_count) return false;
        DefenderPartitionSnapshot* partition = &s_partitions[index];
        bool mounted = false;
        if (partition->Kind == DefenderPartitionKind.Ext4)
            mounted = Ext4FileSystem.Mount(partition->FirstLba, partition->SectorCount);
        else if (partition->Kind == DefenderPartitionKind.Apfs)
            mounted = ApfsReadOnlyFileSystem.Mount(partition->FirstLba, partition->SectorCount);
        else if (partition->Kind == DefenderPartitionKind.Iso9660)
            mounted = Iso9660FileSystem.Mount(partition->FirstLba, partition->SectorCount);
        else if (partition->Kind == DefenderPartitionKind.SquashFs)
            mounted = LinuxImageReadOnlyFileSystem.Mount(partition->FirstLba, partition->SectorCount, LinuxImageFormat.SquashFs);
        else if (partition->Kind == DefenderPartitionKind.Erofs)
            mounted = LinuxImageReadOnlyFileSystem.Mount(partition->FirstLba, partition->SectorCount, LinuxImageFormat.Erofs);
        if (mounted)
        {
            partition->Mounted = 1;
            partition->ReadOnly = 1;
            partition->Health = DefenderPartitionHealth.Mounted;
            MountManager.MarkMounted(BlockDeviceManager.PrimaryDeviceId, partition->FirstLba, true);
            s_generation++;
            Kernel.PostSystemNotification("VOLUMED", "READ-ONLY VOLUME MOUNTED",
                partition->Kind == DefenderPartitionKind.Ext4 ? "EXT4 IS AVAILABLE AT EXT4/" :
                partition->Kind == DefenderPartitionKind.Apfs ? "APFS CONTAINER INVENTORY IS AVAILABLE AT APFS/" :
                partition->Kind == DefenderPartitionKind.Iso9660 ? "ISO 9660/JOLIET IS AVAILABLE AT ISO9660/" :
                partition->Kind == DefenderPartitionKind.SquashFs ? "SQUASHFS INVENTORY IS AVAILABLE AT SQUASHFS/" :
                "EROFS INVENTORY IS AVAILABLE AT EROFS/", false);
        }
        return mounted;
    }

    internal static bool RepairMirroredGpt()
    {
        if (!Ready || (!s_primaryValid && !s_backupValid)) return false;
        if (s_primaryValid && s_backupValid) return true;
        s_transactionMutex.Acquire();
        bool result = RewriteMirrors(null, -1, false, DefenderPartitionKind.Unknown);
        s_transactionMutex.Release();
        if (result)
        {
            Scan();
            Kernel.PostSystemNotification("VOLUMED", "GPT MIRROR REPAIRED",
                "PRIMARY AND BACKUP GPT METADATA WERE REWRITTEN TRANSACTIONALLY", false);
        }
        return result;
    }

    internal static bool DeletePartition(int selected)
    {
        if (!Ready || !s_primaryValid || !s_backupValid || selected < 0 || selected >= s_count) return false;
        DefenderPartitionSnapshot* partition = &s_partitions[selected];
        if (partition->SystemPartition != 0 || partition->Mounted != 0) return false;
        s_transactionMutex.Acquire();
        bool result = RewriteMirrors(partition, partition->Index, true, DefenderPartitionKind.Unknown);
        s_transactionMutex.Release();
        if (result)
        {
            Scan();
            Kernel.PostSystemNotification("VOLUMED", "PARTITION DELETED",
                "THE SELECTED UNMOUNTED NONSYSTEM GPT ENTRY WAS REMOVED", false);
        }
        return result;
    }

    internal static bool CreatePartition(DefenderPartitionKind kind)
    {
        if (!Ready || !s_primaryValid || !s_backupValid ||
            (kind != DefenderPartitionKind.Ext4 && kind != DefenderPartitionKind.Apfs &&
            kind != DefenderPartitionKind.MicrosoftBasic)) return false;
        s_transactionMutex.Acquire();
        bool result = RewriteMirrors(null, -1, false, kind);
        s_transactionMutex.Release();
        if (result)
        {
            Scan();
            Kernel.PostSystemNotification("VOLUMED", "PARTITION ENTRY CREATED",
                kind == DefenderPartitionKind.Ext4 ? "AN UNFORMATTED LINUX FILESYSTEM-TYPE PARTITION WAS CREATED" :
                kind == DefenderPartitionKind.Apfs ? "AN UNFORMATTED APFS-TYPE PARTITION WAS CREATED" :
                "AN UNFORMATTED BASIC DATA PARTITION WAS CREATED", false);
        }
        return result;
    }

    private static bool RewriteMirrors(DefenderPartitionSnapshot* target, int targetEntry,
        bool delete, DefenderPartitionKind createKind)
    {
        if (!BlockDeviceManager.PrimarySupportsFlush) return false;
        byte* sourceHeader = stackalloc byte[SectorSize];
        ulong sourceHeaderLba = s_primaryValid ? s_primaryHeaderLba : s_backupHeaderLba;
        ulong sourceEntryLba = s_primaryValid ? s_entryLba : s_backupEntryLba;
        if (!BlockDeviceManager.ReadPrimarySector(sourceHeaderLba, sourceHeader)) return false;
        int entryBytes = checked((int)(s_entryCount * s_entrySize));
        if (entryBytes <= 0 || entryBytes > MaximumEntryBytes) return false;
        byte* entries = (byte*)Kernel.AllocateKernelMemory((nuint)entryBytes, 16);
        byte* original = (byte*)Kernel.AllocateKernelMemory((nuint)entryBytes, 16);
        if (entries == null || original == null)
        {
            if (entries != null) Kernel.FreeKernelMemory(entries);
            if (original != null) Kernel.FreeKernelMemory(original);
            return false;
        }
        if (!ReadBytes(sourceEntryLba, entries, entryBytes))
        {
            Kernel.FreeKernelMemory(entries); Kernel.FreeKernelMemory(original); return false;
        }
        Copy(original, entries, entryBytes);
        bool changed = false;
        if (delete)
        {
            if (targetEntry < 0 || (uint)targetEntry >= s_entryCount) goto cleanup;
            Zero(entries + targetEntry * s_entrySize, s_entrySize);
            changed = true;
        }
        else if (createKind != DefenderPartitionKind.Unknown)
        {
            int freeEntry = FindFreeEntry(entries);
            if (freeEntry < 0) goto cleanup;
            ulong start, end;
            if (!FindLargestFreeRange(out start, out end)) goto cleanup;
            const ulong alignment = 2048;
            start = AlignUp(start, alignment);
            end = AlignDown(end + 1, alignment) - 1;
            if (end <= start || end - start + 1 < 32768) goto cleanup;
            byte* entry = entries + freeEntry * s_entrySize;
            Zero(entry, s_entrySize);
            WriteTypeGuid(entry, createKind);
            if (!FillRandom(entry + 16, 16)) goto cleanup;
            Write64(entry + 32, start);
            Write64(entry + 40, end);
            WritePartitionName(entry + 56, (int)s_entrySize - 56,
                createKind == DefenderPartitionKind.Ext4 ? "FUSION EXT4" :
                createKind == DefenderPartitionKind.Apfs ? "FUSION APFS" : "FUSION DATA");
            changed = true;
        }
        if (!changed && s_backupValid) goto cleanup;

        uint entriesCrc = Crc32(entries, entryBytes);
        byte* primaryHeader = stackalloc byte[SectorSize];
        byte* backupHeader = stackalloc byte[SectorSize];
        Copy(primaryHeader, sourceHeader, SectorSize);
        Copy(backupHeader, sourceHeader, SectorSize);

        Write64(primaryHeader + 24, s_primaryHeaderLba);
        Write64(primaryHeader + 32, s_backupHeaderLba);
        Write64(primaryHeader + 72, s_entryLba);
        Write32(primaryHeader + 88, entriesCrc);
        Write32(primaryHeader + 16, 0);
        Write32(primaryHeader + 16, Crc32(primaryHeader, (int)Read32(primaryHeader + 12)));

        Write64(backupHeader + 24, s_backupHeaderLba);
        Write64(backupHeader + 32, s_primaryHeaderLba);
        Write64(backupHeader + 72, s_backupEntryLba);
        Write32(backupHeader + 88, entriesCrc);
        Write32(backupHeader + 16, 0);
        Write32(backupHeader + 16, Crc32(backupHeader, (int)Read32(backupHeader + 12)));

        // Backup-first commit with explicit durability barriers. Destructive
        // GPT operations fail closed when the block device cannot flush.
        if (!WriteBytes(s_backupEntryLba, entries, entryBytes)) goto rollback;
        if (!BlockDeviceManager.FlushPrimary()) goto rollback;
        if (!BlockDeviceManager.WritePrimarySector(s_backupHeaderLba, backupHeader)) goto rollback;
        if (!BlockDeviceManager.FlushPrimary()) goto rollback;
        if (!WriteBytes(s_entryLba, entries, entryBytes)) goto rollback;
        if (!BlockDeviceManager.FlushPrimary()) goto rollback;
        if (!BlockDeviceManager.WritePrimarySector(s_primaryHeaderLba, primaryHeader)) goto rollback;
        if (!BlockDeviceManager.FlushPrimary()) goto rollback;
        Kernel.FreeKernelMemory(entries); Kernel.FreeKernelMemory(original);
        return true;

    rollback:
        if (s_primaryValid) WriteBytes(s_entryLba, original, entryBytes);
        else WriteBytes(s_backupEntryLba, original, entryBytes);
        BlockDeviceManager.FlushPrimary();
    cleanup:
        Kernel.FreeKernelMemory(entries); Kernel.FreeKernelMemory(original);
        return false;
    }

    private static int FindFreeEntry(byte* entries)
    {
        for (uint index = 0; index < s_entryCount; index++)
            if (IsZero(entries + index * s_entrySize, 16)) return (int)index;
        return -1;
    }

    private static bool FindLargestFreeRange(out ulong start, out ulong end)
    {
        start = 0; end = 0;
        ulong best = 0;
        ulong cursor = s_firstUsable;
        for (int pass = 0; pass <= s_count; pass++)
        {
            ulong nearestStart = s_lastUsable + 1;
            ulong nearestEnd = s_lastUsable;
            for (int index = 0; index < s_count; index++)
            {
                DefenderPartitionSnapshot* partition = &s_partitions[index];
                if (partition->FirstLba >= cursor && partition->FirstLba < nearestStart)
                {
                    nearestStart = partition->FirstLba;
                    nearestEnd = partition->LastLba;
                }
            }
            if (nearestStart > cursor)
            {
                ulong length = nearestStart - cursor;
                if (length > best) { best = length; start = cursor; end = nearestStart - 1; }
            }
            if (nearestStart > s_lastUsable) break;
            if (nearestEnd == ulong.MaxValue) break;
            cursor = nearestEnd + 1;
            if (cursor > s_lastUsable) break;
        }
        if (cursor <= s_lastUsable)
        {
            ulong length = s_lastUsable - cursor + 1;
            if (length > best) { best = length; start = cursor; end = s_lastUsable; }
        }
        return best >= 32768;
    }

    private static bool ValidateHeader(byte* header, ulong expectedLba, out ulong entriesLba,
        out uint entryCount, out uint entrySize, out ulong backupLba, out ulong firstUsable,
        out ulong lastUsable, out ulong guidLow, out ulong guidHigh)
    {
        entriesLba = 0; entryCount = 0; entrySize = 0; backupLba = 0;
        firstUsable = 0; lastUsable = 0; guidLow = 0; guidHigh = 0;
        if (Read64(header) != 0x5452415020494645UL) return false;
        uint headerSize = Read32(header + 12);
        if (headerSize < 92 || headerSize > SectorSize) return false;
        if (Read64(header + 24) != expectedLba) return false;
        uint expectedCrc = Read32(header + 16);
        byte* copy = stackalloc byte[SectorSize];
        Copy(copy, header, SectorSize);
        Write32(copy + 16, 0);
        if (Crc32(copy, (int)headerSize) != expectedCrc) return false;
        backupLba = Read64(header + 32);
        firstUsable = Read64(header + 40);
        lastUsable = Read64(header + 48);
        guidLow = Read64(header + 56);
        guidHigh = Read64(header + 64);
        entriesLba = Read64(header + 72);
        entryCount = Read32(header + 80);
        entrySize = Read32(header + 84);
        if (backupLba >= BlockDeviceManager.PrimaryCapacitySectors || firstUsable > lastUsable ||
            lastUsable >= BlockDeviceManager.PrimaryCapacitySectors || entriesLba == 0 ||
            entryCount == 0 || entryCount > MaximumPartitions || entrySize < 128 || entrySize > 256 ||
            (entrySize & 7) != 0) return false;
        ulong bytes = (ulong)entryCount * entrySize;
        ulong sectors = (bytes + SectorSize - 1) / SectorSize;
        return entriesLba < BlockDeviceManager.PrimaryCapacitySectors &&
            sectors <= BlockDeviceManager.PrimaryCapacitySectors - entriesLba;
    }

    private static DefenderPartitionKind RecognizeType(byte* entry)
    {
        if (GuidEquals(entry, 0xC12A7328U, 0xF81F, 0x11D2, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B))
            return DefenderPartitionKind.EfiSystem;
        if (GuidEquals(entry, 0x0FC63DAFU, 0x8483, 0x4772, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4))
            return DefenderPartitionKind.LinuxFilesystem;
        if (GuidEquals(entry, 0x7C3457EFU, 0x0000, 0x11AA, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC))
            return DefenderPartitionKind.Apfs;
        if (GuidEquals(entry, 0xEBD0A0A2U, 0xB9E5, 0x4433, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7))
            return DefenderPartitionKind.MicrosoftBasic;
        return DefenderPartitionKind.Unknown;
    }

    private static void ProbeFilesystem(DefenderPartitionSnapshot* snapshot)
    {
        byte* sector = stackalloc byte[SectorSize];
        if (!BlockDeviceManager.ReadPrimarySector(snapshot->FirstLba, sector))
        {
            snapshot->Health = DefenderPartitionHealth.Corrupt;
            CopyLiteral(snapshot->FileSystem, 16, "I/O ERROR");
            return;
        }
        if (sector[510] == 0x55 && sector[511] == 0xAA && Read16(sector + 11) == 512 &&
            (sector[82] == 'F' || sector[54] == 'F'))
        {
            snapshot->Kind = DefenderPartitionKind.Fat32;
            snapshot->Health = DefenderPartitionHealth.Healthy;
            CopyLiteral(snapshot->FileSystem, 16, "FAT32");
            if (Fat32FileSystem.IsMounted && snapshot->FirstLba == StorageStack.SystemPartitionStart)
            {
                snapshot->Mounted = 1;
                snapshot->SystemPartition = 1;
                snapshot->Health = DefenderPartitionHealth.System;
            }
            return;
        }
        if (snapshot->SectorCount > 4 && BlockDeviceManager.ReadPrimarySector(snapshot->FirstLba + 2, sector) &&
            Read16(sector + 56) == 0xEF53)
        {
            snapshot->Kind = DefenderPartitionKind.Ext4;
            snapshot->ReadOnly = 1;
            snapshot->Health = DefenderPartitionHealth.ReadOnly;
            CopyLiteral(snapshot->FileSystem, 16, "EXT4");
            return;
        }
        if (BlockDeviceManager.ReadPrimarySector(snapshot->FirstLba, sector) && Read32(sector + 32) == 0x4253584EU)
        {
            snapshot->Kind = DefenderPartitionKind.Apfs;
            snapshot->ReadOnly = 1;
            snapshot->Health = DefenderPartitionHealth.ReadOnly;
            CopyLiteral(snapshot->FileSystem, 16, "APFS");
            return;
        }
        if (snapshot->SectorCount > 68 && BlockDeviceManager.ReadPrimarySector(snapshot->FirstLba + 64, sector) &&
            sector[0] >= 1 && sector[0] <= 2 && sector[1] == 'C' && sector[2] == 'D' &&
            sector[3] == '0' && sector[4] == '0' && sector[5] == '1' && sector[6] == 1)
        {
            snapshot->Kind = DefenderPartitionKind.Iso9660;
            snapshot->ReadOnly = 1;
            snapshot->Health = DefenderPartitionHealth.ReadOnly;
            CopyLiteral(snapshot->FileSystem, 16, "ISO9660");
            return;
        }
        if (BlockDeviceManager.ReadPrimarySector(snapshot->FirstLba, sector) && Read32(sector) == 0x73717368U)
        {
            snapshot->Kind = DefenderPartitionKind.SquashFs;
            snapshot->ReadOnly = 1;
            snapshot->Health = DefenderPartitionHealth.ReadOnly;
            CopyLiteral(snapshot->FileSystem, 16, "SQUASHFS");
            return;
        }
        if (snapshot->SectorCount > 4 && BlockDeviceManager.ReadPrimarySector(snapshot->FirstLba + 2, sector) &&
            Read32(sector) == 0xE0F5E1E2U)
        {
            snapshot->Kind = DefenderPartitionKind.Erofs;
            snapshot->ReadOnly = 1;
            snapshot->Health = DefenderPartitionHealth.ReadOnly;
            CopyLiteral(snapshot->FileSystem, 16, "EROFS");
            return;
        }
        snapshot->Health = DefenderPartitionHealth.Unformatted;
        CopyLiteral(snapshot->FileSystem, 16, "UNFORMATTED");
    }

    private static void WriteTypeGuid(byte* destination, DefenderPartitionKind kind)
    {
        if (kind == DefenderPartitionKind.Ext4)
            WriteGuid(destination, 0x0FC63DAFU, 0x8483, 0x4772, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4);
        else if (kind == DefenderPartitionKind.Apfs)
            WriteGuid(destination, 0x7C3457EFU, 0x0000, 0x11AA, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC);
        else
            WriteGuid(destination, 0xEBD0A0A2U, 0xB9E5, 0x4433, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7);
    }

    private static bool FillRandom(byte* destination, int length)
    {
        if (destination == null || length <= 0 || !CryptographicEntropy.Ready) return false;
        return CryptographicEntropy.Fill(destination, (nuint)length);
    }

    private static bool ReadBytes(ulong firstLba, byte* destination, int length)
    {
        byte* sector = stackalloc byte[SectorSize];
        int position = 0;
        ulong lba = firstLba;
        while (position < length)
        {
            if (!BlockDeviceManager.ReadPrimarySector(lba++, sector)) return false;
            int take = length - position;
            if (take > SectorSize) take = SectorSize;
            Copy(destination + position, sector, take);
            position += take;
        }
        return true;
    }

    private static bool WriteBytes(ulong firstLba, byte* source, int length)
    {
        byte* sector = stackalloc byte[SectorSize];
        int position = 0;
        ulong lba = firstLba;
        while (position < length)
        {
            int take = length - position;
            if (take > SectorSize) take = SectorSize;
            Zero(sector, SectorSize);
            Copy(sector, source + position, take);
            if (!BlockDeviceManager.WritePrimarySector(lba++, sector)) return false;
            position += take;
        }
        return true;
    }

    private static uint Crc32(byte* data, int length)
    {
        uint crc = 0xFFFFFFFFU;
        for (int index = 0; index < length; index++)
        {
            crc ^= data[index];
            for (int bit = 0; bit < 8; bit++)
                crc = (crc >> 1) ^ (0xEDB88320U & (uint)-(int)(crc & 1));
        }
        return ~crc;
    }

    private static bool GuidEquals(byte* value, uint a, ushort b, ushort c,
        byte d0, byte d1, byte d2, byte d3, byte d4, byte d5, byte d6, byte d7)
    {
        return Read32(value) == a && Read16(value + 4) == b && Read16(value + 6) == c &&
            value[8] == d0 && value[9] == d1 && value[10] == d2 && value[11] == d3 &&
            value[12] == d4 && value[13] == d5 && value[14] == d6 && value[15] == d7;
    }

    private static void WriteGuid(byte* value, uint a, ushort b, ushort c,
        byte d0, byte d1, byte d2, byte d3, byte d4, byte d5, byte d6, byte d7)
    {
        Write32(value, a); Write16(value + 4, b); Write16(value + 6, c);
        value[8] = d0; value[9] = d1; value[10] = d2; value[11] = d3;
        value[12] = d4; value[13] = d5; value[14] = d6; value[15] = d7;
    }

    private static void WritePartitionName(byte* destination, int capacity, string name)
    {
        Zero(destination, (nuint)capacity);
        fixed (char* text = name)
        {
            int length = *(int*)((byte*)text - sizeof(int));
            int characters = capacity / 2;
            if (length > characters) length = characters;
            for (int index = 0; index < length; index++) Write16(destination + index * 2, text[index]);
        }
    }

    private static void CopyUtf16Name(byte* destination, int capacity, byte* source, int sourceBytes)
    {
        int limit = sourceBytes / 2;
        int position = 0;
        for (int index = 0; index < limit && position < capacity - 1; index++)
        {
            ushort value = Read16(source + index * 2);
            if (value == 0) break;
            destination[position++] = value >= 0x20 && value <= 0x7E ? (byte)value : (byte)'?';
        }
        destination[position] = 0;
        if (position == 0) CopyLiteral(destination, capacity, "UNNAMED");
    }

    private static bool IsZero(byte* value, int length)
    {
        for (int index = 0; index < length; index++) if (value[index] != 0) return false;
        return true;
    }

    private static ulong AlignUp(ulong value, ulong alignment) =>
        (value + alignment - 1) & ~(alignment - 1);
    private static ulong AlignDown(ulong value, ulong alignment) => value & ~(alignment - 1);
    private static ushort Read16(byte* p) => (ushort)(p[0] | p[1] << 8);
    private static uint Read32(byte* p) => (uint)(p[0] | p[1] << 8 | p[2] << 16 | p[3] << 24);
    private static ulong Read64(byte* p) => Read32(p) | ((ulong)Read32(p + 4) << 32);
    private static void Write16(byte* p, ushort v) { p[0] = (byte)v; p[1] = (byte)(v >> 8); }
    private static void Write32(byte* p, uint v) { p[0] = (byte)v; p[1] = (byte)(v >> 8); p[2] = (byte)(v >> 16); p[3] = (byte)(v >> 24); }
    private static void Write64(byte* p, ulong v) { Write32(p, (uint)v); Write32(p + 4, (uint)(v >> 32)); }
    private static void Copy(void* destination, void* source, int length)
    {
        byte* d = (byte*)destination; byte* s = (byte*)source;
        for (int index = 0; index < length; index++) d[index] = s[index];
    }
    private static void Zero(void* destination, nuint length)
    {
        byte* bytes = (byte*)destination;
        for (nuint index = 0; index < length; index++) bytes[index] = 0;
    }
    private static void CopyLiteral(byte* destination, int capacity, string text)
    {
        int length = PlatformText.Copy(destination, capacity, text);
        for (int index = length; index < capacity; index++) destination[index] = 0;
    }
}

internal static unsafe class Ext4FileSystem
{
    private const ushort Ext4Magic = 0xEF53;
    private const uint InodeFlagExtents = 0x00080000;
    private const ushort ExtentMagic = 0xF30A;
    private static bool s_mounted;
    private static ulong s_partitionStart;
    private static ulong s_partitionSectors;
    private static uint s_blockSize;
    private static uint s_blocksPerGroup;
    private static uint s_inodesPerGroup;
    private static ushort s_inodeSize;
    private static ushort s_descriptorSize;
    private static ulong s_blocksCount;
    private static uint s_inodesCount;
    private static uint s_firstDataBlock;
    private static uint s_featureIncompat;
    private static ulong s_groupDescriptorBlock;

    internal static bool IsMounted => s_mounted;
    internal static uint BlockSize => s_blockSize;

    internal static bool Mount(ulong start, ulong sectors)
    {
        s_mounted = false;
        if (!BlockDeviceManager.PrimaryReady || sectors < 16 || start >= BlockDeviceManager.PrimaryCapacitySectors ||
            sectors > BlockDeviceManager.PrimaryCapacitySectors - start) return false;
        byte* super = stackalloc byte[1024];
        if (!ReadPartitionBytes(start, sectors, 1024, super, 1024)) return false;
        if (Read16(super + 56) != Ext4Magic) return false;
        uint logBlockSize = Read32(super + 24);
        if (logBlockSize > 6) return false;
        uint blockSize = 1024U << (int)logBlockSize;
        if (blockSize < 1024 || blockSize > 65536 || (blockSize & (blockSize - 1)) != 0) return false;
        uint incompat = Read32(super + 96);
        uint readOnlyCompatible = Read32(super + 100);
        // This reader supports FILETYPE, EXTENTS, 64BIT and FLEX_BG. Reject features
        // that change directory lookup, inode placement, block mapping, or require
        // journal recovery before a coherent read-only view can be guaranteed.
        const uint unsupportedIncompat = 0x00000001U | // COMPRESSION
            0x00000004U | // RECOVER / journal replay required
            0x00000008U | // JOURNAL_DEV
            0x00000010U | // META_BG descriptor placement
            0x00001000U | // DIRDATA
            0x00002000U | // CSUM_SEED
            0x00004000U | // LARGEDIR
            0x00008000U | // INLINE_DATA
            0x00010000U | // ENCRYPT
            0x00020000U;  // CASEFOLD
        const uint unsupportedReadOnlyCompatible = 0x00000200U | // BIGALLOC
            0x00008000U | // VERITY
            0x00010000U;  // ORPHAN_PRESENT
        if ((incompat & unsupportedIncompat) != 0 ||
            (readOnlyCompatible & unsupportedReadOnlyCompatible) != 0) return false;
        ushort inodeSize = Read16(super + 88);
        if (inodeSize < 128 || inodeSize > 512 || (inodeSize & 3) != 0 ||
            blockSize % inodeSize != 0) return false;
        uint blocksPerGroup = Read32(super + 32);
        uint inodesPerGroup = Read32(super + 40);
        uint inodesCount = Read32(super);
        ulong blocksCount = Read32(super + 4);
        if ((incompat & 0x80U) != 0) blocksCount |= (ulong)Read32(super + 336) << 32;
        if (blocksPerGroup == 0 || inodesPerGroup == 0 || inodesCount < 2 || blocksCount == 0) return false;
        ushort descSize = (incompat & 0x80U) != 0 ? Read16(super + 254) : (ushort)32;
        if (descSize < 32 || descSize > 128 || (descSize & 7) != 0 ||
            blockSize % descSize != 0) return false;
        ulong volumeBytes = sectors * 512UL;
        if (blocksCount > volumeBytes / blockSize) return false;

        s_partitionStart = start;
        s_partitionSectors = sectors;
        s_blockSize = blockSize;
        s_blocksPerGroup = blocksPerGroup;
        s_inodesPerGroup = inodesPerGroup;
        s_inodeSize = inodeSize;
        s_descriptorSize = descSize;
        s_blocksCount = blocksCount;
        s_inodesCount = inodesCount;
        s_firstDataBlock = Read32(super + 20);
        s_featureIncompat = incompat;
        s_groupDescriptorBlock = blockSize == 1024 ? 2UL : 1UL;
        byte* inode = stackalloc byte[512];
        if (!ReadInode(2, inode)) return false;
        if ((Read16(inode) & 0xF000) != 0x4000) return false;
        s_mounted = true;
        return true;
    }

    internal static bool ListDirectory(byte* path, int length, StorageDirectoryEntry* entries,
        int capacity, out int count) =>
        ListDirectoryPage(path, length, entries, capacity, 0, out count, out _, out _);

    // Enumerate the entire directory, even after the requested page fills, so
    // totalCount and hasMore do not hide malformed later ext4 blocks.
    internal static bool ListDirectoryPage(byte* path, int length, StorageDirectoryEntry* entries,
        int capacity, int pageOffset, out int count, out int totalCount, out bool hasMore)
    {
        count = 0; totalCount = 0; hasMore = false;
        if (!s_mounted || entries == null || capacity <= 0 || pageOffset < 0) return false;
        if (!ResolvePath(path, length, out uint inodeNumber, out byte fileType) || fileType != 2) return false;
        byte* inode = stackalloc byte[512];
        if (!ReadInode(inodeNumber, inode)) return false;
        ulong size = ReadFileSize(inode);
        byte* block = (byte*)Kernel.AllocateKernelMemory(s_blockSize, 16);
        if (block == null) return false;
        byte* childInode = stackalloc byte[512];
        bool ok = true;
        for (ulong position = 0; position < size && ok; position += s_blockSize)
        {
            if (!MapFileBlock(inode, position / s_blockSize, out ulong physical) ||
                !ReadBlock(physical, block)) { ok = false; break; }
            int cursor = 0;
            int limit = (int)Math.Min((ulong)s_blockSize, size - position);
            while (cursor < limit)
            {
                if (cursor + 8 > limit) { ok = false; break; }
                uint child = Read32(block + cursor);
                ushort recordLength = Read16(block + cursor + 4);
                byte nameLength = block[cursor + 6];
                byte childType = block[cursor + 7];
                if (recordLength < 8 || (recordLength & 3) != 0 || cursor + recordLength > limit ||
                    nameLength > recordLength - 8) { ok = false; break; }
                if (child != 0 && nameLength > 0 && !IsDot(block + cursor + 8, nameLength))
                {
                    if (totalCount >= pageOffset && count < capacity)
                    {
                        StorageDirectoryEntry* entry = &entries[count++];
                        *entry = default;
                        entry->FirstCluster = child;
                        entry->Attributes = childType == 2 ? (byte)0x10 : (byte)0;
                        int take = nameLength > 63 ? 63 : nameLength;
                        for (int i = 0; i < take; i++) entry->Name[i] = block[cursor + 8 + i];
                        entry->Name[take] = 0;
                        if (ReadInode(child, childInode))
                        {
                            ulong childSize = ReadFileSize(childInode);
                            entry->Size = childSize > uint.MaxValue ? uint.MaxValue : (uint)childSize;
                        }
                    }
                    if (totalCount == int.MaxValue) { ok = false; break; }
                    totalCount++;
                }
                cursor += recordLength;
            }
        }
        Kernel.FreeKernelMemory(block);
        if (!ok) { count = 0; totalCount = 0; return false; }
        hasMore = (long)pageOffset + count < totalCount;
        return true;
    }

    internal static bool ReadFile(byte* path, int length, byte* destination, int capacity, out int bytesRead) =>
        ReadFileRange(path, length, 0, destination, capacity, out bytesRead);

    internal static bool ReadFileRange(byte* path, int length, uint rangeOffset, byte* destination,
        int capacity, out int bytesRead)
    {
        bytesRead = 0;
        if (!s_mounted || destination == null || capacity < 0) return false;
        uint inodeNumber; byte type;
        if (!ResolvePath(path, length, out inodeNumber, out type) || type == 2) return false;
        byte* inode = stackalloc byte[512];
        if (!ReadInode(inodeNumber, inode)) return false;
        ulong size = ReadFileSize(inode);
        if (rangeOffset >= size) return true;
        ulong remaining = size - rangeOffset;
        if (remaining > (ulong)capacity) remaining = (ulong)capacity;
        byte* block = (byte*)Kernel.AllocateKernelMemory(s_blockSize, 16);
        if (block == null) return false;
        ulong position = rangeOffset;
        while ((ulong)bytesRead < remaining)
        {
            ulong logical = position / s_blockSize;
            int inBlock = (int)(position % s_blockSize);
            ulong physical;
            if (!MapFileBlock(inode, logical, out physical)) { Kernel.FreeKernelMemory(block); return false; }
            if (!ReadBlock(physical, block)) { Kernel.FreeKernelMemory(block); return false; }
            int take = (int)Math.Min((ulong)(s_blockSize - inBlock), remaining - (ulong)bytesRead);
            for (int index = 0; index < take; index++) destination[bytesRead + index] = block[inBlock + index];
            bytesRead += take;
            position += (ulong)take;
        }
        Kernel.FreeKernelMemory(block);
        return true;
    }

    internal static bool Stat(byte* path, int length, out uint size, out uint inodeNumber, out byte attributes)
    {
        size = 0; inodeNumber = 0; attributes = 0;
        byte type;
        if (!s_mounted || !ResolvePath(path, length, out inodeNumber, out type)) return false;
        byte* inode = stackalloc byte[512];
        if (!ReadInode(inodeNumber, inode)) return false;
        ulong fileSize = ReadFileSize(inode);
        size = fileSize > uint.MaxValue ? uint.MaxValue : (uint)fileSize;
        attributes = type == 2 ? (byte)0x10 : (byte)0;
        return true;
    }

    private static bool ResolvePath(byte* path, int length, out uint inodeNumber, out byte type)
    {
        inodeNumber = 2; type = 2;
        if (path == null || length <= 0) return true;
        int position = 0;
        while (position < length && (path[position] == '/' || path[position] == '\\')) position++;
        while (position < length)
        {
            int start = position;
            while (position < length && path[position] != '/' && path[position] != '\\') position++;
            int componentLength = position - start;
            if (componentLength <= 0) break;
            if (!LookupDirectoryEntry(inodeNumber, path + start, componentLength, out inodeNumber, out type)) return false;
            while (position < length && (path[position] == '/' || path[position] == '\\')) position++;
            if (position < length && type != 2) return false;
        }
        return true;
    }

    private static bool LookupDirectoryEntry(uint directoryInode, byte* name, int nameLength,
        out uint inodeNumber, out byte type)
    {
        inodeNumber = 0; type = 0;
        byte* inode = stackalloc byte[512];
        if (!ReadInode(directoryInode, inode) || (Read16(inode) & 0xF000) != 0x4000) return false;
        ulong size = ReadFileSize(inode);
        byte* block = (byte*)Kernel.AllocateKernelMemory(s_blockSize, 16);
        if (block == null) return false;
        ulong offset = 0;
        byte* childInode = stackalloc byte[512];
        while (offset < size)
        {
            ulong physical;
            if (!MapFileBlock(inode, offset / s_blockSize, out physical) || !ReadBlock(physical, block)) break;
            int cursor = 0;
            int limit = (int)Math.Min((ulong)s_blockSize, size - offset);
            while (cursor + 8 <= limit)
            {
                uint child = Read32(block + cursor);
                ushort recordLength = Read16(block + cursor + 4);
                byte childNameLength = block[cursor + 6];
                byte childType = block[cursor + 7];
                if (recordLength < 8 || cursor + recordLength > limit || childNameLength > recordLength - 8) break;
                if (child != 0 && childNameLength == nameLength && EqualName(block + cursor + 8, name, nameLength))
                {
                    inodeNumber = child; type = childType;
                    if (type == 0)
                    {
                        if (ReadInode(child, childInode))
                        {
                            ushort mode = (ushort)(Read16(childInode) & 0xF000);
                            type = mode == 0x4000 ? (byte)2 : mode == 0xA000 ? (byte)7 : (byte)1;
                        }
                    }
                    Kernel.FreeKernelMemory(block);
                    return true;
                }
                cursor += recordLength;
            }
            offset += s_blockSize;
        }
        Kernel.FreeKernelMemory(block);
        return false;
    }

    private static bool ReadInode(uint inodeNumber, byte* destination)
    {
        if (inodeNumber == 0 || inodeNumber > s_inodesCount || destination == null) return false;
        uint group = (inodeNumber - 1) / s_inodesPerGroup;
        uint index = (inodeNumber - 1) % s_inodesPerGroup;
        ulong descriptorOffset = (ulong)group * s_descriptorSize;
        ulong descriptorBlock = s_groupDescriptorBlock + descriptorOffset / s_blockSize;
        int descriptorInBlock = (int)(descriptorOffset % s_blockSize);
        byte* block = (byte*)Kernel.AllocateKernelMemory(s_blockSize, 16);
        if (block == null) return false;
        if (!ReadBlock(descriptorBlock, block) || descriptorInBlock + s_descriptorSize > s_blockSize)
        { Kernel.FreeKernelMemory(block); return false; }
        byte* descriptor = block + descriptorInBlock;
        ulong inodeTable = Read32(descriptor + 8);
        if ((s_featureIncompat & 0x80U) != 0 && s_descriptorSize >= 64)
            inodeTable |= (ulong)Read32(descriptor + 40) << 32;
        ulong inodeOffset = (ulong)index * s_inodeSize;
        ulong inodeBlock = inodeTable + inodeOffset / s_blockSize;
        int inodeInBlock = (int)(inodeOffset % s_blockSize);
        bool ok = ReadBlock(inodeBlock, block);
        if (!ok || inodeInBlock + s_inodeSize > s_blockSize)
        { Kernel.FreeKernelMemory(block); return false; }
        Zero(destination, 512);
        Copy(destination, block + inodeInBlock, s_inodeSize);
        Kernel.FreeKernelMemory(block);
        return true;
    }

    private static bool MapFileBlock(byte* inode, ulong logical, out ulong physical)
    {
        physical = 0;
        uint flags = Read32(inode + 32);
        byte* blockMap = inode + 40;
        if ((flags & InodeFlagExtents) != 0)
            return ResolveExtentNode(blockMap, 60, logical, 0, out physical);
        if (logical >= 12) return false;
        physical = Read32(blockMap + logical * 4);
        return physical != 0 && physical < s_blocksCount;
    }

    private static bool ResolveExtentNode(byte* node, int nodeBytes, ulong logical, int recursion,
        out ulong physical)
    {
        physical = 0;
        if (node == null || nodeBytes < 12 || recursion > 3 || Read16(node) != ExtentMagic) return false;
        ushort entries = Read16(node + 2);
        ushort maximum = Read16(node + 4);
        ushort depth = Read16(node + 6);
        if (entries > maximum || 12 + entries * 12 > nodeBytes) return false;
        if (depth == 0)
        {
            for (int index = 0; index < entries; index++)
            {
                byte* extent = node + 12 + index * 12;
                uint first = Read32(extent);
                ushort rawLength = Read16(extent + 4);
                bool uninitialized = (rawLength & 0x8000) != 0;
                ushort length = (ushort)(rawLength & 0x7FFF);
                if (length == 0 || logical < first || logical >= (ulong)first + length) continue;
                if (uninitialized) return false;
                ulong start = Read32(extent + 8) | ((ulong)Read16(extent + 6) << 32);
                physical = start + (logical - first);
                return physical < s_blocksCount;
            }
            return false;
        }
        byte* selected = null;
        for (int index = 0; index < entries; index++)
        {
            byte* extentIndex = node + 12 + index * 12;
            uint first = Read32(extentIndex);
            if (logical < first) break;
            selected = extentIndex;
        }
        if (selected == null) return false;
        ulong child = Read32(selected + 4) | ((ulong)Read16(selected + 8) << 32);
        if (child == 0 || child >= s_blocksCount) return false;
        byte* block = (byte*)Kernel.AllocateKernelMemory(s_blockSize, 16);
        if (block == null) return false;
        bool result = ReadBlock(child, block) && ResolveExtentNode(block, (int)s_blockSize, logical,
            recursion + 1, out physical);
        Kernel.FreeKernelMemory(block);
        return result;
    }

    private static ulong ReadFileSize(byte* inode) => Read32(inode + 4) | ((ulong)Read32(inode + 108) << 32);

    private static bool ReadBlock(ulong block, byte* destination)
    {
        if (block >= s_blocksCount || destination == null) return false;
        ulong byteOffset = block * s_blockSize;
        return ReadPartitionBytes(s_partitionStart, s_partitionSectors, byteOffset, destination, (int)s_blockSize);
    }

    private static bool ReadPartitionBytes(ulong start, ulong sectors, ulong offset, byte* destination, int length)
    {
        if (destination == null || length < 0 || offset > sectors * 512UL ||
            (ulong)length > sectors * 512UL - offset) return false;
        byte* sector = stackalloc byte[512];
        int copied = 0;
        while (copied < length)
        {
            ulong absolute = offset + (ulong)copied;
            ulong lba = start + absolute / 512;
            int inSector = (int)(absolute % 512);
            if (!BlockDeviceManager.ReadPrimarySector(lba, sector)) return false;
            int take = length - copied;
            if (take > 512 - inSector) take = 512 - inSector;
            for (int index = 0; index < take; index++) destination[copied + index] = sector[inSector + index];
            copied += take;
        }
        return true;
    }

    private static bool IsDot(byte* name, int length) =>
        length == 1 && name[0] == '.' || length == 2 && name[0] == '.' && name[1] == '.';
    private static bool EqualName(byte* left, byte* right, int length)
    {
        for (int index = 0; index < length; index++) if (left[index] != right[index]) return false;
        return true;
    }
    private static ushort Read16(byte* p) => (ushort)(p[0] | p[1] << 8);
    private static uint Read32(byte* p) => (uint)(p[0] | p[1] << 8 | p[2] << 16 | p[3] << 24);
    private static void Copy(void* destination, void* source, int length)
    { byte* d = (byte*)destination; byte* s = (byte*)source; for (int i = 0; i < length; i++) d[i] = s[i]; }
    private static void Zero(void* destination, int length)
    { byte* d = (byte*)destination; for (int i = 0; i < length; i++) d[i] = 0; }
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct ApfsVolumeOidStorage
{
    internal fixed ulong Values[100];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct ApfsUuidStorage
{
    internal fixed byte Bytes[16];
}

internal static unsafe class ApfsReadOnlyFileSystem
{
    private const uint NxMagic = 0x4253584E; // NXSB
    private static bool s_mounted;
    private static ulong s_partitionStart;
    private static ulong s_partitionSectors;
    private static uint s_blockSize;
    private static ulong s_blockCount;
    private static ulong s_checkpointXid;
    private static ulong s_incompatFeatures;
    private static uint s_volumeCount;
    private static ApfsVolumeOidStorage s_volumeOidStorage;
    private static ApfsUuidStorage s_uuidStorage;

    internal static bool IsMounted => s_mounted;
    internal static uint VolumeCount => s_volumeCount;
    internal static ulong CheckpointXid => s_checkpointXid;

    internal static bool Mount(ulong start, ulong sectors)
    {
        s_mounted = false;
        if (!BlockDeviceManager.PrimaryReady || sectors < 16) return false;
        byte* first = (byte*)Kernel.AllocateKernelMemory(65536, 16);
        if (first == null) return false;
        if (!ReadPartitionBytes(start, sectors, 0, first, 4096) || Read32(first + 32) != NxMagic)
        { Kernel.FreeKernelMemory(first); return false; }
        uint blockSize = Read32(first + 36);
        if (blockSize < 4096 || blockSize > 65536 || (blockSize & (blockSize - 1)) != 0)
        { Kernel.FreeKernelMemory(first); return false; }
        if (!ReadPartitionBytes(start, sectors, 0, first, (int)blockSize) || !VerifyFletcher64(first, (int)blockSize))
        { Kernel.FreeKernelMemory(first); return false; }
        ulong blockCount = Read64(first + 40);
        if (blockCount == 0 || blockCount > sectors * 512UL / blockSize)
        { Kernel.FreeKernelMemory(first); return false; }
        ulong bestXid = Read64(first + 16);
        byte* best = (byte*)Kernel.AllocateKernelMemory(blockSize, 16);
        if (best == null) { Kernel.FreeKernelMemory(first); return false; }
        Copy(best, first, (int)blockSize);
        uint descriptorBlocksRaw = Read32(first + 104);
        if ((descriptorBlocksRaw & 0x80000000U) == 0)
        {
            uint descriptorBlocks = descriptorBlocksRaw;
            ulong descriptorBase = Read64(first + 112);
            if (descriptorBlocks > 1024) descriptorBlocks = 1024;
            for (uint index = 0; index < descriptorBlocks; index++)
            {
                ulong block = descriptorBase + index;
                if (block >= blockCount) break;
                if (!ReadPartitionBytes(start, sectors, block * blockSize, first, (int)blockSize)) continue;
                if (Read32(first + 32) != NxMagic || !VerifyFletcher64(first, (int)blockSize)) continue;
                ulong xid = Read64(first + 16);
                if (xid > bestXid) { bestXid = xid; Copy(best, first, (int)blockSize); }
            }
        }
        s_partitionStart = start;
        s_partitionSectors = sectors;
        s_blockSize = blockSize;
        s_blockCount = Read64(best + 40);
        s_checkpointXid = bestXid;
        s_incompatFeatures = Read64(best + 64);
        s_volumeCount = 0;
        fixed (byte* uuid = s_uuidStorage.Bytes) Copy(uuid, best + 72, 16);
        fixed (ulong* volumes = s_volumeOidStorage.Values)
        {
            for (int index = 0; index < 100; index++)
            {
                ulong oid = Read64(best + 184 + index * 8);
                volumes[index] = oid;
                if (oid != 0) s_volumeCount++;
            }
        }
        s_mounted = true;
        Kernel.FreeKernelMemory(first);
        Kernel.FreeKernelMemory(best);
        return true;
    }

    internal static bool ListDirectory(byte* path, int length, StorageDirectoryEntry* entries,
        int capacity, out int count) =>
        ListDirectoryPage(path, length, entries, capacity, 0, out count, out _, out _);

    // APFS currently exposes verified container inventory, not a full file tree.
    internal static bool ListDirectoryPage(byte* path, int length, StorageDirectoryEntry* entries,
        int capacity, int offset, out int count, out int totalCount, out bool hasMore)
    {
        count = 0; totalCount = 0; hasMore = false;
        if (!s_mounted || entries == null || capacity <= 0 || offset < 0 ||
            (path != null && length > 0)) return false;
        if (offset == 0) AddEntry(entries, capacity, ref count, "CONTAINER.TXT", 0);
        totalCount = 1;
        fixed (ulong* volumes = s_volumeOidStorage.Values)
        {
            for (int index = 0; index < 100; index++)
            {
                if (volumes[index] == 0) continue;
                if (totalCount >= offset && count < capacity)
                    AddVolumeEntry(entries, capacity, ref count, index + 1);
                totalCount++;
            }
        }
        hasMore = (long)offset + count < totalCount;
        return true;
    }

    internal static bool ReadFile(byte* path, int length, byte* destination, int capacity, out int bytesRead)
    {
        bytesRead = 0;
        if (!s_mounted || destination == null || capacity <= 0 || path == null || length <= 0) return false;
        int position = 0;
        if (AsciiEquals(path, length, "CONTAINER.TXT"))
        {
            AppendLiteral(destination, capacity, ref position, "FUSION OS APFS READ-ONLY CONTAINER\n");
            AppendLiteral(destination, capacity, ref position, "BLOCK SIZE: "); AppendUnsigned(destination, capacity, ref position, s_blockSize); AppendByte(destination, capacity, ref position, '\n');
            AppendLiteral(destination, capacity, ref position, "BLOCK COUNT: "); AppendUnsigned(destination, capacity, ref position, s_blockCount); AppendByte(destination, capacity, ref position, '\n');
            AppendLiteral(destination, capacity, ref position, "CHECKPOINT XID: "); AppendUnsigned(destination, capacity, ref position, s_checkpointXid); AppendByte(destination, capacity, ref position, '\n');
            AppendLiteral(destination, capacity, ref position, "INCOMPAT FEATURES: 0x"); AppendHex64(destination, capacity, ref position, s_incompatFeatures); AppendByte(destination, capacity, ref position, '\n');
            AppendLiteral(destination, capacity, ref position, "CONTAINER UUID: ");
            fixed (byte* uuid = s_uuidStorage.Bytes) AppendUuid(destination, capacity, ref position, uuid);
            AppendByte(destination, capacity, ref position, '\n');
            AppendLiteral(destination, capacity, ref position, "VOLUMES: "); AppendUnsigned(destination, capacity, ref position, s_volumeCount); AppendByte(destination, capacity, ref position, '\n');
            AppendLiteral(destination, capacity, ref position, "MODE: VERIFIED CONTAINER/CHECKPOINT INVENTORY; FILE TREE PROVIDER REQUIRED\n");
            bytesRead = position;
            return true;
        }
        int volumeIndex = ParseVolumeFile(path, length);
        if (volumeIndex < 0) return false;
        fixed (ulong* volumes = s_volumeOidStorage.Values)
        {
            ulong oid = volumes[volumeIndex];
            if (oid == 0) return false;
            AppendLiteral(destination, capacity, ref position, "APFS VOLUME OBJECT ID: ");
            AppendUnsigned(destination, capacity, ref position, oid);
            AppendByte(destination, capacity, ref position, '\n');
            AppendLiteral(destination, capacity, ref position, "FULL FILE-TREE ACCESS IS DISABLED UNTIL AN AUDITED APFS PROVIDER IS PINNED.\n");
        }
        bytesRead = position;
        return true;
    }

    internal static bool ReadFileRange(byte* path, int length, uint offset, byte* destination,
        int capacity, out int bytesRead)
    {
        bytesRead = 0;
        byte* temporary = stackalloc byte[1024];
        int total;
        if (!ReadFile(path, length, temporary, 1024, out total)) return false;
        if (offset >= (uint)total) return true;
        int take = total - (int)offset;
        if (take > capacity) take = capacity;
        for (int index = 0; index < take; index++) destination[index] = temporary[offset + index];
        bytesRead = take;
        return true;
    }

    internal static bool Stat(byte* path, int length, out uint size, out uint cluster, out byte attributes)
    {
        size = 0; cluster = 0; attributes = 0;
        byte* temporary = stackalloc byte[1024]; int read;
        if (!ReadFile(path, length, temporary, 1024, out read)) return false;
        size = (uint)read;
        return true;
    }

    private static void AddEntry(StorageDirectoryEntry* entries, int capacity, ref int count, string name, byte attributes)
    {
        if (count >= capacity) return;
        StorageDirectoryEntry* entry = &entries[count++];
        *entry = default;
        entry->Attributes = attributes;
        PlatformText.Copy(entry->Name, 64, name);
    }
    private static void AddVolumeEntry(StorageDirectoryEntry* entries, int capacity, ref int count, int number)
    {
        if (count >= capacity) return;
        StorageDirectoryEntry* entry = &entries[count++];
        *entry = default;
        int position = 0;
        byte* name = entry->Name;
        AppendLiteral(name, 64, ref position, "VOLUME");
        if (number < 10) AppendByte(name, 64, ref position, '0');
        AppendUnsigned(name, 64, ref position, (ulong)number);
        AppendLiteral(name, 64, ref position, ".TXT");
    }
    private static int ParseVolumeFile(byte* path, int length)
    {
        if (length != 12 || path[0] != 'V' || path[1] != 'O' || path[2] != 'L' || path[3] != 'U' ||
            path[4] != 'M' || path[5] != 'E' || path[8] != '.' || path[9] != 'T' || path[10] != 'X' || path[11] != 'T') return -1;
        if (path[6] < '0' || path[6] > '9' || path[7] < '0' || path[7] > '9') return -1;
        int number = (path[6] - '0') * 10 + path[7] - '0';
        return number >= 1 && number <= 100 ? number - 1 : -1;
    }

    private static bool VerifyFletcher64(byte* block, int length)
    {
        if (block == null || length < 40 || (length & 3) != 0) return false;
        ulong expected = Read64(block);
        ulong sum1 = 0, sum2 = 0;
        const ulong modulus = 0xFFFFFFFFUL;
        for (int offset = 8; offset < length; offset += 4)
        {
            sum1 = (sum1 + Read32(block + offset)) % modulus;
            sum2 = (sum2 + sum1) % modulus;
        }
        ulong check1 = modulus - ((sum1 + sum2) % modulus);
        ulong check2 = modulus - ((sum1 + check1) % modulus);
        ulong actual = (check2 << 32) | check1;
        return actual == expected;
    }
    private static bool ReadPartitionBytes(ulong start, ulong sectors, ulong offset, byte* destination, int length)
    {
        if (destination == null || length < 0 || offset > sectors * 512UL || (ulong)length > sectors * 512UL - offset) return false;
        byte* sector = stackalloc byte[512]; int copied = 0;
        while (copied < length)
        {
            ulong absolute = offset + (ulong)copied;
            if (!BlockDeviceManager.ReadPrimarySector(start + absolute / 512, sector)) return false;
            int inSector = (int)(absolute % 512); int take = length - copied;
            if (take > 512 - inSector) take = 512 - inSector;
            for (int index = 0; index < take; index++) destination[copied + index] = sector[inSector + index];
            copied += take;
        }
        return true;
    }
    private static bool AsciiEquals(byte* data, int length, string text)
    {
        fixed (char* characters = text)
        {
            int expected = text.Length;
            if (expected != length) return false;
            for (int index = 0; index < length; index++) if (data[index] != (byte)characters[index]) return false;
            return true;
        }
    }
    private static void AppendLiteral(byte* destination, int capacity, ref int position, string text)
    { fixed (char* p = text) { int length = *(int*)((byte*)p - sizeof(int)); for (int i = 0; i < length && position < capacity; i++) destination[position++] = (byte)p[i]; } }
    private static void AppendUnsigned(byte* destination, int capacity, ref int position, ulong value)
    { byte* reverse = stackalloc byte[24]; int count = 0; if (value == 0) reverse[count++] = (byte)'0'; while (value != 0 && count < 24) { reverse[count++] = (byte)('0' + value % 10); value /= 10; } while (count > 0 && position < capacity) destination[position++] = reverse[--count]; }
    private static void AppendHex64(byte* destination, int capacity, ref int position, ulong value)
    {
        for (int shift = 60; shift >= 0 && position < capacity; shift -= 4)
        {
            int digit = (int)((value >> shift) & 15);
            destination[position++] = (byte)(digit < 10 ? '0' + digit : 'A' + digit - 10);
        }
    }
    private static void AppendUuid(byte* destination, int capacity, ref int position, byte* uuid)
    {
        if (uuid == null) return;
        for (int index = 0; index < 16 && position < capacity; index++)
        {
            if ((index == 4 || index == 6 || index == 8 || index == 10) && position < capacity)
                destination[position++] = (byte)'-';
            int high = uuid[index] >> 4;
            int low = uuid[index] & 15;
            if (position < capacity) destination[position++] = (byte)(high < 10 ? '0' + high : 'A' + high - 10);
            if (position < capacity) destination[position++] = (byte)(low < 10 ? '0' + low : 'A' + low - 10);
        }
    }
    private static void AppendByte(byte* destination, int capacity, ref int position, char value) { if (position < capacity) destination[position++] = (byte)value; }
    private static uint Read32(byte* p) => (uint)(p[0] | p[1] << 8 | p[2] << 16 | p[3] << 24);
    private static ulong Read64(byte* p) => Read32(p) | ((ulong)Read32(p + 4) << 32);
    private static void Copy(void* destination, void* source, int length)
    { byte* d = (byte*)destination; byte* s = (byte*)source; for (int i = 0; i < length; i++) d[i] = s[i]; }
}
