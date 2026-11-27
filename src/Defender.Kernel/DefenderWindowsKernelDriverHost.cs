using System.Runtime.InteropServices;

internal enum DefenderWindowsIrpMajor : byte
{
    Create = 0x00, Close = 0x02, Read = 0x03, Write = 0x04, DeviceControl = 0x0E,
    InternalDeviceControl = 0x0F, Power = 0x16, SystemControl = 0x17, Pnp = 0x1B
}

internal enum DefenderWindowsDriverHostState : byte { Empty, Admitted, Starting, Running, Stopping, Failed }

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderWindowsHostedDriver
{
    internal byte Used;
    internal DefenderWindowsDriverHostState State;
    internal DefenderPortableMachine Machine;
    internal byte Framework;
    internal int OwnerProcessId;
    internal uint HostId;
    internal ulong ImageDigest;
    internal ulong DeviceHead;
    internal ulong DispatchTable;
    internal fixed byte ImagePath[192];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderWindowsHostedDevice
{
    internal byte Used;
    internal byte Exclusive;
    internal ushort DeviceType;
    internal uint DeviceId;
    internal uint DriverId;
    internal uint Characteristics;
    internal ulong Extension;
    internal fixed byte Name[96];
    internal fixed byte SymbolicLink[96];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderWindowsHostedIrp
{
    internal byte Used;
    internal DefenderWindowsIrpMajor Major;
    internal ushort Flags;
    internal uint RequestId;
    internal uint DeviceId;
    internal int RequestorProcessId;
    internal ulong InputBuffer;
    internal uint InputBytes;
    internal ulong OutputBuffer;
    internal uint OutputBytes;
    internal int Status;
    internal uint Information;
}

[StructLayout(LayoutKind.Sequential, Size = 32 * 256)]
internal unsafe struct DefenderWindowsHostedDriverStorage { internal fixed byte Bytes[32 * 256]; }
[StructLayout(LayoutKind.Sequential, Size = 128 * 256)]
internal unsafe struct DefenderWindowsHostedDeviceStorage { internal fixed byte Bytes[128 * 256]; }
[StructLayout(LayoutKind.Sequential, Size = 256 * 80)]
internal unsafe struct DefenderWindowsHostedIrpStorage { internal fixed byte Bytes[256 * 80]; }

// Windows kernel drivers are hosted behind a ring-3 NT compatibility boundary. A signed
// translator/provider may execute the driver image, but the image never receives Defender
// kernel page tables, raw ports, unrestricted MMIO, or direct interrupt ownership.
internal static unsafe class DefenderWindowsKernelDriverHost
{
    private const int MaximumDrivers = 32;
    private const int MaximumDevices = 128;
    private const int MaximumIrps = 256;
    private const int DriverRecordBytes = 256;
    private const int DeviceRecordBytes = 256;
    private const int IrpRecordBytes = 80;
    private const int MaximumPoolAllocations = 512;
    private const uint DriverIdBase = 0xD7000000U;
    private const uint DeviceIdBase = 0xD7100000U;
    private const uint RequestIdBase = 0xD7200000U;
    private static DefenderWindowsHostedDriverStorage s_drivers;
    private static DefenderWindowsHostedDeviceStorage s_devices;
    private static DefenderWindowsHostedIrpStorage s_irps;
    private static ulong* s_poolPointers;
    private static uint* s_poolOwners;
    private static uint s_nextRequest;
    private static KernelMutex s_mutex;

    internal static bool Admit(byte* path, int pathLength, DefenderPortableMachine machine,
        ulong digest, int ownerProcessId)
    {
        if (path == null || pathLength <= 0 || pathLength >= 192 || digest == 0) return false;
        if (machine != DefenderPortableMachine.I386 && machine != DefenderPortableMachine.Amd64 &&
            machine != DefenderPortableMachine.ArmNt && machine != DefenderPortableMachine.Arm64) return false;
        s_mutex.Acquire();
        DefenderWindowsHostedDriver* record = FindDriverByDigest(digest);
        int slot = -1;
        fixed (byte* bytes = s_drivers.Bytes)
        {
            if (record == null)
            {
                for (int index = 0; index < MaximumDrivers; index++)
                {
                    DefenderWindowsHostedDriver* candidate = (DefenderWindowsHostedDriver*)(bytes + index * DriverRecordBytes);
                    if (candidate->Used == 0) { record = candidate; slot = index; break; }
                }
            }
            else slot = (int)(record->HostId - DriverIdBase - 1);
            if (record == null || slot < 0) { s_mutex.Release(); return false; }
            *record = default;
            record->Used = 1;
            record->State = DefenderWindowsDriverHostState.Admitted;
            record->Machine = machine;
            record->OwnerProcessId = ownerProcessId;
            record->HostId = DriverIdBase + (uint)slot + 1;
            record->ImageDigest = digest;
            Copy(record->ImagePath, 192, path, pathLength);
        }
        s_mutex.Release();
        SystemLogManager.Log(SystemLogLevel.Audit, "windrv", "Windows driver admitted to isolated NT kernel compatibility host.");
        return true;
    }

    internal static bool MarkRunning(uint driverId, ulong dispatchTable, byte framework)
    {
        DefenderWindowsHostedDriver* driver = FindDriver(driverId);
        if (driver == null || driver->State == DefenderWindowsDriverHostState.Failed) return false;
        driver->DispatchTable = dispatchTable;
        driver->Framework = framework;
        driver->State = DefenderWindowsDriverHostState.Running;
        return true;
    }

    internal static uint IoCreateDevice(uint driverId, ushort deviceType, uint characteristics,
        byte* name, int nameLength, uint extensionBytes, bool exclusive)
    {
        if (FindDriver(driverId) == null || name == null || nameLength <= 0 || nameLength >= 96 || extensionBytes > 1024 * 1024) return 0;
        s_mutex.Acquire();
        uint id = 0;
        fixed (byte* bytes = s_devices.Bytes)
        {
            for (int index = 0; index < MaximumDevices; index++)
            {
                DefenderWindowsHostedDevice* device = (DefenderWindowsHostedDevice*)(bytes + index * DeviceRecordBytes);
                if (device->Used != 0) continue;
                *device = default; device->Used = 1; device->Exclusive = exclusive ? (byte)1 : (byte)0;
                device->DeviceType = deviceType; device->Characteristics = characteristics;
                device->DeviceId = DeviceIdBase + (uint)index + 1; device->DriverId = driverId;
                Copy(device->Name, 96, name, nameLength);
                if (extensionBytes != 0)
                {
                    void* extension = Kernel.AllocateKernelMemory(extensionBytes, 16);
                    if (extension == null) { *device = default; break; }
                    Zero((byte*)extension, extensionBytes); device->Extension = (ulong)extension;
                }
                id = device->DeviceId; break;
            }
        }
        s_mutex.Release();
        return id;
    }

    internal static bool IoCreateSymbolicLink(uint deviceId, byte* link, int linkLength)
    {
        DefenderWindowsHostedDevice* device = FindDevice(deviceId);
        if (device == null || link == null || linkLength <= 0 || linkLength >= 96) return false;
        Copy(device->SymbolicLink, 96, link, linkLength);
        return true;
    }

    internal static ulong ExAllocatePool2(uint driverId, uint flags, uint bytes, uint tag)
    {
        if (FindDriver(driverId) == null || bytes == 0 || bytes > 16U * 1024U * 1024U || !EnsurePool()) return 0;
        void* allocation = Kernel.AllocateKernelMemory(bytes, 16);
        if (allocation == null) return 0;
        Zero((byte*)allocation, bytes);
        s_mutex.Acquire();
        for (int index = 0; index < MaximumPoolAllocations; index++)
        {
            if (s_poolPointers[index] != 0) continue;
            s_poolPointers[index] = (ulong)allocation;
            s_poolOwners[index] = driverId;
            s_mutex.Release();
            return (ulong)allocation;
        }
        s_mutex.Release(); Kernel.FreeKernelMemory(allocation); return 0;
    }

    internal static bool ExFreePool(uint driverId, ulong address)
    {
        if (address == 0 || !EnsurePool()) return false;
        s_mutex.Acquire();
        for (int index = 0; index < MaximumPoolAllocations; index++)
        {
            if (s_poolPointers[index] != address) continue;
            s_poolPointers[index] = 0; s_poolOwners[index] = 0;
            s_mutex.Release(); Kernel.FreeKernelMemory((void*)address); return true;
        }
        s_mutex.Release(); return false;
    }

    internal static uint IoBuildIrp(uint deviceId, DefenderWindowsIrpMajor major, int requestorProcessId,
        ulong inputBuffer, uint inputBytes, ulong outputBuffer, uint outputBytes)
    {
        if (FindDevice(deviceId) == null || inputBytes > 16U * 1024U * 1024U || outputBytes > 16U * 1024U * 1024U) return 0;
        s_mutex.Acquire(); uint request = 0;
        fixed (byte* bytes = s_irps.Bytes)
        {
            for (int index = 0; index < MaximumIrps; index++)
            {
                DefenderWindowsHostedIrp* irp = (DefenderWindowsHostedIrp*)(bytes + index * IrpRecordBytes);
                if (irp->Used != 0) continue;
                *irp = default; irp->Used = 1; irp->Major = major; irp->DeviceId = deviceId;
                irp->RequestorProcessId = requestorProcessId; irp->InputBuffer = inputBuffer;
                irp->InputBytes = inputBytes; irp->OutputBuffer = outputBuffer; irp->OutputBytes = outputBytes;
                uint sequence = ++s_nextRequest; if (sequence == 0) sequence = ++s_nextRequest;
                irp->RequestId = RequestIdBase | (sequence & 0x000FFFFFU); request = irp->RequestId; break;
            }
        }
        s_mutex.Release(); return request;
    }

    internal static bool IoCompleteRequest(uint requestId, int status, uint information)
    {
        DefenderWindowsHostedIrp* irp = FindIrp(requestId);
        if (irp == null || information > irp->OutputBytes) return false;
        irp->Status = status; irp->Information = information; irp->Used = 0; return true;
    }

    internal static bool UnloadOwned(int ownerProcessId)
    {
        bool unloaded = false;
        fixed (byte* bytes = s_drivers.Bytes)
        {
            for (int index = 0; index < MaximumDrivers; index++)
            {
                DefenderWindowsHostedDriver* driver = (DefenderWindowsHostedDriver*)(bytes + index * DriverRecordBytes);
                if (driver->Used == 0 || driver->OwnerProcessId != ownerProcessId) continue;
                uint driverId = driver->HostId;
                if (Unload(driverId)) unloaded = true;
            }
        }
        return unloaded;
    }

    internal static bool Unload(uint driverId)
    {
        DefenderWindowsHostedDriver* driver = FindDriver(driverId);
        if (driver == null) return false;
        driver->State = DefenderWindowsDriverHostState.Stopping;
        fixed (byte* bytes = s_devices.Bytes)
        {
            for (int index = 0; index < MaximumDevices; index++)
            {
                DefenderWindowsHostedDevice* device = (DefenderWindowsHostedDevice*)(bytes + index * DeviceRecordBytes);
                if (device->Used == 0 || device->DriverId != driverId) continue;
                if (device->Extension != 0) Kernel.FreeKernelMemory((void*)device->Extension);
                *device = default;
            }
        }
        if (s_poolPointers != null)
        {
            for (int index = 0; index < MaximumPoolAllocations; index++)
            {
                if (s_poolPointers[index] == 0 || s_poolOwners[index] != driverId) continue;
                Kernel.FreeKernelMemory((void*)s_poolPointers[index]); s_poolPointers[index] = 0; s_poolOwners[index] = 0;
            }
        }
        *driver = default; return true;
    }

    private static bool EnsurePool()
    {
        if (s_poolPointers != null) return true;
        s_mutex.Acquire();
        if (s_poolPointers == null)
        {
            s_poolPointers = (ulong*)Kernel.AllocateKernelMemory((nuint)(MaximumPoolAllocations * sizeof(ulong)), 16);
            s_poolOwners = (uint*)Kernel.AllocateKernelMemory((nuint)(MaximumPoolAllocations * sizeof(uint)), 16);
            if (s_poolPointers != null) Zero((byte*)s_poolPointers, (uint)(MaximumPoolAllocations * sizeof(ulong)));
            if (s_poolOwners != null) Zero((byte*)s_poolOwners, (uint)(MaximumPoolAllocations * sizeof(uint)));
        }
        bool ready = s_poolPointers != null && s_poolOwners != null;
        s_mutex.Release(); return ready;
    }

    private static DefenderWindowsHostedDriver* FindDriver(uint id)
    {
        if (id <= DriverIdBase || id > DriverIdBase + MaximumDrivers) return null;
        fixed (byte* bytes = s_drivers.Bytes)
        {
            DefenderWindowsHostedDriver* driver = (DefenderWindowsHostedDriver*)(bytes + (id - DriverIdBase - 1) * DriverRecordBytes);
            return driver->Used != 0 && driver->HostId == id ? driver : null;
        }
    }

    private static DefenderWindowsHostedDriver* FindDriverByDigest(ulong digest)
    {
        fixed (byte* bytes = s_drivers.Bytes)
        {
            for (int index = 0; index < MaximumDrivers; index++)
            {
                DefenderWindowsHostedDriver* driver = (DefenderWindowsHostedDriver*)(bytes + index * DriverRecordBytes);
                if (driver->Used != 0 && driver->ImageDigest == digest) return driver;
            }
        }
        return null;
    }

    private static DefenderWindowsHostedDevice* FindDevice(uint id)
    {
        if (id <= DeviceIdBase || id > DeviceIdBase + MaximumDevices) return null;
        fixed (byte* bytes = s_devices.Bytes)
        {
            DefenderWindowsHostedDevice* device = (DefenderWindowsHostedDevice*)(bytes + (id - DeviceIdBase - 1) * DeviceRecordBytes);
            return device->Used != 0 && device->DeviceId == id ? device : null;
        }
    }

    private static DefenderWindowsHostedIrp* FindIrp(uint id)
    {
        fixed (byte* bytes = s_irps.Bytes)
        {
            for (int index = 0; index < MaximumIrps; index++)
            {
                DefenderWindowsHostedIrp* irp = (DefenderWindowsHostedIrp*)(bytes + index * IrpRecordBytes);
                if (irp->Used != 0 && irp->RequestId == id) return irp;
            }
        }
        return null;
    }

    private static void Copy(byte* destination, int capacity, byte* source, int length)
    { int count = length < capacity - 1 ? length : capacity - 1; for (int index = 0; index < count; index++) destination[index] = source[index]; destination[count] = 0; }
    private static void Zero(byte* destination, uint bytes)
    { for (uint index = 0; index < bytes; index++) destination[index] = 0; }
}
