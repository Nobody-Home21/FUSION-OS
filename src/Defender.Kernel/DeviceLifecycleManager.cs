internal enum DeviceLifecycleOperation : byte
{
    None = 0,
    Disable = 1,
    Enable = 2,
    Restart = 3,
    Remove = 4
}

internal static unsafe class DeviceLifecycleManager
{
    private const ulong DefaultQuiesceTicks = 500;
    private static KernelMutex s_transitionMutex;
    private static ulong s_generation;
    private static DeviceLifecycleOperation s_operation;
    private static ulong s_deviceId;

    internal static ulong Generation => s_generation;
    internal static DeviceLifecycleOperation ActiveOperation => s_operation;
    internal static ulong ActiveDeviceId => s_deviceId;

    internal static bool Begin(KernelDevice* device, DefenderDeviceCategory category,
        DeviceLifecycleOperation operation, bool allowMountedStorage)
    {
        if (device == null || operation == DeviceLifecycleOperation.None) return false;
        s_transitionMutex.Acquire();
        if (s_operation != DeviceLifecycleOperation.None)
        {
            s_transitionMutex.Release();
            return false;
        }
        if (device->State == DeviceState.Quiescing || device->State == DeviceState.Initializing)
        {
            s_transitionMutex.Release();
            return false;
        }

        s_operation = operation;
        s_deviceId = device->Id;
        if (operation == DeviceLifecycleOperation.Enable)
        {
            device->State = DeviceState.Initializing;
            return true;
        }
        if (category == DefenderDeviceCategory.Storage && !allowMountedStorage &&
            MountManager.HasMountedVolumes(device->Id))
        {
            s_operation = DeviceLifecycleOperation.None;
            s_deviceId = 0;
            s_transitionMutex.Release();
            return false;
        }

        device->State = DeviceState.Quiescing;
        bool quiesced = true;
        if (category == DefenderDeviceCategory.Storage)
            quiesced = BlockDeviceManager.BeginQuiesce(device->Id, DefaultQuiesceTicks);
        else if (category == DefenderDeviceCategory.Network)
            quiesced = E1000NetworkDevice.BeginQuiesce(DefaultQuiesceTicks);

        if (!quiesced)
        {
            device->State = DeviceState.Active;
            s_operation = DeviceLifecycleOperation.None;
            s_deviceId = 0;
            s_transitionMutex.Release();
            return false;
        }
        return true;
    }

    internal static void Complete(KernelDevice* device, DefenderDeviceCategory category,
        DeviceState finalState, bool resumeIo)
    {
        if (device != null)
        {
            device->State = finalState;
            if (resumeIo && finalState == DeviceState.Active)
            {
                if (category == DefenderDeviceCategory.Storage)
                    BlockDeviceManager.Resume(device->Id);
                else if (category == DefenderDeviceCategory.Network)
                    E1000NetworkDevice.ResumeIo();
            }
        }
        s_generation++;
        s_operation = DeviceLifecycleOperation.None;
        s_deviceId = 0;
        s_transitionMutex.Release();
    }

    internal static void Abort(KernelDevice* device, DefenderDeviceCategory category, DeviceState restoreState)
    {
        if (device != null)
        {
            device->State = restoreState;
            if (restoreState == DeviceState.Active)
            {
                if (category == DefenderDeviceCategory.Storage)
                    BlockDeviceManager.Resume(device->Id);
                else if (category == DefenderDeviceCategory.Network)
                    E1000NetworkDevice.ResumeIo();
            }
        }
        s_operation = DeviceLifecycleOperation.None;
        s_deviceId = 0;
        s_transitionMutex.Release();
    }
}
