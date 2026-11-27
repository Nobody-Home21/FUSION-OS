using System;
using System.Runtime.InteropServices;

[Flags]
internal enum DefenderWindowsRuntimeCapability : ulong
{
    None = 0,
    X86 = 1UL << 0,
    Arm32 = 1UL << 1,
    Thumb2 = 1UL << 2,
    Arm64 = 1UL << 3,
    ExternalDlls = 1UL << 4,
    CoreClr = 1UL << 5,
    NetFramework = 1UL << 6,
    Mono = 1UL << 7,
    WinForms = 1UL << 8,
    Wpf = 1UL << 9,
    D3D9 = 1UL << 10,
    D3D10 = 1UL << 11,
    D3D11 = 1UL << 12,
    D3D12 = 1UL << 13,
    Dxgi = 1UL << 14,
    D2D = 1UL << 15,
    DWrite = 1UL << 16,
    XAudio = 1UL << 17,
    CabQuantum = 1UL << 18,
    CabLzx = 1UL << 19,
    MsiOpaqueActions = 1UL << 20,
    NtKernelDriverHost = 1UL << 21,
    Umdf = 1UL << 22,
    Kmdf = 1UL << 23
}

internal enum DefenderWindowsRuntimeProviderKind : byte
{
    CpuTranslator = 1,
    ManagedRuntime = 2,
    GraphicsTranslation = 3,
    CabinetCodec = 4,
    MsiActionHost = 5,
    DriverHost = 6
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderWindowsRuntimeProviderRegistration
{
    internal uint AbiVersion;
    internal DefenderWindowsRuntimeProviderKind Kind;
    internal byte SignatureTrusted;
    internal byte SandboxVerified;
    internal byte SyscallFilterVerified;
    internal byte NamespaceIsolationVerified;
    internal byte ControlFlowIntegrityVerified;
    internal byte WriteXorExecuteVerified;
    internal ushort Reserved;
    internal DefenderWindowsRuntimeCapability Capabilities;
    internal uint MaximumConcurrentOperations;
    internal ulong MaximumOperationBytes;
    internal fixed byte ImageSha256[32];
    internal delegate* unmanaged<DefenderPortableMachine, byte*, int, DefenderCompatibilityLaunchResult> ValidateExecutable;
    internal delegate* unmanaged<DefenderPortableMachine, byte*, int, byte*, int, uint, DefenderCompatibilityLaunchResult> LaunchExecutable;
    internal delegate* unmanaged<byte*, int, DefenderCompatibilityLaunchResult> ValidateManaged;
    internal delegate* unmanaged<byte*, int, byte*, int, uint, DefenderCompatibilityLaunchResult> LaunchManaged;
    internal delegate* unmanaged<ushort, ushort, byte*, int, byte*, int, int*, bool> DecodeCabinetBlock;
    internal delegate* unmanaged<void*, int, int, byte*, int, byte*, int, int> ExecuteMsiAction;
    internal delegate* unmanaged<uint, void*, int> CreateGraphicsObject;
    internal delegate* unmanaged<byte*, int, uint, int> LoadWindowsDriver;
}

[StructLayout(LayoutKind.Sequential, Size = 6 * 192)]
internal unsafe struct DefenderWindowsRuntimeProviderStorage
{
    internal fixed byte Bytes[6 * 192];
}

internal static unsafe class DefenderWindowsRuntimeBroker
{
    internal const uint ProviderAbiVersion = 3;
    private const int ProviderSlots = 6;
    private const int ProviderRecordBytes = 192;
    private const ulong MinimumProviderBytes = 16UL * 1024UL * 1024UL;
    private const ulong MaximumProviderBytes = 1024UL * 1024UL * 1024UL;
    private static DefenderWindowsRuntimeProviderStorage s_storage;
    private static uint s_active0, s_active1, s_active2, s_active3, s_active4, s_active5;
    private static KernelMutex s_mutex;

    internal static bool Register(DefenderWindowsRuntimeProviderRegistration* registration)
    {
        if (registration == null || registration->AbiVersion != ProviderAbiVersion ||
            (byte)registration->Kind < (byte)DefenderWindowsRuntimeProviderKind.CpuTranslator ||
            (byte)registration->Kind > (byte)DefenderWindowsRuntimeProviderKind.DriverHost ||
            registration->SignatureTrusted == 0 || registration->SandboxVerified == 0 ||
            registration->SyscallFilterVerified == 0 || registration->NamespaceIsolationVerified == 0 ||
            registration->ControlFlowIntegrityVerified == 0 || registration->WriteXorExecuteVerified == 0 ||
            registration->MaximumConcurrentOperations == 0 || registration->MaximumConcurrentOperations > 128 ||
            registration->MaximumOperationBytes < MinimumProviderBytes ||
            registration->MaximumOperationBytes > MaximumProviderBytes || !HasDigest(registration)) return false;
        if (!CallbacksMatchKind(registration)) return false;
        int slot = (int)registration->Kind - 1;
        s_mutex.Acquire();
        bool accepted = false;
        fixed (byte* bytes = s_storage.Bytes)
        {
            DefenderWindowsRuntimeProviderRegistration* current =
                (DefenderWindowsRuntimeProviderRegistration*)(bytes + slot * ProviderRecordBytes);
            if (current->AbiVersion == 0 && GetActive(slot) == 0)
            {
                *current = *registration;
                accepted = true;
            }
        }
        s_mutex.Release();
        if (accepted) SystemLogManager.Log(SystemLogLevel.Audit, "winbroker", "Signed Windows compatibility provider registered.");
        return accepted;
    }

    internal static bool Unregister(DefenderWindowsRuntimeProviderKind kind)
    {
        int slot = (int)kind - 1;
        if (slot < 0 || slot >= ProviderSlots) return false;
        s_mutex.Acquire();
        bool removed = false;
        fixed (byte* bytes = s_storage.Bytes)
        {
            DefenderWindowsRuntimeProviderRegistration* current =
                (DefenderWindowsRuntimeProviderRegistration*)(bytes + slot * ProviderRecordBytes);
            if (GetActive(slot) == 0 && current->AbiVersion != 0) { *current = default; removed = true; }
        }
        s_mutex.Release();
        return removed;
    }

    internal static bool HasCapability(DefenderWindowsRuntimeCapability capability)
    {
        fixed (byte* bytes = s_storage.Bytes)
        {
            for (int index = 0; index < ProviderSlots; index++)
            {
                DefenderWindowsRuntimeProviderRegistration* provider =
                    (DefenderWindowsRuntimeProviderRegistration*)(bytes + index * ProviderRecordBytes);
                if (provider->AbiVersion == ProviderAbiVersion && (provider->Capabilities & capability) == capability) return true;
            }
        }
        return false;
    }

    internal static DefenderCompatibilityLaunchResult ValidateCpu(DefenderPortableMachine machine,
        byte* path, int pathLength, out bool handled)
    {
        DefenderCompatibilityLaunchResult v4Result = DefenderWindowsRuntimeProviderV4.ValidateCpu(machine,
            path, pathLength, out handled);
        if (handled) return v4Result;
        handled = false;
        DefenderWindowsRuntimeCapability capability = MachineCapability(machine) | DefenderWindowsRuntimeCapability.ExternalDlls;
        DefenderWindowsRuntimeProviderRegistration provider;
        if (capability == DefenderWindowsRuntimeCapability.None ||
            !Acquire(DefenderWindowsRuntimeProviderKind.CpuTranslator, capability, out provider))
            return DefenderCompatibilityLaunchResult.ProviderUnavailable;
        handled = true;
        DefenderCompatibilityLaunchResult result = provider.ValidateExecutable(machine, path, pathLength);
        Release(DefenderWindowsRuntimeProviderKind.CpuTranslator);
        return result;
    }

    internal static DefenderCompatibilityLaunchResult LaunchCpu(DefenderPortableMachine machine,
        byte* path, int pathLength, byte* commandLine, int commandLineLength, uint ownerProcessId, out bool handled)
    {
        DefenderCompatibilityLaunchResult v4Result = DefenderWindowsRuntimeProviderV4.LaunchCpu(machine,
            path, pathLength, commandLine, commandLineLength, ownerProcessId, out handled);
        if (handled) return v4Result;
        handled = false;
        DefenderWindowsRuntimeCapability capability = MachineCapability(machine) | DefenderWindowsRuntimeCapability.ExternalDlls;
        DefenderWindowsRuntimeProviderRegistration provider;
        if (capability == DefenderWindowsRuntimeCapability.None ||
            !Acquire(DefenderWindowsRuntimeProviderKind.CpuTranslator, capability, out provider))
            return DefenderCompatibilityLaunchResult.ProviderUnavailable;
        handled = true;
        DefenderCompatibilityLaunchResult result = provider.LaunchExecutable(machine, path, pathLength,
            commandLine, commandLineLength, ownerProcessId);
        Release(DefenderWindowsRuntimeProviderKind.CpuTranslator);
        return result;
    }

    internal static DefenderCompatibilityLaunchResult ValidateManaged(byte* path, int pathLength, out bool handled)
    {
        DefenderManagedRuntimeRequirements requirements = DefenderManagedWindowsHost.Inspect(path, pathLength);
        DefenderCompatibilityLaunchResult v4Result = DefenderWindowsRuntimeProviderV4.ValidateManaged(path,
            pathLength, requirements, out handled);
        if (handled) return v4Result;
        handled = false;
        DefenderWindowsRuntimeProviderRegistration provider;
        if (!AcquireManaged(requirements, out provider))
            return DefenderCompatibilityLaunchResult.ProviderUnavailable;
        handled = true;
        DefenderCompatibilityLaunchResult result = provider.ValidateManaged(path, pathLength);
        Release(DefenderWindowsRuntimeProviderKind.ManagedRuntime);
        return result;
    }

    internal static DefenderCompatibilityLaunchResult LaunchManaged(byte* path, int pathLength,
        byte* commandLine, int commandLineLength, uint ownerProcessId, out bool handled)
    {
        DefenderManagedRuntimeRequirements requirements = DefenderManagedWindowsHost.Inspect(path, pathLength);
        DefenderCompatibilityLaunchResult v4Result = DefenderWindowsRuntimeProviderV4.LaunchManaged(path,
            pathLength, commandLine, commandLineLength, ownerProcessId, requirements, out handled);
        if (handled) return v4Result;
        handled = false;
        DefenderWindowsRuntimeProviderRegistration provider;
        if (!AcquireManaged(requirements, out provider))
            return DefenderCompatibilityLaunchResult.ProviderUnavailable;
        handled = true;
        DefenderCompatibilityLaunchResult result = provider.LaunchManaged(path, pathLength,
            commandLine, commandLineLength, ownerProcessId);
        Release(DefenderWindowsRuntimeProviderKind.ManagedRuntime);
        return result;
    }

    internal static bool DecodeCabinet(DefenderCabinetCompression compression, ushort parameter,
        byte* source, int sourceBytes, byte* destination, int destinationCapacity, int* produced)
    {
        bool v4Handled;
        bool v4Result = DefenderWindowsRuntimeProviderV4.DecodeCabinet(compression, parameter, source,
            sourceBytes, destination, destinationCapacity, produced, out v4Handled);
        if (v4Handled) return v4Result;
        DefenderWindowsRuntimeCapability capability = compression == DefenderCabinetCompression.Quantum ?
            DefenderWindowsRuntimeCapability.CabQuantum : compression == DefenderCabinetCompression.Lzx ?
            DefenderWindowsRuntimeCapability.CabLzx : DefenderWindowsRuntimeCapability.None;
        DefenderWindowsRuntimeProviderRegistration provider;
        if (capability == DefenderWindowsRuntimeCapability.None ||
            !Acquire(DefenderWindowsRuntimeProviderKind.CabinetCodec, capability, out provider)) return false;
        bool result = provider.DecodeCabinetBlock((ushort)compression, parameter, source, sourceBytes,
            destination, destinationCapacity, produced);
        Release(DefenderWindowsRuntimeProviderKind.CabinetCodec);
        return result;
    }

    internal static int ExecuteMsiAction(void* context, int type, int phase,
        byte* source, int sourceLength, byte* target, int targetLength, out bool handled)
    {
        int v4Result = DefenderWindowsRuntimeProviderV4.ExecuteMsi(context, type, phase, source,
            sourceLength, target, targetLength, out handled);
        if (handled) return v4Result;
        handled = false;
        DefenderWindowsRuntimeProviderRegistration provider;
        if (!Acquire(DefenderWindowsRuntimeProviderKind.MsiActionHost,
            DefenderWindowsRuntimeCapability.MsiOpaqueActions, out provider)) return -1;
        handled = true;
        int result = provider.ExecuteMsiAction(context, type, phase, source, sourceLength, target, targetLength);
        Release(DefenderWindowsRuntimeProviderKind.MsiActionHost);
        return result;
    }

    internal static int CreateGraphicsObject(uint api, void* request, out bool handled)
    {
        int v4Result = DefenderWindowsRuntimeProviderV4.CreateGraphicsObject(api, request, out handled);
        if (handled) return v4Result;
        handled = false;
        DefenderWindowsRuntimeCapability capability = GraphicsCapability(api);
        DefenderWindowsRuntimeProviderRegistration provider;
        if (capability == DefenderWindowsRuntimeCapability.None ||
            !Acquire(DefenderWindowsRuntimeProviderKind.GraphicsTranslation, capability, out provider)) return -1;
        handled = true;
        int result = provider.CreateGraphicsObject(api, request);
        Release(DefenderWindowsRuntimeProviderKind.GraphicsTranslation);
        return result;
    }

    internal static int LoadDriver(byte* path, int pathLength, uint flags, out bool handled)
    {
        int v4Result = DefenderWindowsRuntimeProviderV4.LoadDriver(path, pathLength, flags, out handled);
        if (handled) return v4Result;
        handled = false;
        DefenderWindowsRuntimeProviderRegistration provider;
        if (!AcquireAny(DefenderWindowsRuntimeProviderKind.DriverHost,
            DefenderWindowsRuntimeCapability.NtKernelDriverHost | DefenderWindowsRuntimeCapability.Umdf |
            DefenderWindowsRuntimeCapability.Kmdf, out provider)) return unchecked((int)0xC00000BBU);
        handled = true;
        int result = provider.LoadWindowsDriver(path, pathLength, flags);
        Release(DefenderWindowsRuntimeProviderKind.DriverHost);
        return result;
    }

    private static bool Acquire(DefenderWindowsRuntimeProviderKind kind,
        DefenderWindowsRuntimeCapability capability, out DefenderWindowsRuntimeProviderRegistration provider)
    {
        provider = default;
        int slot = (int)kind - 1;
        s_mutex.Acquire();
        bool acquired = false;
        fixed (byte* bytes = s_storage.Bytes)
        {
            DefenderWindowsRuntimeProviderRegistration* current =
                (DefenderWindowsRuntimeProviderRegistration*)(bytes + slot * ProviderRecordBytes);
            if (current->AbiVersion == ProviderAbiVersion && (current->Capabilities & capability) == capability &&
                GetActive(slot) < current->MaximumConcurrentOperations)
            { provider = *current; IncrementActive(slot); acquired = true; }
        }
        s_mutex.Release();
        return acquired;
    }

    private static bool AcquireManaged(DefenderManagedRuntimeRequirements requirements,
        out DefenderWindowsRuntimeProviderRegistration provider)
    {
        provider = default;
        int slot = (int)DefenderWindowsRuntimeProviderKind.ManagedRuntime - 1;
        DefenderWindowsRuntimeCapability runtimes = DefenderWindowsRuntimeCapability.CoreClr |
            DefenderWindowsRuntimeCapability.NetFramework | DefenderWindowsRuntimeCapability.Mono;
        DefenderWindowsRuntimeCapability features = requirements.RequiredCapabilities & ~runtimes;
        s_mutex.Acquire();
        bool acquired = false;
        fixed (byte* bytes = s_storage.Bytes)
        {
            DefenderWindowsRuntimeProviderRegistration* current =
                (DefenderWindowsRuntimeProviderRegistration*)(bytes + slot * ProviderRecordBytes);
            DefenderWindowsRuntimeCapability availableRuntimes = current->Capabilities & runtimes;
            bool preferred = requirements.PreferredRuntime == DefenderManagedRuntimeFlavor.Automatic ||
                (requirements.PreferredRuntime == DefenderManagedRuntimeFlavor.CoreClr &&
                    (current->Capabilities & DefenderWindowsRuntimeCapability.CoreClr) != 0) ||
                (requirements.PreferredRuntime == DefenderManagedRuntimeFlavor.NetFramework &&
                    (current->Capabilities & DefenderWindowsRuntimeCapability.NetFramework) != 0) ||
                (requirements.PreferredRuntime == DefenderManagedRuntimeFlavor.Mono &&
                    (current->Capabilities & DefenderWindowsRuntimeCapability.Mono) != 0);
            if (current->AbiVersion == ProviderAbiVersion && availableRuntimes != 0 && preferred &&
                (current->Capabilities & features) == features && GetActive(slot) < current->MaximumConcurrentOperations)
            { provider = *current; IncrementActive(slot); acquired = true; }
        }
        s_mutex.Release();
        return acquired;
    }

    private static bool AcquireAny(DefenderWindowsRuntimeProviderKind kind,
        DefenderWindowsRuntimeCapability capabilities, out DefenderWindowsRuntimeProviderRegistration provider)
    {
        provider = default;
        int slot = (int)kind - 1;
        s_mutex.Acquire();
        bool acquired = false;
        fixed (byte* bytes = s_storage.Bytes)
        {
            DefenderWindowsRuntimeProviderRegistration* current =
                (DefenderWindowsRuntimeProviderRegistration*)(bytes + slot * ProviderRecordBytes);
            if (current->AbiVersion == ProviderAbiVersion && (current->Capabilities & capabilities) != 0 &&
                GetActive(slot) < current->MaximumConcurrentOperations)
            { provider = *current; IncrementActive(slot); acquired = true; }
        }
        s_mutex.Release();
        return acquired;
    }

    private static void Release(DefenderWindowsRuntimeProviderKind kind)
    {
        int slot = (int)kind - 1;
        s_mutex.Acquire();
        if (slot >= 0 && slot < ProviderSlots && GetActive(slot) != 0) DecrementActive(slot);
        s_mutex.Release();
    }

    private static DefenderWindowsRuntimeCapability MachineCapability(DefenderPortableMachine machine)
    {
        if (machine == DefenderPortableMachine.I386) return DefenderWindowsRuntimeCapability.X86;
        if (machine == DefenderPortableMachine.ArmNt) return DefenderWindowsRuntimeCapability.Arm32 |
            DefenderWindowsRuntimeCapability.Thumb2;
        if (machine == DefenderPortableMachine.Arm64) return DefenderWindowsRuntimeCapability.Arm64;
        return DefenderWindowsRuntimeCapability.None;
    }

    private static DefenderWindowsRuntimeCapability GraphicsCapability(uint api)
    {
        if (api == 9) return DefenderWindowsRuntimeCapability.D3D9;
        if (api == 10) return DefenderWindowsRuntimeCapability.D3D10;
        if (api == 11) return DefenderWindowsRuntimeCapability.D3D11;
        if (api == 12) return DefenderWindowsRuntimeCapability.D3D12;
        if (api == 20) return DefenderWindowsRuntimeCapability.D2D;
        if (api == 21) return DefenderWindowsRuntimeCapability.DWrite;
        if (api == 30) return DefenderWindowsRuntimeCapability.XAudio;
        return DefenderWindowsRuntimeCapability.None;
    }

    private static uint GetActive(int slot)
    {
        if (slot == 0) return s_active0; if (slot == 1) return s_active1; if (slot == 2) return s_active2;
        if (slot == 3) return s_active3; if (slot == 4) return s_active4; return slot == 5 ? s_active5 : 0;
    }

    private static void IncrementActive(int slot)
    {
        if (slot == 0) s_active0++; else if (slot == 1) s_active1++; else if (slot == 2) s_active2++;
        else if (slot == 3) s_active3++; else if (slot == 4) s_active4++; else if (slot == 5) s_active5++;
    }

    private static void DecrementActive(int slot)
    {
        if (slot == 0) s_active0--; else if (slot == 1) s_active1--; else if (slot == 2) s_active2--;
        else if (slot == 3) s_active3--; else if (slot == 4) s_active4--; else if (slot == 5) s_active5--;
    }

    private static bool CallbacksMatchKind(DefenderWindowsRuntimeProviderRegistration* registration)
    {
        if (registration->Kind == DefenderWindowsRuntimeProviderKind.CpuTranslator)
            return registration->ValidateExecutable != null && registration->LaunchExecutable != null;
        if (registration->Kind == DefenderWindowsRuntimeProviderKind.ManagedRuntime)
            return registration->ValidateManaged != null && registration->LaunchManaged != null;
        if (registration->Kind == DefenderWindowsRuntimeProviderKind.GraphicsTranslation)
            return registration->CreateGraphicsObject != null;
        if (registration->Kind == DefenderWindowsRuntimeProviderKind.CabinetCodec)
            return registration->DecodeCabinetBlock != null;
        if (registration->Kind == DefenderWindowsRuntimeProviderKind.MsiActionHost)
            return registration->ExecuteMsiAction != null;
        return registration->LoadWindowsDriver != null;
    }

    private static bool HasDigest(DefenderWindowsRuntimeProviderRegistration* registration)
    {
        byte aggregate = 0;
        for (int index = 0; index < 32; index++) aggregate |= registration->ImageSha256[index];
        return aggregate != 0;
    }
}
