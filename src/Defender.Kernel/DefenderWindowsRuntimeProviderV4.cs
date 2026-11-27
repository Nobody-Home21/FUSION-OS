using System;
using System.Runtime.InteropServices;

[Flags]
internal enum DefenderWindowsRuntimeCapabilityV4 : ulong
{
    None = 0,
    X86 = 1UL << 0,
    X64 = 1UL << 1,
    Arm32 = 1UL << 2,
    Thumb2 = 1UL << 3,
    Arm64 = 1UL << 4,
    ExternalDlls = 1UL << 5,
    QemuTcg = 1UL << 6,
    Fex = 1UL << 7,
    CoreClr = 1UL << 8,
    Mono = 1UL << 9,
    FullBcl = 1UL << 10,
    NetFramework = 1UL << 11,
    WinForms = 1UL << 12,
    Wpf = 1UL << 13,
    Dxvk = 1UL << 14,
    Vkd3d = 1UL << 15,
    DirectXComplete = 1UL << 16,
    CabQuantum = 1UL << 17,
    CabLzx = 1UL << 18,
    WineMsi = 1UL << 19,
    NtDriverTranslation = 1UL << 20,
    Umdf = 1UL << 21,
    Kmdf = 1UL << 22,
    Vulkan = 1UL << 23,
    Audio = 1UL << 24,
    Debugger = 1UL << 25,
    Snapshot = 1UL << 26
}

internal enum DefenderWindowsRuntimeProviderKindV4 : byte
{
    CpuTranslator = 1,
    ManagedRuntime = 2,
    GraphicsRuntime = 3,
    CabinetCodec = 4,
    MsiEngine = 5,
    DriverTranslator = 6
}

internal enum DefenderWindowsRuntimeOperationV4 : uint
{
    ValidateExecutable = 1,
    LaunchExecutable = 2,
    ValidateManaged = 3,
    LaunchManaged = 4,
    CreateGraphicsObject = 5,
    DecodeCabinet = 6,
    ExecuteMsi = 7,
    LoadDriver = 8,
    QueryDiagnostics = 9,
    CreateSnapshot = 10,
    RestoreSnapshot = 11
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderWindowsRuntimeBufferV4
{
    internal void* Data;
    internal ulong Bytes;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderWindowsRuntimeRequestV4
{
    internal uint StructureBytes;
    internal DefenderWindowsRuntimeOperationV4 Operation;
    internal ulong OperationId;
    internal DefenderWindowsRuntimeCapabilityV4 RequiredCapabilities;
    internal ulong MemoryLimitBytes;
    internal ulong TimeLimitMicroseconds;
    internal uint OwnerProcessId;
    internal uint Flags;
    internal DefenderWindowsRuntimeBufferV4 Input0;
    internal DefenderWindowsRuntimeBufferV4 Input1;
    internal DefenderWindowsRuntimeBufferV4 Input2;
    internal DefenderWindowsRuntimeBufferV4 Output;
    internal ulong Argument0;
    internal ulong Argument1;
    internal ulong Argument2;
    internal ulong Argument3;
}


[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderWindowsRuntimeHostServicesV4
{
    internal uint AbiVersion;
    internal uint StructureBytes;
    internal void* HostContext;
    internal delegate* unmanaged<void*, ulong, uint, uint, void*> Allocate;
    internal delegate* unmanaged<void*, void*, ulong, void> Release;
    internal delegate* unmanaged<void*, uint, byte*, uint, byte*, uint, int> Log;
    internal delegate* unmanaged<void*, byte*, uint, ulong, void*, ulong, ulong*, int> ReadFile;
    internal delegate* unmanaged<void*, byte*, uint, ulong, void*, ulong, int> WriteFile;
    internal delegate* unmanaged<void*, uint, ulong*, int> OpenChannel;
    internal delegate* unmanaged<void*, ulong, uint, void*, ulong, void*, ulong, ulong*, int> ChannelCall;
    internal delegate* unmanaged<void*, ulong, int> CloseChannel;
    internal delegate* unmanaged<void*, ulong> MonotonicMicroseconds;
    internal delegate* unmanaged<void*, ulong, int> CheckCancelled;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderWindowsRuntimeProviderRegistrationV4
{
    internal uint AbiVersion;
    internal DefenderWindowsRuntimeProviderKindV4 Kind;
    internal byte SignatureTrusted;
    internal byte SandboxVerified;
    internal byte SyscallFilterVerified;
    internal byte NamespaceIsolationVerified;
    internal byte ControlFlowIntegrityVerified;
    internal byte WriteXorExecuteVerified;
    internal byte ReproducibleBuildVerified;
    internal byte Reserved0;
    internal ushort Priority;
    internal ushort Reserved1;
    internal DefenderWindowsRuntimeCapabilityV4 Capabilities;
    internal uint MaximumConcurrentOperations;
    internal uint MaximumCrashesPerBoot;
    internal ulong MaximumOperationBytes;
    internal ulong DefaultTimeoutMicroseconds;
    internal fixed byte ImageSha256[32];
    internal fixed byte ProviderName[32];
    internal fixed byte ProviderVersion[24];
    internal void* ProviderContext;
    internal delegate* unmanaged<void*, void*, int> Initialize;
    internal delegate* unmanaged<void*, void> Shutdown;
    internal delegate* unmanaged<void*, DefenderWindowsRuntimeRequestV4*, uint*, int> Probe;
    internal delegate* unmanaged<void*, DefenderWindowsRuntimeRequestV4*, int> Execute;
    internal delegate* unmanaged<void*, ulong, int> Cancel;
    internal delegate* unmanaged<void*, uint*, int> Health;
}

[StructLayout(LayoutKind.Sequential, Size = 16 * 256)]
internal unsafe struct DefenderWindowsRuntimeProviderStorageV4
{
    internal fixed byte Bytes[16 * 256];
}

[StructLayout(LayoutKind.Sequential, Size = 16 * 32)]
internal unsafe struct DefenderWindowsRuntimeProviderStateStorageV4
{
    internal fixed byte Bytes[16 * 32];
}

[StructLayout(LayoutKind.Sequential, Size = 64 * 8)]
internal unsafe struct DefenderWindowsRuntimeCancellationStorageV4
{
    internal fixed ulong OperationIds[64];
}

internal static unsafe class DefenderWindowsRuntimeProviderV4
{
    internal const uint ProviderAbiVersion = 4;
    private const int MaximumProviders = 16;
    private const int ProviderRecordBytes = 256;
    private const int StateRecordBytes = 32;
    private const ulong MinimumOperationBytes = 16UL * 1024UL * 1024UL;
    private const ulong MaximumOperationBytes = 8UL * 1024UL * 1024UL * 1024UL;
    private static DefenderWindowsRuntimeProviderStorageV4 s_providers;
    private static DefenderWindowsRuntimeProviderStateStorageV4 s_states;
    private static DefenderWindowsRuntimeCancellationStorageV4 s_cancellations;
    private static DefenderWindowsRuntimeHostServicesV4* s_hostServices;
    private static byte s_hostServicesInitialized;
    private static KernelMutex s_mutex;
    private static ulong s_nextOperationId = 1;

    [StructLayout(LayoutKind.Sequential)]
    private struct ProviderState
    {
        internal uint Active;
        internal uint Crashes;
        internal uint Timeouts;
        internal uint Quarantined;
        internal ulong Completed;
        internal ulong Failed;
    }

    internal static bool Register(DefenderWindowsRuntimeProviderRegistrationV4* registration)
    {
        if (!ValidateRegistration(registration)) return false;
        EnsureHostServices();
        if (s_hostServices == null) return false;
        int initialized = registration->Initialize == null ? 0 :
            registration->Initialize(registration->ProviderContext, s_hostServices);
        if (initialized < 0) return false;

        s_mutex.Acquire();
        int target = -1;
        bool duplicate = false;
        fixed (byte* providerBytes = s_providers.Bytes)
        fixed (byte* stateBytes = s_states.Bytes)
        {
            for (int index = 0; index < MaximumProviders; index++)
            {
                DefenderWindowsRuntimeProviderRegistrationV4* current =
                    (DefenderWindowsRuntimeProviderRegistrationV4*)(providerBytes + index * ProviderRecordBytes);
                if (current->AbiVersion == 0 && target < 0) target = index;
                if (current->AbiVersion == ProviderAbiVersion && SameIdentity(current, registration))
                { duplicate = true; break; }
            }
            if (!duplicate && target >= 0)
            {
                DefenderWindowsRuntimeProviderRegistrationV4* stored =
                    (DefenderWindowsRuntimeProviderRegistrationV4*)(providerBytes + target * ProviderRecordBytes);
                ProviderState* state = (ProviderState*)(stateBytes + target * StateRecordBytes);
                *stored = *registration;
                *state = default;
            }
        }
        s_mutex.Release();
        if (duplicate || target < 0)
        {
            if (registration->Shutdown != null) registration->Shutdown(registration->ProviderContext);
            return false;
        }
        SystemLogManager.Log(SystemLogLevel.Audit, "winprovider",
            "Windows runtime ABI v4 provider registered and initialized.");
        return true;
    }

    internal static bool Unregister(DefenderWindowsRuntimeProviderKindV4 kind, byte* digest)
    {
        if (digest == null) return false;
        DefenderWindowsRuntimeProviderRegistrationV4 removedProvider = default;
        bool removed = false;
        s_mutex.Acquire();
        fixed (byte* providerBytes = s_providers.Bytes)
        fixed (byte* stateBytes = s_states.Bytes)
        {
            for (int index = 0; index < MaximumProviders; index++)
            {
                DefenderWindowsRuntimeProviderRegistrationV4* current =
                    (DefenderWindowsRuntimeProviderRegistrationV4*)(providerBytes + index * ProviderRecordBytes);
                ProviderState* state = (ProviderState*)(stateBytes + index * StateRecordBytes);
                if (current->AbiVersion != ProviderAbiVersion || current->Kind != kind ||
                    !DigestEquals(current->ImageSha256, digest) || state->Active != 0) continue;
                removedProvider = *current;
                *current = default;
                *state = default;
                removed = true;
                break;
            }
        }
        s_mutex.Release();
        if (removed && removedProvider.Shutdown != null)
            removedProvider.Shutdown(removedProvider.ProviderContext);
        return removed;
    }

    internal static bool Retire(DefenderWindowsRuntimeProviderKindV4 kind, byte* digest)
    {
        if (digest == null) return false;
        DefenderWindowsRuntimeProviderRegistrationV4 removedProvider = default;
        bool found = false;
        bool removed = false;
        s_mutex.Acquire();
        fixed (byte* providerBytes = s_providers.Bytes)
        fixed (byte* stateBytes = s_states.Bytes)
        {
            for (int index = 0; index < MaximumProviders; index++)
            {
                DefenderWindowsRuntimeProviderRegistrationV4* current =
                    (DefenderWindowsRuntimeProviderRegistrationV4*)(providerBytes + index * ProviderRecordBytes);
                ProviderState* state = (ProviderState*)(stateBytes + index * StateRecordBytes);
                if (current->AbiVersion != ProviderAbiVersion || current->Kind != kind ||
                    !DigestEquals(current->ImageSha256, digest)) continue;
                found = true;
                state->Quarantined = 2;
                if (state->Active == 0)
                {
                    removedProvider = *current;
                    *current = default;
                    *state = default;
                    removed = true;
                }
                break;
            }
        }
        s_mutex.Release();
        if (removed && removedProvider.Shutdown != null)
            removedProvider.Shutdown(removedProvider.ProviderContext);
        return found;
    }

    internal static int Execute(DefenderWindowsRuntimeProviderKindV4 kind,
        DefenderWindowsRuntimeCapabilityV4 required, DefenderWindowsRuntimeRequestV4* request, out bool handled)
    {
        handled = false;
        if (request == null) return -2;
        request->StructureBytes = (uint)sizeof(DefenderWindowsRuntimeRequestV4);
        if (request->OperationId == 0) request->OperationId = NextOperationId();
        request->RequiredCapabilities = required;

        DefenderWindowsRuntimeProviderRegistrationV4* candidates =
            stackalloc DefenderWindowsRuntimeProviderRegistrationV4[MaximumProviders];
        int* candidateSlots = stackalloc int[MaximumProviders];
        uint* candidateScores = stackalloc uint[MaximumProviders];
        byte* attempted = stackalloc byte[MaximumProviders];
        int candidateCount = SnapshotCandidates(kind, required, candidates, candidateSlots,
            candidateScores, MaximumProviders);
        for (int index = 0; index < candidateCount; index++)
        {
            attempted[index] = 0;
            if (candidates[index].Probe == null) continue;
            uint providerScore = 0;
            int probeResult = candidates[index].Probe(candidates[index].ProviderContext,
                request, &providerScore);
            if (probeResult < 0) attempted[index] = 1;
            else candidateScores[index] += providerScore;
        }

        for (int attempt = 0; attempt < candidateCount; attempt++)
        {
            int selected = -1;
            uint selectedScore = 0;
            for (int index = 0; index < candidateCount; index++)
            {
                if (attempted[index] != 0) continue;
                uint score = candidateScores[index];
                if (selected < 0 || score > selectedScore)
                { selected = index; selectedScore = score; }
            }
            if (selected < 0) break;
            attempted[selected] = 1;
            DefenderWindowsRuntimeProviderRegistrationV4 provider;
            if (!TryReserve(candidateSlots[selected], &candidates[selected], kind, required, out provider))
                continue;
            handled = true;
            if (request->MemoryLimitBytes == 0 || request->MemoryLimitBytes > provider.MaximumOperationBytes)
                request->MemoryLimitBytes = provider.MaximumOperationBytes;
            if (request->TimeLimitMicroseconds == 0)
                request->TimeLimitMicroseconds = provider.DefaultTimeoutMicroseconds;
            int result = provider.Execute(provider.ProviderContext, request);
            Complete(candidateSlots[selected], result, provider.MaximumCrashesPerBoot, request->OperationId);
            return result;
        }
        return -1;
    }

    internal static DefenderCompatibilityLaunchResult ValidateCpu(DefenderPortableMachine machine,
        byte* path, int pathLength, out bool handled)
    {
        DefenderWindowsRuntimeCapabilityV4 capability = MachineCapability(machine) |
            DefenderWindowsRuntimeCapabilityV4.ExternalDlls;
        DefenderWindowsRuntimeRequestV4 request = default;
        request.Operation = DefenderWindowsRuntimeOperationV4.ValidateExecutable;
        request.Input0.Data = path; request.Input0.Bytes = (ulong)(pathLength < 0 ? 0 : pathLength);
        request.Argument0 = (ushort)machine;
        int result = Execute(DefenderWindowsRuntimeProviderKindV4.CpuTranslator, capability, &request, out handled);
        return MapLaunchResult(result);
    }

    internal static DefenderCompatibilityLaunchResult LaunchCpu(DefenderPortableMachine machine,
        byte* path, int pathLength, byte* command, int commandLength, uint ownerProcessId, out bool handled)
    {
        DefenderWindowsRuntimeCapabilityV4 capability = MachineCapability(machine) |
            DefenderWindowsRuntimeCapabilityV4.ExternalDlls;
        DefenderWindowsRuntimeRequestV4 request = default;
        request.Operation = DefenderWindowsRuntimeOperationV4.LaunchExecutable;
        request.Input0.Data = path; request.Input0.Bytes = (ulong)(pathLength < 0 ? 0 : pathLength);
        request.Input1.Data = command; request.Input1.Bytes = (ulong)(commandLength < 0 ? 0 : commandLength);
        request.OwnerProcessId = ownerProcessId; request.Argument0 = (ushort)machine;
        int result = Execute(DefenderWindowsRuntimeProviderKindV4.CpuTranslator, capability, &request, out handled);
        return MapLaunchResult(result);
    }

    internal static DefenderCompatibilityLaunchResult ValidateManaged(byte* path, int pathLength,
        DefenderManagedRuntimeRequirements requirements, out bool handled)
    {
        DefenderWindowsRuntimeRequestV4 request = default;
        request.Operation = DefenderWindowsRuntimeOperationV4.ValidateManaged;
        request.Input0.Data = path; request.Input0.Bytes = (ulong)(pathLength < 0 ? 0 : pathLength);
        int result = ExecuteManaged(requirements, &request, out handled);
        return MapLaunchResult(result);
    }

    internal static DefenderCompatibilityLaunchResult LaunchManaged(byte* path, int pathLength,
        byte* command, int commandLength, uint ownerProcessId, DefenderManagedRuntimeRequirements requirements,
        out bool handled)
    {
        DefenderWindowsRuntimeRequestV4 request = default;
        request.Operation = DefenderWindowsRuntimeOperationV4.LaunchManaged;
        request.Input0.Data = path; request.Input0.Bytes = (ulong)(pathLength < 0 ? 0 : pathLength);
        request.Input1.Data = command; request.Input1.Bytes = (ulong)(commandLength < 0 ? 0 : commandLength);
        request.OwnerProcessId = ownerProcessId;
        int result = ExecuteManaged(requirements, &request, out handled);
        return MapLaunchResult(result);
    }

    internal static bool DecodeCabinet(DefenderCabinetCompression compression, ushort parameter,
        byte* source, int sourceBytes, byte* destination, int destinationCapacity, int* produced, out bool handled)
    {
        DefenderWindowsRuntimeRequestV4 request = default;
        request.Operation = DefenderWindowsRuntimeOperationV4.DecodeCabinet;
        request.Input0.Data = source; request.Input0.Bytes = (ulong)(sourceBytes < 0 ? 0 : sourceBytes);
        request.Output.Data = destination; request.Output.Bytes = (ulong)(destinationCapacity < 0 ? 0 : destinationCapacity);
        request.Argument0 = (ushort)compression; request.Argument1 = parameter;
        DefenderWindowsRuntimeCapabilityV4 capability = compression == DefenderCabinetCompression.Quantum ?
            DefenderWindowsRuntimeCapabilityV4.CabQuantum : DefenderWindowsRuntimeCapabilityV4.CabLzx;
        int result = Execute(DefenderWindowsRuntimeProviderKindV4.CabinetCodec, capability, &request, out handled);
        if (handled && result >= 0 && produced != null) *produced = result;
        return handled && result >= 0;
    }

    internal static int ExecuteMsi(void* context, int type, int phase, byte* source, int sourceLength,
        byte* target, int targetLength, out bool handled)
    {
        DefenderWindowsRuntimeRequestV4 request = default;
        request.Operation = DefenderWindowsRuntimeOperationV4.ExecuteMsi;
        request.Input0.Data = context; request.Input0.Bytes = 0;
        request.Input1.Data = source; request.Input1.Bytes = (ulong)(sourceLength < 0 ? 0 : sourceLength);
        request.Input2.Data = target; request.Input2.Bytes = (ulong)(targetLength < 0 ? 0 : targetLength);
        request.Argument0 = (uint)type; request.Argument1 = (uint)phase;
        return Execute(DefenderWindowsRuntimeProviderKindV4.MsiEngine,
            DefenderWindowsRuntimeCapabilityV4.WineMsi, &request, out handled);
    }

    internal static int CreateGraphicsObject(uint api, void* graphicsRequest, out bool handled)
    {
        DefenderWindowsRuntimeRequestV4 request = default;
        request.Operation = DefenderWindowsRuntimeOperationV4.CreateGraphicsObject;
        request.Input0.Data = graphicsRequest; request.Argument0 = api;
        DefenderWindowsRuntimeCapabilityV4 capability = GraphicsCapability(api);
        return Execute(DefenderWindowsRuntimeProviderKindV4.GraphicsRuntime, capability, &request, out handled);
    }

    internal static int LoadDriver(byte* path, int pathLength, uint flags, out bool handled)
    {
        DefenderWindowsRuntimeRequestV4 request = default;
        request.Operation = DefenderWindowsRuntimeOperationV4.LoadDriver;
        request.Input0.Data = path; request.Input0.Bytes = (ulong)(pathLength < 0 ? 0 : pathLength);
        request.Flags = flags;
        return Execute(DefenderWindowsRuntimeProviderKindV4.DriverTranslator,
            DefenderWindowsRuntimeCapabilityV4.NtDriverTranslation, &request, out handled);
    }

    internal static bool Cancel(ulong operationId)
    {
        if (operationId == 0) return false;
        MarkCancelled(operationId);
        DefenderWindowsRuntimeProviderRegistrationV4* snapshot =
            stackalloc DefenderWindowsRuntimeProviderRegistrationV4[MaximumProviders];
        int count = SnapshotProviders(snapshot, MaximumProviders);
        bool cancelled = false;
        for (int index = 0; index < count; index++)
            if (snapshot[index].Cancel != null &&
                snapshot[index].Cancel(snapshot[index].ProviderContext, operationId) >= 0) cancelled = true;
        return cancelled;
    }

    internal static int QueryHealth(DefenderWindowsRuntimeProviderKindV4 kind, uint* healthFlags)
    {
        if (healthFlags == null) return -2;
        *healthFlags = 0;
        DefenderWindowsRuntimeProviderRegistrationV4* snapshot =
            stackalloc DefenderWindowsRuntimeProviderRegistrationV4[MaximumProviders];
        int count = SnapshotHealthyProviders(kind, snapshot, MaximumProviders);
        int healthy = 0;
        for (int index = 0; index < count; index++)
        {
            uint flags = 1;
            if (snapshot[index].Health != null &&
                snapshot[index].Health(snapshot[index].ProviderContext, &flags) < 0) continue;
            *healthFlags |= flags;
            healthy++;
        }
        return healthy;
    }

    private static int ExecuteManaged(DefenderManagedRuntimeRequirements requirements,
        DefenderWindowsRuntimeRequestV4* request, out bool handled)
    {
        handled = false;
        DefenderWindowsRuntimeCapabilityV4 features = ManagedFeatureCapability(requirements);
        if (requirements.PreferredRuntime == DefenderManagedRuntimeFlavor.CoreClr)
            return Execute(DefenderWindowsRuntimeProviderKindV4.ManagedRuntime,
                features | DefenderWindowsRuntimeCapabilityV4.CoreClr, request, out handled);
        if (requirements.PreferredRuntime == DefenderManagedRuntimeFlavor.NetFramework)
            return Execute(DefenderWindowsRuntimeProviderKindV4.ManagedRuntime,
                features | DefenderWindowsRuntimeCapabilityV4.NetFramework, request, out handled);
        if (requirements.PreferredRuntime == DefenderManagedRuntimeFlavor.Mono)
            return Execute(DefenderWindowsRuntimeProviderKindV4.ManagedRuntime,
                features | DefenderWindowsRuntimeCapabilityV4.Mono, request, out handled);

        int result = Execute(DefenderWindowsRuntimeProviderKindV4.ManagedRuntime,
            features | DefenderWindowsRuntimeCapabilityV4.CoreClr, request, out handled);
        if (handled) return result;
        return Execute(DefenderWindowsRuntimeProviderKindV4.ManagedRuntime,
            features | DefenderWindowsRuntimeCapabilityV4.Mono, request, out handled);
    }

    private static DefenderWindowsRuntimeCapabilityV4 ManagedFeatureCapability(
        DefenderManagedRuntimeRequirements requirements)
    {
        DefenderWindowsRuntimeCapabilityV4 capability = DefenderWindowsRuntimeCapabilityV4.FullBcl;
        if ((requirements.RequiredCapabilities & DefenderWindowsRuntimeCapability.WinForms) != 0)
            capability |= DefenderWindowsRuntimeCapabilityV4.WinForms;
        if ((requirements.RequiredCapabilities & DefenderWindowsRuntimeCapability.Wpf) != 0)
            capability |= DefenderWindowsRuntimeCapabilityV4.Wpf;
        return capability;
    }

    private static void EnsureHostServices()
    {
        if (s_hostServicesInitialized != 0) return;
        s_mutex.Acquire();
        if (s_hostServicesInitialized == 0)
        {
            DefenderWindowsRuntimeHostServicesV4* services = (DefenderWindowsRuntimeHostServicesV4*)Kernel.AllocateKernelMemory(
                (nuint)sizeof(DefenderWindowsRuntimeHostServicesV4), 16);
            if (services != null)
            {
                *services = default;
                services->AbiVersion = ProviderAbiVersion;
                services->StructureBytes = (uint)sizeof(DefenderWindowsRuntimeHostServicesV4);
                services->Allocate = &HostAllocate;
                services->Release = &HostRelease;
                services->Log = &HostLog;
                services->ReadFile = &HostReadFile;
                services->WriteFile = &HostWriteFile;
                services->OpenChannel = &HostOpenChannel;
                services->ChannelCall = &HostChannelCall;
                services->CloseChannel = &HostCloseChannel;
                services->MonotonicMicroseconds = &HostMonotonicMicroseconds;
                services->CheckCancelled = &HostCheckCancelled;
                s_hostServices = services;
                s_hostServicesInitialized = 1;
            }
        }
        s_mutex.Release();
    }

    [UnmanagedCallersOnly]
    private static void* HostAllocate(void* context, ulong bytes, uint alignment, uint flags)
    {
        if (bytes == 0 || bytes > MaximumOperationBytes || alignment == 0 || alignment > 65536 ||
            (alignment & (alignment - 1)) != 0) return null;
        return Kernel.AllocateKernelMemory((nuint)bytes, (nuint)alignment);
    }

    [UnmanagedCallersOnly]
    private static void HostRelease(void* context, void* memory, ulong bytes)
    {
        if (memory != null) Kernel.FreeKernelMemory(memory);
    }

    [UnmanagedCallersOnly]
    private static int HostLog(void* context, uint level, byte* component, uint componentBytes,
        byte* message, uint messageBytes)
    {
        if (componentBytes > 64 || messageBytes > 4096 ||
            (componentBytes != 0 && component == null) || (messageBytes != 0 && message == null)) return -2;
        byte* separator = stackalloc byte[2] { (byte)':', (byte)' ' };
        byte* newline = stackalloc byte[1] { (byte)'\n' };
        if (componentBytes != 0) Kernel.ConsoleWriteAscii(component, (int)componentBytes);
        if (componentBytes != 0 && messageBytes != 0) Kernel.ConsoleWriteAscii(separator, 2);
        if (messageBytes != 0) Kernel.ConsoleWriteAscii(message, (int)messageBytes);
        Kernel.ConsoleWriteAscii(newline, 1);
        return 0;
    }

    [UnmanagedCallersOnly]
    private static int HostReadFile(void* context, byte* path, uint pathBytes, ulong offset,
        void* destination, ulong capacity, ulong* readBytes)
    {
        if (readBytes != null) *readBytes = 0;
        if (path == null || pathBytes == 0 || pathBytes > 4096 || destination == null ||
            offset > uint.MaxValue || capacity > int.MaxValue) return -2;
        int read;
        bool ok = StorageStack.ReadFileRange(path, (int)pathBytes, (uint)offset, (byte*)destination,
            (int)capacity, out read);
        if (readBytes != null) *readBytes = (ulong)(read < 0 ? 0 : read);
        return ok ? 0 : -1;
    }

    [UnmanagedCallersOnly]
    private static int HostWriteFile(void* context, byte* path, uint pathBytes, ulong offset,
        void* source, ulong sourceBytes)
    {
        if (path == null || pathBytes == 0 || pathBytes > 4096 || source == null ||
            offset > uint.MaxValue || sourceBytes > int.MaxValue) return -2;
        int written;
        bool ok = StorageStack.WriteFileRange(path, (int)pathBytes, (uint)offset, (byte*)source,
            (int)sourceBytes, out written);
        return ok && written == (int)sourceBytes ? 0 : -1;
    }

    [UnmanagedCallersOnly]
    private static int HostOpenChannel(void* context, uint channelKind, ulong* channel)
    {
        if (channel != null) *channel = 0;
        return -7;
    }

    [UnmanagedCallersOnly]
    private static int HostChannelCall(void* context, ulong channel, uint operation, void* request,
        ulong requestBytes, void* response, ulong responseCapacity, ulong* responseBytes)
    {
        if (responseBytes != null) *responseBytes = 0;
        return -7;
    }

    [UnmanagedCallersOnly]
    private static int HostCloseChannel(void* context, ulong channel) => channel == 0 ? -2 : 0;

    [UnmanagedCallersOnly]
    private static ulong HostMonotonicMicroseconds(void* context) => Kernel.ClockTicks * 10000UL;

    [UnmanagedCallersOnly]
    private static int HostCheckCancelled(void* context, ulong operationId) =>
        IsCancelled(operationId) ? 1 : 0;

    private static void MarkCancelled(ulong operationId)
    {
        s_mutex.Acquire();
        fixed (ulong* ids = s_cancellations.OperationIds)
        {
            int free = -1; bool exists = false;
            for (int index = 0; index < 64; index++)
            {
                if (ids[index] == operationId) { exists = true; break; }
                if (ids[index] == 0 && free < 0) free = index;
            }
            if (!exists)
            {
                if (free >= 0) ids[free] = operationId;
                else ids[(int)(operationId & 63UL)] = operationId;
            }
        }
        s_mutex.Release();
    }

    private static void ClearCancelled(ulong operationId)
    {
        if (operationId == 0) return;
        s_mutex.Acquire();
        fixed (ulong* ids = s_cancellations.OperationIds)
            for (int index = 0; index < 64; index++)
                if (ids[index] == operationId) ids[index] = 0;
        s_mutex.Release();
    }

    private static bool IsCancelled(ulong operationId)
    {
        if (operationId == 0) return false;
        bool found = false;
        s_mutex.Acquire();
        fixed (ulong* ids = s_cancellations.OperationIds)
            for (int index = 0; index < 64; index++)
                if (ids[index] == operationId) { found = true; break; }
        s_mutex.Release();
        return found;
    }

    private static int SnapshotCandidates(DefenderWindowsRuntimeProviderKindV4 kind,
        DefenderWindowsRuntimeCapabilityV4 required,
        DefenderWindowsRuntimeProviderRegistrationV4* output, int* slots, uint* scores, int capacity)
    {
        int count = 0;
        s_mutex.Acquire();
        fixed (byte* providerBytes = s_providers.Bytes)
        fixed (byte* stateBytes = s_states.Bytes)
        {
            for (int index = 0; index < MaximumProviders && count < capacity; index++)
            {
                DefenderWindowsRuntimeProviderRegistrationV4* provider =
                    (DefenderWindowsRuntimeProviderRegistrationV4*)(providerBytes + index * ProviderRecordBytes);
                ProviderState* state = (ProviderState*)(stateBytes + index * StateRecordBytes);
                if (provider->AbiVersion != ProviderAbiVersion || provider->Kind != kind ||
                    state->Quarantined != 0 || (provider->Capabilities & required) != required ||
                    state->Active >= provider->MaximumConcurrentOperations) continue;
                output[count] = *provider;
                slots[count] = index;
                scores[count] = provider->Priority;
                count++;
            }
        }
        s_mutex.Release();
        return count;
    }

    private static bool TryReserve(int slot, DefenderWindowsRuntimeProviderRegistrationV4* candidate,
        DefenderWindowsRuntimeProviderKindV4 kind, DefenderWindowsRuntimeCapabilityV4 required,
        out DefenderWindowsRuntimeProviderRegistrationV4 provider)
    {
        provider = default;
        if (slot < 0 || slot >= MaximumProviders || candidate == null) return false;
        bool reserved = false;
        s_mutex.Acquire();
        fixed (byte* providerBytes = s_providers.Bytes)
        fixed (byte* stateBytes = s_states.Bytes)
        {
            DefenderWindowsRuntimeProviderRegistrationV4* current =
                (DefenderWindowsRuntimeProviderRegistrationV4*)(providerBytes + slot * ProviderRecordBytes);
            ProviderState* state = (ProviderState*)(stateBytes + slot * StateRecordBytes);
            if (current->AbiVersion == ProviderAbiVersion && current->Kind == kind &&
                state->Quarantined == 0 && (current->Capabilities & required) == required &&
                state->Active < current->MaximumConcurrentOperations && SameIdentity(current, candidate))
            {
                state->Active++;
                provider = *current;
                reserved = true;
            }
        }
        s_mutex.Release();
        return reserved;
    }

    private static int SnapshotHealthyProviders(DefenderWindowsRuntimeProviderKindV4 kind,
        DefenderWindowsRuntimeProviderRegistrationV4* output, int capacity)
    {
        int count = 0;
        s_mutex.Acquire();
        fixed (byte* providerBytes = s_providers.Bytes)
        fixed (byte* stateBytes = s_states.Bytes)
        {
            for (int index = 0; index < MaximumProviders && count < capacity; index++)
            {
                DefenderWindowsRuntimeProviderRegistrationV4* provider =
                    (DefenderWindowsRuntimeProviderRegistrationV4*)(providerBytes + index * ProviderRecordBytes);
                ProviderState* state = (ProviderState*)(stateBytes + index * StateRecordBytes);
                if (provider->AbiVersion == ProviderAbiVersion && provider->Kind == kind &&
                    state->Quarantined == 0) output[count++] = *provider;
            }
        }
        s_mutex.Release();
        return count;
    }

    private static int SnapshotProviders(DefenderWindowsRuntimeProviderRegistrationV4* output, int capacity)
    {
        int count = 0;
        s_mutex.Acquire();
        fixed (byte* providerBytes = s_providers.Bytes)
        {
            for (int index = 0; index < MaximumProviders && count < capacity; index++)
            {
                DefenderWindowsRuntimeProviderRegistrationV4* provider =
                    (DefenderWindowsRuntimeProviderRegistrationV4*)(providerBytes + index * ProviderRecordBytes);
                if (provider->AbiVersion == ProviderAbiVersion) output[count++] = *provider;
            }
        }
        s_mutex.Release();
        return count;
    }

    private static DefenderWindowsRuntimeCapabilityV4 MachineCapability(DefenderPortableMachine machine)
    {
        if (machine == DefenderPortableMachine.I386) return DefenderWindowsRuntimeCapabilityV4.X86;
        if (machine == DefenderPortableMachine.Amd64) return DefenderWindowsRuntimeCapabilityV4.X64;
        if (machine == DefenderPortableMachine.ArmNt) return DefenderWindowsRuntimeCapabilityV4.Arm32 |
            DefenderWindowsRuntimeCapabilityV4.Thumb2;
        if (machine == DefenderPortableMachine.Arm64) return DefenderWindowsRuntimeCapabilityV4.Arm64;
        return DefenderWindowsRuntimeCapabilityV4.None;
    }

    private static DefenderWindowsRuntimeCapabilityV4 GraphicsCapability(uint api)
    {
        if (api >= 9 && api <= 11) return DefenderWindowsRuntimeCapabilityV4.Dxvk |
            DefenderWindowsRuntimeCapabilityV4.Vulkan;
        if (api == 12) return DefenderWindowsRuntimeCapabilityV4.Vkd3d |
            DefenderWindowsRuntimeCapabilityV4.Vulkan;
        if (api == 20 || api == 21) return DefenderWindowsRuntimeCapabilityV4.DirectXComplete;
        if (api == 30) return DefenderWindowsRuntimeCapabilityV4.Audio;
        return DefenderWindowsRuntimeCapabilityV4.DirectXComplete;
    }

    private static DefenderCompatibilityLaunchResult MapLaunchResult(int result)
    {
        if (result >= 0) return DefenderCompatibilityLaunchResult.Success;
        if (result == -1) return DefenderCompatibilityLaunchResult.ProviderUnavailable;
        if (result == -2) return DefenderCompatibilityLaunchResult.InvalidImage;
        if (result == -3) return DefenderCompatibilityLaunchResult.SignatureRejected;
        if (result == -4) return DefenderCompatibilityLaunchResult.ResourceLimit;
        return DefenderCompatibilityLaunchResult.LaunchFailure;
    }

    private static void Complete(int slot, int result, uint maximumCrashes, ulong operationId)
    {
        DefenderWindowsRuntimeProviderRegistrationV4 removedProvider = default;
        bool removed = false;
        s_mutex.Acquire();
        fixed (byte* providerBytes = s_providers.Bytes)
        fixed (byte* stateBytes = s_states.Bytes)
        {
            DefenderWindowsRuntimeProviderRegistrationV4* provider =
                (DefenderWindowsRuntimeProviderRegistrationV4*)(providerBytes + slot * ProviderRecordBytes);
            ProviderState* state = (ProviderState*)(stateBytes + slot * StateRecordBytes);
            if (state->Active != 0) state->Active--;
            if (result >= 0) { state->Completed++; }
            else
            {
                state->Failed++;
                if (result == -5) state->Crashes++;
                if (result == -6) state->Timeouts++;
                if (state->Crashes >= maximumCrashes && maximumCrashes != 0 && state->Quarantined == 0)
                    state->Quarantined = 1;
            }
            if (state->Quarantined == 2 && state->Active == 0 && provider->AbiVersion == ProviderAbiVersion)
            {
                removedProvider = *provider;
                *provider = default;
                *state = default;
                removed = true;
            }
        }
        s_mutex.Release();
        if (removed && removedProvider.Shutdown != null)
            removedProvider.Shutdown(removedProvider.ProviderContext);
        ClearCancelled(operationId);
    }

    private static bool ValidateRegistration(DefenderWindowsRuntimeProviderRegistrationV4* registration)
    {
        if (registration == null || registration->AbiVersion != ProviderAbiVersion ||
            (byte)registration->Kind < 1 || (byte)registration->Kind > 6 || registration->Execute == null ||
            registration->SignatureTrusted == 0 || registration->SandboxVerified == 0 ||
            registration->SyscallFilterVerified == 0 || registration->NamespaceIsolationVerified == 0 ||
            registration->ControlFlowIntegrityVerified == 0 || registration->WriteXorExecuteVerified == 0 ||
            registration->ReproducibleBuildVerified == 0 || registration->MaximumConcurrentOperations == 0 ||
            registration->MaximumConcurrentOperations > 256 || registration->MaximumCrashesPerBoot > 32 ||
            registration->MaximumOperationBytes < MinimumOperationBytes ||
            registration->MaximumOperationBytes > MaximumOperationBytes || !HasDigest(registration->ImageSha256)) return false;
        return HasName(registration->ProviderName) && HasName(registration->ProviderVersion);
    }

    private static ulong NextOperationId()
    {
        s_mutex.Acquire();
        ulong value = s_nextOperationId++;
        if (s_nextOperationId == 0) s_nextOperationId = 1;
        s_mutex.Release();
        return value;
    }

    private static bool SameIdentity(DefenderWindowsRuntimeProviderRegistrationV4* left,
        DefenderWindowsRuntimeProviderRegistrationV4* right)
    {
        return left->Kind == right->Kind && DigestEquals(left->ImageSha256, right->ImageSha256);
    }

    private static bool DigestEquals(byte* left, byte* right)
    {
        byte difference = 0;
        for (int index = 0; index < 32; index++) difference |= (byte)(left[index] ^ right[index]);
        return difference == 0;
    }

    private static bool HasDigest(byte* digest)
    {
        byte aggregate = 0;
        for (int index = 0; index < 32; index++) aggregate |= digest[index];
        return aggregate != 0;
    }

    private static bool HasName(byte* name)
    {
        for (int index = 0; index < 24; index++) if (name[index] != 0) return true;
        return false;
    }
}
