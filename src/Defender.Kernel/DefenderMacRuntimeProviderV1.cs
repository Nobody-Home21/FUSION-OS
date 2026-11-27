using System;
using System.Runtime.InteropServices;

[Flags]
internal enum DefenderMacRuntimeCapabilityV1 : ulong
{
    None=0, X86_64=1UL<<0, Arm64=1UL<<1, Arm64e=1UL<<2, Universal2=1UL<<3,
    RosettaTranslation=1UL<<4, MachO=1UL<<5, Dyld=1UL<<6, DyldSharedCache=1UL<<7,
    MachIpc=1UL<<8, DarwinBsd=1UL<<9, LibSystem=1UL<<10, ObjectiveC=1UL<<11,
    CoreFoundation=1UL<<12, Foundation=1UL<<13, AppKit=1UL<<14, Cocoa=1UL<<15,
    QuartzCore=1UL<<16, CoreGraphics=1UL<<17, CoreText=1UL<<18, Metal=1UL<<19,
    OpenGl=1UL<<20, AudioToolbox=1UL<<21, CoreAudio=1UL<<22, AvFoundation=1UL<<23,
    SwiftRuntime=1UL<<24, BlocksRuntime=1UL<<25, GrandCentralDispatch=1UL<<26,
    DmgUdif=1UL<<27, HfsPlus=1UL<<28, ApfsReadOnly=1UL<<29, CodeSignature=1UL<<30,
    Entitlements=1UL<<31, KeychainCompat=1UL<<32, Sandbox=1UL<<33, Debugger=1UL<<34,
    Snapshot=1UL<<35, PkgXar=1UL<<36, InstallerScripts=1UL<<37, BomPayload=1UL<<38
}

internal enum DefenderMacRuntimeProviderKindV1 : byte
{ CpuTranslator=1, DarwinRuntime=2, FrameworkRuntime=3, GraphicsRuntime=4, DiskImageRuntime=5, SignatureRuntime=6 }

internal enum DefenderMacRuntimeOperationV1 : uint
{ InspectMachO=1, LaunchMachO=2, LaunchBundle=3, MountDiskImage=4, UnmountDiskImage=5,
  ResolveFramework=6, InvokeFramework=7, CreateGraphicsObject=8, VerifyCodeSignature=9,
  QueryDiagnostics=10, CreateSnapshot=11, RestoreSnapshot=12, InstallPackage=13 }

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderMacRuntimeBufferV1
{
    internal void* Data;
    internal ulong Bytes;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderMacRuntimeRequestV1
{
    internal uint StructureBytes;
    internal DefenderMacRuntimeOperationV1 Operation;
    internal ulong OperationId;
    internal DefenderMacRuntimeCapabilityV1 RequiredCapabilities;
    internal ulong MemoryLimitBytes;
    internal ulong TimeLimitMicroseconds;
    internal uint OwnerProcessId;
    internal uint Flags;
    internal DefenderMacRuntimeBufferV1 Input0;
    internal DefenderMacRuntimeBufferV1 Input1;
    internal DefenderMacRuntimeBufferV1 Input2;
    internal DefenderMacRuntimeBufferV1 Output;
    internal ulong Argument0;
    internal ulong Argument1;
    internal ulong Argument2;
    internal ulong Argument3;
}


[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderMacRuntimeHostServicesV1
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
internal unsafe struct DefenderMacRuntimeProviderRegistrationV1
{
    internal uint AbiVersion;
    internal DefenderMacRuntimeProviderKindV1 Kind;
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
    internal DefenderMacRuntimeCapabilityV1 Capabilities;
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
    internal delegate* unmanaged<void*, DefenderMacRuntimeRequestV1*, uint*, int> Probe;
    internal delegate* unmanaged<void*, DefenderMacRuntimeRequestV1*, int> Execute;
    internal delegate* unmanaged<void*, ulong, int> Cancel;
    internal delegate* unmanaged<void*, uint*, int> Health;
}

[StructLayout(LayoutKind.Sequential, Size = 16 * 256)]
internal unsafe struct DefenderMacRuntimeProviderStorageV1
{
    internal fixed byte Bytes[16 * 256];
}

[StructLayout(LayoutKind.Sequential, Size = 16 * 32)]
internal unsafe struct DefenderMacRuntimeProviderStateStorageV1
{
    internal fixed byte Bytes[16 * 32];
}

[StructLayout(LayoutKind.Sequential, Size = 64 * 8)]
internal unsafe struct DefenderMacRuntimeCancellationStorageV1
{
    internal fixed ulong OperationIds[64];
}

internal static unsafe class DefenderMacRuntimeProviderV1
{
    internal const uint ProviderAbiVersion = 1;
    private const int MaximumProviders = 16;
    private const int ProviderRecordBytes = 256;
    private const int StateRecordBytes = 32;
    private const ulong MinimumOperationBytes = 16UL * 1024UL * 1024UL;
    private const ulong MaximumOperationBytes = 8UL * 1024UL * 1024UL * 1024UL;
    private static DefenderMacRuntimeProviderStorageV1 s_providers;
    private static DefenderMacRuntimeProviderStateStorageV1 s_states;
    private static DefenderMacRuntimeCancellationStorageV1 s_cancellations;
    private static DefenderMacRuntimeHostServicesV1* s_hostServices;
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

    internal static bool Register(DefenderMacRuntimeProviderRegistrationV1* registration)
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
                DefenderMacRuntimeProviderRegistrationV1* current =
                    (DefenderMacRuntimeProviderRegistrationV1*)(providerBytes + index * ProviderRecordBytes);
                if (current->AbiVersion == 0 && target < 0) target = index;
                if (current->AbiVersion == ProviderAbiVersion && SameIdentity(current, registration))
                { duplicate = true; break; }
            }
            if (!duplicate && target >= 0)
            {
                DefenderMacRuntimeProviderRegistrationV1* stored =
                    (DefenderMacRuntimeProviderRegistrationV1*)(providerBytes + target * ProviderRecordBytes);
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
        SystemLogManager.Log(SystemLogLevel.Audit, "macprovider",
            "macOS runtime ABI v1 provider registered and initialized.");
        return true;
    }

    internal static bool Unregister(DefenderMacRuntimeProviderKindV1 kind, byte* digest)
    {
        if (digest == null) return false;
        DefenderMacRuntimeProviderRegistrationV1 removedProvider = default;
        bool removed = false;
        s_mutex.Acquire();
        fixed (byte* providerBytes = s_providers.Bytes)
        fixed (byte* stateBytes = s_states.Bytes)
        {
            for (int index = 0; index < MaximumProviders; index++)
            {
                DefenderMacRuntimeProviderRegistrationV1* current =
                    (DefenderMacRuntimeProviderRegistrationV1*)(providerBytes + index * ProviderRecordBytes);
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

    internal static bool Retire(DefenderMacRuntimeProviderKindV1 kind, byte* digest)
    {
        if (digest == null) return false;
        DefenderMacRuntimeProviderRegistrationV1 removedProvider = default;
        bool found = false;
        bool removed = false;
        s_mutex.Acquire();
        fixed (byte* providerBytes = s_providers.Bytes)
        fixed (byte* stateBytes = s_states.Bytes)
        {
            for (int index = 0; index < MaximumProviders; index++)
            {
                DefenderMacRuntimeProviderRegistrationV1* current =
                    (DefenderMacRuntimeProviderRegistrationV1*)(providerBytes + index * ProviderRecordBytes);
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

    internal static int Execute(DefenderMacRuntimeProviderKindV1 kind,
        DefenderMacRuntimeCapabilityV1 required, DefenderMacRuntimeRequestV1* request, out bool handled)
    {
        handled = false;
        if (request == null) return -2;
        request->StructureBytes = (uint)sizeof(DefenderMacRuntimeRequestV1);
        if (request->OperationId == 0) request->OperationId = NextOperationId();
        request->RequiredCapabilities = required;

        DefenderMacRuntimeProviderRegistrationV1* candidates =
            stackalloc DefenderMacRuntimeProviderRegistrationV1[MaximumProviders];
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
            DefenderMacRuntimeProviderRegistrationV1 provider;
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

    internal static DefenderCompatibilityLaunchResult InspectMachO(byte* path,int length,DefenderMacRuntimeCapabilityV1 arch,out bool handled){DefenderMacRuntimeRequestV1 r=default;r.Operation=DefenderMacRuntimeOperationV1.InspectMachO;r.Input0.Data=path;r.Input0.Bytes=(ulong)(length<0?0:length);int x=Execute(DefenderMacRuntimeProviderKindV1.DarwinRuntime,DefenderMacRuntimeCapabilityV1.MachO|DefenderMacRuntimeCapabilityV1.Dyld|arch,&r,out handled);return MapLaunchResult(x);}
    internal static DefenderCompatibilityLaunchResult LaunchMachO(byte* path,int length,byte* args,int argLength,uint owner,DefenderMacRuntimeCapabilityV1 required,out bool handled){DefenderMacRuntimeRequestV1 r=default;r.Operation=DefenderMacRuntimeOperationV1.LaunchMachO;r.Input0.Data=path;r.Input0.Bytes=(ulong)(length<0?0:length);r.Input1.Data=args;r.Input1.Bytes=(ulong)(argLength<0?0:argLength);r.OwnerProcessId=owner;int x=Execute(DefenderMacRuntimeProviderKindV1.DarwinRuntime,required,&r,out handled);return MapLaunchResult(x);}
    internal static DefenderCompatibilityLaunchResult LaunchBundle(byte* bundle,int bundleLength,byte* executable,int executableLength,byte* args,int argLength,uint owner,DefenderMacRuntimeCapabilityV1 required,out bool handled){DefenderMacRuntimeRequestV1 r=default;r.Operation=DefenderMacRuntimeOperationV1.LaunchBundle;r.Input0.Data=bundle;r.Input0.Bytes=(ulong)(bundleLength<0?0:bundleLength);r.Input1.Data=executable;r.Input1.Bytes=(ulong)(executableLength<0?0:executableLength);r.Input2.Data=args;r.Input2.Bytes=(ulong)(argLength<0?0:argLength);r.OwnerProcessId=owner;int x=Execute(DefenderMacRuntimeProviderKindV1.FrameworkRuntime,required,&r,out handled);if(!handled||x<0){bool darwinHandled;int fallback=Execute(DefenderMacRuntimeProviderKindV1.DarwinRuntime,required,&r,out darwinHandled);if(darwinHandled){handled=true;x=fallback;}}return MapLaunchResult(x);}
    internal static int MountDiskImage(byte* path,int length,byte* output,int capacity,uint flags,out bool handled){DefenderMacRuntimeRequestV1 r=default;r.Operation=DefenderMacRuntimeOperationV1.MountDiskImage;r.Input0.Data=path;r.Input0.Bytes=(ulong)(length<0?0:length);r.Output.Data=output;r.Output.Bytes=(ulong)(capacity<0?0:capacity);r.Flags=flags;DefenderMacRuntimeCapabilityV1 c=DefenderMacRuntimeCapabilityV1.DmgUdif|((flags&2)!=0?DefenderMacRuntimeCapabilityV1.ApfsReadOnly:DefenderMacRuntimeCapabilityV1.HfsPlus);return Execute(DefenderMacRuntimeProviderKindV1.DiskImageRuntime,c,&r,out handled);}
    internal static int InstallPackage(byte* path,int length,uint owner,ulong compressedToc,ulong uncompressedToc,uint checksum,out bool handled){DefenderMacRuntimeRequestV1 r=default;r.Operation=DefenderMacRuntimeOperationV1.InstallPackage;r.Input0.Data=path;r.Input0.Bytes=(ulong)(length<0?0:length);r.OwnerProcessId=owner;r.Argument0=compressedToc;r.Argument1=uncompressedToc;r.Argument2=checksum;r.Flags=1;DefenderMacRuntimeCapabilityV1 c=DefenderMacRuntimeCapabilityV1.PkgXar|DefenderMacRuntimeCapabilityV1.CodeSignature|DefenderMacRuntimeCapabilityV1.BomPayload|DefenderMacRuntimeCapabilityV1.InstallerScripts;int x=Execute(DefenderMacRuntimeProviderKindV1.DiskImageRuntime,c,&r,out handled);if(!handled||x<0){bool darwinHandled;int fallback=Execute(DefenderMacRuntimeProviderKindV1.DarwinRuntime,c,&r,out darwinHandled);if(darwinHandled){handled=true;x=fallback;}}return x;}
    internal static int VerifyCodeSignature(byte* path,int length,byte* output,int capacity,out bool handled){DefenderMacRuntimeRequestV1 r=default;r.Operation=DefenderMacRuntimeOperationV1.VerifyCodeSignature;r.Input0.Data=path;r.Input0.Bytes=(ulong)(length<0?0:length);r.Output.Data=output;r.Output.Bytes=(ulong)(capacity<0?0:capacity);return Execute(DefenderMacRuntimeProviderKindV1.SignatureRuntime,DefenderMacRuntimeCapabilityV1.CodeSignature|DefenderMacRuntimeCapabilityV1.Entitlements,&r,out handled);}
    internal static bool Cancel(ulong id){if(id==0)return false;MarkCancelled(id);DefenderMacRuntimeProviderRegistrationV1* a=stackalloc DefenderMacRuntimeProviderRegistrationV1[MaximumProviders];int n=SnapshotProviders(a,MaximumProviders);bool ok=false;for(int i=0;i<n;i++)if(a[i].Cancel!=null&&a[i].Cancel(a[i].ProviderContext,id)>=0)ok=true;return ok;}
    internal static int QueryHealth(DefenderMacRuntimeProviderKindV1 kind,uint* flags){if(flags==null)return -2;*flags=0;DefenderMacRuntimeProviderRegistrationV1* a=stackalloc DefenderMacRuntimeProviderRegistrationV1[MaximumProviders];int n=SnapshotHealthyProviders(kind,a,MaximumProviders),healthy=0;for(int i=0;i<n;i++){uint f=1;if(a[i].Health!=null&&a[i].Health(a[i].ProviderContext,&f)<0)continue;*flags|=f;healthy++;}return healthy;}

    private static void EnsureHostServices()
    {
        if (s_hostServicesInitialized != 0) return;
        s_mutex.Acquire();
        if (s_hostServicesInitialized == 0)
        {
            DefenderMacRuntimeHostServicesV1* services = (DefenderMacRuntimeHostServicesV1*)Kernel.AllocateKernelMemory(
                (nuint)sizeof(DefenderMacRuntimeHostServicesV1), 16);
            if (services != null)
            {
                *services = default;
                services->AbiVersion = ProviderAbiVersion;
                services->StructureBytes = (uint)sizeof(DefenderMacRuntimeHostServicesV1);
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

    private static int SnapshotCandidates(DefenderMacRuntimeProviderKindV1 kind,
        DefenderMacRuntimeCapabilityV1 required,
        DefenderMacRuntimeProviderRegistrationV1* output, int* slots, uint* scores, int capacity)
    {
        int count = 0;
        s_mutex.Acquire();
        fixed (byte* providerBytes = s_providers.Bytes)
        fixed (byte* stateBytes = s_states.Bytes)
        {
            for (int index = 0; index < MaximumProviders && count < capacity; index++)
            {
                DefenderMacRuntimeProviderRegistrationV1* provider =
                    (DefenderMacRuntimeProviderRegistrationV1*)(providerBytes + index * ProviderRecordBytes);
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

    private static bool TryReserve(int slot, DefenderMacRuntimeProviderRegistrationV1* candidate,
        DefenderMacRuntimeProviderKindV1 kind, DefenderMacRuntimeCapabilityV1 required,
        out DefenderMacRuntimeProviderRegistrationV1 provider)
    {
        provider = default;
        if (slot < 0 || slot >= MaximumProviders || candidate == null) return false;
        bool reserved = false;
        s_mutex.Acquire();
        fixed (byte* providerBytes = s_providers.Bytes)
        fixed (byte* stateBytes = s_states.Bytes)
        {
            DefenderMacRuntimeProviderRegistrationV1* current =
                (DefenderMacRuntimeProviderRegistrationV1*)(providerBytes + slot * ProviderRecordBytes);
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

    private static int SnapshotHealthyProviders(DefenderMacRuntimeProviderKindV1 kind,
        DefenderMacRuntimeProviderRegistrationV1* output, int capacity)
    {
        int count = 0;
        s_mutex.Acquire();
        fixed (byte* providerBytes = s_providers.Bytes)
        fixed (byte* stateBytes = s_states.Bytes)
        {
            for (int index = 0; index < MaximumProviders && count < capacity; index++)
            {
                DefenderMacRuntimeProviderRegistrationV1* provider =
                    (DefenderMacRuntimeProviderRegistrationV1*)(providerBytes + index * ProviderRecordBytes);
                ProviderState* state = (ProviderState*)(stateBytes + index * StateRecordBytes);
                if (provider->AbiVersion == ProviderAbiVersion && provider->Kind == kind &&
                    state->Quarantined == 0) output[count++] = *provider;
            }
        }
        s_mutex.Release();
        return count;
    }

    private static int SnapshotProviders(DefenderMacRuntimeProviderRegistrationV1* output, int capacity)
    {
        int count = 0;
        s_mutex.Acquire();
        fixed (byte* providerBytes = s_providers.Bytes)
        {
            for (int index = 0; index < MaximumProviders && count < capacity; index++)
            {
                DefenderMacRuntimeProviderRegistrationV1* provider =
                    (DefenderMacRuntimeProviderRegistrationV1*)(providerBytes + index * ProviderRecordBytes);
                if (provider->AbiVersion == ProviderAbiVersion) output[count++] = *provider;
            }
        }
        s_mutex.Release();
        return count;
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
        DefenderMacRuntimeProviderRegistrationV1 removedProvider = default;
        bool removed = false;
        s_mutex.Acquire();
        fixed (byte* providerBytes = s_providers.Bytes)
        fixed (byte* stateBytes = s_states.Bytes)
        {
            DefenderMacRuntimeProviderRegistrationV1* provider =
                (DefenderMacRuntimeProviderRegistrationV1*)(providerBytes + slot * ProviderRecordBytes);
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

    private static bool ValidateRegistration(DefenderMacRuntimeProviderRegistrationV1* registration)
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

    private static bool SameIdentity(DefenderMacRuntimeProviderRegistrationV1* left,
        DefenderMacRuntimeProviderRegistrationV1* right)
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
