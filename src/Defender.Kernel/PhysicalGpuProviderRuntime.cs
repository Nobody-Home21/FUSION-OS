using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderPhysicalGpuProviderRegistration
{
    internal uint AbiVersion;
    internal uint StructureBytes;
    internal DefenderGpuProviderKind Kind;
    internal byte GenerationClass;
    internal ushort VendorId;
    internal ushort DeviceId;
    internal ushort Reserved0;
    internal uint BrokerProcessId;
    internal uint MaximumCommandBytes;
    internal byte SignatureTrusted;
    internal byte FirmwareTrusted;
    internal byte BrokerIsolated;
    internal byte Reserved1;
    internal fixed byte ImageSha256[32];
    internal fixed byte FirmwareSha256[32];
    internal delegate* unmanaged<ushort, ushort, byte, bool> ProbeExactDevice;
    internal delegate* unmanaged<uint, bool> Start;
    internal delegate* unmanaged<void> Stop;
    internal delegate* unmanaged<byte*, int, uint*, int, ulong*, bool> ValidateCommand;
    internal delegate* unmanaged<byte*, int, uint*, int, ulong, ulong*, bool> Submit;
    internal delegate* unmanaged<ulong, bool> PollFence;
    internal delegate* unmanaged<bool> HandleInterrupt;
    internal delegate* unmanaged<bool> Recover;
}

internal static unsafe class DefenderPhysicalGpuProviderRuntime
{
    private const uint ProviderAbiVersion = 1;
    private const int MinimumCommandBytes = 64;
    private const int MaximumCommandBytes = 1024 * 1024;
    private static DefenderPhysicalGpuProviderRegistration s_intel;
    private static DefenderPhysicalGpuProviderRegistration s_amd;
    private static DefenderPhysicalGpuProviderRegistration s_nvidia;
    private static ulong s_intelFence;
    private static ulong s_amdFence;
    private static ulong s_nvidiaFence;
    private static byte s_intelReady;
    private static byte s_amdReady;
    private static byte s_nvidiaReady;
    private static KernelMutex s_mutex;
    private static KernelMutex s_callMutex;

    internal static uint AbiVersion => ProviderAbiVersion;

    internal static bool RegisterProvider(DefenderPhysicalGpuProviderRegistration* registration,
        DefenderGpuProviderAttestation* attestation)
    {
        if (!RegistrationIsValid(registration, attestation)) return false;
        s_callMutex.Acquire();
        s_mutex.Acquire();
        bool empty = !IsReadyNoLock(registration->Kind);
        s_mutex.Release();
        if (!empty || !registration->ProbeExactDevice(registration->VendorId,
            registration->DeviceId, registration->GenerationClass))
        { s_callMutex.Release(); return false; }
        if (!DefenderGpuKernelModeRuntime.RegisterProvider(attestation))
        { s_callMutex.Release(); return false; }
        if (!registration->Start(registration->BrokerProcessId))
        {
            DefenderGpuKernelModeRuntime.QuarantineProvider(registration->Kind);
            s_callMutex.Release();
            return false;
        }
        s_mutex.Acquire();
        StoreNoLock(registration);
        s_mutex.Release();
        s_callMutex.Release();
        return true;
    }

    internal static DefenderGraphicsSubmitStatus Submit(DefenderGpuProviderKind kind, uint processId,
        byte* command, int commandBytes, uint* handles, int handleCount, ulong waitFence, ulong* signalFence)
    {
        if (signalFence == null) return DefenderGraphicsSubmitStatus.InvalidHandle;
        *signalFence = 0;
        s_callMutex.Acquire();
        DefenderPhysicalGpuProviderRegistration provider;
        ulong previousFence;
        DefenderGpuCertificationState state = DefenderGpuKernelModeRuntime.State(kind);
        if (state < DefenderGpuCertificationState.IsolationReady ||
            state > DefenderGpuCertificationState.ProductionCertified ||
            !GetProvider(kind, out provider, out previousFence) || command == null || commandBytes <= 0 ||
            commandBytes > provider.MaximumCommandBytes || handles == null || handleCount <= 0 || handleCount > 64)
        { s_callMutex.Release(); return DefenderGraphicsSubmitStatus.UnsupportedBackend; }
        ulong writeMask = 0;
        if (!provider.ValidateCommand(command, commandBytes, handles, handleCount, &writeMask) ||
            (handleCount < 64 && (writeMask >> handleCount) != 0))
        { s_callMutex.Release(); return DefenderGraphicsSubmitStatus.ValidationFailed; }
        if (!DefenderGpuKernelModeRuntime.PinSubmissionBuffers(processId, handles, handleCount, waitFence))
        { s_callMutex.Release(); return DefenderGraphicsSubmitStatus.ValidationFailed; }
        ulong submittedFence = 0;
        bool submitted = provider.Submit(command, commandBytes, handles, handleCount, waitFence, &submittedFence);
        bool fenceValid = submitted && submittedFence != 0 && submittedFence > waitFence && submittedFence > previousFence;
        DefenderGpuKernelModeRuntime.CompleteSubmission(processId, handles, handleCount,
            fenceValid ? submittedFence : 0, writeMask);
        if (!fenceValid)
        {
            DefenderGpuKernelModeRuntime.QuarantineProvider(kind);
            DisableStored(kind, &provider);
            s_callMutex.Release();
            return submitted ? DefenderGraphicsSubmitStatus.ValidationFailed : DefenderGraphicsSubmitStatus.DeviceLost;
        }
        s_mutex.Acquire();
        SetFenceNoLock(kind, submittedFence);
        s_mutex.Release();
        *signalFence = submittedFence;
        s_callMutex.Release();
        return DefenderGraphicsSubmitStatus.Success;
    }

    internal static bool PollFence(DefenderGpuProviderKind kind, ulong fence)
    {
        if (fence == 0) return false;
        s_callMutex.Acquire();
        DefenderPhysicalGpuProviderRegistration provider; ulong last;
        DefenderGpuCertificationState state = DefenderGpuKernelModeRuntime.State(kind);
        bool result = state >= DefenderGpuCertificationState.IsolationReady &&
            state <= DefenderGpuCertificationState.ProductionCertified &&
            GetProvider(kind, out provider, out last) && fence <= last && provider.PollFence(fence);
        s_callMutex.Release();
        return result;
    }

    internal static bool DispatchInterrupt(DefenderGpuProviderKind kind)
    {
        s_callMutex.Acquire();
        DefenderPhysicalGpuProviderRegistration provider; ulong last;
        DefenderGpuCertificationState state = DefenderGpuKernelModeRuntime.State(kind);
        if (state < DefenderGpuCertificationState.IsolationReady ||
            state > DefenderGpuCertificationState.ProductionCertified ||
            !GetProvider(kind, out provider, out last)) { s_callMutex.Release(); return false; }
        bool handled = provider.HandleInterrupt();
        if (!handled)
        {
            handled = provider.Recover();
            if (handled)
            {
                s_mutex.Acquire(); SetFenceNoLock(kind, 0); s_mutex.Release();
            }
            else
            {
                DefenderGpuKernelModeRuntime.QuarantineProvider(kind);
                DisableStored(kind, &provider);
            }
        }
        s_callMutex.Release();
        return handled;
    }

    internal static bool Recover(DefenderGpuProviderKind kind, uint faultingProcessId)
    {
        s_callMutex.Acquire();
        DefenderPhysicalGpuProviderRegistration provider; ulong last;
        if (!GetProvider(kind, out provider, out last)) { s_callMutex.Release(); return false; }
        if (faultingProcessId != 0) DefenderGpuKernelModeRuntime.ReportHang(faultingProcessId, kind);
        bool recovered = provider.Recover();
        if (!recovered)
        {
            DefenderGpuKernelModeRuntime.QuarantineProvider(kind);
            DisableStored(kind, &provider);
        }
        else if (faultingProcessId != 0)
        {
            // ReportHang quarantines the KMS state. Stop and remove the provider
            // after reset so a fresh signed attestation is required before reuse.
            DisableStored(kind, &provider);
        }
        else
        {
            s_mutex.Acquire(); SetFenceNoLock(kind, 0); s_mutex.Release();
        }
        s_callMutex.Release();
        return recovered;
    }

    internal static void Shutdown(DefenderGpuProviderKind kind)
    {
        s_callMutex.Acquire();
        DefenderPhysicalGpuProviderRegistration provider; ulong last;
        if (GetProvider(kind, out provider, out last))
        {
            DisableStored(kind, &provider);
            DefenderGpuKernelModeRuntime.QuarantineProvider(kind);
        }
        s_callMutex.Release();
    }

    private static bool RegistrationIsValid(DefenderPhysicalGpuProviderRegistration* registration,
        DefenderGpuProviderAttestation* attestation)
    {
        if (registration == null || attestation == null || registration->AbiVersion != ProviderAbiVersion ||
            registration->StructureBytes < sizeof(DefenderPhysicalGpuProviderRegistration) ||
            registration->Kind < DefenderGpuProviderKind.IntelConstrained ||
            registration->Kind > DefenderGpuProviderKind.NvidiaGsp || registration->GenerationClass == 0 ||
            registration->DeviceId == 0 || registration->BrokerProcessId == 0 ||
            registration->MaximumCommandBytes < MinimumCommandBytes || registration->MaximumCommandBytes > MaximumCommandBytes ||
            registration->SignatureTrusted == 0 || registration->FirmwareTrusted == 0 || registration->BrokerIsolated == 0 ||
            !HasDigest(registration->ImageSha256) || !HasDigest(registration->FirmwareSha256) ||
            registration->ProbeExactDevice == null || registration->Start == null || registration->Stop == null ||
            registration->ValidateCommand == null || registration->Submit == null || registration->PollFence == null ||
            registration->HandleInterrupt == null || registration->Recover == null ||
            attestation->Kind != registration->Kind || !DigestEqual(attestation->ImageSha256, registration->ImageSha256)) return false;
        return registration->Kind == DefenderGpuProviderKind.IntelConstrained ? registration->VendorId == 0x8086 :
            registration->Kind == DefenderGpuProviderKind.AmdGpu ? registration->VendorId == 0x1002 :
            registration->VendorId == 0x10DE;
    }

    private static bool GetProvider(DefenderGpuProviderKind kind,
        out DefenderPhysicalGpuProviderRegistration provider, out ulong lastFence)
    {
        provider = default; lastFence = 0;
        s_mutex.Acquire();
        bool ready = IsReadyNoLock(kind);
        if (ready)
        {
            if (kind == DefenderGpuProviderKind.IntelConstrained) { provider = s_intel; lastFence = s_intelFence; }
            else if (kind == DefenderGpuProviderKind.AmdGpu) { provider = s_amd; lastFence = s_amdFence; }
            else if (kind == DefenderGpuProviderKind.NvidiaGsp) { provider = s_nvidia; lastFence = s_nvidiaFence; }
        }
        s_mutex.Release();
        return ready;
    }

    private static void StoreNoLock(DefenderPhysicalGpuProviderRegistration* registration)
    {
        if (registration->Kind == DefenderGpuProviderKind.IntelConstrained) { s_intel = *registration; s_intelFence = 0; s_intelReady = 1; }
        else if (registration->Kind == DefenderGpuProviderKind.AmdGpu) { s_amd = *registration; s_amdFence = 0; s_amdReady = 1; }
        else { s_nvidia = *registration; s_nvidiaFence = 0; s_nvidiaReady = 1; }
    }

    private static bool IsReadyNoLock(DefenderGpuProviderKind kind) =>
        kind == DefenderGpuProviderKind.IntelConstrained ? s_intelReady != 0 :
        kind == DefenderGpuProviderKind.AmdGpu ? s_amdReady != 0 :
        kind == DefenderGpuProviderKind.NvidiaGsp && s_nvidiaReady != 0;

    private static void SetFenceNoLock(DefenderGpuProviderKind kind, ulong fence)
    {
        if (kind == DefenderGpuProviderKind.IntelConstrained) s_intelFence = fence;
        else if (kind == DefenderGpuProviderKind.AmdGpu) s_amdFence = fence;
        else if (kind == DefenderGpuProviderKind.NvidiaGsp) s_nvidiaFence = fence;
    }

    private static void DisableStored(DefenderGpuProviderKind kind,
        DefenderPhysicalGpuProviderRegistration* provider)
    {
        provider->Stop();
        s_mutex.Acquire();
        if (kind == DefenderGpuProviderKind.IntelConstrained) { s_intel = default; s_intelFence = 0; s_intelReady = 0; }
        else if (kind == DefenderGpuProviderKind.AmdGpu) { s_amd = default; s_amdFence = 0; s_amdReady = 0; }
        else if (kind == DefenderGpuProviderKind.NvidiaGsp) { s_nvidia = default; s_nvidiaFence = 0; s_nvidiaReady = 0; }
        s_mutex.Release();
    }

    private static bool HasDigest(byte* digest){for(int i=0;i<32;i++)if(digest[i]!=0)return true;return false;}
    private static bool DigestEqual(byte* left,byte* right){int difference=0;for(int i=0;i<32;i++)difference|=left[i]^right[i];return difference==0;}
}
