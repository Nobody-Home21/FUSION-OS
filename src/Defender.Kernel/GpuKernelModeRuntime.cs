using System.Runtime.InteropServices;

internal enum DefenderGpuProviderKind : byte
{
    SoftwareMesa = 0,
    VirtioGpu = 1,
    VmwareSvga = 2,
    IntelConstrained = 3,
    AmdGpu = 4,
    NvidiaGsp = 5
}

internal enum DefenderGpuCertificationState : byte
{
    Missing = 0,
    Staged = 1,
    TransportReady = 2,
    IsolationReady = 3,
    CtsBootstrapPassed = 4,
    ProductionCertified = 5,
    Quarantined = 6
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderGpuProviderAttestation
{
    internal uint AbiVersion;
    internal DefenderGpuProviderKind Kind;
    internal DefenderGpuCertificationState RequestedState;
    internal byte SignatureTrusted;
    internal byte CommandValidationPassed;
    internal byte ResetRecoveryPassed;
    internal byte DeviceLossPassed;
    internal byte ProcessIsolationPassed;
    internal byte MemoryQuotaPassed;
    internal byte GpuVirtualMemoryPassed;
    internal byte SchedulingPassed;
    internal byte FencePassed;
    internal byte InterruptHandlingPassed;
    internal byte HangDetectionPassed;
    internal byte OpenGlCtsPassed;
    internal byte OpenGlEsCtsPassed;
    internal byte VulkanCtsPassed;
    internal byte ProxmoxCertified;
    internal byte VmwareCertified;
    internal byte BareMetalReferenceCertified;
    internal fixed byte ImageSha256[32];
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderGpuBufferObject
{
    internal uint Handle;
    internal uint OwnerProcessId;
    internal ulong PhysicalAddress;
    internal ulong GpuVirtualAddress;
    internal uint Bytes;
    internal uint Flags;
    internal ulong LastReadFence;
    internal ulong LastWriteFence;
    internal byte Mapped;
    internal byte Pinned;
    internal ushort Reserved;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderGpuProcessQuota
{
    internal uint ProcessId;
    internal uint BufferCount;
    internal ulong AllocatedBytes;
    internal ulong MaximumBytes;
    internal uint SubmittedJobs;
    internal uint ResetCount;
    internal byte Quarantined;
    internal byte Reserved0;
    internal ushort Reserved1;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderGpuMode
{
    internal uint Width;
    internal uint Height;
    internal uint RefreshMilliHertz;
    internal uint StrideBytes;
    internal uint PixelFormat;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderGpuScanout
{
    internal uint ScanoutId;
    internal DefenderGpuProviderKind Provider;
    internal uint BufferHandle;
    internal DefenderGpuMode Mode;
    internal ulong PresentFence;
    internal byte Active;
    internal byte Reserved0;
    internal ushort Reserved1;
}

internal static unsafe class DefenderGpuKernelModeRuntime
{
    private const uint AbiVersionValue = 2;
    private const int MaximumBuffers = 512;
    private const int MaximumProcesses = UserProcessLimits.MaximumProcesses;
    private const int MaximumScanouts = 16;
    private const ulong DefaultProcessQuota = 256UL * 1024UL * 1024UL;
    private static DefenderGpuBufferObject* s_buffers;
    private static DefenderGpuProcessQuota* s_quotas;
    private static uint s_nextHandle;
    private static ulong s_nextGpuVirtual = 0x100000000UL;
    private static DefenderGpuCertificationState* s_states;
    private static DefenderGpuScanout* s_scanouts;
    private static KernelMutex s_mutex;
    private static bool s_initialized;

    internal static bool Initialized => s_initialized;
    internal static uint AbiVersion => AbiVersionValue;

    internal static bool Initialize()
    {
        if (s_buffers == null) s_buffers = (DefenderGpuBufferObject*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(DefenderGpuBufferObject) * MaximumBuffers), 16);
        if (s_quotas == null) s_quotas = (DefenderGpuProcessQuota*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(DefenderGpuProcessQuota) * MaximumProcesses), 16);
        if (s_states == null) s_states = (DefenderGpuCertificationState*)Kernel.AllocateKernelMemory(6, 1);
        if (s_scanouts == null) s_scanouts = (DefenderGpuScanout*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(DefenderGpuScanout) * MaximumScanouts), 16);
        if (s_buffers == null || s_quotas == null || s_states == null || s_scanouts == null) return false;
        for (int i = 0; i < MaximumBuffers; i++) s_buffers[i] = default;
        for (int i = 0; i < MaximumProcesses; i++) s_quotas[i] = default;
        for (int i = 0; i < 6; i++) s_states[i] = DefenderGpuCertificationState.Staged;
        for (int i = 0; i < MaximumScanouts; i++) s_scanouts[i] = default;
        s_states[(int)DefenderGpuProviderKind.VirtioGpu] = VirtioGpu2dRuntime.SubmissionReady ?
            DefenderGpuCertificationState.TransportReady : DefenderGpuCertificationState.Missing;
        s_states[(int)DefenderGpuProviderKind.VmwareSvga] = VmwareSvgaRuntime.SubmissionReady ?
            DefenderGpuCertificationState.TransportReady : DefenderGpuCertificationState.Missing;
        s_initialized = true;
        return true;
    }

    internal static bool RegisterProvider(DefenderGpuProviderAttestation* attestation)
    {
        if (!s_initialized || attestation == null || attestation->AbiVersion != AbiVersionValue ||
            (byte)attestation->Kind >= 6 ||
            attestation->RequestedState < DefenderGpuCertificationState.IsolationReady ||
            attestation->RequestedState > DefenderGpuCertificationState.ProductionCertified ||
            attestation->SignatureTrusted == 0 || !HasImageDigest(attestation) ||
            attestation->CommandValidationPassed == 0 || attestation->ResetRecoveryPassed == 0 ||
            attestation->DeviceLossPassed == 0 || attestation->ProcessIsolationPassed == 0 ||
            attestation->MemoryQuotaPassed == 0 || attestation->GpuVirtualMemoryPassed == 0 ||
            attestation->SchedulingPassed == 0 || attestation->FencePassed == 0 ||
            attestation->InterruptHandlingPassed == 0 || attestation->HangDetectionPassed == 0) return false;
        s_mutex.Acquire();
        bool accepted = true;
        if (attestation->Kind == DefenderGpuProviderKind.VirtioGpu && attestation->ProxmoxCertified == 0)
            accepted = false;
        else if (attestation->Kind == DefenderGpuProviderKind.VmwareSvga &&
            (attestation->VmwareCertified == 0 ||
             s_states[(int)DefenderGpuProviderKind.VirtioGpu] < DefenderGpuCertificationState.IsolationReady))
            accepted = false;
        else if (attestation->Kind == DefenderGpuProviderKind.SoftwareMesa &&
            (attestation->OpenGlCtsPassed == 0 || attestation->OpenGlEsCtsPassed == 0 ||
             attestation->VulkanCtsPassed == 0 ||
             attestation->RequestedState < DefenderGpuCertificationState.CtsBootstrapPassed))
            accepted = false;
        else if (attestation->Kind >= DefenderGpuProviderKind.IntelConstrained &&
            !PhysicalProviderPredecessorCertified(attestation->Kind))
            accepted = false;
        if (accepted) s_states[(int)attestation->Kind] = attestation->RequestedState;
        s_mutex.Release();
        return accepted;
    }

    internal static uint CreateBuffer(uint processId, uint bytes, uint flags)
    {
        if (!s_initialized || processId == 0 || bytes == 0 || bytes > 64U * 1024U * 1024U) return 0;
        s_mutex.Acquire();
        DefenderGpuProcessQuota* quota = GetQuota(processId, true);
        if (quota == null || quota->Quarantined != 0 || quota->AllocatedBytes > quota->MaximumBytes ||
            bytes > quota->MaximumBytes - quota->AllocatedBytes)
        { s_mutex.Release(); return 0; }
        int slot = -1; for (int i = 0; i < MaximumBuffers; i++) if (s_buffers[i].Handle == 0) { slot = i; break; }
        if (slot < 0) { s_mutex.Release(); return 0; }
        nuint pages = (nuint)((bytes + 4095U) / 4096U);
        ulong physical = Kernel.AllocateContiguousPhysicalPagesForDma(pages);
        if (physical == 0) { s_mutex.Release(); return 0; }
        ulong gpuBase, gpuBytes;
        if (!TryAlign(s_nextGpuVirtual, 65536, out gpuBase) || !TryAlign(bytes, 65536, out gpuBytes) ||
            gpuBase == 0 || gpuBase > ulong.MaxValue - gpuBytes)
        {
            Kernel.FreeContiguousPhysicalPages(physical, pages);
            s_mutex.Release();
            return 0;
        }
        uint handle = ++s_nextHandle; if (handle == 0) handle = ++s_nextHandle;
        DefenderGpuBufferObject* buffer = &s_buffers[slot];
        buffer->Handle = handle; buffer->OwnerProcessId = processId; buffer->PhysicalAddress = physical;
        buffer->GpuVirtualAddress = gpuBase; s_nextGpuVirtual = gpuBase + gpuBytes;
        buffer->Bytes = bytes; buffer->Flags = flags; buffer->Mapped = 1;
        quota->AllocatedBytes += bytes; quota->BufferCount++;
        s_mutex.Release(); return handle;
    }

    internal static bool DestroyBuffer(uint processId, uint handle)
    {
        if (!s_initialized || processId == 0 || handle == 0) return false;
        s_mutex.Acquire();
        for (int i = 0; i < MaximumBuffers; i++)
        {
            DefenderGpuBufferObject* buffer = &s_buffers[i];
            if (buffer->Handle != handle || buffer->OwnerProcessId != processId) continue;
            if (buffer->Pinned != 0) { s_mutex.Release(); return false; }
            nuint pages = (nuint)(((ulong)buffer->Bytes + 4095UL) / 4096UL);
            if (!Kernel.FreeContiguousPhysicalPages(buffer->PhysicalAddress, pages))
            { s_mutex.Release(); return false; }
            DefenderGpuProcessQuota* quota = GetQuota(processId, false);
            if (quota != null) { quota->AllocatedBytes -= buffer->Bytes; if (quota->BufferCount != 0) quota->BufferCount--; }
            *buffer = default; s_mutex.Release(); return true;
        }
        s_mutex.Release(); return false;
    }

    internal static bool PinSubmissionBuffers(uint processId, uint* handles, int handleCount, ulong waitFence)
    {
        if (!s_initialized || processId == 0 || handles == null || handleCount <= 0 || handleCount > 64) return false;
        s_mutex.Acquire();
        DefenderGpuProcessQuota* quota = GetQuota(processId, false);
        if (quota == null || quota->Quarantined != 0) { s_mutex.Release(); return false; }
        for (int item = 0; item < handleCount; item++)
        {
            for (int prior = 0; prior < item; prior++) if (handles[prior] == handles[item])
            { s_mutex.Release(); return false; }
            DefenderGpuBufferObject* buffer = FindOwnedBuffer(processId, handles[item]);
            if (buffer == null || buffer->Mapped == 0 || buffer->LastWriteFence > waitFence || buffer->Pinned == byte.MaxValue)
            { s_mutex.Release(); return false; }
        }
        for (int item = 0; item < handleCount; item++) FindOwnedBuffer(processId, handles[item])->Pinned++;
        quota->SubmittedJobs++;
        s_mutex.Release();
        return true;
    }

    internal static void CompleteSubmission(uint processId, uint* handles, int handleCount,
        ulong signalFence, ulong writeMask)
    {
        if (!s_initialized || processId == 0 || handles == null || handleCount <= 0 || handleCount > 64) return;
        s_mutex.Acquire();
        for (int item = 0; item < handleCount; item++)
        {
            DefenderGpuBufferObject* buffer = FindOwnedBuffer(processId, handles[item]);
            if (buffer == null) continue;
            if (buffer->Pinned != 0) buffer->Pinned--;
            if (signalFence == 0) continue;
            if ((writeMask & (1UL << item)) != 0) buffer->LastWriteFence = signalFence;
            else buffer->LastReadFence = signalFence;
        }
        s_mutex.Release();
    }

    internal static void QuarantineProvider(DefenderGpuProviderKind provider)
    {
        if (!s_initialized || (byte)provider >= 6) return;
        s_mutex.Acquire();
        s_states[(int)provider] = DefenderGpuCertificationState.Quarantined;
        s_mutex.Release();
    }

    internal static bool ValidateSubmission(uint processId, uint* handles, int handleCount, ulong waitFence)
    {
        if (!s_initialized || processId == 0 || handles == null || handleCount <= 0 || handleCount > 64) return false;
        s_mutex.Acquire();
        DefenderGpuProcessQuota* quota = GetQuota(processId, false);
        if (quota == null || quota->Quarantined != 0) { s_mutex.Release(); return false; }
        for (int item = 0; item < handleCount; item++)
        {
            bool found = false;
            for (int i = 0; i < MaximumBuffers; i++)
                if (s_buffers[i].Handle == handles[item] && s_buffers[i].OwnerProcessId == processId &&
                    s_buffers[i].Mapped != 0 && s_buffers[i].LastWriteFence <= waitFence) { found = true; break; }
            if (!found) { s_mutex.Release(); return false; }
        }
        quota->SubmittedJobs++;
        s_mutex.Release();
        return true;
    }

    internal static void ReportHang(uint processId, DefenderGpuProviderKind provider)
    {
        if (!s_initialized || processId == 0 || (byte)provider >= 6) return;
        s_mutex.Acquire();
        DefenderGpuProcessQuota* quota = GetQuota(processId, false);
        if (quota != null) { quota->ResetCount++; if (quota->ResetCount >= 3) quota->Quarantined = 1; }
        s_states[(int)provider] = DefenderGpuCertificationState.Quarantined;
        s_mutex.Release();
    }

    internal static bool SetScanoutMode(uint processId, uint scanoutId, DefenderGpuProviderKind provider,
        uint bufferHandle, DefenderGpuMode* mode, ulong presentFence)
    {
        if (!s_initialized || processId == 0 || scanoutId >= MaximumScanouts || (byte)provider >= 6 || mode == null ||
            mode->Width < 320 || mode->Height < 200 || mode->Width > 16384 || mode->Height > 16384 ||
            mode->RefreshMilliHertz < 10000 || mode->RefreshMilliHertz > 360000 ||
            mode->StrideBytes < mode->Width * 4U || State(provider) < DefenderGpuCertificationState.TransportReady)
            return false;
        s_mutex.Acquire();
        DefenderGpuBufferObject* buffer = null;
        for (int i = 0; i < MaximumBuffers; i++)
            if (s_buffers[i].Handle == bufferHandle && s_buffers[i].OwnerProcessId == processId) { buffer = &s_buffers[i]; break; }
        ulong requiredBytes = (ulong)mode->StrideBytes * mode->Height;
        if (buffer == null || (ulong)buffer->Bytes < requiredBytes || buffer->Mapped == 0)
        { s_mutex.Release(); return false; }
        DefenderGpuScanout* scanout = &s_scanouts[scanoutId];
        uint previousHandle = scanout->Active != 0 ? scanout->BufferHandle : 0;
        if (previousHandle != bufferHandle && buffer->Pinned == byte.MaxValue)
        { s_mutex.Release(); return false; }
        if (previousHandle != 0 && previousHandle != bufferHandle) DecrementPin(previousHandle);
        if (previousHandle != bufferHandle) buffer->Pinned++;
        scanout->ScanoutId = scanoutId; scanout->Provider = provider; scanout->BufferHandle = bufferHandle;
        scanout->Mode = *mode; scanout->PresentFence = presentFence; scanout->Active = 1;
        buffer->LastReadFence = presentFence;
        s_mutex.Release();
        return true;
    }

    internal static bool DisableScanout(uint scanoutId)
    {
        if (!s_initialized || s_scanouts == null || scanoutId >= MaximumScanouts) return false;
        s_mutex.Acquire();
        DefenderGpuScanout* scanout = &s_scanouts[scanoutId];
        if (scanout->Active == 0) { s_mutex.Release(); return false; }
        DecrementPin(scanout->BufferHandle);
        *scanout = default;
        s_mutex.Release();
        return true;
    }

    internal static DefenderGpuCertificationState State(DefenderGpuProviderKind kind) =>
        s_states == null || (byte)kind >= 6 ? DefenderGpuCertificationState.Missing : s_states[(int)kind];

    private static bool HasImageDigest(DefenderGpuProviderAttestation* attestation)
    {
        for (int i = 0; i < 32; i++) if (attestation->ImageSha256[i] != 0) return true;
        return false;
    }

    private static void DecrementPin(uint handle)
    {
        for (int i = 0; i < MaximumBuffers; i++)
            if (s_buffers[i].Handle == handle)
            {
                if (s_buffers[i].Pinned != 0) s_buffers[i].Pinned--;
                return;
            }
    }

    private static bool PhysicalProviderPredecessorCertified(DefenderGpuProviderKind kind)
    {
        if (s_states[(int)DefenderGpuProviderKind.VirtioGpu] < DefenderGpuCertificationState.IsolationReady ||
            s_states[(int)DefenderGpuProviderKind.VmwareSvga] < DefenderGpuCertificationState.IsolationReady ||
            s_states[(int)DefenderGpuProviderKind.SoftwareMesa] < DefenderGpuCertificationState.CtsBootstrapPassed) return false;
        if (kind == DefenderGpuProviderKind.AmdGpu)
            return s_states[(int)DefenderGpuProviderKind.IntelConstrained] >= DefenderGpuCertificationState.ProductionCertified;
        if (kind == DefenderGpuProviderKind.NvidiaGsp)
            return s_states[(int)DefenderGpuProviderKind.AmdGpu] >= DefenderGpuCertificationState.ProductionCertified;
        return true;
    }

    private static DefenderGpuBufferObject* FindOwnedBuffer(uint processId, uint handle)
    {
        for (int i = 0; i < MaximumBuffers; i++)
            if (s_buffers[i].Handle == handle && s_buffers[i].OwnerProcessId == processId) return &s_buffers[i];
        return null;
    }

    private static DefenderGpuProcessQuota* GetQuota(uint processId, bool create)
    {
        DefenderGpuProcessQuota* empty = null;
        for (int i = 0; i < MaximumProcesses; i++)
        {
            if (s_quotas[i].ProcessId == processId) return &s_quotas[i];
            if (empty == null && s_quotas[i].ProcessId == 0) empty = &s_quotas[i];
        }
        if (!create || empty == null) return null;
        empty->ProcessId = processId; empty->MaximumBytes = DefaultProcessQuota; return empty;
    }
    private static bool TryAlign(ulong value, ulong alignment, out ulong aligned)
    {
        aligned = 0;
        if (alignment == 0 || (alignment & (alignment - 1)) != 0 ||
            value > ulong.MaxValue - (alignment - 1)) return false;
        aligned = (value + alignment - 1) & ~(alignment - 1);
        return true;
    }
}
