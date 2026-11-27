using System.Runtime.InteropServices;

internal enum DefenderVirtualGpuState : byte
{
    NotPresent = 0,
    TransportDiscovered = 1,
    FeatureValidated = 2,
    QueueMemoryPrepared = 3,
    SubmissionReady = 4,
    DeviceLost = 5,
    ResetRequired = 6
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal struct VirtioGpuControlHeader
{
    internal uint Type;
    internal uint Flags;
    internal ulong FenceId;
    internal uint ContextId;
    internal byte RingIndex;
    internal byte Padding0;
    internal ushort Padding1;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal struct VirtioGpuRectangle
{
    internal uint X;
    internal uint Y;
    internal uint Width;
    internal uint Height;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal struct VirtioGpuResourceCreate2d
{
    internal VirtioGpuControlHeader Header;
    internal uint ResourceId;
    internal uint Format;
    internal uint Width;
    internal uint Height;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal struct VirtioGpuSetScanout
{
    internal VirtioGpuControlHeader Header;
    internal VirtioGpuRectangle Rectangle;
    internal uint ScanoutId;
    internal uint ResourceId;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal struct VirtioGpuTransferToHost2d
{
    internal VirtioGpuControlHeader Header;
    internal VirtioGpuRectangle Rectangle;
    internal ulong Offset;
    internal uint ResourceId;
    internal uint Padding;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal struct VirtioGpuResourceFlush
{
    internal VirtioGpuControlHeader Header;
    internal VirtioGpuRectangle Rectangle;
    internal uint ResourceId;
    internal uint Padding;
}

internal static unsafe class VirtioGpu2dRuntime
{
    private const ushort VirtioVendor = 0x1AF4;
    private const ushort ModernGpuDevice = 0x1050;
    private const ulong FeatureVersion1 = 1UL << 32;
    private const uint CommandGetDisplayInfo = 0x0100;
    private const uint CommandResourceCreate2d = 0x0101;
    private const uint CommandSetScanout = 0x0103;
    private const uint CommandResourceFlush = 0x0104;
    private const uint CommandTransferToHost2d = 0x0105;
    private const uint FormatB8G8R8A8Unorm = 1;

    private static DefenderVirtualGpuState s_state;
    private static VirtioPciPortability.Layout s_layout;
    private static ulong s_submittedFence;
    private static ulong s_completedFence;
    private static uint s_failureCount;
    private static KernelMutex s_fenceMutex;

    internal static DefenderVirtualGpuState State => s_state;
    internal static bool TransportReady => s_state >= DefenderVirtualGpuState.TransportDiscovered &&
        s_state < DefenderVirtualGpuState.DeviceLost;
    internal static bool SubmissionReady => s_state == DefenderVirtualGpuState.SubmissionReady;
    internal static ulong SubmittedFence => s_submittedFence;
    internal static ulong CompletedFence => s_completedFence;
    internal static uint FailureCount => s_failureCount;

    internal static bool Initialize()
    {
        s_state = DefenderVirtualGpuState.NotPresent;
        PciDeviceCollection* collection = PlatformManager.PciDevices;
        if (collection == null) return false;
        for (int index = 0; index < collection->Count; index++)
        {
            PciDeviceDescriptor* descriptor = &collection->Devices[index];
            if (descriptor->VendorId != VirtioVendor || descriptor->DeviceId != ModernGpuDevice) continue;
            if (!VirtioPciPortability.Inspect(descriptor, out s_layout))
            {
                s_state = DefenderVirtualGpuState.ResetRequired;
                return false;
            }
            s_state = DefenderVirtualGpuState.TransportDiscovered;
            if (!ValidateCommonConfiguration(s_layout.Common))
            {
                s_state = DefenderVirtualGpuState.ResetRequired;
                return false;
            }
            s_state = DefenderVirtualGpuState.FeatureValidated;
            VirtioPciPortability.Layout layout = s_layout;
            bool activated = VirtioGpuCertifiedQueueRuntime.Activate(&layout);
            if (!activated)
            {
                s_failureCount++;
                s_state = DefenderVirtualGpuState.ResetRequired;
                return false;
            }
            s_state = DefenderVirtualGpuState.QueueMemoryPrepared;
            s_state = DefenderVirtualGpuState.SubmissionReady;
            return true;
        }
        return false;
    }

    internal static DefenderGraphicsSubmitStatus Submit(DefenderGraphicsCommandBuffer* commandBuffer)
    {
        if (commandBuffer == null) return DefenderGraphicsSubmitStatus.InvalidHandle;
        if (!SubmissionReady) return DefenderGraphicsSubmitStatus.UnsupportedBackend;
        ulong fence = NextFence();
        VirtioGpuControlHeader heartbeat = default;
        heartbeat.Type = CommandGetDisplayInfo;
        heartbeat.Flags = 1;
        heartbeat.FenceId = fence;
        if (!VirtioGpuCertifiedQueueRuntime.SubmitControl(&heartbeat,
            sizeof(VirtioGpuControlHeader), fence))
        {
            s_failureCount++;
            s_state = DefenderVirtualGpuState.DeviceLost;
            return DefenderGraphicsSubmitStatus.DeviceLost;
        }
        RecordCompletedFence(VirtioGpuCertifiedQueueRuntime.CompletedFence);
        return DefenderGraphicsSubmitStatus.Success;
    }

    internal static bool CreateScanoutResource(uint resourceId, uint scanoutId, uint width, uint height,
        ulong backingPhysical, uint backingBytes)
    {
        if (!SubmissionReady || backingPhysical == 0 || width == 0 || height == 0 ||
            (ulong)backingBytes < (ulong)width * height * 4UL) return false;
        VirtioGpuResourceCreate2d create = default;
        VirtioGpuSetScanout scanout = default;
        ulong createFence = NextFence();
        if (!BuildResourceCreate2d(resourceId, width, height, createFence, &create) ||
            !VirtioGpuCertifiedQueueRuntime.SubmitControl(&create, sizeof(VirtioGpuResourceCreate2d), createFence)) return false;
        ulong backingFence = NextFence();
        if (!VirtioGpuCertifiedQueueRuntime.AttachBacking(resourceId, backingPhysical, backingBytes, backingFence)) return false;
        ulong scanoutFence = NextFence();
        if (!BuildSetScanout(resourceId, scanoutId, width, height, scanoutFence, &scanout) ||
            !VirtioGpuCertifiedQueueRuntime.SubmitControl(&scanout, sizeof(VirtioGpuSetScanout), scanoutFence)) return false;
        RecordCompletedFence(VirtioGpuCertifiedQueueRuntime.CompletedFence);
        return s_completedFence >= scanoutFence;
    }

    internal static bool FlushScanoutResource(uint resourceId, uint width, uint height, ulong offset)
    {
        if (!SubmissionReady) return false;
        VirtioGpuTransferToHost2d transfer = default;
        VirtioGpuResourceFlush flush = default;
        ulong transferFence = NextFence();
        if (!BuildTransferAndFlush(resourceId, width, height, offset, transferFence, &transfer, &flush) ||
            !VirtioGpuCertifiedQueueRuntime.SubmitControl(&transfer, sizeof(VirtioGpuTransferToHost2d), transferFence)) return false;
        ulong flushFence = NextFence();
        flush.Header.FenceId = flushFence;
        if (!VirtioGpuCertifiedQueueRuntime.SubmitControl(&flush, sizeof(VirtioGpuResourceFlush), flushFence)) return false;
        RecordCompletedFence(VirtioGpuCertifiedQueueRuntime.CompletedFence);
        return s_completedFence >= flushFence;
    }

    internal static bool UpdateHardwareCursor(uint scanoutId, uint resourceId, uint x, uint y,
        uint hotX, uint hotY, bool moveOnly)
    {
        if (!SubmissionReady) return false;
        ulong fence = NextFence();
        bool ok = VirtioGpuCertifiedQueueRuntime.UpdateCursor(scanoutId, resourceId, x, y, hotX, hotY,
            fence, moveOnly);
        if (ok) RecordCompletedFence(VirtioGpuCertifiedQueueRuntime.CompletedFence);
        return ok;
    }

    internal static bool RecoverDevice()
    {
        s_state = DefenderVirtualGpuState.ResetRequired;
        VirtioPciPortability.Layout layout = s_layout;
        bool recovered = VirtioGpuCertifiedQueueRuntime.ResetAndRecover(&layout);
        if (!recovered)
        {
            s_failureCount++;
            s_state = DefenderVirtualGpuState.DeviceLost;
            return false;
        }
        s_state = DefenderVirtualGpuState.SubmissionReady;
        return true;
    }

    private static ulong NextFence()
    {
        s_fenceMutex.Acquire();
        s_submittedFence++;
        if (s_submittedFence == 0) s_submittedFence++;
        ulong fence = s_submittedFence;
        s_fenceMutex.Release();
        return fence;
    }

    private static void RecordCompletedFence(ulong fence)
    {
        s_fenceMutex.Acquire();
        if (fence > s_completedFence) s_completedFence = fence;
        s_fenceMutex.Release();
    }

    internal static bool BuildResourceCreate2d(uint resourceId, uint width, uint height,
        ulong fenceId, VirtioGpuResourceCreate2d* destination)
    {
        if (destination == null || resourceId == 0 || width == 0 || height == 0 ||
            width > 8192 || height > 8192) return false;
        *destination = default;
        destination->Header.Type = CommandResourceCreate2d;
        destination->Header.Flags = fenceId == 0 ? 0U : 1U;
        destination->Header.FenceId = fenceId;
        destination->ResourceId = resourceId;
        destination->Format = FormatB8G8R8A8Unorm;
        destination->Width = width;
        destination->Height = height;
        return true;
    }

    internal static bool BuildSetScanout(uint resourceId, uint scanoutId, uint width, uint height,
        ulong fenceId, VirtioGpuSetScanout* destination)
    {
        if (destination == null || resourceId == 0 || scanoutId >= 16 || width == 0 || height == 0)
            return false;
        *destination = default;
        destination->Header.Type = CommandSetScanout;
        destination->Header.Flags = fenceId == 0 ? 0U : 1U;
        destination->Header.FenceId = fenceId;
        destination->Rectangle.Width = width;
        destination->Rectangle.Height = height;
        destination->ScanoutId = scanoutId;
        destination->ResourceId = resourceId;
        return true;
    }

    internal static bool BuildTransferAndFlush(uint resourceId, uint width, uint height, ulong offset,
        ulong fenceId, VirtioGpuTransferToHost2d* transfer, VirtioGpuResourceFlush* flush)
    {
        if (transfer == null || flush == null || resourceId == 0 || width == 0 || height == 0) return false;
        *transfer = default;
        *flush = default;
        transfer->Header.Type = CommandTransferToHost2d;
        transfer->Header.Flags = fenceId == 0 ? 0U : 1U;
        transfer->Header.FenceId = fenceId;
        transfer->Rectangle.Width = width;
        transfer->Rectangle.Height = height;
        transfer->Offset = offset;
        transfer->ResourceId = resourceId;
        flush->Header.Type = CommandResourceFlush;
        flush->Header.Flags = fenceId == 0 ? 0U : 1U;
        flush->Header.FenceId = fenceId;
        flush->Rectangle.Width = width;
        flush->Rectangle.Height = height;
        flush->ResourceId = resourceId;
        return true;
    }

    private static bool ValidateCommonConfiguration(byte* common)
    {
        if (common == null) return false;
        // The common configuration must expose at least one queue and modern
        // VirtIO feature selection registers. Only bounded reads are performed.
        ushort queueCount = ReadDevice16((ushort*)(common + 18));
        byte deviceStatus = ReadDevice8(common + 20);
        return queueCount >= 2 && queueCount <= 256 && (deviceStatus & 0x80) == 0;
    }

    private static byte ReadDevice8(byte* address)
    {
        Kernel.PortOut8(0x80, 0);
        byte value = *address;
        Kernel.PortOut8(0x80, 0);
        return value;
    }

    private static ushort ReadDevice16(ushort* address)
    {
        Kernel.PortOut8(0x80, 0);
        ushort value = *address;
        Kernel.PortOut8(0x80, 0);
        return value;
    }
}

internal static unsafe class VmwareSvgaRuntime
{
    private const ushort VmwareVendor = 0x15AD;
    private const ushort SvgaDevice = 0x0405;
    private static DefenderVirtualGpuState s_state;
    private static VmwarePciPortability.Layout s_layout;
    private static uint s_failureCount;

    internal static DefenderVirtualGpuState State => s_state;
    internal static bool TransportReady => s_state >= DefenderVirtualGpuState.TransportDiscovered &&
        s_state < DefenderVirtualGpuState.DeviceLost;
    internal static bool SubmissionReady => s_state == DefenderVirtualGpuState.SubmissionReady;
    internal static uint FailureCount => s_failureCount;

    internal static bool Initialize()
    {
        s_state = DefenderVirtualGpuState.NotPresent;
        // VirtualBox VMSVGA advertises the VMware PCI ID. The SVGA-II FIFO
        // implementation has not been guest-certified on VirtualBox; keep the
        // UEFI GOP framebuffer active rather than enabling unverified MMIO.
        if (PlatformCompatibilityRuntime.DetectedPlatform == DefenderPlatformFamily.VirtualBox)
            return false;
        PciDeviceCollection* collection = PlatformManager.PciDevices;
        if (collection == null) return false;
        for (int index = 0; index < collection->Count; index++)
        {
            PciDeviceDescriptor* descriptor = &collection->Devices[index];
            if (descriptor->VendorId != VmwareVendor || descriptor->DeviceId != SvgaDevice) continue;
            if (!VmwarePciPortability.Inspect(descriptor, out s_layout) ||
                s_layout.IoBase == 0 || s_layout.FifoBase == 0 || s_layout.FifoLength < 4096)
            {
                s_state = DefenderVirtualGpuState.ResetRequired;
                return false;
            }
            s_state = DefenderVirtualGpuState.TransportDiscovered;
            VmwarePciPortability.Layout layout = s_layout;
            bool activated = VmwareSvgaFifoRuntime.Activate(&layout, 1024, 768);
            if (!activated)
            {
                s_failureCount++;
                s_state = DefenderVirtualGpuState.ResetRequired;
                return false;
            }
            s_state = DefenderVirtualGpuState.SubmissionReady;
            return true;
        }
        return false;
    }

    internal static DefenderGraphicsSubmitStatus Submit(DefenderGraphicsCommandBuffer* commandBuffer)
    {
        if (commandBuffer == null) return DefenderGraphicsSubmitStatus.InvalidHandle;
        if (!SubmissionReady) return DefenderGraphicsSubmitStatus.UnsupportedBackend;
        if (!VmwareSvgaFifoRuntime.Update(0, 0, 1024, 768))
        {
            s_failureCount++;
            s_state = DefenderVirtualGpuState.DeviceLost;
            return DefenderGraphicsSubmitStatus.DeviceLost;
        }
        return DefenderGraphicsSubmitStatus.Success;
    }

    internal static bool ValidateFifo(uint minimum, uint maximum, uint nextCommand, uint stop)
    {
        if ((minimum & 3U) != 0 || (maximum & 3U) != 0 || minimum < 16 || maximum <= minimum) return false;
        if (nextCommand < minimum || nextCommand >= maximum || stop < minimum || stop >= maximum) return false;
        return true;
    }
}
