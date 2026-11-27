using System;
using System.Runtime.InteropServices;

internal enum DefenderBrowserBackend : uint
{
    NativeDocumentHost = 1,
    NativeStandardsFallback = 1,
    ChromiumContentShell = 2
}

internal enum DefenderGpuBackend : uint
{
    SoftwareBgra = 0,
    VirtioGpu2D = 1,
    VirglOpenGl = 2,
    VenusVulkan = 3
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderGpuStatusInfo
{
    internal uint Version;
    internal DefenderGpuBackend Backend;
    internal uint DisplayControllerPresent;
    internal uint VirtioGpuPresent;
    internal uint KernelDriverReady;
    internal uint CommandSubmissionReady;
    internal uint SharedMemoryReady;
    internal uint ThreeDimensionalFeatureReady;
    internal uint EglGlesReady;
    internal uint VulkanReady;
    internal uint GpuProcessSandboxReady;
    internal uint HardwareAccelerationReady;
    internal ulong DedicatedBytes;
    internal ulong SharedBytes;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderChromiumPortStatus
{
    internal uint Version;
    internal DefenderBrowserBackend ActiveBackend;
    internal uint NativeHostReady;
    internal uint OzonePlatformReady;
    internal uint SoftwareRasterReady;
    internal uint NativeThreadsReady;
    internal uint ProcessSandboxReady;
    internal uint TlsReady;
    internal uint FontRasterReady;
    internal uint FontShapingReady;
    internal uint GpuProcessIsolationReady;
    internal uint HardwareAccelerationReady;
    internal uint ChromiumEngineReady;
    internal uint HistoryEntries;
    internal uint HistoryIndex;
    internal DefenderGpuBackend GpuBackend;
    internal uint Reserved;
}

internal static unsafe partial class Kernel
{
    private static unsafe class DefenderGpuRuntime
    {
        private const ushort VirtioVendor = 0x1AF4;
        private const ushort VirtioGpuModernDevice = 0x1050;
        private const ushort VirtioGpuTransitionalDevice = 0x1000;
        private static DefenderGpuStatusInfo s_status;

        internal static void Initialize()
        {
            s_status = default;
            s_status.Version = 1;
            s_status.Backend = DefenderGpuBackend.SoftwareBgra;
            s_status.DisplayControllerPresent = HardwareAbstractionLayer.DisplayControllerCount > 0 ? 1U : 0U;
            s_status.SharedMemoryReady = ChromiumSurfaceManager.MaximumSurfaces > 0 ? 1U : 0U;
            PciDeviceCollection* devices = PlatformManager.PciDevices;
            if (devices != null)
            {
                for (int index = 0; index < devices->Count; index++)
                {
                    PciDeviceDescriptor* device = &devices->Devices[index];
                    if (device->VendorId != VirtioVendor) continue;
                    if (device->DeviceId != VirtioGpuModernDevice &&
                        device->DeviceId != VirtioGpuTransitionalDevice) continue;
                    s_status.VirtioGpuPresent = 1;
                    s_status.Backend = DefenderGpuBackend.VirtioGpu2D;
                    break;
                }
            }

            // A display-class PCI function is not sufficient evidence of acceleration.
            // These gates remain false until the virtio-gpu feature negotiation,
            // command queues, resource blobs, EGL/GLES or Vulkan userspace, and the
            // isolated GPU process have all reached runtime readiness.
            s_status.KernelDriverReady = 0;
            s_status.CommandSubmissionReady = 0;
            s_status.ThreeDimensionalFeatureReady = 0;
            s_status.EglGlesReady = 0;
            s_status.VulkanReady = 0;
            s_status.GpuProcessSandboxReady =
                ProtectedExecution.HardwareNxEnforced && UserThreadContainment.NativeExecutionReady ? 1U : 0U;
            s_status.HardwareAccelerationReady = 0;
            s_status.SharedBytes = ChromiumSurfaceManager.MaximumSurfaceBytes;
        }

        internal static DefenderGpuStatusInfo Query() => s_status;
        internal static bool HardwareAccelerationReady => s_status.HardwareAccelerationReady != 0;
        internal static DefenderGpuBackend Backend => s_status.Backend;
    }

    internal static unsafe class DefenderBrowserRuntime
    {
        private static bool s_initialized;

        internal static bool Initialize()
        {
            if (s_initialized) return true;
            DefenderGpuRuntime.Initialize();
            ChromiumContentShellRuntime.Initialize();
            if (!BrowserSessionRuntime.Initialize() || !BrowserDownloadRuntime.Initialize()) return false;
            s_initialized = true;
            return true;
        }

        internal static bool Navigate(byte* url, int length) =>
            (s_initialized || Initialize()) && BrowserSessionRuntime.Navigate(url, length);

        internal static bool Back() => s_initialized && BrowserSessionRuntime.Back();
        internal static bool Forward() => s_initialized && BrowserSessionRuntime.Forward();
        internal static bool Reload() => s_initialized && BrowserSessionRuntime.Reload();
        internal static bool NavigateLink(byte* href, int length)
        {
            if (!s_initialized || href == null || length <= 0) return false;
            byte* resolved = stackalloc byte[BrowserSessionRuntime.UrlCapacity];
            int resolvedLength;
            if (!BrowserEngine.TryResolveLink(href, length, resolved,
                BrowserSessionRuntime.UrlCapacity, out resolvedLength)) return false;
            return BrowserSessionRuntime.Navigate(resolved, resolvedLength);
        }
        internal static bool CreateTab() => (s_initialized || Initialize()) && BrowserSessionRuntime.CreateTab();
        internal static bool CloseTab(int index) => s_initialized && BrowserSessionRuntime.CloseTab(index);
        internal static bool ActivateTab(int index) => s_initialized && BrowserSessionRuntime.ActivateTab(index);
        internal static int TabCount => s_initialized ? BrowserSessionRuntime.TabCount : 0;
        internal static int ActiveTabIndex => s_initialized ? BrowserSessionRuntime.ActiveTabIndex : 0;
        internal static bool CanBack => s_initialized && BrowserSessionRuntime.CanBack;
        internal static bool CanForward => s_initialized && BrowserSessionRuntime.CanForward;
        internal static byte* GetTabTitlePointer(int index) => BrowserSessionRuntime.GetTabTitlePointer(index);
        internal static int GetTabTitleLength(int index) => BrowserSessionRuntime.GetTabTitleLength(index);
        internal static byte* GetActiveUrlPointer() => BrowserSessionRuntime.GetActiveUrlPointer();
        internal static int GetActiveUrlLength() => BrowserSessionRuntime.GetActiveUrlLength();
        internal static bool IsLoading => s_initialized && BrowserSessionRuntime.IsLoading;
        internal static bool CanDisplayActiveTab => s_initialized && BrowserSessionRuntime.CanDisplayActiveTab;

        internal static DefenderChromiumPortStatus QueryStatus()
        {
            DefenderChromiumPortStatus status = default;
            status.Version = 2;
            bool chromiumReady = ChromiumContentShellRuntime.EngineReady;
            status.ActiveBackend = chromiumReady ? DefenderBrowserBackend.ChromiumContentShell :
                DefenderBrowserBackend.NativeStandardsFallback;
            status.NativeHostReady = s_initialized ? 1U : 0U;
            status.OzonePlatformReady = DefenderOzonePlatform.Ready ? 1U : 0U;
            status.SoftwareRasterReady = DefenderOzonePlatform.Ready ? 1U : 0U;
            status.NativeThreadsReady = ChromiumTlsRuntime.ExecutionReady ? 1U : 0U;
            status.ProcessSandboxReady = ProtectedExecution.HardwareNxEnforced ? 1U : 0U;
            status.TlsReady = ChromiumTlsBroker.ProviderReady ? 1U : 0U;
            status.FontRasterReady = 1;
            status.FontShapingReady = ChromiumContentShellRuntime.FontShapingReady ? 1U : 0U;
            status.GpuProcessIsolationReady = DefenderGpuRuntime.Query().GpuProcessSandboxReady;
            status.HardwareAccelerationReady = DefenderGpuRuntime.HardwareAccelerationReady ? 1U : 0U;
            status.ChromiumEngineReady = chromiumReady ? 1U : 0U;
            status.HistoryEntries = (uint)BrowserSessionRuntime.TabCount;
            status.HistoryIndex = (uint)BrowserSessionRuntime.ActiveTabIndex;
            status.GpuBackend = DefenderGpuRuntime.Backend;
            status.Reserved = ChromiumContentShellRuntime.PayloadPresent ? 1U : 0U;
            return status;
        }
    }

    private static long QueryChromiumPortStatus(UserProcess* process, ulong destination, ulong capacity)
    {
        if (process == null || capacity < (ulong)sizeof(DefenderChromiumPortStatus)) return -28;
        DefenderChromiumPortStatus status = DefenderBrowserRuntime.QueryStatus();
        return UserMemoryAccess.CopyToUser(process, destination, &status,
            (nuint)sizeof(DefenderChromiumPortStatus)) ? sizeof(DefenderChromiumPortStatus) : -14;
    }

    private static long QueryGpuStatus(UserProcess* process, ulong destination, ulong capacity)
    {
        if (process == null || capacity < (ulong)sizeof(DefenderGpuStatusInfo)) return -28;
        DefenderGpuStatusInfo status = DefenderGpuRuntime.Query();
        return UserMemoryAccess.CopyToUser(process, destination, &status,
            (nuint)sizeof(DefenderGpuStatusInfo)) ? sizeof(DefenderGpuStatusInfo) : -14;
    }

    private static long QueryOzoneDisplayStatus(UserProcess* process, ulong destination, ulong capacity)
    {
        if (process == null || capacity < (ulong)sizeof(DefenderOzoneDisplayInfo)) return -28;
        DefenderOzoneDisplayInfo status = DefenderOzonePlatform.QueryDisplay();
        status.ScaleNumerator = (uint)DefenderDpiRuntime.AppliedPercent;
        status.ScaleDenominator = 100;
        return UserMemoryAccess.CopyToUser(process, destination, &status,
            (nuint)sizeof(DefenderOzoneDisplayInfo)) ? sizeof(DefenderOzoneDisplayInfo) : -14;
    }
}
