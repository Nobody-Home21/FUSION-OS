using System;
using System.Runtime.InteropServices;


[StructLayout(LayoutKind.Sequential)]
internal struct DefenderFusionStatusInfo
{
    internal uint Version;
    internal uint Theme;
    internal uint ActiveWorkspace;
    internal uint WorkspaceCount;
    internal uint SessionId;
    internal uint NotificationCount;
    internal uint UnreadNotificationCount;
    internal uint Flags;
    internal uint DisplayWidth;
    internal uint DisplayHeight;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal unsafe struct DefenderPortalRequestInfo
{
    internal uint Version;
    internal uint Permission;
    internal fixed byte Reason[96];
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal unsafe struct DefenderNotificationPostInfo
{
    internal uint Version;
    internal uint Severity;
    internal fixed byte Title[48];
    internal fixed byte Body[112];
}


internal enum DefenderBootProgressStage : byte
{
    EnteringKernel,
    FramebufferInputReady,
    PhysicalMemory,
    VirtualMemory,
    CpuProtectionTables,
    KernelMemoryServices,
    SecureEntropy,
    PlatformDiscovery,
    PlatformTables,
    AcpiTopology,
    InterruptControllers,
    PciEcamMapping,
    PciEnumeration,
    PciMmioMapping,
    DeviceInventory,
    DriverStart,
    StorageControllerProbe,
    NetworkControllerProbe,
    DisplayControllerProbe,
    PlatformDeviceProbe,
    VirtioModernMap,
    VirtioModernReset,
    VirtioModernFeatures,
    VirtioModernQueue,
    VirtioModernCapacity,
    VirtioModernReadTest,
    PlatformReady,
    MountingStorageServices,
    SelectingInstalledDisk,
    ReadingGpt,
    MountingSystemVolume,
    ValidatingPersistentState,
    ScanningAuxiliaryFilesystems,
    DriverFirmwareCatalogs,
    GraphicsCapabilities,
    FilesystemUserServices,
    FusionDesktopRuntime,
    SecureServiceBrokers,
    HardwareAbstraction,
    UsbAudio,
    IpcRegistry,
    MediaTls,
    BrowserHost,
    ServiceManager,
    Synchronization,
    Processors,
    Scheduler,
    SystemClock,
    NetworkFirewall,
    Desktop,
    PromotingNativeScheduler,
    QualifyingNativeThreads,
    VerifyingTlsProvider,
    VerifyingTrustedRoots,
    PreparingUserSession
}

internal static unsafe partial class Kernel
{
    private enum DefenderThemeKind : byte
    {
        Fusion,
        Classic,
        Dark,
        HighContrast,
        Minimal,
        LunaBlue,
        LunaOlive,
        LunaSilver,
        LonghornJade,
        LonghornAurora,
        LonghornGraphite
    }

    private enum DefenderNotificationSeverity : byte
    {
        Information,
        Success,
        Warning,
        Critical
    }

    private enum DefenderPortalPermission : byte
    {
        Files,
        Folders,
        Clipboard,
        Notifications,
        ScreenCapture,
        BackgroundActivity,
        NetworkListen,
        ExternalLaunch,
        UsbDevice,
        Camera,
        Microphone
    }

    private enum DefenderPortalDecision : byte
    {
        Ask,
        Deny,
        AllowSession,
        AllowAlways
    }

    private static class DefenderFusionRuntime
    {
        private static bool s_initialized;

        internal static bool Initialize()
        {
            if (s_initialized) return true;
            DefenderThemeRuntime.Initialize();
            DefenderDpiRuntime.Initialize();
            DefenderAccessibilityRuntime.Initialize();
            DefenderAdaptiveLayout.Initialize(FramebufferConsole.Width, FramebufferConsole.Height);
            if (!DefenderRetainedUiRuntime.Initialize(FramebufferConsole.Width, FramebufferConsole.Height)) return false;
            DefenderWorkspaceRuntime.Initialize();
            if (!DefenderNotificationService.Initialize()) return false;
            if (!DefenderSessionManager.Initialize()) return false;
            if (!DefenderPortalService.Initialize()) return false;
            DefenderDisplayServer.Initialize();
            DefenderShellProtocol.Initialize();
            DefenderSearchRuntime.Initialize();
            s_initialized = DefenderDisplayServer.Ready && DefenderShellProtocol.Ready;
            return s_initialized;
        }

        internal static bool Ready => s_initialized;
    }

    private static class DefenderBootSplash
    {
        private const uint SplashImageFormatRgb565 = 1;
        private const int SplashCanvasWidth = 1024;
        private const int SplashCanvasHeight = 768;
        private const int SplashBarLeft = 389;
        private const int SplashBarTop = 550;
        private const int SplashBarWidth = 246;
        private const int SplashBarHeight = 27;
        private const int SplashAnimationFrameCount = 8;

        private static bool s_active;
        private static bool s_detailed;
        private static bool s_backgroundDrawn;
        private static int s_progress;
        private static int s_frame;
        private static bool s_recoveryRequested;
        private static DefenderBootProgressStage s_stage;
        private static ushort* s_imagePixels;
        private static int s_imageWidth;
        private static int s_imageHeight;

        internal static bool Active => s_active;
        internal static bool RecoveryRequested => s_recoveryRequested;

        internal static void WriteCurrentStageToConsole()
        {
            ConsoleWriteLine(StageText(s_stage));
        }

        internal static void DrawCurrentStage(int x, int y, uint foreground, uint background)
        {
            FramebufferConsole.DrawText(x, y, StageText(s_stage), foreground, background);
        }

        internal static void Initialize(BootInfo* bootInfo)
        {
            if (!FramebufferConsole.IsReady) return;
            s_active = true;
            s_detailed = false;
            s_backgroundDrawn = false;
            s_progress = 2;
            s_frame = 0;
            s_recoveryRequested = false;
            s_stage = DefenderBootProgressStage.EnteringKernel;
            s_imagePixels = null;
            s_imageWidth = 0;
            s_imageHeight = 0;

            if (bootInfo != null && bootInfo->SplashImageAddress != 0 &&
                bootInfo->SplashImageFormat == SplashImageFormatRgb565 &&
                bootInfo->SplashImageWidth >= 320 && bootInfo->SplashImageWidth <= 1920 &&
                bootInfo->SplashImageHeight >= 180 && bootInfo->SplashImageHeight <= 1080)
            {
                ulong required = (ulong)bootInfo->SplashImageWidth * bootInfo->SplashImageHeight * 2UL;
                if (required == bootInfo->SplashImageBytes)
                {
                    s_imagePixels = (ushort*)bootInfo->SplashImageAddress;
                    s_imageWidth = (int)bootInfo->SplashImageWidth;
                    s_imageHeight = (int)bootInfo->SplashImageHeight;
                }
            }

            Render();
        }

        internal static void Update(int progress, DefenderBootProgressStage stage)
        {
            if (!s_active || !FramebufferConsole.IsReady) return;
            if (progress < s_progress) progress = s_progress;
            if (progress > 100) progress = 100;
            s_progress = progress;
            s_stage = stage;
            PollDetailToggle();
            WriteStageToDebugPort(progress, stage);
            Render();
        }

        internal static void Pulse()
        {
            if (!s_active || !FramebufferConsole.IsReady) return;
            PollDetailToggle();
            Render();
        }

        internal static void Complete()
        {
            if (!s_active) return;
            s_progress = 100;
            s_stage = DefenderBootProgressStage.PreparingUserSession;
            s_frame = SplashAnimationFrameCount - 1;
            Render();
            s_active = false;
        }

        private static void PollDetailToggle()
        {
            Ps2Input.Poll();
            byte key;
            bool redrawBackground = false;
            while (Ps2Input.TryReadKey(out key))
            {
                if (key == 0x1B || key == 0x17)
                {
                    s_detailed = !s_detailed;
                    redrawBackground = true;
                }
                else if (key == 0x19)
                {
                    s_recoveryRequested = true;
                    s_detailed = true;
                    redrawBackground = true;
                }
            }
            if (redrawBackground) s_backgroundDrawn = false;
        }

        private static void WriteStageToDebugPort(int progress, DefenderBootProgressStage stage)
        {
            ConsoleWrite("[BOOT ");
            ConsoleWriteUnsigned((ulong)progress);
            ConsoleWrite("%] ");
            ConsoleWriteLine(StageText(stage));
        }

        private static string StageText(DefenderBootProgressStage stage)
        {
            switch (stage)
            {
                case DefenderBootProgressStage.EnteringKernel: return "ENTERING PROTECTED KERNEL";
                case DefenderBootProgressStage.FramebufferInputReady: return "FRAMEBUFFER AND INPUT READY";
                case DefenderBootProgressStage.PhysicalMemory: return "INITIALIZING PHYSICAL MEMORY";
                case DefenderBootProgressStage.VirtualMemory: return "INITIALIZING PROTECTED VIRTUAL MEMORY";
                case DefenderBootProgressStage.CpuProtectionTables: return "LOADING CPU PROTECTION TABLES";
                case DefenderBootProgressStage.KernelMemoryServices: return "STARTING KERNEL MEMORY SERVICES";
                case DefenderBootProgressStage.SecureEntropy: return "ESTABLISHING SECURE ENTROPY";
                case DefenderBootProgressStage.PlatformDiscovery: return "DISCOVERING PLATFORM AND DEVICES";
                case DefenderBootProgressStage.PlatformTables: return "ALLOCATING PLATFORM TABLES";
                case DefenderBootProgressStage.AcpiTopology: return "READING ACPI PLATFORM TOPOLOGY";
                case DefenderBootProgressStage.InterruptControllers: return "CONFIGURING INTERRUPT CONTROLLERS";
                case DefenderBootProgressStage.PciEcamMapping: return "MAPPING PCI CONFIGURATION SPACE";
                case DefenderBootProgressStage.PciEnumeration: return "ENUMERATING PCI BRIDGE TREE";
                case DefenderBootProgressStage.PciMmioMapping: return "MAPPING PCI DEVICE REGISTERS";
                case DefenderBootProgressStage.DeviceInventory: return "REGISTERING DEVICE INVENTORY";
                case DefenderBootProgressStage.DriverStart: return "STARTING BOOT STORAGE DRIVER";
                case DefenderBootProgressStage.StorageControllerProbe: return "PROBING STORAGE CONTROLLER";
                case DefenderBootProgressStage.NetworkControllerProbe: return "PROBING NETWORK CONTROLLER";
                case DefenderBootProgressStage.DisplayControllerProbe: return "PROBING DISPLAY CONTROLLER";
                case DefenderBootProgressStage.PlatformDeviceProbe: return "PROBING PLATFORM DEVICE";
                case DefenderBootProgressStage.VirtioModernMap: return "VIRTIO: VALIDATING MMIO REGIONS";
                case DefenderBootProgressStage.VirtioModernReset: return "VIRTIO: RESETTING BLOCK DEVICE";
                case DefenderBootProgressStage.VirtioModernFeatures: return "VIRTIO: NEGOTIATING FEATURES";
                case DefenderBootProgressStage.VirtioModernQueue: return "VIRTIO: CONFIGURING REQUEST QUEUE";
                case DefenderBootProgressStage.VirtioModernCapacity: return "VIRTIO: READING DISK CAPACITY";
                case DefenderBootProgressStage.VirtioModernReadTest: return "VIRTIO: VERIFYING SECTOR READ PATH";
                case DefenderBootProgressStage.PlatformReady: return "PLATFORM DEVICES READY";
                case DefenderBootProgressStage.MountingStorageServices: return "MOUNTING STORAGE AND SYSTEM SERVICES";
                case DefenderBootProgressStage.SelectingInstalledDisk: return "SELECTING INSTALLED SYSTEM DISK";
                case DefenderBootProgressStage.ReadingGpt: return "READING GPT PARTITION TABLE";
                case DefenderBootProgressStage.MountingSystemVolume: return "MOUNTING INSTALLED SYSTEM VOLUME";
                case DefenderBootProgressStage.ValidatingPersistentState: return "VALIDATING PERSISTENT BOOT STATE";
                case DefenderBootProgressStage.ScanningAuxiliaryFilesystems: return "SCANNING AUXILIARY FILESYSTEMS";
                case DefenderBootProgressStage.DriverFirmwareCatalogs: return "LOADING DRIVER AND FIRMWARE CATALOGS";
                case DefenderBootProgressStage.GraphicsCapabilities: return "INITIALIZING GRAPHICS CAPABILITIES";
                case DefenderBootProgressStage.FilesystemUserServices: return "INITIALIZING FILESYSTEM AND USER SERVICES";
                case DefenderBootProgressStage.FusionDesktopRuntime: return "INITIALIZING FUSION DESKTOP RUNTIME";
                case DefenderBootProgressStage.SecureServiceBrokers: return "STARTING SECURE SERVICE BROKERS";
                case DefenderBootProgressStage.HardwareAbstraction: return "INITIALIZING HARDWARE ABSTRACTION";
                case DefenderBootProgressStage.UsbAudio: return "INITIALIZING USB AND AUDIO SERVICES";
                case DefenderBootProgressStage.IpcRegistry: return "INITIALIZING IPC AND SYSTEM REGISTRY";
                case DefenderBootProgressStage.MediaTls: return "INITIALIZING MEDIA AND TLS RUNTIMES";
                case DefenderBootProgressStage.BrowserHost: return "INITIALIZING BROWSER HOST";
                case DefenderBootProgressStage.ServiceManager: return "STARTING SERVICE MANAGER";
                case DefenderBootProgressStage.Synchronization: return "VALIDATING SYNCHRONIZATION";
                case DefenderBootProgressStage.Processors: return "STARTING PROCESSORS";
                case DefenderBootProgressStage.Scheduler: return "STARTING SCHEDULER AND THREAD RUNTIME";
                case DefenderBootProgressStage.SystemClock: return "CALIBRATING SYSTEM CLOCK";
                case DefenderBootProgressStage.NetworkFirewall: return "ACTIVATING NETWORK AND FIREWALL POLICY";
                case DefenderBootProgressStage.Desktop: return "PREPARING FUSION DESKTOP";
                case DefenderBootProgressStage.PromotingNativeScheduler: return "ARMING ISOLATED NATIVE SERVICES";
                case DefenderBootProgressStage.QualifyingNativeThreads: return "ARMING ISOLATED TLS SERVICE";
                case DefenderBootProgressStage.VerifyingTlsProvider: return "VERIFYING TLS 1.2/1.3 PROVIDER";
                case DefenderBootProgressStage.VerifyingTrustedRoots: return "VERIFYING TRUSTED ROOT STORE";
                case DefenderBootProgressStage.PreparingUserSession: return "PREPARING USER SESSION";
                default: return "STARTING FUSION OS";
            }
        }

        private static void Render()
        {
            MouseCursor.Hide();
            bool buffered = FramebufferConsole.BeginFrame();
            int width = FramebufferConsole.Width;
            int height = FramebufferConsole.Height;

            if (!s_backgroundDrawn)
            {
                FramebufferConsole.FillRectangle(0, 0, width, height, 0x00000000U);
                if (s_imagePixels != null)
                {
                    FramebufferConsole.DrawRgb565ImageContain(
                        s_imagePixels,
                        s_imageWidth,
                        s_imageHeight,
                        0x00000000U);
                }
                else
                {
                    DrawCenteredText(width, height / 2 - 10, "FUSION OS", 0x00F5FAFFU, 0x00000000U);
                    DrawCenteredText(width, height / 2 + 12, "OPERATING SYSTEMS", 0x00B9C7D5U, 0x00000000U);
                }
                s_backgroundDrawn = true;
            }

            int canvasX;
            int canvasY;
            int canvasWidth;
            int canvasHeight;
            GetSplashCanvas(width, height, out canvasX, out canvasY, out canvasWidth, out canvasHeight);

            int barX = canvasX + (int)((long)SplashBarLeft * canvasWidth / SplashCanvasWidth);
            int barY = canvasY + (int)((long)SplashBarTop * canvasHeight / SplashCanvasHeight);
            int barWidth = (int)((long)SplashBarWidth * canvasWidth / SplashCanvasWidth);
            int barHeight = (int)((long)SplashBarHeight * canvasHeight / SplashCanvasHeight);
            if (barWidth < 96) barWidth = 96;
            if (barHeight < 12) barHeight = 12;
            DrawXpLoadingBar(barX, barY, barWidth, barHeight, s_frame % SplashAnimationFrameCount);

            if (s_detailed)
            {
                DrawDetailedOverlay(width, height);
            }

            if (buffered) FramebufferConsole.EndFrame();
            s_frame++;
            if (s_frame < 0) s_frame = 0;
        }

        private static void GetSplashCanvas(
            int destinationWidth,
            int destinationHeight,
            out int canvasX,
            out int canvasY,
            out int canvasWidth,
            out int canvasHeight)
        {
            int sourceWidth = s_imageWidth > 0 ? s_imageWidth : SplashCanvasWidth;
            int sourceHeight = s_imageHeight > 0 ? s_imageHeight : SplashCanvasHeight;
            canvasWidth = destinationWidth;
            canvasHeight = (int)((long)sourceHeight * destinationWidth / sourceWidth);
            if (canvasHeight > destinationHeight)
            {
                canvasHeight = destinationHeight;
                canvasWidth = (int)((long)sourceWidth * destinationHeight / sourceHeight);
            }
            if (canvasWidth < 1) canvasWidth = 1;
            if (canvasHeight < 1) canvasHeight = 1;
            canvasX = (destinationWidth - canvasWidth) / 2;
            canvasY = (destinationHeight - canvasHeight) / 2;
        }

        private static void DrawXpLoadingBar(int x, int y, int width, int height, int frame)
        {
            if (width < 16 || height < 8) return;
            FramebufferConsole.FillRectangle(x - 2, y - 2, width + 4, height + 4, 0x00000000U);

            uint outer = 0x006B6B6BU;
            uint bright = 0x00E8E8E8U;
            int chamfer = height >= 18 ? 4 : 2;
            int right = x + width - 1;
            int bottom = y + height - 1;

            FramebufferConsole.FillRectangle(x + chamfer, y, width - chamfer * 2, 1, bright);
            FramebufferConsole.FillRectangle(x + chamfer, bottom, width - chamfer * 2, 1, outer);
            FramebufferConsole.FillRectangle(x, y + chamfer, 1, height - chamfer * 2, bright);
            FramebufferConsole.FillRectangle(right, y + chamfer, 1, height - chamfer * 2, outer);
            for (int index = 0; index < chamfer; index++)
            {
                FramebufferConsole.PutPixel(x + index, y + chamfer - index, bright);
                FramebufferConsole.PutPixel(right - index, y + chamfer - index, bright);
                FramebufferConsole.PutPixel(x + index, bottom - chamfer + index, outer);
                FramebufferConsole.PutPixel(right - index, bottom - chamfer + index, outer);
            }

            int inset = height >= 18 ? 5 : 3;
            int innerX = x + inset;
            int innerY = y + inset;
            int innerWidth = width - inset * 2;
            int innerHeight = height - inset * 2;
            if (innerWidth <= 0 || innerHeight <= 0) return;
            FramebufferConsole.FillRectangle(innerX, innerY, innerWidth, innerHeight, 0x00000000U);

            int blockWidth = width / 20;
            if (blockWidth < 5) blockWidth = 5;
            int gap = width / 72;
            if (gap < 2) gap = 2;
            int groupWidth = blockWidth * 3 + gap * 2;
            if (groupWidth > innerWidth)
            {
                blockWidth = (innerWidth - gap * 2) / 3;
                groupWidth = blockWidth * 3 + gap * 2;
            }
            if (blockWidth < 2 || groupWidth > innerWidth) return;

            int travel = innerWidth - groupWidth;
            int offset = travel > 0 ? (travel * frame) / (SplashAnimationFrameCount - 1) : 0;
            int blockX = innerX + offset;
            for (int block = 0; block < 3; block++)
            {
                DrawXpLoadingBlock(blockX + block * (blockWidth + gap), innerY, blockWidth, innerHeight);
            }
        }

        private static void DrawXpLoadingBlock(int x, int y, int width, int height)
        {
            if (width <= 0 || height <= 0) return;
            FramebufferConsole.FillRectangle(x, y, width, height, 0x00001B74U);
            if (width > 2 && height > 2)
                FramebufferConsole.FillRectangle(x + 1, y + 1, width - 2, height - 2, 0x00004FE8U);
            int highlightHeight = height / 2;
            if (width > 4 && highlightHeight > 1)
                FramebufferConsole.FillRectangle(x + 2, y + 1, width - 4, highlightHeight, 0x006EC8FFU);
            if (width > 2)
                FramebufferConsole.FillRectangle(x + 1, y + height - 2, width - 2, 1, 0x00001A78U);
        }

        private static void DrawDetailedOverlay(int width, int height)
        {
            int panelHeight = height > 600 ? 72 : 56;
            int panelY = height - panelHeight;
            FramebufferConsole.FillRectangle(0, panelY, width, panelHeight, 0x00000000U);
            FramebufferConsole.DrawRectangle(0, panelY, width, panelHeight, 0x00384654U);
            DrawCenteredStage(width, panelY + 10, 0x00EEF7FFU, 0x00000000U);
            DrawCenteredText(width, panelY + 26,
                s_recoveryRequested ? "F8 RECOVERY SHELL REQUESTED" : "BOOT DETAILS ENABLED - ESC/F2 TO HIDE",
                s_recoveryRequested ? 0x00FFC46BU : 0x00A9BED1U, 0x00000000U);
            DrawCenteredText(width, panelY + 42,
                "BOOT PROGRESS IS ALSO AVAILABLE ON THE DEBUG PORT", 0x00869BAEU, 0x00000000U);
        }

        private static void DrawCenteredStage(int width, int y, uint foreground, uint background)
        {
            DrawCenteredText(width, y, StageText(s_stage), foreground, background);
        }

        private static void DrawCenteredText(int width, int y, string text, uint foreground, uint background)
        {
            int length = FrozenStringLength(text);
            if (length <= 0) return;
            int textWidth = length * 6;
            int x = (width - textWidth) / 2;
            if (x < 4) x = 4;
            FramebufferConsole.DrawText(x, y, text, foreground, background);
        }

        private static int FrozenStringLength(string text)
        {
            if (text == null) return 0;
            fixed (char* characters = text)
            {
                int length = text.Length;
                return length >= 0 && length <= 0x00100000 ? length : 0;
            }
        }
    }

    private static class DefenderThemeRuntime
    {
        private static DefenderThemeKind s_theme;
        private static uint s_wallpaperAccent;

        internal static void Initialize()
        {
            int configured = DesktopSettings.ThemeSelection;
            if (configured < 0 || configured > (int)DefenderThemeKind.LonghornGraphite)
                configured = (int)DefenderThemeKind.LonghornJade;
            s_theme = (DefenderThemeKind)configured;
            s_wallpaperAccent = 0x002E63C7U;
        }

        internal static DefenderThemeKind Theme => s_theme;
        internal static bool IsLonghornJade => s_theme == DefenderThemeKind.LonghornJade;
        internal static bool IsLonghornAurora => s_theme == DefenderThemeKind.LonghornAurora;
        internal static bool IsLonghornGraphite => s_theme == DefenderThemeKind.LonghornGraphite;
        internal static bool IsLonghorn => IsLonghornJade || IsLonghornAurora || IsLonghornGraphite;
        internal static bool IsLuna => IsLonghorn || s_theme == DefenderThemeKind.LunaBlue ||
            s_theme == DefenderThemeKind.LunaOlive || s_theme == DefenderThemeKind.LunaSilver;
        internal static bool IsLunaBlue => s_theme == DefenderThemeKind.LunaBlue;
        internal static bool IsLunaOlive => s_theme == DefenderThemeKind.LunaOlive;
        internal static bool IsLunaSilver => s_theme == DefenderThemeKind.LunaSilver;

        internal static uint Desktop => IsLonghornJade ? 0x002A4953U : IsLonghornAurora ? 0x00224A68U : IsLonghornGraphite ? 0x00343F53U : s_theme == DefenderThemeKind.HighContrast ? 0x00000000U :
            IsLunaBlue ? 0x003A6EA5U : IsLunaOlive ? 0x006A7848U : IsLunaSilver ? 0x006E7C92U : 0x000B1220U;
        internal static uint Panel => IsLonghornJade ? 0x00DDE7DCU : IsLonghornAurora ? 0x00DCECF6U : IsLonghornGraphite ? 0x00E2E5EEU : s_theme == DefenderThemeKind.Classic ? 0x00C0C0C0U :
            s_theme == DefenderThemeKind.HighContrast ? 0x00000000U :
            IsLuna ? 0x00ECE9D8U : s_theme == DefenderThemeKind.Dark ? 0x00101824U : 0x00131F2FU;
        internal static uint PanelRaised => IsLonghornJade ? 0x00F0F5EFU : IsLonghornAurora ? 0x00F0F8FBU : IsLonghornGraphite ? 0x00F2F3F8U : s_theme == DefenderThemeKind.Classic ? 0x00D4D0C8U :
            s_theme == DefenderThemeKind.HighContrast ? 0x00101010U :
            IsLuna ? 0x00F7F5E9U : 0x001B2B3FU;
        internal static uint Surface => IsLonghornJade ? 0x00F9FBF7U : IsLonghornAurora ? 0x00F8FCFFU : IsLonghornGraphite ? 0x00F9F9FCU : s_theme == DefenderThemeKind.Classic ? 0x00FFFFFFU :
            s_theme == DefenderThemeKind.HighContrast ? 0x00000000U : IsLuna ? 0x00FFFFFFU : 0x000F1A29U;
        internal static uint TextPrimary => s_theme == DefenderThemeKind.Classic || IsLuna ? 0x00161616U : 0x00F5F8FCU;
        internal static uint TextSecondary => s_theme == DefenderThemeKind.Classic ? 0x00606060U :
            IsLuna ? 0x00505A68U : 0x009AB0C7U;
        internal static uint Border => IsLonghornJade ? 0x003E6057U : IsLonghornAurora ? 0x00375C81U : IsLonghornGraphite ? 0x004C536CU : s_theme == DefenderThemeKind.HighContrast ? 0x00FFFFFFU :
            IsLunaBlue ? 0x00003399U : IsLunaOlive ? 0x004F6500U : IsLunaSilver ? 0x005A6472U : 0x00415B76U;
        internal static uint BorderSoft => IsLonghornJade ? 0x008DA69CU : IsLonghornAurora ? 0x008EADCAU : IsLonghornGraphite ? 0x009BA4BDU : s_theme == DefenderThemeKind.HighContrast ? 0x00FFFFFFU :
            IsLuna ? 0x0099A8B7U : 0x00243A51U;
        internal static uint Accent => IsLonghornJade ? 0x00356E54U : IsLonghornAurora ? 0x002F739EU : IsLonghornGraphite ? 0x005B6488U : s_theme == DefenderThemeKind.HighContrast ? 0x00FFFF00U :
            IsLunaBlue ? 0x002E63C7U : IsLunaOlive ? 0x006D7E32U : IsLunaSilver ? 0x0074869EU : s_wallpaperAccent;
        internal static uint AccentSecondary => IsLonghornJade ? 0x0068AB84U : IsLonghornAurora ? 0x006FBED2U : IsLonghornGraphite ? 0x008B96BFU : s_theme == DefenderThemeKind.HighContrast ? 0x0000FFFFU :
            IsLuna ? 0x003D9C35U : 0x001FD1B5U;
        internal static uint Danger => 0x00D94B3DU;
        internal static uint Warning => 0x00F2A63BU;
        internal static uint Success => IsLuna ? 0x003D9C35U : 0x003CCB7FU;
        internal static uint FocusRing => s_theme == DefenderThemeKind.HighContrast ? 0x00FFFF00U :
            IsLuna ? 0x00F6A622U : 0x006BC4FFU;
        internal static uint Shadow => s_theme == DefenderThemeKind.HighContrast ? 0x00000000U :
            IsLuna ? 0x005B6571U : 0x00060B12U;
        internal static uint Highlight => s_theme == DefenderThemeKind.HighContrast ? 0x00FFFFFFU :
            IsLuna ? 0x00FFFFFFU : 0x00334C67U;
        internal static bool IsClassic => s_theme == DefenderThemeKind.Classic;

        internal static uint TaskbarTop => IsLonghornJade ? 0x00728F85U : IsLonghornAurora ? 0x006C9EC3U : IsLonghornGraphite ? 0x008391AAU : IsLunaBlue ? 0x004B9BFFU : IsLunaOlive ? 0x0094A64DU :
            IsLunaSilver ? 0x009AA8BBU : PanelRaised;
        internal static uint TaskbarBottom => IsLonghornJade ? 0x00223740U : IsLonghornAurora ? 0x001B3B5CU : IsLonghornGraphite ? 0x002A3048U : IsLunaBlue ? 0x001C50B8U : IsLunaOlive ? 0x005B7029U :
            IsLunaSilver ? 0x005D6B80U : Panel;
        internal static uint TaskbarEdge => IsLonghornJade ? 0x00BEDAC7U : IsLonghornAurora ? 0x00B8DDF6U : IsLonghornGraphite ? 0x00D3D8E7U : IsLunaBlue ? 0x0086C0FFU : IsLunaOlive ? 0x00C3D57EU :
            IsLunaSilver ? 0x00D0D9E5U : Highlight;
        internal static uint TaskButtonTop => IsLonghornJade ? 0x00759C95U : IsLonghornAurora ? 0x0072A9D1U : IsLonghornGraphite ? 0x008B9AB8U : IsLunaBlue ? 0x006AAEFFU : IsLunaOlive ? 0x00AABF60U :
            IsLunaSilver ? 0x00AFBAC9U : PanelRaised;
        internal static uint TaskButtonBottom => IsLonghornJade ? 0x00385F64U : IsLonghornAurora ? 0x002E648AU : IsLonghornGraphite ? 0x00445176U : IsLunaBlue ? 0x002C66D4U : IsLunaOlive ? 0x00687C31U :
            IsLunaSilver ? 0x006C7B91U : Panel;
        internal static uint TaskButtonPressedTop => IsLonghornJade ? 0x00305955U : IsLonghornAurora ? 0x00275278U : IsLonghornGraphite ? 0x00374060U : IsLunaBlue ? 0x001B4BA8U : IsLunaOlive ? 0x004B5F20U :
            IsLunaSilver ? 0x004D596CU : Surface;
        internal static uint TaskButtonPressedBottom => IsLonghornJade ? 0x001D383DU : IsLonghornAurora ? 0x00183156U : IsLonghornGraphite ? 0x00212A46U : IsLunaBlue ? 0x00143885U : IsLunaOlive ? 0x00374417U :
            IsLunaSilver ? 0x00394354U : Surface;
        internal static uint StartTop => IsLonghornJade ? 0x008BC5A9U : IsLonghornAurora ? 0x0071C5D9U : IsLonghornGraphite ? 0x00A8B7DBU : IsLuna ? 0x0079D85BU : Accent;
        internal static uint StartBottom => IsLonghornJade ? 0x00306B58U : IsLonghornAurora ? 0x002B688DU : IsLonghornGraphite ? 0x00485B88U : IsLuna ? 0x002B8B2CU : AccentSecondary;
        internal static uint StartPressedTop => IsLonghornJade ? 0x0054907AU : IsLonghornAurora ? 0x004B94B1U : IsLonghornGraphite ? 0x007080A7U : IsLuna ? 0x003F9B32U : AccentSecondary;
        internal static uint StartPressedBottom => IsLonghornJade ? 0x00265046U : IsLonghornAurora ? 0x00245075U : IsLonghornGraphite ? 0x003A496EU : IsLuna ? 0x001E651FU : Accent;
        internal static uint TrayTop => IsLonghornJade ? 0x006A9C9CU : IsLonghornAurora ? 0x006A9FBEU : IsLonghornGraphite ? 0x008A98B2U : IsLunaBlue ? 0x0029A8E8U : IsLunaOlive ? 0x00839443U :
            IsLunaSilver ? 0x008997AAU : PanelRaised;
        internal static uint TrayBottom => IsLonghornJade ? 0x00243E4DU : IsLonghornAurora ? 0x00224666U : IsLonghornGraphite ? 0x00343C59U : IsLunaBlue ? 0x000B70C2U : IsLunaOlive ? 0x00556825U :
            IsLunaSilver ? 0x00586679U : Panel;
        internal static uint CaptionTop => IsLonghornJade ? 0x00799893U : IsLonghornAurora ? 0x0087BADBU : IsLonghornGraphite ? 0x009AA4C6U : IsLunaBlue ? 0x0056A2FFU : IsLunaOlive ? 0x009AAD52U :
            IsLunaSilver ? 0x00AAB6C7U : Accent;
        internal static uint CaptionBottom => IsLonghornJade ? 0x002D5359U : IsLonghornAurora ? 0x00275283U : IsLonghornGraphite ? 0x003B4768U : IsLunaBlue ? 0x001D4EB4U : IsLunaOlive ? 0x005B7029U :
            IsLunaSilver ? 0x00606E83U : Accent;
        internal static uint InactiveCaptionTop => IsLuna ? 0x00B8C8DDU : Panel;
        internal static uint InactiveCaptionBottom => IsLuna ? 0x007E90A8U : Panel;
        internal static uint MenuHeaderTop => IsLonghornJade ? 0x007FABA4U : IsLonghornAurora ? 0x0083BCE0U : IsLonghornGraphite ? 0x009CA9C7U : IsLunaBlue ? 0x00559FF6U : IsLunaOlive ? 0x0097AA52U :
            IsLunaSilver ? 0x00A5B2C4U : Accent;
        internal static uint MenuHeaderBottom => IsLonghornJade ? 0x002C5B5EU : IsLonghornAurora ? 0x002C648CU : IsLonghornGraphite ? 0x003C4D74U : IsLunaBlue ? 0x00265CBFU : IsLunaOlive ? 0x005E722DU :
            IsLunaSilver ? 0x00667388U : Accent;
        internal static uint MenuFooterTop => IsLonghornJade ? 0x004A7473U : IsLonghornAurora ? 0x00496F96U : IsLonghornGraphite ? 0x005B6889U : IsLunaBlue ? 0x003780D6U : IsLunaOlive ? 0x007B8C3EU :
            IsLunaSilver ? 0x00818EA1U : Panel;
        internal static uint MenuFooterBottom => IsLonghornJade ? 0x00243946U : IsLonghornAurora ? 0x00243E65U : IsLonghornGraphite ? 0x002D3552U : IsLunaBlue ? 0x001C52A4U : IsLunaOlive ? 0x004E6224U :
            IsLunaSilver ? 0x00525F72U : Panel;
        internal static uint MenuLeftPane => IsLuna ? 0x00FFFFFFU : PanelRaised;
        internal static uint MenuRightPane => IsLonghornJade ? 0x00E0EDE6U : IsLonghornAurora ? 0x00E0EFF8U : IsLonghornGraphite ? 0x00E6E8F3U : IsLunaBlue ? 0x00D8E9FAU : IsLunaOlive ? 0x00E6E9CFU :
            IsLunaSilver ? 0x00E4E8EEU : Panel;
        internal static uint MenuSeparator => IsLonghornJade ? 0x0098B9AFU : IsLonghornAurora ? 0x009ABCD4U : IsLonghornGraphite ? 0x00ADB4CAU : IsLunaBlue ? 0x009ABFE7U : IsLunaOlive ? 0x00B6BE91U :
            IsLunaSilver ? 0x00B8C0CBU : BorderSoft;
        internal static uint ButtonFaceTop => IsLuna ? 0x00FFFFFFU : PanelRaised;
        internal static uint ButtonFaceBottom => IsLuna ? 0x00DDD9C8U : Panel;
        internal static uint WindowFrame => IsLonghornJade ? 0x002C4B55U : IsLonghornAurora ? 0x002F4C73U : IsLonghornGraphite ? 0x003B4159U : IsLunaBlue ? 0x001C4DA8U : IsLunaOlive ? 0x00546722U :
            IsLunaSilver ? 0x00576578U : Border;

        internal static void Cycle()
        {
            int value = (int)s_theme + 1;
            if (value > (int)DefenderThemeKind.LonghornGraphite) value = 0;
            Set((DefenderThemeKind)value, true);
        }

        internal static void Set(DefenderThemeKind theme, bool notify, bool persist = true)
        {
            if ((int)theme < 0 || theme > DefenderThemeKind.LonghornGraphite) theme = DefenderThemeKind.LonghornJade;
            s_theme = theme;
            if (persist) DesktopSettings.SetThemeSelection((int)theme);
            if (notify)
                DefenderNotificationService.Post("SETTINGS", "APPEARANCE UPDATED",
                    ThemeName(), DefenderNotificationSeverity.Information);
        }

        internal static string ThemeName()
        {
            if (s_theme == DefenderThemeKind.Classic) return "FUSION CLASSIC";
            if (s_theme == DefenderThemeKind.Dark) return "FUSION DARK";
            if (s_theme == DefenderThemeKind.HighContrast) return "FUSION HIGH CONTRAST";
            if (s_theme == DefenderThemeKind.Minimal) return "FUSION MINIMAL";
            if (s_theme == DefenderThemeKind.LunaBlue) return "FUSION LUNA BLUE";
            if (s_theme == DefenderThemeKind.LunaOlive) return "FUSION LUNA OLIVE";
            if (s_theme == DefenderThemeKind.LunaSilver) return "FUSION LUNA SILVER";
            if (s_theme == DefenderThemeKind.LonghornJade) return "FUSION LONGHORN JADE";
            if (s_theme == DefenderThemeKind.LonghornAurora) return "FUSION LONGHORN AURORA";
            if (s_theme == DefenderThemeKind.LonghornGraphite) return "FUSION LONGHORN GRAPHITE";
            return "FUSION OS";
        }
    }

    private static class DefenderAccessibilityRuntime
    {
        private static bool s_reducedMotion;
        private static bool s_highContrast;
        private static bool s_largePointer;
        private static bool s_stickyKeys;
        private static DefenderThemeKind s_themeBeforeHighContrast;

        internal static void Initialize()
        {
            int flags = DesktopSettings.AccessibilityFlags;
            s_reducedMotion = (flags & 1) != 0;
            s_highContrast = false;
            s_largePointer = (flags & 2) != 0;
            s_stickyKeys = (flags & 4) != 0;
            s_themeBeforeHighContrast = DefenderThemeKind.LunaBlue;
            if ((flags & 8) != 0) ToggleHighContrast();
        }

        private static void Persist()
        {
            int flags = (s_reducedMotion ? 1 : 0) | (s_largePointer ? 2 : 0) |
                (s_stickyKeys ? 4 : 0) | (s_highContrast ? 8 : 0);
            DesktopSettings.SetAccessibilityFlags(flags);
        }

        internal static bool ReducedMotion => s_reducedMotion;
        internal static bool HighContrast => s_highContrast;
        internal static bool LargePointer => s_largePointer;
        internal static bool StickyKeys => s_stickyKeys;

        internal static void ToggleReducedMotion() { s_reducedMotion = !s_reducedMotion; Persist(); }
        internal static void ToggleHighContrast()
        {
            if (!s_highContrast)
            {
                s_themeBeforeHighContrast = DefenderThemeRuntime.Theme;
                s_highContrast = true;
                DefenderThemeRuntime.Set(DefenderThemeKind.HighContrast, true, false);
            }
            else
            {
                s_highContrast = false;
                DefenderThemeRuntime.Set(s_themeBeforeHighContrast, true, false);
            }
            Persist();
        }
        internal static void ToggleLargePointer()
        {
            MouseCursor.Hide();
            s_largePointer = !s_largePointer;
            Persist();
            MouseCursor.RefreshAppearance();
        }
        internal static void ToggleStickyKeys() { s_stickyKeys = !s_stickyKeys; Persist(); }
    }

    private static class DefenderAdaptiveLayout
    {
        private static bool s_compact;
        private static bool s_touchMode;

        internal static void Initialize(int width, int height)
        {
            Recalculate(width, height);
            s_touchMode = false;
        }

        internal static void Recalculate(int width, int height)
        {
            int logicalWidth = DefenderDpiRuntime.Unscale(width);
            int logicalHeight = DefenderDpiRuntime.Unscale(height);
            s_compact = logicalWidth < 900 || logicalHeight < 600;
        }

        internal static bool Compact => s_compact;
        internal static bool TouchMode => s_touchMode;
        internal static int BarHeight => DefenderDpiRuntime.Scale(s_touchMode ? 58 : 48);
        internal static int HitTarget => DefenderDpiRuntime.Scale(s_touchMode ? 44 : 28);
        internal static void ToggleTouchMode()
        {
            s_touchMode = !s_touchMode;
            DefenderNotificationService.Post("SYSTEM", "ADAPTIVE LAYOUT",
                s_touchMode ? "TOUCH MODE ENABLED" : "DESKTOP MODE ENABLED",
                DefenderNotificationSeverity.Information);
        }
    }

    private static class DefenderWorkspaceRuntime
    {
        private const int WorkspaceCountValue = 4;
        private static int s_active;
        private static uint s_generation;

        internal static void Initialize()
        {
            s_active = 0;
            s_generation = 1;
        }

        internal static int Active => s_active;
        internal static int Count => WorkspaceCountValue;
        internal static uint Generation => s_generation;

        internal static bool SwitchTo(int index)
        {
            if (index < 0 || index >= WorkspaceCountValue || index == s_active) return false;
            s_active = index;
            s_generation++;
            if (s_generation == 0) s_generation = 1;
            DefenderNotificationService.Post("WORKSPACES", "WORKSPACE CHANGED", Name(index),
                DefenderNotificationSeverity.Information);
            return true;
        }

        internal static bool Next()
        {
            int next = s_active + 1;
            if (next == WorkspaceCountValue) next = 0;
            return SwitchTo(next);
        }

        internal static string Name(int index)
        {
            if (index == 1) return "WORK";
            if (index == 2) return "COMMUNICATIONS";
            if (index == 3) return "MEDIA";
            return "MAIN";
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct DefenderNotificationRecord
    {
        internal uint Id;
        internal ulong Timestamp;
        internal DefenderNotificationSeverity Severity;
        internal byte Unread;
        internal fixed byte Source[24];
        internal fixed byte Title[48];
        internal fixed byte Body[112];
    }

    private static class DefenderNotificationService
    {
        private const int Capacity = 32;
        private static DefenderNotificationRecord* s_records;
        private static int s_head;
        private static int s_count;
        private static uint s_nextId;
        private static bool s_doNotDisturb;

        internal static bool Initialize()
        {
            if (s_records != null) return true;
            s_records = (DefenderNotificationRecord*)AllocateKernelMemory(
                (nuint)(sizeof(DefenderNotificationRecord) * Capacity), 16);
            if (s_records == null) return false;
            for (int i = 0; i < Capacity; i++) s_records[i] = default;
            s_head = 0;
            s_count = 0;
            s_nextId = 1;
            s_doNotDisturb = false;
            return true;
        }

        internal static bool Ready => s_records != null;
        internal static int Count => s_count;
        internal static bool DoNotDisturb => s_doNotDisturb;

        internal static int UnreadCount
        {
            get
            {
                int count = 0;
                for (int i = 0; i < s_count; i++)
                {
                    DefenderNotificationRecord* record = GetNewest(i);
                    if (record != null && record->Unread != 0) count++;
                }
                return count;
            }
        }

        internal static void ToggleDoNotDisturb()
        {
            s_doNotDisturb = !s_doNotDisturb;
            Post("SYSTEM", "DO NOT DISTURB",
                s_doNotDisturb ? "NONCRITICAL NOTIFICATIONS ARE QUIET" : "NOTIFICATIONS ARE ACTIVE",
                DefenderNotificationSeverity.Information);
        }

        internal static void Post(string source, string title, string body, DefenderNotificationSeverity severity)
        {
            if (s_records == null || (s_doNotDisturb && severity < DefenderNotificationSeverity.Critical)) return;
            int slot;
            if (s_count < Capacity)
            {
                slot = (s_head + s_count) % Capacity;
                s_count++;
            }
            else
            {
                slot = s_head;
                s_head = (s_head + 1) % Capacity;
            }
            DefenderNotificationRecord* record = &s_records[slot];
            *record = default;
            record->Id = s_nextId++;
            if (s_nextId == 0) s_nextId = 1;
            record->Timestamp = TimerClock.Ticks;
            record->Severity = severity;
            record->Unread = 1;
            { byte* destination = record->Source; CopyAscii(destination, 24, source); }
            { byte* destination = record->Title; CopyAscii(destination, 48, title); }
            { byte* destination = record->Body; CopyAscii(destination, 112, body); }
        }

        internal static long PostApplication(UserProcess* process, DefenderNotificationPostInfo* request)
        {
            if (process == null || request == null) return -22;
            DefenderPortalDecision decision = DefenderPortalService.Query(process,
                DefenderPortalPermission.Notifications);
            if (decision != DefenderPortalDecision.AllowSession &&
                decision != DefenderPortalDecision.AllowAlways) return -13;
            DefenderNotificationSeverity severity = request->Severity <= (uint)DefenderNotificationSeverity.Critical
                ? (DefenderNotificationSeverity)request->Severity : DefenderNotificationSeverity.Information;
            int sourceLength = PlatformText.Length(process->Name, 32);
            int titleLength = PlatformText.Length(request->Title, 48);
            int bodyLength = PlatformText.Length(request->Body, 112);
            if (titleLength <= 0) return -22;
            PostAscii(process->Name, sourceLength, request->Title, titleLength,
                request->Body, bodyLength, severity);
            return 0;
        }

        private static void PostAscii(byte* source, int sourceLength, byte* title, int titleLength,
            byte* body, int bodyLength, DefenderNotificationSeverity severity)
        {
            if (s_records == null || title == null || titleLength <= 0 ||
                (s_doNotDisturb && severity < DefenderNotificationSeverity.Critical)) return;
            int slot;
            if (s_count < Capacity)
            {
                slot = (s_head + s_count) % Capacity;
                s_count++;
            }
            else
            {
                slot = s_head;
                s_head = (s_head + 1) % Capacity;
            }
            DefenderNotificationRecord* record = &s_records[slot];
            *record = default;
            record->Id = s_nextId++;
            if (s_nextId == 0) s_nextId = 1;
            record->Timestamp = TimerClock.Ticks;
            record->Severity = severity;
            record->Unread = 1;
            { byte* destination = record->Source; CopyAsciiBytes(destination, 24, source, sourceLength); }
            { byte* destination = record->Title; CopyAsciiBytes(destination, 48, title, titleLength); }
            { byte* destination = record->Body; CopyAsciiBytes(destination, 112, body, bodyLength); }
        }

        internal static DefenderNotificationRecord* GetNewest(int offset)
        {
            if (s_records == null || offset < 0 || offset >= s_count) return null;
            int index = (s_head + s_count - 1 - offset) % Capacity;
            if (index < 0) index += Capacity;
            return &s_records[index];
        }

        internal static void MarkAllRead()
        {
            for (int i = 0; i < s_count; i++)
            {
                DefenderNotificationRecord* record = GetNewest(i);
                if (record != null) record->Unread = 0;
            }
        }

        internal static void Clear()
        {
            if (s_records == null) return;
            for (int i = 0; i < Capacity; i++) s_records[i] = default;
            s_head = 0;
            s_count = 0;
        }

        private static int CopyAsciiBytes(byte* destination, int capacity, byte* source, int length)
        {
            if (destination == null || capacity <= 0 || source == null || length < 0) return 0;
            int written = 0;
            while (written < length && written < capacity - 1)
            {
                byte value = source[written];
                destination[written] = value >= 0x20 && value <= 0x7E ? value : (byte)'?';
                written++;
            }
            destination[written] = 0;
            return written;
        }

        private static int CopyAscii(byte* destination, int capacity, string value)
        {
            if (destination == null || capacity <= 0 || value == null) return 0;
            int written = 0;
            fixed (char* characters = value)
            {
                int length = value.Length;
                if (length < 0) return 0;
                while (written < length && written < capacity - 1)
                {
                    char valueCharacter = characters[written];
                    destination[written] = valueCharacter >= 0x20 && valueCharacter <= 0x7E ?
                        (byte)valueCharacter : (byte)'?';
                    written++;
                }
            }
            destination[written] = 0;
            return written;
        }
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct DefenderPortalPersistentRecord
    {
        internal uint ApplicationHash;
        internal uint UserId;
        internal byte Permission;
        internal byte Decision;
        internal ushort Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DefenderPortalGrant
    {
        internal uint ApplicationHash;
        internal uint UserId;
        internal DefenderPortalPermission Permission;
        internal DefenderPortalDecision Decision;
        internal uint Generation;
        internal ulong ExpiresAt;
    }

    private static class DefenderPortalService
    {
        private const int Capacity = 64;
        private const int PersistenceCapacity = 2048;
        private const uint PersistenceMagic = 0x31545044U;
        private static DefenderPortalGrant* s_grants;
        private static byte* s_persistenceBuffer;
        private static uint s_generation;

        internal static bool Ready => s_grants != null && s_persistenceBuffer != null;

        internal static bool Initialize()
        {
            if (s_grants != null) return true;
            s_grants = (DefenderPortalGrant*)AllocateKernelMemory((nuint)(sizeof(DefenderPortalGrant) * Capacity), 16);
            s_persistenceBuffer = (byte*)AllocateKernelMemory(PersistenceCapacity, 16);
            if (s_grants == null || s_persistenceBuffer == null) return false;
            for (int i = 0; i < Capacity; i++) s_grants[i] = default;
            for (int i = 0; i < PersistenceCapacity; i++) s_persistenceBuffer[i] = 0;
            s_generation = 1;
            LoadPersistent();
            return true;
        }

        internal static DefenderPortalDecision Query(uint applicationHash, uint userId,
            DefenderPortalPermission permission)
        {
            if (s_grants == null) return DefenderPortalDecision.Ask;
            ulong now = TimerClock.Ticks;
            for (int i = 0; i < Capacity; i++)
            {
                DefenderPortalGrant* grant = &s_grants[i];
                if (grant->ApplicationHash != applicationHash || grant->UserId != userId ||
                    grant->Permission != permission) continue;
                if (grant->Decision == DefenderPortalDecision.AllowSession && now > grant->ExpiresAt)
                {
                    *grant = default;
                    return DefenderPortalDecision.Ask;
                }
                return grant->Decision;
            }
            return DefenderPortalDecision.Ask;
        }

        internal static DefenderPortalDecision Query(UserProcess* process, DefenderPortalPermission permission)
        {
            if (process == null || process->EffectiveUserId == SecurityIdentityFoundation.NobodyUid)
                return DefenderPortalDecision.Deny;
            return Query(ApplicationHash(process), process->EffectiveUserId, permission);
        }

        internal static long Request(UserProcess* process, DefenderPortalPermission permission,
            byte* reason, int reasonLength)
        {
            if (process == null || permission < DefenderPortalPermission.Files ||
                permission > DefenderPortalPermission.Microphone || reasonLength < 0 || reasonLength > 95)
                return -22;
            DefenderPortalDecision existing = Query(process, permission);
            if (existing == DefenderPortalDecision.AllowSession || existing == DefenderPortalDecision.AllowAlways)
                return (long)existing;
            if (existing == DefenderPortalDecision.Deny) return -13;
            if (!DesktopEnvironment.IsRunning) return -11;
            int nameLength = PlatformText.Length(process->Name, 32);
            if (!DesktopEnvironment.PromptPortalPermission(process->Name, nameLength,
                PermissionName(permission), reason, reasonLength, out DefenderPortalDecision decision))
                return -13;
            if (!Set(ApplicationHash(process), process->EffectiveUserId, permission, decision)) return -28;
            return decision == DefenderPortalDecision.Deny ? -13 : (long)decision;
        }

        internal static string PermissionName(DefenderPortalPermission permission)
        {
            if (permission == DefenderPortalPermission.Files) return "SELECTED FILES";
            if (permission == DefenderPortalPermission.Folders) return "SELECTED FOLDERS";
            if (permission == DefenderPortalPermission.Clipboard) return "CLIPBOARD";
            if (permission == DefenderPortalPermission.Notifications) return "NOTIFICATIONS";
            if (permission == DefenderPortalPermission.ScreenCapture) return "SCREEN CAPTURE";
            if (permission == DefenderPortalPermission.BackgroundActivity) return "BACKGROUND ACTIVITY";
            if (permission == DefenderPortalPermission.NetworkListen) return "NETWORK LISTENING";
            if (permission == DefenderPortalPermission.ExternalLaunch) return "OPEN OTHER APPLICATIONS";
            if (permission == DefenderPortalPermission.UsbDevice) return "USB DEVICES";
            if (permission == DefenderPortalPermission.Camera) return "CAMERA";
            return "MICROPHONE";
        }

        private static uint ApplicationHash(UserProcess* process)
        {
            if (process == null) return 0;
            uint hash = 2166136261U;
            int length = PlatformText.Length(process->Name, 32);
            for (int index = 0; index < length; index++)
            {
                byte value = process->Name[index];
                if (value >= (byte)'a' && value <= (byte)'z') value = (byte)(value - 32);
                hash ^= value;
                hash *= 16777619U;
            }
            hash ^= (uint)process->SandboxRole;
            hash *= 16777619U;
            return hash == 0 ? 1U : hash;
        }

        internal static bool Set(uint applicationHash, uint userId, DefenderPortalPermission permission,
            DefenderPortalDecision decision)
        {
            if (s_grants == null || applicationHash == 0) return false;
            int free = -1;
            for (int i = 0; i < Capacity; i++)
            {
                DefenderPortalGrant* grant = &s_grants[i];
                if (grant->ApplicationHash == applicationHash && grant->UserId == userId &&
                    grant->Permission == permission)
                {
                    free = i;
                    break;
                }
                if (free < 0 && grant->ApplicationHash == 0) free = i;
            }
            if (free < 0) return false;
            DefenderPortalGrant* target = &s_grants[free];
            *target = default;
            target->ApplicationHash = applicationHash;
            target->UserId = userId;
            target->Permission = permission;
            target->Decision = decision;
            target->Generation = ++s_generation;
            target->ExpiresAt = decision == DefenderPortalDecision.AllowSession ? TimerClock.Ticks + 360000UL : 0;
            Persist();
            return true;
        }

        internal static void RevokeUser(uint userId)
        {
            if (s_grants == null) return;
            for (int i = 0; i < Capacity; i++)
            {
                if (s_grants[i].UserId == userId &&
                    s_grants[i].Decision == DefenderPortalDecision.AllowSession)
                    s_grants[i] = default;
            }
            s_generation++;
        }

        internal static void ResetUser(uint userId)
        {
            if (s_grants == null) return;
            for (int i = 0; i < Capacity; i++)
                if (s_grants[i].UserId == userId) s_grants[i] = default;
            s_generation++;
            Persist();
        }

        private static void LoadPersistent()
        {
            if (s_persistenceBuffer == null) return;
            byte* path = stackalloc byte[40];
            int pathLength = PlatformText.Copy(path, 40, "CONFIG/PORTALS.DAT");
            if (!StorageStack.ReadFile(path, pathLength, s_persistenceBuffer,
                PersistenceCapacity, out int read) || read < 16) return;
            uint magic = *(uint*)(s_persistenceBuffer + 0);
            uint version = *(uint*)(s_persistenceBuffer + 4);
            uint count = *(uint*)(s_persistenceBuffer + 8);
            uint checksum = *(uint*)(s_persistenceBuffer + 12);
            if (magic != PersistenceMagic || version != 1 || count > Capacity) return;
            int bytes = (int)count * sizeof(DefenderPortalPersistentRecord);
            if (bytes < 0 || 16 + bytes > read || checksum != ComputeChecksum(s_persistenceBuffer + 16, bytes)) return;
            DefenderPortalPersistentRecord* records = (DefenderPortalPersistentRecord*)(s_persistenceBuffer + 16);
            int loaded = 0;
            for (uint index = 0; index < count && loaded < Capacity; index++)
            {
                DefenderPortalPersistentRecord* source = &records[index];
                if (source->ApplicationHash == 0 || source->Permission > (byte)DefenderPortalPermission.Microphone ||
                    (source->Decision != (byte)DefenderPortalDecision.Deny &&
                     source->Decision != (byte)DefenderPortalDecision.AllowAlways)) continue;
                DefenderPortalGrant* target = &s_grants[loaded++];
                target->ApplicationHash = source->ApplicationHash;
                target->UserId = source->UserId;
                target->Permission = (DefenderPortalPermission)source->Permission;
                target->Decision = (DefenderPortalDecision)source->Decision;
                target->Generation = ++s_generation;
                target->ExpiresAt = 0;
            }
        }

        private static void Persist()
        {
            if (s_persistenceBuffer == null || !StorageStack.IsWritable) return;
            for (int i = 0; i < PersistenceCapacity; i++) s_persistenceBuffer[i] = 0;
            DefenderPortalPersistentRecord* records =
                (DefenderPortalPersistentRecord*)(s_persistenceBuffer + 16);
            uint count = 0;
            for (int index = 0; index < Capacity; index++)
            {
                DefenderPortalGrant* grant = &s_grants[index];
                if (grant->ApplicationHash == 0 ||
                    (grant->Decision != DefenderPortalDecision.Deny &&
                     grant->Decision != DefenderPortalDecision.AllowAlways)) continue;
                DefenderPortalPersistentRecord* target = &records[count++];
                target->ApplicationHash = grant->ApplicationHash;
                target->UserId = grant->UserId;
                target->Permission = (byte)grant->Permission;
                target->Decision = (byte)grant->Decision;
                if (count == Capacity) break;
            }
            int bytes = (int)count * sizeof(DefenderPortalPersistentRecord);
            *(uint*)(s_persistenceBuffer + 0) = PersistenceMagic;
            *(uint*)(s_persistenceBuffer + 4) = 1;
            *(uint*)(s_persistenceBuffer + 8) = count;
            *(uint*)(s_persistenceBuffer + 12) = ComputeChecksum(s_persistenceBuffer + 16, bytes);
            byte* path = stackalloc byte[40];
            int pathLength = PlatformText.Copy(path, 40, "CONFIG/PORTALS.DAT");
            StorageStack.CreateFile(path, pathLength, s_persistenceBuffer, 16 + bytes, true);
        }

        private static uint ComputeChecksum(byte* data, int length)
        {
            uint hash = 2166136261U;
            if (data == null || length < 0) return 0;
            for (int index = 0; index < length; index++)
            {
                hash ^= data[index];
                hash *= 16777619U;
            }
            return hash;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DefenderSessionRecord
    {
        internal uint SessionId;
        internal int UserIndex;
        internal uint UserId;
        internal uint Generation;
        internal byte Active;
        internal byte Locked;
        internal ulong LastActiveTick;
    }

    private static class DefenderSessionManager
    {
        private const int Capacity = 4;
        private static DefenderSessionRecord* s_sessions;
        private static int s_activeSlot;
        private static uint s_nextSessionId;

        internal static bool Initialize()
        {
            if (s_sessions != null) return true;
            s_sessions = (DefenderSessionRecord*)AllocateKernelMemory(
                (nuint)(sizeof(DefenderSessionRecord) * Capacity), 16);
            if (s_sessions == null) return false;
            for (int i = 0; i < Capacity; i++) s_sessions[i] = default;
            s_activeSlot = -1;
            s_nextSessionId = 1;
            return true;
        }

        internal static bool Ready => s_sessions != null;
        internal static uint CurrentSessionId => s_activeSlot >= 0 ? s_sessions[s_activeSlot].SessionId : 0;
        internal static bool HasActiveSession => s_activeSlot >= 0;
        internal static bool CurrentLocked => s_activeSlot >= 0 && s_sessions[s_activeSlot].Locked != 0;

        internal static uint ActivateAuthenticatedUser(int userIndex)
        {
            if (s_sessions == null || userIndex < 0) return 0;
            UserAccountManager.GetIdentity(userIndex, out uint uid, out _, out _, out _);
            int slot = -1;
            int free = -1;
            for (int i = 0; i < Capacity; i++)
            {
                if (s_sessions[i].SessionId != 0 && s_sessions[i].UserId == uid) { slot = i; break; }
                if (free < 0 && s_sessions[i].SessionId == 0) free = i;
            }
            if (slot < 0) slot = free;
            if (slot < 0) return 0;
            for (int i = 0; i < Capacity; i++) s_sessions[i].Active = 0;
            DefenderSessionRecord* record = &s_sessions[slot];
            if (record->SessionId == 0)
            {
                record->SessionId = s_nextSessionId++;
                if (s_nextSessionId == 0) s_nextSessionId = 1;
                record->Generation = 1;
            }
            else record->Generation++;
            record->UserIndex = userIndex;
            record->UserId = uid;
            record->Active = 1;
            record->Locked = 0;
            record->LastActiveTick = TimerClock.Ticks;
            s_activeSlot = slot;
            return record->SessionId;
        }

        internal static uint LockOrSwitch()
        {
            if (s_activeSlot < 0) return 0;
            DefenderSessionRecord* record = &s_sessions[s_activeSlot];
            record->Locked = 1;
            record->Active = 0;
            record->LastActiveTick = TimerClock.Ticks;
            uint id = record->SessionId;
            s_activeSlot = -1;
            return id;
        }

        internal static uint SignOut()
        {
            if (s_activeSlot < 0) return 0;
            uint id = s_sessions[s_activeSlot].SessionId;
            uint uid = s_sessions[s_activeSlot].UserId;
            s_sessions[s_activeSlot] = default;
            s_activeSlot = -1;
            DefenderPortalService.RevokeUser(uid);
            return id;
        }
    }

    private static class DefenderSearchRuntime
    {
        internal const int ResultCount = 16;

        internal static void Initialize() { }

        internal static int Resolve(byte* query, int length)
        {
            if (query == null || length <= 0) return -1;
            for (int index = 0; index < ResultCount; index++)
                if (Contains(Label(index), query, length)) return index;
            return -1;
        }

        internal static string Label(int index)
        {
            if (index == 0) return "FUSION BROWSER";
            if (index == 1) return "TERMINAL";
            if (index == 2) return "FILES";
            if (index == 3) return "CONTROL PANEL";
            if (index == 4) return "PROCESS MANAGER";
            if (index == 5) return "REGISTRY EDITOR";
            if (index == 6) return "PACKAGE CENTER";
            if (index == 7) return "SYSTEM INFORMATION";
            if (index == 8) return "FUSION BASIC STUDIO";
            if (index == 9) return "PHOTOS";
            if (index == 10) return "MEDIA PLAYER";
            if (index == 11) return "DEVICE MANAGER";
            if (index == 12) return "PARTITION MANAGER";
            if (index == 13) return "LOCK SCREEN";
            if (index == 14) return "INSTALL FUSION OS";
            return "ABOUT FUSION OS";
        }

        private static bool Contains(string candidate, byte* query, int length)
        {
            if (candidate == null || query == null || length <= 0) return false;
            fixed (char* text = candidate)
            {
                int textLength = *(int*)((byte*)text - sizeof(int));
                if (textLength < length || textLength < 0) return false;
                for (int start = 0; start <= textLength - length; start++)
                {
                    bool equal = true;
                    for (int offset = 0; offset < length; offset++)
                    {
                        char left = text[start + offset];
                        byte right = query[offset];
                        if (left >= 'a' && left <= 'z') left = (char)(left - 32);
                        if (right >= (byte)'a' && right <= (byte)'z') right = (byte)(right - 32);
                        if ((byte)left != right) { equal = false; break; }
                    }
                    if (equal) return true;
                }
            }
            return false;
        }
    }

    internal static bool FusionDisplayReady => DefenderDisplayServer.Ready;
    internal static bool FusionShellReady => DefenderShellProtocol.Ready;
    internal static bool FusionPortalReady => DefenderPortalService.Ready;
    internal static bool FusionNotificationReady => DefenderNotificationService.Ready;
    internal static bool FusionSessionReady => DefenderSessionManager.Ready;

    internal static long DispatchFusionPlatform(UserProcess* process, ulong operation,
        ulong argument1, ulong argument2)
    {
        if (process == null) return -22;
        if (operation == 42)
        {
            if (argument2 < (ulong)sizeof(DefenderFusionStatusInfo)) return -28;
            DefenderFusionStatusInfo status = default;
            status.Version = 1;
            status.Theme = (uint)DefenderThemeRuntime.Theme;
            status.ActiveWorkspace = (uint)DefenderWorkspaceRuntime.Active;
            status.WorkspaceCount = (uint)DefenderWorkspaceRuntime.Count;
            status.SessionId = DefenderSessionManager.CurrentSessionId;
            status.NotificationCount = (uint)DefenderNotificationService.Count;
            status.UnreadNotificationCount = (uint)DefenderNotificationService.UnreadCount;
            status.Flags = (DefenderFusionRuntime.Ready ? 1U : 0U) |
                (DefenderAdaptiveLayout.TouchMode ? 2U : 0U) |
                (DefenderNotificationService.DoNotDisturb ? 4U : 0U) |
                (DefenderAccessibilityRuntime.HighContrast ? 8U : 0U) |
                (DefenderAccessibilityRuntime.ReducedMotion ? 16U : 0U) |
                (DefenderSessionManager.HasActiveSession ? 32U : 0U);
            status.DisplayWidth = (uint)FramebufferConsole.Width;
            status.DisplayHeight = (uint)FramebufferConsole.Height;
            return UserMemoryAccess.CopyToUser(process, argument1, &status,
                (nuint)sizeof(DefenderFusionStatusInfo)) ? 0 : -14;
        }
        if (operation == 43)
        {
            if (argument1 > (ulong)DefenderPortalPermission.Microphone) return -22;
            return (long)DefenderPortalService.Query(process, (DefenderPortalPermission)argument1);
        }
        if (operation == 44)
        {
            if (argument2 < (ulong)sizeof(DefenderPortalRequestInfo)) return -28;
            DefenderPortalRequestInfo request = default;
            if (!UserMemoryAccess.CopyFromUser(process, &request, argument1,
                (nuint)sizeof(DefenderPortalRequestInfo))) return -14;
            if (request.Version != 1 || request.Permission > (uint)DefenderPortalPermission.Microphone)
                return -22;
            int reasonLength = PlatformText.Length(request.Reason, 96);
            return DefenderPortalService.Request(process, (DefenderPortalPermission)request.Permission,
                request.Reason, reasonLength);
        }
        if (operation == 45)
        {
            if (argument2 < (ulong)sizeof(DefenderNotificationPostInfo)) return -28;
            DefenderNotificationPostInfo request = default;
            if (!UserMemoryAccess.CopyFromUser(process, &request, argument1,
                (nuint)sizeof(DefenderNotificationPostInfo))) return -14;
            if (request.Version != 1) return -22;
            return DefenderNotificationService.PostApplication(process, &request);
        }
        if (operation == 46)
            return QueryRetainedUiStatus(process, argument1, argument2);
        if (operation == 47)
            return ExportAccessibilityTree(process, argument1, argument2);
        if (operation == 48)
            return QueryChromiumPortStatus(process, argument1, argument2);
        if (operation == 49)
            return QueryGpuStatus(process, argument1, argument2);
        if (operation == 50)
            return QueryOzoneDisplayStatus(process, argument1, argument2);
        return -38;
    }

    internal static void PostSystemNotification(string source, string title, string body, bool critical)
    {
        DefenderNotificationService.Post(source, title, body,
            critical ? DefenderNotificationSeverity.Critical : DefenderNotificationSeverity.Information);
    }

    private static class DefenderDisplayServer
    {
        private static bool s_ready;
        private static uint s_generation;
        private static int s_surfaceLimit;

        internal static void Initialize()
        {
            s_ready = FramebufferConsole.IsReady;
            s_generation = 1;
            s_surfaceLimit = 32;
        }

        internal static bool Ready => s_ready;
        internal static uint Generation => s_generation;
        internal static int SurfaceLimit => s_surfaceLimit;
        internal static bool SecureOverlayAvailable => s_ready;
        internal static void Invalidate() { s_generation++; if (s_generation == 0) s_generation = 1; }
    }

    private static class DefenderShellProtocol
    {
        internal const uint Version = 1;
        private static bool s_ready;
        private static uint s_generation;

        internal static void Initialize()
        {
            s_ready = DefenderDisplayServer.Ready;
            s_generation = 1;
        }

        internal static bool Ready => s_ready;
        internal static uint Generation => s_generation;
    }
}
