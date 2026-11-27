using System;
using System.Runtime.InteropServices;

internal enum ChromiumProcessRole : byte
{
    None = 0,
    Browser = 1,
    Renderer = 2,
    Gpu = 3,
    NetworkService = 4,
    Utility = 5,
    FontService = 6,
    StorageService = 7,
    SecureShellService = 8,
    MediaService = 9,
    MediaCodecService = 10,
    TlsService = 11,
    WindowsRuntimeService = 12,
    MacRuntimeService = 13,
    LinuxApplication = 14,
    NetworkDiscoveryService = 15,
    FileSharingService = 16,
    FileTransferService = 17,
    PrintService = 18,
    AndroidRuntimeService = 19,
    DarwinRuntimeService = 20,
    CompatibilityService = 21,
    GraphicsRuntimeService = 22,
    AudioRuntimeService = 23,
    CameraRuntimeService = 24,
    UsbRuntimeService = 25,
    EnterpriseIdentityService = 26,
    NativeApplication = 27
}

internal enum ChromiumCompatibilityFeature : ulong
{
    None = 0,
    PosixAnonymousMemory = 1UL << 0,
    PosixClock = 1UL << 1,
    PosixPipes = 1UL << 2,
    PosixEventFd = 1UL << 3,
    PosixEpoll = 1UL << 4,
    PosixFsBase = 1UL << 5,
    CooperativeFutex = 1UL << 6,
    SoftwareSurfaces = 1UL << 7,
    BuiltinBitmapFont = 1UL << 8,
    TlsBrokerFailClosed = 1UL << 9,
    RoleSandbox = 1UL << 10,
    CryptographicEntropy = 1UL << 11,
    HardwareNxWxorX = 1UL << 12,
    PerRoleSyscallAllowlist = 1UL << 13,
    TransferableCapabilityHandles = 1UL << 14,
    StrictBrokerProtocol = 1UL << 15,
    NativeThreadContainment = 1UL << 16,
    PosixVectoredIo = 1UL << 17,
    PosixPoll = 1UL << 18,
    PosixRegularFileIo = 1UL << 19,
    NativeCommandLineArguments = 1UL << 20,
    NetworkToolingAbi = 1UL << 21,
    SecureShellBrokerFailClosed = 1UL << 22,
    MediaBrokerFailClosed = 1UL << 23,
    MediaHeaderInspection = 1UL << 24,
    MultiImageComposition = 1UL << 25,
    CssBackgroundImages = 1UL << 26,
    MediaSourceExtensions = 1UL << 27,
    EncryptedMediaExtensions = 1UL << 28,
    LinuxCredentials = 1UL << 29,
    UnixPermissionOverlay = 1UL << 30,
    AdministratorElevationBroker = 1UL << 31,
    SandboxedFfmpegAllowlist = 1UL << 32,
    DefenderAvcAacAdapter = 1UL << 33,
    HttpsMediaBroker = 1UL << 34,
    FusionShell = 1UL << 35,
    VirtualWorkspaces = 1UL << 36,
    NotificationPortal = 1UL << 37,
    ApplicationPermissionPortal = 1UL << 38,
    SecureUserSessions = 1UL << 39,
    RetainedUiTree = 1UL << 40,
    DamageBasedCompositor = 1UL << 41,
    DpiScaling = 1UL << 42,
    Utf8Typography = 1UL << 43,
    AccessibilityTree = 1UL << 44,
    ChromiumOzonePort = 1UL << 45,
    GpuProcessIsolation = 1UL << 46,
    GraphicsCommandSubmission = 1UL << 47,
    ShaderCompilation = 1UL << 48,
    OpenGlCompatibility = 1UL << 49,
    VulkanCompatibility = 1UL << 50,
    Direct3DCompatibility = 1UL << 51
}

[StructLayout(LayoutKind.Sequential)]
internal struct ChromiumPlatformInfo
{
    internal uint AbiMajor;
    internal uint AbiMinor;
    internal ulong Features;
    internal uint MaximumProcesses;
    internal uint MaximumDescriptors;
    internal uint MaximumSurfaces;
    internal uint MaximumSurfaceBytes;
    internal uint TlsProviderReady;
    internal uint HardwareNxEnforced;
    internal uint NativeThreadsAvailable;
    internal uint Reserved;
}

[StructLayout(LayoutKind.Sequential)]
internal struct ChromiumSurfaceDescriptor
{
    internal int Handle;
    internal uint Width;
    internal uint Height;
    internal uint Stride;
    internal uint Format;
    internal ulong Address;
    internal ulong Length;
    internal uint Generation;
    internal uint Reserved;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct ChromiumFontMatch
{
    internal uint Backend;
    internal uint PixelWidth;
    internal uint PixelHeight;
    internal uint Ascent;
    internal uint Descent;
    internal uint FirstGlyph;
    internal uint LastGlyph;
    internal uint SupportsShaping;
    internal fixed byte Family[32];
}

[StructLayout(LayoutKind.Sequential)]
internal struct ChromiumTlsStatus
{
    internal uint ProviderReady;
    internal uint MinimumVersion;
    internal uint MaximumVersion;
    internal uint CertificateValidation;
    internal uint SecureRandomReady;
    internal uint Reserved0;
    internal ulong Reserved1;
}

[StructLayout(LayoutKind.Sequential)]
internal struct PosixTimespec
{
    internal long Seconds;
    internal long Nanoseconds;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal struct PosixEpollEvent
{
    internal uint Events;
    internal ulong Data;
}

internal static unsafe class ChromiumCompatibilityRuntime
{
    internal const ulong PlatformSystemCallBase = 0xDF00UL;
    internal const ulong LegacyPlatformSystemCallLast = 0xDF2DUL;
    internal const ulong PlatformSystemCallLast = 0xDF46UL;

    private const long ErrorInvalidArgument = -22;
    private const long ErrorNotImplemented = -38;

    internal static void InitializeProcess(UserProcess* process)
    {
        if (process == null) return;
        process->PosixMapCursor = 0x0000009000000000UL;
        process->PosixBreakBase = 0;
        process->PosixBreakEnd = 0;
        process->UserFsBase = 0;
        process->SignalMask = 0;
        process->SandboxRole = ChromiumProcessRole.None;
        process->SandboxLocked = 0;
        process->SyscallPolicyId = 0;
        process->PolicySealed = 0;
        process->PolicyGeneration = 0;
        SecurityIdentityFoundation.InitializeProcess(process);
    }

    internal static void ReleaseProcess(UserProcess* process)
    {
        if (process == null || process->ProcessId <= 0) return;
        ChromiumSurfaceManager.ReleaseProcess(process);
        PosixEventMultiplexer.ReleaseProcess(process->ProcessId);
        PosixEventCounter.ReleaseProcess(process->ProcessId);
        PosixPipeManager.ReleaseProcess(process->ProcessId);
        PosixLocalSocketManager.ReleaseProcess(process->ProcessId);
        PosixRegularFileManager.ReleaseProcess(process->ProcessId);
        LinuxPseudoFileRuntime.ReleaseProcessMappings(process->ProcessId);
        LinuxProcessRuntime.ReleaseProcess(process->ProcessId);
        SecureHandleManager.ReleaseProcess(process);
        MediaSecurityFoundation.ReleaseProcess(process->ProcessId);
        DefenderGraphicsApiRuntime.ReleaseProcess((uint)process->ProcessId);
    }

    internal static long Dispatch(UserProcess* process, ulong number, ulong argument1, ulong argument2,
        ulong argument3, ulong argument4, ulong argument5, ulong argument6)
    {
        if (process == null) return ErrorInvalidArgument;
        switch (number - PlatformSystemCallBase)
        {
            case 0:
                return QueryPlatform(process, argument1, argument2);
            case 1:
                return ChromiumSandboxManager.ApplySelfOrSpecialize(process, (ChromiumProcessRole)argument1);
            case 2:
                return ChromiumSurfaceManager.Create(process, argument1, argument2, argument3, argument4);
            case 3:
                return ChromiumSurfaceManager.Submit(process, (int)argument1,
                    (uint)argument2, (uint)argument3, (uint)argument4, (uint)argument5);
            case 4:
                return ChromiumFontBroker.QueryBuiltin(process, argument1, argument2);
            case 5:
                return ChromiumTlsBroker.QueryStatus(process, argument1, argument2);
            case 6:
                return ChromiumTlsBroker.Open(process, argument1, argument2, argument3, argument4);
            case 7:
                return ChromiumSandboxManager.RestrictCapabilities(process, argument1);
            case 8:
                return QueryProcessPolicy(process, argument1, argument2);
            case 9:
                return ChromiumSurfaceManager.Destroy(process, (int)argument1);
            case 10:
                return ChromiumFontBroker.RasterBuiltin(process, argument1, argument2, argument3);
            case 11:
                return SecureHandleManager.CreateSharedMemory(process, argument1, argument2, argument3);
            case 12:
                return SecureHandleManager.Offer(process, (int)argument1, (int)argument2, argument3, argument4);
            case 13:
                return SecureHandleManager.Accept(process, argument1, argument2);
            case 14:
                return StrictBrokerProtocol.Dispatch(process, argument1, argument2, argument3);
            case 15:
                return UserThreadContainment.Query(process, argument1, argument2);
            case 16:
                return PosixIoFoundation.QueryPolicy(process, argument1, argument2);
            case 17:
                return UserNetworkServiceApi.GetInterfaceInfo(process, argument1, argument2);
            case 18:
                return NativeApplicationServices.QueryRoutes(process, argument1, argument2);
            case 19:
                return UserNetworkServiceApi.ResolveIpv4(process, argument1, argument2, argument3);
            case 20:
                return NativeApplicationServices.QuerySockets(process, argument1, argument2);
            case 21:
                return NativeApplicationServices.QuerySecureShellStatus(process, argument1, argument2);
            case 22:
                return NativeApplicationServices.QueryMediaStatus(process, argument1, argument2);
            case 23:
                return NativeApplicationServices.InspectMedia(process, argument1, argument2, argument3, argument4);
            case 24:
                return NativeApplicationServices.OpenSecureShellSession(process, argument1, argument2,
                    argument3, argument4);
            case 25:
                return NativeApplicationServices.OpenSecureFileTransfer(process, argument1, argument2);
            case 26:
                return NativeApplicationServices.CloseSecureShellSession(process, argument1);
            case 27:
                return NativeApplicationServices.QuerySecureShellAlgorithmPolicy(process, argument1, argument2);
            case 28:
                return MediaSecurityFoundation.QueryPlatform(process, argument1, argument2);
            case 29:
                return MediaSecurityFoundation.QueryCodec(process, argument1, argument2, argument3);
            case 30:
                return MediaSecurityFoundation.CreateSession(process, argument1, argument2);
            case 31:
                return MediaSecurityFoundation.AppendSegment(process, argument1, argument2);
            case 32:
                return MediaSecurityFoundation.Control(process, argument1, argument2);
            case 33:
                return MediaSecurityFoundation.QuerySession(process, argument1, argument2, argument3);
            case 34:
                return MediaSecurityFoundation.CreateEmeSession(process, argument1, argument2);
            case 35:
                return MediaSecurityFoundation.UpdateEmeSession(process, argument1, argument2);
            case 36:
                return MediaSecurityFoundation.QueryFfmpegPolicy(process, argument1, argument2);
            case 37:
                return MediaSecurityFoundation.QueryDefenderAvcAacPolicy(process, argument1, argument2);
            case 38:
                return SecurityIdentityFoundation.Query(process, argument1, argument2);
            case 39:
                return SecurityIdentityFoundation.RequestAdministratorAuthorization(process, argument1, argument2);
            case 40:
                return SecurityIdentityFoundation.ClearAdministratorAuthorization(process);
            case 41:
                return MediaSecurityFoundation.DecryptEmeData(process, argument1, argument2);
            case 42:
            case 43:
            case 44:
            case 45:
            case 46:
            case 47:
            case 48:
            case 49:
            case 50:
                return Kernel.DispatchFusionPlatform(process, number - PlatformSystemCallBase,
                    argument1, argument2);
            case 51:
                return DefenderGraphicsApiRuntime.QueryStatus(process, argument1, argument2);
            case 52:
                return DefenderGraphicsApiRuntime.CreateUserContext(process, argument1, argument2,
                    argument3, argument4);
            case 53:
                return DefenderGraphicsApiRuntime.UploadUserTriangle(process, argument1, argument2);
            case 54:
                return DefenderGraphicsApiRuntime.SubmitUserContext(process, argument1, argument2,
                    argument3, argument4);
            case 55:
                return DefenderGraphicsApiRuntime.CompileUserPipeline(process, argument1, argument2);
            case 56:
                return CreateWindowsRuntimePort(process, argument1, argument2);
            case 57:
                return ReceiveWindowsRuntimeMessage(process, argument1, argument2, argument3, argument4);
            case 58:
                return ReplyWindowsRuntimeMessage(process, argument1, argument2, argument3,
                    argument4, argument5);
            case 59:
                return DefenderWindowsRuntimeServiceProxy.Register(process, argument1, argument2);
            case 60:
                return CreateWindowsRuntimePort(process, argument1, argument2);
            case 61:
                return ReceiveWindowsRuntimeMessage(process, argument1, argument2, argument3, argument4);
            case 62:
                return ReplyWindowsRuntimeMessage(process, argument1, argument2, argument3,
                    argument4, argument5);
            case 63:
                return DefenderMacRuntimeServiceProxy.Register(process, argument1, argument2);
            case 64:
                return ChromiumPlatformBroker.Poll(process, argument1, argument2);
            case 65:
                return ChromiumPlatformBroker.SetCursor(process, argument1);
            case 66:
                return ChromiumPlatformBroker.ReadClipboard(process, argument1, argument2);
            case 67:
                return ChromiumPlatformBroker.WriteClipboard(process, argument1, argument2);
            case 68:
                return ChromiumPlatformBroker.WindowCommand(process, argument1, argument2,
                    argument3, argument4);
            case 69:
                return ChromiumPlatformBroker.MoveCursor(process, argument1, argument2);
            case 70:
                return ChromiumPlatformBroker.ConfineCursor(process, argument1, argument2);
            default:
                return ErrorNotImplemented;
        }
    }

    private static long CreateWindowsRuntimePort(UserProcess* process, ulong namePointer, ulong nameLength)
    {
        if ((process->Capabilities & (ulong)ProcessCapability.Ipc) == 0) return -13;
        if (namePointer == 0 || nameLength == 0 || nameLength > 31) return -22;
        byte* name = stackalloc byte[32];
        if (!UserMemoryAccess.CopyFromUser(process, name, namePointer, (nuint)nameLength)) return -14;
        name[(int)nameLength] = 0;
        return IpcManager.CreatePort(process->ProcessId, name, (int)nameLength, true);
    }

    private static long ReceiveWindowsRuntimeMessage(UserProcess* process, ulong handle,
        ulong bufferPointer, ulong capacity, ulong metadataPointer)
    {
        if ((process->Capabilities & (ulong)ProcessCapability.Ipc) == 0) return -13;
        if (handle == 0 || bufferPointer == 0 || capacity == 0) return -22;
        if (capacity > 256) capacity = 256;
        byte* payload = stackalloc byte[256];
        int sender;
        uint correlation;
        int received = IpcManager.Receive(process->ProcessId, (int)handle, payload, (int)capacity,
            out sender, out correlation);
        if (received < 0) return received;
        if (received != 0 && !UserMemoryAccess.CopyToUser(process, bufferPointer, payload, (nuint)received))
            return -14;
        if (metadataPointer != 0)
        {
            uint* metadata = stackalloc uint[2];
            metadata[0] = (uint)sender;
            metadata[1] = correlation;
            if (!UserMemoryAccess.CopyToUser(process, metadataPointer, metadata, 8)) return -14;
        }
        return received;
    }

    private static long ReplyWindowsRuntimeMessage(UserProcess* process, ulong handle,
        ulong recipientProcessId, ulong bufferPointer, ulong length, ulong correlation)
    {
        if ((process->Capabilities & (ulong)ProcessCapability.Ipc) == 0) return -13;
        if (handle == 0 || recipientProcessId == 0 || recipientProcessId > int.MaxValue ||
            length > 256 || (length != 0 && bufferPointer == 0)) return -22;
        byte* payload = stackalloc byte[256];
        if (length != 0 && !UserMemoryAccess.CopyFromUser(process, payload, bufferPointer, (nuint)length))
            return -14;
        return IpcManager.Reply(process->ProcessId, (int)handle, (int)recipientProcessId,
            payload, (int)length, (uint)correlation);
    }

    private static long QueryPlatform(UserProcess* process, ulong destination, ulong capacity)
    {
        if (capacity < (ulong)sizeof(ChromiumPlatformInfo)) return -28;
        ChromiumPlatformInfo info = default;
        info.AbiMajor = 2;
        // v0.34 compatibility baseline: info.AbiMinor = 7. v0.44 appends platform operations without removing it.
        info.AbiMinor = 9;
        info.Features = (ulong)(ChromiumCompatibilityFeature.PosixAnonymousMemory |
            ChromiumCompatibilityFeature.PosixClock |
            ChromiumCompatibilityFeature.PosixPipes |
            ChromiumCompatibilityFeature.PosixEventFd |
            ChromiumCompatibilityFeature.PosixEpoll |
            ChromiumCompatibilityFeature.PosixFsBase |
            ChromiumCompatibilityFeature.CooperativeFutex |
            ChromiumCompatibilityFeature.SoftwareSurfaces |
            ChromiumCompatibilityFeature.BuiltinBitmapFont |
            ChromiumCompatibilityFeature.TlsBrokerFailClosed |
            ChromiumCompatibilityFeature.RoleSandbox |
            ChromiumCompatibilityFeature.CryptographicEntropy |
            ChromiumCompatibilityFeature.HardwareNxWxorX |
            ChromiumCompatibilityFeature.PerRoleSyscallAllowlist |
            ChromiumCompatibilityFeature.TransferableCapabilityHandles |
            ChromiumCompatibilityFeature.StrictBrokerProtocol |
            ChromiumCompatibilityFeature.NativeThreadContainment |
            ChromiumCompatibilityFeature.PosixVectoredIo |
            ChromiumCompatibilityFeature.PosixPoll |
            ChromiumCompatibilityFeature.PosixRegularFileIo |
            ChromiumCompatibilityFeature.NativeCommandLineArguments |
            ChromiumCompatibilityFeature.NetworkToolingAbi |
            ChromiumCompatibilityFeature.SecureShellBrokerFailClosed |
            ChromiumCompatibilityFeature.MediaBrokerFailClosed |
            ChromiumCompatibilityFeature.MediaHeaderInspection |
            ChromiumCompatibilityFeature.MultiImageComposition |
            ChromiumCompatibilityFeature.CssBackgroundImages |
            ChromiumCompatibilityFeature.MediaSourceExtensions |
            ChromiumCompatibilityFeature.EncryptedMediaExtensions |
            ChromiumCompatibilityFeature.LinuxCredentials |
            ChromiumCompatibilityFeature.UnixPermissionOverlay |
            ChromiumCompatibilityFeature.AdministratorElevationBroker |
            ChromiumCompatibilityFeature.SandboxedFfmpegAllowlist |
            ChromiumCompatibilityFeature.DefenderAvcAacAdapter |
            ChromiumCompatibilityFeature.HttpsMediaBroker |
            ChromiumCompatibilityFeature.FusionShell |
            ChromiumCompatibilityFeature.VirtualWorkspaces |
            ChromiumCompatibilityFeature.NotificationPortal |
            ChromiumCompatibilityFeature.ApplicationPermissionPortal |
            ChromiumCompatibilityFeature.SecureUserSessions |
            ChromiumCompatibilityFeature.RetainedUiTree |
            ChromiumCompatibilityFeature.DamageBasedCompositor |
            ChromiumCompatibilityFeature.DpiScaling |
            ChromiumCompatibilityFeature.Utf8Typography |
            ChromiumCompatibilityFeature.AccessibilityTree |
            ChromiumCompatibilityFeature.ChromiumOzonePort |
            ChromiumCompatibilityFeature.GpuProcessIsolation |
            ChromiumCompatibilityFeature.GraphicsCommandSubmission |
            ChromiumCompatibilityFeature.ShaderCompilation |
            ChromiumCompatibilityFeature.OpenGlCompatibility |
            ChromiumCompatibilityFeature.VulkanCompatibility |
            ChromiumCompatibilityFeature.Direct3DCompatibility);
        info.MaximumProcesses = UserProcessLimits.MaximumProcesses;
        info.MaximumDescriptors = UserDescriptorTable.DescriptorCount;
        info.MaximumSurfaces = ChromiumSurfaceManager.MaximumSurfaces;
        info.MaximumSurfaceBytes = ChromiumSurfaceManager.MaximumSurfaceBytes;
        info.TlsProviderReady = ChromiumTlsBroker.ProviderReady ? 1U : 0U;
        info.HardwareNxEnforced = ProtectedExecution.HardwareNxEnforced ? 1U : 0U;
        info.NativeThreadsAvailable = UserThreadContainment.NativeExecutionReady ? 1U : 0U;
        return UserMemoryAccess.CopyToUser(process, destination, &info, (nuint)sizeof(ChromiumPlatformInfo))
            ? sizeof(ChromiumPlatformInfo) : -14;
    }

    private static long QueryProcessPolicy(UserProcess* process, ulong destination, ulong capacity)
    {
        if (capacity < 16) return -28;
        ulong* values = stackalloc ulong[6];
        values[0] = ((ulong)process->PolicySealed << 16) |
            ((ulong)process->SandboxLocked << 8) | (byte)process->SandboxRole;
        values[1] = process->Capabilities;
        values[2] = ((ulong)process->MemoryQuotaPages << 32) | process->CommittedPages;
        values[3] = ((ulong)process->ThreadLimit << 32) | process->LiveThreadCount;
        values[4] = process->PolicyGeneration;
        values[5] = CryptographicEntropy.Ready ? 1UL : 0UL;
        nuint length = capacity >= 48 ? 48U : 16U;
        return UserMemoryAccess.CopyToUser(process, destination, values, length) ? (long)length : -14;
    }
}

internal static unsafe class ChromiumSandboxManager
{
    private const long ErrorPermissionDenied = -13;
    private const long ErrorInvalidArgument = -22;
    private const long ErrorOperationNotPermitted = -1;

    internal static bool ConfigureNewProcess(UserProcess* process, ChromiumProcessRole role)
    {
        if (process == null || process->PolicySealed != 0 || role == ChromiumProcessRole.None ||
            role > ChromiumProcessRole.NativeApplication) return false;
        process->Capabilities = CapabilitiesForRole(role);
        process->SandboxRole = role;
        SealPolicy(process, role);
        return true;
    }

    internal static bool TransitionForExec(UserProcess* process, ChromiumProcessRole role)
    {
        if (process == null || process->Personality != UserProcessPersonality.Linux ||
            !IsChromiumExecRole(role)) return false;
        ChromiumProcessRole current = process->SandboxRole;
        if (current != ChromiumProcessRole.Browser && current != ChromiumProcessRole.Utility &&
            current != role) return false;
        process->Capabilities = CapabilitiesForRole(role);
        process->SandboxRole = role;
        SealPolicy(process, role);
        UserDescriptorTable.EnforceCapabilities(process);
        SecureHandleManager.EnforceCapabilities(process);
        return true;
    }

    private static bool IsChromiumExecRole(ChromiumProcessRole role)
    {
        return role == ChromiumProcessRole.Browser || role == ChromiumProcessRole.Renderer ||
            role == ChromiumProcessRole.Gpu || role == ChromiumProcessRole.NetworkService ||
            role == ChromiumProcessRole.FontService || role == ChromiumProcessRole.Utility ||
            role == ChromiumProcessRole.StorageService || role == ChromiumProcessRole.MediaService;
    }

    internal static long ApplySelfOrSpecialize(UserProcess* process, ChromiumProcessRole role)
    {
        if (process == null) return ErrorInvalidArgument;
        if (process->SandboxLocked == 0) return ApplySelf(process, role);
        return process->SandboxRole == role ? 0 : ErrorOperationNotPermitted;
    }

    internal static long ApplySelf(UserProcess* process, ChromiumProcessRole role)
    {
        if (process == null || role == ChromiumProcessRole.None ||
            role > ChromiumProcessRole.NativeApplication)
            return ErrorInvalidArgument;
        if (process->SandboxLocked != 0)
            return process->SandboxRole == role ? 0 : ErrorOperationNotPermitted;
        ulong allowed = CapabilitiesForRole(role);
        process->Capabilities &= allowed;
        process->SandboxRole = role;
        SealPolicy(process, role);
        UserDescriptorTable.EnforceCapabilities(process);
        SecureHandleManager.EnforceCapabilities(process);
        return 0;
    }

    internal static long RestrictCapabilities(UserProcess* process, ulong requestedMask)
    {
        if (process == null) return ErrorInvalidArgument;
        if ((requestedMask & ~process->Capabilities) != 0) return ErrorPermissionDenied;
        ulong previous = process->Capabilities;
        process->Capabilities &= requestedMask;
        UserDescriptorTable.EnforceCapabilities(process);
        SecureHandleManager.EnforceCapabilities(process);
        if ((previous & (ulong)ProcessCapability.Graphics) != 0 &&
            (process->Capabilities & (ulong)ProcessCapability.Graphics) == 0)
            ChromiumSurfaceManager.ReleaseProcess(process);
        return 0;
    }

    internal static bool HasCapability(UserProcess* process, ProcessCapability capability)
    {
        return process != null && (process->Capabilities & (ulong)capability) != 0;
    }

    internal static bool ConfigureWindowsRuntimeService(UserProcess* process,
        DefenderWindowsRuntimeProviderKindV4 kind)
    {
        if (process == null || process->PolicySealed != 0 || process->SandboxLocked != 0 ||
            kind < DefenderWindowsRuntimeProviderKindV4.CpuTranslator ||
            kind > DefenderWindowsRuntimeProviderKindV4.DriverTranslator) return false;
        ulong capabilities = (ulong)(ProcessCapability.BasicIo | ProcessCapability.Ipc |
            ProcessCapability.SharedMemory | ProcessCapability.FileRead | ProcessCapability.FileWrite |
            ProcessCapability.ThreadCreate);
        if (kind == DefenderWindowsRuntimeProviderKindV4.CpuTranslator ||
            kind == DefenderWindowsRuntimeProviderKindV4.ManagedRuntime)
            capabilities |= (ulong)(ProcessCapability.Network | ProcessCapability.Tls |
                ProcessCapability.Graphics | ProcessCapability.FontAccess);
        else if (kind == DefenderWindowsRuntimeProviderKindV4.GraphicsRuntime)
            capabilities |= (ulong)(ProcessCapability.Graphics | ProcessCapability.DeviceControl |
                ProcessCapability.FontAccess);
        else if (kind == DefenderWindowsRuntimeProviderKindV4.MsiEngine)
            capabilities |= (ulong)(ProcessCapability.RegistryWrite | ProcessCapability.PackageManagement |
                ProcessCapability.ServiceControl);
        else if (kind == DefenderWindowsRuntimeProviderKindV4.DriverTranslator)
            capabilities |= (ulong)ProcessCapability.DeviceControl;
        process->Capabilities = capabilities;
        process->SandboxRole = ChromiumProcessRole.WindowsRuntimeService;
        SealPolicy(process, ChromiumProcessRole.WindowsRuntimeService);
        UserDescriptorTable.EnforceCapabilities(process);
        SecureHandleManager.EnforceCapabilities(process);
        return true;
    }

    internal static bool ConfigureMacRuntimeService(UserProcess* process,
        DefenderMacRuntimeProviderKindV1 kind)
    {
        if (process == null || process->PolicySealed != 0 || process->SandboxLocked != 0 ||
            kind < DefenderMacRuntimeProviderKindV1.CpuTranslator ||
            kind > DefenderMacRuntimeProviderKindV1.SignatureRuntime) return false;
        ulong capabilities = (ulong)(ProcessCapability.BasicIo | ProcessCapability.Ipc |
            ProcessCapability.SharedMemory | ProcessCapability.FileRead | ProcessCapability.FileWrite |
            ProcessCapability.ThreadCreate);
        if (kind == DefenderMacRuntimeProviderKindV1.CpuTranslator ||
            kind == DefenderMacRuntimeProviderKindV1.DarwinRuntime ||
            kind == DefenderMacRuntimeProviderKindV1.FrameworkRuntime)
            capabilities |= (ulong)(ProcessCapability.Network | ProcessCapability.Tls |
                ProcessCapability.Graphics | ProcessCapability.FontAccess);
        else if (kind == DefenderMacRuntimeProviderKindV1.GraphicsRuntime)
            capabilities |= (ulong)(ProcessCapability.Graphics | ProcessCapability.DeviceControl |
                ProcessCapability.FontAccess);
        else if (kind == DefenderMacRuntimeProviderKindV1.DiskImageRuntime)
            capabilities |= (ulong)(ProcessCapability.PackageManagement | ProcessCapability.FileRead |
                ProcessCapability.FileWrite);
        else if (kind == DefenderMacRuntimeProviderKindV1.SignatureRuntime)
            capabilities |= (ulong)(ProcessCapability.FileRead | ProcessCapability.Tls);
        process->Capabilities = capabilities;
        process->SandboxRole = ChromiumProcessRole.MacRuntimeService;
        SealPolicy(process, ChromiumProcessRole.MacRuntimeService);
        UserDescriptorTable.EnforceCapabilities(process);
        SecureHandleManager.EnforceCapabilities(process);
        return true;
    }

    private static void SealPolicy(UserProcess* process, ChromiumProcessRole role)
    {
        process->SupplementaryGroups = SecurityIdentityFoundation.GroupsForRole(role, process->SupplementaryGroups);
        process->SandboxLocked = 1;
        process->PolicySealed = 1;
        process->SyscallPolicyId = (byte)role;
        process->PolicyGeneration++;
        if (process->PolicyGeneration == 0) process->PolicyGeneration = 1;
        UserThreadContainment.SealForRole(process, role);
        PosixIoFoundation.SealForRole(process, role);
    }

    private static ulong CapabilitiesForRole(ChromiumProcessRole role)
    {
        ulong basic = (ulong)(ProcessCapability.BasicIo | ProcessCapability.Ipc);
        switch (role)
        {
            case ChromiumProcessRole.Browser:
                return basic | (ulong)(ProcessCapability.SharedMemory | ProcessCapability.Graphics |
                    ProcessCapability.FontAccess | ProcessCapability.FileRead |
                    ProcessCapability.SandboxBroker | ProcessCapability.ThreadCreate);
            case ChromiumProcessRole.Renderer:
                return basic | (ulong)(ProcessCapability.SharedMemory | ProcessCapability.Graphics |
                    ProcessCapability.FontAccess | ProcessCapability.FileRead | ProcessCapability.ThreadCreate);
            case ChromiumProcessRole.Gpu:
                return basic | (ulong)(ProcessCapability.SharedMemory | ProcessCapability.Graphics |
                    ProcessCapability.FileRead | ProcessCapability.ThreadCreate);
            case ChromiumProcessRole.NetworkService:
                return basic | (ulong)(ProcessCapability.Network | ProcessCapability.SharedMemory |
                    ProcessCapability.Tls | ProcessCapability.FileRead | ProcessCapability.ThreadCreate);
            case ChromiumProcessRole.FontService:
                return basic | (ulong)(ProcessCapability.SharedMemory | ProcessCapability.FontAccess |
                    ProcessCapability.FileRead | ProcessCapability.ThreadCreate);
            case ChromiumProcessRole.Utility:
                return basic | (ulong)(ProcessCapability.SharedMemory | ProcessCapability.FileRead |
                    ProcessCapability.ThreadCreate);
            case ChromiumProcessRole.StorageService:
                return basic | (ulong)(ProcessCapability.SharedMemory | ProcessCapability.FileRead |
                    ProcessCapability.FileWrite | ProcessCapability.ThreadCreate);
            case ChromiumProcessRole.SecureShellService:
                return basic | (ulong)(ProcessCapability.Network | ProcessCapability.SharedMemory |
                    ProcessCapability.FileRead | ProcessCapability.ThreadCreate);
            case ChromiumProcessRole.MediaService:
                return basic | (ulong)(ProcessCapability.SharedMemory | ProcessCapability.Graphics |
                    ProcessCapability.FileRead | ProcessCapability.ThreadCreate);
            case ChromiumProcessRole.MediaCodecService:
                return basic | (ulong)ProcessCapability.SharedMemory;
            case ChromiumProcessRole.TlsService:
                return basic | (ulong)(ProcessCapability.Network | ProcessCapability.Tls);
            case ChromiumProcessRole.WindowsRuntimeService:
                return basic | (ulong)(ProcessCapability.SharedMemory | ProcessCapability.FileRead |
                    ProcessCapability.FileWrite | ProcessCapability.ThreadCreate | ProcessCapability.Network |
                    ProcessCapability.Tls | ProcessCapability.Graphics | ProcessCapability.FontAccess |
                    ProcessCapability.DeviceControl | ProcessCapability.RegistryWrite |
                    ProcessCapability.PackageManagement | ProcessCapability.ServiceControl);
            case ChromiumProcessRole.MacRuntimeService:
                return basic | (ulong)(ProcessCapability.SharedMemory | ProcessCapability.FileRead |
                    ProcessCapability.FileWrite | ProcessCapability.ThreadCreate | ProcessCapability.Network |
                    ProcessCapability.Tls | ProcessCapability.Graphics | ProcessCapability.FontAccess |
                    ProcessCapability.DeviceControl | ProcessCapability.PackageManagement);
            case ChromiumProcessRole.LinuxApplication:
                return basic | (ulong)(ProcessCapability.SharedMemory | ProcessCapability.FileRead |
                    ProcessCapability.FileWrite | ProcessCapability.ThreadCreate | ProcessCapability.Network |
                    ProcessCapability.Tls | ProcessCapability.Graphics | ProcessCapability.FontAccess);
            case ChromiumProcessRole.NetworkDiscoveryService:
                return basic | (ulong)(ProcessCapability.Network | ProcessCapability.Tls |
                    ProcessCapability.FileRead | ProcessCapability.FileWrite | ProcessCapability.ThreadCreate);
            case ChromiumProcessRole.FileSharingService:
                return basic | (ulong)(ProcessCapability.Network | ProcessCapability.Tls |
                    ProcessCapability.SharedMemory | ProcessCapability.FileRead | ProcessCapability.FileWrite |
                    ProcessCapability.ThreadCreate | ProcessCapability.ServiceControl);
            case ChromiumProcessRole.FileTransferService:
                return basic | (ulong)(ProcessCapability.Network | ProcessCapability.Tls |
                    ProcessCapability.FileRead | ProcessCapability.FileWrite | ProcessCapability.ThreadCreate);
            case ChromiumProcessRole.PrintService:
                return basic | (ulong)(ProcessCapability.Network | ProcessCapability.Tls |
                    ProcessCapability.SharedMemory | ProcessCapability.FileRead | ProcessCapability.FileWrite |
                    ProcessCapability.ThreadCreate | ProcessCapability.DeviceControl);
            case ChromiumProcessRole.AndroidRuntimeService:
                return basic | (ulong)(ProcessCapability.SharedMemory | ProcessCapability.FileRead |
                    ProcessCapability.FileWrite | ProcessCapability.ThreadCreate | ProcessCapability.Network |
                    ProcessCapability.Tls | ProcessCapability.Graphics | ProcessCapability.FontAccess |
                    ProcessCapability.DeviceControl | ProcessCapability.PackageManagement |
                    ProcessCapability.ServiceControl);
            case ChromiumProcessRole.DarwinRuntimeService:
            case ChromiumProcessRole.CompatibilityService:
                return basic | (ulong)(ProcessCapability.SharedMemory | ProcessCapability.FileRead |
                    ProcessCapability.FileWrite | ProcessCapability.ThreadCreate | ProcessCapability.Network |
                    ProcessCapability.Tls | ProcessCapability.Graphics | ProcessCapability.FontAccess |
                    ProcessCapability.DeviceControl | ProcessCapability.RegistryWrite |
                    ProcessCapability.PackageManagement | ProcessCapability.ServiceControl);
            case ChromiumProcessRole.GraphicsRuntimeService:
                return basic | (ulong)(ProcessCapability.SharedMemory | ProcessCapability.FileRead |
                    ProcessCapability.FileWrite | ProcessCapability.ThreadCreate | ProcessCapability.Graphics |
                    ProcessCapability.FontAccess | ProcessCapability.DeviceControl);
            case ChromiumProcessRole.AudioRuntimeService:
                return basic | (ulong)(ProcessCapability.SharedMemory | ProcessCapability.FileRead |
                    ProcessCapability.FileWrite | ProcessCapability.ThreadCreate | ProcessCapability.DeviceControl);
            case ChromiumProcessRole.CameraRuntimeService:
                return basic | (ulong)(ProcessCapability.SharedMemory | ProcessCapability.FileRead |
                    ProcessCapability.FileWrite | ProcessCapability.ThreadCreate | ProcessCapability.Graphics |
                    ProcessCapability.DeviceControl);
            case ChromiumProcessRole.UsbRuntimeService:
                return basic | (ulong)(ProcessCapability.FileRead | ProcessCapability.FileWrite |
                    ProcessCapability.ThreadCreate | ProcessCapability.DeviceControl | ProcessCapability.ServiceControl);
            case ChromiumProcessRole.EnterpriseIdentityService:
                return basic | (ulong)(ProcessCapability.Network | ProcessCapability.Tls |
                    ProcessCapability.SharedMemory | ProcessCapability.FileRead | ProcessCapability.FileWrite |
                    ProcessCapability.ThreadCreate | ProcessCapability.ServiceControl);
            case ChromiumProcessRole.NativeApplication:
                return basic | (ulong)(ProcessCapability.SharedMemory | ProcessCapability.Graphics |
                    ProcessCapability.FontAccess | ProcessCapability.FileRead | ProcessCapability.FileWrite |
                    ProcessCapability.ThreadCreate);
            default:
                return basic;
        }
    }
}

internal static unsafe class PosixMemoryManager
{
    private const ulong PageSize = 4096;
    private const ulong MaximumMappingBytes = 512UL * 1024UL * 1024UL;
    private const ulong MapLimit = 0x000000D000000000UL;
    private const ulong ProtRead = 1;
    private const ulong ProtWrite = 2;
    private const ulong ProtExecute = 4;
    private const ulong MapShared = 1;
    private const ulong MapPrivate = 2;
    private const ulong MapFixed = 0x10;
    private const ulong MapAnonymous = 0x20;
    private const ulong MapDenyWrite = 0x800;
    private const ulong MapNoReserve = 0x4000;
    private const ulong MapPopulate = 0x8000;
    private const ulong MapStack = 0x20000;
    private const ulong MapFixedNoReplace = 0x100000;
    private const ulong MremapMayMove = 1;
    private const ulong MremapFixed = 2;

    internal static long Mmap(UserProcess* process, ulong address, ulong length, ulong protection,
        ulong flags, ulong descriptor, ulong offset)
    {
        if (process == null || length == 0 || length > MaximumMappingBytes ||
            (offset & (PageSize - 1)) != 0) return -22;
        if ((protection & ~(ProtRead | ProtWrite | ProtExecute)) != 0) return -22;
        bool writable = (protection & ProtWrite) != 0;
        bool executable = (protection & ProtExecute) != 0;
        if (writable && executable) return -13;
        if (executable && !ProtectedExecution.HardwareNxEnforced) return -95;
        ulong allowedFlags = MapShared | MapPrivate | MapFixed | MapAnonymous | MapDenyWrite |
            MapNoReserve | MapPopulate | MapStack | MapFixedNoReplace;
        if ((flags & ~allowedFlags) != 0) return -95;
        bool shared = (flags & MapShared) != 0;
        bool privateMapping = (flags & MapPrivate) != 0;
        if (shared == privateMapping) return -22;
        bool anonymous = (flags & MapAnonymous) != 0;
        if (anonymous && ((long)descriptor != -1 || offset != 0)) return -22;
        if (!anonymous && (long)descriptor < 0) return -9;
        if (!anonymous && UserDescriptorTable.GetType(process, (int)descriptor) ==
            UserDescriptorTable.PseudoFileFlag && LinuxPseudoFileRuntime.TryMap(process,
            (int)descriptor, address, length, protection, flags, offset, out long pseudoMapping))
            return pseudoMapping;
        if (!anonymous && shared) return -95; // regular shared files require a memfd object.

        ulong alignedLength = AlignUp(length);
        if (alignedLength == 0) return -22;
        bool fixedMapping = (flags & (MapFixed | MapFixedNoReplace)) != 0;
        ulong candidate;
        if (fixedMapping)
        {
            if ((address & (PageSize - 1)) != 0 ||
                !UserPointerValidator.IsRangeValid(address, (nuint)alignedLength)) return -22;
            candidate = address;
            bool free = UserAddressSpaceManager.IsRangeFree(process, candidate, alignedLength);
            if (!free && (flags & MapFixedNoReplace) != 0) return -17;
            if (!free) UserAddressSpaceManager.RevokeRange(process, candidate, alignedLength, true);
        }
        else if (address != 0 && (address & (PageSize - 1)) == 0 &&
            UserPointerValidator.IsRangeValid(address, (nuint)alignedLength) &&
            UserAddressSpaceManager.IsRangeFree(process, address, alignedLength)) candidate = address;
        else
        {
            candidate = AlignUp(process->PosixMapCursor);
            while (candidate < MapLimit && alignedLength <= MapLimit - candidate &&
                !UserAddressSpaceManager.IsRangeFree(process, candidate, alignedLength))
                candidate += alignedLength + PageSize;
        }
        if (candidate >= MapLimit || alignedLength > MapLimit - candidate) return -12;
        if (!UserAddressSpaceManager.MapZeroRange(process, candidate, alignedLength,
            writable, executable)) return -12;

        if (!anonymous)
        {
            byte* buffer = stackalloc byte[4096];
            ulong completed = 0;
            while (completed < length)
            {
                int chunk = (int)(length - completed > 4096 ? 4096 : length - completed);
                long read = PosixRegularFileManager.ReadKernelRange(process, (int)descriptor,
                    offset + completed, buffer, chunk);
                if (read < 0)
                {
                    UserAddressSpaceManager.RevokeRange(process, candidate, alignedLength, true);
                    return read;
                }
                if (read == 0) break;
                if (!UserAddressSpaceManager.WriteVirtual(process, candidate + completed,
                    buffer, (nuint)read))
                {
                    UserAddressSpaceManager.RevokeRange(process, candidate, alignedLength, true);
                    return -14;
                }
                completed += (ulong)read;
                if (read < chunk) break;
            }
        }
        if (!fixedMapping && candidate >= process->PosixMapCursor)
            process->PosixMapCursor = candidate + alignedLength + PageSize;
        return (long)candidate;
    }

    internal static long Mprotect(UserProcess* process, ulong address, ulong length, ulong protection)
    {
        if (process == null || length == 0 || (address & (PageSize - 1)) != 0) return -22;
        if ((protection & ~(ProtRead | ProtWrite | ProtExecute)) != 0) return -22;
        bool writable = (protection & ProtWrite) != 0;
        bool executable = (protection & ProtExecute) != 0;
        if (writable && executable) return -13;
        if (executable && !ProtectedExecution.HardwareNxEnforced) return -95;
        ulong alignedLength = AlignUp(length);
        if (alignedLength == 0) return -22;
        if (SecureHandleManager.IntersectsProcessMapping(process, address, alignedLength)) return -13;
        return UserAddressSpaceManager.ProtectRange(process, address, alignedLength,
            writable, executable) ? 0 : -12;
    }

    internal static long Munmap(UserProcess* process, ulong address, ulong length)
    {
        if (process == null || length == 0 || (address & (PageSize - 1)) != 0) return -22;
        ulong alignedLength = AlignUp(length);
        if (alignedLength == 0 || !UserPointerValidator.IsRangeValid(address, (nuint)alignedLength)) return -22;
        if (SecureHandleManager.IntersectsProcessMapping(process, address, alignedLength)) return -13;
        long pseudoResult = LinuxPseudoFileRuntime.PrepareUnmap(process, address, alignedLength);
        if (pseudoResult < 0) return pseudoResult;
        UserAddressSpaceManager.RevokeRange(process, address, alignedLength, true);
        return 0;
    }

    internal static long Mremap(UserProcess* process, ulong oldAddress, ulong oldLength,
        ulong newLength, ulong flags, ulong newAddress)
    {
        if (process == null || oldLength == 0 || newLength == 0 ||
            (oldAddress & (PageSize - 1)) != 0 ||
            (flags & ~(MremapMayMove | MremapFixed)) != 0 ||
            (flags & MremapFixed) != 0 && (flags & MremapMayMove) == 0) return -22;
        ulong oldAligned = AlignUp(oldLength);
        ulong newAligned = AlignUp(newLength);
        if (!UserAddressSpaceManager.IsMapped(process, oldAddress, (nuint)oldAligned, false)) return -14;
        if (newAligned == oldAligned) return (long)oldAddress;
        if (newAligned < oldAligned)
        {
            UserAddressSpaceManager.RevokeRange(process, oldAddress + newAligned,
                oldAligned - newAligned, true);
            return (long)oldAddress;
        }
        if (UserAddressSpaceManager.IsRangeFree(process, oldAddress + oldAligned,
            newAligned - oldAligned) && UserAddressSpaceManager.MapZeroRange(process,
            oldAddress + oldAligned, newAligned - oldAligned, true, false)) return (long)oldAddress;
        if ((flags & MremapMayMove) == 0) return -12;
        ulong target = (flags & MremapFixed) != 0 ? newAddress : 0;
        long mapped = Mmap(process, target, newAligned, ProtRead | ProtWrite,
            MapPrivate | MapAnonymous | ((flags & MremapFixed) != 0 ? MapFixed : 0),
            ulong.MaxValue, 0);
        if (mapped < 0) return mapped;
        byte* page = stackalloc byte[4096];
        ulong copy = oldLength < newLength ? oldLength : newLength;
        for (ulong offset = 0; offset < copy; offset += 4096)
        {
            int chunk = (int)(copy - offset > 4096 ? 4096 : copy - offset);
            if (!UserAddressSpaceManager.ReadUserBytes(process, oldAddress + offset, page, (nuint)chunk) ||
                !UserAddressSpaceManager.WriteVirtual(process, (ulong)mapped + offset, page, (nuint)chunk))
            {
                Munmap(process, (ulong)mapped, newAligned);
                return -14;
            }
        }
        Munmap(process, oldAddress, oldAligned);
        return mapped;
    }

    internal static long Msync(UserProcess* process, ulong address, ulong length, ulong flags)
    {
        if (process == null || length == 0 || (flags & ~7UL) != 0) return -22;
        return UserAddressSpaceManager.IsMapped(process, address, (nuint)length, false) ? 0 : -12;
    }

    internal static long Mincore(UserProcess* process, ulong address, ulong length, ulong vector)
    {
        if (process == null || length == 0 || (address & (PageSize - 1)) != 0) return -22;
        ulong pages = (AlignUp(length) / PageSize);
        if (!UserAddressSpaceManager.IsMapped(process, vector, (nuint)pages, true)) return -14;
        for (ulong index = 0; index < pages; index++)
        {
            byte resident = UserAddressSpaceManager.IsMapped(process, address + index * PageSize,
                1, false) ? (byte)1 : (byte)0;
            if (!UserMemoryAccess.CopyToUser(process, vector + index, &resident, 1)) return -14;
        }
        return 0;
    }

    internal static long Break(UserProcess* process, ulong requested)
    {
        if (process == null) return -22;
        if (process->PosixBreakBase == 0)
        {
            ulong start = AlignUp(process->AddressSpace.HeapBase);
            process->PosixBreakBase = start;
            process->PosixBreakEnd = start;
        }
        if (requested == 0) return (long)process->PosixBreakEnd;
        if (requested < process->PosixBreakBase || requested >= process->AddressSpace.StackBase)
            return (long)process->PosixBreakEnd;
        ulong oldAligned = AlignUp(process->PosixBreakEnd);
        ulong newAligned = AlignUp(requested);
        if (newAligned > oldAligned)
        {
            if (newAligned - process->PosixBreakBase > MaximumMappingBytes ||
                !UserAddressSpaceManager.IsRangeFree(process, oldAligned, newAligned - oldAligned) ||
                !UserAddressSpaceManager.MapZeroRange(process, oldAligned, newAligned - oldAligned, true))
                return (long)process->PosixBreakEnd;
        }
        else if (newAligned < oldAligned)
            UserAddressSpaceManager.RevokeRange(process, newAligned, oldAligned - newAligned, true);
        process->PosixBreakEnd = requested;
        process->AddressSpace.HeapEnd = requested;
        return (long)requested;
    }

    private static ulong AlignUp(ulong value)
    {
        if (value > ulong.MaxValue - (PageSize - 1)) return 0;
        return (value + PageSize - 1) & ~(PageSize - 1);
    }
}

internal static unsafe class PosixPipeManager
{
    private const int MaximumPipes = 8;
    private const int BufferCapacity = 64 * 1024;
    private const int PipeStride = BufferCapacity + 64;
    private const int TransferChunk = 1024;

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct Pipe
    {
        internal byte Used;
        internal byte ReaderOpen;
        internal byte WriterOpen;
        internal byte Reserved;
        internal int OwnerProcessId;
        internal uint ReadOffset;
        internal uint WriteOffset;
        internal uint Count;
        internal fixed byte Buffer[BufferCapacity];
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct PipeStorage
    {
        internal fixed byte Bytes[MaximumPipes * PipeStride];
    }

    private static PipeStorage s_storage;
    private static KernelMutex s_mutex;

    internal static long Create(UserProcess* process, ulong resultPointer, ulong flags)
    {
        if (process == null || !ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc)) return -13;
        if ((flags & ~0x80800UL) != 0) return -22;
        int handle = Allocate(process->ProcessId);
        if (handle < 0) return handle;
        int readDescriptor = UserDescriptorTable.AllocateSpecial(process, UserDescriptorTable.PipeReadFlag, (uint)handle);
        if (readDescriptor < 0) { CloseEndpoint(handle, true); CloseEndpoint(handle, false); return readDescriptor; }
        int writeDescriptor = UserDescriptorTable.AllocateSpecial(process, UserDescriptorTable.PipeWriteFlag, (uint)handle);
        if (writeDescriptor < 0)
        {
            UserDescriptorTable.Close(process, readDescriptor);
            CloseEndpoint(handle, false);
            return writeDescriptor;
        }
        UserDescriptorTable.ApplyLinuxFlags(process, readDescriptor, flags);
        UserDescriptorTable.ApplyLinuxFlags(process, writeDescriptor, flags);
        int* pair = stackalloc int[2];
        pair[0] = readDescriptor;
        pair[1] = writeDescriptor;
        if (!UserMemoryAccess.CopyToUser(process, resultPointer, pair, 8))
        {
            UserDescriptorTable.Close(process, readDescriptor);
            UserDescriptorTable.Close(process, writeDescriptor);
            return -14;
        }
        return 0;
    }

    // Creates one bounded in-kernel pipe. The caller retains one endpoint and
    // installs the opposite endpoint into a process descriptor table.
    internal static int CreateKernelChannel(int ownerProcessId) => Allocate(ownerProcessId);

    internal static long Read(UserProcess* process, int descriptor, ulong destination, ulong length)
    {
        if (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc)) return -13;
        if (!UserDescriptorTable.TryGetSpecial(process, descriptor, UserDescriptorTable.PipeReadFlag,
            out uint rawHandle)) return -9;
        if (length > BufferCapacity) length = BufferCapacity;
        if (length == 0) return 0;
        if (!UserAddressSpaceManager.IsMapped(process, destination, (nuint)length, true)) return -14;

        bool nonBlocking = (UserDescriptorTable.GetOpenFlags(process, descriptor) & 0x0800) != 0;
        Pipe* pipe;
        while (true)
        {
            s_mutex.Acquire();
            pipe = GetUnlocked((int)rawHandle);
            if (pipe == null)
            {
                s_mutex.Release(Kernel.CurrentKernelThreadId);
                return -9;
            }
            if (pipe->Count != 0) break;
            if (pipe->WriterOpen == 0)
            {
                s_mutex.Release(Kernel.CurrentKernelThreadId);
                return 0;
            }
            s_mutex.Release(Kernel.CurrentKernelThreadId);
            if (nonBlocking) return -11;
            Kernel.YieldKernelThread();
        }
        uint count = (uint)length;
        if (count > pipe->Count) count = pipe->Count;
        byte* temporary = stackalloc byte[TransferChunk];
        uint copied = 0;
        while (copied < count)
        {
            uint chunk = count - copied;
            if (chunk > TransferChunk) chunk = TransferChunk;
            for (uint index = 0; index < chunk; index++)
            {
                temporary[index] = pipe->Buffer[pipe->ReadOffset];
                pipe->ReadOffset = (pipe->ReadOffset + 1U) % BufferCapacity;
            }
            if (!UserMemoryAccess.CopyToUser(process, destination + copied, temporary, (nuint)chunk))
            {
                // The complete destination range was validated before the
                // transfer, so this is a terminal address-space fault.
                pipe->Count -= copied + chunk;
                s_mutex.Release(Kernel.CurrentKernelThreadId);
                return copied == 0 ? -14 : copied;
            }
            copied += chunk;
        }
        pipe->Count -= count;
        s_mutex.Release(Kernel.CurrentKernelThreadId);
        return count;
    }

    internal static long Write(UserProcess* process, int descriptor, ulong source, ulong length)
    {
        if (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc)) return -13;
        if (!UserDescriptorTable.TryGetSpecial(process, descriptor, UserDescriptorTable.PipeWriteFlag,
            out uint rawHandle)) return -9;
        if (length > BufferCapacity) length = BufferCapacity;
        if (length == 0) return 0;
        if (!UserAddressSpaceManager.IsMapped(process, source, (nuint)length, false)) return -14;

        bool nonBlocking = (UserDescriptorTable.GetOpenFlags(process, descriptor) & 0x0800) != 0;
        Pipe* pipe;
        uint available;
        while (true)
        {
            s_mutex.Acquire();
            pipe = GetUnlocked((int)rawHandle);
            if (pipe == null)
            {
                s_mutex.Release(Kernel.CurrentKernelThreadId);
                return -9;
            }
            if (pipe->ReaderOpen == 0)
            {
                s_mutex.Release(Kernel.CurrentKernelThreadId);
                return -32;
            }
            available = BufferCapacity - pipe->Count;
            if (available != 0) break;
            s_mutex.Release(Kernel.CurrentKernelThreadId);
            if (nonBlocking) return -11;
            Kernel.YieldKernelThread();
        }
        uint count = (uint)length;
        if (count > available) count = available;
        byte* temporary = stackalloc byte[TransferChunk];
        uint copied = 0;
        while (copied < count)
        {
            uint chunk = count - copied;
            if (chunk > TransferChunk) chunk = TransferChunk;
            if (!UserMemoryAccess.CopyFromUser(process, temporary, source + copied, (nuint)chunk))
            {
                pipe->Count += copied;
                s_mutex.Release(Kernel.CurrentKernelThreadId);
                return copied == 0 ? -14 : copied;
            }
            for (uint index = 0; index < chunk; index++)
            {
                pipe->Buffer[pipe->WriteOffset] = temporary[index];
                pipe->WriteOffset = (pipe->WriteOffset + 1U) % BufferCapacity;
            }
            copied += chunk;
        }
        pipe->Count += copied;
        s_mutex.Release(Kernel.CurrentKernelThreadId);
        return copied;
    }

    internal static int KernelRead(int handle, byte* destination, int capacity)
    {
        if (destination == null || capacity <= 0) return -22;
        if (capacity > BufferCapacity) capacity = BufferCapacity;
        s_mutex.Acquire();
        Pipe* pipe = GetUnlocked(handle);
        if (pipe == null)
        {
            s_mutex.Release(Kernel.CurrentKernelThreadId);
            return -9;
        }
        if (pipe->Count == 0)
        {
            int emptyResult = pipe->WriterOpen == 0 ? 0 : -11;
            s_mutex.Release(Kernel.CurrentKernelThreadId);
            return emptyResult;
        }
        uint count = (uint)capacity;
        if (count > pipe->Count) count = pipe->Count;
        for (uint index = 0; index < count; index++)
        {
            destination[index] = pipe->Buffer[pipe->ReadOffset];
            pipe->ReadOffset = (pipe->ReadOffset + 1U) % BufferCapacity;
        }
        pipe->Count -= count;
        s_mutex.Release(Kernel.CurrentKernelThreadId);
        return (int)count;
    }

    internal static int KernelWrite(int handle, byte* source, int length)
    {
        if (source == null || length <= 0) return -22;
        if (length > BufferCapacity) length = BufferCapacity;
        s_mutex.Acquire();
        Pipe* pipe = GetUnlocked(handle);
        if (pipe == null)
        {
            s_mutex.Release(Kernel.CurrentKernelThreadId);
            return -9;
        }
        if (pipe->ReaderOpen == 0)
        {
            s_mutex.Release(Kernel.CurrentKernelThreadId);
            return -32;
        }
        uint available = BufferCapacity - pipe->Count;
        if (available == 0)
        {
            s_mutex.Release(Kernel.CurrentKernelThreadId);
            return -11;
        }
        uint count = (uint)length;
        if (count > available) count = available;
        for (uint index = 0; index < count; index++)
        {
            pipe->Buffer[pipe->WriteOffset] = source[index];
            pipe->WriteOffset = (pipe->WriteOffset + 1U) % BufferCapacity;
        }
        pipe->Count += count;
        s_mutex.Release(Kernel.CurrentKernelThreadId);
        return (int)count;
    }

    internal static bool IsReadable(int handle)
    {
        s_mutex.Acquire();
        Pipe* pipe = GetUnlocked(handle);
        bool result = pipe != null && (pipe->Count != 0 || pipe->WriterOpen == 0);
        s_mutex.Release(Kernel.CurrentKernelThreadId);
        return result;
    }

    internal static bool IsWritable(int handle)
    {
        s_mutex.Acquire();
        Pipe* pipe = GetUnlocked(handle);
        bool result = pipe != null && pipe->ReaderOpen != 0 && pipe->Count < BufferCapacity;
        s_mutex.Release(Kernel.CurrentKernelThreadId);
        return result;
    }

    internal static bool AddReference(int handle, bool reader)
    {
        s_mutex.Acquire();
        Pipe* pipe = GetUnlocked(handle);
        bool result = false;
        if (pipe != null)
        {
            if (reader)
            {
                if (pipe->ReaderOpen != byte.MaxValue) { pipe->ReaderOpen++; result = true; }
            }
            else if (pipe->WriterOpen != byte.MaxValue) { pipe->WriterOpen++; result = true; }
        }
        s_mutex.Release(Kernel.CurrentKernelThreadId);
        return result;
    }

    internal static bool CloseEndpoint(int handle, bool reader)
    {
        s_mutex.Acquire();
        Pipe* pipe = GetUnlocked(handle);
        bool result = false;
        if (pipe != null)
        {
            if (reader)
            {
                if (pipe->ReaderOpen != 0) { pipe->ReaderOpen--; result = true; }
            }
            else if (pipe->WriterOpen != 0) { pipe->WriterOpen--; result = true; }
            if (pipe->ReaderOpen == 0 && pipe->WriterOpen == 0) *pipe = default;
        }
        s_mutex.Release(Kernel.CurrentKernelThreadId);
        return result;
    }

    internal static void ReleaseProcess(int processId)
    {
        _ = processId;
        // Descriptor teardown owns endpoint reference release. Forked children may
        // legitimately retain pipe endpoints after the creating process exits.
    }

    private static int Allocate(int ownerProcessId)
    {
        s_mutex.Acquire();
        int result = -24;
        for (int index = 0; index < MaximumPipes; index++)
        {
            Pipe* pipe = GetRaw(index);
            if (pipe->Used != 0) continue;
            *pipe = default;
            pipe->Used = 1;
            pipe->ReaderOpen = 1;
            pipe->WriterOpen = 1;
            pipe->OwnerProcessId = ownerProcessId;
            result = index;
            break;
        }
        s_mutex.Release(Kernel.CurrentKernelThreadId);
        return result;
    }

    private static Pipe* GetUnlocked(int handle)
    {
        if (handle < 0 || handle >= MaximumPipes) return null;
        Pipe* pipe = GetRaw(handle);
        return pipe->Used == 0 ? null : pipe;
    }

    private static Pipe* GetRaw(int handle)
    {
        fixed (byte* storage = s_storage.Bytes)
            return (Pipe*)(storage + handle * PipeStride);
    }
}

internal static unsafe class PosixLocalSocketManager
{
    private const int MaximumPairs = 32;
    private const int BufferCapacity = 4096;
    private const int MaximumTransferredDescriptors = 4;
    private const int TransferStorageBytes = MaximumTransferredDescriptors * 16;
    private const int PairStride = 8704;
    private const ulong MessageDontWait = 0x40UL;
    private const ulong MessageNoSignal = 0x4000UL;
    private const ulong MessageControlCloseOnExec = 0x40000000UL;
    private const int MessageControlTruncated = 0x08;
    private const int SocketLevel = 1;
    private const int SocketRights = 1;

    [StructLayout(LayoutKind.Sequential)]
    private struct ControlMessageHeader
    {
        internal ulong Length;
        internal int Level;
        internal int Type;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct LocalPair
    {
        internal byte Used;
        internal byte Endpoint0Open;
        internal byte Endpoint1Open;
        internal byte Reserved;
        internal int OwnerProcessId;
        internal uint Read0To1;
        internal uint Write0To1;
        internal uint Count0To1;
        internal uint Read1To0;
        internal uint Write1To0;
        internal uint Count1To0;
        internal byte Control0To1Count;
        internal byte Control1To0Count;
        internal ushort ReservedControl;
        internal fixed byte Control0To1[TransferStorageBytes];
        internal fixed byte Control1To0[TransferStorageBytes];
        internal fixed byte Buffer0To1[BufferCapacity];
        internal fixed byte Buffer1To0[BufferCapacity];
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct PairStorage
    {
        internal fixed byte Bytes[MaximumPairs * PairStride];
    }

    private static PairStorage s_storage;

    internal static long Create(UserProcess* process, ulong resultPointer, ulong flags)
    {
        if (process == null || !ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc)) return -13;
        if ((flags & ~0x80800UL) != 0) return -22;
        int pairIndex = Allocate(process->ProcessId);
        if (pairIndex < 0) return pairIndex;
        int descriptor0 = UserDescriptorTable.AllocateSpecial(process, UserDescriptorTable.LocalSocketFlag,
            (uint)(pairIndex * 2));
        if (descriptor0 < 0)
        {
            LocalPair* failed = GetPair(pairIndex);
            if (failed != null) *failed = default;
            return descriptor0;
        }
        int descriptor1 = UserDescriptorTable.AllocateSpecial(process, UserDescriptorTable.LocalSocketFlag,
            (uint)(pairIndex * 2 + 1));
        if (descriptor1 < 0)
        {
            UserDescriptorTable.Close(process, descriptor0);
            LocalPair* failed = GetPair(pairIndex);
            if (failed != null) *failed = default;
            return descriptor1;
        }
        UserDescriptorTable.ApplyLinuxFlags(process, descriptor0, flags);
        UserDescriptorTable.ApplyLinuxFlags(process, descriptor1, flags);
        int* pair = stackalloc int[2];
        pair[0] = descriptor0;
        pair[1] = descriptor1;
        if (!UserMemoryAccess.CopyToUser(process, resultPointer, pair, 8))
        {
            UserDescriptorTable.Close(process, descriptor0);
            UserDescriptorTable.Close(process, descriptor1);
            return -14;
        }
        return 0;
    }

    internal static long Read(UserProcess* process, int descriptor, ulong destination, ulong length)
    {
        if (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc)) return -13;
        if (!TryResolve(process, descriptor, out LocalPair* pair, out int endpoint)) return -9;
        if (length > BufferCapacity) length = BufferCapacity;
        uint* readOffset = endpoint == 0 ? &pair->Read1To0 : &pair->Read0To1;
        uint* count = endpoint == 0 ? &pair->Count1To0 : &pair->Count0To1;
        byte* buffer = endpoint == 0 ? pair->Buffer1To0 : pair->Buffer0To1;
        byte peerOpen = endpoint == 0 ? pair->Endpoint1Open : pair->Endpoint0Open;
        if (*count == 0) return peerOpen == 0 ? 0 : -11;
        uint copyCount = (uint)length;
        if (copyCount > *count) copyCount = *count;
        if (!UserAddressSpaceManager.IsMapped(process, destination, (nuint)copyCount, true)) return -14;
        byte* temporary = stackalloc byte[BufferCapacity];
        for (uint index = 0; index < copyCount; index++)
        {
            temporary[index] = buffer[*readOffset];
            *readOffset = (*readOffset + 1U) % BufferCapacity;
        }
        *count -= copyCount;
        return UserMemoryAccess.CopyToUser(process, destination, temporary, (nuint)copyCount)
            ? copyCount : -14;
    }

    internal static long Write(UserProcess* process, int descriptor, ulong source, ulong length)
    {
        if (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc)) return -13;
        if (!TryResolve(process, descriptor, out LocalPair* pair, out int endpoint)) return -9;
        byte peerOpen = endpoint == 0 ? pair->Endpoint1Open : pair->Endpoint0Open;
        if (peerOpen == 0) return -32;
        if (length > BufferCapacity) length = BufferCapacity;
        uint* writeOffset = endpoint == 0 ? &pair->Write0To1 : &pair->Write1To0;
        uint* count = endpoint == 0 ? &pair->Count0To1 : &pair->Count1To0;
        byte* buffer = endpoint == 0 ? pair->Buffer0To1 : pair->Buffer1To0;
        uint available = BufferCapacity - *count;
        if (available == 0) return -11;
        uint copyCount = (uint)length;
        if (copyCount > available) copyCount = available;
        byte* temporary = stackalloc byte[BufferCapacity];
        if (copyCount != 0 && !UserMemoryAccess.CopyFromUser(process, temporary, source, (nuint)copyCount)) return -14;
        for (uint index = 0; index < copyCount; index++)
        {
            buffer[*writeOffset] = temporary[index];
            *writeOffset = (*writeOffset + 1U) % BufferCapacity;
        }
        *count += copyCount;
        return copyCount;
    }

    internal static long SendMessage(UserProcess* process, int descriptor,
        ulong messagePointer, ulong flags)
    {
        if (process == null || (flags & ~(MessageDontWait | MessageNoSignal)) != 0) return -95;
        if (!TryResolve(process, descriptor, out LocalPair* pair, out int endpoint)) return -9;
        PosixMessageHeader message;
        if (!UserMemoryAccess.CopyFromUser(process, &message, messagePointer,
            (nuint)sizeof(PosixMessageHeader))) return -14;
        if (message.Name != 0 || message.NameLength != 0 || message.VectorCount == 0 ||
            message.VectorCount > PosixIoFoundation.MaximumVectorCount) return -22;
        PosixIoVector* vectors = stackalloc PosixIoVector[PosixIoFoundation.MaximumVectorCount];
        if (!UserMemoryAccess.CopyFromUser(process, vectors, message.Vectors,
            (nuint)(message.VectorCount * (ulong)sizeof(PosixIoVector)))) return -14;
        ulong total = 0;
        for (int index = 0; index < (int)message.VectorCount; index++)
        {
            if (vectors[index].Length > BufferCapacity || total > BufferCapacity - vectors[index].Length)
                return -90;
            total += vectors[index].Length;
        }

        byte controlCount = 0;
        int* sourceDescriptors = stackalloc int[MaximumTransferredDescriptors];
        if (message.Control != 0 || message.ControlLength != 0)
        {
            if (message.Control == 0 || message.ControlLength < (ulong)(sizeof(ControlMessageHeader) + 4) ||
                message.ControlLength > 64) return -22;
            ControlMessageHeader header;
            if (!UserMemoryAccess.CopyFromUser(process, &header, message.Control,
                (nuint)sizeof(ControlMessageHeader))) return -14;
            if (header.Level != SocketLevel || header.Type != SocketRights ||
                header.Length < (ulong)(sizeof(ControlMessageHeader) + 4) ||
                header.Length > message.ControlLength) return -95;
            ulong descriptorBytes = header.Length - (ulong)sizeof(ControlMessageHeader);
            if ((descriptorBytes & 3UL) != 0) return -22;
            ulong descriptorCount = descriptorBytes / 4UL;
            if (descriptorCount == 0 || descriptorCount > MaximumTransferredDescriptors) return -90;
            if (!UserMemoryAccess.CopyFromUser(process, sourceDescriptors,
                message.Control + (ulong)sizeof(ControlMessageHeader), (nuint)descriptorBytes)) return -14;
            controlCount = (byte)descriptorCount;
            if (total == 0) return -22;
            byte pending = endpoint == 0 ? pair->Control0To1Count : pair->Control1To0Count;
            if (pending != 0) return -11;
        }

        UserDescriptorTransfer* captured = stackalloc UserDescriptorTransfer[MaximumTransferredDescriptors];
        int capturedCount = 0;
        for (; capturedCount < controlCount; capturedCount++)
        {
            if (!UserDescriptorTable.CaptureForTransfer(process, sourceDescriptors[capturedCount],
                out captured[capturedCount]))
            {
                for (int rollback = 0; rollback < capturedCount; rollback++)
                    UserDescriptorTable.ReleaseTransferred(&captured[rollback]);
                return -9;
            }
        }

        byte* payload = stackalloc byte[BufferCapacity];
        ulong cursor = 0;
        for (int index = 0; index < (int)message.VectorCount; index++)
        {
            if (vectors[index].Length != 0 && !UserMemoryAccess.CopyFromUser(process,
                payload + cursor, vectors[index].Base, (nuint)vectors[index].Length))
            {
                for (int rollback = 0; rollback < capturedCount; rollback++)
                    UserDescriptorTable.ReleaseTransferred(&captured[rollback]);
                return -14;
            }
            cursor += vectors[index].Length;
        }
        long written = 0;
        // sendmsg has already copied the iovec into a kernel buffer; enqueue it
        // directly rather than passing a kernel pointer through the user-copy path.
        if (total != 0)
        {
            byte peerOpen = endpoint == 0 ? pair->Endpoint1Open : pair->Endpoint0Open;
            uint* writeOffset = endpoint == 0 ? &pair->Write0To1 : &pair->Write1To0;
            uint* count = endpoint == 0 ? &pair->Count0To1 : &pair->Count1To0;
            byte* buffer = endpoint == 0 ? pair->Buffer0To1 : pair->Buffer1To0;
            if (peerOpen == 0) written = -32;
            else
            {
                uint available = BufferCapacity - *count;
                if (available == 0) written = -11;
                else
                {
                    uint copyCount = (uint)total;
                    if (copyCount > available) copyCount = available;
                    for (uint index = 0; index < copyCount; index++)
                    {
                        buffer[*writeOffset] = payload[index];
                        *writeOffset = (*writeOffset + 1U) % BufferCapacity;
                    }
                    *count += copyCount;
                    written = copyCount;
                }
            }
        }
        if (written <= 0)
        {
            for (int rollback = 0; rollback < capturedCount; rollback++)
                UserDescriptorTable.ReleaseTransferred(&captured[rollback]);
            return written;
        }
        if (capturedCount != 0)
        {
            UserDescriptorTransfer* target = GetControlBuffer(pair, endpoint == 0);
            for (int index = 0; index < capturedCount; index++) target[index] = captured[index];
            if (endpoint == 0) pair->Control0To1Count = (byte)capturedCount;
            else pair->Control1To0Count = (byte)capturedCount;
        }
        return written;
    }

    internal static long ReceiveMessage(UserProcess* process, int descriptor,
        ulong messagePointer, ulong flags)
    {
        if (process == null || (flags & ~(MessageDontWait | MessageControlCloseOnExec)) != 0) return -95;
        if (!TryResolve(process, descriptor, out LocalPair* pair, out int endpoint)) return -9;
        PosixMessageHeader message;
        if (!UserMemoryAccess.CopyFromUser(process, &message, messagePointer,
            (nuint)sizeof(PosixMessageHeader))) return -14;
        if (message.VectorCount == 0 || message.VectorCount > PosixIoFoundation.MaximumVectorCount)
            return -22;
        PosixIoVector* vectors = stackalloc PosixIoVector[PosixIoFoundation.MaximumVectorCount];
        if (!UserMemoryAccess.CopyFromUser(process, vectors, message.Vectors,
            (nuint)(message.VectorCount * (ulong)sizeof(PosixIoVector)))) return -14;
        ulong totalCapacity = 0;
        for (int index = 0; index < (int)message.VectorCount; index++)
        {
            if (vectors[index].Length > BufferCapacity ||
                totalCapacity > BufferCapacity - vectors[index].Length) return -90;
            if (vectors[index].Length != 0 && !UserAddressSpaceManager.IsMapped(process,
                vectors[index].Base, (nuint)vectors[index].Length, true)) return -14;
            totalCapacity += vectors[index].Length;
        }
        if (totalCapacity == 0) return 0;

        uint* readOffset = endpoint == 0 ? &pair->Read1To0 : &pair->Read0To1;
        uint* count = endpoint == 0 ? &pair->Count1To0 : &pair->Count0To1;
        byte* buffer = endpoint == 0 ? pair->Buffer1To0 : pair->Buffer0To1;
        byte peerOpen = endpoint == 0 ? pair->Endpoint1Open : pair->Endpoint0Open;
        if (*count == 0) return peerOpen == 0 ? 0 : -11;
        uint copyCount = (uint)totalCapacity;
        if (copyCount > *count) copyCount = *count;
        byte* payload = stackalloc byte[BufferCapacity];
        for (uint index = 0; index < copyCount; index++)
        {
            payload[index] = buffer[*readOffset];
            *readOffset = (*readOffset + 1U) % BufferCapacity;
        }
        *count -= copyCount;
        uint payloadCursor = 0;
        for (int index = 0; index < (int)message.VectorCount && payloadCursor < copyCount; index++)
        {
            uint chunk = (uint)vectors[index].Length;
            if (chunk > copyCount - payloadCursor) chunk = copyCount - payloadCursor;
            if (chunk != 0 && !UserMemoryAccess.CopyToUser(process, vectors[index].Base,
                payload + payloadCursor, chunk)) return -14;
            payloadCursor += chunk;
        }

        message.NameLength = 0;
        message.Flags = 0;
        byte pendingCount = endpoint == 0 ? pair->Control1To0Count : pair->Control0To1Count;
        if (pendingCount != 0)
        {
            UserDescriptorTransfer* pending = GetControlBuffer(pair, endpoint != 0);
            ulong required = Align8((ulong)sizeof(ControlMessageHeader) + (ulong)pendingCount * 4UL);
            if (message.Control == 0 || message.ControlLength < required ||
                !UserAddressSpaceManager.IsMapped(process, message.Control, (nuint)required, true))
            {
                for (int index = 0; index < pendingCount; index++)
                    UserDescriptorTable.ReleaseTransferred(&pending[index]);
                message.Flags |= MessageControlTruncated;
                message.ControlLength = 0;
            }
            else
            {
                byte* control = stackalloc byte[64];
                for (int index = 0; index < 64; index++) control[index] = 0;
                ControlMessageHeader* header = (ControlMessageHeader*)control;
                header->Length = (ulong)sizeof(ControlMessageHeader) + (ulong)pendingCount * 4UL;
                header->Level = SocketLevel;
                header->Type = SocketRights;
                int* installed = (int*)(control + sizeof(ControlMessageHeader));
                int installedCount = 0;
                for (int index = 0; index < pendingCount; index++)
                {
                    int newDescriptor = UserDescriptorTable.InstallTransferred(process, &pending[index]);
                    if (newDescriptor < 0) break;
                    if ((flags & MessageControlCloseOnExec) != 0)
                        UserDescriptorTable.SetDescriptorFlags(process, newDescriptor, 1);
                    installed[installedCount++] = newDescriptor;
                    pending[index] = default; // retained reference now belongs to the new descriptor
                }
                if (installedCount != pendingCount)
                {
                    for (int index = 0; index < installedCount; index++)
                        UserDescriptorTable.Close(process, installed[index]);
                    for (int index = installedCount; index < pendingCount; index++)
                        UserDescriptorTable.ReleaseTransferred(&pending[index]);
                    message.Flags |= MessageControlTruncated;
                    message.ControlLength = 0;
                }
                else
                {
                    if (!UserMemoryAccess.CopyToUser(process, message.Control, control, (nuint)required))
                    {
                        for (int index = 0; index < installedCount; index++)
                            UserDescriptorTable.Close(process, installed[index]);
                        message.Flags |= MessageControlTruncated;
                        message.ControlLength = 0;
                    }
                    else message.ControlLength = required;
                }
            }
            ClearControl(pair, endpoint != 0);
        }
        else message.ControlLength = 0;
        if (!UserMemoryAccess.CopyToUser(process, messagePointer, &message,
            (nuint)sizeof(PosixMessageHeader))) return -14;
        return copyCount;
    }

    internal static bool IsReadable(int rawHandle)
    {
        if (!ResolveRaw(rawHandle, out LocalPair* pair, out int endpoint)) return false;
        uint count = endpoint == 0 ? pair->Count1To0 : pair->Count0To1;
        byte peerOpen = endpoint == 0 ? pair->Endpoint1Open : pair->Endpoint0Open;
        return count != 0 || peerOpen == 0;
    }

    internal static bool IsWritable(int rawHandle)
    {
        if (!ResolveRaw(rawHandle, out LocalPair* pair, out int endpoint)) return false;
        byte peerOpen = endpoint == 0 ? pair->Endpoint1Open : pair->Endpoint0Open;
        uint count = endpoint == 0 ? pair->Count0To1 : pair->Count1To0;
        return peerOpen != 0 && count < BufferCapacity;
    }

    internal static bool AddReference(int rawHandle)
    {
        if (!ResolveRaw(rawHandle, out LocalPair* pair, out int endpoint)) return false;
        byte* references = endpoint == 0 ? &pair->Endpoint0Open : &pair->Endpoint1Open;
        if (*references == byte.MaxValue) return false;
        (*references)++;
        return true;
    }

    internal static bool CloseEndpoint(int rawHandle)
    {
        if (!ResolveRaw(rawHandle, out LocalPair* pair, out int endpoint)) return false;
        byte* references = endpoint == 0 ? &pair->Endpoint0Open : &pair->Endpoint1Open;
        if (*references == 0) return false;
        (*references)--;
        if (pair->Endpoint0Open == 0)
        {
            ReleaseControl(pair, false); // messages addressed to endpoint 0
        }
        if (pair->Endpoint1Open == 0)
        {
            ReleaseControl(pair, true); // messages addressed to endpoint 1
        }
        if (pair->Endpoint0Open == 0 && pair->Endpoint1Open == 0) *pair = default;
        return true;
    }

    internal static void ReleaseProcess(int processId)
    {
        _ = processId;
        // Endpoint references are released by UserDescriptorTable.CloseAll.
    }

    private static UserDescriptorTransfer* GetControlBuffer(LocalPair* pair, bool zeroToOne)
    {
        return zeroToOne
            ? (UserDescriptorTransfer*)pair->Control0To1
            : (UserDescriptorTransfer*)pair->Control1To0;
    }

    private static void ClearControl(LocalPair* pair, bool zeroToOne)
    {
        UserDescriptorTransfer* transfers = GetControlBuffer(pair, zeroToOne);
        byte count = zeroToOne ? pair->Control0To1Count : pair->Control1To0Count;
        for (int index = 0; index < count; index++) transfers[index] = default;
        if (zeroToOne) pair->Control0To1Count = 0;
        else pair->Control1To0Count = 0;
    }

    private static void ReleaseControl(LocalPair* pair, bool zeroToOne)
    {
        UserDescriptorTransfer* transfers = GetControlBuffer(pair, zeroToOne);
        byte count = zeroToOne ? pair->Control0To1Count : pair->Control1To0Count;
        for (int index = 0; index < count; index++)
            UserDescriptorTable.ReleaseTransferred(&transfers[index]);
        ClearControl(pair, zeroToOne);
    }

    private static ulong Align8(ulong value) => (value + 7UL) & ~7UL;

    private static int Allocate(int processId)
    {
        for (int index = 0; index < MaximumPairs; index++)
        {
            LocalPair* pair = GetRaw(index);
            if (pair->Used != 0) continue;
            *pair = default;
            pair->Used = 1;
            pair->Endpoint0Open = 1;
            pair->Endpoint1Open = 1;
            pair->OwnerProcessId = processId;
            return index;
        }
        return -24;
    }

    private static bool TryResolve(UserProcess* process, int descriptor, out LocalPair* pair, out int endpoint)
    {
        pair = null;
        endpoint = -1;
        if (!UserDescriptorTable.TryGetSpecial(process, descriptor, UserDescriptorTable.LocalSocketFlag,
            out uint rawHandle)) return false;
        return ResolveRaw((int)rawHandle, out pair, out endpoint);
    }

    private static bool ResolveRaw(int rawHandle, out LocalPair* pair, out int endpoint)
    {
        pair = null;
        endpoint = -1;
        if (rawHandle < 0) return false;
        int pairIndex = rawHandle / 2;
        endpoint = rawHandle & 1;
        pair = GetPair(pairIndex);
        return pair != null && (endpoint == 0 ? pair->Endpoint0Open : pair->Endpoint1Open) != 0;
    }

    private static LocalPair* GetPair(int pairIndex)
    {
        if (pairIndex < 0 || pairIndex >= MaximumPairs) return null;
        LocalPair* pair = GetRaw(pairIndex);
        return pair->Used == 0 ? null : pair;
    }

    private static LocalPair* GetRaw(int pairIndex)
    {
        fixed (byte* storage = s_storage.Bytes)
            return (LocalPair*)(storage + pairIndex * PairStride);
    }
}

internal static unsafe class PosixEventCounter
{
    private const int MaximumCounters = 8;

    [StructLayout(LayoutKind.Sequential)]
    private struct Counter
    {
        internal byte Used;
        internal byte Reserved0;
        internal ushort References;
        internal int OwnerProcessId;
        internal ulong Value;
    }

    private static Counter* s_counters;

    internal static long Create(UserProcess* process, ulong initialValue, ulong flags)
    {
        if (process == null || !ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc)) return -13;
        if (initialValue > 0xFFFFFFFFUL || (flags & ~0x80800UL) != 0) return -22;
        EnsureStorage();
        if (s_counters == null) return -12;
        for (int index = 0; index < MaximumCounters; index++)
        {
            Counter* counter = &s_counters[index];
            if (counter->Used != 0) continue;
            *counter = default;
            counter->Used = 1;
            counter->References = 1;
            counter->OwnerProcessId = process->ProcessId;
            counter->Value = initialValue;
            int descriptor = UserDescriptorTable.AllocateSpecial(process, UserDescriptorTable.EventFlag, (uint)index);
            if (descriptor < 0) { *counter = default; return descriptor; }
            UserDescriptorTable.ApplyLinuxFlags(process, descriptor, flags);
            return descriptor;
        }
        return -24;
    }

    internal static long Read(UserProcess* process, int descriptor, ulong destination, ulong length)
    {
        if (process == null || !ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc)) return -13;
        if (length != 8 || !UserDescriptorTable.TryGetSpecial(process, descriptor,
            UserDescriptorTable.EventFlag, out uint rawHandle)) return -22;
        Counter* counter = Get((int)rawHandle);
        if (counter == null) return -9;
        if (counter->Value == 0) return -11;
        if (!UserAddressSpaceManager.IsMapped(process, destination, 8, true)) return -14;
        ulong value = counter->Value;
        counter->Value = 0;
        return UserMemoryAccess.CopyToUser(process, destination, &value, 8) ? 8 : -14;
    }

    internal static long Write(UserProcess* process, int descriptor, ulong source, ulong length)
    {
        if (process == null || !ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc)) return -13;
        if (length != 8 || !UserDescriptorTable.TryGetSpecial(process, descriptor,
            UserDescriptorTable.EventFlag, out uint rawHandle)) return -22;
        Counter* counter = Get((int)rawHandle);
        if (counter == null) return -9;
        ulong value;
        if (!UserMemoryAccess.CopyFromUser(process, &value, source, 8)) return -14;
        if (value == 0xFFFFFFFFFFFFFFFFUL || counter->Value > 0xFFFFFFFFFFFFFFFEUL - value) return -22;
        counter->Value += value;
        return 8;
    }

    internal static bool IsReadable(int handle)
    {
        Counter* counter = Get(handle);
        return counter != null && counter->Value != 0;
    }

    internal static bool AddReference(int handle)
    {
        Counter* counter = Get(handle);
        if (counter == null || counter->References == ushort.MaxValue) return false;
        counter->References++;
        return true;
    }

    internal static bool Close(int handle)
    {
        Counter* counter = Get(handle);
        if (counter == null || counter->References == 0) return false;
        counter->References--;
        if (counter->References == 0) *counter = default;
        return true;
    }

    internal static void ReleaseProcess(int processId)
    {
        _ = processId;
        // Counter references are released by descriptor teardown.
    }

    private static void EnsureStorage()
    {
        if (s_counters == null)
        {
            s_counters = (Counter*)Kernel.AllocateKernelMemory((nuint)(MaximumCounters * sizeof(Counter)), 16);
            if (s_counters != null)
                for (int index = 0; index < MaximumCounters; index++) s_counters[index] = default;
        }
    }

    private static Counter* Get(int handle)
    {
        EnsureStorage();
        if (s_counters == null || handle < 0 || handle >= MaximumCounters || s_counters[handle].Used == 0) return null;
        return &s_counters[handle];
    }
}

internal static unsafe class PosixEventMultiplexer
{
    private const int MaximumObjects = 64;
    private const int MaximumWatches = 8;
    private const uint EpollInput = 0x001;
    private const uint EpollOutput = 0x004;
    private const uint EpollError = 0x008;
    private const uint EpollHangup = 0x010;

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct EpollObject
    {
        internal byte Used;
        internal byte Count;
        internal ushort Reserved;
        internal int OwnerProcessId;
        internal fixed int Descriptors[MaximumWatches];
        internal fixed uint Events[MaximumWatches];
        internal fixed ulong Data[MaximumWatches];
    }

    private static EpollObject* s_objects;

    internal static long Create(UserProcess* process, ulong flags)
    {
        if (process == null || !ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc)) return -13;
        if ((flags & ~0x80000UL) != 0) return -22;
        EnsureStorage();
        if (s_objects == null) return -12;
        for (int index = 0; index < MaximumObjects; index++)
        {
            EpollObject* item = &s_objects[index];
            if (item->Used != 0) continue;
            *item = default;
            item->Used = 1;
            item->Reserved = 1;
            item->OwnerProcessId = process->ProcessId;
            int descriptor = UserDescriptorTable.AllocateSpecial(process, UserDescriptorTable.EpollFlag, (uint)index);
            if (descriptor < 0) { *item = default; return descriptor; }
            UserDescriptorTable.ApplyLinuxFlags(process, descriptor, flags);
            return descriptor;
        }
        return -24;
    }

    internal static long Control(UserProcess* process, int epollDescriptor, int operation,
        int watchedDescriptor, ulong eventPointer)
    {
        if (process == null || !ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc)) return -13;
        if (!UserDescriptorTable.TryGetSpecial(process, epollDescriptor, UserDescriptorTable.EpollFlag,
            out uint rawHandle)) return -9;
        EpollObject* item = Get((int)rawHandle);
        if (item == null || watchedDescriptor < 0 || watchedDescriptor >= UserDescriptorTable.DescriptorCount ||
            watchedDescriptor == epollDescriptor) return -22;
        if (!UserDescriptorTable.IsOpen(process, watchedDescriptor)) return -9;
        int existing = -1;
        for (int index = 0; index < item->Count; index++)
            if (item->Descriptors[index] == watchedDescriptor) { existing = index; break; }
        if (operation == 2)
        {
            if (existing < 0) return -2;
            int last = item->Count - 1;
            item->Descriptors[existing] = item->Descriptors[last];
            item->Events[existing] = item->Events[last];
            item->Data[existing] = item->Data[last];
            item->Count--;
            return 0;
        }
        if (operation != 1 && operation != 3) return -22;
        PosixEpollEvent requested;
        if (!UserMemoryAccess.CopyFromUser(process, &requested, eventPointer, (nuint)sizeof(PosixEpollEvent))) return -14;
        uint supportedEvents = EpollInput | EpollOutput | EpollError | EpollHangup;
        if ((requested.Events & ~supportedEvents) != 0) return -95;
        if (operation == 1)
        {
            if (existing >= 0) return -17;
            if (item->Count >= MaximumWatches) return -28;
            existing = item->Count++;
        }
        else if (existing < 0) return -2;
        item->Descriptors[existing] = watchedDescriptor;
        item->Events[existing] = requested.Events;
        item->Data[existing] = requested.Data;
        return 0;
    }

    internal static long Wait(UserProcess* process, int epollDescriptor, ulong destination,
        int maximumEvents, int timeoutMilliseconds)
    {
        if (process == null || !ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc)) return -13;
        if (maximumEvents <= 0 || maximumEvents > MaximumWatches || timeoutMilliseconds < -1) return -22;
        if (!UserDescriptorTable.TryGetSpecial(process, epollDescriptor, UserDescriptorTable.EpollFlag,
            out uint rawHandle)) return -9;
        EpollObject* item = Get((int)rawHandle);
        if (item == null) return -9;
        bool infinite = timeoutMilliseconds < 0;
        ulong deadline = timeoutMilliseconds <= 0 ? Kernel.ClockTicks :
            Kernel.ClockTicks + (ulong)((timeoutMilliseconds + 9) / 10);
        while (true)
        {
            int readyCount = 0;
            for (int index = 0; index < item->Count && readyCount < maximumEvents; index++)
            {
                uint readyMask = ReadyMask(process, item->Descriptors[index]);
                uint ready = readyMask & (item->Events[index] | EpollError | EpollHangup);
                if (ready == 0) continue;
                PosixEpollEvent result = default;
                result.Events = ready;
                result.Data = item->Data[index];
                ulong target = destination + (ulong)(readyCount * sizeof(PosixEpollEvent));
                if (!UserMemoryAccess.CopyToUser(process, target, &result, (nuint)sizeof(PosixEpollEvent))) return -14;
                readyCount++;
            }
            if (readyCount != 0 || timeoutMilliseconds == 0 || !infinite && Kernel.ClockTicks >= deadline) return readyCount;
            NetworkStack.Poll();
            Kernel.EnableInterrupts();
            Kernel.SleepKernelThread(1);
            Kernel.DisableInterrupts();
        }
    }

    internal static bool AddReference(int handle)
    {
        EpollObject* item = Get(handle);
        if (item == null || item->Reserved == ushort.MaxValue) return false;
        item->Reserved++;
        return true;
    }

    internal static bool Close(int handle)
    {
        EpollObject* item = Get(handle);
        if (item == null || item->Reserved == 0) return false;
        item->Reserved--;
        if (item->Reserved == 0) *item = default;
        return true;
    }

    internal static void ReleaseProcess(int processId)
    {
        _ = processId;
        // Epoll object references are released by descriptor teardown.
    }

    internal static uint QueryReadyEvents(UserProcess* process, int descriptor)
    {
        if (process == null || descriptor < 0 || descriptor >= UserDescriptorTable.DescriptorCount ||
            !UserDescriptorTable.IsOpen(process, descriptor)) return 0xFFFFFFFFU;
        return ReadyMask(process, descriptor);
    }

    private static uint ReadyMask(UserProcess* process, int descriptor)
    {
        if (descriptor == 0) return 0;
        if (descriptor == 1 || descriptor == 2) return EpollOutput;
        byte type = UserDescriptorTable.GetType(process, descriptor);
        if (type == UserDescriptorTable.RegularFileFlag)
        {
            uint ready = 0;
            if (PosixRegularFileManager.IsReadable(process, descriptor)) ready |= EpollInput;
            if (PosixRegularFileManager.IsWritable(process, descriptor)) ready |= EpollOutput;
            return ready;
        }
        if (type == UserDescriptorTable.NetworkFlag)
        {
            if (!UserDescriptorTable.TryGetNetwork(process, descriptor, out int handle)) return EpollError;
            NetworkSocket* socket = NetworkSocketManager.Get(handle);
            if (socket == null) return EpollError;
            uint ready = 0;
            if (socket->ReceiveLength > socket->ReceiveOffset ||
                socket->State == NetworkSocketState.Listening && socket->PendingAcceptHandle >= 0)
                ready |= EpollInput;
            if (socket->State == NetworkSocketState.Open || socket->State == NetworkSocketState.Bound ||
                socket->State == NetworkSocketState.Established) ready |= EpollOutput;
            if (socket->State == NetworkSocketState.Error) ready |= EpollError;
            if (socket->State == NetworkSocketState.Closed || socket->State == NetworkSocketState.CloseWait)
                ready |= EpollHangup;
            return ready;
        }
        if (type == UserDescriptorTable.EventFlag &&
            UserDescriptorTable.TryGetSpecial(process, descriptor, type, out uint eventHandle))
            return PosixEventCounter.IsReadable((int)eventHandle) ? EpollInput | EpollOutput : EpollOutput;
        if ((type == UserDescriptorTable.PipeReadFlag || type == UserDescriptorTable.PipeWriteFlag) &&
            UserDescriptorTable.TryGetSpecial(process, descriptor, type, out uint pipeHandle))
        {
            uint ready = 0;
            if (type == UserDescriptorTable.PipeReadFlag && PosixPipeManager.IsReadable((int)pipeHandle)) ready |= EpollInput;
            if (type == UserDescriptorTable.PipeWriteFlag && PosixPipeManager.IsWritable((int)pipeHandle)) ready |= EpollOutput;
            return ready;
        }
        if (type == UserDescriptorTable.LocalSocketFlag &&
            UserDescriptorTable.TryGetSpecial(process, descriptor, type, out uint localHandle))
        {
            uint ready = 0;
            if (PosixLocalSocketManager.IsReadable((int)localHandle)) ready |= EpollInput;
            if (PosixLocalSocketManager.IsWritable((int)localHandle)) ready |= EpollOutput;
            return ready;
        }
        if (type == UserDescriptorTable.PseudoFileFlag &&
            UserDescriptorTable.TryGetSpecial(process, descriptor, type, out uint pseudoHandle))
        {
            uint ready = LinuxPseudoFileRuntime.IsReadable((int)pseudoHandle) ? EpollInput : 0U;
            if (LinuxPseudoFileRuntime.IsWritable((int)pseudoHandle)) ready |= EpollOutput;
            return ready;
        }
        if (type == UserDescriptorTable.SignalFlag &&
            UserDescriptorTable.TryGetSpecial(process, descriptor, type, out uint signalHandle))
            return LinuxSignalFileRuntime.IsReadable(process, (int)signalHandle) ? EpollInput : 0;
        if (type == UserDescriptorTable.TimerFlag &&
            UserDescriptorTable.TryGetSpecial(process, descriptor, type, out uint timerHandle))
            return LinuxTimerFileRuntime.IsReadable((int)timerHandle) ? EpollInput : 0;
        return EpollError;
    }

    private static void EnsureStorage()
    {
        if (s_objects == null)
        {
            s_objects = (EpollObject*)Kernel.AllocateKernelMemory((nuint)(MaximumObjects * sizeof(EpollObject)), 16);
            if (s_objects != null)
                for (int index = 0; index < MaximumObjects; index++) s_objects[index] = default;
        }
    }

    private static EpollObject* Get(int handle)
    {
        EnsureStorage();
        if (s_objects == null || handle < 0 || handle >= MaximumObjects || s_objects[handle].Used == 0) return null;
        return &s_objects[handle];
    }
}

internal static unsafe class ChromiumSurfaceManager
{
    internal const uint MaximumSurfaces = 8;
    internal const uint MaximumSurfaceBytes = 16U * 1024U * 1024U;
    private const uint PixelFormatBgra8888 = 1;

    [StructLayout(LayoutKind.Sequential)]
    private struct Surface
    {
        internal byte Used;
        internal byte Reserved0;
        internal ushort Reserved1;
        internal int OwnerProcessId;
        internal uint Width;
        internal uint Height;
        internal uint Stride;
        internal uint Format;
        internal ulong Address;
        internal ulong Length;
        internal uint Generation;
        internal uint DamageX;
        internal uint DamageY;
        internal uint DamageWidth;
        internal uint DamageHeight;
    }

    private static Surface* s_surfaces;

    internal static bool TryCopyLatestFrame(byte* destination, int capacity, out int width,
        out int height, out int stride, out uint generation)
    {
        width = height = stride = 0;
        generation = 0;
        if (destination == null || capacity <= 0) return false;
        EnsureStorage();
        if (s_surfaces == null) return false;
        Surface* selected = null;
        for (int index = 0; index < MaximumSurfaces; index++)
        {
            Surface* candidate = &s_surfaces[index];
            if (candidate->Used == 0 || candidate->Generation == 0 ||
                candidate->Length == 0 || candidate->Length > (ulong)capacity) continue;
            if (selected == null || candidate->Generation > selected->Generation) selected = candidate;
        }
        if (selected == null) return false;
        UserProcess* owner = ProtectedExecution.FindProcessById(selected->OwnerProcessId);
        if (owner == null || !UserMemoryAccess.CopyFromUser(owner, destination, selected->Address,
            (nuint)selected->Length)) return false;
        width = (int)selected->Width;
        height = (int)selected->Height;
        stride = (int)selected->Stride;
        generation = selected->Generation;
        return true;
    }

    internal static long Create(UserProcess* process, ulong widthValue, ulong heightValue,
        ulong formatValue, ulong descriptorPointer)
    {
        if (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.Graphics) ||
            !ChromiumSandboxManager.HasCapability(process, ProcessCapability.SharedMemory)) return -13;
        if (widthValue == 0 || heightValue == 0 || widthValue > 2048 || heightValue > 2048 ||
            formatValue != PixelFormatBgra8888) return -22;
        ulong stride = widthValue * 4UL;
        ulong length = stride * heightValue;
        if (length == 0 || length > MaximumSurfaceBytes) return -27;
        EnsureStorage();
        if (s_surfaces == null) return -12;
        int handle = -1;
        for (int index = 0; index < MaximumSurfaces; index++)
            if (s_surfaces[index].Used == 0) { handle = index; break; }
        if (handle < 0) return -24;
        long mapped = PosixMemoryManager.Mmap(process, 0, length, 3, 0x22,
            0xFFFFFFFFFFFFFFFFUL, 0);
        if (mapped < 0) return mapped;
        Surface* surface = &s_surfaces[handle];
        *surface = default;
        surface->Used = 1;
        surface->OwnerProcessId = process->ProcessId;
        surface->Width = (uint)widthValue;
        surface->Height = (uint)heightValue;
        surface->Stride = (uint)stride;
        surface->Format = (uint)formatValue;
        surface->Address = (ulong)mapped;
        surface->Length = length;
        ChromiumSurfaceDescriptor descriptor = default;
        descriptor.Handle = handle;
        descriptor.Width = surface->Width;
        descriptor.Height = surface->Height;
        descriptor.Stride = surface->Stride;
        descriptor.Format = surface->Format;
        descriptor.Address = surface->Address;
        descriptor.Length = surface->Length;
        if (!UserMemoryAccess.CopyToUser(process, descriptorPointer, &descriptor,
            (nuint)sizeof(ChromiumSurfaceDescriptor)))
        {
            PosixMemoryManager.Munmap(process, surface->Address, surface->Length);
            *surface = default;
            return -14;
        }
        return handle;
    }

    internal static long Submit(UserProcess* process, int handle, uint x, uint y, uint width, uint height)
    {
        if (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.Graphics)) return -13;
        Surface* surface = Get(handle);
        if (surface == null || process == null || surface->OwnerProcessId != process->ProcessId) return -9;
        if (!UserAddressSpaceManager.IsMapped(process, surface->Address, (nuint)surface->Length, true))
        {
            *surface = default;
            return -14;
        }
        if (width == 0 || height == 0 || x >= surface->Width || y >= surface->Height ||
            width > surface->Width - x || height > surface->Height - y) return -22;
        surface->DamageX = x;
        surface->DamageY = y;
        surface->DamageWidth = width;
        surface->DamageHeight = height;
        surface->Generation++;
        return surface->Generation;
    }

    internal static long Destroy(UserProcess* process, int handle)
    {
        Surface* surface = Get(handle);
        if (surface == null || process == null || surface->OwnerProcessId != process->ProcessId) return -9;
        bool revoked = UserAddressSpaceManager.RevokeRange(process, surface->Address, surface->Length, true);
        *surface = default;
        return revoked ? 0 : -5;
    }

    internal static void ReleaseProcess(UserProcess* process)
    {
        if (process == null) return;
        EnsureStorage();
        if (s_surfaces == null) return;
        for (int index = 0; index < MaximumSurfaces; index++)
        {
            Surface* surface = &s_surfaces[index];
            if (surface->Used == 0 || surface->OwnerProcessId != process->ProcessId) continue;
            UserAddressSpaceManager.RevokeRange(process, surface->Address, surface->Length, true);
            *surface = default;
        }
    }

    private static void EnsureStorage()
    {
        if (s_surfaces == null)
        {
            s_surfaces = (Surface*)Kernel.AllocateKernelMemory((nuint)(MaximumSurfaces * sizeof(Surface)), 16);
            if (s_surfaces != null)
                for (int index = 0; index < MaximumSurfaces; index++) s_surfaces[index] = default;
        }
    }

    private static Surface* Get(int handle)
    {
        EnsureStorage();
        if (s_surfaces == null || handle < 0 || handle >= MaximumSurfaces || s_surfaces[handle].Used == 0) return null;
        return &s_surfaces[handle];
    }
}

internal static unsafe class ChromiumFontBroker
{
    internal static long QueryBuiltin(UserProcess* process, ulong destination, ulong capacity)
    {
        if (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.FontAccess)) return -13;
        if (capacity < (ulong)sizeof(ChromiumFontMatch)) return -28;
        ChromiumFontMatch* match = stackalloc ChromiumFontMatch[1];
        *match = default;
        match->Backend = 1;
        match->PixelWidth = 6;
        match->PixelHeight = 9;
        match->Ascent = 8;
        match->Descent = 1;
        match->FirstGlyph = 32;
        match->LastGlyph = 126;
        match->SupportsShaping = 0;
        byte* name = stackalloc byte[19]
        {
            (byte)'D',(byte)'e',(byte)'f',(byte)'e',(byte)'n',(byte)'d',(byte)'e',(byte)'r',(byte)' ',
            (byte)'S',(byte)'a',(byte)'n',(byte)'s',(byte)' ',(byte)'M',(byte)'o',(byte)'n',(byte)'o',0
        };
        for (int index = 0; index < 19; index++) match->Family[index] = name[index];
        return UserMemoryAccess.CopyToUser(process, destination, match, (nuint)sizeof(ChromiumFontMatch))
            ? sizeof(ChromiumFontMatch) : -14;
    }

    internal static long RasterBuiltin(UserProcess* process, ulong codePoint, ulong destination, ulong capacity)
    {
        if (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.FontAccess)) return -13;
        if (codePoint < 32 || codePoint > 126) return -22;
        if (capacity < 9) return -28;
        ulong glyph = Kernel.GetBuiltinGlyph((byte)codePoint);
        byte* rows = stackalloc byte[9];
        rows[0] = 0;
        rows[8] = 0;
        for (int row = 0; row < 7; row++)
            rows[row + 1] = (byte)(((glyph >> (row * 5)) & 0x1FUL) << 1);
        return UserMemoryAccess.CopyToUser(process, destination, rows, 9) ? 9 : -14;
    }
}

internal static unsafe class ChromiumTlsBroker
{
    internal static bool ProviderReady => ChromiumTlsRuntime.ProviderReady;
    internal static bool RefreshProviderAvailability() => ChromiumTlsRuntime.RefreshAvailability();

    internal static bool RegisterProvider(UserProcess* process)
    {
        return process != null && process->SandboxRole == ChromiumProcessRole.TlsService &&
            ChromiumTlsRuntime.ProviderReady;
    }

    internal static long QueryStatus(UserProcess* process, ulong destination, ulong capacity)
    {
        if (capacity < (ulong)sizeof(ChromiumTlsStatus)) return -28;
        ChromiumTlsStatus status = default;
        status.ProviderReady = ProviderReady ? 1U : 0U;
        status.MinimumVersion = ProviderReady ? 0x0304U : 0U;
        status.MaximumVersion = ProviderReady ? 0x0304U : 0U;
        status.CertificateValidation = ProviderReady ? 1U : 0U;
        status.SecureRandomReady = CryptographicEntropy.Ready ? 1U : 0U;
        return UserMemoryAccess.CopyToUser(process, destination, &status, (nuint)sizeof(ChromiumTlsStatus))
            ? sizeof(ChromiumTlsStatus) : -14;
    }

    internal static long Open(UserProcess* process, ulong hostPointer, ulong hostLength,
        ulong port, ulong options)
    {
        _ = hostPointer;
        _ = hostLength;
        _ = port;
        _ = options;
        if (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.Network) ||
            !ChromiumSandboxManager.HasCapability(process, ProcessCapability.Tls)) return -13;
        // Stateful TLS descriptors remain broker-only. One-shot verified HTTPS fetches
        // are exposed through ChromiumTlsRuntime and never fall back to plaintext.
        return ProviderReady ? -95 : -38;
    }
}

internal static unsafe class PosixCompatibility
{
    private const ulong ArchSetFs = 0x1002;
    private const ulong ArchGetFs = 0x1003;

    internal static long Read(UserProcess* process, ulong descriptor, ulong buffer, ulong length)
    {
        int fd = (int)descriptor;
        if (fd == 0) return -11;
        byte type = UserDescriptorTable.GetType(process, fd);
        if (type == UserDescriptorTable.RegularFileFlag)
            return PosixRegularFileManager.Read(process, fd, buffer, length);
        if (type == UserDescriptorTable.NetworkFlag)
        {
            if (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.Network)) return -13;
            return UserSocketApi.Receive(process, descriptor, buffer, length);
        }
        if (type == UserDescriptorTable.PipeReadFlag) return PosixPipeManager.Read(process, fd, buffer, length);
        if (type == UserDescriptorTable.LocalSocketFlag) return PosixLocalSocketManager.Read(process, fd, buffer, length);
        if (type == UserDescriptorTable.EventFlag) return PosixEventCounter.Read(process, fd, buffer, length);
        if (type == UserDescriptorTable.PseudoFileFlag) return LinuxPseudoFileRuntime.Read(process, fd, buffer, length);
        if (type == UserDescriptorTable.SignalFlag) return LinuxSignalFileRuntime.Read(process, fd, buffer, length);
        if (type == UserDescriptorTable.TimerFlag) return LinuxTimerFileRuntime.Read(process, fd, buffer, length);
        return -9;
    }

    internal static long Write(UserProcess* process, ulong descriptor, ulong buffer, ulong length)
    {
        int fd = (int)descriptor;
        if (fd == 1 || fd == 2)
        {
            if (length > 4096) return -7;
            if (!UserAddressSpaceManager.IsMapped(process, buffer, (nuint)length, false)) return -14;
            for (ulong index = 0; index < length; index++) Kernel.ConsoleWriteByte(*(byte*)(buffer + index));
            return (long)length;
        }
        byte type = UserDescriptorTable.GetType(process, fd);
        if (type == UserDescriptorTable.RegularFileFlag)
            return PosixRegularFileManager.Write(process, fd, buffer, length);
        if (type == UserDescriptorTable.NetworkFlag)
        {
            if (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.Network)) return -13;
            return UserSocketApi.Send(process, descriptor, buffer, length);
        }
        if (type == UserDescriptorTable.PipeWriteFlag) return PosixPipeManager.Write(process, fd, buffer, length);
        if (type == UserDescriptorTable.LocalSocketFlag) return PosixLocalSocketManager.Write(process, fd, buffer, length);
        if (type == UserDescriptorTable.EventFlag) return PosixEventCounter.Write(process, fd, buffer, length);
        if (type == UserDescriptorTable.PseudoFileFlag) return LinuxPseudoFileRuntime.Write(process, fd, buffer, length);
        return -9;
    }

    internal static long Exit(UserProcess* process, ulong code)
    {
        process->ExitCode = (byte)code;
        process->State = UserProcessState.Exited;
        UserDescriptorTable.CloseAll(process);
        ChromiumCompatibilityRuntime.ReleaseProcess(process);
        IpcManager.CloseProcessPorts(process->ProcessId);
        return process->ExitCode;
    }

    internal static long Time(UserProcess* process, ulong destination)
    {
        if (!TryReadRealtimeSeconds(out long seconds)) return -5;
        if (destination != 0 &&
            !UserMemoryAccess.CopyToUser(process, destination, &seconds, (nuint)sizeof(long))) return -14;
        return seconds;
    }

    internal static long ClockGettime(UserProcess* process, ulong clockId, ulong destination)
    {
        if (clockId != 0 && clockId != 1 && clockId != 4 && clockId != 7) return -22;
        PosixTimespec value = default;
        if (clockId == 0)
        {
            if (!TryReadRealtimeSeconds(out value.Seconds)) return -5;
            value.Nanoseconds = 0;
        }
        else
        {
            ulong milliseconds = Kernel.ClockTicks * 10UL;
            value.Seconds = (long)(milliseconds / 1000UL);
            value.Nanoseconds = (long)((milliseconds % 1000UL) * 1000000UL);
        }
        return UserMemoryAccess.CopyToUser(process, destination, &value, (nuint)sizeof(PosixTimespec)) ? 0 : -14;
    }

    internal static long ClockGetres(UserProcess* process, ulong clockId, ulong destination)
    {
        if (clockId != 0 && clockId != 1 && clockId != 4 && clockId != 7) return -22;
        if (destination == 0) return 0;
        PosixTimespec value = default;
        value.Nanoseconds = 10000000L;
        return UserMemoryAccess.CopyToUser(process, destination, &value, (nuint)sizeof(PosixTimespec)) ? 0 : -14;
    }

    internal static long GetTimeOfDay(UserProcess* process, ulong destination)
    {
        if (destination == 0) return 0;
        if (!TryReadRealtimeSeconds(out long seconds)) return -5;
        long* value = stackalloc long[2];
        value[0] = seconds;
        value[1] = 0;
        return UserMemoryAccess.CopyToUser(process, destination, value, 16) ? 0 : -14;
    }

    internal static long Nanosleep(UserProcess* process, ulong requestPointer, ulong remainderPointer)
    {
        PosixTimespec request;
        if (!UserMemoryAccess.CopyFromUser(process, &request, requestPointer, (nuint)sizeof(PosixTimespec))) return -14;
        if (request.Seconds < 0 || request.Nanoseconds < 0 || request.Nanoseconds >= 1000000000L ||
            request.Seconds > 600) return -22;
        ulong milliseconds = (ulong)request.Seconds * 1000UL + (ulong)(request.Nanoseconds + 999999L) / 1000000UL;
        if (milliseconds == 0) return 0;
        ulong ticks = (milliseconds + 9UL) / 10UL;
        Kernel.EnableInterrupts();
        Kernel.SleepKernelThread(ticks == 0 ? 1 : ticks);
        Kernel.DisableInterrupts();
        if (remainderPointer != 0)
        {
            PosixTimespec zero = default;
            if (!UserMemoryAccess.CopyToUser(process, remainderPointer, &zero, (nuint)sizeof(PosixTimespec))) return -14;
        }
        return 0;
    }

    internal static long ArchPrctl(UserProcess* process, ulong code, ulong address)
    {
        if (code == ArchSetFs) return UserThreadRuntime.SetFsBase(process, address);
        if (code == ArchGetFs)
        {
            ulong value = UserThreadRuntime.GetCurrentFsBase(process);
            return UserMemoryAccess.CopyToUser(process, address, &value, 8) ? 0 : -14;
        }
        return -22;
    }

    internal static long Futex(UserProcess* process, ulong address, ulong operation, ulong expected,
        ulong timeoutPointer, ulong value3, ulong bitSetArgument)
    {
        const ulong FutexPrivateFlag = 128;
        const ulong FutexClockRealtime = 256;
        const ulong FutexWait = 0;
        const ulong FutexWake = 1;
        const ulong FutexWaitBitset = 9;
        const ulong FutexWakeBitset = 10;
        ulong command = operation & 0x7FUL;
        ulong flags = operation & ~(0x7FUL);
        if ((flags & ~(FutexPrivateFlag | FutexClockRealtime)) != 0) return -38;
        if ((address & 3UL) != 0) return -22;
        if (command == FutexWake || command == FutexWakeBitset)
        {
            int maximum = expected > int.MaxValue ? int.MaxValue : (int)expected;
            uint bitSet = command == FutexWakeBitset ? (uint)value3 : 0xFFFFFFFFU;
            if (bitSet == 0) return -22;
            return UserFutexManager.Wake(process, address, maximum, bitSet);
        }
        if (command != FutexWait && command != FutexWaitBitset) return -38;
        uint waitBitSet = command == FutexWaitBitset ? (uint)bitSetArgument : 0xFFFFFFFFU;
        return UserFutexManager.Wait(process, address, (uint)expected, timeoutPointer,
            waitBitSet, command == FutexWaitBitset);
    }

    internal static long Uname(UserProcess* process, ulong destination)
    {
        byte* value = stackalloc byte[390];
        for (int index = 0; index < 390; index++) value[index] = 0;
        WriteField(value + 0, "Fusion OS");
        WriteField(value + 65, "defender");
        WriteField(value + 130, "0.44-retained-ui-chromium-browser");
        WriteField(value + 195, "Fusion OS POSIX personality");
        WriteField(value + 260, "x86_64");
        WriteField(value + 325, "localdomain");
        return UserMemoryAccess.CopyToUser(process, destination, value, 390) ? 0 : -14;
    }

    internal static long GetCwd(UserProcess* process, ulong destination, ulong capacity)
    {
        return LinuxProcessRuntime.GetWorkingDirectory(process, destination, capacity);
    }

    internal static long Fcntl(UserProcess* process, int descriptor, ulong command, ulong argument)
    {
        if (descriptor < 0 || descriptor >= UserDescriptorTable.DescriptorCount ||
            UserDescriptorTable.GetType(process, descriptor) == 0 && descriptor > 2) return -9;
        if (command == 0)
            return UserDescriptorTable.Duplicate(process, descriptor, (int)argument, -1, false, false);
        if (command == 1030)
            return UserDescriptorTable.Duplicate(process, descriptor, (int)argument, -1, true, false);
        if (command == 1) return UserDescriptorTable.GetDescriptorFlags(process, descriptor);
        if (command == 2)
            return UserDescriptorTable.SetDescriptorFlags(process, descriptor, argument) ? 0 : -22;
        if (command == 3) return UserDescriptorTable.GetOpenFlags(process, descriptor);
        if (command == 4)
        {
            return UserDescriptorTable.SetOpenFlags(process, descriptor, (ushort)(argument & 0xFFFFUL)) ? 0 : -9;
        }
        return -22;
    }

    internal static long Prlimit64(UserProcess* process, ulong processId, ulong resource,
        ulong newLimitPointer, ulong oldLimitPointer)
    {
        if (process == null || (processId != 0 && processId != (ulong)process->ProcessId)) return -3;
        if (newLimitPointer != 0) return -1;
        ulong current;
        ulong maximum;
        if (resource == 7) { current = UserDescriptorTable.DescriptorCount; maximum = UserDescriptorTable.DescriptorCount; }
        else if (resource == 3) { current = 64UL * 1024UL; maximum = 64UL * 1024UL; }
        else if (resource == 9) { current = 64UL * 1024UL * 1024UL; maximum = current; }
        else return -22;
        if (oldLimitPointer != 0)
        {
            ulong* limits = stackalloc ulong[2];
            limits[0] = current;
            limits[1] = maximum;
            if (!UserMemoryAccess.CopyToUser(process, oldLimitPointer, limits, 16)) return -14;
        }
        return 0;
    }

    internal static long SchedGetAffinity(UserProcess* process, ulong size, ulong destination)
    {
        if (size == 0) return -22;
        ulong mask = 1;
        nuint copy = size < 8 ? (nuint)size : 8;
        return UserMemoryAccess.CopyToUser(process, destination, &mask, copy) ? (long)copy : -14;
    }

    private static bool TryReadRealtimeSeconds(out long seconds)
    {
        seconds = 0;
        if (!RtcClock.Read(out int year, out int month, out int day, out int hour,
            out int minute, out int second)) return false;
        if (year < 1970 || year > 9999) return false;
        seconds = UnixSeconds(year, month, day, hour, minute, second);
        return seconds >= 0;
    }

    private static long UnixSeconds(int year, int month, int day, int hour, int minute, int second)
    {
        long days = 0;
        for (int current = 1970; current < year; current++) days += IsLeapYear(current) ? 366 : 365;
        int* monthDays = stackalloc int[12] { 31,28,31,30,31,30,31,31,30,31,30,31 };
        if (IsLeapYear(year)) monthDays[1] = 29;
        for (int current = 1; current < month; current++) days += monthDays[current - 1];
        days += day - 1;
        return days * 86400L + hour * 3600L + minute * 60L + second;
    }

    private static bool IsLeapYear(int year)
    {
        return year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    }

    private static void WriteField(byte* destination, string text)
    {
        fixed (char* characters = text)
        {
            int length = text.Length;
            if (length > 64) length = 64;
            for (int index = 0; index < length; index++) destination[index] = (byte)characters[index];
        }
    }
}
