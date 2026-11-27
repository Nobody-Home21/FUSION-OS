using System;
using System.Runtime.InteropServices;

internal enum BrowserBrokerState : int
{
    Disabled = 0,
    Disconnected = 1,
    Connecting = 2,
    Authenticating = 3,
    Ready = 4,
    Navigating = 5,
    Failed = 6
}

internal enum BrowserBrokerError : int
{
    None = 0,
    ConfigurationMissing = 1,
    ConfigurationInvalid = 2,
    NetworkUnavailable = 3,
    ConnectionFailed = 4,
    AuthenticationFailed = 5,
    ProtocolError = 6,
    NavigationTimeout = 7,
    HostBrowserFailed = 8,
    FrameDecodeFailed = 9,
    ConnectionLost = 10
}

internal enum BrowserBrokerMessageType : ushort
{
    Hello = 1,
    HelloAck = 2,
    Navigate = 3,
    Resize = 4,
    Input = 5,
    FramePng = 6,
    LoadState = 7,
    Title = 8,
    Url = 9,
    Error = 10,
    Heartbeat = 11,
    HeartbeatAck = 12,
    Stop = 13,
    Reload = 14,
    Back = 15,
    Forward = 16,
    DownloadStarted = 17,
    DownloadProgress = 18,
    DownloadCompleted = 19,
    DownloadFailed = 20,
    Cancel = 21
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal struct BrowserBrokerInputRecord
{
    internal uint Type;
    internal int X;
    internal int Y;
    internal int DeltaX;
    internal int DeltaY;
    internal uint KeyCode;
    internal uint UnicodeCodePoint;
    internal uint Buttons;
    internal uint Modifiers;
    internal uint Width;
    internal uint Height;
}

// Host-browser transport for DefenderOS. The stock Windows Headless Shell runs
// under the host OS sandbox. DefenderOS owns its window chrome and exchanges
// bounded, authenticated messages through QEMU guestfwd.
internal static unsafe class ChromiumContentShellRuntime
{
    private const uint ProtocolMagic = 0x31524244U; // "DBR1"
    private const ushort ProtocolVersion = 1;
    private const int HeaderBytes = 20;
    private const int ConfigCapacity = 1024;
    private const int TokenCapacity = 96;
    private const int UrlCapacity = BrowserSessionRuntime.UrlCapacity;
    private const int TitleCapacity = BrowserSessionRuntime.TitleCapacity;
    private const int MaximumFramePayload = 8 * 1024 * 1024;
    private const int MaximumDimension = 2048;
    private const int FrameBufferBytes = MaximumDimension * MaximumDimension * 4;
    private const int InputCapacity = 256;
    private const ulong NavigationTimeoutTicks = 4500;
    private const ulong ReconnectDelayTicks = 200;
    private const ulong HeartbeatIntervalTicks = 500;
    private const ulong HeartbeatFailureTicks = 1500;

    private static byte* s_token;
    private static byte* s_pendingUrl;
    private static byte* s_effectiveUrl;
    private static byte* s_title;
    private static byte* s_payload;
    private static byte* s_frame0;
    private static byte* s_frame1;
    private static BrowserBrokerInputRecord* s_inputs;
    private static int s_tokenLength;
    private static int s_pendingUrlLength;
    private static int s_effectiveUrlLength;
    private static int s_titleLength;
    private static uint s_hostAddress;
    private static ushort s_hostPort;
    private static int s_socket = -1;
    private static int s_worker = -1;
    private static bool s_schedulerLease;
    private static int s_inputHead;
    private static int s_inputTail;
    private static int s_inputCount;
    private static int s_headerRead;
    private static int s_payloadRead;
    private static int s_expectedPayload;
    private static uint s_messageRequest;
    private static BrowserBrokerMessageType s_messageType;
    private static uint s_nextRequest = 1;
    private static volatile uint s_pendingRequest;
    private static volatile uint s_sentRequest;
    private static volatile uint s_completedRequest;
    private static int s_navigationSucceeded;
    private static ulong s_navigationDeadline;
    private static ulong s_nextConnectTick;
    private static ulong s_lastReceiveTick;
    private static ulong s_lastHeartbeatTick;
    private static volatile int s_initialized;
    private static volatile int s_configured;
    private static volatile int s_state;
    private static volatile int s_error;
    private static volatile int s_activeFrame;
    private static volatile int s_frameGeneration;
    private static int s_frameWidth0;
    private static int s_frameHeight0;
    private static int s_frameStride0;
    private static int s_frameWidth1;
    private static int s_frameHeight1;
    private static int s_frameStride1;
    private static int s_viewWidth = 1024;
    private static int s_viewHeight = 640;
    private static SpinLock s_requestLock;
    private static SpinLock s_inputLock;
    private static SpinLock s_identityLock;
    private static byte* s_header;

    internal static bool PayloadPresent
    {
        get
        {
            if (s_initialized == 0) Initialize();
            return s_configured != 0;
        }
    }

    internal static bool EngineReady => s_state == (int)BrowserBrokerState.Ready ||
        s_state == (int)BrowserBrokerState.Navigating;
    internal static bool FontShapingReady => EngineReady;
    internal static bool LaunchInProgress => s_state == (int)BrowserBrokerState.Connecting ||
        s_state == (int)BrowserBrokerState.Authenticating ||
        s_state == (int)BrowserBrokerState.Navigating;
    internal static bool StartupFailed => s_state == (int)BrowserBrokerState.Failed;
    internal static DefenderCompatibilityLaunchResult LastLaunchResult =>
        s_error == (int)BrowserBrokerError.ConfigurationMissing ||
        s_error == (int)BrowserBrokerError.ConfigurationInvalid
            ? DefenderCompatibilityLaunchResult.InvalidImage
            : s_error == (int)BrowserBrokerError.NetworkUnavailable ||
              s_error == (int)BrowserBrokerError.ConnectionFailed ||
              s_error == (int)BrowserBrokerError.ConnectionLost
                ? DefenderCompatibilityLaunchResult.ProviderUnavailable
                : s_error == (int)BrowserBrokerError.AuthenticationFailed
                    ? DefenderCompatibilityLaunchResult.IsolationFailure
                    : s_error == (int)BrowserBrokerError.None
                        ? DefenderCompatibilityLaunchResult.Success
                        : DefenderCompatibilityLaunchResult.LaunchFailure;
    internal static BrowserBrokerError LastBrokerError => (BrowserBrokerError)s_error;
    internal static BrowserBrokerState State => (BrowserBrokerState)s_state;
    internal static byte* EffectiveUrl => s_effectiveUrl;
    internal static int EffectiveUrlLength => s_effectiveUrlLength;
    internal static byte* PageTitle => s_title;
    internal static int PageTitleLength => s_titleLength;

    internal static void Initialize()
    {
        if (s_initialized != 0) return;
        s_initialized = 1;
        s_state = (int)BrowserBrokerState.Disabled;
        s_error = (int)BrowserBrokerError.None;
        s_token = (byte*)Kernel.AllocateKernelMemory(TokenCapacity, 16);
        s_pendingUrl = (byte*)Kernel.AllocateKernelMemory(UrlCapacity, 16);
        s_effectiveUrl = (byte*)Kernel.AllocateKernelMemory(UrlCapacity, 16);
        s_title = (byte*)Kernel.AllocateKernelMemory(TitleCapacity, 16);
        s_payload = (byte*)Kernel.AllocateKernelMemory(MaximumFramePayload, 64);
        s_frame0 = (byte*)Kernel.AllocateKernelMemory(FrameBufferBytes, 64);
        s_frame1 = (byte*)Kernel.AllocateKernelMemory(FrameBufferBytes, 64);
        s_inputs = (BrowserBrokerInputRecord*)Kernel.AllocateKernelMemory(
            (nuint)(InputCapacity * sizeof(BrowserBrokerInputRecord)), 16);
        s_header = (byte*)Kernel.AllocateKernelMemory(HeaderBytes, 16);
        if (s_token == null || s_pendingUrl == null || s_effectiveUrl == null ||
            s_title == null || s_payload == null || s_frame0 == null || s_frame1 == null ||
            s_inputs == null || s_header == null)
        {
            Fail(BrowserBrokerError.ConfigurationInvalid, "BRW-090 BROKER_MEMORY_UNAVAILABLE");
            return;
        }
        Zero(s_token, TokenCapacity);
        Zero(s_pendingUrl, UrlCapacity);
        Zero(s_effectiveUrl, UrlCapacity);
        Zero(s_title, TitleCapacity);
        Zero((byte*)s_inputs, InputCapacity * sizeof(BrowserBrokerInputRecord));
        if (!LoadConfiguration())
        {
            if (s_error == (int)BrowserBrokerError.None)
                Fail(BrowserBrokerError.ConfigurationMissing, "BRW-001 BROKER_CONFIGURATION_MISSING");
            return;
        }
        s_configured = 1;
        s_state = (int)BrowserBrokerState.Disconnected;
        s_nextConnectTick = 0;
        // DefenderOS browser transport revision: scheduler-lease-v1
        // Browser navigation and broker transport are kernel workers. Acquire a
        // persistent service-scheduler lease before creating the transport
        // worker so both workers can run after the desktop's clock-only boot.
        if (!Kernel.BeginNativeServiceSchedulerSession())
        {
            Fail(BrowserBrokerError.ConfigurationInvalid, "BRW-092 BROKER_SCHEDULER_UNAVAILABLE");
            return;
        }
        s_schedulerLease = true;
        s_worker = Kernel.CreateKernelWorker(&TransportWorker, null, 1);
        if (s_worker < 0)
        {
            Kernel.EndNativeServiceSchedulerSession();
            s_schedulerLease = false;
            Fail(BrowserBrokerError.ConfigurationInvalid, "BRW-091 BROKER_WORKER_UNAVAILABLE");
            return;
        }
        BrowserRuntimeDiagnostics.Record("BRW-000 BROKER_CONFIGURED");
    }

    internal static bool Navigate(byte* url, int urlLength)
    {
        if (s_initialized == 0) Initialize();
        if (s_configured == 0 || url == null || urlLength <= 0 || urlLength >= UrlCapacity)
            return false;

        uint request;
        s_requestLock.Enter();
        request = NextRequest();
        Copy(s_pendingUrl, UrlCapacity, url, urlLength, out s_pendingUrlLength);
        s_pendingRequest = request;
        s_navigationSucceeded = 0;
        s_navigationDeadline = Kernel.ClockTicks + NavigationTimeoutTicks;
        s_requestLock.Exit();

        // Navigation runs on BrowserSessionRuntime's dedicated worker. Waiting
        // here never blocks desktop paint/input; the broker transport owns a
        // separate worker and completes the request asynchronously.
        while (Kernel.ClockTicks < s_navigationDeadline)
        {
            if (s_completedRequest == request)
                return s_navigationSucceeded != 0;
            if (s_state == (int)BrowserBrokerState.Failed && s_error != (int)BrowserBrokerError.None)
                return false;
            Kernel.SleepKernelThread(1);
        }

        if (s_completedRequest != request)
        {
            s_error = (int)BrowserBrokerError.NavigationTimeout;
            BrowserRuntimeDiagnostics.Record("BRW-011 NAVIGATION_TIMEOUT");
            s_requestLock.Enter();
            if (s_pendingRequest == request) s_pendingRequest = 0;
            s_requestLock.Exit();
            s_completedRequest = request;
            s_navigationSucceeded = 0;
            return false;
        }
        return s_navigationSucceeded != 0;
    }

    internal static void Deactivate()
    {
        if (s_initialized == 0 || !s_schedulerLease) return;
        s_requestLock.Enter();
        s_pendingRequest = 0;
        s_requestLock.Exit();
        if (s_socket >= 0) SendMessage(BrowserBrokerMessageType.Stop, 0, null, 0, 0);
        Disconnect(BrowserBrokerError.None, null);
    }

    internal static void Poll()
    {
        // The dedicated broker worker owns transport and decoding. Poll remains
        // intentionally nonblocking and exists for the desktop task contract.
    }

    internal static bool TryGetFrame(out byte* data, out int width, out int height, out int stride)
    {
        data = null;
        width = height = stride = 0;
        int generation = s_frameGeneration;
        if (generation <= 0) return false;
        int active = s_activeFrame;
        if (active == 0)
        {
            data = s_frame0;
            width = s_frameWidth0;
            height = s_frameHeight0;
            stride = s_frameStride0;
        }
        else
        {
            data = s_frame1;
            width = s_frameWidth1;
            height = s_frameHeight1;
            stride = s_frameStride1;
        }
        return data != null && width > 0 && height > 0 && stride >= width * 4;
    }

    internal static bool EnqueueEvent(ChromiumPlatformEventType type, int x, int y,
        int deltaX, int deltaY, uint keyCode, uint unicodeCodePoint, uint buttons,
        uint modifiers, uint width, uint height)
    {
        if (s_initialized == 0) Initialize();
        if (s_configured == 0 || type == ChromiumPlatformEventType.None) return false;
        s_inputLock.Enter();
        if (s_inputCount >= InputCapacity)
        {
            if (type == ChromiumPlatformEventType.MouseMove && s_inputCount > 0)
            {
                int previous = s_inputTail == 0 ? InputCapacity - 1 : s_inputTail - 1;
                if (s_inputs[previous].Type == (uint)ChromiumPlatformEventType.MouseMove)
                {
                    s_inputs[previous].X = x;
                    s_inputs[previous].Y = y;
                    s_inputLock.Exit();
                    return true;
                }
            }
            s_inputLock.Exit();
            return false;
        }
        BrowserBrokerInputRecord* record = &s_inputs[s_inputTail];
        *record = default;
        record->Type = (uint)type;
        record->X = x;
        record->Y = y;
        record->DeltaX = deltaX;
        record->DeltaY = deltaY;
        record->KeyCode = keyCode;
        record->UnicodeCodePoint = unicodeCodePoint;
        record->Buttons = buttons;
        record->Modifiers = modifiers;
        record->Width = width;
        record->Height = height;
        s_inputTail = (s_inputTail + 1) % InputCapacity;
        s_inputCount++;
        s_inputLock.Exit();
        return true;
    }

    [UnmanagedCallersOnly]
    private static void TransportWorker(void* context)
    {
        _ = context;
        while (true)
        {
            if (s_configured == 0)
            {
                Kernel.SleepKernelThread(25);
                continue;
            }
            if (s_socket < 0)
            {
                if (Kernel.ClockTicks < s_nextConnectTick || !NetworkStack.IsConfigured)
                {
                    if (!NetworkStack.IsConfigured) s_error = (int)BrowserBrokerError.NetworkUnavailable;
                    Kernel.SleepKernelThread(5);
                    continue;
                }
                ConnectAndAuthenticate();
                Kernel.SleepKernelThread(1);
                continue;
            }

            SendPendingNavigation();
            DrainInputQueue();
            ReceiveTransport();
            MaintainHeartbeat();
            CheckNavigationDeadline();
            Kernel.SleepKernelThread(1);
        }
    }

    private static void ConnectAndAuthenticate()
    {
        s_state = (int)BrowserBrokerState.Connecting;
        s_error = (int)BrowserBrokerError.None;
        int socket = NetworkSocketManager.Open(NetworkSocketType.Stream, 6);
        if (socket < 0 || !NetworkSocketManager.Connect(socket, s_hostAddress, s_hostPort, 300))
        {
            if (socket >= 0) NetworkSocketManager.Close(socket);
            s_socket = -1;
            s_state = (int)BrowserBrokerState.Disconnected;
            s_error = (int)BrowserBrokerError.ConnectionFailed;
            s_nextConnectTick = Kernel.ClockTicks + ReconnectDelayTicks;
            BrowserRuntimeDiagnostics.Record("BRW-006 BROKER_CONNECT_FAILED");
            return;
        }
        NetworkSocketManager.SetTimeout(socket, true, 5);
        NetworkSocketManager.SetTimeout(socket, false, 100);
        s_socket = socket;
        s_headerRead = s_payloadRead = s_expectedPayload = 0;
        s_lastReceiveTick = Kernel.ClockTicks;
        s_lastHeartbeatTick = Kernel.ClockTicks;
        s_state = (int)BrowserBrokerState.Authenticating;
        if (!SendMessage(BrowserBrokerMessageType.Hello, 0, s_token, s_tokenLength, 0))
        {
            Disconnect(BrowserBrokerError.ConnectionFailed, "BRW-006 BROKER_HELLO_SEND_FAILED");
            return;
        }
        BrowserRuntimeDiagnostics.Record("BRW-005 BROKER_AUTHENTICATING");
    }

    private static void SendPendingNavigation()
    {
        if (s_state != (int)BrowserBrokerState.Ready && s_state != (int)BrowserBrokerState.Navigating)
            return;
        uint request;
        int length;
        s_requestLock.Enter();
        request = s_pendingRequest;
        length = s_pendingUrlLength;
        if (request == 0 || request == s_completedRequest || request == s_sentRequest)
        {
            s_requestLock.Exit();
            return;
        }
        byte* localUrl = stackalloc byte[UrlCapacity];
        Copy(localUrl, UrlCapacity, s_pendingUrl, length, out length);
        s_requestLock.Exit();
        if (!SendMessage(BrowserBrokerMessageType.Navigate, request, localUrl, length, 0))
        {
            Disconnect(BrowserBrokerError.ConnectionLost, "BRW-007 BROKER_NAVIGATE_SEND_FAILED");
            return;
        }
        s_sentRequest = request;
        s_state = (int)BrowserBrokerState.Navigating;
        BrowserRuntimeDiagnostics.Record("BRW-010 NAVIGATION_STARTED");
    }

    private static void DrainInputQueue()
    {
        if (s_state != (int)BrowserBrokerState.Ready && s_state != (int)BrowserBrokerState.Navigating)
            return;
        byte* payload = stackalloc byte[44];
        for (int count = 0; count < 16; count++)
        {
            BrowserBrokerInputRecord record = default;
            bool available = false;
            s_inputLock.Enter();
            if (s_inputCount > 0)
            {
                record = s_inputs[s_inputHead];
                s_inputHead = (s_inputHead + 1) % InputCapacity;
                s_inputCount--;
                available = true;
            }
            s_inputLock.Exit();
            if (!available) break;
            Write32(payload, 0, record.Type);
            Write32(payload, 4, (uint)record.X);
            Write32(payload, 8, (uint)record.Y);
            Write32(payload, 12, (uint)record.DeltaX);
            Write32(payload, 16, (uint)record.DeltaY);
            Write32(payload, 20, record.KeyCode);
            Write32(payload, 24, record.UnicodeCodePoint);
            Write32(payload, 28, record.Buttons);
            Write32(payload, 32, record.Modifiers);
            Write32(payload, 36, record.Width);
            Write32(payload, 40, record.Height);
            if (!SendMessage(BrowserBrokerMessageType.Input, 0, payload, 44, 0))
            {
                Disconnect(BrowserBrokerError.ConnectionLost, "BRW-007 BROKER_INPUT_SEND_FAILED");
                return;
            }
        }
    }

    private static void ReceiveTransport()
    {
        if (s_socket < 0) return;
        if (s_headerRead < HeaderBytes)
        {
            int read = NetworkSocketManager.Receive(s_socket, s_header + s_headerRead,
                HeaderBytes - s_headerRead, 1);
            if (read == 0)
            {
                Disconnect(BrowserBrokerError.ConnectionLost, "BRW-007 BROKER_CONNECTION_CLOSED");
                return;
            }
            if (read < 0)
            {
                if (read != -11) Disconnect(BrowserBrokerError.ConnectionLost, "BRW-007 BROKER_HEADER_READ_FAILED");
                return;
            }
            s_headerRead += read;
            s_lastReceiveTick = Kernel.ClockTicks;
            if (s_headerRead < HeaderBytes) return;
            if (Read32(s_header, 0) != ProtocolMagic || Read16(s_header, 4) != ProtocolVersion)
            {
                Disconnect(BrowserBrokerError.ProtocolError, "BRW-009 BROKER_PROTOCOL_HEADER_INVALID");
                return;
            }
            s_messageType = (BrowserBrokerMessageType)Read16(s_header, 6);
            s_messageRequest = Read32(s_header, 8);
            uint payloadBytes = Read32(s_header, 12);
            if (payloadBytes > MaximumFramePayload)
            {
                Disconnect(BrowserBrokerError.ProtocolError, "BRW-009 BROKER_PAYLOAD_TOO_LARGE");
                return;
            }
            s_expectedPayload = (int)payloadBytes;
            s_payloadRead = 0;
        }
        if (s_payloadRead < s_expectedPayload)
        {
            int read = NetworkSocketManager.Receive(s_socket, s_payload + s_payloadRead,
                s_expectedPayload - s_payloadRead, 1);
            if (read == 0)
            {
                Disconnect(BrowserBrokerError.ConnectionLost, "BRW-007 BROKER_CONNECTION_CLOSED");
                return;
            }
            if (read < 0)
            {
                if (read != -11) Disconnect(BrowserBrokerError.ConnectionLost, "BRW-007 BROKER_PAYLOAD_READ_FAILED");
                return;
            }
            s_payloadRead += read;
            s_lastReceiveTick = Kernel.ClockTicks;
            if (s_payloadRead < s_expectedPayload) return;
        }
        HandleMessage(s_messageType, s_messageRequest, s_payload, s_expectedPayload);
        s_headerRead = s_payloadRead = s_expectedPayload = 0;
    }

    private static void HandleMessage(BrowserBrokerMessageType type, uint request,
        byte* payload, int length)
    {
        switch (type)
        {
            case BrowserBrokerMessageType.HelloAck:
                if (length < 4 || Read32(payload, 0) != 1)
                {
                    Disconnect(BrowserBrokerError.AuthenticationFailed, "BRW-008 BROKER_AUTHENTICATION_FAILED");
                    return;
                }
                s_state = (int)BrowserBrokerState.Ready;
                s_error = (int)BrowserBrokerError.None;
                BrowserRuntimeDiagnostics.Record("BRW-004 BROKER_READY");
                SendResize();
                break;
            case BrowserBrokerMessageType.FramePng:
                if (length < 12) { ProtocolFailure(); return; }
                DecodeFrame(payload + 12, length - 12, (int)Read32(payload, 0),
                    (int)Read32(payload, 4), Read32(payload, 8));
                break;
            case BrowserBrokerMessageType.LoadState:
                if (length < 12) { ProtocolFailure(); return; }
                int state = (int)Read32(payload, 0);
                int success = (int)Read32(payload, 4);
                uint generation = Read32(payload, 8);
                if (generation != 0 && request != 0)
                {
                    if (state == 2 || state == 3)
                    {
                        s_navigationSucceeded = state == 2 && success != 0 ? 1 : 0;
                        s_completedRequest = request;
                        s_state = (int)BrowserBrokerState.Ready;
                        if (s_navigationSucceeded != 0)
                        {
                            s_error = (int)BrowserBrokerError.None;
                            BrowserRuntimeDiagnostics.Record("BRW-012 NAVIGATION_COMPLETED");
                        }
                        else
                        {
                            s_error = (int)BrowserBrokerError.HostBrowserFailed;
                            BrowserRuntimeDiagnostics.Record("BRW-013 NAVIGATION_FAILED");
                        }
                    }
                    else if (state == 1) s_state = (int)BrowserBrokerState.Navigating;
                }
                break;
            case BrowserBrokerMessageType.Title:
                UpdateIdentity(false, payload, length);
                break;
            case BrowserBrokerMessageType.Url:
                UpdateIdentity(true, payload, length);
                break;
            case BrowserBrokerMessageType.Error:
                s_error = (int)BrowserBrokerError.HostBrowserFailed;
                s_state = (int)BrowserBrokerState.Ready;
                if (request != 0)
                {
                    s_navigationSucceeded = 0;
                    s_completedRequest = request;
                }
                BrowserRuntimeDiagnostics.Record("BRW-014 HOST_BROWSER_ERROR");
                break;
            case BrowserBrokerMessageType.Heartbeat:
                SendMessage(BrowserBrokerMessageType.HeartbeatAck, 0, null, 0, 0);
                break;
            case BrowserBrokerMessageType.HeartbeatAck:
                break;
            case BrowserBrokerMessageType.DownloadStarted:
                BrowserRuntimeDiagnostics.Record("BRW-020 DOWNLOAD_STARTED");
                break;
            case BrowserBrokerMessageType.DownloadCompleted:
                BrowserRuntimeDiagnostics.Record("BRW-021 DOWNLOAD_COMPLETED");
                break;
            case BrowserBrokerMessageType.DownloadFailed:
                BrowserRuntimeDiagnostics.Record("BRW-022 DOWNLOAD_FAILED");
                break;
        }
    }

    private static void DecodeFrame(byte* png, int pngLength, int declaredWidth,
        int declaredHeight, uint generation)
    {
        if (png == null || pngLength <= 0 || declaredWidth <= 0 || declaredHeight <= 0 ||
            declaredWidth > MaximumDimension || declaredHeight > MaximumDimension) return;
        int inactive = s_activeFrame == 0 ? 1 : 0;
        byte* target = inactive == 0 ? s_frame0 : s_frame1;
        if (!ChromiumPngRuntime.TryDecode(png, pngLength, target, FrameBufferBytes,
            out int width, out int height, out int stride))
        {
            s_error = (int)BrowserBrokerError.FrameDecodeFailed;
            BrowserRuntimeDiagnostics.Record("BRW-015 FRAME_DECODE_FAILED");
            return;
        }
        if (width != declaredWidth || height != declaredHeight) return;
        if (inactive == 0)
        {
            s_frameWidth0 = width; s_frameHeight0 = height; s_frameStride0 = stride;
        }
        else
        {
            s_frameWidth1 = width; s_frameHeight1 = height; s_frameStride1 = stride;
        }
        s_activeFrame = inactive;
        s_frameGeneration = generation == 0 ? s_frameGeneration + 1 : (int)generation;
        BrowserSessionRuntime.SignalDisplayChange();
    }

    private static void UpdateIdentity(bool url, byte* value, int length)
    {
        if (value == null || length <= 0) return;
        s_identityLock.Enter();
        if (url) Copy(s_effectiveUrl, UrlCapacity, value, length, out s_effectiveUrlLength);
        else Copy(s_title, TitleCapacity, value, length, out s_titleLength);
        s_identityLock.Exit();
        BrowserSessionRuntime.SignalDisplayChange();
    }

    private static void MaintainHeartbeat()
    {
        if (s_socket < 0) return;
        ulong now = Kernel.ClockTicks;
        if (now - s_lastReceiveTick >= HeartbeatFailureTicks)
        {
            Disconnect(BrowserBrokerError.ConnectionLost, "BRW-007 BROKER_HEARTBEAT_TIMEOUT");
            return;
        }
        if (now - s_lastHeartbeatTick >= HeartbeatIntervalTicks)
        {
            if (!SendMessage(BrowserBrokerMessageType.Heartbeat, 0, null, 0, 0))
            {
                Disconnect(BrowserBrokerError.ConnectionLost, "BRW-007 BROKER_HEARTBEAT_SEND_FAILED");
                return;
            }
            s_lastHeartbeatTick = now;
        }
    }

    private static void CheckNavigationDeadline()
    {
        uint request = s_pendingRequest;
        if (request == 0 || request == s_completedRequest || s_navigationDeadline == 0) return;
        if (Kernel.ClockTicks < s_navigationDeadline) return;
        SendMessage(BrowserBrokerMessageType.Cancel, request, null, 0, 0);
        s_navigationSucceeded = 0;
        s_completedRequest = request;
        s_error = (int)BrowserBrokerError.NavigationTimeout;
        // A page timeout is request-scoped, not a broker startup failure. Keep
        // the authenticated transport available so the user can navigate again.
        s_state = (int)BrowserBrokerState.Ready;
        BrowserRuntimeDiagnostics.Record("BRW-011 NAVIGATION_TIMEOUT");
    }

    private static void SendResize()
    {
        byte* payload = stackalloc byte[8];
        Write32(payload, 0, (uint)s_viewWidth);
        Write32(payload, 4, (uint)s_viewHeight);
        SendMessage(BrowserBrokerMessageType.Resize, 0, payload, 8, 0);
    }

    private static bool SendMessage(BrowserBrokerMessageType type, uint request,
        byte* payload, int length, uint flags)
    {
        if (s_socket < 0 || length < 0 || length > MaximumFramePayload) return false;
        byte* header = stackalloc byte[HeaderBytes];
        Write32(header, 0, ProtocolMagic);
        Write16(header, 4, ProtocolVersion);
        Write16(header, 6, (ushort)type);
        Write32(header, 8, request);
        Write32(header, 12, (uint)length);
        Write32(header, 16, flags);
        if (!SendAll(header, HeaderBytes)) return false;
        return length == 0 || SendAll(payload, length);
    }

    private static bool SendAll(byte* data, int length)
    {
        int offset = 0;
        ushort maximum = NetworkSocketManager.GetMaximumSegmentSize(s_socket);
        if (maximum == 0) maximum = 1200;
        while (offset < length)
        {
            int chunk = length - offset;
            if (chunk > maximum) chunk = maximum;
            int sent = NetworkSocketManager.SendBlocking(s_socket, data + offset, chunk, 100);
            if (sent <= 0) return false;
            offset += sent;
        }
        return true;
    }

    private static void Disconnect(BrowserBrokerError error, string diagnostic)
    {
        int socket = s_socket;
        s_socket = -1;
        if (socket >= 0) NetworkSocketManager.Close(socket);
        s_headerRead = s_payloadRead = s_expectedPayload = 0;
        s_frameGeneration = 0;
        s_activeFrame = 0;
        s_sentRequest = 0;
        s_state = error == BrowserBrokerError.AuthenticationFailed ||
            error == BrowserBrokerError.ProtocolError ||
            error == BrowserBrokerError.ConfigurationInvalid
            ? (int)BrowserBrokerState.Failed
            : (int)BrowserBrokerState.Disconnected;
        s_error = (int)error;
        s_nextConnectTick = Kernel.ClockTicks + ReconnectDelayTicks;
        if (diagnostic != null) BrowserRuntimeDiagnostics.Record(diagnostic);
    }

    private static void ProtocolFailure() =>
        Disconnect(BrowserBrokerError.ProtocolError, "BRW-009 BROKER_PROTOCOL_ERROR");

    private static void Fail(BrowserBrokerError error, string diagnostic)
    {
        s_error = (int)error;
        s_state = (int)BrowserBrokerState.Failed;
        BrowserRuntimeDiagnostics.Record(diagnostic);
    }

    private static bool LoadConfiguration()
    {
        byte* path = stackalloc byte[64];
        int pathLength = CopyLiteral(path, 64, "SYSTEM/BROWSER/BROKER.CFG");
        byte* config = stackalloc byte[ConfigCapacity];
        if (!StorageStack.ReadFile(path, pathLength, config, ConfigCapacity - 1, out int read) || read <= 0)
        {
            s_error = (int)BrowserBrokerError.ConfigurationMissing;
            return false;
        }
        config[read] = 0;
        if (!StartsWith(config, read, "DEFENDER-BROWSER-BROKER-V1"))
        {
            s_error = (int)BrowserBrokerError.ConfigurationInvalid;
            return false;
        }
        byte* host = stackalloc byte[16];
        byte* port = stackalloc byte[8];
        byte* maximumFrame = stackalloc byte[16];
        byte* navigationTimeout = stackalloc byte[16];
        int hostLength = ReadValue(config, read, "HOST=", host, 16);
        int portLength = ReadValue(config, read, "PORT=", port, 8);
        int frameLength = ReadValue(config, read, "MAX_FRAME_BYTES=", maximumFrame, 16);
        int timeoutLength = ReadValue(config, read, "NAVIGATION_TIMEOUT_TICKS=", navigationTimeout, 16);
        s_tokenLength = ReadValue(config, read, "TOKEN=", s_token, TokenCapacity);
        if (hostLength <= 0 || portLength <= 0 || frameLength <= 0 || timeoutLength <= 0 ||
            s_tokenLength < 32 ||
            !NetworkStack.TryParseAddress(host, hostLength, out s_hostAddress) ||
            !ParsePort(port, portLength, out s_hostPort) ||
            !ParseUnsigned(maximumFrame, frameLength, out uint maximumFrameBytes) ||
            !ParseUnsigned(navigationTimeout, timeoutLength, out uint navigationTimeoutTicks) ||
            maximumFrameBytes != MaximumFramePayload || navigationTimeoutTicks != NavigationTimeoutTicks)
        {
            s_error = (int)BrowserBrokerError.ConfigurationInvalid;
            return false;
        }
        return true;
    }

    private static int ReadValue(byte* config, int length, string key, byte* destination, int capacity)
    {
        if (config == null || destination == null || capacity <= 1 || key == null) return 0;
        fixed (char* characters = key)
        {
            int keyLength = key.Length;
            for (int index = 0; index + keyLength < length; index++)
            {
                bool atLineStart = index == 0 || config[index - 1] == (byte)'\n';
                if (!atLineStart) continue;
                bool match = true;
                for (int keyIndex = 0; keyIndex < keyLength; keyIndex++)
                    if (config[index + keyIndex] != (byte)characters[keyIndex]) { match = false; break; }
                if (!match) continue;
                int source = index + keyLength;
                int copied = 0;
                while (source < length && copied < capacity - 1 &&
                    config[source] != (byte)'\r' && config[source] != (byte)'\n')
                    destination[copied++] = config[source++];
                destination[copied] = 0;
                return copied;
            }
        }
        return 0;
    }

    private static bool ParsePort(byte* text, int length, out ushort port)
    {
        port = 0;
        if (!ParseUnsigned(text, length, out uint value) || value == 0 ||
            value > ushort.MaxValue) return false;
        port = (ushort)value;
        return true;
    }

    private static bool ParseUnsigned(byte* text, int length, out uint value)
    {
        value = 0;
        if (text == null || length <= 0 || length > 10) return false;
        for (int index = 0; index < length; index++)
        {
            byte current = text[index];
            if (current < (byte)'0' || current > (byte)'9') return false;
            uint digit = (uint)(current - (byte)'0');
            if (value > (uint.MaxValue - digit) / 10U) return false;
            value = value * 10U + digit;
        }
        return true;
    }

    private static uint NextRequest()
    {
        uint value = s_nextRequest++;
        if (value == 0) value = s_nextRequest++;
        return value;
    }

    private static bool StartsWith(byte* value, int length, string prefix)
    {
        if (value == null || prefix == null) return false;
        fixed (char* characters = prefix)
        {
            if (prefix.Length > length) return false;
            for (int index = 0; index < prefix.Length; index++)
                if (value[index] != (byte)characters[index]) return false;
            return true;
        }
    }

    private static int CopyLiteral(byte* destination, int capacity, string value)
    {
        if (destination == null || capacity <= 0 || value == null) return 0;
        fixed (char* characters = value)
        {
            int length = value.Length;
            if (length >= capacity) length = capacity - 1;
            for (int index = 0; index < length; index++) destination[index] = (byte)characters[index];
            destination[length] = 0;
            return length;
        }
    }

    private static void Copy(byte* destination, int capacity, byte* source, int length, out int copied)
    {
        copied = 0;
        if (destination == null || source == null || capacity <= 0 || length <= 0) return;
        if (length >= capacity) length = capacity - 1;
        for (int index = 0; index < length; index++) destination[index] = source[index];
        destination[length] = 0;
        copied = length;
    }

    private static void Zero(byte* data, int length)
    {
        if (data == null || length <= 0) return;
        for (int index = 0; index < length; index++) data[index] = 0;
    }

    private static ushort Read16(byte* data, int offset) =>
        (ushort)(data[offset] | data[offset + 1] << 8);
    private static uint Read32(byte* data, int offset) =>
        (uint)(data[offset] | data[offset + 1] << 8 | data[offset + 2] << 16 | data[offset + 3] << 24);
    private static void Write16(byte* data, int offset, ushort value)
    {
        data[offset] = (byte)value;
        data[offset + 1] = (byte)(value >> 8);
    }
    private static void Write32(byte* data, int offset, uint value)
    {
        data[offset] = (byte)value;
        data[offset + 1] = (byte)(value >> 8);
        data[offset + 2] = (byte)(value >> 16);
        data[offset + 3] = (byte)(value >> 24);
    }
}

internal static unsafe class BrowserRuntimeDiagnostics
{
    private const int BufferCapacity = 4096;
    private static byte* s_buffer;
    private static int s_position;
    private static uint s_sequence;
    private static SpinLock s_lock;

    internal static void Record(string code)
    {
        if (code == null) return;
        if (s_buffer == null)
            s_buffer = (byte*)Kernel.AllocateKernelMemory(BufferCapacity, 16);
        if (s_buffer == null) return;
        s_lock.Enter();
        if (s_position > BufferCapacity - 256) s_position = 0;
        AppendUnsigned(++s_sequence);
        AppendByte((byte)' ');
        AppendUnsigned((uint)Kernel.ClockTicks);
        AppendByte((byte)' ');
        fixed (char* characters = code)
        {
            for (int index = 0; index < code.Length && s_position < BufferCapacity - 2; index++)
            {
                char current = characters[index];
                s_buffer[s_position++] = current < 128 ? (byte)current : (byte)'?';
            }
        }
        AppendByte((byte)'\r');
        AppendByte((byte)'\n');
        byte* logs = stackalloc byte[32];
        int logsLength = CopyLiteral(logs, 32, "SYSTEM/LOGS");
        StorageOperationResult directory = StorageStack.CreateDirectory(logs, logsLength);
        if (directory == StorageOperationResult.Success || directory == StorageOperationResult.DestinationExists)
        {
            byte* path = stackalloc byte[64];
            int pathLength = CopyLiteral(path, 64, "SYSTEM/LOGS/BROWSER.LOG");
            StorageStack.CreateFile(path, pathLength, s_buffer, s_position, true);
        }
        s_lock.Exit();
        SystemLogManager.Log(SystemLogLevel.Information, "browser", code);
    }

    private static void AppendUnsigned(uint value)
    {
        byte* temporary = stackalloc byte[16];
        int count = 0;
        do
        {
            temporary[count++] = (byte)('0' + value % 10U);
            value /= 10U;
        } while (value != 0 && count < 16);
        for (int index = count - 1; index >= 0; index--) AppendByte(temporary[index]);
    }

    private static void AppendByte(byte value)
    {
        if (s_position < BufferCapacity) s_buffer[s_position++] = value;
    }

    private static int CopyLiteral(byte* destination, int capacity, string value)
    {
        if (destination == null || capacity <= 0 || value == null) return 0;
        fixed (char* characters = value)
        {
            int length = value.Length;
            if (length >= capacity) length = capacity - 1;
            for (int index = 0; index < length; index++) destination[index] = (byte)characters[index];
            destination[length] = 0;
            return length;
        }
    }
}
