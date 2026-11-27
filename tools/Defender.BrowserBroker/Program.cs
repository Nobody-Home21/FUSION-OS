using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Defender.BrowserBroker;

internal enum MessageType : ushort
{
    Hello = 1, HelloAck = 2, Navigate = 3, Resize = 4, Input = 5,
    FramePng = 6, LoadState = 7, Title = 8, Url = 9, Error = 10,
    Heartbeat = 11, HeartbeatAck = 12, Stop = 13, Reload = 14,
    Back = 15, Forward = 16, DownloadStarted = 17,
    DownloadProgress = 18, DownloadCompleted = 19, DownloadFailed = 20,
    Cancel = 21
}

internal enum PlatformEventType : uint
{
    None = 0, MouseMove = 1, MouseDown = 2, MouseUp = 3, MouseWheel = 4,
    KeyDown = 5, KeyUp = 6, Text = 7, Focus = 8, Close = 9, Resize = 10
}

internal sealed record Options(
    string ListenAddress,
    int Port,
    string Token,
    string ChromePath,
    string UserDataDirectory,
    string DownloadDirectory,
    string LogPath,
    int Width,
    int Height);

internal static class Program
{
    private const uint Magic = 0x31524244;
    private const ushort Version = 1;
    private const int HeaderBytes = 20;
    private const int MaximumPayload = 8 * 1024 * 1024;

    public static async Task<int> Main(string[] args)
    {
        try
        {
            Options options = ParseOptions(args);
            Directory.CreateDirectory(Path.GetDirectoryName(options.LogPath)!);
            Directory.CreateDirectory(options.UserDataDirectory);
            Directory.CreateDirectory(options.DownloadDirectory);
            using BrokerLog log = new(options.LogPath);
            log.Write("BROKER-START", $"listen={options.ListenAddress}:{options.Port} chrome={options.ChromePath}");

            IPAddress address = IPAddress.Parse(options.ListenAddress);
            TcpListener listener = new(address, options.Port);
            listener.Start(1);
            log.Write("BROKER-READY", "listener active");

            using CancellationTokenSource shutdown = new();
            Console.CancelKeyPress += (_, eventArgs) =>
            {
                eventArgs.Cancel = true;
                shutdown.Cancel();
            };

            while (!shutdown.IsCancellationRequested)
            {
                TcpClient client = await listener.AcceptTcpClientAsync(shutdown.Token).ConfigureAwait(false);
                client.NoDelay = true;
                log.Write("GUEST-CONNECT", client.Client.RemoteEndPoint?.ToString() ?? "unknown");
                try
                {
                    await ServeGuestAsync(client, options, log, shutdown.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { }
                catch (Exception ex)
                {
                    log.Write("GUEST-FAIL", ex.ToString());
                }
                finally
                {
                    client.Dispose();
                }
            }
            listener.Stop();
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ex);
            return 1;
        }
    }

    private static async Task ServeGuestAsync(TcpClient tcp, Options options, BrokerLog log, CancellationToken shutdown)
    {
        await using NetworkStream stream = tcp.GetStream();
        using CancellationTokenSource sessionCancellation = CancellationTokenSource.CreateLinkedTokenSource(shutdown);
        SemaphoreSlim writeLock = new(1, 1);
        BrokerMessage hello = await ReadMessageAsync(stream, sessionCancellation.Token).ConfigureAwait(false);
        if (hello.Type != MessageType.Hello || !ValidateToken(hello.Payload, options.Token))
        {
            await WriteMessageAsync(stream, writeLock, MessageType.HelloAck, 0,
                UInt32Payload(0), sessionCancellation.Token).ConfigureAwait(false);
            log.Write("AUTH-FAIL", "guest token rejected");
            return;
        }
        await WriteMessageAsync(stream, writeLock, MessageType.HelloAck, 0,
            UInt32Payload(1), sessionCancellation.Token).ConfigureAwait(false);
        log.Write("AUTH-OK", "guest authenticated");

        await using BrowserController browser = await BrowserController.StartAsync(options, log,
            async (type, request, payload, token) =>
                await WriteMessageAsync(stream, writeLock, type, request, payload, token).ConfigureAwait(false),
            sessionCancellation.Token).ConfigureAwait(false);

        Task frameLoop = RunFrameLoopAsync(browser, stream, writeLock, log, sessionCancellation.Token);
        try
        {
            while (!sessionCancellation.IsCancellationRequested)
            {
                BrokerMessage message = await ReadMessageAsync(stream, sessionCancellation.Token).ConfigureAwait(false);
                switch (message.Type)
                {
                    case MessageType.Navigate:
                        string url = DecodeText(message.Payload, 4096);
                        await browser.NavigateAsync(url, message.RequestId, sessionCancellation.Token).ConfigureAwait(false);
                        break;
                    case MessageType.Resize:
                        if (message.Payload.Length != 8) throw new InvalidDataException("Invalid resize message.");
                        await browser.ResizeAsync(BinaryPrimitives.ReadInt32LittleEndian(message.Payload.AsSpan(0, 4)),
                            BinaryPrimitives.ReadInt32LittleEndian(message.Payload.AsSpan(4, 4)),
                            sessionCancellation.Token).ConfigureAwait(false);
                        break;
                    case MessageType.Input:
                        await browser.DispatchInputAsync(message.Payload, sessionCancellation.Token).ConfigureAwait(false);
                        break;
                    case MessageType.Reload:
                        await browser.ReloadAsync(message.RequestId, sessionCancellation.Token).ConfigureAwait(false);
                        break;
                    case MessageType.Back:
                        await browser.HistoryAsync(false, message.RequestId, sessionCancellation.Token).ConfigureAwait(false);
                        break;
                    case MessageType.Forward:
                        await browser.HistoryAsync(true, message.RequestId, sessionCancellation.Token).ConfigureAwait(false);
                        break;
                    case MessageType.Cancel:
                        await browser.StopAsync(message.RequestId, sessionCancellation.Token).ConfigureAwait(false);
                        break;
                    case MessageType.Heartbeat:
                        await WriteMessageAsync(stream, writeLock, MessageType.HeartbeatAck, 0,
                            Array.Empty<byte>(), sessionCancellation.Token).ConfigureAwait(false);
                        break;
                    case MessageType.Stop:
                        sessionCancellation.Cancel();
                        break;
                    default:
                        throw new InvalidDataException($"Unsupported guest message: {message.Type}");
                }
            }
        }
        finally
        {
            sessionCancellation.Cancel();
            try { await frameLoop.ConfigureAwait(false); } catch { }
        }
    }

    private static async Task RunFrameLoopAsync(BrowserController browser, NetworkStream stream,
        SemaphoreSlim writeLock, BrokerLog log, CancellationToken cancellationToken)
    {
        uint generation = 0;
        byte[]? previousDigest = null;
        bool oversizedFrameLogged = false;
        while (!cancellationToken.IsCancellationRequested)
        {
            int delay = browser.Loading ? 85 : 180;
            await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
            if (!browser.Ready) continue;
            try
            {
                byte[]? png = await browser.CaptureFrameAsync(cancellationToken).ConfigureAwait(false);
                if (png is null || png.Length == 0) continue;
                if (png.Length > MaximumPayload - 12)
                {
                    if (!oversizedFrameLogged)
                    {
                        log.Write("FRAME-OVERSIZE", $"bytes={png.Length} limit={MaximumPayload - 12}");
                        oversizedFrameLogged = true;
                    }
                    continue;
                }
                oversizedFrameLogged = false;
                byte[] digest = SHA256.HashData(png);
                if (previousDigest is not null &&
                    CryptographicOperations.FixedTimeEquals(previousDigest, digest)) continue;
                previousDigest = digest;
                generation++;
                byte[] payload = new byte[12 + png.Length];
                BinaryPrimitives.WriteInt32LittleEndian(payload.AsSpan(0, 4), browser.Width);
                BinaryPrimitives.WriteInt32LittleEndian(payload.AsSpan(4, 4), browser.Height);
                BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(8, 4), generation);
                Buffer.BlockCopy(png, 0, payload, 12, png.Length);
                await WriteMessageAsync(stream, writeLock, MessageType.FramePng, 0,
                    payload, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                log.Write("FRAME-FAIL", ex.Message);
                await Task.Delay(500, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private static async Task<BrokerMessage> ReadMessageAsync(Stream stream, CancellationToken token)
    {
        byte[] header = new byte[HeaderBytes];
        await ReadExactAsync(stream, header, token).ConfigureAwait(false);
        if (BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(0, 4)) != Magic ||
            BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(4, 2)) != Version)
            throw new InvalidDataException("Invalid broker protocol header.");
        MessageType type = (MessageType)BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(6, 2));
        uint request = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(8, 4));
        int length = checked((int)BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(12, 4)));
        uint flags = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(16, 4));
        if (length < 0 || length > MaximumPayload) throw new InvalidDataException("Broker payload limit exceeded.");
        byte[] payload = new byte[length];
        if (length != 0) await ReadExactAsync(stream, payload, token).ConfigureAwait(false);
        return new(type, request, flags, payload);
    }

    private static async Task WriteMessageAsync(Stream stream, SemaphoreSlim writeLock,
        MessageType type, uint requestId, byte[] payload, CancellationToken token, uint flags = 0)
    {
        if (payload.Length > MaximumPayload) throw new InvalidDataException("Broker payload limit exceeded.");
        byte[] header = new byte[HeaderBytes];
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(0, 4), Magic);
        BinaryPrimitives.WriteUInt16LittleEndian(header.AsSpan(4, 2), Version);
        BinaryPrimitives.WriteUInt16LittleEndian(header.AsSpan(6, 2), (ushort)type);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(8, 4), requestId);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(12, 4), (uint)payload.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(16, 4), flags);
        await writeLock.WaitAsync(token).ConfigureAwait(false);
        try
        {
            await stream.WriteAsync(header, token).ConfigureAwait(false);
            if (payload.Length != 0) await stream.WriteAsync(payload, token).ConfigureAwait(false);
            await stream.FlushAsync(token).ConfigureAwait(false);
        }
        finally { writeLock.Release(); }
    }

    private static async Task ReadExactAsync(Stream stream, byte[] buffer, CancellationToken token)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset), token).ConfigureAwait(false);
            if (read == 0) throw new EndOfStreamException("Guest connection closed.");
            offset += read;
        }
    }

    private static bool ValidateToken(byte[] supplied, string expected)
    {
        byte[] expectedBytes = Encoding.ASCII.GetBytes(expected);
        return supplied.Length == expectedBytes.Length &&
            CryptographicOperations.FixedTimeEquals(supplied, expectedBytes);
    }

    private static string DecodeText(byte[] payload, int maximum)
    {
        if (payload.Length == 0 || payload.Length > maximum) throw new InvalidDataException("Invalid text payload.");
        string value = Encoding.UTF8.GetString(payload);
        if (value.IndexOf('\0') >= 0) throw new InvalidDataException("NUL in text payload.");
        return value;
    }

    private static byte[] UInt32Payload(uint value)
    {
        byte[] payload = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(payload, value);
        return payload;
    }

    private static Options ParseOptions(string[] args)
    {
        const string tokenVariable = "DEFENDER_BROWSER_BROKER_TOKEN";
        string? environmentToken = Environment.GetEnvironmentVariable(tokenVariable);
        try
        {
            Dictionary<string, string> values = new(StringComparer.OrdinalIgnoreCase);
            for (int index = 0; index < args.Length; index++)
            {
                string key = args[index];
                if (!key.StartsWith("--", StringComparison.Ordinal) || index + 1 >= args.Length)
                    throw new ArgumentException($"Invalid argument: {key}");
                values[key[2..]] = args[++index];
            }
            if (!values.ContainsKey("token") && !string.IsNullOrWhiteSpace(environmentToken))
                values["token"] = environmentToken;

            string Required(string name) => values.TryGetValue(name, out string? value) && !string.IsNullOrWhiteSpace(value)
                ? value
                : throw new ArgumentException(name == "token"
                    ? $"Missing --token or {tokenVariable}."
                    : $"Missing --{name}.");
            string listen = values.TryGetValue("listen", out string? l) ? l : "127.0.0.1";
            if (!IPAddress.TryParse(listen, out IPAddress? listenAddress) || !IPAddress.IsLoopback(listenAddress))
                throw new ArgumentException("--listen must be an explicit loopback address.");
            listen = listenAddress.ToString();
            int port = values.TryGetValue("port", out string? p) && int.TryParse(p, out int parsedPort) ? parsedPort : 7331;
            int width = values.TryGetValue("width", out string? w) && int.TryParse(w, out int parsedWidth) ? parsedWidth : 1024;
            int height = values.TryGetValue("height", out string? h) && int.TryParse(h, out int parsedHeight) ? parsedHeight : 640;
            if (port is < 1 or > 65535 || width is < 320 or > 2048 || height is < 240 or > 2048)
                throw new ArgumentOutOfRangeException(nameof(args));
            string chrome = Path.GetFullPath(Required("chrome"));
            if (!File.Exists(chrome)) throw new FileNotFoundException("Chrome Headless Shell executable not found.", chrome);
            string token = Required("token");
            if (token.Length != 64 || token.Any(character => !Uri.IsHexDigit(character)))
                throw new ArgumentException("Broker token must contain exactly 64 hexadecimal characters.");
            return new(listen, port, token, chrome,
                Path.GetFullPath(Required("profile")), Path.GetFullPath(Required("downloads")),
                Path.GetFullPath(Required("log")), width, height);
        }
        finally
        {
            Environment.SetEnvironmentVariable(tokenVariable, null);
        }
    }

    private readonly record struct BrokerMessage(MessageType Type, uint RequestId, uint Flags, byte[] Payload);
}

internal sealed class BrowserController : IAsyncDisposable
{
    private readonly BrokerLog _log;
    private readonly Func<MessageType, uint, byte[], CancellationToken, Task> _send;
    private readonly Process _process;
    private readonly CdpConnection _cdp;
    private readonly string _sessionId;
    private readonly SemaphoreSlim _captureLock = new(1, 1);
    private uint _currentRequest;
    private int _width;
    private int _height;
    private volatile bool _loading;
    private volatile bool _ready;

    private BrowserController(Options options, BrokerLog log,
        Func<MessageType, uint, byte[], CancellationToken, Task> send,
        Process process, CdpConnection cdp, string sessionId)
    {
        _log = log; _send = send; _process = process;
        _cdp = cdp; _sessionId = sessionId; _width = options.Width; _height = options.Height;
    }

    internal bool Loading => _loading;
    internal bool Ready => _ready && !_process.HasExited;
    internal int Width => _width;
    internal int Height => _height;

    internal static async Task<BrowserController> StartAsync(Options options, BrokerLog log,
        Func<MessageType, uint, byte[], CancellationToken, Task> send, CancellationToken token)
    {
        string devToolsActivePort = Path.Combine(options.UserDataDirectory, "DevToolsActivePort");
        try { File.Delete(devToolsActivePort); } catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        ProcessStartInfo start = new()
        {
            FileName = options.ChromePath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardError = true,
            RedirectStandardOutput = true,
            WorkingDirectory = Path.GetDirectoryName(options.ChromePath)!
        };
        start.ArgumentList.Add("--remote-debugging-port=0");
        start.ArgumentList.Add("--remote-debugging-address=127.0.0.1");
        start.ArgumentList.Add("--remote-allow-origins=http://127.0.0.1");
        start.ArgumentList.Add("--headless");
        start.ArgumentList.Add("--disable-dev-shm-usage");
        start.ArgumentList.Add("--no-first-run");
        start.ArgumentList.Add("--no-default-browser-check");
        start.ArgumentList.Add("--disable-background-networking");
        start.ArgumentList.Add("--disable-component-update");
        start.ArgumentList.Add("--disable-sync");
        start.ArgumentList.Add("--disable-breakpad");
        start.ArgumentList.Add("--disable-crash-reporter");
        start.ArgumentList.Add("--enable-features=NetworkService");
        start.ArgumentList.Add($"--user-data-dir={options.UserDataDirectory}");
        start.ArgumentList.Add("about:blank");
        Process process = Process.Start(start) ?? throw new InvalidOperationException("Chrome process could not be created.");
        CdpConnection? cdp = null;
        _ = DrainProcessStreamAsync(process.StandardError, log, "CHROME-STDERR", token);
        _ = DrainProcessStreamAsync(process.StandardOutput, log, "CHROME-STDOUT", token);
        try
        {
            Uri browserWebSocket = await WaitForDevToolsAsync(devToolsActivePort, process, token).ConfigureAwait(false);
            cdp = await CdpConnection.ConnectAsync(browserWebSocket, log, token).ConfigureAwait(false);
            string targetId = await GetOrCreatePageTargetAsync(cdp, token).ConfigureAwait(false);
            JsonElement attached = await cdp.SendAsync("Target.attachToTarget", new { targetId, flatten = true }, null, token).ConfigureAwait(false);
            string sessionId = attached.GetProperty("sessionId").GetString()!;
            BrowserController controller = new(options, log, send, process, cdp, sessionId);
            cdp.EventReceived += controller.OnEventAsync;
            await cdp.SendAsync("Page.enable", new { }, sessionId, token).ConfigureAwait(false);
            await cdp.SendAsync("Runtime.enable", new { }, sessionId, token).ConfigureAwait(false);
            await cdp.SendAsync("Browser.setDownloadBehavior", new
            {
                behavior = "allow",
                downloadPath = options.DownloadDirectory,
                eventsEnabled = true
            }, null, token).ConfigureAwait(false);
            await controller.ResizeAsync(options.Width, options.Height, token).ConfigureAwait(false);
            controller._ready = true;
            log.Write("CHROME-READY", browserWebSocket.ToString());
            return controller;
        }
        catch
        {
            if (cdp is not null) await cdp.DisposeAsync().ConfigureAwait(false);
            if (!process.HasExited)
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                try { await process.WaitForExitAsync().ConfigureAwait(false); } catch { }
            }
            process.Dispose();
            throw;
        }
    }


    private static async Task<string> GetOrCreatePageTargetAsync(CdpConnection cdp,
        CancellationToken token)
    {
        JsonElement targets = await cdp.SendAsync("Target.getTargets", new { }, null, token).ConfigureAwait(false);
        if (targets.TryGetProperty("targetInfos", out JsonElement infos) &&
            infos.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement info in infos.EnumerateArray())
            {
                string type = info.TryGetProperty("type", out JsonElement typeElement)
                    ? typeElement.GetString() ?? string.Empty : string.Empty;
                string targetId = info.TryGetProperty("targetId", out JsonElement idElement)
                    ? idElement.GetString() ?? string.Empty : string.Empty;
                if (type == "page" && targetId.Length != 0) return targetId;
            }
        }
        JsonElement created = await cdp.SendAsync("Target.createTarget", new { url = "about:blank" },
            null, token).ConfigureAwait(false);
        return created.GetProperty("targetId").GetString()
            ?? throw new InvalidOperationException("Chrome did not return a page target id.");
    }

    private static async Task DrainProcessStreamAsync(StreamReader reader, BrokerLog log,
        string code, CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested)
            {
                string? line = await reader.ReadLineAsync().ConfigureAwait(false);
                if (line is null) break;
                if (!string.IsNullOrWhiteSpace(line)) log.Write(code, line);
            }
        }
        catch (ObjectDisposedException) { }
        catch (IOException ex) { log.Write(code + "-FAIL", ex.Message); }
    }

    internal async Task NavigateAsync(string url, uint request, CancellationToken token)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? parsed) ||
            (parsed.Scheme != Uri.UriSchemeHttp && parsed.Scheme != Uri.UriSchemeHttps && parsed.Scheme != "about"))
        {
            await SendErrorAsync(request, 1001, "Invalid or disallowed URL.", token).ConfigureAwait(false);
            return;
        }
        _currentRequest = request;
        _loading = true;
        await SendLoadStateAsync(request, 1, 1, token).ConfigureAwait(false);
        JsonElement result = await _cdp.SendAsync("Page.navigate", new { url }, _sessionId, token).ConfigureAwait(false);
        if (result.TryGetProperty("errorText", out JsonElement errorText) && !string.IsNullOrEmpty(errorText.GetString()))
        {
            _loading = false;
            await SendErrorAsync(request, 1002, errorText.GetString()!, token).ConfigureAwait(false);
            await SendLoadStateAsync(request, 3, 0, token).ConfigureAwait(false);
        }
    }

    internal async Task ResizeAsync(int width, int height, CancellationToken token)
    {
        width = Math.Clamp(width, 320, 2048);
        height = Math.Clamp(height, 240, 2048);
        _width = width; _height = height;
        await _cdp.SendAsync("Emulation.setDeviceMetricsOverride", new
        {
            width, height, deviceScaleFactor = 1, mobile = false, screenWidth = width, screenHeight = height
        }, _sessionId, token).ConfigureAwait(false);
    }

    internal async Task DispatchInputAsync(byte[] payload, CancellationToken token)
    {
        if (payload.Length != 44) throw new InvalidDataException("Invalid input record.");
        PlatformEventType type = (PlatformEventType)ReadUInt32(payload, 0);
        int x = ReadInt32(payload, 4);
        int y = ReadInt32(payload, 8);
        int dx = ReadInt32(payload, 12);
        int dy = ReadInt32(payload, 16);
        uint key = ReadUInt32(payload, 20);
        uint unicode = ReadUInt32(payload, 24);
        uint buttons = ReadUInt32(payload, 28);
        uint modifiers = ReadUInt32(payload, 32);
        int width = ReadInt32(payload, 36);
        int height = ReadInt32(payload, 40);
        if (type == PlatformEventType.Resize) { await ResizeAsync(width, height, token).ConfigureAwait(false); return; }
        if (type is PlatformEventType.MouseMove or PlatformEventType.MouseDown or PlatformEventType.MouseUp or PlatformEventType.MouseWheel)
        {
            string mouseType = type switch
            {
                PlatformEventType.MouseMove => "mouseMoved",
                PlatformEventType.MouseDown => "mousePressed",
                PlatformEventType.MouseUp => "mouseReleased",
                _ => "mouseWheel"
            };
            string button = (buttons & 1) != 0 ? "left" : (buttons & 2) != 0 ? "right" : (buttons & 4) != 0 ? "middle" : "none";
            await _cdp.SendAsync("Input.dispatchMouseEvent", new
            {
                type = mouseType, x, y, button, buttons = (int)buttons,
                deltaX = dx, deltaY = dy, modifiers = (int)modifiers, clickCount = 1
            }, _sessionId, token).ConfigureAwait(false);
            return;
        }
        if (type == PlatformEventType.Text)
        {
            string text = unicode == 0 ? string.Empty : char.ConvertFromUtf32(checked((int)unicode));
            if (text.Length != 0)
                await _cdp.SendAsync("Input.insertText", new { text }, _sessionId, token).ConfigureAwait(false);
            return;
        }
        if (type is PlatformEventType.KeyDown or PlatformEventType.KeyUp)
        {
            string keyText = KeyText(key);
            await _cdp.SendAsync("Input.dispatchKeyEvent", new
            {
                type = type == PlatformEventType.KeyDown ? "keyDown" : "keyUp",
                key = keyText, code = keyText, windowsVirtualKeyCode = (int)key,
                nativeVirtualKeyCode = (int)key, modifiers = (int)modifiers
            }, _sessionId, token).ConfigureAwait(false);
        }
    }

    internal async Task<byte[]?> CaptureFrameAsync(CancellationToken token)
    {
        if (!Ready || !_captureLock.Wait(0)) return null;
        try
        {
            JsonElement result = await _cdp.SendAsync("Page.captureScreenshot", new
            {
                format = "png", fromSurface = true, captureBeyondViewport = false,
                optimizeForSpeed = true
            }, _sessionId, token).ConfigureAwait(false);
            string? data = result.GetProperty("data").GetString();
            return string.IsNullOrEmpty(data) ? null : Convert.FromBase64String(data);
        }
        finally { _captureLock.Release(); }
    }

    internal async Task ReloadAsync(uint request, CancellationToken token)
    {
        _currentRequest = request; _loading = true;
        await SendLoadStateAsync(request, 1, 1, token).ConfigureAwait(false);
        _ = await _cdp.SendAsync("Page.reload", new { ignoreCache = false }, _sessionId, token).ConfigureAwait(false);
    }

    internal async Task HistoryAsync(bool forward, uint request, CancellationToken token)
    {
        _currentRequest = request; _loading = true;
        await SendLoadStateAsync(request, 1, 1, token).ConfigureAwait(false);
        string expression = forward ? "history.forward()" : "history.back()";
        _ = await _cdp.SendAsync("Runtime.evaluate", new { expression }, _sessionId, token).ConfigureAwait(false);
    }

    internal async Task StopAsync(uint request, CancellationToken token)
    {
        if (_currentRequest == request) _loading = false;
        _ = await _cdp.SendAsync("Page.stopLoading", new { }, _sessionId, token).ConfigureAwait(false);
    }

    private async Task OnEventAsync(string method, JsonElement parameters, string? sessionId, CancellationToken token)
    {
        if (method == "Page.loadEventFired" && sessionId == _sessionId)
        {
            _loading = false;
            uint request = _currentRequest;
            await PublishIdentityAsync(token).ConfigureAwait(false);
            await SendLoadStateAsync(request, 2, 1, token).ConfigureAwait(false);
            _log.Write("NAV-COMPLETE", request.ToString());
        }
        else if (method == "Page.frameNavigated" && sessionId == _sessionId &&
            parameters.TryGetProperty("frame", out JsonElement frame) &&
            frame.TryGetProperty("url", out JsonElement url))
        {
            string? value = url.GetString();
            if (!string.IsNullOrEmpty(value))
                await _send(MessageType.Url, _currentRequest, Encoding.UTF8.GetBytes(value), token).ConfigureAwait(false);
        }
        else if (method == "Inspector.targetCrashed")
        {
            _loading = false; _ready = false;
            await SendErrorAsync(_currentRequest, 1100, "Renderer process crashed.", token).ConfigureAwait(false);
        }
        else if (method == "Browser.downloadWillBegin")
        {
            string suggested = parameters.TryGetProperty("suggestedFilename", out JsonElement name) ? name.GetString() ?? "download" : "download";
            await _send(MessageType.DownloadStarted, 0, Encoding.UTF8.GetBytes(suggested), token).ConfigureAwait(false);
        }
        else if (method == "Browser.downloadProgress")
        {
            string state = parameters.TryGetProperty("state", out JsonElement stateElement) ? stateElement.GetString() ?? string.Empty : string.Empty;
            MessageType message = state == "completed" ? MessageType.DownloadCompleted :
                state == "canceled" ? MessageType.DownloadFailed : MessageType.DownloadProgress;
            await _send(message, 0, Encoding.UTF8.GetBytes(state), token).ConfigureAwait(false);
        }
    }

    private async Task PublishIdentityAsync(CancellationToken token)
    {
        JsonElement result = await _cdp.SendAsync("Runtime.evaluate", new
        {
            expression = "JSON.stringify({title:document.title,url:location.href})",
            returnByValue = true
        }, _sessionId, token).ConfigureAwait(false);
        if (!result.TryGetProperty("result", out JsonElement remote) ||
            !remote.TryGetProperty("value", out JsonElement value) || value.ValueKind != JsonValueKind.String) return;
        using JsonDocument identity = JsonDocument.Parse(value.GetString()!);
        string title = identity.RootElement.TryGetProperty("title", out JsonElement t) ? t.GetString() ?? string.Empty : string.Empty;
        string url = identity.RootElement.TryGetProperty("url", out JsonElement u) ? u.GetString() ?? string.Empty : string.Empty;
        if (title.Length != 0) await _send(MessageType.Title, _currentRequest, Encoding.UTF8.GetBytes(title), token).ConfigureAwait(false);
        if (url.Length != 0) await _send(MessageType.Url, _currentRequest, Encoding.UTF8.GetBytes(url), token).ConfigureAwait(false);
    }

    private Task SendLoadStateAsync(uint request, int state, int success, CancellationToken token)
    {
        byte[] payload = new byte[12];
        BinaryPrimitives.WriteInt32LittleEndian(payload.AsSpan(0, 4), state);
        BinaryPrimitives.WriteInt32LittleEndian(payload.AsSpan(4, 4), success);
        BinaryPrimitives.WriteUInt32LittleEndian(payload.AsSpan(8, 4), request == 0 ? 1U : request);
        return _send(MessageType.LoadState, request, payload, token);
    }

    private Task SendErrorAsync(uint request, int code, string message, CancellationToken token)
    {
        byte[] text = Encoding.UTF8.GetBytes(message);
        byte[] payload = new byte[4 + text.Length];
        BinaryPrimitives.WriteInt32LittleEndian(payload.AsSpan(0, 4), code);
        Buffer.BlockCopy(text, 0, payload, 4, text.Length);
        return _send(MessageType.Error, request, payload, token);
    }

    public async ValueTask DisposeAsync()
    {
        _ready = false;
        _cdp.EventReceived -= OnEventAsync;
        await _cdp.DisposeAsync().ConfigureAwait(false);
        if (!_process.HasExited)
        {
            try { _process.Kill(entireProcessTree: true); } catch { }
            try { await _process.WaitForExitAsync().ConfigureAwait(false); } catch { }
        }
        _process.Dispose();
        _captureLock.Dispose();
    }

    private static async Task<Uri> WaitForDevToolsAsync(string activePortPath, Process process,
        CancellationToken token)
    {
        using HttpClient http = new() { Timeout = TimeSpan.FromSeconds(2) };
        DateTime deadline = DateTime.UtcNow.AddSeconds(30);
        while (DateTime.UtcNow < deadline)
        {
            token.ThrowIfCancellationRequested();
            if (process.HasExited) throw new InvalidOperationException($"Chrome exited with code {process.ExitCode}.");
            try
            {
                if (File.Exists(activePortPath))
                {
                    string[] lines = await File.ReadAllLinesAsync(activePortPath, token).ConfigureAwait(false);
                    if (lines.Length >= 1 && int.TryParse(lines[0].Trim(), out int port) &&
                        port is >= 1 and <= 65535)
                    {
                        if (lines.Length >= 2 && lines[1].TrimStart().StartsWith("/devtools/", StringComparison.Ordinal))
                            return new Uri($"ws://127.0.0.1:{port}{lines[1].Trim()}");
                        JsonDocument? version = await http.GetFromJsonAsync<JsonDocument>(
                            $"http://127.0.0.1:{port}/json/version", token).ConfigureAwait(false);
                        if (version is not null)
                        {
                            using (version)
                            {
                                string? ws = version.RootElement.GetProperty("webSocketDebuggerUrl").GetString();
                                if (!string.IsNullOrEmpty(ws)) return new Uri(ws);
                            }
                        }
                    }
                }
            }
            catch (Exception) when (!token.IsCancellationRequested) { }
            await Task.Delay(100, token).ConfigureAwait(false);
        }
        throw new TimeoutException("Chrome DevTools endpoint did not become ready.");
    }

    private static int ReadInt32(byte[] value, int offset) =>
        value[offset] | value[offset + 1] << 8 | value[offset + 2] << 16 | value[offset + 3] << 24;

    private static uint ReadUInt32(byte[] value, int offset) => unchecked((uint)ReadInt32(value, offset));

    private static string KeyText(uint key) => key switch
    {
        8 => "Backspace", 9 => "Tab", 13 => "Enter", 27 => "Escape", 32 => " ",
        33 => "PageUp", 34 => "PageDown", 35 => "End", 36 => "Home",
        37 => "ArrowLeft", 38 => "ArrowUp", 39 => "ArrowRight", 40 => "ArrowDown",
        46 => "Delete", _ => key is >= 65 and <= 90 ? ((char)key).ToString() : "Unidentified"
    };
}

internal sealed class CdpConnection : IAsyncDisposable
{
    private const int MaximumCdpMessageBytes = 16 * 1024 * 1024;
    private readonly ClientWebSocket _socket;
    private readonly BrokerLog _log;
    private readonly ConcurrentDictionary<int, TaskCompletionSource<JsonElement>> _pending = new();
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly CancellationTokenSource _shutdown = new();
    private int _nextId;
    private Task? _receiveLoop;

    internal event Func<string, JsonElement, string?, CancellationToken, Task>? EventReceived;

    private CdpConnection(ClientWebSocket socket, BrokerLog log) { _socket = socket; _log = log; }

    internal static async Task<CdpConnection> ConnectAsync(Uri uri, BrokerLog log, CancellationToken token)
    {
        ClientWebSocket socket = new();
        socket.Options.KeepAliveInterval = TimeSpan.FromSeconds(15);
        socket.Options.SetRequestHeader("Origin", "http://127.0.0.1");
        await socket.ConnectAsync(uri, token).ConfigureAwait(false);
        CdpConnection connection = new(socket, log);
        connection._receiveLoop = Task.Run(() => connection.ReceiveLoopAsync(connection._shutdown.Token));
        return connection;
    }

    internal async Task<JsonElement> SendAsync(string method, object parameters, string? sessionId, CancellationToken token)
    {
        int id = Interlocked.Increment(ref _nextId);
        TaskCompletionSource<JsonElement> completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!_pending.TryAdd(id, completion)) throw new InvalidOperationException("Duplicate CDP command id.");
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(new
        {
            id, method, @params = parameters, sessionId
        });
        using CancellationTokenSource operation = CancellationTokenSource.CreateLinkedTokenSource(token);
        operation.CancelAfter(TimeSpan.FromSeconds(30));
        CancellationToken operationToken = operation.Token;
        try
        {
            await _sendLock.WaitAsync(operationToken).ConfigureAwait(false);
            try
            {
                await _socket.SendAsync(json, WebSocketMessageType.Text, true, operationToken).ConfigureAwait(false);
            }
            finally { _sendLock.Release(); }
            using CancellationTokenRegistration registration = operationToken.Register(
                () => completion.TrySetCanceled(operationToken));
            return await completion.Task.ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            _pending.TryRemove(id, out _);
            throw new TimeoutException($"Chrome DevTools command timed out: {method}");
        }
        catch
        {
            _pending.TryRemove(id, out _);
            throw;
        }
    }

    private async Task ReceiveLoopAsync(CancellationToken token)
    {
        byte[] buffer = new byte[1024 * 1024];
        using MemoryStream message = new();
        try
        {
            while (!token.IsCancellationRequested && _socket.State == WebSocketState.Open)
            {
                WebSocketReceiveResult result = await _socket.ReceiveAsync(
                    new ArraySegment<byte>(buffer), token).ConfigureAwait(false);
                if (result.MessageType == WebSocketMessageType.Close) break;
                if (message.Length + result.Count > MaximumCdpMessageBytes)
                    throw new InvalidDataException("CDP message limit exceeded.");
                message.Write(buffer, 0, result.Count);
                if (!result.EndOfMessage) continue;
                // DefenderOS BrowserBroker JSON parse revision: readonly-memory-net7-v1
                using JsonDocument document = JsonDocument.Parse(message.GetBuffer().AsMemory(0, checked((int)message.Length)));
                message.SetLength(0);
                JsonElement root = document.RootElement;
                if (root.TryGetProperty("id", out JsonElement idElement))
                {
                    int id = idElement.GetInt32();
                    if (_pending.TryRemove(id, out TaskCompletionSource<JsonElement>? completion))
                    {
                        if (root.TryGetProperty("error", out JsonElement error))
                            completion.TrySetException(new InvalidOperationException(error.ToString()));
                        else completion.TrySetResult(root.TryGetProperty("result", out JsonElement commandResult)
                            ? commandResult.Clone() : default);
                    }
                    continue;
                }
                if (root.TryGetProperty("method", out JsonElement methodElement))
                {
                    string method = methodElement.GetString() ?? string.Empty;
                    JsonElement parameters = root.TryGetProperty("params", out JsonElement p) ? p.Clone() : default;
                    string? sessionId = root.TryGetProperty("sessionId", out JsonElement s) ? s.GetString() : null;
                    Func<string, JsonElement, string?, CancellationToken, Task>? handler = EventReceived;
                    if (handler is not null)
                    {
                        _ = Task.Run(async () =>
                        {
                            try { await handler(method, parameters, sessionId, token).ConfigureAwait(false); }
                            catch (OperationCanceledException) when (token.IsCancellationRequested) { }
                            catch (Exception ex) { _log.Write("CDP-EVENT-FAIL", ex.ToString()); }
                        }, token);
                    }
                }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (Exception ex) { _log.Write("CDP-RECEIVE-FAIL", ex.ToString()); }
        finally
        {
            foreach ((_, TaskCompletionSource<JsonElement> completion) in _pending)
                completion.TrySetException(new EndOfStreamException("CDP connection closed."));
            _pending.Clear();
        }
    }

    public async ValueTask DisposeAsync()
    {
        _shutdown.Cancel();
        if (_socket.State == WebSocketState.Open)
        {
            try { await _socket.CloseAsync(WebSocketCloseStatus.NormalClosure, "shutdown", CancellationToken.None).ConfigureAwait(false); }
            catch { }
        }
        if (_receiveLoop is not null) { try { await _receiveLoop.ConfigureAwait(false); } catch { } }
        _socket.Dispose(); _sendLock.Dispose(); _shutdown.Dispose();
    }

}

internal sealed class BrokerLog : IDisposable
{
    private const long MaximumBytes = 10 * 1024 * 1024;
    private const int RetainedFiles = 5;
    private readonly string _path;
    private StreamWriter _writer;
    private readonly object _gate = new();

    internal BrokerLog(string path)
    {
        _path = Path.GetFullPath(path);
        RotateFilesIfRequired(_path);
        _writer = OpenWriter(_path);
    }

    internal void Write(string code, string message)
    {
        lock (_gate)
        {
            if (_writer.BaseStream.Length >= MaximumBytes)
            {
                _writer.Dispose();
                RotateFiles(_path);
                _writer = OpenWriter(_path);
            }
            string safeCode = code.Replace('\r', '_').Replace('\n', '_');
            string safeMessage = message.Replace('\r', ' ').Replace('\n', ' ');
            _writer.WriteLine($"{DateTime.UtcNow:O} {safeCode} {safeMessage}");
        }
    }

    public void Dispose()
    {
        lock (_gate) _writer.Dispose();
    }

    private static StreamWriter OpenWriter(string path) =>
        new(new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read),
            new UTF8Encoding(false)) { AutoFlush = true };

    private static void RotateFilesIfRequired(string path)
    {
        FileInfo current = new(path);
        if (current.Exists && current.Length >= MaximumBytes) RotateFiles(path);
    }

    private static void RotateFiles(string path)
    {
        string oldest = $"{path}.{RetainedFiles}";
        try { File.Delete(oldest); } catch (FileNotFoundException) { }
        for (int index = RetainedFiles - 1; index >= 1; index--)
        {
            string source = $"{path}.{index}";
            string destination = $"{path}.{index + 1}";
            if (File.Exists(source)) File.Move(source, destination, true);
        }
        if (File.Exists(path)) File.Move(path, $"{path}.1", true);
    }
}
