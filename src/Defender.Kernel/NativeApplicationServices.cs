using System;
using System.Runtime.InteropServices;

internal enum NativeMediaKind : byte
{
    Unknown = 0,
    Image = 1,
    Audio = 2,
    Video = 3
}

internal enum NativeMediaContainer : byte
{
    Unknown = 0,
    Bmp = 1,
    Png = 2,
    Jpeg = 3,
    Gif = 4,
    WebP = 5,
    Wav = 6,
    Mp3 = 7,
    Ogg = 8,
    WebM = 9,
    Mp4 = 10
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal unsafe struct NativeRouteInfo
{
    internal byte AbiVersion;
    internal byte Family;
    internal byte PrefixLength;
    internal byte InterfaceIndex;
    internal uint Destination;
    internal uint Gateway;
    internal uint Metric;
    internal uint Flags;
    internal fixed byte DestinationV6[16];
    internal fixed byte GatewayV6[16];
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal unsafe struct NativeSocketInfo
{
    internal byte AbiVersion;
    internal byte Family;
    internal byte Type;
    internal byte State;
    internal byte Protocol;
    internal byte Reserved0;
    internal ushort Reserved1;
    internal int OwnerProcessId;
    internal uint LocalAddress;
    internal uint RemoteAddress;
    internal ushort LocalPort;
    internal ushort RemotePort;
    internal int LastError;
    internal uint ReceiveAvailable;
    internal fixed byte LocalAddressV6[16];
    internal fixed byte RemoteAddressV6[16];
}

[StructLayout(LayoutKind.Sequential)]
internal struct SecureShellStatus
{
    internal uint AbiVersion;
    internal uint ProviderReady;
    internal uint ClientReady;
    internal uint ServerReady;
    internal uint ScpReady;
    internal uint SftpReady;
    internal uint SecureRandomReady;
    internal uint TlsIndependent;
    internal ulong SupportedAlgorithms;
    internal uint MaximumSessions;
    internal uint Reserved;
}


internal enum SecureShellSessionMode : uint
{
    Client = 1,
    Server = 2
}

internal enum SecureFileTransferProtocol : uint
{
    Scp = 1,
    Sftp = 2
}

[StructLayout(LayoutKind.Sequential)]
internal struct SecureShellOpenRequest
{
    internal uint AbiVersion;
    internal SecureShellSessionMode Mode;
    internal uint Port;
    internal uint Flags;
    internal ulong HostPointer;
    internal uint HostLength;
    internal uint Reserved0;
    internal ulong UserPointer;
    internal uint UserLength;
    internal uint Reserved1;
}

[StructLayout(LayoutKind.Sequential)]
internal struct SecureFileTransferRequest
{
    internal uint AbiVersion;
    internal SecureFileTransferProtocol Protocol;
    internal uint SessionId;
    internal uint Direction;
    internal ulong LocalPathPointer;
    internal uint LocalPathLength;
    internal uint Reserved0;
    internal ulong RemotePathPointer;
    internal uint RemotePathLength;
    internal uint Reserved1;
}

[StructLayout(LayoutKind.Sequential)]
internal struct SecureShellAlgorithmPolicy
{
    internal uint AbiVersion;
    internal uint ProviderReady;
    internal ulong AllowedAlgorithms;
    internal ulong DisallowedAlgorithms;
    internal uint MinimumRsaBits;
    internal uint MaximumSessions;
    internal uint PasswordAuthenticationAllowed;
    internal uint RootLoginAllowed;
}

[StructLayout(LayoutKind.Sequential)]
internal struct NativeMediaStatus
{
    internal uint AbiVersion;
    internal uint HeaderInspectionReady;
    internal uint BmpDecodeReady;
    internal uint PngDecodeReady;
    internal uint JpegDecodeReady;
    internal uint WebPDecodeReady;
    internal uint AudioOutputReady;
    internal uint VideoDecodeReady;
    internal uint BrowserImageReady;
    internal uint BrowserAudioReady;
    internal uint BrowserVideoReady;
    internal uint ProviderGeneration;
}

[StructLayout(LayoutKind.Sequential)]
internal struct NativeMediaFileInfo
{
    internal uint AbiVersion;
    internal NativeMediaKind Kind;
    internal NativeMediaContainer Container;
    internal byte Codec;
    internal byte Flags;
    internal uint Width;
    internal uint Height;
    internal uint SampleRate;
    internal ushort Channels;
    internal ushort BitsPerSample;
    internal ulong DurationMilliseconds;
    internal ulong FileSize;
    internal uint DecoderReady;
    internal uint PlaybackReady;
    internal uint BrowserReady;
    internal uint Reserved;
}

internal static unsafe class NativeApplicationServices
{
    internal const uint AbiVersion = 1;
    internal static readonly bool SecureShellProviderReady = false;
    internal static bool AudioOutputReady => DefenderAudioOutputRuntime.Ready;
    internal static bool VideoDecodeReady => SandboxedMediaProviderRegistry.VideoDecoderReady;

    internal static long QueryRoutes(UserProcess* process, ulong destination, ulong capacity)
    {
        if (process == null || destination == 0) return -22;
        int maximum = (int)(capacity / (ulong)sizeof(NativeRouteInfo));
        if (maximum <= 0) return -28;
        if (maximum > 64) maximum = 64;
        NativeRouteInfo* routes = stackalloc NativeRouteInfo[64];
        int count = NetworkPolicyEngine.CopyRouteSnapshots(routes, maximum);
        nuint bytes = (nuint)(count * sizeof(NativeRouteInfo));
        if (bytes == 0) return 0;
        return UserMemoryAccess.CopyToUser(process, destination, routes, bytes) ? (long)bytes : -14;
    }

    internal static long QuerySockets(UserProcess* process, ulong destination, ulong capacity)
    {
        if (process == null || destination == 0) return -22;
        int maximum = (int)(capacity / (ulong)sizeof(NativeSocketInfo));
        if (maximum <= 0) return -28;
        if (maximum > 16) maximum = 16;
        NativeSocketInfo* sockets = stackalloc NativeSocketInfo[16];
        int count = NetworkSocketManager.CopySocketSnapshots(sockets, maximum);
        nuint bytes = (nuint)(count * sizeof(NativeSocketInfo));
        if (bytes == 0) return 0;
        return UserMemoryAccess.CopyToUser(process, destination, sockets, bytes) ? (long)bytes : -14;
    }

    internal static long QuerySecureShellStatus(UserProcess* process, ulong destination, ulong capacity)
    {
        if (process == null || destination == 0) return -22;
        if (capacity < (ulong)sizeof(SecureShellStatus)) return -28;
        SecureShellStatus status = default;
        status.AbiVersion = AbiVersion;
        status.ProviderReady = SecureShellProviderReady ? 1U : 0U;
        status.ClientReady = 0;
        status.ServerReady = 0;
        status.ScpReady = 0;
        status.SftpReady = 0;
        status.SecureRandomReady = CryptographicEntropy.Ready ? 1U : 0U;
        status.TlsIndependent = 1;
        status.SupportedAlgorithms = 0;
        status.MaximumSessions = 0;
        return UserMemoryAccess.CopyToUser(process, destination, &status,
            (nuint)sizeof(SecureShellStatus)) ? sizeof(SecureShellStatus) : -14;
    }

    internal static long OpenSecureShellSession(UserProcess* process, ulong requestPointer,
        ulong requestSize, ulong resultPointer, ulong resultSize)
    {
        if (process == null || requestPointer == 0 || requestSize != (ulong)sizeof(SecureShellOpenRequest) ||
            resultPointer == 0 || resultSize < 16) return -22;
        SecureShellOpenRequest request;
        if (!UserMemoryAccess.CopyFromUser(process, &request, requestPointer,
            (nuint)sizeof(SecureShellOpenRequest))) return -14;
        if (request.AbiVersion != AbiVersion ||
            (request.Mode != SecureShellSessionMode.Client && request.Mode != SecureShellSessionMode.Server) ||
            request.Port == 0 || request.Port > 65535 || request.Flags != 0 ||
            request.HostLength > 255 || request.UserLength > 64) return -22;
        if (request.Mode == SecureShellSessionMode.Client &&
            (request.HostPointer == 0 || request.HostLength == 0)) return -22;
        if (request.HostLength != 0 &&
            !UserAddressSpaceManager.IsMapped(process, request.HostPointer, (nuint)request.HostLength, false)) return -14;
        if (request.UserLength != 0 &&
            (request.UserPointer == 0 ||
             !UserAddressSpaceManager.IsMapped(process, request.UserPointer, (nuint)request.UserLength, false))) return -14;
        if (!UserAddressSpaceManager.IsMapped(process, resultPointer, 16, true)) return -14;
        byte* host = stackalloc byte[256];
        byte* user = stackalloc byte[65];
        if (request.HostLength != 0 &&
            (!UserMemoryAccess.CopyFromUser(process, host, request.HostPointer, (nuint)request.HostLength) ||
             !ValidateSecureHost(host, (int)request.HostLength))) return -22;
        if (request.UserLength != 0 &&
            (!UserMemoryAccess.CopyFromUser(process, user, request.UserPointer, (nuint)request.UserLength) ||
             !ValidateSecureUser(user, (int)request.UserLength))) return -22;
        if (!CryptographicEntropy.Ready || !SecureShellProviderReady) return -38;
        return -38;
    }

    internal static long OpenSecureFileTransfer(UserProcess* process, ulong requestPointer,
        ulong requestSize)
    {
        if (process == null || requestPointer == 0 ||
            requestSize != (ulong)sizeof(SecureFileTransferRequest)) return -22;
        SecureFileTransferRequest request;
        if (!UserMemoryAccess.CopyFromUser(process, &request, requestPointer,
            (nuint)sizeof(SecureFileTransferRequest))) return -14;
        if (request.AbiVersion != AbiVersion ||
            (request.Protocol != SecureFileTransferProtocol.Scp &&
             request.Protocol != SecureFileTransferProtocol.Sftp) ||
            request.SessionId == 0 || request.Direction > 1 ||
            request.LocalPathLength == 0 || request.LocalPathLength >= 256 ||
            request.RemotePathLength == 0 || request.RemotePathLength >= 256) return -22;
        if (!UserAddressSpaceManager.IsMapped(process, request.LocalPathPointer,
                (nuint)request.LocalPathLength, false) ||
            !UserAddressSpaceManager.IsMapped(process, request.RemotePathPointer,
                (nuint)request.RemotePathLength, false)) return -14;
        byte* localPath = stackalloc byte[256];
        byte* remotePath = stackalloc byte[256];
        if (!UserMemoryAccess.CopyFromUser(process, localPath, request.LocalPathPointer,
                (nuint)request.LocalPathLength) ||
            !UserMemoryAccess.CopyFromUser(process, remotePath, request.RemotePathPointer,
                (nuint)request.RemotePathLength)) return -14;
        byte* normalizedLocalPath = stackalloc byte[256];
        int normalizedLocalLength = PosixRegularFileManager.NormalizeBrokerReadPath(process,
            localPath, (int)request.LocalPathLength, normalizedLocalPath, 256);
        if (normalizedLocalLength < 0) return normalizedLocalLength;
        if (!ValidateSecureRemotePath(remotePath, (int)request.RemotePathLength)) return -22;
        if (!SecureShellProviderReady) return -38;
        return -38;
    }

    internal static long CloseSecureShellSession(UserProcess* process, ulong sessionId)
    {
        if (process == null || sessionId == 0) return -22;
        return SecureShellProviderReady ? -9 : -38;
    }

    internal static long QuerySecureShellAlgorithmPolicy(UserProcess* process, ulong destination,
        ulong capacity)
    {
        if (process == null || destination == 0 ||
            capacity < (ulong)sizeof(SecureShellAlgorithmPolicy)) return -28;
        SecureShellAlgorithmPolicy policy = default;
        policy.AbiVersion = AbiVersion;
        policy.ProviderReady = SecureShellProviderReady ? 1U : 0U;
        policy.AllowedAlgorithms = 0;
        // Bits reserve legacy SHA-1 RSA, DSA, 3DES, CBC, and unauthenticated modes as denied.
        policy.DisallowedAlgorithms = 0x1FUL;
        policy.MinimumRsaBits = 3072;
        policy.MaximumSessions = 0;
        policy.PasswordAuthenticationAllowed = 0;
        policy.RootLoginAllowed = 0;
        return UserMemoryAccess.CopyToUser(process, destination, &policy,
            (nuint)sizeof(SecureShellAlgorithmPolicy)) ? sizeof(SecureShellAlgorithmPolicy) : -14;
    }

    internal static long QueryMediaStatus(UserProcess* process, ulong destination, ulong capacity)
    {
        if (process == null || destination == 0) return -22;
        if (capacity < (ulong)sizeof(NativeMediaStatus)) return -28;
        NativeMediaStatus status = default;
        status.AbiVersion = AbiVersion;
        status.HeaderInspectionReady = 1;
        status.BmpDecodeReady = 1;
        status.PngDecodeReady = ChromiumMediaCodecRuntime.ImageProviderReady ? 1U : 0U;
        status.JpegDecodeReady = ChromiumMediaCodecRuntime.ImageProviderReady ? 1U : 0U;
        status.WebPDecodeReady = ChromiumMediaCodecRuntime.ImageProviderReady ? 1U : 0U;
        status.AudioOutputReady = AudioOutputReady ? 1U : 0U;
        status.VideoDecodeReady = VideoDecodeReady ? 1U : 0U;
        status.BrowserImageReady = ChromiumMediaCodecRuntime.ImageProviderReady ? 1U : 0U;
        status.BrowserAudioReady = AudioOutputReady ? 1U : 0U;
        status.BrowserVideoReady = VideoDecodeReady && SoftwareVideoPresenter.Ready ? 1U : 0U;
        status.ProviderGeneration = ChromiumMediaCodecRuntime.DecodeGeneration +
            SandboxedMediaProviderRegistry.Generation;
        return UserMemoryAccess.CopyToUser(process, destination, &status,
            (nuint)sizeof(NativeMediaStatus)) ? sizeof(NativeMediaStatus) : -14;
    }

    internal static long InspectMedia(UserProcess* process, ulong pathPointer, ulong pathLength,
        ulong destination, ulong capacity)
    {
        if (process == null || pathPointer == 0 || destination == 0 || pathLength == 0 || pathLength >= 256)
            return -22;
        if (capacity < (ulong)sizeof(NativeMediaFileInfo)) return -28;
        byte* raw = stackalloc byte[256];
        if (!UserMemoryAccess.CopyFromUser(process, raw, pathPointer, (nuint)pathLength)) return -14;
        byte* normalized = stackalloc byte[256];
        int normalizedLength = PosixRegularFileManager.NormalizeBrokerReadPath(process,
            raw, (int)pathLength, normalized, 256);
        if (normalizedLength < 0) return normalizedLength;

        uint size, cluster; byte attributes;
        if (!StorageStack.GetFileInfo(normalized, normalizedLength, out size, out cluster, out attributes) ||
            (attributes & 0x10) != 0) return -2;
        _ = cluster;
        byte* header = stackalloc byte[256];
        int bytesRead;
        if (!StorageStack.ReadFile(normalized, normalizedLength, header, size < 256 ? (int)size : 256,
            out bytesRead) || bytesRead <= 0) return -5;

        NativeMediaFileInfo info = default;
        info.AbiVersion = AbiVersion;
        info.FileSize = size;
        DetectMedia(header, bytesRead, &info);
        if (info.Container == NativeMediaContainer.Unknown) return -95;
        return UserMemoryAccess.CopyToUser(process, destination, &info,
            (nuint)sizeof(NativeMediaFileInfo)) ? sizeof(NativeMediaFileInfo) : -14;
    }


    private static bool ValidateSecureHost(byte* value, int length)
    {
        if (value == null || length <= 0 || length > 255) return false;
        for (int index = 0; index < length; index++)
        {
            byte current = value[index];
            bool allowed = current >= (byte)'a' && current <= (byte)'z' ||
                current >= (byte)'A' && current <= (byte)'Z' ||
                current >= (byte)'0' && current <= (byte)'9' ||
                current == (byte)'.' || current == (byte)'-' || current == (byte)'_' ||
                current == (byte)':' || current == (byte)'[' || current == (byte)']';
            if (!allowed) return false;
        }
        return true;
    }

    private static bool ValidateSecureUser(byte* value, int length)
    {
        if (value == null || length <= 0 || length > 64) return false;
        for (int index = 0; index < length; index++)
        {
            byte current = value[index];
            bool allowed = current >= (byte)'a' && current <= (byte)'z' ||
                current >= (byte)'A' && current <= (byte)'Z' ||
                current >= (byte)'0' && current <= (byte)'9' ||
                current == (byte)'.' || current == (byte)'-' || current == (byte)'_';
            if (!allowed) return false;
        }
        return true;
    }

    private static bool ValidateSecureRemotePath(byte* path, int length)
    {
        if (path == null || length <= 0 || length >= 256) return false;
        int componentStart = 0;
        for (int index = 0; index <= length; index++)
        {
            byte value = index == length ? (byte)'/' : path[index];
            if (index < length && (value < 0x20 || value == 0x7F || value == (byte)'\\')) return false;
            if (value != (byte)'/') continue;
            int componentLength = index - componentStart;
            if (componentLength == 2 && path[componentStart] == (byte)'.' &&
                path[componentStart + 1] == (byte)'.') return false;
            componentStart = index + 1;
        }
        return true;
    }

    private static void DetectMedia(byte* data, int length, NativeMediaFileInfo* info)
    {
        if (data == null || info == null || length < 2) return;
        if (length >= 26 && data[0] == (byte)'B' && data[1] == (byte)'M')
        {
            info->Kind = NativeMediaKind.Image;
            info->Container = NativeMediaContainer.Bmp;
            info->Width = Read32Le(data + 18);
            int signedHeight = (int)Read32Le(data + 22);
            info->Height = (uint)(signedHeight < 0 ? -signedHeight : signedHeight);
            info->DecoderReady = 1;
            info->PlaybackReady = 1;
            info->BrowserReady = 1;
            return;
        }
        if (length >= 24 && data[0] == 0x89 && data[1] == (byte)'P' && data[2] == (byte)'N' &&
            data[3] == (byte)'G' && data[4] == 0x0D && data[5] == 0x0A && data[6] == 0x1A && data[7] == 0x0A)
        {
            info->Kind = NativeMediaKind.Image;
            info->Container = NativeMediaContainer.Png;
            info->Width = Read32Be(data + 16);
            info->Height = Read32Be(data + 20);
            return;
        }
        if (length >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF)
        {
            info->Kind = NativeMediaKind.Image;
            info->Container = NativeMediaContainer.Jpeg;
            return;
        }
        if (length >= 10 && data[0] == (byte)'G' && data[1] == (byte)'I' && data[2] == (byte)'F' &&
            data[3] == (byte)'8' && (data[4] == (byte)'7' || data[4] == (byte)'9') && data[5] == (byte)'a')
        {
            info->Kind = NativeMediaKind.Image;
            info->Container = NativeMediaContainer.Gif;
            info->Width = Read16Le(data + 6);
            info->Height = Read16Le(data + 8);
            return;
        }
        if (length >= 12 && Match(data, "RIFF") && Match(data + 8, "WEBP"))
        {
            info->Kind = NativeMediaKind.Image;
            info->Container = NativeMediaContainer.WebP;
            return;
        }
        if (length >= 44 && Match(data, "RIFF") && Match(data + 8, "WAVE"))
        {
            info->Kind = NativeMediaKind.Audio;
            info->Container = NativeMediaContainer.Wav;
            info->Codec = (byte)Read16Le(data + 20);
            info->Channels = Read16Le(data + 22);
            info->SampleRate = Read32Le(data + 24);
            info->BitsPerSample = Read16Le(data + 34);
            info->DecoderReady = info->Codec == 1 ? 1U : 0U;
            info->PlaybackReady = AudioOutputReady && info->DecoderReady != 0 ? 1U : 0U;
            return;
        }
        if ((length >= 3 && Match(data, "ID3")) ||
            (length >= 2 && data[0] == 0xFF && (data[1] & 0xE0) == 0xE0))
        {
            info->Kind = NativeMediaKind.Audio;
            info->Container = NativeMediaContainer.Mp3;
            return;
        }
        if (length >= 4 && Match(data, "OggS"))
        {
            info->Kind = NativeMediaKind.Audio;
            info->Container = NativeMediaContainer.Ogg;
            return;
        }
        if (length >= 4 && data[0] == 0x1A && data[1] == 0x45 && data[2] == 0xDF && data[3] == 0xA3)
        {
            info->Kind = NativeMediaKind.Video;
            info->Container = NativeMediaContainer.WebM;
            return;
        }
        if (length >= 12 && data[4] == (byte)'f' && data[5] == (byte)'t' && data[6] == (byte)'y' && data[7] == (byte)'p')
        {
            info->Kind = NativeMediaKind.Video;
            info->Container = NativeMediaContainer.Mp4;
        }
    }

    private static bool Match(byte* value, string expected)
    {
        if (value == null || expected == null) return false;
        int length = expected.Length;
        fixed (char* characters = expected)
        {
            for (int i = 0; i < length; i++) if (value[i] != (byte)characters[i]) return false;
            return true;
        }
    }

    private static ushort Read16Le(byte* value)
    {
        return (ushort)(value[0] | (value[1] << 8));
    }

    private static uint Read32Le(byte* value)
    {
        return (uint)(value[0] | (value[1] << 8) | (value[2] << 16) | (value[3] << 24));
    }

    private static uint Read32Be(byte* value)
    {
        return ((uint)value[0] << 24) | ((uint)value[1] << 16) | ((uint)value[2] << 8) | value[3];
    }
}

internal static unsafe partial class NetworkSocketManager
{
    internal static bool GetLocal(int handle, out uint address, out ushort port)
    {
        address = 0; port = 0;
        NetworkSocket* socket = Get(handle);
        if (socket == null || (socket->Family != NetworkAddressFamily.IPv4 &&
            socket->Family != NetworkAddressFamily.AppleTalk)) return false;
        address = socket->LocalAddress; port = socket->LocalPort; return true;
    }

    internal static bool GetLocalV6(int handle, byte* address, out ushort port)
    {
        port = 0;
        NetworkSocket* socket = Get(handle);
        if (socket == null || socket->Family != NetworkAddressFamily.IPv6 || address == null) return false;
        { byte* source = socket->LocalAddressV6; for (int i = 0; i < 16; i++) address[i] = source[i]; }
        port = socket->LocalPort; return true;
    }

    internal static int GetSocketType(int handle)
    {
        NetworkSocket* socket = Get(handle);
        return socket == null ? 0 : socket->Type == NetworkSocketType.Stream ? 1 : 2;
    }

    internal static int TakeLastError(int handle)
    {
        NetworkSocket* socket = Get(handle);
        if (socket == null) return 9;
        int error = socket->LastError;
        socket->LastError = 0;
        return error < 0 ? -error : error;
    }

    internal static bool IsListening(int handle)
    {
        NetworkSocket* socket = Get(handle);
        return socket != null && socket->State == NetworkSocketState.Listening;
    }

    internal static int CopySocketSnapshots(NativeSocketInfo* destination, int capacity)
    {
        if (destination == null || capacity <= 0) return 0;
        int count = 0;
        s_mutex.Acquire();
        NetworkSocket* sockets = Sockets();
        for (int index = 0; index < MaximumSockets && count < capacity; index++)
        {
            NetworkSocket* socket = (NetworkSocket*)((byte*)sockets + index * SocketStride);
            if (socket->Used == 0) continue;
            NativeSocketInfo* snapshot = &destination[count++];
            *snapshot = default;
            snapshot->AbiVersion = 1;
            snapshot->Family = (byte)socket->Family;
            snapshot->Type = (byte)socket->Type;
            snapshot->State = (byte)socket->State;
            snapshot->Protocol = socket->Protocol;
            snapshot->OwnerProcessId = socket->OwnerProcessId;
            snapshot->LocalAddress = socket->LocalAddress;
            snapshot->RemoteAddress = socket->RemoteAddress;
            snapshot->LocalPort = socket->LocalPort;
            snapshot->RemotePort = socket->RemotePort;
            snapshot->LastError = socket->LastError;
            snapshot->ReceiveAvailable = socket->ReceiveLength >= socket->ReceiveOffset
                ? socket->ReceiveLength - socket->ReceiveOffset : 0;
            { byte* source = socket->LocalAddressV6; { byte* target = snapshot->LocalAddressV6; for (int n = 0; n < 16; n++) target[n] = source[n]; } }
            { byte* source = socket->RemoteAddressV6; { byte* target = snapshot->RemoteAddressV6; for (int n = 0; n < 16; n++) target[n] = source[n]; } }
        }
        s_mutex.Release();
        return count;
    }
}
