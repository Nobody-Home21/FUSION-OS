using System;
using System.Runtime.InteropServices;

internal enum DefenderMediaCodec : uint
{
    Unknown = 0,
    Bmp = 1,
    Png = 2,
    Jpeg = 3,
    Gif = 4,
    WebP = 5,
    Pcm = 6,
    Vorbis = 7,
    Vp8 = 8,
    Vp9 = 9,
    H264 = 10,
    Aac = 11
}

internal enum DefenderMediaSessionKind : uint
{
    Image = 1,
    Audio = 2,
    Video = 3,
    MediaSource = 4,
    EncryptedMedia = 5
}

internal enum DefenderMediaSessionState : uint
{
    Created = 1,
    Buffering = 2,
    Ready = 3,
    Playing = 4,
    Paused = 5,
    Ended = 6,
    Failed = 7,
    Closed = 8
}

internal enum DefenderMediaControl : uint
{
    Prepare = 1,
    Play = 2,
    Pause = 3,
    Stop = 4,
    Close = 5
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderMediaPlatformStatus
{
    internal uint AbiVersion;
    internal uint BuiltinBmp;
    internal uint PngProvider;
    internal uint JpegProvider;
    internal uint GifProvider;
    internal uint WebPProvider;
    internal uint WavPcmDecoder;
    internal uint OggVorbisProvider;
    internal uint WebMVp8Provider;
    internal uint WebMVp9Provider;
    internal uint AudioOutputProvider;
    internal uint VideoPresenterProvider;
    internal uint MediaSourceExtensions;
    internal uint EncryptedMediaExtensions;
    internal uint ClearKeyTestSystem;
    internal uint ProductionCdm;
    internal uint HttpsMediaFetch;
    internal uint ChromiumPipelineBridge;
    internal uint SandboxedFfmpegPolicy;
    internal uint DefenderAvcAacAdapter;
    internal uint MaximumSessions;
    internal uint MaximumMseBytes;
    internal uint MaximumMseSegments;
    internal uint ProviderGeneration;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderMediaCodecStatus
{
    internal uint AbiVersion;
    internal DefenderMediaCodec Codec;
    internal uint HeaderParserReady;
    internal uint DecoderReady;
    internal uint BrowserReady;
    internal uint MediaPlayerReady;
    internal uint Sandboxed;
    internal uint ExternalProviderRequired;
    internal uint PatentOrLicenseReviewRequired;
    internal uint MaximumWidth;
    internal uint MaximumHeight;
    internal uint MaximumChannels;
    internal uint MaximumSampleRate;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderMediaCreateRequest
{
    internal uint AbiVersion;
    internal DefenderMediaSessionKind Kind;
    internal DefenderMediaCodec Codec;
    internal uint Flags;
    internal uint Width;
    internal uint Height;
    internal uint SampleRate;
    internal uint Channels;
    internal ulong OriginHash;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderMediaAppendRequest
{
    internal uint AbiVersion;
    internal uint SessionHandle;
    internal uint Sequence;
    internal uint Flags;
    internal ulong DataPointer;
    internal uint DataLength;
    internal uint Reserved;
    internal ulong TimestampMicroseconds;
    internal ulong DurationMicroseconds;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderMediaSessionStatus
{
    internal uint AbiVersion;
    internal uint SessionHandle;
    internal DefenderMediaSessionKind Kind;
    internal DefenderMediaCodec Codec;
    internal DefenderMediaSessionState State;
    internal uint SegmentCount;
    internal ulong BufferedBytes;
    internal ulong BufferedDurationMicroseconds;
    internal ulong PositionMicroseconds;
    internal uint Encrypted;
    internal uint KeyUsable;
    internal uint LastError;
    internal uint OwnerProcessId;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderEmeCreateRequest
{
    internal uint AbiVersion;
    internal uint KeySystem;
    internal uint Flags;
    internal uint Reserved;
    internal ulong OriginHash;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderEmeUpdateRequest
{
    internal uint AbiVersion;
    internal uint SessionHandle;
    internal ulong KeyDataPointer;
    internal uint KeyDataLength;
    internal uint Reserved;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderEmeDecryptRequest
{
    internal uint AbiVersion;
    internal uint SessionHandle;
    internal ulong InputPointer;
    internal ulong OutputPointer;
    internal uint DataLength;
    internal uint Reserved;
    internal ulong IvPointer;
    internal uint IvLength;
    internal uint Reserved2;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderFfmpegPolicy
{
    internal uint AbiVersion;
    internal ulong AllowedDemuxers;
    internal ulong AllowedDecoders;
    internal ulong AllowedProtocols;
    internal ulong DeniedFeatures;
    internal uint MaximumInputBytes;
    internal uint MaximumFramePixels;
    internal uint MaximumChannels;
    internal uint MaximumThreads;
    internal uint NetworkAccessAllowed;
    internal uint DeviceAccessAllowed;
    internal uint EncodingAllowed;
    internal uint ProviderReady;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderAvcAacPolicy
{
    internal uint AbiVersion;
    internal uint CleanRoomAdapterReady;
    internal uint Mp4ParserReady;
    internal uint H264BitstreamValidatorReady;
    internal uint AacBitstreamValidatorReady;
    internal uint H264DecoderReady;
    internal uint AacDecoderReady;
    internal uint LicensedBackendRequired;
    internal uint PatentReviewRequired;
    internal uint CopiedThirdPartyCodecCode;
    internal uint SandboxedExecutionRequired;
    internal uint ProviderGeneration;
}

internal static unsafe class MediaSecurityFoundation
{
    internal const uint AbiVersion = 2;
    internal const int MaximumSessions = 16;
    internal const ulong MaximumMseBytes = 8UL * 1024UL * 1024UL;
    internal const uint MaximumMseSegments = 128;
    private const uint ClearKeySystem = 1;
    private const uint SecureOriginFlag = 1U << 0;
    private const uint PersistentSessionFlag = 1U << 1;

    [StructLayout(LayoutKind.Sequential)]
    private struct MediaSession
    {
        internal byte Used;
        internal byte KeyUsable;
        internal ushort Reserved;
        internal uint Generation;
        internal int OwnerProcessId;
        internal DefenderMediaSessionKind Kind;
        internal DefenderMediaCodec Codec;
        internal DefenderMediaSessionState State;
        internal uint Flags;
        internal uint SegmentCount;
        internal uint LastSequence;
        internal ulong BufferedBytes;
        internal ulong BufferedDurationMicroseconds;
        internal ulong PositionMicroseconds;
        internal ulong OriginHash;
        internal uint LastError;
        internal uint KeyLength;
        internal fixed byte ClearKey[32];
    }

    private static MediaSession* s_sessions;
    private static SpinLock s_guard;
    private static uint s_generation = 1;
    private static byte* s_mseStorage;
    private static uint s_mseOwnerHandle;
    private static byte s_storageInitialized;

    internal static void ReleaseProcess(int processId)
    {
        if (s_sessions == null || processId <= 0) return;
        s_guard.Enter();
        for (int index = 0; index < MaximumSessions; index++)
        {
            if (s_sessions[index].Used == 0 || s_sessions[index].OwnerProcessId != processId) continue;
            uint handle = EncodeHandle(index, s_sessions[index].Generation);
            ScrubSession(&s_sessions[index], handle);
        }
        s_guard.Exit();
    }

    internal static long QueryPlatform(UserProcess* process, ulong destination, ulong capacity)
    {
        if (process == null || destination == 0) return -22;
        if (capacity < (ulong)sizeof(DefenderMediaPlatformStatus)) return -28;
        DefenderMediaPlatformStatus status = default;
        status.AbiVersion = AbiVersion;
        status.BuiltinBmp = 1;
        uint imageReady = ChromiumMediaCodecRuntime.ImageProviderReady ? 1U : 0U;
        status.PngProvider = imageReady;
        status.JpegProvider = imageReady;
        status.GifProvider = imageReady;
        status.WebPProvider = imageReady;
        status.WavPcmDecoder = 1;
        status.OggVorbisProvider = SandboxedMediaProviderRegistry.VorbisDecoderReady ? 1U : 0U;
        status.WebMVp8Provider = SandboxedMediaProviderRegistry.Vp8DecoderReady ? 1U : 0U;
        status.WebMVp9Provider = SandboxedMediaProviderRegistry.Vp9DecoderReady ? 1U : 0U;
        status.AudioOutputProvider = DefenderAudioOutputRuntime.Ready ? 1U : 0U;
        status.VideoPresenterProvider = DefenderOzonePlatform.Ready ? 1U : 0U;
        status.MediaSourceExtensions = 1;
        status.EncryptedMediaExtensions = 1;
        status.ClearKeyTestSystem = 1;
        status.ProductionCdm = SandboxedMediaProviderRegistry.ProductionCdmReady ? 1U : 0U;
        status.HttpsMediaFetch = ChromiumTlsBroker.ProviderReady ? 1U : 0U;
        status.ChromiumPipelineBridge = ChromiumMediaPipelineRuntime.Ready ? 1U : 0U;
        status.SandboxedFfmpegPolicy = 1;
        status.DefenderAvcAacAdapter = 1;
        status.MaximumSessions = MaximumSessions;
        status.MaximumMseBytes = (uint)MaximumMseBytes;
        status.MaximumMseSegments = MaximumMseSegments;
        status.ProviderGeneration = s_generation + ChromiumMediaCodecRuntime.DecodeGeneration +
            ChromiumMediaPipelineRuntime.Generation + ChromiumTlsRuntime.Generation +
            SandboxedMediaProviderRegistry.Generation;
        return UserMemoryAccess.CopyToUser(process, destination, &status,
            (nuint)sizeof(DefenderMediaPlatformStatus)) ? sizeof(DefenderMediaPlatformStatus) : -14;
    }

    internal static long QueryCodec(UserProcess* process, ulong codecValue, ulong destination, ulong capacity)
    {
        if (process == null || destination == 0) return -22;
        if (capacity < (ulong)sizeof(DefenderMediaCodecStatus)) return -28;
        DefenderMediaCodec codec = (DefenderMediaCodec)codecValue;
        if (codec <= DefenderMediaCodec.Unknown || codec > DefenderMediaCodec.Aac) return -22;
        DefenderMediaCodecStatus status = default;
        status.AbiVersion = AbiVersion;
        status.Codec = codec;
        status.HeaderParserReady = 1;
        status.Sandboxed = 1;
        status.MaximumWidth = 4096;
        status.MaximumHeight = 4096;
        status.MaximumChannels = 8;
        status.MaximumSampleRate = 192000;
        switch (codec)
        {
            case DefenderMediaCodec.Bmp:
                status.DecoderReady = status.BrowserReady = status.MediaPlayerReady = 1;
                break;
            case DefenderMediaCodec.Png:
            case DefenderMediaCodec.Jpeg:
            case DefenderMediaCodec.Gif:
            case DefenderMediaCodec.WebP:
                status.DecoderReady = ChromiumMediaCodecRuntime.ImageProviderReady ? 1U : 0U;
                status.BrowserReady = status.MediaPlayerReady = status.DecoderReady;
                status.ExternalProviderRequired = status.DecoderReady == 0 ? 1U : 0U;
                break;
            case DefenderMediaCodec.Pcm:
                status.DecoderReady = 1;
                status.BrowserReady = status.MediaPlayerReady = DefenderAudioOutputRuntime.Ready ? 1U : 0U;
                break;
            case DefenderMediaCodec.Vorbis:
                status.DecoderReady = SandboxedMediaProviderRegistry.VorbisDecoderReady ? 1U : 0U;
                status.BrowserReady = status.MediaPlayerReady = status.DecoderReady;
                status.ExternalProviderRequired = status.DecoderReady == 0 ? 1U : 0U;
                break;
            case DefenderMediaCodec.Vp8:
                status.DecoderReady = SandboxedMediaProviderRegistry.Vp8DecoderReady ? 1U : 0U;
                status.BrowserReady = status.MediaPlayerReady =
                    status.DecoderReady != 0 && SoftwareVideoPresenter.Ready ? 1U : 0U;
                status.ExternalProviderRequired = status.DecoderReady == 0 ? 1U : 0U;
                break;
            case DefenderMediaCodec.Vp9:
                status.DecoderReady = SandboxedMediaProviderRegistry.Vp9DecoderReady ? 1U : 0U;
                status.BrowserReady = status.MediaPlayerReady =
                    status.DecoderReady != 0 && SoftwareVideoPresenter.Ready ? 1U : 0U;
                status.ExternalProviderRequired = status.DecoderReady == 0 ? 1U : 0U;
                break;
            case DefenderMediaCodec.H264:
                status.DecoderReady = SandboxedMediaProviderRegistry.H264DecoderReady ? 1U : 0U;
                status.BrowserReady = status.MediaPlayerReady =
                    status.DecoderReady != 0 && SoftwareVideoPresenter.Ready ? 1U : 0U;
                status.ExternalProviderRequired = status.DecoderReady == 0 ? 1U : 0U;
                status.PatentOrLicenseReviewRequired = 1;
                break;
            case DefenderMediaCodec.Aac:
                status.DecoderReady = SandboxedMediaProviderRegistry.AacDecoderReady ? 1U : 0U;
                status.BrowserReady = status.MediaPlayerReady =
                    status.DecoderReady != 0 && DefenderAudioOutputRuntime.Ready ? 1U : 0U;
                status.ExternalProviderRequired = status.DecoderReady == 0 ? 1U : 0U;
                status.PatentOrLicenseReviewRequired = 1;
                break;
        }
        return UserMemoryAccess.CopyToUser(process, destination, &status,
            (nuint)sizeof(DefenderMediaCodecStatus)) ? sizeof(DefenderMediaCodecStatus) : -14;
    }

    internal static long CreateSession(UserProcess* process, ulong requestPointer, ulong requestSize)
    {
        if (!CanUseMedia(process)) return -13;
        if (requestPointer == 0 || requestSize != (ulong)sizeof(DefenderMediaCreateRequest)) return -22;
        DefenderMediaCreateRequest request;
        if (!UserMemoryAccess.CopyFromUser(process, &request, requestPointer,
            (nuint)sizeof(DefenderMediaCreateRequest))) return -14;
        if (request.AbiVersion != AbiVersion || request.Kind < DefenderMediaSessionKind.Image ||
            request.Kind > DefenderMediaSessionKind.MediaSource || request.Codec > DefenderMediaCodec.Aac)
            return -22;
        if (request.Width > 4096 || request.Height > 4096 || request.Channels > 8 ||
            request.SampleRate > 192000) return -22;
        EnsureStorage();
        if (s_sessions == null) return -12;
        s_guard.Enter();
        for (int index = 0; index < MaximumSessions; index++)
        {
            MediaSession* session = &s_sessions[index];
            if (session->Used != 0) continue;
            *session = default;
            session->Used = 1;
            session->Generation = NextGeneration();
            session->OwnerProcessId = process->ProcessId;
            session->Kind = request.Kind;
            session->Codec = request.Codec;
            session->State = DefenderMediaSessionState.Created;
            session->Flags = request.Flags;
            session->OriginHash = request.OriginHash;
            uint handle = EncodeHandle(index, session->Generation);
            if (request.Kind == DefenderMediaSessionKind.MediaSource)
            {
                if (s_mseOwnerHandle != 0)
                {
                    *session = default;
                    s_guard.Exit();
                    return -16;
                }
                s_mseOwnerHandle = handle;
                Zero(s_mseStorage, (int)MaximumMseBytes);
            }
            s_guard.Exit();
            return handle;
        }
        s_guard.Exit();
        return -24;
    }

    internal static long AppendSegment(UserProcess* process, ulong requestPointer, ulong requestSize)
    {
        if (!CanUseMedia(process)) return -13;
        if (requestPointer == 0 || requestSize != (ulong)sizeof(DefenderMediaAppendRequest)) return -22;
        DefenderMediaAppendRequest request;
        if (!UserMemoryAccess.CopyFromUser(process, &request, requestPointer,
            (nuint)sizeof(DefenderMediaAppendRequest))) return -14;
        if (request.AbiVersion != AbiVersion || request.DataPointer == 0 || request.DataLength == 0 ||
            request.DataLength > 1024U * 1024U) return -22;
        if (!UserAddressSpaceManager.IsMapped(process, request.DataPointer, (nuint)request.DataLength, false)) return -14;
        EnsureStorage();
        if (s_mseStorage == null) return -12;
        s_guard.Enter();
        MediaSession* session = Resolve(process, request.SessionHandle);
        if (session == null) { s_guard.Exit(); return -9; }
        if (session->Kind != DefenderMediaSessionKind.MediaSource || s_mseOwnerHandle != request.SessionHandle)
        { s_guard.Exit(); return -22; }
        if (session->SegmentCount >= MaximumMseSegments ||
            session->BufferedBytes > MaximumMseBytes - request.DataLength)
        { s_guard.Exit(); return -28; }
        if (session->SegmentCount != 0 && request.Sequence != session->LastSequence + 1)
        { s_guard.Exit(); return -22; }
        if (ulong.MaxValue - session->BufferedDurationMicroseconds < request.DurationMicroseconds)
        { s_guard.Exit(); return -75; }
        ulong offset = session->BufferedBytes;
        if (!UserMemoryAccess.CopyFromUser(process, s_mseStorage + offset, request.DataPointer,
            (nuint)request.DataLength))
        { s_guard.Exit(); return -14; }
        session->LastSequence = request.Sequence;
        session->SegmentCount++;
        session->BufferedBytes += request.DataLength;
        session->BufferedDurationMicroseconds += request.DurationMicroseconds;
        session->State = DefenderMediaSessionState.Buffering;
        s_guard.Exit();
        return request.DataLength;
    }

    internal static long Control(UserProcess* process, ulong handleValue, ulong commandValue)
    {
        if (!CanUseMedia(process)) return -13;
        MediaSession* session = Resolve(process, (uint)handleValue);
        if (session == null) return -9;
        DefenderMediaControl command = (DefenderMediaControl)commandValue;
        switch (command)
        {
            case DefenderMediaControl.Prepare:
                if (!PrepareSession(session, (uint)handleValue)) { session->LastError = 38; return -38; }
                session->State = DefenderMediaSessionState.Ready;
                return 0;
            case DefenderMediaControl.Play:
                if (session->State != DefenderMediaSessionState.Ready &&
                    session->State != DefenderMediaSessionState.Paused) return -22;
                if (!PlaySession(session, (uint)handleValue)) { session->LastError = 5; return -5; }
                session->State = DefenderMediaSessionState.Playing;
                return 0;
            case DefenderMediaControl.Pause:
                if (session->State != DefenderMediaSessionState.Playing) return -22;
                if (session->Kind == DefenderMediaSessionKind.Video || session->Codec == DefenderMediaCodec.Vp8 ||
                    session->Codec == DefenderMediaCodec.Vp9 || session->Codec == DefenderMediaCodec.H264)
                {
                    if (DefenderAvPlayback.Loaded) DefenderAvPlayback.Pause();
                    else DefenderRawVideoPlayback.Pause();
                }
                session->State = DefenderMediaSessionState.Paused;
                return 0;
            case DefenderMediaControl.Stop:
                session->PositionMicroseconds = 0;
                if (DefenderAvPlayback.Loaded) DefenderAvPlayback.Stop();
                else DefenderRawVideoPlayback.Stop();
                session->State = DefenderMediaSessionState.Ready;
                return 0;
            case DefenderMediaControl.Close:
                s_guard.Enter();
                ScrubSession(session, (uint)handleValue);
                s_guard.Exit();
                return 0;
            default:
                return -22;
        }
    }

    internal static long QuerySession(UserProcess* process, ulong handleValue, ulong destination, ulong capacity)
    {
        if (process == null || destination == 0) return -22;
        if (capacity < (ulong)sizeof(DefenderMediaSessionStatus)) return -28;
        MediaSession* session = Resolve(process, (uint)handleValue);
        if (session == null) return -9;
        DefenderMediaSessionStatus status = default;
        status.AbiVersion = AbiVersion;
        status.SessionHandle = (uint)handleValue;
        status.Kind = session->Kind;
        status.Codec = session->Codec;
        status.State = session->State;
        status.SegmentCount = session->SegmentCount;
        status.BufferedBytes = session->BufferedBytes;
        status.BufferedDurationMicroseconds = session->BufferedDurationMicroseconds;
        status.PositionMicroseconds = DefenderAvPlayback.Loaded
            ? DefenderAvPlayback.PositionMicroseconds : session->PositionMicroseconds;
        status.Encrypted = (session->Flags & 1U) != 0 ? 1U : 0U;
        status.KeyUsable = session->KeyUsable;
        status.LastError = session->LastError;
        status.OwnerProcessId = (uint)session->OwnerProcessId;
        return UserMemoryAccess.CopyToUser(process, destination, &status,
            (nuint)sizeof(DefenderMediaSessionStatus)) ? sizeof(DefenderMediaSessionStatus) : -14;
    }

    internal static long CreateEmeSession(UserProcess* process, ulong requestPointer, ulong requestSize)
    {
        if (!CanUseMedia(process)) return -13;
        if (requestPointer == 0 || requestSize != (ulong)sizeof(DefenderEmeCreateRequest)) return -22;
        DefenderEmeCreateRequest request;
        if (!UserMemoryAccess.CopyFromUser(process, &request, requestPointer,
            (nuint)sizeof(DefenderEmeCreateRequest))) return -14;
        if (request.AbiVersion != AbiVersion || request.KeySystem != ClearKeySystem ||
            (request.Flags & SecureOriginFlag) == 0 || (request.Flags & PersistentSessionFlag) != 0 ||
            request.OriginHash == 0) return -95;
        DefenderMediaCreateRequest media = default;
        media.AbiVersion = AbiVersion;
        media.Kind = DefenderMediaSessionKind.EncryptedMedia;
        media.Flags = 1;
        media.OriginHash = request.OriginHash;
        return CreateSessionFromKernel(process, &media);
    }

    internal static long UpdateEmeSession(UserProcess* process, ulong requestPointer, ulong requestSize)
    {
        if (!CanUseMedia(process)) return -13;
        if (requestPointer == 0 || requestSize != (ulong)sizeof(DefenderEmeUpdateRequest)) return -22;
        DefenderEmeUpdateRequest request;
        if (!UserMemoryAccess.CopyFromUser(process, &request, requestPointer,
            (nuint)sizeof(DefenderEmeUpdateRequest))) return -14;
        if (request.AbiVersion != AbiVersion || request.KeyDataPointer == 0 || request.KeyDataLength != 16) return -22;
        if (!UserAddressSpaceManager.IsMapped(process, request.KeyDataPointer, 16, false)) return -14;
        MediaSession* session = Resolve(process, request.SessionHandle);
        if (session == null || (session->Flags & 1U) == 0) return -9;
        { byte* key = session->ClearKey; {
            Zero(key, 32);
            if (!UserMemoryAccess.CopyFromUser(process, key, request.KeyDataPointer, 16)) return -14;
        } }
        session->KeyLength = 16;
        session->KeyUsable = 1;
        return 0;
    }

    internal static long DecryptEmeData(UserProcess* process, ulong requestPointer, ulong requestSize)
    {
        if (!CanUseMedia(process)) return -13;
        if (requestPointer == 0 || requestSize != (ulong)sizeof(DefenderEmeDecryptRequest)) return -22;
        DefenderEmeDecryptRequest request;
        if (!UserMemoryAccess.CopyFromUser(process, &request, requestPointer,
            (nuint)sizeof(DefenderEmeDecryptRequest))) return -14;
        if (request.AbiVersion != AbiVersion || request.InputPointer == 0 || request.OutputPointer == 0 ||
            request.IvPointer == 0 || request.IvLength != 16 || request.DataLength == 0 ||
            request.DataLength > 1024U * 1024U) return -22;
        if (!UserAddressSpaceManager.IsMapped(process, request.InputPointer, (nuint)request.DataLength, false) ||
            !UserAddressSpaceManager.IsMapped(process, request.OutputPointer, (nuint)request.DataLength, true) ||
            !UserAddressSpaceManager.IsMapped(process, request.IvPointer, 16, false)) return -14;
        MediaSession* session = Resolve(process, request.SessionHandle);
        if (session == null || session->KeyUsable == 0 || session->KeyLength != 16) return -13;
        byte* input = (byte*)Kernel.AllocateKernelMemory(request.DataLength, 16);
        byte* output = (byte*)Kernel.AllocateKernelMemory(request.DataLength, 16);
        if (input == null || output == null)
        {
            if (input != null) Kernel.FreeKernelMemory(input);
            if (output != null) Kernel.FreeKernelMemory(output);
            return -12;
        }

        byte* iv = stackalloc byte[16];
        long result = -14;
        bool copied = UserMemoryAccess.CopyFromUser(process, input, request.InputPointer,
            (nuint)request.DataLength) &&
            UserMemoryAccess.CopyFromUser(process, iv, request.IvPointer, 16);
        if (copied)
        {
            bool transformed;
            { byte* key = session->ClearKey; {
                transformed = DefenderClearKeyAes.Transform(key, 16, iv, input, output,
                    (int)request.DataLength);
            } }
            if (!transformed) result = -5;
            else if (UserMemoryAccess.CopyToUser(process, request.OutputPointer, output,
                (nuint)request.DataLength)) result = request.DataLength;
        }

        Zero(input, (int)request.DataLength);
        Zero(output, (int)request.DataLength);
        Zero(iv, 16);
        Kernel.FreeKernelMemory(input);
        Kernel.FreeKernelMemory(output);
        return result;
    }

    internal static long QueryFfmpegPolicy(UserProcess* process, ulong destination, ulong capacity)
    {
        if (process == null || destination == 0) return -22;
        if (capacity < (ulong)sizeof(DefenderFfmpegPolicy)) return -28;
        DefenderFfmpegPolicy policy = default;
        policy.AbiVersion = AbiVersion;
        // Demuxers: WAV, Ogg, WebM/Matroska, MOV/MP4. Decoders: PCM, Vorbis, VP8, VP9, H.264, AAC.
        policy.AllowedDemuxers = 0x1FUL;
        policy.AllowedDecoders = 0x3FUL;
        // Protocols: brokered file and brokered HTTPS only.
        policy.AllowedProtocols = 0x3UL;
        // Denied: encoders, muxers, device capture, arbitrary protocols, filters, shell helpers.
        policy.DeniedFeatures = 0x3FUL;
        policy.MaximumInputBytes = 8U * 1024U * 1024U;
        policy.MaximumFramePixels = 4096U * 4096U;
        policy.MaximumChannels = 8;
        policy.MaximumThreads = 1;
        policy.NetworkAccessAllowed = 0;
        policy.DeviceAccessAllowed = 0;
        policy.EncodingAllowed = 0;
        policy.ProviderReady = SandboxedMediaProviderRegistry.VideoDecoderReady ||
            SandboxedMediaProviderRegistry.VorbisDecoderReady ? 1U : 0U;
        return UserMemoryAccess.CopyToUser(process, destination, &policy,
            (nuint)sizeof(DefenderFfmpegPolicy)) ? sizeof(DefenderFfmpegPolicy) : -14;
    }

    internal static long QueryDefenderAvcAacPolicy(UserProcess* process, ulong destination, ulong capacity)
    {
        if (process == null || destination == 0) return -22;
        if (capacity < (ulong)sizeof(DefenderAvcAacPolicy)) return -28;
        DefenderAvcAacPolicy policy = default;
        policy.AbiVersion = AbiVersion;
        policy.CleanRoomAdapterReady = 1;
        policy.Mp4ParserReady = 1;
        policy.H264BitstreamValidatorReady = 1;
        policy.AacBitstreamValidatorReady = 1;
        policy.H264DecoderReady = SandboxedMediaProviderRegistry.H264DecoderReady ? 1U : 0U;
        policy.AacDecoderReady = SandboxedMediaProviderRegistry.AacDecoderReady ? 1U : 0U;
        policy.LicensedBackendRequired = 1;
        policy.PatentReviewRequired = 1;
        policy.CopiedThirdPartyCodecCode = 0;
        policy.SandboxedExecutionRequired = 1;
        policy.ProviderGeneration = s_generation;
        return UserMemoryAccess.CopyToUser(process, destination, &policy,
            (nuint)sizeof(DefenderAvcAacPolicy)) ? sizeof(DefenderAvcAacPolicy) : -14;
    }

    private static long CreateSessionFromKernel(UserProcess* process, DefenderMediaCreateRequest* request)
    {
        EnsureStorage();
        if (s_sessions == null) return -12;
        s_guard.Enter();
        for (int index = 0; index < MaximumSessions; index++)
        {
            MediaSession* session = &s_sessions[index];
            if (session->Used != 0) continue;
            *session = default;
            session->Used = 1;
            session->Generation = NextGeneration();
            session->OwnerProcessId = process->ProcessId;
            session->Kind = request->Kind;
            session->Codec = request->Codec;
            session->State = DefenderMediaSessionState.Created;
            session->Flags = request->Flags;
            session->OriginHash = request->OriginHash;
            uint handle = EncodeHandle(index, session->Generation);
            if (request->Kind == DefenderMediaSessionKind.MediaSource)
            {
                if (s_mseOwnerHandle != 0)
                {
                    *session = default;
                    s_guard.Exit();
                    return -16;
                }
                s_mseOwnerHandle = handle;
                Zero(s_mseStorage, (int)MaximumMseBytes);
            }
            s_guard.Exit();
            return handle;
        }
        s_guard.Exit();
        return -24;
    }

    private static bool CanUseMedia(UserProcess* process)
    {
        if (process == null || process->PolicySealed == 0 || process->SandboxLocked == 0) return false;
        return process->SandboxRole == ChromiumProcessRole.Browser ||
            process->SandboxRole == ChromiumProcessRole.MediaService;
    }

    private static bool DecoderReady(DefenderMediaCodec codec)
    {
        switch (codec)
        {
            case DefenderMediaCodec.Bmp:
            case DefenderMediaCodec.Png:
            case DefenderMediaCodec.Jpeg:
            case DefenderMediaCodec.Gif:
            case DefenderMediaCodec.WebP:
                return codec == DefenderMediaCodec.Bmp || ChromiumMediaCodecRuntime.ImageProviderReady;
            case DefenderMediaCodec.Pcm: return true;
            case DefenderMediaCodec.Vorbis: return SandboxedMediaProviderRegistry.VorbisDecoderReady;
            case DefenderMediaCodec.Vp8: return SandboxedMediaProviderRegistry.Vp8DecoderReady;
            case DefenderMediaCodec.Vp9: return SandboxedMediaProviderRegistry.Vp9DecoderReady;
            case DefenderMediaCodec.H264: return SandboxedMediaProviderRegistry.H264DecoderReady;
            case DefenderMediaCodec.Aac: return SandboxedMediaProviderRegistry.AacDecoderReady;
            default: return false;
        }
    }

    private static bool OutputReady(DefenderMediaSessionKind kind)
    {
        return kind == DefenderMediaSessionKind.Image ||
            (kind == DefenderMediaSessionKind.Audio && DefenderAudioOutputRuntime.Ready) ||
            (kind == DefenderMediaSessionKind.Video && SoftwareVideoPresenter.Ready) ||
            kind == DefenderMediaSessionKind.MediaSource;
    }

    private static bool PrepareSession(MediaSession* session, uint handle)
    {
        if (session == null) return false;
        if (session->Kind != DefenderMediaSessionKind.MediaSource)
            return DecoderReady(session->Codec) && OutputReady(session->Kind);
        if (s_mseStorage == null || s_mseOwnerHandle != handle || session->BufferedBytes == 0) return false;
        DefenderMediaCodec sniffed = SniffCodec(s_mseStorage, (int)session->BufferedBytes);
        if (ChromiumAvCodecRuntime.ProviderReady &&
            ChromiumAvCodecRuntime.TryProbe(s_mseStorage, (int)session->BufferedBytes, out DefenderAvProviderResult probe) &&
            probe.Codec != DefenderMediaCodec.Unknown) sniffed = probe.Codec;
        if (session->Codec == DefenderMediaCodec.Unknown) session->Codec = sniffed;
        else if (sniffed != DefenderMediaCodec.Unknown && sniffed != session->Codec) return false;
        if (session->Codec == DefenderMediaCodec.Pcm) return true;
        if (session->Codec == DefenderMediaCodec.Bmp || session->Codec == DefenderMediaCodec.Png ||
            session->Codec == DefenderMediaCodec.Jpeg || session->Codec == DefenderMediaCodec.Gif ||
            session->Codec == DefenderMediaCodec.WebP)
        {
            byte* frame = (byte*)Kernel.AllocateKernelMemory(16 * 1024 * 1024, 64);
            if (frame == null) return false;
            bool ready = ChromiumMediaCodecRuntime.TryDecodeImage(s_mseStorage, (int)session->BufferedBytes, frame,
                16 * 1024 * 1024, out int width, out int height, out int stride, out _, out _) &&
                ChromiumMediaPipelineRuntime.SubmitVideoFrame(frame, width, height, stride, 0);
            Kernel.FreeKernelMemory(frame);
            return ready;
        }
        if (SniffDefenderVideo(s_mseStorage, (int)session->BufferedBytes))
            return DefenderRawVideoPlayback.Load(s_mseStorage, (int)session->BufferedBytes);
        if (session->Codec == DefenderMediaCodec.Vorbis || session->Codec == DefenderMediaCodec.Vp8 ||
            session->Codec == DefenderMediaCodec.Vp9 || session->Codec == DefenderMediaCodec.H264 ||
            session->Codec == DefenderMediaCodec.Aac)
            return DecoderReady(session->Codec) && DefenderAvPlayback.Load(s_mseStorage, (int)session->BufferedBytes);
        return DecoderReady(session->Codec);
    }

    private static bool PlaySession(MediaSession* session, uint handle)
    {
        if (session == null) return false;
        if (session->Kind != DefenderMediaSessionKind.MediaSource)
            return DecoderReady(session->Codec) && OutputReady(session->Kind);
        if (s_mseStorage == null || s_mseOwnerHandle != handle) return false;
        if (session->Codec == DefenderMediaCodec.Pcm)
            return DefenderPcmPlayback.PlayWav(s_mseStorage, (int)session->BufferedBytes);
        if (SniffDefenderVideo(s_mseStorage, (int)session->BufferedBytes)) return DefenderRawVideoPlayback.Play();
        if (DefenderAvPlayback.Loaded &&
            (session->Codec == DefenderMediaCodec.Vorbis || session->Codec == DefenderMediaCodec.Vp8 ||
             session->Codec == DefenderMediaCodec.Vp9 || session->Codec == DefenderMediaCodec.H264 ||
             session->Codec == DefenderMediaCodec.Aac)) return DefenderAvPlayback.Play();
        return SoftwareVideoPresenter.Ready && (session->Codec == DefenderMediaCodec.Bmp ||
            session->Codec == DefenderMediaCodec.Png || session->Codec == DefenderMediaCodec.Jpeg ||
            session->Codec == DefenderMediaCodec.Gif || session->Codec == DefenderMediaCodec.WebP);
    }

    private static DefenderMediaCodec SniffCodec(byte* data, int length)
    {
        if (data == null || length < 4) return DefenderMediaCodec.Unknown;
        if (data[0] == (byte)'B' && data[1] == (byte)'M') return DefenderMediaCodec.Bmp;
        if (length >= 8 && data[0] == 0x89 && data[1] == (byte)'P' && data[2] == (byte)'N' && data[3] == (byte)'G') return DefenderMediaCodec.Png;
        if (data[0] == 0xFF && data[1] == 0xD8) return DefenderMediaCodec.Jpeg;
        if (data[0] == (byte)'G' && data[1] == (byte)'I' && data[2] == (byte)'F') return DefenderMediaCodec.Gif;
        if (length >= 12 && data[0] == (byte)'R' && data[1] == (byte)'I' && data[2] == (byte)'F' &&
            data[3] == (byte)'F' && data[8] == (byte)'W' && data[9] == (byte)'E' && data[10] == (byte)'B' && data[11] == (byte)'P') return DefenderMediaCodec.WebP;
        if (length >= 12 && data[0] == (byte)'R' && data[1] == (byte)'I' && data[2] == (byte)'F' &&
            data[3] == (byte)'F' && data[8] == (byte)'W' && data[9] == (byte)'A' && data[10] == (byte)'V' && data[11] == (byte)'E') return DefenderMediaCodec.Pcm;
        if (length >= 4 && data[0] == (byte)'O' && data[1] == (byte)'g' && data[2] == (byte)'g' && data[3] == (byte)'S') return DefenderMediaCodec.Vorbis;
        if (length >= 4 && data[0] == 0x1A && data[1] == 0x45 && data[2] == 0xDF && data[3] == 0xA3) return DefenderMediaCodec.Vp9;
        if (length >= 8 && data[4] == (byte)'f' && data[5] == (byte)'t' && data[6] == (byte)'y' && data[7] == (byte)'p')
            return DefenderMediaCodec.H264;
        if (length >= 2 && data[0] == 0xFF && (data[1] & 0xF6) == 0xF0) return DefenderMediaCodec.Aac;
        if (length >= 5 && data[0] == 0 && data[1] == 0 &&
            ((data[2] == 1 && (data[3] & 0x1F) != 0) ||
             (data[2] == 0 && data[3] == 1 && (data[4] & 0x1F) != 0))) return DefenderMediaCodec.H264;
        return DefenderMediaCodec.Unknown;
    }

    private static bool SniffDefenderVideo(byte* data, int length)
    {
        return data != null && length >= 24 && data[0] == (byte)'D' && data[1] == (byte)'F' &&
            data[2] == (byte)'V' && data[3] == (byte)'1';
    }

    private static void EnsureStorage()
    {
        if (s_storageInitialized != 0) return;
        if (s_sessions == null)
            s_sessions = (MediaSession*)Kernel.AllocateKernelMemory(
                (nuint)(sizeof(MediaSession) * MaximumSessions), 16);
        if (s_mseStorage == null)
            s_mseStorage = (byte*)Kernel.AllocateKernelMemory((nuint)MaximumMseBytes, 64);
        if (s_sessions == null || s_mseStorage == null) return;
        for (int index = 0; index < MaximumSessions; index++) s_sessions[index] = default;
        Zero(s_mseStorage, (int)MaximumMseBytes);
        s_storageInitialized = 1;
    }

    private static void ScrubSession(MediaSession* session, uint handle)
    {
        if (session == null) return;
        { byte* key = session->ClearKey; Zero(key, 32); }
        if (s_mseOwnerHandle == handle)
        {
            if (s_mseStorage != null) Zero(s_mseStorage, (int)MaximumMseBytes);
            s_mseOwnerHandle = 0;
            DefenderRawVideoPlayback.Unload();
            DefenderAvPlayback.Unload();
        }
        *session = default;
    }

    private static void Zero(byte* memory, int length)
    {
        if (memory == null || length <= 0) return;
        for (int index = 0; index < length; index++) memory[index] = 0;
    }

    private static uint NextGeneration()
    {
        uint value = ++s_generation;
        if (value == 0) value = ++s_generation;
        return value;
    }

    private static uint EncodeHandle(int index, uint generation)
    {
        return (generation << 8) | (uint)(index + 1);
    }

    private static MediaSession* Resolve(UserProcess* process, uint handle)
    {
        if (process == null || s_sessions == null || handle == 0) return null;
        int index = (int)((handle & 0xFFU) - 1U);
        uint generation = handle >> 8;
        if (index < 0 || index >= MaximumSessions || generation == 0) return null;
        MediaSession* session = &s_sessions[index];
        return session->Used != 0 && session->Generation == generation &&
            session->OwnerProcessId == process->ProcessId ? session : null;
    }
}
