internal static unsafe class DefenderAvPlayback
{
    private const int MaximumEncodedBytes = 8 * 1024 * 1024;
    private const int MaximumDecodedBytes = 16 * 1024 * 1024;
    private const ulong VideoDecodeQuantumMicroseconds = 100000UL;

    private static byte* s_encoded;
    private static byte* s_decoded;
    private static int s_encodedLength;
    private static DefenderMediaCodec s_codec;
    private static DefenderAvMediaKind s_kind;
    private static ulong s_durationMicroseconds;
    private static ulong s_positionMicroseconds;
    private static ulong s_startedTick;
    private static ulong s_lastDecodedQuantum;
    private static uint s_sampleRate;
    private static uint s_channels;
    private static uint s_bitsPerSample;
    private static byte s_loaded;
    private static byte s_playing;
    private static byte s_ended;

    internal static bool Loaded => s_loaded != 0;
    internal static bool Playing => s_playing != 0;
    internal static bool IsAudio => Loaded && s_kind == DefenderAvMediaKind.Audio;
    internal static bool IsVideo => Loaded && s_kind == DefenderAvMediaKind.Video;
    internal static DefenderMediaCodec Codec => s_codec;
    internal static ulong DurationMicroseconds => s_durationMicroseconds;
    internal static ulong PositionMicroseconds => s_positionMicroseconds;

    internal static bool Load(byte* data, int length)
    {
        Unload();
        if (!ChromiumAvCodecRuntime.ProviderReady || data == null || length <= 0 ||
            length > MaximumEncodedBytes) return false;
        if (s_encoded == null) s_encoded = (byte*)Kernel.AllocateKernelMemory(MaximumEncodedBytes, 64);
        if (s_decoded == null) s_decoded = (byte*)Kernel.AllocateKernelMemory(MaximumDecodedBytes, 64);
        if (s_encoded == null || s_decoded == null) return false;
        for (int index = 0; index < length; index++) s_encoded[index] = data[index];
        DefenderAvProviderResult result;
        if (!ChromiumAvCodecRuntime.TryProbe(s_encoded, length, out result) ||
            (result.MediaKind != DefenderAvMediaKind.Audio && result.MediaKind != DefenderAvMediaKind.Video) ||
            !IsAllowedCodec(result.Codec))
        {
            Zero(s_encoded, length);
            return false;
        }
        s_encodedLength = length;
        s_codec = result.Codec;
        s_kind = result.MediaKind;
        s_durationMicroseconds = result.DurationMicroseconds;
        s_positionMicroseconds = 0;
        s_lastDecodedQuantum = ulong.MaxValue;
        s_loaded = 1;
        s_playing = 0;
        s_ended = 0;
        if (s_kind == DefenderAvMediaKind.Video && !DecodeVideoFrame(0))
        {
            Unload();
            return false;
        }
        return true;
    }

    internal static bool Play()
    {
        if (!Loaded) return false;
        s_ended = 0;
        if (s_kind == DefenderAvMediaKind.Audio)
        {
            int decoded;
            uint rate, channels, bits;
            ulong duration;
            Zero(s_decoded, MaximumDecodedBytes);
            if (!ChromiumAvCodecRuntime.TryDecodeAudio(s_encoded, s_encodedLength, s_codec,
                s_decoded, MaximumDecodedBytes, out decoded, out rate, out channels, out bits,
                out duration)) return false;
            s_sampleRate = rate;
            s_channels = channels;
            s_bitsPerSample = bits;
            if (duration != 0) s_durationMicroseconds = duration;
            bool played = ChromiumMediaPipelineRuntime.PlayPcm(s_decoded, decoded, rate,
                (ushort)channels, (ushort)bits);
            s_positionMicroseconds = played ? s_durationMicroseconds : 0;
            s_playing = 0;
            s_ended = played ? (byte)1 : (byte)0;
            Zero(s_decoded, decoded);
            return played;
        }
        s_startedTick = Kernel.ClockTicks - s_positionMicroseconds / 10000UL;
        s_playing = 1;
        return Pump();
    }

    internal static void Pause()
    {
        if (!Loaded) return;
        Pump();
        s_playing = 0;
    }

    internal static void Stop()
    {
        if (!Loaded) return;
        s_playing = 0;
        s_ended = 0;
        s_positionMicroseconds = 0;
        s_lastDecodedQuantum = ulong.MaxValue;
        ChromiumMediaPipelineRuntime.ResetTimeline();
        if (s_kind == DefenderAvMediaKind.Video) DecodeVideoFrame(0);
    }

    internal static bool Pump()
    {
        if (!Loaded || s_kind != DefenderAvMediaKind.Video) return false;
        ulong target = s_positionMicroseconds;
        if (s_playing != 0)
        {
            target = (Kernel.ClockTicks - s_startedTick) * 10000UL;
            if (s_durationMicroseconds != 0 && target >= s_durationMicroseconds)
            {
                target = s_durationMicroseconds > 0 ? s_durationMicroseconds - 1UL : 0;
                s_playing = 0;
                s_ended = 1;
            }
        }
        ulong quantum = target / VideoDecodeQuantumMicroseconds;
        if (quantum == s_lastDecodedQuantum) return true;
        if (!DecodeVideoFrame(target))
        {
            s_playing = 0;
            return false;
        }
        s_lastDecodedQuantum = quantum;
        s_positionMicroseconds = target;
        return true;
    }

    internal static void Unload()
    {
        s_playing = 0;
        s_loaded = 0;
        s_ended = 0;
        if (s_encoded != null && s_encodedLength > 0) Zero(s_encoded, s_encodedLength);
        if (s_decoded != null) Zero(s_decoded, MaximumDecodedBytes);
        s_encodedLength = 0;
        s_codec = DefenderMediaCodec.Unknown;
        s_kind = DefenderAvMediaKind.Unknown;
        s_durationMicroseconds = 0;
        s_positionMicroseconds = 0;
        s_startedTick = 0;
        s_lastDecodedQuantum = ulong.MaxValue;
        s_sampleRate = s_channels = s_bitsPerSample = 0;
        ChromiumMediaPipelineRuntime.ResetTimeline();
    }

    private static bool DecodeVideoFrame(ulong targetMicroseconds)
    {
        if (s_encoded == null || s_decoded == null || s_encodedLength <= 0) return false;
        int decoded, width, height, stride;
        ulong presentation;
        bool endOfStream;
        Zero(s_decoded, MaximumDecodedBytes);
        if (!ChromiumAvCodecRuntime.TryDecodeVideoFrame(s_encoded, s_encodedLength, s_codec,
            targetMicroseconds, s_decoded, MaximumDecodedBytes, out decoded, out width, out height,
            out stride, out presentation, out endOfStream)) return false;
        if (!ChromiumMediaPipelineRuntime.SubmitVideoFrame(s_decoded, width, height, stride,
            presentation)) return false;
        if (endOfStream) { s_playing = 0; s_ended = 1; }
        return true;
    }

    private static bool IsAllowedCodec(DefenderMediaCodec codec)
    {
        return codec == DefenderMediaCodec.Pcm || codec == DefenderMediaCodec.Vorbis ||
            codec == DefenderMediaCodec.Vp8 || codec == DefenderMediaCodec.Vp9 ||
            codec == DefenderMediaCodec.H264 || codec == DefenderMediaCodec.Aac;
    }

    private static void Zero(byte* memory, int length)
    {
        if (memory == null || length <= 0) return;
        for (int index = 0; index < length; index++) memory[index] = 0;
    }
}
