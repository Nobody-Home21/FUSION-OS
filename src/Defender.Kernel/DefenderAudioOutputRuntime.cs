using System.Runtime.InteropServices;

internal enum DefenderAudioBackend : uint
{
    None = 0,
    PcSpeakerPcmFallback = 1,
    IntelHda = 2,
    Ac97 = 3
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderAudioOutputStatus
{
    internal uint AbiVersion;
    internal DefenderAudioBackend ActiveBackend;
    internal uint PcmPlaybackReady;
    internal uint HighFidelityReady;
    internal uint MaximumChannels;
    internal uint MaximumSampleRate;
    internal uint MaximumBitsPerSample;
    internal uint MaximumDurationSeconds;
    internal uint ControllerCount;
    internal uint Generation;
}

internal static unsafe class DefenderAudioOutputRuntime
{
    private const uint AbiVersion = 1;
    private const uint MaximumDurationSeconds = 60;
    private static DefenderAudioBackend s_backend;
    private static uint s_generation;
    private static byte s_initialized;

    internal static bool Ready => s_initialized != 0 && s_backend != DefenderAudioBackend.None;
    internal static bool HighFidelityReady => s_backend == DefenderAudioBackend.IntelHda ||
        s_backend == DefenderAudioBackend.Ac97;
    internal static uint Generation => s_generation;

    internal static bool Initialize()
    {
        if (s_initialized != 0) return Ready;
        s_initialized = 1;
        // The v0.36 build has a bounded, synchronous PCM path through the legacy PC-speaker
        // backend. PCI HDA/AC97 controllers are detected but are never advertised as usable
        // until DMA, interrupts, reset recovery, and mixer isolation are runtime-certified.
        s_backend = SoundManager.IsInitialized
            ? DefenderAudioBackend.PcSpeakerPcmFallback : DefenderAudioBackend.None;
        s_generation = 1;
        return Ready;
    }

    internal static bool SubmitPcm(byte* samples, int sampleBytes, uint sampleRate,
        ushort channels, ushort bitsPerSample)
    {
        if (s_initialized == 0 && !Initialize()) return false;
        if (samples == null || sampleBytes <= 0 || sampleRate < 8000 || sampleRate > 48000 ||
            channels == 0 || channels > 2 || (bitsPerSample != 8 && bitsPerSample != 16)) return false;
        ulong frameBytes = (ulong)(bitsPerSample / 8U) * channels;
        if (frameBytes == 0 || (ulong)sampleBytes / frameBytes > (ulong)sampleRate * MaximumDurationSeconds)
            return false;
        bool played = s_backend == DefenderAudioBackend.PcSpeakerPcmFallback &&
            SoundManager.PlayPcmFallback(samples, sampleBytes, sampleRate, channels, bitsPerSample);
        if (played)
        {
            s_generation++;
            if (s_generation == 0) s_generation = 1;
        }
        return played;
    }

    internal static DefenderAudioOutputStatus QueryStatus()
    {
        if (s_initialized == 0) Initialize();
        DefenderAudioOutputStatus status = default;
        status.AbiVersion = AbiVersion;
        status.ActiveBackend = s_backend;
        status.PcmPlaybackReady = Ready ? 1U : 0U;
        status.HighFidelityReady = HighFidelityReady ? 1U : 0U;
        status.MaximumChannels = 2;
        status.MaximumSampleRate = 48000;
        status.MaximumBitsPerSample = 16;
        status.MaximumDurationSeconds = MaximumDurationSeconds;
        status.ControllerCount = (uint)SoundManager.ControllerCount;
        status.Generation = s_generation;
        return status;
    }
}
