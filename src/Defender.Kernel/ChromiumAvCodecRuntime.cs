using System;
using System.Runtime.InteropServices;

internal enum DefenderAvOperation : uint
{
    Probe = 1,
    DecodeAudio = 2,
    DecodeVideoFrame = 3
}

internal enum DefenderAvMediaKind : uint
{
    Unknown = 0,
    Audio = 1,
    Video = 2
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderAvProviderRequest
{
    internal uint Magic;
    internal uint AbiVersion;
    internal DefenderAvOperation Operation;
    internal uint Flags;
    internal uint InputLength;
    internal uint OutputCapacity;
    internal DefenderMediaCodec CodecHint;
    internal uint StreamIndex;
    internal ulong TargetTimeMicroseconds;
    internal uint MaximumWidth;
    internal uint MaximumHeight;
    internal uint MaximumChannels;
    internal uint MaximumSampleRate;
    internal fixed uint Reserved[8];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderAvProviderResult
{
    internal uint Magic;
    internal uint AbiVersion;
    internal int Status;
    internal DefenderAvMediaKind MediaKind;
    internal DefenderMediaCodec Codec;
    internal uint OutputLength;
    internal uint Width;
    internal uint Height;
    internal uint Stride;
    internal uint PixelFormat;
    internal uint SampleRate;
    internal uint Channels;
    internal uint BitsPerSample;
    internal ulong DurationMicroseconds;
    internal ulong PresentationTimeMicroseconds;
    internal uint KeyFrame;
    internal uint EndOfStream;
    internal fixed uint Reserved[8];
}

internal static unsafe class ChromiumAvCodecRuntime
{
    private const uint ProviderAbi = 1;
    private const uint RequestMagic = 0x36525641U; // AVR6
    private const uint ResultMagic = 0x36535641U;  // AVS6
    private const ulong ControlAddress = 0x0000008006000000UL;
    private const ulong InputAddress = 0x0000008006200000UL;
    private const ulong OutputAddress = 0x0000008006A00000UL;
    private const int ControlCapacity = 16 * 1024;
    private const int InputCapacity = 8 * 1024 * 1024;
    private const int OutputCapacity = 16 * 1024 * 1024;
    private const int MaximumProviderImage = 48 * 1024 * 1024;

    private static KernelMutex s_mutex;
    private static ulong s_controlPhysical;
    private static ulong s_inputPhysical;
    private static ulong s_outputPhysical;
    private static byte s_initialized;
    private static byte s_providerVerified;
    private static uint s_generation;

    internal static bool ProviderReady
    {
        get
        {
            if (s_initialized == 0) Initialize();
            return s_providerVerified != 0 && CryptographicEntropy.Ready;
        }
    }

    internal static uint Generation => s_generation;
    internal static bool VorbisReady => ProviderReady;
    internal static bool Vp8Ready => ProviderReady;
    internal static bool Vp9Ready => ProviderReady;
    internal static bool H264Ready => ProviderReady;
    internal static bool AacReady => ProviderReady;

    internal static bool Initialize()
    {
        if (s_initialized != 0) return ProviderReady;
        s_initialized = 1;
        if (!MediaProviderPinsGenerated.AvProviderConfigured)
        {
            Kernel.ConsoleWriteLine("[AV] No hash-pinned FFmpeg provider configured; standard A/V remains fail closed.");
            return false;
        }
        s_controlPhysical = Kernel.AllocateContiguousPhysicalPagesForDma((nuint)(ControlCapacity / 4096));
        s_inputPhysical = Kernel.AllocateContiguousPhysicalPagesForDma((nuint)(InputCapacity / 4096));
        s_outputPhysical = Kernel.AllocateContiguousPhysicalPagesForDma((nuint)(OutputCapacity / 4096));
        if (s_controlPhysical == 0 || s_inputPhysical == 0 || s_outputPhysical == 0)
        {
            Kernel.ConsoleWriteLine("[AV] Provider shared-buffer allocation failed.");
            return false;
        }
        Zero((byte*)s_controlPhysical, ControlCapacity);
        Zero((byte*)s_inputPhysical, InputCapacity);
        Zero((byte*)s_outputPhysical, OutputCapacity);
        s_providerVerified = VerifyProviderImage() ? (byte)1 : (byte)0;
        Kernel.ConsoleWriteLine(s_providerVerified != 0
            ? "[AV] Hash-pinned sandboxed FFmpeg allowlist provider ready."
            : "[AV] Provider missing, malformed, or hash mismatch; standard A/V remains blocked.");
        return ProviderReady;
    }

    internal static bool TryProbe(byte* input, int inputLength, out DefenderAvProviderResult result)
    {
        return Invoke(DefenderAvOperation.Probe, input, inputLength, DefenderMediaCodec.Unknown,
            0, null, 0, out result);
    }

    internal static bool TryDecodeAudio(byte* input, int inputLength, DefenderMediaCodec codecHint,
        byte* destination, int capacity, out int decodedBytes, out uint sampleRate,
        out uint channels, out uint bitsPerSample, out ulong durationMicroseconds)
    {
        decodedBytes = 0;
        sampleRate = 0;
        channels = 0;
        bitsPerSample = 0;
        durationMicroseconds = 0;
        DefenderAvProviderResult result;
        if (!Invoke(DefenderAvOperation.DecodeAudio, input, inputLength, codecHint, 0,
            destination, capacity, out result) || result.MediaKind != DefenderAvMediaKind.Audio ||
            result.OutputLength == 0 || result.OutputLength > (uint)capacity) return false;
        decodedBytes = (int)result.OutputLength;
        sampleRate = result.SampleRate;
        channels = result.Channels;
        bitsPerSample = result.BitsPerSample;
        durationMicroseconds = result.DurationMicroseconds;
        return sampleRate >= 8000 && sampleRate <= 192000 && channels >= 1 && channels <= 8 &&
            bitsPerSample == 16;
    }

    internal static bool TryDecodeVideoFrame(byte* input, int inputLength, DefenderMediaCodec codecHint,
        ulong targetTimeMicroseconds, byte* destination, int capacity, out int decodedBytes,
        out int width, out int height, out int stride, out ulong presentationTimeMicroseconds,
        out bool endOfStream)
    {
        decodedBytes = 0;
        width = height = stride = 0;
        presentationTimeMicroseconds = 0;
        endOfStream = false;
        DefenderAvProviderResult result;
        if (!Invoke(DefenderAvOperation.DecodeVideoFrame, input, inputLength, codecHint,
            targetTimeMicroseconds, destination, capacity, out result) ||
            result.MediaKind != DefenderAvMediaKind.Video || result.OutputLength == 0 ||
            result.OutputLength > (uint)capacity || result.Width == 0 || result.Height == 0 ||
            result.Width > 4096 || result.Height > 4096 || result.Stride < result.Width * 4U ||
            (ulong)result.Stride * result.Height > result.OutputLength) return false;
        decodedBytes = (int)result.OutputLength;
        width = (int)result.Width;
        height = (int)result.Height;
        stride = (int)result.Stride;
        presentationTimeMicroseconds = result.PresentationTimeMicroseconds;
        endOfStream = result.EndOfStream != 0;
        return true;
    }

    private static bool Invoke(DefenderAvOperation operation, byte* input, int inputLength,
        DefenderMediaCodec codecHint, ulong targetTimeMicroseconds, byte* destination, int capacity,
        out DefenderAvProviderResult resultCopy)
    {
        resultCopy = default;
        if (!ProviderReady || input == null || inputLength <= 0 || inputLength > InputCapacity ||
            (destination == null && operation != DefenderAvOperation.Probe) || capacity < 0 ||
            capacity > OutputCapacity) return false;
        s_mutex.Acquire();
        byte* providerImage;
        bool success = InvokeLocked(operation, input, inputLength, codecHint, targetTimeMicroseconds,
            destination, capacity, out resultCopy, out providerImage);
        if (providerImage != null) Kernel.FreeKernelMemory(providerImage);
        Zero((byte*)s_controlPhysical, ControlCapacity);
        Zero((byte*)s_inputPhysical,
            inputLength > 0 && inputLength <= InputCapacity ? inputLength : InputCapacity);
        if (capacity > 0)
            Zero((byte*)s_outputPhysical, capacity <= OutputCapacity ? capacity : OutputCapacity);
        s_mutex.Release(Kernel.CurrentKernelThreadId);
        return success;
    }

    private static bool InvokeLocked(DefenderAvOperation operation, byte* input, int inputLength,
        DefenderMediaCodec codecHint, ulong targetTimeMicroseconds, byte* destination, int capacity,
        out DefenderAvProviderResult resultCopy, out byte* providerImage)
    {
        resultCopy = default;
        providerImage = null;
        Zero((byte*)s_controlPhysical, ControlCapacity);
        Zero((byte*)s_inputPhysical, inputLength);
        if (capacity > 0) Zero((byte*)s_outputPhysical, capacity);
        for (int index = 0; index < inputLength; index++)
            ((byte*)s_inputPhysical)[index] = input[index];
        DefenderAvProviderRequest* request = (DefenderAvProviderRequest*)s_controlPhysical;
        request->Magic = RequestMagic;
        request->AbiVersion = ProviderAbi;
        request->Operation = operation;
        request->InputLength = (uint)inputLength;
        request->OutputCapacity = (uint)capacity;
        request->CodecHint = codecHint;
        request->TargetTimeMicroseconds = targetTimeMicroseconds;
        request->MaximumWidth = 4096;
        request->MaximumHeight = 4096;
        request->MaximumChannels = 8;
        request->MaximumSampleRate = 192000;

        int imageLength;
        if (!LoadProviderImage(out providerImage, out imageLength)) return false;
        byte* name = stackalloc byte[12]
        {
            (byte)'a',(byte)'v',(byte)'_',(byte)'c',(byte)'o',(byte)'d',(byte)'e',(byte)'c',(byte)'d',0,0,0
        };
        UserProcess* process = ProtectedExecution.CreateChromiumProcess(name, 9, 0,
            ChromiumProcessRole.MediaCodecService);
        bool prepared = process != null &&
            ProtectedExecution.PrepareElfProcess(process, providerImage, (nuint)imageLength) &&
            UserAddressSpaceManager.MapPhysicalRange(process, ControlAddress, s_controlPhysical,
                ControlCapacity, true) &&
            UserAddressSpaceManager.MapPhysicalRange(process, InputAddress, s_inputPhysical,
                InputCapacity, false) &&
            UserAddressSpaceManager.MapPhysicalRange(process, OutputAddress, s_outputPhysical,
                OutputCapacity, true);
        if (!prepared) return false;
        int exitCode = ProtectedExecution.Enter(process);
        DefenderAvProviderResult* result = (DefenderAvProviderResult*)(s_controlPhysical + 4096);
        if (exitCode != 0 || result->Magic != ResultMagic || result->AbiVersion != ProviderAbi ||
            result->Status != 0 || result->OutputLength > (uint)capacity) return false;
        resultCopy = *result;
        if (destination != null && result->OutputLength != 0)
            for (uint index = 0; index < result->OutputLength; index++)
                destination[index] = ((byte*)s_outputPhysical)[index];
        s_generation++;
        if (s_generation == 0) s_generation = 1;
        return true;
    }

    private static bool VerifyProviderImage()
    {
        byte* image;
        int length;
        if (!LoadProviderImage(out image, out length)) return false;
        bool valid = false;
        if (length > 0 && length <= MaximumProviderImage &&
            Elf64Loader.HasDefenderIdentity(image, (nuint)length) && ValidateStaticPie(image, length))
        {
            byte* expected = stackalloc byte[32];
            byte* actual = stackalloc byte[32];
            if (MediaProviderPins.TryGetAvProviderSha256(expected))
            {
                Sha256Context context = default;
                DefenderCrypto.Sha256Initialize(&context);
                DefenderCrypto.Sha256Update(&context, image, length);
                DefenderCrypto.Sha256Finalize(&context, actual);
                uint difference = 0;
                for (int index = 0; index < 32; index++)
                    difference |= (uint)(actual[index] ^ expected[index]);
                valid = difference == 0;
            }
            Zero(actual, 32);
            Zero(expected, 32);
        }
        Kernel.FreeKernelMemory(image);
        return valid;
    }

    private static bool LoadProviderImage(out byte* image, out int length)
    {
        image = null;
        length = 0;
        byte* path = stackalloc byte[64];
        int pathLength = PlatformText.Copy(path, 64, MediaProviderPins.AvProviderPath);
        uint fileSize, cluster;
        byte attributes;
        if (!StorageStack.GetFileInfo(path, pathLength, out fileSize, out cluster, out attributes) ||
            (attributes & 0x10) != 0 || fileSize == 0 || fileSize > MaximumProviderImage) return false;
        _ = cluster;
        image = (byte*)Kernel.AllocateKernelMemory((nuint)fileSize, 64);
        if (image == null) return false;
        int read;
        if (!StorageStack.ReadFile(path, pathLength, image, (int)fileSize, out read) || read != (int)fileSize)
        {
            Kernel.FreeKernelMemory(image);
            image = null;
            return false;
        }
        length = read;
        return true;
    }

    private static bool ValidateStaticPie(byte* image, int length)
    {
        if (image == null || length < 64 || image[4] != 2 || image[5] != 1 ||
            Read16(image + 16) != 3 || Read16(image + 18) != 0x3E) return false;
        ulong programOffset = Read64(image + 32);
        ushort entrySize = Read16(image + 54);
        ushort count = Read16(image + 56);
        if (entrySize < 56 || count == 0 || programOffset > (ulong)length ||
            (ulong)count * entrySize > (ulong)length - programOffset) return false;
        bool dynamic = false;
        for (int index = 0; index < count; index++)
        {
            byte* header = image + programOffset + (ulong)index * entrySize;
            uint type = Read32(header);
            if (type == 3) return false;
            if (type == 2) dynamic = true;
            if (type == 1)
            {
                uint flags = Read32(header + 4);
                if ((flags & 3U) == 3U) return false;
                ulong fileOffset = Read64(header + 8);
                ulong fileLength = Read64(header + 32);
                if (fileOffset > (ulong)length || fileLength > (ulong)length - fileOffset) return false;
            }
        }
        return dynamic;
    }

    private static ushort Read16(byte* value) => (ushort)(value[0] | value[1] << 8);
    private static uint Read32(byte* value) =>
        (uint)(value[0] | value[1] << 8 | value[2] << 16 | value[3] << 24);
    private static ulong Read64(byte* value) => Read32(value) | ((ulong)Read32(value + 4) << 32);
    private static void Zero(byte* memory, int length)
    {
        if (memory == null || length <= 0) return;
        for (int index = 0; index < length; index++) memory[index] = 0;
    }
}
