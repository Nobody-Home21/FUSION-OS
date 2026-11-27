using System;
using System.Runtime.InteropServices;

internal enum DefenderImageCodec : uint
{
    Auto = 0,
    Bmp = 1,
    Png = 2,
    Jpeg = 3,
    Gif = 4,
    WebP = 5
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderMediaProviderRequest
{
    internal uint Magic;
    internal uint AbiVersion;
    internal uint Operation;
    internal uint Codec;
    internal uint InputLength;
    internal uint OutputCapacity;
    internal uint MaximumWidth;
    internal uint MaximumHeight;
    internal uint Flags;
    internal fixed uint Reserved[7];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderMediaProviderResult
{
    internal uint Magic;
    internal uint AbiVersion;
    internal uint Status;
    internal uint Codec;
    internal uint Width;
    internal uint Height;
    internal uint Stride;
    internal uint FrameCount;
    internal uint OutputLength;
    internal uint DurationMilliseconds;
    internal uint HasAlpha;
    internal fixed uint Reserved[5];
}

internal static unsafe class ChromiumMediaCodecRuntime
{
    private const uint ProviderAbi = 3;
    private const uint RequestMagic = 0x444D5236U;
    private const uint ResultMagic = 0x444D5336U;
    private const uint DecodeImageOperation = 1;
    private const uint StatusSuccess = 0;
    private const ulong InputAddress = 0x0000008002000000UL;
    private const ulong OutputAddress = 0x0000008002400000UL;
    private const ulong ControlAddress = 0x0000008003400000UL;
    private const ulong TlsAddress = 0x0000008003402000UL;
    private const int InputCapacity = 4 * 1024 * 1024;
    private const int OutputCapacity = 16 * 1024 * 1024;
    private const int ControlCapacity = 2 * 4096;
    private const int TlsCapacity = 4096;
    private const int MaximumDimension = 2048;
    private const int MaximumProviderImage = 4 * 1024 * 1024;

    private static KernelMutex s_mutex;
    private static ulong s_inputPhysical;
    private static ulong s_outputPhysical;
    private static ulong s_controlPhysical;
    private static ulong s_tlsPhysical;
    private static byte s_initialized;
    private static byte s_providerVerified;
    private static uint s_decodeGeneration;

    internal static bool Initialized => s_initialized != 0;
    internal static bool ImageProviderReady => s_providerVerified != 0;
    internal static uint DecodeGeneration => s_decodeGeneration;

    internal static bool Initialize()
    {
        if (s_initialized != 0) return s_providerVerified != 0;
        s_inputPhysical = Kernel.AllocateContiguousPhysicalPagesForDma((nuint)(InputCapacity / 4096));
        s_outputPhysical = Kernel.AllocateContiguousPhysicalPagesForDma((nuint)(OutputCapacity / 4096));
        s_controlPhysical = Kernel.AllocateContiguousPhysicalPagesForDma((nuint)(ControlCapacity / 4096));
        s_tlsPhysical = Kernel.AllocateContiguousPhysicalPagesForDma(1);
        if (s_inputPhysical == 0 || s_outputPhysical == 0 || s_controlPhysical == 0 || s_tlsPhysical == 0)
        {
            Kernel.ConsoleWriteLine("[MEDIA] Codec provider DMA allocation failed; compressed image decode remains unavailable.");
            return false;
        }
        Zero((byte*)s_inputPhysical, InputCapacity);
        Zero((byte*)s_outputPhysical, OutputCapacity);
        Zero((byte*)s_controlPhysical, ControlCapacity);
        Zero((byte*)s_tlsPhysical, TlsCapacity);
        s_initialized = 1;
        s_providerVerified = VerifyProviderImage() ? (byte)1 : (byte)0;
        Kernel.ConsoleWriteLine(s_providerVerified != 0
            ? "[MEDIA] Sandboxed BMP/PNG/JPEG/GIF/WebP codec provider verified."
            : "[MEDIA] Codec provider missing or hash-invalid; compressed decode denied.");
        return s_providerVerified != 0;
    }

    internal static bool TryDecodeImage(byte* encoded, int encodedLength, byte* destination,
        int destinationCapacity, out int width, out int height, out int stride,
        out DefenderImageCodec codec, out bool hasAlpha)
    {
        width = height = stride = 0;
        codec = DefenderImageCodec.Auto;
        hasAlpha = false;
        if (s_initialized == 0) Initialize();
        if (s_providerVerified == 0 || encoded == null || encodedLength <= 0 ||
            encodedLength > InputCapacity || destination == null || destinationCapacity <= 0 ||
            destinationCapacity > OutputCapacity || !CryptographicEntropy.Ready) return false;

        s_mutex.Acquire();
        byte* providerImage;
        bool success = TryDecodeImageLocked(encoded, encodedLength, destination, destinationCapacity,
            out width, out height, out stride, out codec, out hasAlpha, out providerImage);
        if (providerImage != null) Kernel.FreeKernelMemory(providerImage);
        Zero((byte*)s_inputPhysical,
            encodedLength > 0 && encodedLength <= InputCapacity ? encodedLength : InputCapacity);
        Zero((byte*)s_tlsPhysical, TlsCapacity);
        s_mutex.Release(Kernel.CurrentKernelThreadId);
        return success;
    }

    private static bool TryDecodeImageLocked(byte* encoded, int encodedLength, byte* destination,
        int destinationCapacity, out int width, out int height, out int stride,
        out DefenderImageCodec codec, out bool hasAlpha, out byte* providerImage)
    {
        width = height = stride = 0;
        codec = DefenderImageCodec.Auto;
        hasAlpha = false;
        providerImage = null;
        Zero((byte*)s_inputPhysical, encodedLength);
        for (int index = 0; index < encodedLength; index++)
            ((byte*)s_inputPhysical)[index] = encoded[index];
        Zero((byte*)s_outputPhysical, destinationCapacity);
        Zero((byte*)s_controlPhysical, ControlCapacity);
        Zero((byte*)s_tlsPhysical, TlsCapacity);

        DefenderMediaProviderRequest* request = (DefenderMediaProviderRequest*)s_controlPhysical;
        request->Magic = RequestMagic;
        request->AbiVersion = ProviderAbi;
        request->Operation = DecodeImageOperation;
        request->Codec = (uint)DefenderImageCodec.Auto;
        request->InputLength = (uint)encodedLength;
        request->OutputCapacity = (uint)destinationCapacity;
        request->MaximumWidth = MaximumDimension;
        request->MaximumHeight = MaximumDimension;

        *(uint*)s_tlsPhysical = 1U;
        *(uint*)(s_tlsPhysical + 4) = 0xFFFFFFFFU;
        if (!CryptographicEntropy.Fill((byte*)(s_tlsPhysical + 0x28), (nuint)8)) return false;

        int imageLength;
        if (!LoadProviderImage(out providerImage, out imageLength)) return false;
        byte* name = stackalloc byte[13]
        {
            (byte)'m',(byte)'e',(byte)'d',(byte)'i',(byte)'a',(byte)'_',
            (byte)'c',(byte)'o',(byte)'d',(byte)'e',(byte)'c',(byte)'d',0
        };
        UserProcess* process = ProtectedExecution.CreateChromiumProcess(
            name, 12, 0, ChromiumProcessRole.MediaCodecService);
        bool prepared = process != null &&
            ProtectedExecution.PrepareElfProcess(process, providerImage, (nuint)imageLength) &&
            UserAddressSpaceManager.MapPhysicalRange(process, InputAddress, s_inputPhysical,
                InputCapacity, false) &&
            UserAddressSpaceManager.MapPhysicalRange(process, OutputAddress, s_outputPhysical,
                OutputCapacity, true) &&
            UserAddressSpaceManager.MapPhysicalRange(process, ControlAddress, s_controlPhysical,
                ControlCapacity, true) &&
            UserAddressSpaceManager.MapPhysicalRange(process, TlsAddress, s_tlsPhysical,
                TlsCapacity, true);
        if (!prepared) return false;
        process->UserFsBase = TlsAddress;
        int exitCode = ProtectedExecution.Enter(process);
        DefenderMediaProviderResult* result =
            (DefenderMediaProviderResult*)(s_controlPhysical + 4096);
        if (exitCode != 0 || result->Magic != ResultMagic || result->AbiVersion != ProviderAbi ||
            result->Status != StatusSuccess || result->Width == 0 || result->Height == 0 ||
            result->Width > MaximumDimension || result->Height > MaximumDimension ||
            result->Stride < result->Width * 4U || result->OutputLength == 0 ||
            result->OutputLength > (uint)destinationCapacity ||
            result->OutputLength > result->Stride * result->Height) return false;
        for (uint index = 0; index < result->OutputLength; index++)
            destination[index] = ((byte*)s_outputPhysical)[index];
        width = (int)result->Width;
        height = (int)result->Height;
        stride = (int)result->Stride;
        codec = (DefenderImageCodec)result->Codec;
        hasAlpha = result->HasAlpha != 0;
        s_decodeGeneration++;
        if (s_decodeGeneration == 0) s_decodeGeneration = 1;
        return true;
    }

    private static bool VerifyProviderImage()
    {
        byte* image;
        int length;
        if (!LoadProviderImage(out image, out length)) return false;
        bool valid = false;
        if (length > 0 && length <= MaximumProviderImage &&
            Elf64Loader.HasDefenderIdentity(image, (nuint)length) &&
            ValidateProviderElf(image, length))
        {
            byte* digest = stackalloc byte[32];
            Sha256Context context = default;
            DefenderCrypto.Sha256Initialize(&context);
            DefenderCrypto.Sha256Update(&context, image, length);
            DefenderCrypto.Sha256Finalize(&context, digest);
            byte* expected = stackalloc byte[32]
            {
                0x15,0x45,0xf6,0xb4,0x7a,0x42,0x40,0x29,
                0xa8,0x04,0xba,0x3e,0xdd,0x4e,0x71,0x09,
                0xcb,0x81,0x28,0x17,0x4d,0xf7,0xcf,0xb4,
                0xf8,0x4f,0xca,0x6d,0xc4,0x01,0x01,0x14
            };
            uint difference = 0;
            for (int index = 0; index < 32; index++)
                difference |= (uint)(digest[index] ^ expected[index]);
            valid = difference == 0;
            Zero(digest, 32);
        }
        Kernel.FreeKernelMemory(image);
        return valid;
    }

    private static bool ValidateProviderElf(byte* image, int length)
    {
        Elf64Loader.Header* header;
        return Elf64Loader.Validate(image, (nuint)length, out header);
    }

    private static bool LoadProviderImage(out byte* image, out int length)
    {
        image = null;
        length = 0;
        byte* path = stackalloc byte[64];
        int pathLength = PlatformText.Copy(path, 64, "SYSTEM/CODECS/MEDIACOD.ELF");
        uint fileSize, cluster;
        byte attributes;
        if (!StorageStack.GetFileInfo(path, pathLength, out fileSize, out cluster, out attributes) ||
            (attributes & 0x10) != 0 || fileSize == 0 || fileSize > MaximumProviderImage) return false;
        _ = cluster;
        image = (byte*)Kernel.AllocateKernelMemory(fileSize, 16);
        if (image == null) return false;
        int read;
        if (!StorageStack.ReadFile(path, pathLength, image, (int)fileSize, out read) ||
            read != (int)fileSize)
        {
            Kernel.FreeKernelMemory(image);
            image = null;
            return false;
        }
        length = read;
        return true;
    }

    private static void Zero(byte* memory, int length)
    {
        if (memory == null || length <= 0) return;
        for (int index = 0; index < length; index++) memory[index] = 0;
    }
}

internal static unsafe class DefenderPcmPlayback
{
    internal static bool PlayWav(byte* data, int length)
    {
        if (data == null || length < 44 ||
            data[0] != (byte)'R' || data[1] != (byte)'I' || data[2] != (byte)'F' || data[3] != (byte)'F' ||
            data[8] != (byte)'W' || data[9] != (byte)'A' || data[10] != (byte)'V' || data[11] != (byte)'E') return false;
        int position = 12;
        ushort format = 0, channels = 0, bits = 0;
        uint sampleRate = 0;
        byte* samples = null;
        int sampleBytes = 0;
        while (position + 8 <= length)
        {
            uint id = Read32(data + position);
            uint chunkLength = Read32(data + position + 4);
            position += 8;
            if (chunkLength > (uint)(length - position)) return false;
            if (id == 0x20746D66U && chunkLength >= 16)
            {
                format = Read16(data + position);
                channels = Read16(data + position + 2);
                sampleRate = Read32(data + position + 4);
                bits = Read16(data + position + 14);
            }
            else if (id == 0x61746164U)
            {
                samples = data + position;
                sampleBytes = (int)chunkLength;
            }
            position += (int)((chunkLength + 1U) & ~1U);
        }
        if (format != 1 || channels == 0 || channels > 2 || sampleRate < 8000 || sampleRate > 48000 ||
            (bits != 8 && bits != 16) || samples == null || sampleBytes == 0) return false;
        return ChromiumMediaPipelineRuntime.PlayPcm(samples, sampleBytes, sampleRate, channels, bits);
    }

    private static ushort Read16(byte* data) => (ushort)(data[0] | data[1] << 8);
    private static uint Read32(byte* data) =>
        (uint)(data[0] | data[1] << 8 | data[2] << 16 | data[3] << 24);
}

internal static unsafe class SoftwareVideoPresenter
{
    private const int MaximumFrameBytes = 16 * 1024 * 1024;
    private static byte* s_frame;
    private static int s_length;
    private static int s_width;
    private static int s_height;
    private static int s_stride;
    private static ulong s_timestampMicroseconds;
    private static uint s_generation;
    private static SpinLock s_guard;

    internal static bool Ready => s_frame != null;
    internal static uint Generation => s_generation;

    internal static bool Initialize()
    {
        if (s_frame != null) return true;
        s_frame = (byte*)Kernel.AllocateKernelMemory(MaximumFrameBytes, 64);
        if (s_frame == null) return false;
        for (int index = 0; index < MaximumFrameBytes; index++) s_frame[index] = 0;
        return true;
    }

    internal static bool SubmitBgraFrame(byte* source, int width, int height, int stride,
        ulong timestampMicroseconds)
    {
        if (s_frame == null && !Initialize()) return false;
        if (source == null || width <= 0 || height <= 0 || width > 2048 || height > 2048 ||
            stride < width * 4 || (ulong)(uint)stride * (ulong)(uint)height > MaximumFrameBytes) return false;
        int length = stride * height;
        s_guard.Enter();
        for (int index = 0; index < length; index++) s_frame[index] = source[index];
        s_length = length;
        s_width = width;
        s_height = height;
        s_stride = stride;
        s_timestampMicroseconds = timestampMicroseconds;
        s_generation++;
        if (s_generation == 0) s_generation = 1;
        s_guard.Exit();
        return true;
    }

    internal static bool TryGetFrame(out byte* frame, out int length, out int width,
        out int height, out int stride, out ulong timestampMicroseconds, out uint generation)
    {
        frame = null; length = width = height = stride = 0; timestampMicroseconds = 0; generation = 0;
        if (s_frame == null || s_length <= 0) return false;
        s_guard.Enter();
        frame = s_frame;
        length = s_length;
        width = s_width;
        height = s_height;
        stride = s_stride;
        timestampMicroseconds = s_timestampMicroseconds;
        generation = s_generation;
        s_guard.Exit();
        return true;
    }

    internal static void Clear()
    {
        if (s_frame == null) return;
        s_guard.Enter();
        for (int index = 0; index < s_length; index++) s_frame[index] = 0;
        s_length = s_width = s_height = s_stride = 0;
        s_timestampMicroseconds = 0;
        s_guard.Exit();
    }
}


internal static unsafe class DefenderRawVideoPlayback
{
    private const uint Magic = 0x31564644U; // DFV1
    private const int MaximumBytes = 16 * 1024 * 1024;
    private const int HeaderBytes = 24;
    private static byte* s_data;
    private static int s_length;
    private static int s_width;
    private static int s_height;
    private static int s_stride;
    private static int s_frameCount;
    private static int s_frameRate;
    private static int s_currentFrame;
    private static ulong s_startedTick;
    private static byte s_playing;

    internal static bool Loaded => s_data != null && s_length > HeaderBytes;
    internal static bool Playing => s_playing != 0;
    internal static int Width => s_width;
    internal static int Height => s_height;
    internal static int FrameCount => s_frameCount;
    internal static int CurrentFrame => s_currentFrame;

    internal static bool Load(byte* data, int length)
    {
        if (data == null || length < HeaderBytes || length > MaximumBytes || Read32(data) != Magic) return false;
        int width = Read16(data + 4);
        int height = Read16(data + 6);
        int frameRate = Read16(data + 8);
        int frameCount = Read16(data + 10);
        int stride = (int)Read32(data + 12);
        uint flags = Read32(data + 16);
        uint reserved = Read32(data + 20);
        if (width <= 0 || height <= 0 || width > 1920 || height > 1080 ||
            frameRate <= 0 || frameRate > 60 || frameCount <= 0 || frameCount > 600 ||
            stride < width * 4 || flags != 1 || reserved != 0) return false;
        ulong frameBytes = (ulong)(uint)stride * (ulong)(uint)height;
        ulong required = HeaderBytes + frameBytes * (ulong)(uint)frameCount;
        if (required != (ulong)(uint)length || required > MaximumBytes) return false;
        if (s_data == null) s_data = (byte*)Kernel.AllocateKernelMemory(MaximumBytes, 64);
        if (s_data == null) return false;
        for (int index = 0; index < length; index++) s_data[index] = data[index];
        for (int index = length; index < s_length; index++) s_data[index] = 0;
        s_length = length;
        s_width = width;
        s_height = height;
        s_stride = stride;
        s_frameCount = frameCount;
        s_frameRate = frameRate;
        s_currentFrame = 0;
        s_startedTick = 0;
        s_playing = 0;
        return SubmitFrame(0);
    }

    internal static bool Play()
    {
        if (!Loaded) return false;
        s_startedTick = Kernel.ClockTicks - (ulong)((s_currentFrame * 100) / s_frameRate);
        s_playing = 1;
        return SubmitFrame(s_currentFrame);
    }

    internal static void Pause()
    {
        Pump();
        s_playing = 0;
    }

    internal static void Stop()
    {
        s_playing = 0;
        s_currentFrame = 0;
        if (Loaded) SubmitFrame(0);
    }

    internal static bool Pump()
    {
        if (!Loaded) return false;
        if (s_playing == 0) return SubmitFrame(s_currentFrame);
        ulong elapsedTicks = Kernel.ClockTicks - s_startedTick;
        ulong frame = elapsedTicks * (ulong)(uint)s_frameRate / 100UL;
        if (frame >= (ulong)(uint)s_frameCount)
        {
            frame = (ulong)(uint)(s_frameCount - 1);
            s_playing = 0;
        }
        if ((int)frame != s_currentFrame) s_currentFrame = (int)frame;
        return SubmitFrame(s_currentFrame);
    }

    internal static void Unload()
    {
        s_playing = 0;
        if (s_data != null)
            for (int index = 0; index < s_length; index++) s_data[index] = 0;
        s_length = s_width = s_height = s_stride = s_frameCount = s_frameRate = s_currentFrame = 0;
        s_startedTick = 0;
        SoftwareVideoPresenter.Clear();
        ChromiumMediaPipelineRuntime.ResetTimeline();
    }

    private static bool SubmitFrame(int frame)
    {
        if (!Loaded || frame < 0 || frame >= s_frameCount) return false;
        int frameBytes = s_stride * s_height;
        byte* pixels = s_data + HeaderBytes + frame * frameBytes;
        return ChromiumMediaPipelineRuntime.SubmitVideoFrame(pixels, s_width, s_height, s_stride,
            (ulong)(uint)frame * 1000000UL / (ulong)(uint)s_frameRate);
    }

    private static ushort Read16(byte* value) => (ushort)(value[0] | value[1] << 8);
    private static uint Read32(byte* value) =>
        (uint)(value[0] | value[1] << 8 | value[2] << 16 | value[3] << 24);
}

internal static unsafe class SandboxedMediaProviderRegistry
{
    private static uint s_generation = 1;

    internal static bool VorbisDecoderReady => ChromiumAvCodecRuntime.VorbisReady;
    internal static bool Vp8DecoderReady => ChromiumAvCodecRuntime.Vp8Ready;
    internal static bool Vp9DecoderReady => ChromiumAvCodecRuntime.Vp9Ready;
    internal static bool H264DecoderReady => ChromiumAvCodecRuntime.H264Ready;
    internal static bool AacDecoderReady => ChromiumAvCodecRuntime.AacReady;
    internal static bool VideoDecoderReady => ChromiumAvCodecRuntime.ProviderReady;

    // A production CDM requires a separately licensed, origin-bound implementation.
    // Merely placing an ELF file on disk never changes this state.
    internal static bool ProductionCdmReady => false;
    internal static uint Generation => s_generation + ChromiumAvCodecRuntime.Generation;

    internal static void Refresh()
    {
        ChromiumAvCodecRuntime.Initialize();
        s_generation++;
        if (s_generation == 0) s_generation = 1;
    }
}
