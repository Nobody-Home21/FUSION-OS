using System;
using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderOzoneDisplayInfo
{
    internal uint Width;
    internal uint Height;
    internal uint ScaleNumerator;
    internal uint ScaleDenominator;
    internal uint RefreshRateMilliHertz;
    internal uint PixelFormat;
    internal uint SoftwareRaster;
    internal uint Generation;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderOzoneDamageRect
{
    internal int X;
    internal int Y;
    internal int Width;
    internal int Height;
}

internal static unsafe class ChromiumSkiaSoftwareRaster
{
    internal static bool CopyBgra(byte* source, int sourceWidth, int sourceHeight, int sourceStride,
        byte* destination, int destinationWidth, int destinationHeight, int destinationStride)
    {
        if (source == null || destination == null || sourceWidth <= 0 || sourceHeight <= 0 ||
            destinationWidth <= 0 || destinationHeight <= 0 || sourceStride < sourceWidth * 4 ||
            destinationStride < destinationWidth * 4) return false;
        for (int y = 0; y < destinationHeight; y++)
        {
            int sourceY = (int)((long)y * sourceHeight / destinationHeight);
            byte* sourceRow = source + sourceY * sourceStride;
            byte* destinationRow = destination + y * destinationStride;
            for (int x = 0; x < destinationWidth; x++)
            {
                int sourceX = (int)((long)x * sourceWidth / destinationWidth);
                byte* sourcePixel = sourceRow + sourceX * 4;
                byte* destinationPixel = destinationRow + x * 4;
                destinationPixel[0] = sourcePixel[0];
                destinationPixel[1] = sourcePixel[1];
                destinationPixel[2] = sourcePixel[2];
                destinationPixel[3] = sourcePixel[3];
            }
        }
        return true;
    }

    internal static bool CompositeBgra(byte* source, int sourceWidth, int sourceHeight, int sourceStride,
        byte* destination, int destinationWidth, int destinationHeight, int destinationStride,
        int destinationX, int destinationY, byte globalAlpha)
    {
        if (source == null || destination == null || sourceWidth <= 0 || sourceHeight <= 0 ||
            sourceStride < sourceWidth * 4 || destinationStride < destinationWidth * 4 ||
            destinationX < 0 || destinationY < 0 || destinationX + sourceWidth > destinationWidth ||
            destinationY + sourceHeight > destinationHeight) return false;
        for (int y = 0; y < sourceHeight; y++)
        {
            byte* sourceRow = source + y * sourceStride;
            byte* destinationRow = destination + (destinationY + y) * destinationStride + destinationX * 4;
            for (int x = 0; x < sourceWidth; x++)
            {
                byte* sourcePixel = sourceRow + x * 4;
                byte* destinationPixel = destinationRow + x * 4;
                uint alpha = (uint)sourcePixel[3] * globalAlpha / 255U;
                uint inverse = 255U - alpha;
                destinationPixel[0] = (byte)((sourcePixel[0] * alpha + destinationPixel[0] * inverse + 127U) / 255U);
                destinationPixel[1] = (byte)((sourcePixel[1] * alpha + destinationPixel[1] * inverse + 127U) / 255U);
                destinationPixel[2] = (byte)((sourcePixel[2] * alpha + destinationPixel[2] * inverse + 127U) / 255U);
                destinationPixel[3] = (byte)(alpha + destinationPixel[3] * inverse / 255U);
            }
        }
        return true;
    }

    internal static void Clear(byte* destination, int length, byte blue, byte green, byte red, byte alpha)
    {
        if (destination == null || length <= 0) return;
        for (int offset = 0; offset + 3 < length; offset += 4)
        {
            destination[offset] = blue;
            destination[offset + 1] = green;
            destination[offset + 2] = red;
            destination[offset + 3] = alpha;
        }
    }
}

internal static unsafe class DefenderOzonePlatform
{
    private const int MaximumSurfaceBytes = 16 * 1024 * 1024;
    private static byte* s_surface;
    private static int s_width;
    private static int s_height;
    private static int s_stride;
    private static uint s_generation;
    private static SpinLock s_guard;

    internal static bool Ready => s_surface != null && SoftwareVideoPresenter.Ready;
    internal static uint Generation => s_generation;

    internal static bool Initialize()
    {
        if (s_surface != null) return true;
        s_surface = (byte*)Kernel.AllocateKernelMemory(MaximumSurfaceBytes, 64);
        if (s_surface == null) return false;
        ChromiumSkiaSoftwareRaster.Clear(s_surface, MaximumSurfaceBytes, 0, 0, 0, 255);
        return SoftwareVideoPresenter.Initialize();
    }

    internal static DefenderOzoneDisplayInfo QueryDisplay()
    {
        DefenderOzoneDisplayInfo info = default;
        info.Width = Kernel.FramebufferWidth > 0 ? (uint)Kernel.FramebufferWidth : 1024U;
        info.Height = Kernel.FramebufferHeight > 0 ? (uint)Kernel.FramebufferHeight : 768U;
        info.ScaleNumerator = 1;
        info.ScaleDenominator = 1;
        info.RefreshRateMilliHertz = 60000;
        info.PixelFormat = 1; // BGRA8888
        info.SoftwareRaster = 1;
        info.Generation = s_generation;
        return info;
    }

    internal static bool PresentBgra(byte* source, int width, int height, int stride,
        ulong timestampMicroseconds)
    {
        if (s_surface == null && !Initialize()) return false;
        if (source == null || width <= 0 || height <= 0 || width > 2048 || height > 2048 ||
            stride < width * 4 || (ulong)(uint)stride * (ulong)(uint)height > MaximumSurfaceBytes) return false;
        ulong required = (ulong)(uint)width * 4UL * (ulong)(uint)height;
        if (required > MaximumSurfaceBytes) return false;
        s_guard.Enter();
        bool copied = ChromiumSkiaSoftwareRaster.CopyBgra(source, width, height, stride,
            s_surface, width, height, width * 4);
        if (copied)
        {
            s_width = width;
            s_height = height;
            s_stride = width * 4;
            s_generation++;
            if (s_generation == 0) s_generation = 1;
        }
        bool presented = copied && SoftwareVideoPresenter.SubmitBgraFrame(s_surface, s_width, s_height,
            s_stride, timestampMicroseconds);
        s_guard.Exit();
        return presented;
    }

    internal static bool ComposeLayers(byte** layers, int* widths, int* heights, int* strides,
        int* x, int* y, byte* alpha, int count, int canvasWidth, int canvasHeight,
        ulong timestampMicroseconds)
    {
        if (s_surface == null && !Initialize()) return false;
        if (layers == null || widths == null || heights == null || strides == null || x == null || y == null ||
            alpha == null || count <= 0 || count > 8 || canvasWidth <= 0 || canvasHeight <= 0 ||
            canvasWidth > 2048 || canvasHeight > 2048 ||
            (ulong)(uint)canvasWidth * 4UL * (ulong)(uint)canvasHeight > MaximumSurfaceBytes)
            return false;
        int canvasStride = canvasWidth * 4;
        int length = canvasStride * canvasHeight;
        s_guard.Enter();
        ChromiumSkiaSoftwareRaster.Clear(s_surface, length, 0, 0, 0, 255);
        bool valid = true;
        for (int index = 0; index < count; index++)
            valid &= ChromiumSkiaSoftwareRaster.CompositeBgra(layers[index], widths[index], heights[index],
                strides[index], s_surface, canvasWidth, canvasHeight, canvasStride,
                x[index], y[index], alpha[index]);
        if (valid)
        {
            s_width = canvasWidth;
            s_height = canvasHeight;
            s_stride = canvasStride;
            s_generation++;
            if (s_generation == 0) s_generation = 1;
        }
        bool presented = valid && SoftwareVideoPresenter.SubmitBgraFrame(s_surface, canvasWidth, canvasHeight,
            canvasStride, timestampMicroseconds);
        s_guard.Exit();
        return presented;
    }
}

internal static unsafe class ChromiumMediaPipelineRuntime
{
    private static uint s_generation;
    private static ulong s_lastTimestamp;

    internal static bool Ready => DefenderOzonePlatform.Ready && ChromiumMediaCodecRuntime.ImageProviderReady;
    internal static uint Generation => s_generation + DefenderOzonePlatform.Generation;

    internal static bool Initialize()
    {
        return DefenderOzonePlatform.Initialize() && ChromiumMediaCodecRuntime.Initialize() &&
            DefenderAudioOutputRuntime.Initialize();
    }

    internal static bool SubmitVideoFrame(byte* frame, int width, int height, int stride,
        ulong timestampMicroseconds)
    {
        if (timestampMicroseconds < s_lastTimestamp) return false;
        if (!DefenderOzonePlatform.PresentBgra(frame, width, height, stride, timestampMicroseconds)) return false;
        s_lastTimestamp = timestampMicroseconds;
        s_generation++;
        if (s_generation == 0) s_generation = 1;
        return true;
    }

    internal static bool PlayPcm(byte* samples, int sampleBytes, uint sampleRate,
        ushort channels, ushort bitsPerSample)
    {
        return DefenderAudioOutputRuntime.SubmitPcm(samples, sampleBytes, sampleRate, channels, bitsPerSample);
    }

    internal static void ResetTimeline()
    {
        s_lastTimestamp = 0;
    }
}
