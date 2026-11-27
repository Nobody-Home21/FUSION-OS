using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderSoftware3dVertex
{
    internal int X16;
    internal int Y16;
    internal uint Z24;
    internal uint Color;

    internal DefenderSoftware3dVertex(int x16, int y16, uint z24, uint color)
    {
        X16 = x16;
        Y16 = y16;
        Z24 = z24;
        Color = color;
    }
}

internal static unsafe class DefenderSoftware3d
{
    internal static void Clear(uint* colorBuffer, uint* depthBuffer, int width, int height, int stridePixels,
        uint color, uint depth)
    {
        if (colorBuffer == null || depthBuffer == null || width <= 0 || height <= 0 ||
            stridePixels < width || width > 8192 || height > 8192) return;
        for (int y = 0; y < height; y++)
        {
            uint* row = colorBuffer + y * stridePixels;
            uint* depthRow = depthBuffer + y * width;
            for (int x = 0; x < width; x++)
            {
                row[x] = color;
                depthRow[x] = depth;
            }
        }
    }

    internal static bool DrawTriangle(uint* colorBuffer, uint* depthBuffer, int width, int height,
        int stridePixels, DefenderSoftware3dVertex a, DefenderSoftware3dVertex b, DefenderSoftware3dVertex c)
    {
        if (colorBuffer == null || depthBuffer == null || width <= 0 || height <= 0 ||
            stridePixels < width || width > 8192 || height > 8192) return false;
        long area = Edge(a.X16, a.Y16, b.X16, b.Y16, c.X16, c.Y16);
        if (area == 0) return false;
        if (area < 0)
        {
            DefenderSoftware3dVertex temporary = b;
            b = c;
            c = temporary;
            area = -area;
        }

        int minimumX = Clamp((Minimum(a.X16, b.X16, c.X16) + 15) >> 4, 0, width - 1);
        int maximumX = Clamp(Maximum(a.X16, b.X16, c.X16) >> 4, 0, width - 1);
        int minimumY = Clamp((Minimum(a.Y16, b.Y16, c.Y16) + 15) >> 4, 0, height - 1);
        int maximumY = Clamp(Maximum(a.Y16, b.Y16, c.Y16) >> 4, 0, height - 1);
        if (minimumX > maximumX || minimumY > maximumY) return false;

        bool wrotePixel = false;
        for (int y = minimumY; y <= maximumY; y++)
        {
            int sampleY = (y << 4) + 8;
            uint* colorRow = colorBuffer + y * stridePixels;
            uint* depthRow = depthBuffer + y * width;
            for (int x = minimumX; x <= maximumX; x++)
            {
                int sampleX = (x << 4) + 8;
                long weightA = Edge(b.X16, b.Y16, c.X16, c.Y16, sampleX, sampleY);
                long weightB = Edge(c.X16, c.Y16, a.X16, a.Y16, sampleX, sampleY);
                long weightC = Edge(a.X16, a.Y16, b.X16, b.Y16, sampleX, sampleY);
                if (weightA < 0 || weightB < 0 || weightC < 0) continue;

                ulong depthNumerator = (ulong)weightA * a.Z24 + (ulong)weightB * b.Z24 +
                    (ulong)weightC * c.Z24;
                uint depth = (uint)(depthNumerator / (ulong)area);
                if (depth >= depthRow[x]) continue;
                depthRow[x] = depth;
                colorRow[x] = InterpolateColor(a.Color, b.Color, c.Color, weightA, weightB, weightC, area);
                wrotePixel = true;
            }
        }
        return wrotePixel;
    }

    private static long Edge(int ax, int ay, int bx, int by, int px, int py) =>
        (long)(px - ax) * (by - ay) - (long)(py - ay) * (bx - ax);

    private static uint InterpolateColor(uint a, uint b, uint c, long wa, long wb, long wc, long area)
    {
        uint alpha = Channel(a, b, c, wa, wb, wc, area, 24);
        uint red = Channel(a, b, c, wa, wb, wc, area, 16);
        uint green = Channel(a, b, c, wa, wb, wc, area, 8);
        uint blue = Channel(a, b, c, wa, wb, wc, area, 0);
        return (alpha << 24) | (red << 16) | (green << 8) | blue;
    }

    private static uint Channel(uint a, uint b, uint c, long wa, long wb, long wc, long area, int shift)
    {
        ulong numerator = (ulong)wa * ((a >> shift) & 0xFFU) +
            (ulong)wb * ((b >> shift) & 0xFFU) +
            (ulong)wc * ((c >> shift) & 0xFFU);
        uint value = (uint)(numerator / (ulong)area);
        return value > 255 ? 255U : value;
    }

    private static int Minimum(int a, int b, int c) => a < b ? (a < c ? a : c) : (b < c ? b : c);
    private static int Maximum(int a, int b, int c) => a > b ? (a > c ? a : c) : (b > c ? b : c);
    private static int Clamp(int value, int minimum, int maximum) => value < minimum ? minimum : value > maximum ? maximum : value;
}
