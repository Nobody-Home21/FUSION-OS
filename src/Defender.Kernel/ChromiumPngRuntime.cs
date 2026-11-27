using System;

// Bounded PNG decoder for trusted Chrome DevTools screenshots. This is not a
// general web image stack: Blink continues to decode website resources. The
// decoder exists solely to turn the local headless-shell framebuffer snapshot
// into BGRA pixels without launching a second ring-3 service for every frame.
internal static unsafe class ChromiumPngRuntime
{
    private const int MaximumDimension = 2048;
    private const int MaximumPaletteEntries = 256;

    private struct BitReader
    {
        internal byte* Data;
        internal int Bytes;
        internal int Position;
        internal uint Bits;
        internal int BitCount;
    }

    private struct Huffman
    {
        internal fixed ushort Code[320];
        internal fixed byte Lengths[320];
        internal int Count;
        internal int MaximumLength;
    }

    internal static bool TryDecode(byte* encoded, int encodedLength, byte* destination,
        int destinationCapacity, out int width, out int height, out int stride)
    {
        width = 0;
        height = 0;
        stride = 0;
        if (encoded == null || encodedLength < 33 || destination == null ||
            destinationCapacity <= 0 || !HasSignature(encoded)) return false;

        int cursor = 8;
        int colorType = -1;
        int bitDepth = 0;
        int bytesPerPixel = 0;
        int rowBytes = 0;
        int idatBytes = 0;
        int paletteEntries = 0;
        byte* palette = stackalloc byte[MaximumPaletteEntries * 4];
        for (int index = 0; index < MaximumPaletteEntries; index++)
        {
            palette[index * 4] = 0;
            palette[index * 4 + 1] = 0;
            palette[index * 4 + 2] = 0;
            palette[index * 4 + 3] = 255;
        }

        bool foundHeader = false;
        bool foundEnd = false;
        while (cursor <= encodedLength - 12)
        {
            uint chunkLengthValue = ReadBig32(encoded + cursor);
            if (chunkLengthValue > int.MaxValue) return false;
            int chunkLength = (int)chunkLengthValue;
            if (chunkLength > encodedLength - cursor - 12) return false;
            byte* type = encoded + cursor + 4;
            byte* data = encoded + cursor + 8;

            if (IsType(type, (byte)'I', (byte)'H', (byte)'D', (byte)'R'))
            {
                if (foundHeader || chunkLength != 13) return false;
                uint decodedWidth = ReadBig32(data);
                uint decodedHeight = ReadBig32(data + 4);
                if (decodedWidth == 0 || decodedHeight == 0 ||
                    decodedWidth > MaximumDimension || decodedHeight > MaximumDimension)
                    return false;
                width = (int)decodedWidth;
                height = (int)decodedHeight;
                bitDepth = data[8];
                colorType = data[9];
                if (data[10] != 0 || data[11] != 0 || data[12] != 0 || bitDepth != 8)
                    return false;
                switch (colorType)
                {
                    case 0: bytesPerPixel = 1; break;
                    case 2: bytesPerPixel = 3; break;
                    case 3: bytesPerPixel = 1; break;
                    case 4: bytesPerPixel = 2; break;
                    case 6: bytesPerPixel = 4; break;
                    default: return false;
                }
                ulong rowSize = (ulong)(uint)width * (uint)bytesPerPixel;
                if (rowSize > int.MaxValue) return false;
                rowBytes = (int)rowSize;
                foundHeader = true;
            }
            else if (IsType(type, (byte)'P', (byte)'L', (byte)'T', (byte)'E'))
            {
                if (!foundHeader || chunkLength == 0 || chunkLength % 3 != 0 ||
                    chunkLength / 3 > MaximumPaletteEntries) return false;
                paletteEntries = chunkLength / 3;
                for (int index = 0; index < paletteEntries; index++)
                {
                    palette[index * 4] = data[index * 3 + 2];
                    palette[index * 4 + 1] = data[index * 3 + 1];
                    palette[index * 4 + 2] = data[index * 3];
                }
            }
            else if (IsType(type, (byte)'t', (byte)'R', (byte)'N', (byte)'S'))
            {
                if (colorType == 3)
                {
                    if (chunkLength > MaximumPaletteEntries) return false;
                    for (int index = 0; index < chunkLength; index++)
                        palette[index * 4 + 3] = data[index];
                }
            }
            else if (IsType(type, (byte)'I', (byte)'D', (byte)'A', (byte)'T'))
            {
                if (!foundHeader || chunkLength > int.MaxValue - idatBytes) return false;
                idatBytes += chunkLength;
            }
            else if (IsType(type, (byte)'I', (byte)'E', (byte)'N', (byte)'D'))
            {
                if (chunkLength != 0) return false;
                foundEnd = true;
                break;
            }
            cursor += chunkLength + 12;
        }

        if (!foundHeader || !foundEnd || idatBytes < 6 ||
            (colorType == 3 && paletteEntries == 0)) return false;
        ulong outputBytes = (ulong)(uint)width * (uint)height * 4U;
        ulong filteredBytesValue = ((ulong)(uint)rowBytes + 1U) * (uint)height;
        if (outputBytes > (uint)destinationCapacity || filteredBytesValue > int.MaxValue)
            return false;
        int filteredBytes = (int)filteredBytesValue;

        byte* compressed = (byte*)Kernel.AllocateKernelMemory((nuint)idatBytes, 16);
        byte* filtered = (byte*)Kernel.AllocateKernelMemory((nuint)filteredBytes, 16);
        if (compressed == null || filtered == null)
        {
            if (compressed != null) Kernel.FreeKernelMemory(compressed);
            if (filtered != null) Kernel.FreeKernelMemory(filtered);
            return false;
        }

        int compressedPosition = 0;
        cursor = 8;
        while (cursor <= encodedLength - 12)
        {
            int chunkLength = (int)ReadBig32(encoded + cursor);
            byte* type = encoded + cursor + 4;
            if (IsType(type, (byte)'I', (byte)'D', (byte)'A', (byte)'T'))
            {
                for (int index = 0; index < chunkLength; index++)
                    compressed[compressedPosition++] = encoded[cursor + 8 + index];
            }
            if (IsType(type, (byte)'I', (byte)'E', (byte)'N', (byte)'D')) break;
            cursor += chunkLength + 12;
        }

        bool valid = compressedPosition == idatBytes && DecodeZlib(compressed, idatBytes,
            filtered, filteredBytes) && Unfilter(filtered, filteredBytes, rowBytes,
                bytesPerPixel, height) && ConvertToBgra(filtered, rowBytes, width, height,
                    colorType, palette, paletteEntries, destination, destinationCapacity);
        Kernel.FreeKernelMemory(filtered);
        Kernel.FreeKernelMemory(compressed);
        if (!valid)
        {
            width = height = stride = 0;
            return false;
        }
        stride = width * 4;
        return true;
    }

    private static bool DecodeZlib(byte* source, int sourceBytes, byte* output, int expected)
    {
        if (source == null || sourceBytes < 6 || output == null || expected <= 0) return false;
        uint header = (uint)(source[0] << 8 | source[1]);
        if ((source[0] & 0x0F) != 8 || (source[0] >> 4) > 7 || header % 31U != 0 ||
            (source[1] & 0x20) != 0) return false;
        int outputPosition = 0;
        if (!Deflate(source + 2, sourceBytes - 6, output, expected, &outputPosition) ||
            outputPosition != expected) return false;
        uint expectedAdler = ReadBig32(source + sourceBytes - 4);
        return Adler32(output, expected) == expectedAdler;
    }

    private static bool Unfilter(byte* data, int dataLength, int rowBytes,
        int bytesPerPixel, int height)
    {
        if (data == null || rowBytes <= 0 || bytesPerPixel <= 0 || height <= 0 ||
            (ulong)(uint)(rowBytes + 1) * (uint)height != (uint)dataLength) return false;
        int sourceRowSize = rowBytes + 1;
        for (int y = 0; y < height; y++)
        {
            byte filter = data[y * sourceRowSize];
            byte* row = data + y * sourceRowSize + 1;
            byte* previous = y == 0 ? null : data + (y - 1) * sourceRowSize + 1;
            for (int x = 0; x < rowBytes; x++)
            {
                byte left = x >= bytesPerPixel ? row[x - bytesPerPixel] : (byte)0;
                byte up = previous == null ? (byte)0 : previous[x];
                byte upperLeft = previous == null || x < bytesPerPixel
                    ? (byte)0 : previous[x - bytesPerPixel];
                switch (filter)
                {
                    case 0: break;
                    case 1: row[x] = (byte)(row[x] + left); break;
                    case 2: row[x] = (byte)(row[x] + up); break;
                    case 3: row[x] = (byte)(row[x] + ((left + up) >> 1)); break;
                    case 4: row[x] = (byte)(row[x] + Paeth(left, up, upperLeft)); break;
                    default: return false;
                }
            }
        }
        return true;
    }

    private static bool ConvertToBgra(byte* filtered, int rowBytes, int width,
        int height, int colorType, byte* palette, int paletteEntries,
        byte* destination, int destinationCapacity)
    {
        int stride = width * 4;
        if ((ulong)(uint)stride * (uint)height > (uint)destinationCapacity) return false;
        int sourceRowSize = rowBytes + 1;
        for (int y = 0; y < height; y++)
        {
            byte* source = filtered + y * sourceRowSize + 1;
            byte* output = destination + y * stride;
            for (int x = 0; x < width; x++)
            {
                int target = x * 4;
                switch (colorType)
                {
                    case 0:
                    {
                        byte gray = source[x];
                        output[target] = gray;
                        output[target + 1] = gray;
                        output[target + 2] = gray;
                        output[target + 3] = 255;
                        break;
                    }
                    case 2:
                    {
                        int pixel = x * 3;
                        output[target] = source[pixel + 2];
                        output[target + 1] = source[pixel + 1];
                        output[target + 2] = source[pixel];
                        output[target + 3] = 255;
                        break;
                    }
                    case 3:
                    {
                        int index = source[x];
                        if (index >= paletteEntries) return false;
                        output[target] = palette[index * 4];
                        output[target + 1] = palette[index * 4 + 1];
                        output[target + 2] = palette[index * 4 + 2];
                        output[target + 3] = palette[index * 4 + 3];
                        break;
                    }
                    case 4:
                    {
                        int pixel = x * 2;
                        byte gray = source[pixel];
                        output[target] = gray;
                        output[target + 1] = gray;
                        output[target + 2] = gray;
                        output[target + 3] = source[pixel + 1];
                        break;
                    }
                    case 6:
                    {
                        int pixel = x * 4;
                        output[target] = source[pixel + 2];
                        output[target + 1] = source[pixel + 1];
                        output[target + 2] = source[pixel];
                        output[target + 3] = source[pixel + 3];
                        break;
                    }
                    default: return false;
                }
            }
        }
        return true;
    }

    private static bool Deflate(byte* source, int sourceBytes, byte* output,
        int outputCapacity, int* outputPosition)
    {
        BitReader reader = default;
        reader.Data = source;
        reader.Bytes = sourceBytes;
        bool final = false;
        byte* fixedLiteralLengths = stackalloc byte[288];
        byte* fixedDistanceLengths = stackalloc byte[32];
        while (!final)
        {
            uint bit;
            uint type;
            if (!ReadBits(&reader, 1, &bit) || !ReadBits(&reader, 2, &type)) return false;
            final = bit != 0;
            if (type == 0)
            {
                Align(&reader);
                uint length;
                uint inverted;
                if (!ReadBits(&reader, 16, &length) || !ReadBits(&reader, 16, &inverted) ||
                    ((length ^ 0xFFFFU) & 0xFFFFU) != (inverted & 0xFFFFU) ||
                    length > (uint)(outputCapacity - *outputPosition)) return false;
                for (uint index = 0; index < length; index++)
                {
                    uint value;
                    if (!ReadBits(&reader, 8, &value)) return false;
                    output[(*outputPosition)++] = (byte)value;
                }
            }
            else if (type == 1 || type == 2)
            {
                Huffman literal = default;
                Huffman distance = default;
                if (type == 1)
                {
                    for (int index = 0; index < 288; index++)
                        fixedLiteralLengths[index] = (byte)(index <= 143 ? 8 : index <= 255 ? 9 : index <= 279 ? 7 : 8);
                    for (int index = 0; index < 32; index++) fixedDistanceLengths[index] = 5;
                    if (!Build(&literal, fixedLiteralLengths, 288) ||
                        !Build(&distance, fixedDistanceLengths, 32)) return false;
                }
                else if (!ReadDynamic(&reader, &literal, &distance)) return false;

                while (true)
                {
                    int symbol;
                    if (!Decode(&reader, &literal, &symbol)) return false;
                    if (symbol < 256)
                    {
                        if (*outputPosition >= outputCapacity) return false;
                        output[(*outputPosition)++] = (byte)symbol;
                        continue;
                    }
                    if (symbol == 256) break;
                    if (symbol < 257 || symbol > 285) return false;
                    int length;
                    if (!LengthValue(&reader, symbol, &length)) return false;
                    int distanceSymbol;
                    uint distanceValue;
                    if (!Decode(&reader, &distance, &distanceSymbol) || distanceSymbol < 0 ||
                        distanceSymbol > 29 || !DistanceValue(&reader, distanceSymbol, &distanceValue))
                        return false;
                    int distanceBytes = (int)distanceValue;
                    if (distanceBytes <= 0 || distanceBytes > *outputPosition ||
                        length > outputCapacity - *outputPosition) return false;
                    for (int index = 0; index < length; index++)
                    {
                        output[*outputPosition] = output[*outputPosition - distanceBytes];
                        (*outputPosition)++;
                    }
                }
            }
            else return false;
        }
        return true;
    }

    private static bool ReadDynamic(BitReader* reader, Huffman* literal, Huffman* distance)
    {
        uint a;
        uint b;
        uint c;
        if (!ReadBits(reader, 5, &a) || !ReadBits(reader, 5, &b) ||
            !ReadBits(reader, 4, &c)) return false;
        int literalCount = (int)a + 257;
        int distanceCount = (int)b + 1;
        int codeLengthCount = (int)c + 4;
        if (literalCount > 286 || distanceCount > 32) return false;
        int* order = stackalloc int[19]
            { 16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15 };
        byte* codeLengths = stackalloc byte[19];
        for (int index = 0; index < 19; index++) codeLengths[index] = 0;
        for (int index = 0; index < codeLengthCount; index++)
        {
            uint value;
            if (!ReadBits(reader, 3, &value)) return false;
            codeLengths[order[index]] = (byte)value;
        }
        Huffman code = default;
        if (!Build(&code, codeLengths, 19)) return false;
        int total = literalCount + distanceCount;
        int position = 0;
        byte* lengths = stackalloc byte[318];
        while (position < total)
        {
            int symbol;
            if (!Decode(reader, &code, &symbol)) return false;
            if (symbol <= 15)
            {
                lengths[position++] = (byte)symbol;
            }
            else if (symbol == 16)
            {
                if (position == 0) return false;
                uint count;
                if (!ReadBits(reader, 2, &count)) return false;
                int repeat = (int)count + 3;
                if (position + repeat > total) return false;
                byte value = lengths[position - 1];
                for (int index = 0; index < repeat; index++) lengths[position++] = value;
            }
            else if (symbol == 17)
            {
                uint count;
                if (!ReadBits(reader, 3, &count)) return false;
                int repeat = (int)count + 3;
                if (position + repeat > total) return false;
                for (int index = 0; index < repeat; index++) lengths[position++] = 0;
            }
            else if (symbol == 18)
            {
                uint count;
                if (!ReadBits(reader, 7, &count)) return false;
                int repeat = (int)count + 11;
                if (position + repeat > total) return false;
                for (int index = 0; index < repeat; index++) lengths[position++] = 0;
            }
            else return false;
        }
        return Build(literal, lengths, literalCount) &&
            Build(distance, lengths + literalCount, distanceCount);
    }

    private static bool Build(Huffman* huffman, byte* lengths, int count)
    {
        *huffman = default;
        huffman->Count = count;
        int* counts = stackalloc int[16];
        int* next = stackalloc int[16];
        for (int index = 0; index < 16; index++)
        {
            counts[index] = 0;
            next[index] = 0;
        }
        for (int index = 0; index < count; index++)
        {
            int length = lengths[index];
            if (length < 0 || length > 15) return false;
            if (length > 0)
            {
                counts[length]++;
                if (length > huffman->MaximumLength) huffman->MaximumLength = length;
            }
        }
        if (huffman->MaximumLength == 0) return false;
        int code = 0;
        for (int bits = 1; bits <= 15; bits++)
        {
            code = (code + counts[bits - 1]) << 1;
            next[bits] = code;
            if (code + counts[bits] > (1 << bits)) return false;
        }
        for (int symbol = 0; symbol < count; symbol++)
        {
            int length = lengths[symbol];
            huffman->Lengths[symbol] = (byte)length;
            if (length != 0)
                huffman->Code[symbol] = (ushort)Reverse((uint)next[length]++, length);
        }
        return true;
    }

    private static bool Decode(BitReader* reader, Huffman* huffman, int* symbol)
    {
        uint code = 0;
        for (int length = 1; length <= huffman->MaximumLength; length++)
        {
            uint bit;
            if (!ReadBits(reader, 1, &bit)) return false;
            code |= bit << (length - 1);
            for (int index = 0; index < huffman->Count; index++)
            {
                if (huffman->Lengths[index] == length && huffman->Code[index] == code)
                {
                    *symbol = index;
                    return true;
                }
            }
        }
        return false;
    }

    private static bool LengthValue(BitReader* reader, int symbol, int* length)
    {
        int* bases = stackalloc int[29]
            { 3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258 };
        byte* extras = stackalloc byte[29]
            { 0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0 };
        int index = symbol - 257;
        if (index < 0 || index >= 29) return false;
        uint value = 0;
        if (extras[index] != 0 && !ReadBits(reader, extras[index], &value)) return false;
        *length = bases[index] + (int)value;
        return true;
    }

    private static bool DistanceValue(BitReader* reader, int symbol, uint* distance)
    {
        int* bases = stackalloc int[30]
            { 1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577 };
        byte* extras = stackalloc byte[30]
            { 0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13 };
        uint value = 0;
        if (extras[symbol] != 0 && !ReadBits(reader, extras[symbol], &value)) return false;
        *distance = (uint)bases[symbol] + value;
        return true;
    }

    private static bool ReadBits(BitReader* reader, int count, uint* value)
    {
        while (reader->BitCount < count)
        {
            if (reader->Position >= reader->Bytes) return false;
            reader->Bits |= (uint)reader->Data[reader->Position++] << reader->BitCount;
            reader->BitCount += 8;
        }
        *value = reader->Bits & ((1U << count) - 1U);
        reader->Bits >>= count;
        reader->BitCount -= count;
        return true;
    }

    private static void Align(BitReader* reader)
    {
        reader->Bits = 0;
        reader->BitCount = 0;
    }

    private static uint Reverse(uint value, int bits)
    {
        uint result = 0;
        for (int index = 0; index < bits; index++)
        {
            result = (result << 1) | (value & 1U);
            value >>= 1;
        }
        return result;
    }

    private static byte Paeth(byte left, byte up, byte upperLeft)
    {
        int estimate = left + up - upperLeft;
        int leftDistance = Absolute(estimate - left);
        int upDistance = Absolute(estimate - up);
        int diagonalDistance = Absolute(estimate - upperLeft);
        if (leftDistance <= upDistance && leftDistance <= diagonalDistance) return left;
        return upDistance <= diagonalDistance ? up : upperLeft;
    }

    private static int Absolute(int value) => value < 0 ? -value : value;

    private static uint Adler32(byte* data, int length)
    {
        const uint Modulus = 65521U;
        uint first = 1;
        uint second = 0;
        for (int index = 0; index < length; index++)
        {
            first += data[index];
            if (first >= Modulus) first -= Modulus;
            second += first;
            if (second >= Modulus) second %= Modulus;
        }
        return second << 16 | first;
    }

    private static bool HasSignature(byte* value)
    {
        return value[0] == 0x89 && value[1] == (byte)'P' && value[2] == (byte)'N' &&
            value[3] == (byte)'G' && value[4] == 13 && value[5] == 10 &&
            value[6] == 26 && value[7] == 10;
    }

    private static bool IsType(byte* value, byte a, byte b, byte c, byte d)
    {
        return value[0] == a && value[1] == b && value[2] == c && value[3] == d;
    }

    private static uint ReadBig32(byte* value)
    {
        return (uint)value[0] << 24 | (uint)value[1] << 16 |
            (uint)value[2] << 8 | value[3];
    }
}
