using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderLzxHuffman
{
    internal ushort* Codes;
    internal byte* Lengths;
    internal int Count;
    internal int MaximumLength;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderLzxState
{
    internal byte* Window;
    internal uint WindowBytes;
    internal uint WindowPosition;
    internal uint R0;
    internal uint R1;
    internal uint R2;
    internal byte* MainLengths;
    internal byte* LengthLengths;
    internal byte* AlignedLengths;
    internal ushort* MainCodes;
    internal ushort* LengthCodes;
    internal ushort* AlignedCodes;
    internal int MainElements;
    internal uint IntelFileSize;
    internal byte HeaderRead;
}

internal static unsafe class DefenderCabinetAdvancedCodecRuntime
{
    private const int MinimumWindowBits = 15;
    private const int MaximumWindowBits = 21;
    private const int LengthTreeElements = 249;
    private const int AlignedTreeElements = 8;
    private const int PretreeElements = 20;
    private const int MaximumMainElements = 656;

    internal static bool DecodeLzx(ushort windowBits, byte* source, int sourceBytes,
        byte* destination, int destinationCapacity, int expectedBytes)
    {
        if (source == null || destination == null || sourceBytes <= 0 || expectedBytes < 0 ||
            expectedBytes > destinationCapacity || windowBits < MinimumWindowBits || windowBits > MaximumWindowBits) return false;
        DefenderLzxState state = default;
        if (!Initialize(&state, windowBits)) return false;
        DefenderLzxBitReader reader = default; reader.Source = source; reader.SourceBytes = sourceBytes;
        int outputPosition = 0; bool result = DecodeStream(&state, &reader, destination,
            destinationCapacity, expectedBytes, &outputPosition);
        if (result && outputPosition == expectedBytes && state.IntelFileSize != 0)
            ApplyIntelTransform(destination, outputPosition, state.IntelFileSize);
        Release(&state);
        return result && outputPosition == expectedBytes;
    }

    private static bool Initialize(DefenderLzxState* state, ushort windowBits)
    {
        *state = default;
        state->WindowBytes = 1U << windowBits;
        int positionSlots = windowBits == 20 ? 42 : windowBits == 21 ? 50 : windowBits * 2;
        state->MainElements = 256 + positionSlots * 8;
        if (state->MainElements > MaximumMainElements) return false;
        state->Window = (byte*)Kernel.AllocateKernelMemory(state->WindowBytes, 64);
        state->MainLengths = (byte*)Kernel.AllocateKernelMemory(MaximumMainElements, 16);
        state->LengthLengths = (byte*)Kernel.AllocateKernelMemory(LengthTreeElements, 16);
        state->AlignedLengths = (byte*)Kernel.AllocateKernelMemory(AlignedTreeElements, 16);
        state->MainCodes = (ushort*)Kernel.AllocateKernelMemory((nuint)(MaximumMainElements * sizeof(ushort)), 16);
        state->LengthCodes = (ushort*)Kernel.AllocateKernelMemory((nuint)(LengthTreeElements * sizeof(ushort)), 16);
        state->AlignedCodes = (ushort*)Kernel.AllocateKernelMemory((nuint)(AlignedTreeElements * sizeof(ushort)), 16);
        if (state->Window == null || state->MainLengths == null || state->LengthLengths == null ||
            state->AlignedLengths == null || state->MainCodes == null || state->LengthCodes == null ||
            state->AlignedCodes == null) { Release(state); return false; }
        for (uint index = 0; index < state->WindowBytes; index++) state->Window[index] = 0;
        for (int index = 0; index < MaximumMainElements; index++) { state->MainLengths[index] = 0; state->MainCodes[index] = 0; }
        for (int index = 0; index < LengthTreeElements; index++) { state->LengthLengths[index] = 0; state->LengthCodes[index] = 0; }
        for (int index = 0; index < AlignedTreeElements; index++) { state->AlignedLengths[index] = 0; state->AlignedCodes[index] = 0; }
        state->R0 = state->R1 = state->R2 = 1;
        return true;
    }

    private static void Release(DefenderLzxState* state)
    {
        if (state->Window != null) Kernel.FreeKernelMemory(state->Window);
        if (state->MainLengths != null) Kernel.FreeKernelMemory(state->MainLengths);
        if (state->LengthLengths != null) Kernel.FreeKernelMemory(state->LengthLengths);
        if (state->AlignedLengths != null) Kernel.FreeKernelMemory(state->AlignedLengths);
        if (state->MainCodes != null) Kernel.FreeKernelMemory(state->MainCodes);
        if (state->LengthCodes != null) Kernel.FreeKernelMemory(state->LengthCodes);
        if (state->AlignedCodes != null) Kernel.FreeKernelMemory(state->AlignedCodes);
        *state = default;
    }

    private static bool DecodeStream(DefenderLzxState* state, DefenderLzxBitReader* reader,
        byte* output, int outputCapacity, int expectedBytes, int* outputPosition)
    {
        if (state->HeaderRead == 0)
        {
            uint intel; if (!ReadBits(reader, 1, &intel)) return false;
            if (intel != 0)
            { uint high, low; if (!ReadBits(reader, 16, &high) || !ReadBits(reader, 16, &low)) return false;
              state->IntelFileSize = (high << 16) | low; }
            state->HeaderRead = 1;
        }
        while (*outputPosition < expectedBytes)
        {
            uint blockType, high, low;
            if (!ReadBits(reader, 3, &blockType) || !ReadBits(reader, 16, &high) || !ReadBits(reader, 8, &low)) return false;
            int blockBytes = (int)((high << 8) | low);
            if (blockBytes <= 0 || blockBytes > expectedBytes - *outputPosition) return false;
            if (blockType == 3)
            {
                Align16(reader); uint r0, r1, r2;
                if (!ReadRaw32(reader, &r0) || !ReadRaw32(reader, &r1) || !ReadRaw32(reader, &r2)) return false;
                state->R0 = r0; state->R1 = r1; state->R2 = r2;
                for (int index = 0; index < blockBytes; index++)
                { byte value; if (!ReadRaw8(reader, &value) || !WriteByte(state, output, outputCapacity, outputPosition, value)) return false; }
                if ((blockBytes & 1) != 0) { byte padding; if (!ReadRaw8(reader, &padding)) return false; }
                reader->BitPosition = reader->RawBytePosition * 8; reader->RawMode = 0;
                continue;
            }
            if (blockType != 1 && blockType != 2) return false;
            if (blockType == 2)
            {
                for (int index = 0; index < AlignedTreeElements; index++)
                { uint value; if (!ReadBits(reader, 3, &value)) return false; state->AlignedLengths[index] = (byte)value; }
                DefenderLzxHuffman aligned = default; aligned.Codes = state->AlignedCodes;
                aligned.Lengths = state->AlignedLengths; aligned.Count = AlignedTreeElements;
                if (!Build(&aligned)) return false;
            }
            if (!ReadLengths(reader, state->MainLengths, 0, 256) ||
                !ReadLengths(reader, state->MainLengths, 256, state->MainElements) ||
                !ReadLengths(reader, state->LengthLengths, 0, LengthTreeElements)) return false;
            DefenderLzxHuffman main = default; main.Codes = state->MainCodes; main.Lengths = state->MainLengths; main.Count = state->MainElements;
            DefenderLzxHuffman length = default; length.Codes = state->LengthCodes; length.Lengths = state->LengthLengths; length.Count = LengthTreeElements;
            DefenderLzxHuffman alignedTree = default; alignedTree.Codes = state->AlignedCodes; alignedTree.Lengths = state->AlignedLengths; alignedTree.Count = AlignedTreeElements;
            if (!Build(&main) || !Build(&length) || (blockType == 2 && !Build(&alignedTree))) return false;
            int blockEnd = *outputPosition + blockBytes;
            while (*outputPosition < blockEnd)
            {
                int symbol; if (!Decode(reader, &main, &symbol)) return false;
                if (symbol < 256)
                { if (!WriteByte(state, output, outputCapacity, outputPosition, (byte)symbol)) return false; continue; }
                symbol -= 256; int matchLength = symbol & 7; int positionSlot = symbol >> 3;
                if (matchLength == 7) { int extraLength; if (!Decode(reader, &length, &extraLength)) return false; matchLength += extraLength; }
                matchLength += 2; uint matchOffset;
                if (positionSlot == 0) matchOffset = state->R0;
                else if (positionSlot == 1) { matchOffset = state->R1; state->R1 = state->R0; state->R0 = matchOffset; }
                else if (positionSlot == 2) { matchOffset = state->R2; state->R2 = state->R0; state->R0 = matchOffset; }
                else
                {
                    int extraBits = PositionExtraBits(positionSlot); uint baseOffset = PositionBase(positionSlot);
                    if (baseOffset < 2) return false; matchOffset = baseOffset - 2;
                    if (blockType == 2 && extraBits >= 3)
                    { uint verbatim = 0; if (extraBits > 3 && !ReadBits(reader, extraBits - 3, &verbatim)) return false;
                      int alignedSymbol; if (!Decode(reader, &alignedTree, &alignedSymbol)) return false;
                      matchOffset += (verbatim << 3) + (uint)alignedSymbol; }
                    else if (extraBits != 0)
                    { uint verbatim; if (!ReadBits(reader, extraBits, &verbatim)) return false; matchOffset += verbatim; }
                    state->R2 = state->R1; state->R1 = state->R0; state->R0 = matchOffset;
                }
                if (matchOffset == 0 || matchOffset > state->WindowBytes || matchLength > blockEnd - *outputPosition) return false;
                for (int index = 0; index < matchLength; index++)
                {
                    uint sourcePosition = (state->WindowPosition + state->WindowBytes - matchOffset) & (state->WindowBytes - 1);
                    byte value = state->Window[sourcePosition];
                    if (!WriteByte(state, output, outputCapacity, outputPosition, value)) return false;
                }
            }
        }
        return true;
    }

    private static bool ReadLengths(DefenderLzxBitReader* reader, byte* lengths, int first, int last)
    {
        byte* pretreeLengths = stackalloc byte[PretreeElements]; ushort* pretreeCodes = stackalloc ushort[PretreeElements];
        for (int index = 0; index < PretreeElements; index++)
        { uint value; if (!ReadBits(reader, 4, &value)) return false; pretreeLengths[index] = (byte)value; pretreeCodes[index] = 0; }
        DefenderLzxHuffman pretree = default; pretree.Codes = pretreeCodes; pretree.Lengths = pretreeLengths; pretree.Count = PretreeElements;
        if (!Build(&pretree)) return false;
        int position = first;
        while (position < last)
        {
            int symbol; if (!Decode(reader, &pretree, &symbol)) return false;
            if (symbol == 17)
            { uint repeat; if (!ReadBits(reader, 4, &repeat)) return false; int count = (int)repeat + 4;
              if (position + count > last) return false; for (int index = 0; index < count; index++) lengths[position++] = 0; }
            else if (symbol == 18)
            { uint repeat; if (!ReadBits(reader, 5, &repeat)) return false; int count = (int)repeat + 20;
              if (position + count > last) return false; for (int index = 0; index < count; index++) lengths[position++] = 0; }
            else if (symbol == 19)
            { uint repeat; if (!ReadBits(reader, 1, &repeat)) return false; int count = (int)repeat + 4; int value;
              if (!Decode(reader, &pretree, &value) || position + count > last) return false;
              byte length = (byte)((lengths[position] - value + 17) % 17);
              for (int index = 0; index < count; index++) lengths[position++] = length; }
            else
            { lengths[position] = (byte)((lengths[position] - symbol + 17) % 17); position++; }
        }
        return true;
    }

    private static bool Build(DefenderLzxHuffman* tree)
    {
        int* counts = stackalloc int[17]; int* next = stackalloc int[17];
        for (int index = 0; index < 17; index++) { counts[index] = 0; next[index] = 0; }
        tree->MaximumLength = 0;
        for (int index = 0; index < tree->Count; index++)
        { int length = tree->Lengths[index]; if (length < 0 || length > 16) return false;
          if (length != 0) { counts[length]++; if (length > tree->MaximumLength) tree->MaximumLength = length; } }
        if (tree->MaximumLength == 0) return true;
        int code = 0;
        for (int bits = 1; bits <= 16; bits++)
        { code = (code + counts[bits - 1]) << 1; next[bits] = code; if (code + counts[bits] > (1 << bits)) return false; }
        for (int symbol = 0; symbol < tree->Count; symbol++)
        { int length = tree->Lengths[symbol]; tree->Codes[symbol] = length == 0 ? (ushort)0 : (ushort)next[length]++; }
        return true;
    }

    private static bool Decode(DefenderLzxBitReader* reader, DefenderLzxHuffman* tree, int* symbol)
    {
        uint code = 0;
        for (int length = 1; length <= tree->MaximumLength; length++)
        {
            uint bit; if (!ReadBits(reader, 1, &bit)) return false; code = (code << 1) | bit;
            for (int index = 0; index < tree->Count; index++)
                if (tree->Lengths[index] == length && tree->Codes[index] == code) { *symbol = index; return true; }
        }
        return false;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DefenderLzxBitReader
    {
        internal byte* Source;
        internal int SourceBytes;
        internal int BitPosition;
        internal int RawBytePosition;
        internal byte RawMode;
    }

    private static bool ReadBits(DefenderLzxBitReader* reader, int count, uint* value)
    {
        if (count < 0 || count > 24 || reader->RawMode != 0) return false;
        uint result = 0;
        for (int index = 0; index < count; index++)
        {
            int word = reader->BitPosition >> 4, bit = reader->BitPosition & 15, byteOffset = word * 2;
            if (byteOffset + 1 >= reader->SourceBytes) return false;
            ushort data = (ushort)(reader->Source[byteOffset] | (reader->Source[byteOffset + 1] << 8));
            result = (result << 1) | (uint)((data >> (15 - bit)) & 1); reader->BitPosition++;
        }
        *value = result; return true;
    }

    private static void Align16(DefenderLzxBitReader* reader)
    { reader->BitPosition = (reader->BitPosition + 15) & ~15; reader->RawBytePosition = (reader->BitPosition >> 4) * 2; reader->RawMode = 1; }
    private static bool ReadRaw8(DefenderLzxBitReader* reader, byte* value)
    { if (reader->RawMode == 0) Align16(reader); if (reader->RawBytePosition >= reader->SourceBytes) return false;
      *value = reader->Source[reader->RawBytePosition++]; reader->BitPosition = ((reader->RawBytePosition + 1) & ~1) * 8; return true; }
    private static bool ReadRaw32(DefenderLzxBitReader* reader, uint* value)
    { byte a, b, c, d; if (!ReadRaw8(reader, &a) || !ReadRaw8(reader, &b) || !ReadRaw8(reader, &c) || !ReadRaw8(reader, &d)) return false;
      *value = (uint)(a | b << 8 | c << 16 | d << 24); return true; }

    private static bool WriteByte(DefenderLzxState* state, byte* output, int outputCapacity,
        int* outputPosition, byte value)
    {
        if (*outputPosition >= outputCapacity) return false;
        output[(*outputPosition)++] = value; state->Window[state->WindowPosition] = value;
        state->WindowPosition = (state->WindowPosition + 1) & (state->WindowBytes - 1); return true;
    }

    private static int PositionExtraBits(int slot) => slot < 4 ? 0 : (slot >> 1) - 1;
    private static uint PositionBase(int slot)
    { uint value = 0; for (int index = 0; index < slot; index++) value += 1U << PositionExtraBits(index); return value; }

    private static void ApplyIntelTransform(byte* output, int bytes, uint fileSize)
    {
        if (bytes <= 10 || fileSize == 0) return;
        for (int index = 0; index < bytes - 10; index++)
        {
            if (output[index] != 0xE8) continue;
            int address = (int)DefenderPortablePeRuntime.Read32(output + index + 1);
            int current = index;
            if (address >= -current && address < (int)fileSize)
            {
                int translated = address >= 0 ? address - current : address + (int)fileSize;
                DefenderPortablePeRuntime.Write32(output + index + 1, unchecked((uint)translated));
            }
            index += 4;
        }
    }
}
