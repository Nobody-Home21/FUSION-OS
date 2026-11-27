using System;

internal static unsafe class DefenderClearKeyAes
{
    internal static bool Transform(byte* key, int keyLength, byte* counter,
        byte* input, byte* output, int length)
    {
        if (key == null || keyLength != 16 || counter == null || input == null ||
            output == null || length < 0) return false;
        byte* expanded = stackalloc byte[176];
        byte* stream = stackalloc byte[16];
        byte* blockCounter = stackalloc byte[16];
        for (int index = 0; index < 16; index++) blockCounter[index] = counter[index];
        ExpandKey(key, expanded);
        int offset = 0;
        while (offset < length)
        {
            EncryptBlock(expanded, blockCounter, stream);
            int count = length - offset;
            if (count > 16) count = 16;
            for (int index = 0; index < count; index++)
                output[offset + index] = (byte)(input[offset + index] ^ stream[index]);
            IncrementCounter(blockCounter);
            offset += count;
        }
        Zero(expanded, 176);
        Zero(stream, 16);
        Zero(blockCounter, 16);
        return true;
    }

    private static void ExpandKey(byte* key, byte* expanded)
    {
        for (int index = 0; index < 16; index++) expanded[index] = key[index];
        int bytes = 16;
        byte rcon = 1;
        byte* temp = stackalloc byte[4];
        while (bytes < 176)
        {
            for (int index = 0; index < 4; index++) temp[index] = expanded[bytes - 4 + index];
            if ((bytes & 15) == 0)
            {
                byte first = temp[0];
                temp[0] = SubByte(temp[1]);
                temp[1] = SubByte(temp[2]);
                temp[2] = SubByte(temp[3]);
                temp[3] = SubByte(first);
                temp[0] ^= rcon;
                rcon = XTime(rcon);
            }
            for (int index = 0; index < 4; index++)
            {
                expanded[bytes] = (byte)(expanded[bytes - 16] ^ temp[index]);
                bytes++;
            }
        }
        Zero(temp, 4);
    }

    private static void EncryptBlock(byte* expanded, byte* input, byte* output)
    {
        byte* state = stackalloc byte[16];
        for (int index = 0; index < 16; index++) state[index] = (byte)(input[index] ^ expanded[index]);
        for (int round = 1; round < 10; round++)
        {
            SubBytes(state);
            ShiftRows(state);
            MixColumns(state);
            AddRoundKey(state, expanded + round * 16);
        }
        SubBytes(state);
        ShiftRows(state);
        AddRoundKey(state, expanded + 160);
        for (int index = 0; index < 16; index++) output[index] = state[index];
        Zero(state, 16);
    }

    private static void SubBytes(byte* state)
    {
        for (int index = 0; index < 16; index++) state[index] = SubByte(state[index]);
    }

    private static byte SubByte(byte value)
    {
        byte inverse = value == 0 ? (byte)0 : GfPower(value, 254);
        byte result = (byte)(inverse ^ Rotate(inverse, 1) ^ Rotate(inverse, 2) ^
            Rotate(inverse, 3) ^ Rotate(inverse, 4) ^ 0x63);
        return result;
    }

    private static byte GfPower(byte value, int power)
    {
        byte result = 1;
        byte factor = value;
        while (power != 0)
        {
            if ((power & 1) != 0) result = GfMultiply(result, factor);
            factor = GfMultiply(factor, factor);
            power >>= 1;
        }
        return result;
    }

    private static byte GfMultiply(byte left, byte right)
    {
        byte result = 0;
        for (int bit = 0; bit < 8; bit++)
        {
            if ((right & 1) != 0) result ^= left;
            left = XTime(left);
            right >>= 1;
        }
        return result;
    }

    private static byte XTime(byte value) =>
        (byte)((value << 1) ^ ((value & 0x80) != 0 ? 0x1B : 0));

    private static byte Rotate(byte value, int count) =>
        (byte)((value << count) | (value >> (8 - count)));

    private static void ShiftRows(byte* state)
    {
        byte temporary;
        temporary = state[1]; state[1] = state[5]; state[5] = state[9]; state[9] = state[13]; state[13] = temporary;
        temporary = state[2]; state[2] = state[10]; state[10] = temporary;
        temporary = state[6]; state[6] = state[14]; state[14] = temporary;
        temporary = state[15]; state[15] = state[11]; state[11] = state[7]; state[7] = state[3]; state[3] = temporary;
    }

    private static void MixColumns(byte* state)
    {
        for (int column = 0; column < 4; column++)
        {
            int offset = column * 4;
            byte a = state[offset];
            byte b = state[offset + 1];
            byte c = state[offset + 2];
            byte d = state[offset + 3];
            state[offset] = (byte)(GfMultiply(a, 2) ^ GfMultiply(b, 3) ^ c ^ d);
            state[offset + 1] = (byte)(a ^ GfMultiply(b, 2) ^ GfMultiply(c, 3) ^ d);
            state[offset + 2] = (byte)(a ^ b ^ GfMultiply(c, 2) ^ GfMultiply(d, 3));
            state[offset + 3] = (byte)(GfMultiply(a, 3) ^ b ^ c ^ GfMultiply(d, 2));
        }
    }

    private static void AddRoundKey(byte* state, byte* roundKey)
    {
        for (int index = 0; index < 16; index++) state[index] ^= roundKey[index];
    }

    private static void IncrementCounter(byte* counter)
    {
        for (int index = 15; index >= 0; index--)
        {
            counter[index]++;
            if (counter[index] != 0) break;
        }
    }

    private static void Zero(byte* memory, int length)
    {
        for (int index = 0; index < length; index++) memory[index] = 0;
    }
}
