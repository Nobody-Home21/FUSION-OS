using System;

// Bounded Windows registry hive interoperability. The reader accepts REGF/HBIN
// files, walks NK/VK cells and LI/LF/LH/RI subkey lists, and imports supported
// values into SystemRegistry. The writer emits a standards-shaped flat hive so
// DefenderOS settings can be inspected by Windows registry tooling.
internal static unsafe class WindowsRegistryHiveRuntime
{
    private const uint Regf = 0x66676572U;
    private const uint Hbin = 0x6E696268U;
    private const ushort Nk = 0x6B6E;
    private const ushort Vk = 0x6B76;
    private const ushort Li = 0x696C;
    private const ushort Lf = 0x666C;
    private const ushort Lh = 0x686C;
    private const ushort Ri = 0x6972;
    private const int BaseBlockBytes = 4096;
    private const int HbinHeaderBytes = 32;
    private const int MaximumHiveBytes = 2 * 1024 * 1024;
    private const int MaximumDepth = 32;
    private const int MaximumPathBytes = 96;
    private const int ExportCapacity = 256 * 1024;

    internal static bool TryImport(byte* path, int pathLength)
    {
        if (path == null || pathLength <= 0) return false;
        uint fileBytes, cluster; byte attributes;
        if (!StorageStack.GetFileInfo(path, pathLength, out fileBytes, out cluster, out attributes) ||
            fileBytes < BaseBlockBytes + HbinHeaderBytes || fileBytes > MaximumHiveBytes ||
            (attributes & 0x10) != 0) return false;
        byte* hive = (byte*)Kernel.AllocateKernelMemory(fileBytes, 16);
        if (hive == null) return false;
        bool imported = TryImportBuffer(path, pathLength, hive, fileBytes);
        Kernel.FreeKernelMemory(hive);
        return imported;
    }

    private static bool TryImportBuffer(byte* path, int pathLength, byte* hive, uint fileBytes)
    {
        int read;
        if (!StorageStack.ReadFile(path, pathLength, hive, (int)fileBytes, out read) ||
            read != (int)fileBytes) return false;
        if (!ValidateBaseBlock(hive, read)) return false;
        uint rootOffset = Read32(hive + 0x24);
        byte* pathBuffer = stackalloc byte[MaximumPathBytes];
        int rootLength = CopyLiteral(pathBuffer, MaximumPathBytes, "HKLM");
        int imported = 0;
        if (!WalkKey(hive, read, rootOffset, pathBuffer, rootLength, 0, ref imported)) return false;
        return imported > 0;
    }

    internal static bool Export(byte* path, int pathLength)
    {
        if (path == null || pathLength <= 0 || !StorageStack.IsWritable) return false;
        byte* hive = (byte*)Kernel.AllocateKernelMemory(ExportCapacity, 4096);
        if (hive == null) return false;
        for (int i = 0; i < ExportCapacity; i++) hive[i] = 0;
        bool exported = ExportBuffer(path, pathLength, hive);
        Kernel.FreeKernelMemory(hive);
        return exported;
    }

    private static bool ExportBuffer(byte* path, int pathLength, byte* hive)
    {
        int entryCount = SystemRegistry.EntryCount;
        if (entryCount < 0) return false;
        int hbin = BaseBlockBytes;
        int cursor = hbin + HbinHeaderBytes;
        int rootCell = AllocateCell(hive, ExportCapacity, ref cursor, 4 + 0x50 + 10);
        if (rootCell < 0) return false;
        byte* root = hive + rootCell + 4;
        Write16(root, Nk);
        Write16(root + 2, 0x0022); // root + compressed name
        Write32(root + 0x10, 0xFFFFFFFFU);
        Write32(root + 0x14, 0);
        Write32(root + 0x18, 0);
        Write32(root + 0x1C, 0xFFFFFFFFU);
        Write32(root + 0x20, 0);
        Write32(root + 0x24, entryCount < 0 ? 0U : (uint)entryCount);
        Write32(root + 0x28, 0xFFFFFFFFU);
        Write16(root + 0x48, 9); // "Fusion OS" compressed registry root name
        CopyAscii(root + 0x4C, "Fusion OS");

        int listCell = -1;
        if (entryCount > 0)
        {
            listCell = AllocateCell(hive, ExportCapacity, ref cursor, 4 + entryCount * 4);
            if (listCell < 0) return false;
            Write32(root + 0x28, (uint)(listCell - hbin));
        }

        RegistryEntrySnapshot* entry = stackalloc RegistryEntrySnapshot[1];
        byte* fullName = stackalloc byte[144];
        byte* encodedName = stackalloc byte[288];
        byte* data = stackalloc byte[324];
        for (int index = 0; index < entryCount; index++)
        {
            *entry = default;
            if (!SystemRegistry.GetEntry(index, entry)) return false;
            int keyLength = TextLength(entry->Key, 96);
            int nameLength = TextLength(entry->Name, 40);
            int fullLength = 0;
            for (int i = 0; i < keyLength && fullLength < 142; i++) fullName[fullLength++] = entry->Key[i];
            if (fullLength < 143) fullName[fullLength++] = (byte)'|';
            for (int i = 0; i < nameLength && fullLength < 143; i++) fullName[fullLength++] = entry->Name[i];
            fullName[fullLength] = 0;

            int encodedNameBytes = EncodeUtf16(fullName, fullLength, encodedName, 288);
            if (encodedNameBytes <= 0 || encodedNameBytes > ushort.MaxValue) return false;
            int valueCell = AllocateCell(hive, ExportCapacity, ref cursor, 4 + 0x14 + encodedNameBytes);
            if (valueCell < 0) return false;
            Write32(hive + listCell + 4 + index * 4, (uint)(valueCell - hbin));
            byte* value = hive + valueCell + 4;
            Write16(value, Vk);
            Write16(value + 2, (ushort)encodedNameBytes);
            uint registryType;
            int dataLength;
            if (entry->Type == RegistryValueType.String)
            {
                registryType = 1;
                int sourceLength = TextLength(entry->Value, 160);
                dataLength = EncodeUtf16(entry->Value, sourceLength, data, 322);
                if (dataLength < 0 || dataLength > 322) return false;
                data[dataLength++] = 0; data[dataLength++] = 0;
            }
            else if (entry->Type == RegistryValueType.Dword)
            {
                registryType = 4;
                uint number = ParseUnsigned(entry->Value, TextLength(entry->Value, 160));
                Write32(data, number); dataLength = 4;
            }
            else
            {
                registryType = 3;
                dataLength = TextLength(entry->Value, 160);
                for (int i = 0; i < dataLength; i++) data[i] = entry->Value[i];
            }
            Write32(value + 0x0C, registryType);
            Write16(value + 0x10, 0); // UTF-16 value name
            for (int i = 0; i < encodedNameBytes; i++) value[0x14 + i] = encodedName[i];
            if (dataLength <= 4)
            {
                Write32(value + 4, 0x80000000U | (uint)dataLength);
                uint inline = 0;
                for (int i = 0; i < dataLength; i++) inline |= (uint)data[i] << (i * 8);
                Write32(value + 8, inline);
            }
            else
            {
                int dataCell = AllocateCell(hive, ExportCapacity, ref cursor, 4 + dataLength);
                if (dataCell < 0) return false;
                for (int i = 0; i < dataLength; i++) hive[dataCell + 4 + i] = data[i];
                Write32(value + 4, (uint)dataLength);
                Write32(value + 8, (uint)(dataCell - hbin));
            }
        }

        int hbinBytes = Align4096(cursor - hbin);
        if (hbin + hbinBytes > ExportCapacity) return false;
        int remaining = hbin + hbinBytes - cursor;
        if (remaining >= 4) WriteSigned32(hive + cursor, remaining);
        Write32(hive + hbin, Hbin);
        Write32(hive + hbin + 4, 0);
        Write32(hive + hbin + 8, (uint)hbinBytes);

        Write32(hive, Regf);
        Write32(hive + 4, 1); Write32(hive + 8, 1);
        Write32(hive + 0x14, 1); Write32(hive + 0x18, 5);
        Write32(hive + 0x1C, 0); Write32(hive + 0x20, 1);
        Write32(hive + 0x24, (uint)(rootCell - hbin));
        Write32(hive + 0x28, (uint)hbinBytes);
        Write32(hive + 0x2C, 1);
        Write32(hive + 0x1FC, CalculateChecksum(hive));
        return StorageStack.CreateFile(path, pathLength, hive, hbin + hbinBytes, true) == StorageOperationResult.Success;
    }

    private static bool WalkKey(byte* hive, int hiveLength, uint cellOffset, byte* path,
        int pathLength, int depth, ref int imported)
    {
        if (depth > MaximumDepth || imported >= 96) return depth <= MaximumDepth;
        byte* cell; int cellBytes;
        if (!ResolveCell(hive, hiveLength, cellOffset, out cell, out cellBytes) || cellBytes < 0x50 || Read16(cell) != Nk)
            return false;
        ushort flags = Read16(cell + 2);
        int nameLength = Read16(cell + 0x48);
        if (nameLength < 0 || 0x4C + nameLength > cellBytes) return false;
        int originalLength = pathLength;
        if (depth != 0)
        {
            if (pathLength >= MaximumPathBytes - 1) return false;
            path[pathLength++] = (byte)'\\';
            int appended = DecodeName(cell + 0x4C, nameLength, (flags & 0x20) != 0,
                path + pathLength, MaximumPathBytes - pathLength);
            if (appended <= 0) return false;
            pathLength += appended;
            path[pathLength] = 0;
        }

        uint valueCount = Read32(cell + 0x24);
        uint valueList = Read32(cell + 0x28);
        if (valueCount > 4096) return false;
        if (valueCount != 0 && valueList != 0xFFFFFFFFU)
        {
            byte* list; int listBytes;
            if (!ResolveCell(hive, hiveLength, valueList, out list, out listBytes) ||
                valueCount * 4U > (uint)listBytes) return false;
            for (uint i = 0; i < valueCount && imported < 96; i++)
                if (ImportValue(hive, hiveLength, Read32(list + i * 4), path, pathLength)) imported++;
        }

        uint subkeyCount = Read32(cell + 0x14);
        uint subkeyList = Read32(cell + 0x1C);
        if (subkeyCount > 4096) return false;
        if (subkeyCount != 0 && subkeyList != 0xFFFFFFFFU)
            if (!WalkSubkeyList(hive, hiveLength, subkeyList, subkeyCount, path, pathLength,
                depth + 1, ref imported)) return false;
        path[originalLength] = 0;
        return true;
    }

    private static bool WalkSubkeyList(byte* hive, int hiveLength, uint listOffset, uint expected,
        byte* path, int pathLength, int depth, ref int imported)
    {
        byte* list; int bytes;
        if (!ResolveCell(hive, hiveLength, listOffset, out list, out bytes) || bytes < 4) return false;
        ushort signature = Read16(list);
        uint count = Read16(list + 2);
        if (count > expected + 1024U) return false;
        if (signature == Li)
        {
            if (4U + count * 4U > (uint)bytes) return false;
            for (uint i = 0; i < count; i++)
                if (!WalkKey(hive, hiveLength, Read32(list + 4 + i * 4), path, pathLength, depth, ref imported)) return false;
            return true;
        }
        if (signature == Lf || signature == Lh)
        {
            if (4U + count * 8U > (uint)bytes) return false;
            for (uint i = 0; i < count; i++)
                if (!WalkKey(hive, hiveLength, Read32(list + 4 + i * 8), path, pathLength, depth, ref imported)) return false;
            return true;
        }
        if (signature == Ri)
        {
            if (4U + count * 4U > (uint)bytes) return false;
            for (uint i = 0; i < count; i++)
                if (!WalkSubkeyList(hive, hiveLength, Read32(list + 4 + i * 4), expected,
                    path, pathLength, depth, ref imported)) return false;
            return true;
        }
        return false;
    }

    private static bool ImportValue(byte* hive, int hiveLength, uint valueOffset,
        byte* key, int keyLength)
    {
        byte* value; int bytes;
        if (!ResolveCell(hive, hiveLength, valueOffset, out value, out bytes) || bytes < 0x14 || Read16(value) != Vk)
            return false;
        int nameLength = Read16(value + 2);
        if (0x14 + nameLength > bytes || nameLength > 255) return false;
        byte* name = stackalloc byte[144];
        int decodedName = nameLength == 0 ? CopyLiteral(name, 144, "(Default)") :
            DecodeName(value + 0x14, nameLength, (Read16(value + 0x10) & 1) != 0, name, 144);
        if (decodedName <= 0) return false;
        uint rawLength = Read32(value + 4);
        int dataLength = (int)(rawLength & 0x7FFFFFFFU);
        if (dataLength < 0 || dataLength > 65536) return false;
        byte* data;
        byte* inlineData = value + 8;
        if ((rawLength & 0x80000000U) != 0) data = inlineData;
        else
        {
            byte* dataCell; int dataCellBytes;
            if (!ResolveCell(hive, hiveLength, Read32(value + 8), out dataCell, out dataCellBytes) || dataLength > dataCellBytes)
                return false;
            data = dataCell;
        }
        uint type = Read32(value + 0x0C);
        byte* converted = stackalloc byte[160];
        int convertedLength = 0;
        RegistryValueType destinationType;
        if (type == 1 || type == 2 || type == 7)
        {
            destinationType = RegistryValueType.String;
            convertedLength = DecodeUtf16(data, dataLength, converted, 160);
        }
        else if (type == 4 && dataLength >= 4)
        {
            destinationType = RegistryValueType.Dword;
            convertedLength = WriteUnsigned(converted, 160, Read32(data));
        }
        else
        {
            destinationType = RegistryValueType.Binary;
            convertedLength = dataLength > 159 ? 159 : dataLength;
            for (int i = 0; i < convertedLength; i++) converted[i] = data[i];
        }
        if (convertedLength < 0) return false;

        // DefenderOS exports its bounded registry table as values under the
        // hive root. Names use "<original-key>|<original-value-name>" so the
        // file remains readable by Windows tools without requiring a second
        // proprietary metadata stream. Decode that representation on import
        // to preserve exact DefenderOS key/value identity across reboots.
        byte* importKey = key;
        int importKeyLength = keyLength;
        byte* importName = name;
        int importNameLength = decodedName;
        int separator = -1;
        bool defenderQualified = decodedName > 6 &&
            ((name[0] == 'H' && name[1] == 'K' && name[2] == 'L' && name[3] == 'M') ||
             (name[0] == 'H' && name[1] == 'K' && name[2] == 'C' && name[3] == 'U'));
        if (defenderQualified)
        {
            for (int i = decodedName - 1; i >= 4; i--)
                if (name[i] == (byte)'|') { separator = i; break; }
        }
        if (separator > 4 && separator < decodedName - 1)
        {
            importKey = name;
            importKeyLength = separator;
            importName = name + separator + 1;
            importNameLength = decodedName - separator - 1;
        }
        return SystemRegistry.ImportValue(importKey, importKeyLength, importName, importNameLength,
            destinationType, converted, convertedLength);
    }

    private static bool ValidateBaseBlock(byte* hive, int length)
    {
        if (hive == null || length < BaseBlockBytes + HbinHeaderBytes || Read32(hive) != Regf ||
            Read32(hive + BaseBlockBytes) != Hbin) return false;
        uint bins = Read32(hive + 0x28);
        if (bins < HbinHeaderBytes || bins > (uint)(length - BaseBlockBytes)) return false;
        uint expected = Read32(hive + 0x1FC);
        return expected == 0 || expected == CalculateChecksum(hive);
    }

    private static bool ResolveCell(byte* hive, int hiveLength, uint offset, out byte* data, out int bytes)
    {
        data = null; bytes = 0;
        ulong fileOffset = BaseBlockBytes + (ulong)offset;
        if (fileOffset + 4 > (ulong)hiveLength) return false;
        int signed = ReadSigned32(hive + fileOffset);
        if (signed >= 0 || signed == int.MinValue) return false;
        int total = -signed;
        if (total < 4 || fileOffset + (ulong)total > (ulong)hiveLength) return false;
        data = hive + fileOffset + 4;
        bytes = total - 4;
        return true;
    }

    private static int AllocateCell(byte* hive, int capacity, ref int cursor, int requested)
    {
        int size = Align8(requested);
        if (size < 8 || cursor > capacity - size) return -1;
        int start = cursor;
        WriteSigned32(hive + start, -size);
        cursor += size;
        return start;
    }

    private static int DecodeName(byte* source, int sourceBytes, bool compressed,
        byte* destination, int capacity)
    {
        if (destination == null || capacity <= 1) return -1;
        if (compressed)
        {
            int output = 0;
            for (int i = 0; i < sourceBytes; i++)
                if (!AppendUtf8(destination, capacity, ref output, source[i])) return -1;
            destination[output] = 0;
            return output;
        }
        return DecodeUtf16(source, sourceBytes, destination, capacity);
    }

    private static int DecodeUtf16(byte* source, int bytes, byte* destination, int capacity)
    {
        int output = 0;
        for (int i = 0; i + 1 < bytes; i += 2)
        {
            uint codepoint = Read16(source + i);
            if (codepoint == 0) break;
            if (codepoint >= 0xD800U && codepoint <= 0xDBFFU)
            {
                if (i + 3 >= bytes) codepoint = 0xFFFDU;
                else
                {
                    uint low = Read16(source + i + 2);
                    if (low >= 0xDC00U && low <= 0xDFFFU)
                    {
                        codepoint = 0x10000U + ((codepoint - 0xD800U) << 10) + (low - 0xDC00U);
                        i += 2;
                    }
                    else codepoint = 0xFFFDU;
                }
            }
            else if (codepoint >= 0xDC00U && codepoint <= 0xDFFFU) codepoint = 0xFFFDU;
            if (!AppendUtf8(destination, capacity, ref output, codepoint)) return -1;
        }
        destination[output] = 0;
        return output;
    }

    private static int EncodeUtf16(byte* source, int bytes, byte* destination, int capacity)
    {
        if (source == null || destination == null || bytes < 0 || capacity < 0) return -1;
        int input = 0;
        int output = 0;
        while (input < bytes)
        {
            uint codepoint = DecodeUtf8(source, bytes, ref input);
            if (codepoint == 0 || codepoint > 0x10FFFFU ||
                (codepoint >= 0xD800U && codepoint <= 0xDFFFU)) codepoint = 0xFFFDU;
            if (codepoint <= 0xFFFFU)
            {
                if (output > capacity - 2) return -1;
                Write16(destination + output, (ushort)codepoint);
                output += 2;
            }
            else
            {
                if (output > capacity - 4) return -1;
                codepoint -= 0x10000U;
                Write16(destination + output, (ushort)(0xD800U | (codepoint >> 10)));
                Write16(destination + output + 2, (ushort)(0xDC00U | (codepoint & 0x3FFU)));
                output += 4;
            }
        }
        return output;
    }

    private static uint DecodeUtf8(byte* source, int length, ref int position)
    {
        byte first = source[position++];
        if (first < 0x80) return first;
        if (first >= 0xC2 && first <= 0xDF && position < length)
        {
            byte second = source[position];
            if ((second & 0xC0) == 0x80) { position++; return (uint)((first & 0x1F) << 6) | (uint)(second & 0x3F); }
            return 0xFFFDU;
        }
        if (first >= 0xE0 && first <= 0xEF && position + 1 < length)
        {
            byte second = source[position]; byte third = source[position + 1];
            bool valid = (second & 0xC0) == 0x80 && (third & 0xC0) == 0x80 &&
                !(first == 0xE0 && second < 0xA0) && !(first == 0xED && second >= 0xA0);
            if (valid) { position += 2; return (uint)((first & 0x0F) << 12) | (uint)((second & 0x3F) << 6) | (uint)(third & 0x3F); }
            return 0xFFFDU;
        }
        if (first >= 0xF0 && first <= 0xF4 && position + 2 < length)
        {
            byte second = source[position]; byte third = source[position + 1]; byte fourth = source[position + 2];
            bool valid = (second & 0xC0) == 0x80 && (third & 0xC0) == 0x80 && (fourth & 0xC0) == 0x80 &&
                !(first == 0xF0 && second < 0x90) && !(first == 0xF4 && second >= 0x90);
            if (valid) { position += 3; return (uint)((first & 7) << 18) | (uint)((second & 0x3F) << 12) | (uint)((third & 0x3F) << 6) | (uint)(fourth & 0x3F); }
            return 0xFFFDU;
        }
        return 0xFFFDU;
    }

    private static bool AppendUtf8(byte* destination, int capacity, ref int output, uint codepoint)
    {
        int required = codepoint <= 0x7FU ? 1 : codepoint <= 0x7FFU ? 2 : codepoint <= 0xFFFFU ? 3 : 4;
        if (output > capacity - required - 1) return false;
        if (required == 1) destination[output++] = (byte)codepoint;
        else if (required == 2)
        {
            destination[output++] = (byte)(0xC0U | (codepoint >> 6));
            destination[output++] = (byte)(0x80U | (codepoint & 0x3FU));
        }
        else if (required == 3)
        {
            destination[output++] = (byte)(0xE0U | (codepoint >> 12));
            destination[output++] = (byte)(0x80U | ((codepoint >> 6) & 0x3FU));
            destination[output++] = (byte)(0x80U | (codepoint & 0x3FU));
        }
        else
        {
            destination[output++] = (byte)(0xF0U | (codepoint >> 18));
            destination[output++] = (byte)(0x80U | ((codepoint >> 12) & 0x3FU));
            destination[output++] = (byte)(0x80U | ((codepoint >> 6) & 0x3FU));
            destination[output++] = (byte)(0x80U | (codepoint & 0x3FU));
        }
        return true;
    }

    private static int WriteUnsigned(byte* destination, int capacity, uint value)
    {
        byte* digits = stackalloc byte[10]; int count = 0;
        do { digits[count++] = (byte)('0' + value % 10); value /= 10; } while (value != 0 && count < 10);
        if (count >= capacity) return -1;
        for (int i = 0; i < count; i++) destination[i] = digits[count - i - 1];
        destination[count] = 0; return count;
    }

    private static uint ParseUnsigned(byte* data, int length)
    {
        uint value = 0;
        for (int i = 0; i < length; i++)
        {
            if (data[i] < (byte)'0' || data[i] > (byte)'9') break;
            uint digit = (uint)(data[i] - (byte)'0');
            if (value > (uint.MaxValue - digit) / 10U) return uint.MaxValue;
            value = value * 10U + digit;
        }
        return value;
    }

    private static uint CalculateChecksum(byte* hive)
    {
        uint checksum = 0;
        for (int i = 0; i < 0x1FC; i += 4) checksum ^= Read32(hive + i);
        return checksum == 0xFFFFFFFFU ? 0xFFFFFFFEU : checksum == 0 ? 1U : checksum;
    }

    private static int TextLength(byte* value, int capacity) { int i=0; while(i<capacity && value[i]!=0)i++; return i; }
    private static int CopyLiteral(byte* destination, int capacity, string value)
    {
        fixed(char* chars=value){int n=*(int*)((byte*)chars-sizeof(int));if(n>=capacity)n=capacity-1;for(int i=0;i<n;i++)destination[i]=(byte)chars[i];destination[n]=0;return n;}
    }
    private static void CopyAscii(byte* destination, string value)
    { fixed(char* chars=value){int n=*(int*)((byte*)chars-sizeof(int));for(int i=0;i<n;i++)destination[i]=(byte)chars[i];} }
    private static int Align8(int value) => (value + 7) & ~7;
    private static int Align4096(int value) => (value + 4095) & ~4095;
    private static ushort Read16(byte* p)=>(ushort)(p[0]|p[1]<<8);
    private static uint Read32(byte* p)=>(uint)(p[0]|p[1]<<8|p[2]<<16|p[3]<<24);
    private static int ReadSigned32(byte* p)=>unchecked((int)Read32(p));
    private static void Write16(byte* p,ushort v){p[0]=(byte)v;p[1]=(byte)(v>>8);}
    private static void Write32(byte* p,uint v){p[0]=(byte)v;p[1]=(byte)(v>>8);p[2]=(byte)(v>>16);p[3]=(byte)(v>>24);}
    private static void WriteSigned32(byte* p,int v)=>Write32(p,unchecked((uint)v));
}
