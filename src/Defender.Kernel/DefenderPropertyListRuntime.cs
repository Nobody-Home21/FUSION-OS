using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential, Size = 2048)]
internal unsafe struct DefenderMacBundleMetadata
{
    internal fixed byte Executable[256];
    internal fixed byte Identifier[256];
    internal fixed byte DisplayName[256];
    internal fixed byte PackageType[16];
    internal fixed byte MinimumSystemVersion[64];
    internal fixed byte PrincipalClass[128];
    internal fixed byte DevelopmentRegion[64];
    internal byte HighResolutionCapable;
    internal byte RequiresNativeExecution;
    internal byte UsesSwift;
    internal byte IsBinaryPropertyList;
}

internal static unsafe class DefenderPropertyListRuntime
{
    private const int MaximumPropertyListBytes = 4 * 1024 * 1024;

    internal static bool ReadBundleMetadata(byte* bundlePath, int bundlePathLength,
        out DefenderMacBundleMetadata metadata)
    {
        metadata = default;
        byte* plistPath = stackalloc byte[512];
        int pathLength = Join(plistPath, 512, bundlePath, bundlePathLength, "Contents/Info.plist");
        if (pathLength <= 0) return false;
        uint size, cluster; byte attributes;
        if (!StorageStack.GetFileInfo(plistPath, pathLength, out size, out cluster, out attributes) ||
            (attributes & 0x10) != 0 || size == 0 || size > MaximumPropertyListBytes) return false;
        byte* data = (byte*)Kernel.AllocateKernelMemory((nuint)size + 1, 16);
        if (data == null) return false;
        int read; bool loaded = StorageStack.ReadFile(plistPath, pathLength, data, (int)size, out read) && read == (int)size;
        if (!loaded) { Kernel.FreeKernelMemory(data); return false; }
        data[size] = 0;
        bool parsed = StartsWith(data, (int)size, "bplist00") ? ParseBinary(data, (int)size, ref metadata) : ParseXml(data, (int)size, ref metadata);
        Kernel.FreeKernelMemory(data);
        fixed (byte* executable = metadata.Executable)
            return parsed && Length(executable, 256) > 0;
    }

    private static bool ParseXml(byte* data, int bytes, ref DefenderMacBundleMetadata metadata)
    {
        fixed (byte* executable = metadata.Executable)
        fixed (byte* identifier = metadata.Identifier)
        fixed (byte* displayName = metadata.DisplayName)
        fixed (byte* packageType = metadata.PackageType)
        fixed (byte* minimum = metadata.MinimumSystemVersion)
        fixed (byte* principal = metadata.PrincipalClass)
        fixed (byte* region = metadata.DevelopmentRegion)
        {
            ExtractXmlString(data, bytes, "CFBundleExecutable", executable, 256);
            ExtractXmlString(data, bytes, "CFBundleIdentifier", identifier, 256);
            if (!ExtractXmlString(data, bytes, "CFBundleDisplayName", displayName, 256))
                ExtractXmlString(data, bytes, "CFBundleName", displayName, 256);
            ExtractXmlString(data, bytes, "CFBundlePackageType", packageType, 16);
            ExtractXmlString(data, bytes, "LSMinimumSystemVersion", minimum, 64);
            ExtractXmlString(data, bytes, "NSPrincipalClass", principal, 128);
            ExtractXmlString(data, bytes, "CFBundleDevelopmentRegion", region, 64);
            metadata.HighResolutionCapable = ExtractXmlBoolean(data, bytes, "NSHighResolutionCapable") ? (byte)1 : (byte)0;
            metadata.RequiresNativeExecution = ExtractXmlBoolean(data, bytes, "LSRequiresNativeExecution") ? (byte)1 : (byte)0;
            metadata.UsesSwift = Contains(data, bytes, "DTPlatformVersion") || Contains(data, bytes, "Swift") ? (byte)1 : (byte)0;
            return Length(executable, 256) > 0;
        }
    }

    private static bool ParseBinary(byte* data, int bytes, ref DefenderMacBundleMetadata metadata)
    {
        metadata.IsBinaryPropertyList = 1;
        if (bytes < 40) return false;
        byte* trailer = data + bytes - 32;
        int offsetSize = trailer[6]; int referenceSize = trailer[7];
        ulong objectCount = ReadInteger(trailer + 8, 8); ulong topObject = ReadInteger(trailer + 16, 8);
        ulong offsetTable = ReadInteger(trailer + 24, 8);
        if (offsetSize < 1 || offsetSize > 8 || referenceSize < 1 || referenceSize > 8 || objectCount == 0 ||
            objectCount > 65536 || topObject >= objectCount || offsetTable >= (ulong)(bytes - 32) ||
            offsetTable + objectCount * (ulong)offsetSize > (ulong)(bytes - 32)) return false;
        ulong dictionaryOffset = ReadInteger(data + offsetTable + topObject * (ulong)offsetSize, offsetSize);
        if (dictionaryOffset >= (ulong)bytes) return false;
        byte marker = data[dictionaryOffset]; if ((marker >> 4) != 0xd) return false;
        ulong count; int headerBytes;
        if (!ReadObjectCount(data, bytes, dictionaryOffset, marker, out count, out headerBytes) || count > 4096) return false;
        ulong keys = dictionaryOffset + (ulong)headerBytes;
        ulong values = keys + count * (ulong)referenceSize;
        if (values + count * (ulong)referenceSize > (ulong)bytes) return false;
        byte* keyBuffer = stackalloc byte[128]; byte* valueBuffer = stackalloc byte[256];
        for (ulong index = 0; index < count; index++)
        {
            ulong keyRef = ReadInteger(data + keys + index * (ulong)referenceSize, referenceSize);
            ulong valueRef = ReadInteger(data + values + index * (ulong)referenceSize, referenceSize);
            if (!ReadStringObject(data, bytes, offsetTable, objectCount, offsetSize, keyRef, keyBuffer, 128)) continue;
            if (Equals(keyBuffer, "NSHighResolutionCapable")) metadata.HighResolutionCapable = ReadBooleanObject(data, bytes, offsetTable, objectCount, offsetSize, valueRef) ? (byte)1 : (byte)0;
            else if (Equals(keyBuffer, "LSRequiresNativeExecution")) metadata.RequiresNativeExecution = ReadBooleanObject(data, bytes, offsetTable, objectCount, offsetSize, valueRef) ? (byte)1 : (byte)0;
            else if (ReadStringObject(data, bytes, offsetTable, objectCount, offsetSize, valueRef, valueBuffer, 256))
                SetMetadataString(keyBuffer, valueBuffer, ref metadata);
        }
        fixed (byte* executable = metadata.Executable) return Length(executable, 256) > 0;
    }

    private static void SetMetadataString(byte* key, byte* value, ref DefenderMacBundleMetadata metadata)
    {
        fixed (byte* executable = metadata.Executable)
        fixed (byte* identifier = metadata.Identifier)
        fixed (byte* displayName = metadata.DisplayName)
        fixed (byte* packageType = metadata.PackageType)
        fixed (byte* minimum = metadata.MinimumSystemVersion)
        fixed (byte* principal = metadata.PrincipalClass)
        fixed (byte* region = metadata.DevelopmentRegion)
        {
            if (Equals(key, "CFBundleExecutable")) Copy(value, executable, 256);
            else if (Equals(key, "CFBundleIdentifier")) Copy(value, identifier, 256);
            else if (Equals(key, "CFBundleDisplayName") || (Equals(key, "CFBundleName") && displayName[0] == 0)) Copy(value, displayName, 256);
            else if (Equals(key, "CFBundlePackageType")) Copy(value, packageType, 16);
            else if (Equals(key, "LSMinimumSystemVersion")) Copy(value, minimum, 64);
            else if (Equals(key, "NSPrincipalClass")) Copy(value, principal, 128);
            else if (Equals(key, "CFBundleDevelopmentRegion")) Copy(value, region, 64);
            else if (Contains(value, Length(value, 256), "Swift")) metadata.UsesSwift = 1;
        }
    }

    private static bool ReadStringObject(byte* data, int bytes, ulong offsetTable, ulong objectCount,
        int offsetSize, ulong reference, byte* output, int capacity)
    {
        if (reference >= objectCount) return false;
        ulong offset = ReadInteger(data + offsetTable + reference * (ulong)offsetSize, offsetSize);
        if (offset >= (ulong)bytes) return false;
        byte marker = data[offset]; int type = marker >> 4; ulong count; int header;
        if ((type != 5 && type != 6) || !ReadObjectCount(data, bytes, offset, marker, out count, out header)) return false;
        ulong encodedBytes = type == 6 ? count * 2UL : count;
        if (offset + (ulong)header + encodedBytes > (ulong)bytes || count >= (ulong)capacity) return false;
        if (type == 5) for (ulong index = 0; index < count; index++) output[index] = data[offset + (ulong)header + index];
        else for (ulong index = 0; index < count; index++)
        {
            ushort character = (ushort)((data[offset + (ulong)header + index * 2] << 8) | data[offset + (ulong)header + index * 2 + 1]);
            output[index] = character < 128 ? (byte)character : (byte)'?';
        }
        output[count] = 0; return true;
    }

    private static bool ReadBooleanObject(byte* data, int bytes, ulong offsetTable, ulong objectCount,
        int offsetSize, ulong reference)
    {
        if (reference >= objectCount) return false;
        ulong offset = ReadInteger(data + offsetTable + reference * (ulong)offsetSize, offsetSize);
        return offset < (ulong)bytes && data[offset] == 9;
    }

    private static bool ReadObjectCount(byte* data, int bytes, ulong offset, byte marker, out ulong count, out int headerBytes)
    {
        count = (ulong)(marker & 0x0f); headerBytes = 1;
        if (count != 15) return true;
        if (offset + 2 > (ulong)bytes || (data[offset + 1] >> 4) != 1) return false;
        int integerBytes = 1 << (data[offset + 1] & 0x0f);
        if (integerBytes > 8 || offset + 2UL + (ulong)integerBytes > (ulong)bytes) return false;
        count = ReadInteger(data + offset + 2, integerBytes); headerBytes = 2 + integerBytes; return true;
    }

    private static bool ExtractXmlString(byte* data, int bytes, string key, byte* output, int capacity)
    {
        int keyAt = Find(data, bytes, key); if (keyAt < 0) return false;
        int start = FindFrom(data, bytes, "<string>", keyAt + key.Length); if (start < 0) return false;
        start += 8; int end = FindFrom(data, bytes, "</string>", start); if (end < start) return false;
        int length = end - start; if (length >= capacity) length = capacity - 1;
        for (int index = 0; index < length; index++) output[index] = data[start + index]; output[length] = 0; return true;
    }

    private static bool ExtractXmlBoolean(byte* data, int bytes, string key)
    {
        int keyAt = Find(data, bytes, key); if (keyAt < 0) return false;
        int nextKey = FindFrom(data, bytes, "<key>", keyAt + key.Length);
        int truth = FindFrom(data, bytes, "<true", keyAt + key.Length);
        return truth >= 0 && (nextKey < 0 || truth < nextKey);
    }

    private static int Join(byte* output, int capacity, byte* left, int leftLength, string right)
    {
        if (left == null || leftLength <= 0 || leftLength + right.Length + 2 > capacity) return 0;
        int position = 0; for (; position < leftLength; position++) output[position] = left[position];
        if (position > 0 && output[position - 1] != (byte)'/') output[position++] = (byte)'/';
        for (int index = 0; index < right.Length; index++) output[position++] = (byte)right[index]; output[position] = 0; return position;
    }

    private static int Find(byte* data, int bytes, string token) => FindFrom(data, bytes, token, 0);
    private static int FindFrom(byte* data, int bytes, string token, int start)
    {
        for (int index = start; index + token.Length <= bytes; index++)
        { bool match = true; for (int part = 0; part < token.Length; part++) if (data[index + part] != (byte)token[part]) { match = false; break; } if (match) return index; }
        return -1;
    }
    private static bool StartsWith(byte* data, int bytes, string token) { if (bytes < token.Length) return false; for (int i=0;i<token.Length;i++) if(data[i]!=(byte)token[i]) return false; return true; }
    private static bool Contains(byte* data, int bytes, string token) => Find(data, bytes, token) >= 0;
    private static bool Equals(byte* value, string token) { for(int i=0;i<token.Length;i++) if(value[i]!=(byte)token[i]) return false; return value[token.Length]==0; }
    private static int Length(byte* value, int capacity) { int length=0; while(length<capacity && value[length]!=0) length++; return length; }
    private static void Copy(byte* source, byte* target, int capacity) { int i=0; while(i+1<capacity && source[i]!=0){target[i]=source[i];i++;} target[i]=0; }
    private static ulong ReadInteger(byte* value, int bytes) { ulong result=0; for(int i=0;i<bytes;i++) result=(result<<8)|value[i]; return result; }
}
