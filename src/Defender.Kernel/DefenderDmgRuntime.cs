using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderDmgInfo
{
    internal uint Version;
    internal ulong DataForkOffset;
    internal ulong DataForkBytes;
    internal ulong ResourceForkOffset;
    internal ulong ResourceForkBytes;
    internal ulong PropertyListOffset;
    internal ulong PropertyListBytes;
    internal ulong SectorCount;
    internal byte HasHfsPlus;
    internal byte HasApfs;
    internal byte IsCompressed;
    internal byte IsEncrypted;
    internal byte HasBlockMap;
    internal byte ChecksumType;
}

internal enum DefenderDmgResult : byte
{ Success, InvalidImage, EncryptedImage, UnsupportedFileSystem, ProviderUnavailable, MountFailed }

internal static unsafe class DefenderDmgRuntime
{
    private const int TrailerBytes = 512;
    private const uint Koly = 0x6b6f6c79U;
    private const ulong MaximumPropertyListBytes = 16UL * 1024UL * 1024UL;

    internal static string Describe(DefenderDmgResult result)
    {
        return result switch
        {
            DefenderDmgResult.Success => "dmg: valid UDIF image",
            DefenderDmgResult.InvalidImage => "dmg: malformed UDIF trailer or block map",
            DefenderDmgResult.EncryptedImage => "dmg: encrypted image requires an authorized disk-image provider",
            DefenderDmgResult.UnsupportedFileSystem => "dmg: no HFS+ or read-only APFS payload was detected",
            DefenderDmgResult.ProviderUnavailable => "dmg: signed disk-image runtime provider is unavailable",
            _ => "dmg: mount failed"
        };
    }

    internal static DefenderDmgResult Inspect(byte* path, int pathLength, out DefenderDmgInfo info)
    {
        info = default;
        uint size, cluster; byte attributes;
        if (path == null || pathLength <= 0 || !StorageStack.GetFileInfo(path, pathLength, out size, out cluster, out attributes) ||
            (attributes & 0x10) != 0 || size < TrailerBytes) return DefenderDmgResult.InvalidImage;
        byte* trailer = stackalloc byte[TrailerBytes]; int read;
        if (!StorageStack.ReadFileRange(path, pathLength, size - TrailerBytes, trailer, TrailerBytes, out read) ||
            read != TrailerBytes || Read32Be(trailer) != Koly) return DefenderDmgResult.InvalidImage;
        info.Version = Read32Be(trailer + 4);
        uint headerBytes = Read32Be(trailer + 8);
        info.DataForkOffset = Read64Be(trailer + 24); info.DataForkBytes = Read64Be(trailer + 32);
        info.ResourceForkOffset = Read64Be(trailer + 40); info.ResourceForkBytes = Read64Be(trailer + 48);
        info.PropertyListOffset = Read64Be(trailer + 216); info.PropertyListBytes = Read64Be(trailer + 224);
        info.SectorCount = Read64Be(trailer + 492); info.ChecksumType = (byte)Read32Be(trailer + 352);
        if (info.Version == 0 || headerBytes != TrailerBytes || !Range(info.DataForkOffset, info.DataForkBytes, size) ||
            !Range(info.ResourceForkOffset, info.ResourceForkBytes, size) || !Range(info.PropertyListOffset, info.PropertyListBytes, size) ||
            info.PropertyListBytes == 0 || info.PropertyListBytes > MaximumPropertyListBytes) return DefenderDmgResult.InvalidImage;
        byte* plist = (byte*)Kernel.AllocateKernelMemory((nuint)info.PropertyListBytes + 1, 16);
        if (plist == null) return DefenderDmgResult.InvalidImage;
        bool loaded = StorageStack.ReadFileRange(path, pathLength, (uint)info.PropertyListOffset,
            plist, (int)info.PropertyListBytes, out read) && read == (int)info.PropertyListBytes;
        if (!loaded) { Kernel.FreeKernelMemory(plist); return DefenderDmgResult.InvalidImage; }
        plist[(int)info.PropertyListBytes] = 0; int plistBytes = (int)info.PropertyListBytes;
        info.HasBlockMap = Contains(plist, plistBytes, "blkx") ? (byte)1 : (byte)0;
        info.HasHfsPlus = Contains(plist, plistBytes, "Apple_HFS") || Contains(plist, plistBytes, "HFS+") ? (byte)1 : (byte)0;
        info.HasApfs = Contains(plist, plistBytes, "Apple_APFS") || Contains(plist, plistBytes, "APFS") ? (byte)1 : (byte)0;
        info.IsCompressed = Contains(plist, plistBytes, "ADC") || Contains(plist, plistBytes, "zlib") || Contains(plist, plistBytes, "bzip2") || Contains(plist, plistBytes, "LZFSE") ? (byte)1 : (byte)0;
        info.IsEncrypted = Contains(plist, plistBytes, "encrcdsa") || Contains(plist, plistBytes, "encrypted") ? (byte)1 : (byte)0;
        Kernel.FreeKernelMemory(plist);
        if (info.HasBlockMap == 0) return DefenderDmgResult.InvalidImage;
        if (info.IsEncrypted != 0) return DefenderDmgResult.EncryptedImage;
        if (info.HasHfsPlus == 0 && info.HasApfs == 0) return DefenderDmgResult.UnsupportedFileSystem;
        return DefenderDmgResult.Success;
    }

    internal static DefenderDmgResult Mount(byte* path, int pathLength, byte* mountPath, int mountPathCapacity)
    {
        DefenderDmgInfo info; DefenderDmgResult inspected = Inspect(path, pathLength, out info);
        if (inspected != DefenderDmgResult.Success) return inspected;
        bool handled; uint flags = info.HasApfs != 0 ? 3U : 1U; // bit 0: read-only, bit 1: APFS
        int result = DefenderMacRuntimeProviderV1.MountDiskImage(path, pathLength, mountPath, mountPathCapacity, flags, out handled);
        if (!handled) return DefenderDmgResult.ProviderUnavailable;
        return result == 0 ? DefenderDmgResult.Success : DefenderDmgResult.MountFailed;
    }

    private static bool Range(ulong offset, ulong bytes, ulong fileBytes) => offset <= fileBytes && bytes <= fileBytes - offset;
    private static bool Contains(byte* value, int bytes, string token)
    {
        for (int index=0; index+token.Length<=bytes; index++) { bool match=true; for(int part=0;part<token.Length;part++) if(value[index+part]!=(byte)token[part]){match=false;break;} if(match)return true; }
        return false;
    }
    private static uint Read32Be(byte* value) => (uint)(value[3] | value[2]<<8 | value[1]<<16 | value[0]<<24);
    private static ulong Read64Be(byte* value) => ((ulong)Read32Be(value)<<32) | Read32Be(value+4);
}
