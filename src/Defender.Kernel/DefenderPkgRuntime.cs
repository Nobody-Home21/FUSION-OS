using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderPkgInfo
{
    internal ushort HeaderBytes;
    internal ushort Version;
    internal ulong CompressedTocBytes;
    internal ulong UncompressedTocBytes;
    internal uint ChecksumAlgorithm;
    internal uint FileBytes;
}

internal enum DefenderPkgResult : byte
{
    Success,
    InvalidPackage,
    UnsupportedVersion,
    ResourceLimit,
    ProviderUnavailable,
    SignatureRejected,
    InstallationFailed
}

// Apple flat installer packages are XAR archives. The native kernel validates
// the XAR envelope and size arithmetic; expansion, BOM/script processing,
// signature-chain verification, and Darwin-prefix transactions are delegated
// to a signed isolated runtime provider through DMR1 ABI v1.
internal static unsafe class DefenderPkgRuntime
{
    private const uint XarMagic = 0x78617221U; // "xar!" big-endian
    private const int MinimumHeaderBytes = 28;
    private const ulong MaximumCompressedTocBytes = 64UL * 1024UL * 1024UL;
    private const ulong MaximumUncompressedTocBytes = 256UL * 1024UL * 1024UL;
    private const uint MaximumPackageBytes = 0xF0000000U;

    internal static string Describe(DefenderPkgResult result)
    {
        return result switch
        {
            DefenderPkgResult.Success => "pkg: installed transactionally through the isolated Darwin package provider",
            DefenderPkgResult.InvalidPackage => "pkg: malformed XAR header or invalid table-of-contents range",
            DefenderPkgResult.UnsupportedVersion => "pkg: unsupported XAR version or checksum algorithm",
            DefenderPkgResult.ResourceLimit => "pkg: package or table of contents exceeds configured limits",
            DefenderPkgResult.ProviderUnavailable => "pkg: signed Darwin package provider is unavailable",
            DefenderPkgResult.SignatureRejected => "pkg: package signature or trust policy rejected the installer",
            _ => "pkg: Darwin package installation failed and was rolled back"
        };
    }

    internal static DefenderPkgResult Inspect(byte* path, int pathLength, out DefenderPkgInfo info)
    {
        info = default;
        uint size, cluster; byte attributes;
        if (path == null || pathLength <= 0 ||
            !StorageStack.GetFileInfo(path, pathLength, out size, out cluster, out attributes) ||
            (attributes & 0x10) != 0 || size < MinimumHeaderBytes || size > MaximumPackageBytes)
            return DefenderPkgResult.InvalidPackage;
        byte* header = stackalloc byte[MinimumHeaderBytes];
        int read;
        if (!StorageStack.ReadFileRange(path, pathLength, 0, header, MinimumHeaderBytes, out read) ||
            read != MinimumHeaderBytes || Read32Be(header) != XarMagic)
            return DefenderPkgResult.InvalidPackage;

        info.HeaderBytes = Read16Be(header + 4);
        info.Version = Read16Be(header + 6);
        info.CompressedTocBytes = Read64Be(header + 8);
        info.UncompressedTocBytes = Read64Be(header + 16);
        info.ChecksumAlgorithm = Read32Be(header + 24);
        info.FileBytes = size;
        if (info.HeaderBytes < MinimumHeaderBytes || info.HeaderBytes > 4096 ||
            info.HeaderBytes > size || info.CompressedTocBytes == 0 ||
            info.UncompressedTocBytes == 0 ||
            info.CompressedTocBytes > (ulong)size - info.HeaderBytes)
            return DefenderPkgResult.InvalidPackage;
        if (info.CompressedTocBytes > MaximumCompressedTocBytes ||
            info.UncompressedTocBytes > MaximumUncompressedTocBytes)
            return DefenderPkgResult.ResourceLimit;
        // XAR v1 commonly uses none, SHA-1, MD5, SHA-256, or SHA-512 identifiers.
        if (info.Version != 1 || info.ChecksumAlgorithm > 4)
            return DefenderPkgResult.UnsupportedVersion;
        return DefenderPkgResult.Success;
    }

    internal static DefenderPkgResult Install(byte* path, int pathLength, uint ownerProcessId)
    {
        DefenderPkgInfo info;
        DefenderPkgResult inspected = Inspect(path, pathLength, out info);
        if (inspected != DefenderPkgResult.Success) return inspected;
        bool handled;
        int result = DefenderMacRuntimeProviderV1.InstallPackage(path, pathLength, ownerProcessId,
            info.CompressedTocBytes, info.UncompressedTocBytes, info.ChecksumAlgorithm, out handled);
        if (!handled) return DefenderPkgResult.ProviderUnavailable;
        if (result >= 0) return DefenderPkgResult.Success;
        if (result == -3) return DefenderPkgResult.SignatureRejected;
        if (result == -4) return DefenderPkgResult.ResourceLimit;
        return DefenderPkgResult.InstallationFailed;
    }

    private static ushort Read16Be(byte* value) => (ushort)((value[0] << 8) | value[1]);
    private static uint Read32Be(byte* value) =>
        ((uint)value[0] << 24) | ((uint)value[1] << 16) | ((uint)value[2] << 8) | value[3];
    private static ulong Read64Be(byte* value) => ((ulong)Read32Be(value) << 32) | Read32Be(value + 4);
}
