using System.Buffers.Binary;

if (args.Length is < 2 or > 4)
{
    Console.Error.WriteLine("Usage: Defender.KernelPacker <kernel-pe> <output.dki> [target-base-hex] [package-flags-hex]");
    return 2;
}

try
{
    ulong targetBase = args.Length >= 3
        ? Convert.ToUInt64(args[2].Replace("0x", "", StringComparison.OrdinalIgnoreCase), 16)
        : 0x02000000UL;

    uint packageFlags = args.Length == 4
        ? Convert.ToUInt32(args[3].Replace("0x", "", StringComparison.OrdinalIgnoreCase), 16)
        : 0x00000001U;

    byte[] pe = File.ReadAllBytes(args[0]);
    Package(pe, args[1], targetBase, packageFlags);
    return 0;
}
catch (Exception ex)
{
    Console.Error.WriteLine($"Kernel packaging failed: {ex.Message}");
    return 1;
}

static void Package(ReadOnlySpan<byte> pe, string output, ulong targetBase, uint packageFlags)
{
    const uint ImageScnMemExecute = 0x20000000U;
    const ushort ImageFileRelocationsStripped = 0x0001;
    const ushort ImageFileExecutableImage = 0x0002;
    const ushort ImageFileDll = 0x2000;
    const int MaximumSections = 96;
    const uint PreRelocatedImageFlag = 1U << 0;
    const uint ExperimentalPreemptionFlag = 1U << 1;
    const uint ClassicRecoveryShellFlag = 1U << 2;
    const uint AlwaysOnNetworkTlsFlag = 1U << 4;
    const uint KnownPackageFlags = PreRelocatedImageFlag |
        ExperimentalPreemptionFlag |
        ClassicRecoveryShellFlag |
        AlwaysOnNetworkTlsFlag;

    Require((packageFlags & PreRelocatedImageFlag) != 0 &&
        (packageFlags & ~KnownPackageFlags) == 0,
        "package flags must include pre-relocated-image and may only enable known features");

    Require(pe.Length >= 0x40 && U16(pe, 0) == 0x5A4D, "invalid DOS header");
    uint peOffsetValue = U32(pe, 0x3C);
    Require(peOffsetValue <= int.MaxValue, "invalid PE offset");
    int peOffset = (int)peOffsetValue;
    RequireRange(pe, (ulong)peOffset, 24, "PE header exceeds file bounds");
    Require(U32(pe, peOffset) == 0x00004550, "invalid PE signature");

    int coff = checked(peOffset + 4);
    Require(U16(pe, coff) == 0x8664, "kernel is not AMD64");
    ushort sectionCount = U16(pe, coff + 2);
    ushort optionalSize = U16(pe, coff + 16);
    ushort coffCharacteristics = U16(pe, coff + 18);
    Require((coffCharacteristics & ImageFileExecutableImage) != 0, "PE is not marked executable");
    Require((coffCharacteristics & (ImageFileRelocationsStripped | ImageFileDll)) == 0,
        "PE relocations are stripped or the image is a DLL");
    Require(sectionCount is > 0 and <= MaximumSections, "invalid section count");
    Require(optionalSize >= 240, "PE32+ optional header is incomplete");
    int optional = checked(coff + 20);
    RequireRange(pe, (ulong)optional, optionalSize, "optional header exceeds file bounds");

    Require(U16(pe, optional) == 0x20B, "kernel is not PE32+");
    uint entryRva = U32(pe, optional + 16);
    ulong originalBase = U64(pe, optional + 24);
    uint sectionAlignment = U32(pe, optional + 32);
    uint fileAlignment = U32(pe, optional + 36);
    uint sizeOfImage = U32(pe, optional + 56);
    uint sizeOfHeaders = U32(pe, optional + 60);
    ushort subsystem = U16(pe, optional + 68);
    uint numberOfDirectories = U32(pe, optional + 108);

    Require(entryRva != 0 && entryRva < sizeOfImage, "invalid entry RVA");
    Require(originalBase != 0 && (originalBase & 0xFFF) == 0 && originalBase <= long.MaxValue &&
        originalBase <= ulong.MaxValue - sizeOfImage, "invalid original image base");
    Require(targetBase != 0 && (targetBase & 0xFFF) == 0 && targetBase <= long.MaxValue,
        "target base must be a canonical, page-aligned low address");
    Require(IsPowerOfTwo(sectionAlignment) && IsPowerOfTwo(fileAlignment) &&
        fileAlignment is >= 512 and <= 65536 && sectionAlignment >= fileAlignment,
        "invalid PE section/file alignment");
    Require(sizeOfImage > 0 && sizeOfImage <= 128 * 1024 * 1024 &&
        (sizeOfImage & (sectionAlignment - 1)) == 0, "invalid image size");
    Require(targetBase <= ulong.MaxValue - sizeOfImage, "target image range overflows");
    Require(sizeOfHeaders > 0 && sizeOfHeaders <= sizeOfImage && sizeOfHeaders <= pe.Length &&
        (sizeOfHeaders & (fileAlignment - 1)) == 0, "invalid SizeOfHeaders");
    Require(subsystem == 1, "kernel PE subsystem must be NATIVE");
    Require(numberOfDirectories >= 16, "required PE data directories are unavailable");

    DirectoryEntry imports = ReadDirectory(pe, optional, 1);
    DirectoryEntry relocations = ReadDirectory(pe, optional, 5);
    DirectoryEntry clr = ReadDirectory(pe, optional, 14);
    Require(imports.Rva == 0 && imports.Size == 0, "kernel imports host DLLs");
    Require(clr.Rva == 0 && clr.Size == 0, "kernel has a CLR header");
    ValidateDirectory(relocations, sizeOfImage, "relocation directory");

    int sectionTable = checked(optional + optionalSize);
    int sectionTableBytes = checked(sectionCount * 40);
    RequireRange(pe, (ulong)sectionTable, (ulong)sectionTableBytes,
        "section table exceeds PE bounds");
    Require((ulong)sectionTable + (ulong)sectionTableBytes <= sizeOfHeaders,
        "section table is not covered by SizeOfHeaders");

    byte[] image = new byte[sizeOfImage];
    pe[..checked((int)sizeOfHeaders)].CopyTo(image);

    bool entryInExecutableSection = false;
    for (int index = 0; index < sectionCount; index++)
    {
        int section = checked(sectionTable + index * 40);
        uint virtualSize = U32(pe, section + 8);
        uint virtualAddress = U32(pe, section + 12);
        uint rawSize = U32(pe, section + 16);
        uint rawPointer = U32(pe, section + 20);
        uint characteristics = U32(pe, section + 36);
        ulong mappedSize = Math.Max(virtualSize, rawSize);

        Require(mappedSize == 0 || virtualAddress >= sizeOfHeaders,
            "section overlaps PE headers");
        Require((virtualAddress & (sectionAlignment - 1)) == 0,
            "section RVA is not SectionAlignment-aligned");
        Require((ulong)virtualAddress + mappedSize <= sizeOfImage, "section exceeds mapped image");
        for (int priorIndex = 0; priorIndex < index; priorIndex++)
        {
            int prior = checked(sectionTable + priorIndex * 40);
            uint priorVirtualSize = U32(pe, prior + 8);
            uint priorVirtualAddress = U32(pe, prior + 12);
            uint priorRawSize = U32(pe, prior + 16);
            uint priorRawPointer = U32(pe, prior + 20);
            ulong priorMappedSize = Math.Max(priorVirtualSize, priorRawSize);
            if (mappedSize != 0 && priorMappedSize != 0 &&
                virtualAddress < (ulong)priorVirtualAddress + priorMappedSize &&
                priorVirtualAddress < (ulong)virtualAddress + mappedSize)
                throw new InvalidDataException("mapped PE sections overlap");
            if (rawSize != 0 && priorRawSize != 0 &&
                rawPointer < (ulong)priorRawPointer + priorRawSize &&
                priorRawPointer < (ulong)rawPointer + rawSize)
                throw new InvalidDataException("raw PE sections overlap");
        }
        if (mappedSize != 0 && entryRva >= virtualAddress &&
            (ulong)entryRva < (ulong)virtualAddress + mappedSize &&
            (characteristics & ImageScnMemExecute) != 0)
            entryInExecutableSection = true;

        if (rawSize == 0) continue;
        Require(rawPointer >= sizeOfHeaders, "section raw data overlaps PE headers");
        Require((rawPointer & (fileAlignment - 1)) == 0 &&
            (rawSize & (fileAlignment - 1)) == 0,
            "section raw data is not FileAlignment-aligned");
        RequireRange(pe, rawPointer, rawSize, "section exceeds PE file");
        pe.Slice(checked((int)rawPointer), checked((int)rawSize))
            .CopyTo(image.AsSpan(checked((int)virtualAddress)));
    }
    Require(entryInExecutableSection, "entry point is not inside an executable section");

    if (targetBase != originalBase)
    {
        Require(relocations.Rva != 0 && relocations.Size >= 8,
            "image cannot be rebased: relocation directory missing");
        ApplyBaseRelocations(image, relocations, originalBase, targetBase);
        BinaryPrimitives.WriteUInt64LittleEndian(image.AsSpan(optional + 24), targetBase);
    }

    uint crc = Crc32(image);
    Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(output))!);

    using var stream = File.Create(output);
    using var writer = new BinaryWriter(stream);
    writer.Write(0x31304E52454B4644UL);
    writer.Write(1U);
    writer.Write(64U);
    writer.Write(targetBase);
    writer.Write((ulong)image.Length);
    writer.Write((ulong)entryRva);
    writer.Write(0UL);
    writer.Write(crc);
    writer.Write(packageFlags);
    writer.Write(0UL);
    writer.Write(image);

    Console.WriteLine($"Kernel package: {output}");
    Console.WriteLine($"  Original base  : 0x{originalBase:X16}");
    Console.WriteLine($"  Target base    : 0x{targetBase:X16}");
    Console.WriteLine($"  Entry offset   : 0x{entryRva:X8}");
    Console.WriteLine($"  Image bytes    : {image.Length}");
    Console.WriteLine($"  CRC32          : 0x{crc:X8}");
    Console.WriteLine($"  Package flags  : 0x{packageFlags:X8}");
}

static void ApplyBaseRelocations(byte[] image, DirectoryEntry directory, ulong originalBase, ulong targetBase)
{
    Require(originalBase <= ulong.MaxValue - (ulong)image.Length &&
        targetBase <= ulong.MaxValue - (ulong)image.Length,
        "relocated image range overflows");
    ulong originalEnd = originalBase + (ulong)image.Length;
    int cursor = checked((int)directory.Rva);
    int end = checked(cursor + (int)directory.Size);
    Require(cursor >= 0 && end <= image.Length, "relocation directory exceeds image bounds");
    bool sawDir64 = false;

    while (cursor < end)
    {
        Require(cursor + 8 <= end, "truncated relocation block");
        uint pageRva = U32(image, cursor);
        uint blockSize = U32(image, cursor + 4);
        Require((pageRva & 0xFFFU) == 0, "relocation block page RVA is not 4 KiB-aligned");
        Require(blockSize >= 8 && (blockSize & 1) == 0, "invalid relocation block size");
        Require((ulong)cursor + blockSize <= (ulong)end, "relocation block exceeds directory");

        int entryCount = checked(((int)blockSize - 8) / 2);
        int entryOffset = cursor + 8;
        for (int index = 0; index < entryCount; index++)
        {
            ushort entry = U16(image, entryOffset + index * 2);
            int type = entry >> 12;
            int offset = entry & 0x0FFF;
            if (type == 0) continue;
            Require(type == 10, $"unsupported relocation type {type}; expected DIR64");
            sawDir64 = true;

            ulong patchRva = (ulong)pageRva + (uint)offset;
            Require(patchRva + 8 <= (ulong)image.Length, "relocation target exceeds image");
            int patch = checked((int)patchRva);
            ulong value = U64(image, patch);
            Require(value >= originalBase && value < originalEnd,
                "DIR64 relocation value is outside the original image");
            ulong relocated = targetBase + (value - originalBase);
            BinaryPrimitives.WriteUInt64LittleEndian(image.AsSpan(patch, 8), relocated);
        }

        cursor += checked((int)blockSize);
    }
    Require(cursor == end, "relocation directory has trailing bytes");
    Require(sawDir64, "relocation directory contains no DIR64 entries");
}

static bool IsPowerOfTwo(uint value) => value != 0 && (value & (value - 1)) == 0;

static void ValidateDirectory(DirectoryEntry directory, uint sizeOfImage, string name)
{
    Require((directory.Rva == 0) == (directory.Size == 0), $"{name} is partially specified");
    if (directory.Rva == 0) return;
    Require((ulong)directory.Rva + directory.Size <= sizeOfImage, $"{name} exceeds image bounds");
}

static void RequireRange(ReadOnlySpan<byte> data, ulong offset, ulong size, string message)
{
    Require(offset <= (ulong)data.Length && size <= (ulong)data.Length - offset, message);
}

static DirectoryEntry ReadDirectory(ReadOnlySpan<byte> data, int optional, int index) =>
    new(U32(data, checked(optional + 112 + index * 8)),
        U32(data, checked(optional + 116 + index * 8)));
static ushort U16(ReadOnlySpan<byte> data, int offset)
{
    Require(offset >= 0 && offset <= data.Length - 2, "unexpected end of PE image");
    return BinaryPrimitives.ReadUInt16LittleEndian(data[offset..]);
}
static uint U32(ReadOnlySpan<byte> data, int offset)
{
    Require(offset >= 0 && offset <= data.Length - 4, "unexpected end of PE image");
    return BinaryPrimitives.ReadUInt32LittleEndian(data[offset..]);
}
static ulong U64(ReadOnlySpan<byte> data, int offset)
{
    Require(offset >= 0 && offset <= data.Length - 8, "unexpected end of PE image");
    return BinaryPrimitives.ReadUInt64LittleEndian(data[offset..]);
}
static void Require(bool condition, string message) { if (!condition) throw new InvalidDataException(message); }
static uint Crc32(ReadOnlySpan<byte> data)
{
    uint crc = 0xFFFFFFFFU;
    foreach (byte value in data)
    {
        crc ^= value;
        for (int bit = 0; bit < 8; bit++)
            crc = (crc >> 1) ^ (0xEDB88320U & (uint)-(int)(crc & 1));
    }
    return ~crc;
}
internal readonly record struct DirectoryEntry(uint Rva, uint Size);
