using System.Buffers.Binary;
using System.Text;
using System.Text.Json;

if (args.Length != 2)
{
    Console.Error.WriteLine("Usage: Defender.PEValidator <image> <report.json>");
    return 2;
}

string imagePath = Path.GetFullPath(args[0]);
string reportPath = Path.GetFullPath(args[1]);

try
{
    byte[] image = File.ReadAllBytes(imagePath);
    ValidationReport report = Validate(imagePath, image);

    WriteJson(reportPath, report);

    Console.WriteLine("PE/COFF firmware validation passed.");
    Console.WriteLine($"  Image      : {imagePath}");
    Console.WriteLine("  Machine    : AMD64");
    Console.WriteLine("  Format     : PE32+");
    Console.WriteLine("  Subsystem  : EFI Application");
    Console.WriteLine($"  COFF flags : 0x{report.CoffCharacteristics:X4}");
    if (report.CoffDllFlag)
        Console.WriteLine("  DLL marker : accepted for an import-free EFI application");
    Console.WriteLine($"  Entry RVA  : 0x{report.EntryPointRva:X8}");
    Console.WriteLine("  Relocations: structurally valid DIR64 blocks");
    Console.WriteLine("  Imports    : none");
    Console.WriteLine("  CLR header : none");
    return 0;
}
catch (Exception exception)
{
    try
    {
        long fileSize = File.Exists(imagePath) ? new FileInfo(imagePath).Length : 0;
        WriteJson(reportPath, new ValidationFailureReport(
            false, Path.GetFileName(imagePath), fileSize, exception.Message));
    }
    catch
    {
        // Preserve the original validation exception as the primary diagnostic.
    }

    Console.Error.WriteLine($"PE/COFF firmware validation failed: {exception.Message}");
    return 1;
}

static void WriteJson<T>(string path, T report)
{
    Directory.CreateDirectory(Path.GetDirectoryName(path)
        ?? throw new InvalidOperationException("report path has no parent directory"));
    File.WriteAllText(path, JsonSerializer.Serialize(report,
        new JsonSerializerOptions { WriteIndented = true }));
}

static ValidationReport Validate(string path, ReadOnlySpan<byte> data)
{
    const uint ImageScnMemExecute = 0x20000000U;
    const ushort ImageFileRelocationsStripped = 0x0001;
    const ushort ImageFileExecutableImage = 0x0002;
    const ushort ImageFileDll = 0x2000;
    const int MaximumSections = 96;

    Require(data.Length >= 0x40, "file is too small");
    Require(ReadU16(data, 0) == 0x5A4D, "missing MZ signature");

    uint peValue = ReadU32(data, 0x3C);
    Require(peValue <= int.MaxValue, "invalid PE offset");
    int pe = (int)peValue;
    RequireRange(data, (ulong)pe, 24, "invalid PE offset");
    Require(ReadU32(data, pe) == 0x00004550, "missing PE signature");

    int coff = checked(pe + 4);
    ushort machine = ReadU16(data, coff);
    ushort sectionCount = ReadU16(data, coff + 2);
    ushort optionalSize = ReadU16(data, coff + 16);
    ushort coffCharacteristics = ReadU16(data, coff + 18);

    Require(machine == 0x8664, "image is not AMD64");
    Require((coffCharacteristics & ImageFileExecutableImage) != 0,
        "PE is not marked executable");
    // IMAGE_FILE_DLL is not a firmware image-type discriminator. The UEFI
    // image type is selected by OptionalHeader.Subsystem, and Microsoft/LLVM
    // toolchains may emit EFI_APPLICATION images with DLL-style COFF flags.
    // Keep the bit visible in the report, but enforce the real isolation
    // boundaries below: EFI subsystem, no imports, no CLR header, executable
    // entry point, and complete DIR64 relocations.
    bool coffDllFlag = (coffCharacteristics & ImageFileDll) != 0;
    Require((coffCharacteristics & ImageFileRelocationsStripped) == 0,
        "PE is marked as having stripped relocations");
    Require(sectionCount is > 0 and <= MaximumSections, "invalid section count");
    Require(optionalSize >= 240, "PE32+ optional header is incomplete");

    int optional = checked(coff + 20);
    RequireRange(data, (ulong)optional, optionalSize,
        "optional header exceeds file bounds");
    Require(ReadU16(data, optional) == 0x20B, "image is not PE32+");

    uint entryRva = ReadU32(data, optional + 16);
    ulong imageBase = ReadU64(data, optional + 24);
    uint sectionAlignment = ReadU32(data, optional + 32);
    uint fileAlignment = ReadU32(data, optional + 36);
    uint sizeOfImage = ReadU32(data, optional + 56);
    uint sizeOfHeaders = ReadU32(data, optional + 60);
    ushort subsystem = ReadU16(data, optional + 68);
    uint numberOfDirectories = ReadU32(data, optional + 108);

    Require(entryRva != 0 && entryRva < sizeOfImage, "invalid entry point RVA");
    // ImageBase zero is legal for a relocatable firmware image. Any non-zero
    // preferred base must still be page-aligned.
    Require((imageBase & 0xFFF) == 0, "invalid image base alignment");
    Require(IsPowerOfTwo(sectionAlignment) && IsPowerOfTwo(fileAlignment) &&
        fileAlignment is >= 512 and <= 65536 && sectionAlignment >= fileAlignment,
        "invalid PE section/file alignment");
    Require(sectionAlignment >= 4096 || sectionAlignment == fileAlignment,
        "sub-page SectionAlignment must equal FileAlignment");
    Require(sizeOfImage > 0 && sizeOfImage <= 128 * 1024 * 1024 &&
        (sizeOfImage & (sectionAlignment - 1)) == 0, "invalid image size");
    Require(sizeOfHeaders > 0 && sizeOfHeaders <= sizeOfImage &&
        sizeOfHeaders <= data.Length &&
        (sizeOfHeaders & (fileAlignment - 1)) == 0, "invalid SizeOfHeaders");
    Require(subsystem == 10, "subsystem is not EFI Application");
    Require(numberOfDirectories >= 16, "required data directories are unavailable");

    DirectoryEntry imports = ReadDirectory(data, optional, 1);
    DirectoryEntry relocations = ReadDirectory(data, optional, 5);
    DirectoryEntry debug = ReadDirectory(data, optional, 6);
    DirectoryEntry clr = ReadDirectory(data, optional, 14);

    Require(relocations.Rva != 0 && relocations.Size >= 8,
        "base relocation directory is missing or too small");
    Require(clr.Rva == 0 && clr.Size == 0,
        "CLR header is present; image is not standalone firmware");
    ValidateDirectory(imports, sizeOfImage, "import directory");
    ValidateDirectory(relocations, sizeOfImage, "relocation directory");
    ValidateDirectory(debug, sizeOfImage, "debug directory");

    int sectionTable = checked(optional + optionalSize);
    int sectionTableBytes = checked(sectionCount * 40);
    RequireRange(data, (ulong)sectionTable, (ulong)sectionTableBytes,
        "section table exceeds file bounds");
    Require((ulong)sectionTable + (ulong)sectionTableBytes <= sizeOfHeaders,
        "section table is not covered by SizeOfHeaders");

    SectionRange[] sections = new SectionRange[sectionCount];
    SectionReport[] sectionReports = new SectionReport[sectionCount];
    bool entryInExecutableSection = false;
    for (int index = 0; index < sectionCount; index++)
    {
        int section = checked(sectionTable + index * 40);
        string name = ReadSectionName(data, section);
        uint virtualSize = ReadU32(data, section + 8);
        uint virtualAddress = ReadU32(data, section + 12);
        uint rawSize = ReadU32(data, section + 16);
        uint rawPointer = ReadU32(data, section + 20);
        uint characteristics = ReadU32(data, section + 36);
        // VirtualSize is the loaded extent. SizeOfRawData includes file padding
        // and can legitimately be larger than VirtualSize.
        ulong mappedSize = virtualSize == 0 ? rawSize : virtualSize;

        Require(mappedSize == 0 || virtualAddress >= sizeOfHeaders,
            $"section {name} overlaps PE headers");
        Require((virtualAddress & (sectionAlignment - 1)) == 0,
            $"section {name} RVA is not SectionAlignment-aligned");
        Require((ulong)virtualAddress + mappedSize <= sizeOfImage,
            $"section {name} exceeds mapped image");

        for (int priorIndex = 0; priorIndex < index; priorIndex++)
        {
            SectionRange prior = sections[priorIndex];
            if (mappedSize != 0 && prior.MappedSize != 0 &&
                virtualAddress < (ulong)prior.VirtualAddress + prior.MappedSize &&
                prior.VirtualAddress < (ulong)virtualAddress + mappedSize)
                throw new InvalidDataException(
                    $"mapped PE sections overlap: {prior.Name} and {name}");
            if (rawSize != 0 && prior.RawSize != 0 &&
                rawPointer < (ulong)prior.RawPointer + prior.RawSize &&
                prior.RawPointer < (ulong)rawPointer + rawSize)
                throw new InvalidDataException(
                    $"raw PE sections {prior.Name} and {name} overlap");
        }

        if (rawSize != 0)
        {
            Require(rawPointer >= sizeOfHeaders,
                $"section raw data overlaps PE headers: {name}");
            Require((rawPointer & (fileAlignment - 1)) == 0 &&
                (rawSize & (fileAlignment - 1)) == 0,
                $"section {name} raw data is not FileAlignment-aligned");
            RequireRange(data, rawPointer, rawSize,
                $"section {name} exceeds file bounds");
        }

        sections[index] = new SectionRange(name, virtualAddress, mappedSize,
            rawPointer, rawSize, characteristics);
        sectionReports[index] = new SectionReport(name, virtualAddress, virtualSize,
            rawPointer, rawSize, characteristics);

        if (mappedSize != 0 && entryRva >= virtualAddress &&
            (ulong)entryRva < (ulong)virtualAddress + mappedSize &&
            (characteristics & ImageScnMemExecute) != 0)
            entryInExecutableSection = true;
    }
    Require(entryInExecutableSection,
        "entry point is not inside an executable section");

    string[] importLibraries = ReadImportLibraries(data, imports, sizeOfHeaders, sections);
    Require(importLibraries.Length == 0,
        $"image imports host DLLs: {string.Join(", ", importLibraries)}");

    Require(TryMapRvaToFile(relocations.Rva, relocations.Size, sizeOfHeaders,
        sections, data.Length, out int relocationOffset),
        "relocation directory is not backed by contiguous file data");
    int relocationCount = ValidateRelocationBlocks(data, relocationOffset,
        relocations.Size, sizeOfImage);

    return new ValidationReport(true, Path.GetFileName(path), data.Length,
        coffCharacteristics, coffDllFlag, entryRva, imageBase,
        sectionAlignment, fileAlignment, sizeOfImage,
        relocations.Rva, relocations.Size, relocationCount,
        debug.Rva, debug.Size, sectionReports);
}

static string[] ReadImportLibraries(ReadOnlySpan<byte> data, DirectoryEntry imports,
    uint sizeOfHeaders, SectionRange[] sections)
{
    if (imports.Rva == 0) return Array.Empty<string>();

    List<string> libraries = new();
    uint descriptorOffset = 0;
    bool terminated = false;
    while (descriptorOffset + 20 <= imports.Size)
    {
        uint descriptorRva = checked(imports.Rva + descriptorOffset);
        Require(TryMapRvaToFile(descriptorRva, 20, sizeOfHeaders, sections,
            data.Length, out int descriptor),
            "import descriptor is not backed by file data");

        uint originalFirstThunk = ReadU32(data, descriptor);
        uint timeDateStamp = ReadU32(data, descriptor + 4);
        uint forwarderChain = ReadU32(data, descriptor + 8);
        uint nameRva = ReadU32(data, descriptor + 12);
        uint firstThunk = ReadU32(data, descriptor + 16);

        if (originalFirstThunk == 0 && timeDateStamp == 0 &&
            forwarderChain == 0 && nameRva == 0 && firstThunk == 0)
        {
            terminated = true;
            break;
        }

        Require(nameRva != 0, "import descriptor has no DLL name");
        Require(TryMapRvaToFile(nameRva, 1, sizeOfHeaders, sections,
            data.Length, out int nameOffset),
            "import DLL name is not backed by file data");
        libraries.Add(ReadAsciiZ(data, nameOffset, 260));
        descriptorOffset += 20;
    }

    Require(terminated, "import descriptor table has no null terminator");
    return libraries.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
}

static int ValidateRelocationBlocks(ReadOnlySpan<byte> data, int start,
    uint size, uint sizeOfImage)
{
    int cursor = start;
    int end = checked(start + (int)size);
    int dir64Count = 0;
    while (cursor < end)
    {
        int remaining = end - cursor;
        if (remaining < 8)
        {
            Require(remaining <= 7 && IsAllZero(data[cursor..end]),
                "relocation directory has non-zero trailing bytes");
            cursor = end;
            break;
        }

        uint pageRva = ReadU32(data, cursor);
        uint blockSize = ReadU32(data, cursor + 4);
        Require((pageRva & 0xFFFU) == 0,
            "relocation block page RVA is not 4 KiB-aligned");
        Require(blockSize >= 8 && (blockSize & 1) == 0,
            "invalid relocation block size");
        Require((ulong)cursor + blockSize <= (ulong)end,
            "relocation block exceeds directory");

        int entryCount = checked(((int)blockSize - 8) / 2);
        for (int index = 0; index < entryCount; index++)
        {
            ushort entry = ReadU16(data, cursor + 8 + index * 2);
            int type = entry >> 12;
            int offset = entry & 0x0FFF;
            if (type == 0) continue;
            Require(type == 10,
                $"unsupported relocation type {type}; expected DIR64");
            Require((ulong)pageRva + (uint)offset + 8 <= sizeOfImage,
                "relocation target exceeds image bounds");
            dir64Count++;
        }
        cursor += checked((int)blockSize);
    }

    Require(cursor == end, "relocation directory has trailing bytes");
    Require(dir64Count != 0, "relocation directory contains no DIR64 entries");
    return dir64Count;
}

static bool TryMapRvaToFile(uint rva, uint size, uint sizeOfHeaders,
    SectionRange[] sections, int fileLength, out int fileOffset)
{
    fileOffset = 0;
    if ((ulong)rva + size > uint.MaxValue + 1UL) return false;
    if (rva < sizeOfHeaders)
    {
        if ((ulong)rva + size > sizeOfHeaders ||
            (ulong)rva + size > (ulong)fileLength)
            return false;
        fileOffset = checked((int)rva);
        return true;
    }

    foreach (SectionRange section in sections)
    {
        if (rva < section.VirtualAddress) continue;
        ulong delta = (ulong)rva - section.VirtualAddress;
        if (delta + size > section.RawSize) continue;
        ulong offset = (ulong)section.RawPointer + delta;
        if (offset + size > (ulong)fileLength || offset > int.MaxValue) return false;
        fileOffset = (int)offset;
        return true;
    }
    return false;
}

static bool IsPowerOfTwo(uint value) => value != 0 && (value & (value - 1)) == 0;

static bool IsAllZero(ReadOnlySpan<byte> data)
{
    foreach (byte value in data)
        if (value != 0) return false;
    return true;
}

static void ValidateDirectory(DirectoryEntry directory, uint sizeOfImage, string name)
{
    Require((directory.Rva == 0) == (directory.Size == 0),
        $"{name} is partially specified");
    if (directory.Rva == 0) return;
    Require((ulong)directory.Rva + directory.Size <= sizeOfImage,
        $"{name} exceeds image bounds");
}

static DirectoryEntry ReadDirectory(ReadOnlySpan<byte> data, int optional, int index)
{
    int offset = checked(optional + 112 + index * 8);
    return new DirectoryEntry(ReadU32(data, offset), ReadU32(data, offset + 4));
}

static string ReadSectionName(ReadOnlySpan<byte> data, int offset)
{
    int length = 0;
    while (length < 8 && data[offset + length] != 0) length++;
    string name = Encoding.ASCII.GetString(data.Slice(offset, length));
    return name.Length == 0 ? "<unnamed>" : name;
}

static string ReadAsciiZ(ReadOnlySpan<byte> data, int offset, int maximumLength)
{
    Require(offset >= 0 && offset < data.Length, "invalid ASCII string offset");
    int end = offset;
    int maximumEnd = Math.Min(data.Length, checked(offset + maximumLength));
    while (end < maximumEnd && data[end] != 0) end++;
    Require(end < maximumEnd, "unterminated ASCII string");
    return Encoding.ASCII.GetString(data.Slice(offset, end - offset));
}

static void RequireRange(ReadOnlySpan<byte> data, ulong offset, ulong size,
    string message)
{
    Require(offset <= (ulong)data.Length && size <= (ulong)data.Length - offset,
        message);
}

static ushort ReadU16(ReadOnlySpan<byte> data, int offset)
{
    Require(offset >= 0 && offset <= data.Length - 2,
        "unexpected end of image");
    return BinaryPrimitives.ReadUInt16LittleEndian(data[offset..]);
}

static uint ReadU32(ReadOnlySpan<byte> data, int offset)
{
    Require(offset >= 0 && offset <= data.Length - 4,
        "unexpected end of image");
    return BinaryPrimitives.ReadUInt32LittleEndian(data[offset..]);
}

static ulong ReadU64(ReadOnlySpan<byte> data, int offset)
{
    Require(offset >= 0 && offset <= data.Length - 8,
        "unexpected end of image");
    return BinaryPrimitives.ReadUInt64LittleEndian(data[offset..]);
}

static void Require(bool condition, string message)
{
    if (!condition) throw new InvalidDataException(message);
}

internal readonly record struct DirectoryEntry(uint Rva, uint Size);
internal readonly record struct SectionRange(string Name, uint VirtualAddress,
    ulong MappedSize, uint RawPointer, uint RawSize, uint Characteristics);
internal sealed record SectionReport(string Name, uint VirtualAddress,
    uint VirtualSize, uint RawPointer, uint RawSize, uint Characteristics);
internal sealed record ValidationReport(bool Passed, string FileName, int FileSize,
    ushort CoffCharacteristics, bool CoffDllFlag, uint EntryPointRva,
    ulong ImageBase, uint SectionAlignment, uint FileAlignment,
    uint SizeOfImage, uint RelocationRva, uint RelocationSize, int Dir64RelocationCount,
    uint DebugRva, uint DebugSize, SectionReport[] Sections);
internal sealed record ValidationFailureReport(bool Passed, string FileName,
    long FileSize, string Error);
