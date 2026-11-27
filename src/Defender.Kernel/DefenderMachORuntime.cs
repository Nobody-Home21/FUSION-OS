using System.Runtime.InteropServices;

internal enum DefenderMachOArchitecture : byte
{
    Unknown, X86, X86_64, Arm32, Arm64, Arm64e, PowerPc
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderMachOImageInfo
{
    internal DefenderMachOArchitecture Architecture;
    internal byte Is64Bit;
    internal byte IsUniversal;
    internal byte IsExecutable;
    internal byte IsDynamicLibrary;
    internal byte IsEncrypted;
    internal byte HasCodeSignature;
    internal byte UsesObjectiveC;
    internal byte UsesSwift;
    internal byte UsesAppKit;
    internal byte UsesMetal;
    internal byte UsesOpenGl;
    internal byte UsesAudio;
    internal byte HasThreadLocalStorage;
    internal uint FileType;
    internal uint CpuSubtype;
    internal uint LoadCommandCount;
    internal uint SegmentCount;
    internal uint SectionCount;
    internal uint DependencyCount;
    internal uint RPathCount;
    internal ulong SliceOffset;
    internal ulong SliceBytes;
    internal ulong EntryOffset;
    internal ulong CodeSignatureOffset;
    internal ulong CodeSignatureBytes;
}

internal enum DefenderMachOResult : byte
{
    Success, InvalidImage, UnsupportedArchitecture, EncryptedImage, PolicyRejected,
    ProviderUnavailable, ResourceLimit, LaunchFailed
}

internal static unsafe class DefenderMachORuntime
{
    private const uint MhMagic = 0xfeedfaceU;
    private const uint MhMagic64 = 0xfeedfacfU;
    private const uint FatMagic = 0xcafebabeU;
    private const uint FatMagic64 = 0xcafebabfU;
    private const uint CpuX86 = 7U;
    private const uint CpuX8664 = 0x01000007U;
    private const uint CpuArm = 12U;
    private const uint CpuArm64 = 0x0100000cU;
    private const uint CpuPowerPc = 18U;
    private const uint CpuArm64eSubtype = 2U;
    private const uint MhExecute = 2U;
    private const uint MhDylib = 6U;
    private const uint LcSegment = 1U;
    private const uint LcSegment64 = 0x19U;
    private const uint LcLoadDylib = 0x0cU;
    private const uint LcLoadWeakDylib = 0x80000018U;
    private const uint LcReexportDylib = 0x8000001fU;
    private const uint LcLoadUpwardDylib = 0x80000023U;
    private const uint LcRPath = 0x8000001cU;
    private const uint LcCodeSignature = 0x1dU;
    private const uint LcEncryptionInfo = 0x21U;
    private const uint LcEncryptionInfo64 = 0x2cU;
    private const uint LcMain = 0x80000028U;
    private const uint MaximumCommands = 8192;
    private const uint MaximumSegments = 1024;
    private const uint MaximumSections = 32768;
    private const uint MaximumFileBytes = 1024U * 1024U * 1024U;

    internal static string DescribeArchitecture(DefenderMachOArchitecture architecture)
    {
        return architecture switch
        {
            DefenderMachOArchitecture.X86 => "i386",
            DefenderMachOArchitecture.X86_64 => "x86_64",
            DefenderMachOArchitecture.Arm32 => "armv7",
            DefenderMachOArchitecture.Arm64 => "arm64",
            DefenderMachOArchitecture.Arm64e => "arm64e",
            DefenderMachOArchitecture.PowerPc => "powerpc",
            _ => "unknown"
        };
    }

    internal static string Describe(DefenderMachOResult result)
    {
        return result switch
        {
            DefenderMachOResult.Success => "darwin: process exited successfully",
            DefenderMachOResult.InvalidImage => "darwin: malformed or unsupported Mach-O image",
            DefenderMachOResult.UnsupportedArchitecture => "darwin: no compatible architecture slice is available",
            DefenderMachOResult.EncryptedImage => "darwin: encrypted App Store image cannot be executed without authorized decryption material",
            DefenderMachOResult.PolicyRejected => "darwin: code-signing, entitlement, W^X, or sandbox policy rejected the image",
            DefenderMachOResult.ProviderUnavailable => "darwin: required translator or Darwin runtime provider is unavailable",
            DefenderMachOResult.ResourceLimit => "darwin: image or provider resource limit exceeded",
            _ => "darwin: runtime launch failed"
        };
    }

    internal static DefenderMachOResult Inspect(byte* path, int pathLength, out DefenderMachOImageInfo info)
    {
        info = default;
        uint size, cluster; byte attributes;
        if (path == null || pathLength <= 0 || !StorageStack.GetFileInfo(path, pathLength, out size, out cluster, out attributes) ||
            (attributes & 0x10) != 0 || size < 28 || size > MaximumFileBytes) return DefenderMachOResult.InvalidImage;
        int headerBytes = size < 65536U ? (int)size : 65536;
        byte* header = (byte*)Kernel.AllocateKernelMemory((nuint)headerBytes, 16);
        if (header == null) return DefenderMachOResult.ResourceLimit;
        int read;
        bool loaded = StorageStack.ReadFileRange(path, pathLength, 0, header, headerBytes, out read) && read == headerBytes;
        DefenderMachOResult result = loaded ? InspectMemory(header, (ulong)headerBytes, size, out info) : DefenderMachOResult.InvalidImage;
        Kernel.FreeKernelMemory(header);
        return result;
    }

    internal static DefenderMachOResult InspectMemory(byte* image, ulong mappedBytes, ulong fileBytes,
        out DefenderMachOImageInfo info)
    {
        info = default;
        if (image == null || mappedBytes < 28 || fileBytes < 28) return DefenderMachOResult.InvalidImage;
        uint magicBe = Read32Be(image);
        if (magicBe == FatMagic || magicBe == FatMagic64)
        {
            bool fat64 = magicBe == FatMagic64;
            uint count = Read32Be(image + 4);
            uint stride = fat64 ? 32U : 20U;
            if (count == 0 || count > 128 || 8UL + (ulong)count * stride > mappedBytes)
                return DefenderMachOResult.InvalidImage;
            int best = -1; int bestScore = -1; ulong bestOffset = 0; ulong bestBytes = 0;
            for (uint index = 0; index < count; index++)
            {
                byte* entry = image + 8 + index * stride;
                uint cpu = Read32Be(entry);
                ulong offset = fat64 ? Read64Be(entry + 8) : Read32Be(entry + 8);
                ulong bytes = fat64 ? Read64Be(entry + 16) : Read32Be(entry + 12);
                int score = ArchitectureScore(cpu);
                if (score > bestScore && bytes >= 28 && offset <= fileBytes && bytes <= fileBytes - offset)
                { best = (int)index; bestScore = score; bestOffset = offset; bestBytes = bytes; }
            }
            if (best < 0 || bestScore < 0) return DefenderMachOResult.UnsupportedArchitecture;
            info.IsUniversal = 1; info.SliceOffset = bestOffset; info.SliceBytes = bestBytes;
            if (bestOffset >= mappedBytes || mappedBytes - bestOffset < 28)
            {
                // The selected slice header lies beyond the bounded inspection window. Architecture is still known.
                byte* chosen = image + 8 + (uint)best * stride;
                info.Architecture = ToArchitecture(Read32Be(chosen), Read32Be(chosen + 4));
                return DefenderMachOResult.Success;
            }
            DefenderMachOImageInfo slice;
            DefenderMachOResult nested = InspectThin(image + bestOffset, mappedBytes - bestOffset, bestBytes, out slice);
            if (nested != DefenderMachOResult.Success) return nested;
            slice.IsUniversal = 1; slice.SliceOffset = bestOffset; slice.SliceBytes = bestBytes; info = slice;
            return DefenderMachOResult.Success;
        }
        return InspectThin(image, mappedBytes, fileBytes, out info);
    }

    internal static DefenderMachOResult Launch(byte* path, int pathLength, byte* arguments, int argumentLength,
        uint ownerProcessId)
    {
        DefenderMachOImageInfo info;
        DefenderMachOResult inspected = Inspect(path, pathLength, out info);
        if (inspected != DefenderMachOResult.Success) return inspected;
        if (info.IsEncrypted != 0) return DefenderMachOResult.EncryptedImage;
        if (info.HasCodeSignature != 0)
        {
            byte* signatureResult = stackalloc byte[64]; bool signatureHandled;
            int verified = DefenderMacRuntimeProviderV1.VerifyCodeSignature(path, pathLength,
                signatureResult, 64, out signatureHandled);
            if (!signatureHandled) return DefenderMachOResult.ProviderUnavailable;
            if (verified < 0) return DefenderMachOResult.PolicyRejected;
        }
        DefenderMacRuntimeCapabilityV1 capabilities = DefenderMacRuntimeCapabilityV1.MachO |
            DefenderMacRuntimeCapabilityV1.Dyld | DefenderMacRuntimeCapabilityV1.DarwinBsd |
            DefenderMacRuntimeCapabilityV1.LibSystem | DefenderMacRuntimeCapabilityV1.MachIpc;
        if (info.Architecture == DefenderMachOArchitecture.X86_64) capabilities |= DefenderMacRuntimeCapabilityV1.X86_64;
        else if (info.Architecture == DefenderMachOArchitecture.Arm64) capabilities |= DefenderMacRuntimeCapabilityV1.Arm64;
        else if (info.Architecture == DefenderMachOArchitecture.Arm64e) capabilities |= DefenderMacRuntimeCapabilityV1.Arm64e;
        else capabilities |= DefenderMacRuntimeCapabilityV1.RosettaTranslation;
        if (info.UsesObjectiveC != 0) capabilities |= DefenderMacRuntimeCapabilityV1.ObjectiveC;
        if (info.UsesSwift != 0) capabilities |= DefenderMacRuntimeCapabilityV1.SwiftRuntime;
        bool handled;
        DefenderCompatibilityLaunchResult result = DefenderMacRuntimeProviderV1.LaunchMachO(path, pathLength,
            arguments, argumentLength, ownerProcessId, capabilities, out handled);
        if (!handled) return DefenderMachOResult.ProviderUnavailable;
        return result == DefenderCompatibilityLaunchResult.Success ? DefenderMachOResult.Success : DefenderMachOResult.LaunchFailed;
    }

    private static DefenderMachOResult InspectThin(byte* image, ulong mappedBytes, ulong fileBytes,
        out DefenderMachOImageInfo info)
    {
        info = default;
        if (mappedBytes < 28) return DefenderMachOResult.InvalidImage;
        uint magic = Read32Le(image);
        bool is64 = magic == MhMagic64;
        if (!is64 && magic != MhMagic) return DefenderMachOResult.InvalidImage;
        uint cpu = Read32Le(image + 4); uint subtype = Read32Le(image + 8);
        info.Architecture = ToArchitecture(cpu, subtype);
        if (info.Architecture == DefenderMachOArchitecture.Unknown) return DefenderMachOResult.UnsupportedArchitecture;
        info.Is64Bit = is64 ? (byte)1 : (byte)0;
        info.CpuSubtype = subtype;
        info.FileType = Read32Le(image + 12);
        info.IsExecutable = info.FileType == MhExecute ? (byte)1 : (byte)0;
        info.IsDynamicLibrary = info.FileType == MhDylib ? (byte)1 : (byte)0;
        uint commandCount = Read32Le(image + 16); uint commandBytes = Read32Le(image + 20);
        uint headerBytes = is64 ? 32U : 28U;
        if (commandCount > MaximumCommands || commandBytes > fileBytes || headerBytes + (ulong)commandBytes > fileBytes ||
            headerBytes + (ulong)commandBytes > mappedBytes) return DefenderMachOResult.InvalidImage;
        info.LoadCommandCount = commandCount; info.SliceBytes = fileBytes;
        ulong cursor = headerBytes; ulong end = headerBytes + commandBytes;
        for (uint commandIndex = 0; commandIndex < commandCount; commandIndex++)
        {
            if (cursor + 8 > end) return DefenderMachOResult.InvalidImage;
            byte* command = image + cursor; uint kind = Read32Le(command); uint bytes = Read32Le(command + 4);
            if (bytes < 8 || (bytes & 3U) != 0 || cursor + bytes > end) return DefenderMachOResult.InvalidImage;
            if (kind == LcSegment || kind == LcSegment64)
            {
                bool segment64 = kind == LcSegment64; uint minimum = segment64 ? 72U : 56U;
                if (bytes < minimum || ++info.SegmentCount > MaximumSegments) return DefenderMachOResult.InvalidImage;
                uint sections = Read32Le(command + (segment64 ? 64 : 48));
                uint sectionBytes = segment64 ? 80U : 68U;
                if (sections > MaximumSections || minimum + (ulong)sections * sectionBytes > bytes ||
                    info.SectionCount + sections > MaximumSections) return DefenderMachOResult.InvalidImage;
                info.SectionCount += sections;
                uint initialProtection = Read32Le(command + (segment64 ? 60 : 44));
                if ((initialProtection & 2U) != 0 && (initialProtection & 4U) != 0) return DefenderMachOResult.PolicyRejected;
                ScanSegmentAndSections(command, bytes, segment64, ref info);
            }
            else if (kind == LcLoadDylib || kind == LcLoadWeakDylib || kind == LcReexportDylib || kind == LcLoadUpwardDylib)
            { info.DependencyCount++; ScanCommandString(command, bytes, 8, ref info); }
            else if (kind == LcRPath) info.RPathCount++;
            else if (kind == LcCodeSignature && bytes >= 16)
            { info.HasCodeSignature = 1; info.CodeSignatureOffset = Read32Le(command + 8); info.CodeSignatureBytes = Read32Le(command + 12); }
            else if ((kind == LcEncryptionInfo || kind == LcEncryptionInfo64) && bytes >= 20)
            { if (Read32Le(command + 16) != 0) info.IsEncrypted = 1; }
            else if (kind == LcMain && bytes >= 24) info.EntryOffset = Read64Le(command + 8);
            cursor += bytes;
        }
        return cursor == end ? DefenderMachOResult.Success : DefenderMachOResult.InvalidImage;
    }

    private static void ScanSegmentAndSections(byte* command, uint commandBytes, bool segment64,
        ref DefenderMachOImageInfo info)
    {
        ScanAscii(command + 8, 16, ref info);
        uint count = Read32Le(command + (segment64 ? 64 : 48));
        uint baseOffset = segment64 ? 72U : 56U; uint stride = segment64 ? 80U : 68U;
        for (uint index = 0; index < count && baseOffset + (ulong)(index + 1) * stride <= commandBytes; index++)
        {
            byte* section = command + baseOffset + index * stride;
            ScanAscii(section, 16, ref info); ScanAscii(section + 16, 16, ref info);
            uint flags = Read32Le(section + (segment64 ? 64 : 56));
            if ((flags & 0xffU) == 0x11U || (flags & 0xffU) == 0x12U) info.HasThreadLocalStorage = 1;
        }
    }

    private static void ScanCommandString(byte* command, uint commandBytes, uint offsetField,
        ref DefenderMachOImageInfo info)
    {
        if (offsetField + 4 > commandBytes) return;
        uint offset = Read32Le(command + offsetField);
        if (offset >= commandBytes) return;
        ScanAscii(command + offset, (int)(commandBytes - offset), ref info);
    }

    private static void ScanAscii(byte* value, int capacity, ref DefenderMachOImageInfo info)
    {
        if (value == null || capacity <= 0) return;
        if (Contains(value, capacity, "objc") || Contains(value, capacity, "ObjectiveC")) info.UsesObjectiveC = 1;
        if (Contains(value, capacity, "swift")) info.UsesSwift = 1;
        if (Contains(value, capacity, "AppKit") || Contains(value, capacity, "Cocoa")) info.UsesAppKit = 1;
        if (Contains(value, capacity, "Metal")) info.UsesMetal = 1;
        if (Contains(value, capacity, "OpenGL")) info.UsesOpenGl = 1;
        if (Contains(value, capacity, "AudioToolbox") || Contains(value, capacity, "CoreAudio") || Contains(value, capacity, "AVFoundation")) info.UsesAudio = 1;
    }

    private static bool Contains(byte* value, int capacity, string token)
    {
        int tokenLength = token.Length;
        for (int index = 0; index + tokenLength <= capacity && value[index] != 0; index++)
        {
            bool match = true;
            for (int part = 0; part < tokenLength; part++)
            {
                byte left = value[index + part]; char right = token[part];
                if (left >= (byte)'A' && left <= (byte)'Z') left = (byte)(left + 32);
                if (right >= 'A' && right <= 'Z') right = (char)(right + 32);
                if (left != (byte)right) { match = false; break; }
            }
            if (match) return true;
        }
        return false;
    }

    private static int ArchitectureScore(uint cpu)
    {
        if (cpu == CpuX8664) return 100;
        if (cpu == CpuArm64) return 90;
        if (cpu == CpuX86) return 60;
        if (cpu == CpuArm) return 50;
        return -1;
    }

    private static DefenderMachOArchitecture ToArchitecture(uint cpu, uint subtype)
    {
        if (cpu == CpuX8664) return DefenderMachOArchitecture.X86_64;
        if (cpu == CpuX86) return DefenderMachOArchitecture.X86;
        if (cpu == CpuArm) return DefenderMachOArchitecture.Arm32;
        if (cpu == CpuArm64) return (subtype & 0xffU) == CpuArm64eSubtype ? DefenderMachOArchitecture.Arm64e : DefenderMachOArchitecture.Arm64;
        if (cpu == CpuPowerPc) return DefenderMachOArchitecture.PowerPc;
        return DefenderMachOArchitecture.Unknown;
    }

    private static uint Read32Le(byte* value) => (uint)(value[0] | value[1] << 8 | value[2] << 16 | value[3] << 24);
    private static ulong Read64Le(byte* value) => Read32Le(value) | ((ulong)Read32Le(value + 4) << 32);
    private static uint Read32Be(byte* value) => (uint)(value[3] | value[2] << 8 | value[1] << 16 | value[0] << 24);
    private static ulong Read64Be(byte* value) => ((ulong)Read32Be(value) << 32) | Read32Be(value + 4);
}
