using System.Runtime.InteropServices;

internal enum DefenderCompatibilityPersonality : byte
{
    Native = 0,
    WindowsPe64 = 1, // Windows PE32/PE32+ compatibility personality; legacy enum name retained for ABI v2
    LinuxElf64 = 2,
    Wasi = 3
}

internal enum DefenderCompatibilityLaunchResult : byte
{
    Success = 0,
    InvalidImage = 1,
    UnsupportedArchitecture = 2,
    ProviderUnavailable = 3,
    SignatureRejected = 4,
    ImportRejected = 5,
    RelocationRejected = 6,
    IsolationFailure = 7,
    ResourceLimit = 8,
    LaunchFailure = 9
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderCompatibilityProviderRegistration
{
    internal uint AbiVersion;
    internal DefenderCompatibilityPersonality Personality;
    internal byte SignatureTrusted;
    internal byte SandboxVerified;
    internal byte SyscallFilterVerified;
    internal byte NamespaceIsolationVerified;
    internal uint MaximumProcesses;
    internal ulong MaximumProcessBytes;
    internal fixed byte ImageSha256[32];
    internal delegate* unmanaged<byte*, int, DefenderCompatibilityLaunchResult> ValidateImage;
    internal delegate* unmanaged<byte*, int, byte*, int, uint, DefenderCompatibilityLaunchResult> Launch;
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderPe64Image
{
    internal uint PeOffset;
    internal ushort Machine;
    internal ushort SectionCount;
    internal uint EntryRva;
    internal ulong PreferredBase;
    internal uint SizeOfImage;
    internal uint SizeOfHeaders;
    internal uint ImportRva;
    internal uint ImportBytes;
    internal uint RelocationRva;
    internal uint RelocationBytes;
}

internal static unsafe class NativeExecutableCompatibilityRuntime
{
    private const uint ProviderAbiVersion = 2;
    private const ushort MachineAmd64 = 0x8664;
    private const ushort Pe32PlusMagic = 0x20B;
    private const int MaximumImageBytes = 512 * 1024 * 1024;
    private static DefenderCompatibilityProviderRegistration s_windows;
    private static DefenderCompatibilityProviderRegistration s_linux;
    private static DefenderCompatibilityProviderRegistration s_wasi;
    private static uint s_activeWindows;
    private static uint s_activeLinux;
    private static uint s_activeWasi;
    private static KernelMutex s_mutex;

    internal static uint AbiVersion => ProviderAbiVersion;

    internal static bool RegisterProvider(DefenderCompatibilityProviderRegistration* registration)
    {
        if (registration == null || registration->AbiVersion != ProviderAbiVersion ||
            registration->ValidateImage == null || registration->Launch == null ||
            registration->SignatureTrusted == 0 || registration->SandboxVerified == 0 ||
            registration->SyscallFilterVerified == 0 || registration->NamespaceIsolationVerified == 0 ||
            registration->MaximumProcesses == 0 || registration->MaximumProcesses > 128 ||
            registration->MaximumProcessBytes < 64UL * 1024UL * 1024UL ||
            registration->MaximumProcessBytes > (ulong)MaximumImageBytes || !HasImageDigest(registration)) return false;
        s_mutex.Acquire();
        bool accepted = true;
        switch (registration->Personality)
        {
            case DefenderCompatibilityPersonality.WindowsPe64:
                if (s_windows.Launch != null || s_activeWindows != 0) accepted = false; else s_windows = *registration;
                break;
            case DefenderCompatibilityPersonality.LinuxElf64:
                if (s_linux.Launch != null || s_activeLinux != 0) accepted = false; else s_linux = *registration;
                break;
            case DefenderCompatibilityPersonality.Wasi:
                if (s_wasi.Launch != null || s_activeWasi != 0) accepted = false; else s_wasi = *registration;
                break;
            default: accepted = false; break;
        }
        s_mutex.Release();
        return accepted;
    }

    internal static DefenderCompatibilityLaunchResult Launch(byte* path, int pathLength,
        byte* commandLine, int commandLineLength, uint ownerProcessId)
    {
        if (path == null || pathLength <= 0 || pathLength > 191 || !PathIsCanonical(path, pathLength) ||
            ownerProcessId == 0 || commandLineLength < 0 || commandLineLength > 4096 ||
            (commandLineLength != 0 && commandLine == null))
            return DefenderCompatibilityLaunchResult.InvalidImage;
        uint imageBytes, firstCluster; byte attributes;
        if (!StorageStack.GetFileInfo(path, pathLength, out imageBytes, out firstCluster, out attributes) ||
            imageBytes < 64 || imageBytes > MaximumImageBytes || (attributes & 0x10) != 0)
            return DefenderCompatibilityLaunchResult.InvalidImage;
        byte* header = stackalloc byte[4096]; int read;
        if (!StorageStack.ReadFile(path, pathLength, header, 4096, out read) || read < 64)
            return DefenderCompatibilityLaunchResult.InvalidImage;
        DefenderCompatibilityPersonality personality = Detect(header, read);
        if (personality == DefenderCompatibilityPersonality.Native)
            return DefenderCompatibilityLaunchResult.ProviderUnavailable;
        DefenderCompatibilityProviderRegistration provider = GetProvider(personality);
        bool builtInWindows = personality == DefenderCompatibilityPersonality.WindowsPe64 &&
            provider.Launch == null && provider.ValidateImage == null;
        bool builtInLinux = personality == DefenderCompatibilityPersonality.LinuxElf64 &&
            provider.Launch == null && provider.ValidateImage == null &&
            Elf64Loader.HasDefenderIdentity(header, (nuint)read);
        if (!builtInWindows && !builtInLinux && (provider.Launch == null ||
            provider.ValidateImage == null || imageBytes > provider.MaximumProcessBytes))
            return DefenderCompatibilityLaunchResult.ProviderUnavailable;
        if (personality == DefenderCompatibilityPersonality.WindowsPe64)
        {
            // DefenderOS Windows admission revision: full-pe-header-probe-v1
            // Modern signed installers can place the section table beyond the
            // first 4 KiB. Validate the complete bounded header envelope, then
            // let images outside the built-in portable host fall back to Wine.
            DefenderPortablePeImage image = default;
            if (!DefenderPortablePeRuntime.InspectFileHeader(path, pathLength, &image, false))
                return DefenderCompatibilityLaunchResult.InvalidImage;
            if (builtInWindows && image.SizeOfImage > DefenderPortablePeRuntime.MaximumImageBytes)
                return DefenderCompatibilityLaunchResult.ProviderUnavailable;
        }
        else if (personality == DefenderCompatibilityPersonality.LinuxElf64)
        {
            if (!ValidateElf64(header, read, imageBytes)) return DefenderCompatibilityLaunchResult.UnsupportedArchitecture;
        }
        else if (personality == DefenderCompatibilityPersonality.Wasi)
        {
            if (!ValidateWasi(header, read)) return DefenderCompatibilityLaunchResult.InvalidImage;
        }
        DefenderCompatibilityLaunchResult validation = builtInWindows
            ? DefenderWindowsExecutableRuntime.Validate(path, pathLength)
            : builtInLinux ? DefenderLinuxExecutableRuntime.Validate(path, pathLength)
            : provider.ValidateImage(path, pathLength);
        if (validation != DefenderCompatibilityLaunchResult.Success) return validation;
        uint maximumProcesses = builtInWindows ? 8U :
            builtInLinux ? DefenderLinuxExecutableRuntime.ProcessLimit : provider.MaximumProcesses;
        if (!ReserveProcess(personality, maximumProcesses)) return DefenderCompatibilityLaunchResult.ResourceLimit;
        DefenderCompatibilityLaunchResult result = builtInWindows
            ? DefenderWindowsExecutableRuntime.Launch(path, pathLength, commandLine, commandLineLength, ownerProcessId)
            : builtInLinux ? DefenderLinuxExecutableRuntime.Launch(path, pathLength,
                commandLine, commandLineLength, ownerProcessId)
            : provider.Launch(path, pathLength, commandLine, commandLineLength, ownerProcessId);
        ReleaseProcess(personality);
        return result;
    }

    private static bool ReserveProcess(DefenderCompatibilityPersonality personality, uint maximum)
    {
        s_mutex.Acquire();
        uint active = personality == DefenderCompatibilityPersonality.WindowsPe64 ? s_activeWindows :
            personality == DefenderCompatibilityPersonality.LinuxElf64 ? s_activeLinux : s_activeWasi;
        if (active >= maximum) { s_mutex.Release(); return false; }
        if (personality == DefenderCompatibilityPersonality.WindowsPe64) s_activeWindows++;
        else if (personality == DefenderCompatibilityPersonality.LinuxElf64) s_activeLinux++;
        else s_activeWasi++;
        s_mutex.Release();
        return true;
    }

    private static void ReleaseProcess(DefenderCompatibilityPersonality personality)
    {
        s_mutex.Acquire();
        if (personality == DefenderCompatibilityPersonality.WindowsPe64 && s_activeWindows != 0) s_activeWindows--;
        else if (personality == DefenderCompatibilityPersonality.LinuxElf64 && s_activeLinux != 0) s_activeLinux--;
        else if (personality == DefenderCompatibilityPersonality.Wasi && s_activeWasi != 0) s_activeWasi--;
        s_mutex.Release();
    }

    internal static DefenderCompatibilityPersonality Detect(byte* image, int bytes)
    {
        if (image == null || bytes <= 0) return DefenderCompatibilityPersonality.Native;
        if (bytes >= 64 && image[0] == (byte)'M' && image[1] == (byte)'Z') return DefenderCompatibilityPersonality.WindowsPe64;
        if (bytes >= 20 && image[0] == 0x7F && image[1] == (byte)'E' && image[2] == (byte)'L' && image[3] == (byte)'F')
            return DefenderCompatibilityPersonality.LinuxElf64;
        if (ValidateWasi(image, bytes)) return DefenderCompatibilityPersonality.Wasi;
        return DefenderCompatibilityPersonality.Native;
    }

    internal static bool ParsePe64(byte* image, int bytes, DefenderPe64Image* result)
    {
        if (image == null || result == null || bytes < 0x100 || image[0] != 'M' || image[1] != 'Z') return false;
        uint pe = Read32(image + 0x3C); if (pe > (uint)(bytes - 0x88) || Read32(image + pe) != 0x00004550U) return false;
        ushort machine = Read16(image + pe + 4); ushort sections = Read16(image + pe + 6);
        ushort optionalBytes = Read16(image + pe + 20); byte* optional = image + pe + 24;
        if (machine != MachineAmd64 || sections == 0 || sections > 96 || optionalBytes < 0xF0 ||
            pe + 24U + optionalBytes > (uint)bytes || Read16(optional) != Pe32PlusMagic) return false;
        *result = default; result->PeOffset = pe; result->Machine = machine; result->SectionCount = sections;
        result->EntryRva = Read32(optional + 16); result->PreferredBase = Read64(optional + 24);
        result->SizeOfImage = Read32(optional + 56); result->SizeOfHeaders = Read32(optional + 60);
        result->ImportRva = Read32(optional + 120); result->ImportBytes = Read32(optional + 124);
        result->RelocationRva = Read32(optional + 152); result->RelocationBytes = Read32(optional + 156);
        return result->SizeOfImage >= result->SizeOfHeaders && result->SizeOfImage <= MaximumImageBytes &&
            result->EntryRva < result->SizeOfImage && result->PreferredBase >= 0x10000;
    }

    private static bool ValidatePeDirectories(DefenderPe64Image* image)
    {
        return Range(image->ImportRva, image->ImportBytes, image->SizeOfImage) &&
            Range(image->RelocationRva, image->RelocationBytes, image->SizeOfImage);
    }

    private static bool ValidateElf64(byte* image, int bytes, uint imageBytes)
    {
        if (bytes < 64 || image[4] != 2 || image[5] != 1 || image[6] != 1 || Read16(image + 18) != 0x3E) return false;
        ushort type = Read16(image + 16); ushort headerBytes = Read16(image + 52); ushort programBytes = Read16(image + 54);
        ushort programCount = Read16(image + 56); ulong programOffset = Read64(image + 32);
        ulong tableBytes = (ulong)programBytes * programCount;
        return (type == 2 || type == 3) && headerBytes == 64 && programBytes == 56 && programCount > 0 &&
            programCount <= 128 && programOffset >= headerBytes && programOffset <= imageBytes &&
            tableBytes <= imageBytes - programOffset;
    }

    private static bool ValidateWasi(byte* image, int bytes) => image != null && bytes >= 8 &&
        image[0] == 0 && image[1] == (byte)'a' && image[2] == (byte)'s' && image[3] == (byte)'m' &&
        image[4] == 1 && image[5] == 0 && image[6] == 0 && image[7] == 0;

    private static bool PathIsCanonical(byte* path, int length)
    {
        if (path == null || length <= 0 || path[0] == (byte)'/' || path[length - 1] == (byte)'/') return false;
        int segmentStart = 0;
        for (int i = 0; i <= length; i++)
        {
            byte value = i == length ? (byte)'/' : path[i];
            if (i < length && (value < 0x20 || value == (byte)'\\' || value == (byte)':')) return false;
            if (value != (byte)'/') continue;
            int segmentLength = i - segmentStart;
            if (segmentLength <= 0 || (segmentLength == 1 && path[segmentStart] == (byte)'.') ||
                (segmentLength == 2 && path[segmentStart] == (byte)'.' && path[segmentStart + 1] == (byte)'.')) return false;
            segmentStart = i + 1;
        }
        return true;
    }

    private static DefenderCompatibilityProviderRegistration GetProvider(DefenderCompatibilityPersonality personality)
    {
        s_mutex.Acquire();
        DefenderCompatibilityProviderRegistration provider = personality == DefenderCompatibilityPersonality.WindowsPe64 ? s_windows :
            personality == DefenderCompatibilityPersonality.LinuxElf64 ? s_linux : s_wasi;
        s_mutex.Release();
        return provider;
    }

    private static bool HasImageDigest(DefenderCompatibilityProviderRegistration* registration)
    {
        for (int i = 0; i < 32; i++) if (registration->ImageSha256[i] != 0) return true;
        return false;
    }

    private static bool Range(uint rva,uint length,uint imageBytes)=>length==0||(rva!=0&&rva<imageBytes&&length<=imageBytes-rva);
    private static ushort Read16(byte* p)=>(ushort)(p[0]|(p[1]<<8));
    private static uint Read32(byte* p)=>(uint)(p[0]|(p[1]<<8)|(p[2]<<16)|(p[3]<<24));
    private static ulong Read64(byte* p)=>Read32(p)|((ulong)Read32(p+4)<<32);
}

