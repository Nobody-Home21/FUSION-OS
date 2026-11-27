using System.Runtime.InteropServices;

internal enum DefenderWritableFileSystem : byte
{
    Fat32 = 0,
    Ext4 = 1,
    Ntfs = 2,
    Apfs = 3
}

[System.Flags]
internal enum DefenderFileSystemCapabilities : uint
{
    None = 0,
    Format = 1U << 0,
    MountRead = 1U << 1,
    MountWrite = 1U << 2,
    JournalReplay = 1U << 3,
    Check = 1U << 4,
    Repair = 1U << 5,
    ResizeGrow = 1U << 6,
    ResizeShrink = 1U << 7,
    BootSystemVolume = 1U << 8,
    CaseSensitive = 1U << 9,
    Compression = 1U << 10,
    Encryption = 1U << 11,
    Snapshots = 1U << 12
}

internal enum DefenderFileSystemProviderState : byte
{
    Missing = 0,
    Staged = 1,
    Validated = 2,
    Operational = 3,
    Experimental = 4,
    Blocked = 5
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderFileSystemProviderSnapshot
{
    internal DefenderWritableFileSystem FileSystem;
    internal DefenderFileSystemProviderState State;
    internal DefenderFileSystemCapabilities Capabilities;
    internal byte InKernel;
    internal byte IsolatedService;
    internal byte InstallerSelectable;
    internal byte DestructiveWritesAllowed;
    internal fixed byte ProviderName[40];
    internal fixed byte ProviderVersion[24];
    internal fixed byte LicenseBoundary[32];
    internal fixed byte Status[96];
}


[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderFileSystemProviderAttestation
{
    internal uint AbiVersion;
    internal DefenderWritableFileSystem FileSystem;
    internal DefenderFileSystemCapabilities Capabilities;
    internal byte SignatureTrusted;
    internal byte SandboxVerified;
    internal byte PowerLossCertified;
    internal byte MalformedImageCertified;
    internal byte InteroperabilityCertified;
    internal byte ProductionApproved;
    internal ushort Reserved;
    internal fixed byte ImageSha256[32];
}

/// <summary>
/// Central policy boundary for writable filesystem providers. FAT32 is the only
/// in-kernel writable filesystem in v0.46. ext4 and NTFS are designed as isolated
/// GPL user-mode services and are not allowed to bind until their signed provider
/// images provide the required ABI, rollback, malformed-image handling, and crash recovery.
/// APFS write support is deliberately laboratory-only because the public Linux
/// implementation is experimental and reverse engineered.
/// </summary>
internal static unsafe class WritableFileSystemProviderRuntime
{
    private const int ProviderCount = 4;
    private const uint ProviderAbiVersion = 1;
    private static DefenderFileSystemProviderSnapshot* s_providers;
    private static bool s_initialized;
    private static bool s_allowExperimentalApfsWrites;

    internal static uint AbiVersion => ProviderAbiVersion;
    internal static int Count => ProviderCount;
    internal static bool Initialized => s_initialized;
    internal static bool ExperimentalApfsWriteEnabled => s_allowExperimentalApfsWrites;

    internal static bool Initialize()
    {
        if (s_providers == null)
        {
            s_providers = (DefenderFileSystemProviderSnapshot*)Kernel.AllocateKernelMemory(
                (nuint)(sizeof(DefenderFileSystemProviderSnapshot) * ProviderCount), 16);
            if (s_providers == null) return false;
        }
        for (int index = 0; index < ProviderCount; index++) s_providers[index] = default;

        InitializeFat32(&s_providers[0]);
        InitializeExt4(&s_providers[1]);
        InitializeNtfs(&s_providers[2]);
        InitializeApfs(&s_providers[3]);
        s_initialized = true;
        return true;
    }

    internal static bool Get(int index, DefenderFileSystemProviderSnapshot* destination)
    {
        if (!s_initialized || destination == null || index < 0 || index >= ProviderCount) return false;
        *destination = s_providers[index];
        return true;
    }

    internal static bool GetByFileSystem(DefenderWritableFileSystem fileSystem,
        DefenderFileSystemProviderSnapshot* destination)
    {
        int index = (int)fileSystem;
        return Get(index, destination);
    }

    internal static bool IsInstallerSelectable(DefenderWritableFileSystem fileSystem)
    {
        if (!s_initialized) return false;
        DefenderFileSystemProviderSnapshot* provider = &s_providers[(int)fileSystem];
        if (fileSystem == DefenderWritableFileSystem.Apfs && !s_allowExperimentalApfsWrites) return false;
        return provider->InstallerSelectable != 0 && provider->DestructiveWritesAllowed != 0 &&
            (provider->State == DefenderFileSystemProviderState.Operational ||
             provider->State == DefenderFileSystemProviderState.Experimental);
    }

    internal static bool ActivateProvider(DefenderFileSystemProviderAttestation* attestation)
    {
        if (!s_initialized || attestation == null || attestation->AbiVersion != ProviderAbiVersion) return false;
        int index = (int)attestation->FileSystem;
        if (index <= (int)DefenderWritableFileSystem.Fat32 || index >= ProviderCount) return false;
        if (attestation->SignatureTrusted == 0 || attestation->SandboxVerified == 0 ||
            attestation->PowerLossCertified == 0 || attestation->MalformedImageCertified == 0 ||
            attestation->InteroperabilityCertified == 0) return false;
        DefenderFileSystemProviderSnapshot* provider = &s_providers[index];
        if ((attestation->Capabilities & provider->Capabilities) != provider->Capabilities) return false;
        if (attestation->FileSystem == DefenderWritableFileSystem.Apfs)
        {
            if (!s_allowExperimentalApfsWrites || attestation->ProductionApproved != 0) return false;
            provider->State = DefenderFileSystemProviderState.Experimental;
            provider->InstallerSelectable = 1;
            provider->DestructiveWritesAllowed = 1;
            Copy(provider->Status, 96, "LAB ATTESTATION ACCEPTED; DISPOSABLE UNENCRYPTED MEDIA ONLY");
            return true;
        }
        if (attestation->ProductionApproved == 0) return false;
        provider->State = DefenderFileSystemProviderState.Operational;
        provider->InstallerSelectable = attestation->FileSystem == DefenderWritableFileSystem.Ext4 ? (byte)1 : (byte)0;
        provider->DestructiveWritesAllowed = 1;
        Copy(provider->Status, 96, attestation->FileSystem == DefenderWritableFileSystem.Ext4 ?
            "SIGNED EXT4 PROVIDER ACTIVE; INSTALLER SYSTEM ROOT ENABLED" :
            "SIGNED NTFS PROVIDER ACTIVE; DATA-VOLUME WRITE ENABLED");
        return true;
    }

    internal static bool SetExperimentalApfsWriteMode(bool enabled)
    {
        s_allowExperimentalApfsWrites = enabled;
        if (!s_initialized) return true;
        DefenderFileSystemProviderSnapshot* provider = &s_providers[(int)DefenderWritableFileSystem.Apfs];
        provider->InstallerSelectable = enabled && provider->State == DefenderFileSystemProviderState.Experimental ? (byte)1 : (byte)0;
        provider->DestructiveWritesAllowed = provider->InstallerSelectable;
        Copy(provider->Status, 96, enabled ?
            "LAB MODE: APFS WRITES REQUIRE EXPLICIT PER-INSTALL CONFIRMATION" :
            "APFS WRITE DISABLED; VERIFIED READ-ONLY ACCESS ONLY");
        return true;
    }

    internal static string Name(DefenderWritableFileSystem fileSystem)
    {
        return fileSystem switch
        {
            DefenderWritableFileSystem.Ext4 => "EXT4",
            DefenderWritableFileSystem.Ntfs => "NTFS",
            DefenderWritableFileSystem.Apfs => "APFS (EXPERIMENTAL)",
            _ => "FAT32"
        };
    }

    private static void InitializeFat32(DefenderFileSystemProviderSnapshot* provider)
    {
        provider->FileSystem = DefenderWritableFileSystem.Fat32;
        provider->State = DefenderFileSystemProviderState.Operational;
        provider->Capabilities = DefenderFileSystemCapabilities.Format |
            DefenderFileSystemCapabilities.MountRead |
            DefenderFileSystemCapabilities.MountWrite |
            DefenderFileSystemCapabilities.Check |
            DefenderFileSystemCapabilities.Repair |
            DefenderFileSystemCapabilities.BootSystemVolume;
        provider->InKernel = 1;
        provider->InstallerSelectable = 1;
        provider->DestructiveWritesAllowed = 1;
        Copy(provider->ProviderName, 40, "FUSION FAT32 transactional driver");
        Copy(provider->ProviderVersion, 24, "v0.46-native");
        Copy(provider->LicenseBoundary, 32, "Fusion OS native");
        Copy(provider->Status, 96, "OPERATIONAL; EFI AND RECOVERY VOLUMES");
    }

    private static void InitializeExt4(DefenderFileSystemProviderSnapshot* provider)
    {
        provider->FileSystem = DefenderWritableFileSystem.Ext4;
        provider->State = DefenderFileSystemProviderState.Staged;
        provider->Capabilities = DefenderFileSystemCapabilities.Format |
            DefenderFileSystemCapabilities.MountRead |
            DefenderFileSystemCapabilities.MountWrite |
            DefenderFileSystemCapabilities.JournalReplay |
            DefenderFileSystemCapabilities.Check |
            DefenderFileSystemCapabilities.Repair |
            DefenderFileSystemCapabilities.ResizeGrow |
            DefenderFileSystemCapabilities.ResizeShrink |
            DefenderFileSystemCapabilities.BootSystemVolume |
            DefenderFileSystemCapabilities.CaseSensitive;
        provider->IsolatedService = 1;
        provider->InstallerSelectable = 0;
        provider->DestructiveWritesAllowed = 0;
        Copy(provider->ProviderName, 40, "e2fsprogs/libext2fs provider");
        Copy(provider->ProviderVersion, 24, "source-pinned overlay");
        Copy(provider->LicenseBoundary, 32, "GPL service process");
        Copy(provider->Status, 96, "STAGED; ENABLE AFTER SIGNED SERVICE AND POWER-LOSS CERTIFICATION");
    }

    private static void InitializeNtfs(DefenderFileSystemProviderSnapshot* provider)
    {
        provider->FileSystem = DefenderWritableFileSystem.Ntfs;
        provider->State = DefenderFileSystemProviderState.Staged;
        provider->Capabilities = DefenderFileSystemCapabilities.Format |
            DefenderFileSystemCapabilities.MountRead |
            DefenderFileSystemCapabilities.MountWrite |
            DefenderFileSystemCapabilities.JournalReplay |
            DefenderFileSystemCapabilities.Check |
            DefenderFileSystemCapabilities.Repair |
            DefenderFileSystemCapabilities.ResizeGrow |
            DefenderFileSystemCapabilities.Compression;
        provider->IsolatedService = 1;
        provider->InstallerSelectable = 0;
        provider->DestructiveWritesAllowed = 0;
        Copy(provider->ProviderName, 40, "NTFS-3G/ntfsprogs provider");
        Copy(provider->ProviderVersion, 24, "2026.7.7 overlay");
        Copy(provider->LicenseBoundary, 32, "GPL service process");
        Copy(provider->Status, 96, "STAGED FOR DATA VOLUMES; NOT A FUSION OS SYSTEM ROOT");
    }

    private static void InitializeApfs(DefenderFileSystemProviderSnapshot* provider)
    {
        provider->FileSystem = DefenderWritableFileSystem.Apfs;
        provider->State = DefenderFileSystemProviderState.Experimental;
        provider->Capabilities = DefenderFileSystemCapabilities.MountRead |
            DefenderFileSystemCapabilities.MountWrite |
            DefenderFileSystemCapabilities.Check |
            DefenderFileSystemCapabilities.CaseSensitive |
            DefenderFileSystemCapabilities.Encryption |
            DefenderFileSystemCapabilities.Snapshots;
        provider->IsolatedService = 1;
        provider->InstallerSelectable = 0;
        provider->DestructiveWritesAllowed = 0;
        Copy(provider->ProviderName, 40, "linux-apfs-rw laboratory provider");
        Copy(provider->ProviderVersion, 24, "0.3.17 reference");
        Copy(provider->LicenseBoundary, 32, "GPL experimental service");
        Copy(provider->Status, 96, "APFS WRITE DISABLED; VERIFIED READ-ONLY ACCESS ONLY");
    }

    private static void Copy(byte* destination, int capacity, string value)
    {
        if (destination == null || capacity <= 0) return;
        fixed (char* characters = value)
        {
            int length = value.Length;
            int take = length < capacity - 1 ? length : capacity - 1;
            for (int index = 0; index < take; index++) destination[index] = (byte)characters[index];
            destination[take] = 0;
        }
    }
}
