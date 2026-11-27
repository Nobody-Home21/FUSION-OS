using System;
using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal unsafe readonly struct EfiLoadedImageProtocol
{
    internal readonly uint Revision;
    internal readonly EfiHandle ParentHandle;
    internal readonly EfiSystemTable* SystemTable;
    internal readonly EfiHandle DeviceHandle;
    internal readonly void* FilePath;
    internal readonly void* Reserved;
    internal readonly uint LoadOptionsSize;
    internal readonly void* LoadOptions;
    internal readonly void* ImageBase;
    internal readonly ulong ImageSize;
    internal readonly uint ImageCodeType;
    internal readonly uint ImageDataType;
    internal readonly IntPtr Unload;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe readonly struct EfiSimpleFileSystemProtocol
{
    internal readonly ulong Revision;
    internal readonly delegate* unmanaged<
        EfiSimpleFileSystemProtocol*,
        EfiFileProtocol**,
        ulong> OpenVolume;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe readonly struct EfiFileProtocol
{
    internal readonly ulong Revision;
    internal readonly delegate* unmanaged<
        EfiFileProtocol*, EfiFileProtocol**, char*, ulong, ulong, ulong> Open;
    internal readonly delegate* unmanaged<EfiFileProtocol*, ulong> Close;
    private readonly IntPtr _delete;
    internal readonly delegate* unmanaged<EfiFileProtocol*, nuint*, void*, ulong> Read;
    internal readonly delegate* unmanaged<EfiFileProtocol*, nuint*, void*, ulong> Write;
    private readonly IntPtr _getPosition;
    internal readonly delegate* unmanaged<EfiFileProtocol*, ulong, ulong> SetPosition;
    internal readonly delegate* unmanaged<
        EfiFileProtocol*, EfiGuid*, nuint*, void*, ulong> GetInfo;
    private readonly IntPtr _setInfo;
    internal readonly delegate* unmanaged<EfiFileProtocol*, ulong> Flush;
}

[StructLayout(LayoutKind.Sequential)]
internal readonly struct EfiTime
{
    internal readonly ushort Year;
    internal readonly byte Month;
    internal readonly byte Day;
    internal readonly byte Hour;
    internal readonly byte Minute;
    internal readonly byte Second;
    internal readonly byte Pad1;
    internal readonly uint Nanosecond;
    internal readonly short TimeZone;
    internal readonly byte Daylight;
    internal readonly byte Pad2;
}

[StructLayout(LayoutKind.Sequential)]
internal readonly struct EfiFileInfo
{
    internal readonly ulong Size;
    internal readonly ulong FileSize;
    internal readonly ulong PhysicalSize;
    internal readonly EfiTime CreateTime;
    internal readonly EfiTime LastAccessTime;
    internal readonly EfiTime ModificationTime;
    internal readonly ulong Attribute;
    internal readonly char FileName;
}


[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal readonly struct DefenderSplashHeader
{
    internal readonly ulong Signature;
    internal readonly uint Version;
    internal readonly uint HeaderSize;
    internal readonly uint Width;
    internal readonly uint Height;
    internal readonly uint PixelFormat;
    internal readonly uint PixelBytes;
}

[StructLayout(LayoutKind.Sequential)]
internal readonly struct DefenderKernelHeader
{
    internal readonly ulong Signature;
    internal readonly uint Version;
    internal readonly uint HeaderSize;
    internal readonly ulong PreferredLoadAddress;
    internal readonly ulong ImageSize;
    internal readonly ulong EntryOffset;
    internal readonly ulong BssSize;
    internal readonly uint PayloadCrc32;
    internal readonly uint Flags;
    internal readonly ulong Reserved;
}

internal static unsafe partial class Program
{
    private const ulong EfiNotFound = 0x800000000000000EUL;
    private const ulong EfiLoadError = 0x8000000000000001UL;
    private const ulong EfiOutOfResources = 0x8000000000000009UL;
    private const uint AllocateAddress = 2;
    private const ulong EfiFileModeRead = 1;
    private const ulong EfiFileModeWrite = 2;
    private const ulong EfiFileModeCreate = 0x8000000000000000UL;
    private const uint BootStateMagic = 0x31534244U; // DBS1
    private const uint BootStateVersion = 1;
    private const ulong KernelPackageSignature = 0x31304E52454B4644UL;
    private const uint KernelPackageVersion = 1;
    private const ulong SplashImageSignature = 0x3130474D49534644UL; // "DFSIMG01"
    private const uint SplashImageVersion = 1;
    private const uint SplashImageFormatRgb565 = 1;
    private const nuint MaximumSplashImageSize = 8U * 1024U * 1024U;
    private const nuint MaximumKernelPackageSize = 128U * 1024U * 1024U;
    private const nuint KernelStackPageCount = 17;
    private const nuint KernelGuardPageCount = 1;
    private const uint KernelFlagPreRelocatedImage = 1U << 0;
    private const uint KernelFlagExperimentalPreemption = 1U << 1;
    private const uint KernelFlagClassicRecoveryShell = 1U << 2;
    // Handoff-only boot mode flag. Not accepted inside a compiled kernel payload header.
    private const uint KernelFlagInstallerSession = 1U << 5;
    private const uint KernelFlagAlwaysOnNetworkTls = 1U << 4;
    private const uint KnownKernelPackageFlags = KernelFlagPreRelocatedImage |
        KernelFlagExperimentalPreemption |
        KernelFlagClassicRecoveryShell |
        KernelFlagAlwaysOnNetworkTls;

    private enum KernelBootSlot : byte
    {
        SlotA = 0,
        SlotB = 1,
        Recovery = 2
    }

    // Mirrored A/B slot records. The alternate copy is written and flushed BEFORE
    // booting a pending kernel; a torn write cannot erase the last valid record.
    // This is rollback availability metadata, not a secure-boot signature.
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct BootSlotState
    {
        internal uint Magic;
        internal uint Version;
        internal uint Generation;
        internal byte Active;
        internal byte Pending;
        internal byte Attempts;
        internal byte MaxAttempts;
        internal byte LastGood;
        internal byte Reserved0;
        internal byte Reserved1;
        internal byte Reserved2;
        internal uint Checksum;
    }

    private static uint BootStateChecksum(BootSlotState* state)
    {
        uint value = 2166136261U;
        byte* bytes = (byte*)state;
        for (int i = 0; i < sizeof(BootSlotState) - 4; i++)
            value = (value ^ bytes[i]) * 16777619U;
        return value;
    }

    private static bool ValidateBootState(BootSlotState* state)
    {
        return state->Magic == BootStateMagic && state->Version == BootStateVersion &&
            state->Generation != 0 && state->Active <= 1 && state->LastGood <= 1 &&
            state->Pending <= 1 && state->MaxAttempts >= 1 && state->MaxAttempts <= 10 &&
            state->Attempts <= state->MaxAttempts &&
            state->Reserved0 == 0 && state->Reserved1 == 0 && state->Reserved2 == 0 &&
            state->Checksum == BootStateChecksum(state);
    }

    private static bool ReadBootState(EfiFileProtocol* root, bool second, BootSlotState* state)
    {
        const string FirstPath = "\\EFI\\DEFENDER\\BOOTSTATE.0";
        const string SecondPath = "\\EFI\\DEFENDER\\BOOTSTATE.1";
        string selected = second ? SecondPath : FirstPath;
        EfiFileProtocol* file = null;
        ulong result;
        fixed (char* path = selected)
            result = root->Open(root, &file, path, EfiFileModeRead, 0);
        if (IsError(result) || file == null) return false;
        nuint length = (nuint)sizeof(BootSlotState);
        result = file->Read(file, &length, state);
        file->Close(file);
        return !IsError(result) && length == (nuint)sizeof(BootSlotState) && ValidateBootState(state);
    }

    private static bool WriteBootState(EfiFileProtocol* root, bool second, BootSlotState* state)
    {
        const string FirstPath = "\\EFI\\DEFENDER\\BOOTSTATE.0";
        const string SecondPath = "\\EFI\\DEFENDER\\BOOTSTATE.1";
        string selected = second ? SecondPath : FirstPath;
        EfiFileProtocol* file = null;
        ulong result;
        fixed (char* path = selected)
            result = root->Open(root, &file, path, EfiFileModeRead | EfiFileModeWrite | EfiFileModeCreate, 0);
        if (IsError(result) || file == null) return false;
        state->Checksum = BootStateChecksum(state);
        nuint length = (nuint)sizeof(BootSlotState);
        result = file->SetPosition(file, 0);
        if (!IsError(result)) result = file->Write(file, &length, state);
        if (!IsError(result) && length == (nuint)sizeof(BootSlotState)) result = file->Flush(file);
        file->Close(file);
        return !IsError(result) && length == (nuint)sizeof(BootSlotState);
    }

    private static KernelBootSlot SelectKernelSlot(EfiSystemTable* systemTable, EfiFileProtocol* root)
    {
        BootSlotState first = default, second = default;
        bool hasFirst = ReadBootState(root, false, &first);
        bool hasSecond = ReadBootState(root, true, &second);
        if (!hasFirst && !hasSecond)
        {
            WriteLine(systemTable, "[BOOT] No writable A/B state; using slot A (rollback disabled).");
            return KernelBootSlot.SlotA;
        }
        // Generation updates cannot legitimately wrap; treat equal generations
        // as first-copy preference to avoid ambiguous authority.
        bool selectedSecond = hasSecond && (!hasFirst || second.Generation > first.Generation);
        BootSlotState selected = selectedSecond ? second : first;
        if (selected.Pending == 0)
            return selected.Active == 0 ? KernelBootSlot.SlotA : KernelBootSlot.SlotB;
        if (selected.Attempts >= selected.MaxAttempts)
        {
            selected.Active = selected.LastGood;
            selected.Pending = 0;
            selected.Attempts = 0;
            WriteLine(systemTable, "[BOOT] Pending boot attempt limit exceeded: rolling back.");
        }
        else
        {
            selected.Attempts++;
            WriteLine(systemTable, "[BOOT] Pending slot: recording boot attempt before launch.");
        }
        if (selected.Generation == 0xFFFFFFFFU)
        {
            WriteLine(systemTable, "[BOOT] A/B generation exhausted; booting last-good slot.");
            return selected.LastGood == 0 ? KernelBootSlot.SlotA : KernelBootSlot.SlotB;
        }
        selected.Generation++;
        if (!WriteBootState(root, !selectedSecond, &selected))
        {
            // Note: fail closed. Never boot a pending slot without durable attempt tracking.
            WriteLine(systemTable, "[BOOT] A/B state write failed; booting last-good slot.");
            return selected.LastGood == 0 ? KernelBootSlot.SlotA : KernelBootSlot.SlotB;
        }
        return selected.Active == 0 ? KernelBootSlot.SlotA : KernelBootSlot.SlotB;
    }

    private static readonly EfiGuid LoadedImageProtocolGuid =
        new EfiGuid(0x5B1B31A1, 0x9562, 0x11D2, 0x3B7269C9A0003F8EUL);

    private static readonly EfiGuid SimpleFileSystemProtocolGuid =
        new EfiGuid(0x964E5B22, 0x6459, 0x11D2, 0x3B7269C9A000398EUL);

    private static readonly EfiGuid FileInfoGuid =
        new EfiGuid(0x09576E92, 0x6D3F, 0x11D2, 0x3B7269C9A000398EUL);

    private static ulong LoadDefenderKernel(
        EfiHandle imageHandle,
        EfiSystemTable* systemTable,
        BootInfo* bootInfo)
    {
        EfiBootServices* services = systemTable->BootServices;
        EfiLoadedImageProtocol* loadedImage = null;
        EfiGuid loadedImageGuid = LoadedImageProtocolGuid;

        ulong status = services->HandleProtocol(
            imageHandle,
            &loadedImageGuid,
            (void**)&loadedImage);

        if (IsError(status) || loadedImage == null)
        {
            return IsError(status) ? status : EfiNotFound;
        }

        EfiSimpleFileSystemProtocol* fileSystem = null;
        EfiGuid fileSystemGuid = SimpleFileSystemProtocolGuid;

        status = services->HandleProtocol(
            loadedImage->DeviceHandle,
            &fileSystemGuid,
            (void**)&fileSystem);

        if (IsError(status) || fileSystem == null || fileSystem->OpenVolume == null)
        {
            return IsError(status) ? status : EfiNotFound;
        }

        EfiFileProtocol* root = null;
        status = fileSystem->OpenVolume(fileSystem, &root);
        if (IsError(status) || root == null)
        {
            return IsError(status) ? status : EfiNotFound;
        }

        void* package = null;
        nuint packageSize = 0;
        KernelBootSlot selectedSlot = SelectKernelSlot(systemTable, root);
        status = ReadKernelPackage(services, root, selectedSlot, &package, &packageSize);
        if (IsError(status) || !ValidateKernelPackage((byte*)package, packageSize))
        {
            if (package != null)
            {
                services->FreePool(package);
                package = null;
                packageSize = 0;
            }
            WriteLine(systemTable, "[WARN] Selected kernel slot unavailable; trying the other slot.");
            selectedSlot = selectedSlot == KernelBootSlot.SlotA ? KernelBootSlot.SlotB : KernelBootSlot.SlotA;
            status = ReadKernelPackage(services, root, selectedSlot, &package, &packageSize);
        }
        if (IsError(status) || !ValidateKernelPackage((byte*)package, packageSize))
        {
            if (package != null)
            {
                services->FreePool(package);
                package = null;
                packageSize = 0;
            }
            WriteLine(systemTable, "[WARN] Kernel slots A and B unavailable or invalid; entering recovery.");
            selectedSlot = KernelBootSlot.Recovery;
            status = ReadKernelPackage(services, root, selectedSlot, &package, &packageSize);
        }
        if (!IsError(status) && !ValidateKernelPackage((byte*)package, packageSize)) status = EfiLoadError;

        if (!IsError(status))
        {
            ulong splashStatus = LoadDefenderSplash(services, root, bootInfo);
            if (IsError(splashStatus))
                WriteLine(systemTable, "[WARN] FUSION OS splash asset unavailable or invalid; using kernel fallback background.");
            else
                WriteLine(systemTable, "[ OK ] FUSION OS splash image loaded.");
            ulong tlsStatus = LoadSealedTlsBootAssets(services, root, bootInfo);
            if (IsError(tlsStatus))
                WriteLine(systemTable, "[WARN] Sealed TLS EFI files unavailable; HTTPS will remain fail closed.");
            else
                WriteLine(systemTable, "[ OK ] Sealed TLS EFI files preserved for kernel handoff.");
        }

        bool installerMedia = selectedSlot != KernelBootSlot.Recovery &&
            ReadInstallerMode(root);
        root->Close(root);

        if (IsError(status))
        {
            if (package != null) services->FreePool(package);
            return status;
        }

        status = ValidateAndLoadKernel(
            services,
            (byte*)package,
            packageSize,
            bootInfo,
            selectedSlot == KernelBootSlot.Recovery, installerMedia);

        services->FreePool(package);
        return status;
    }

    private static ulong LoadDefenderSplash(
        EfiBootServices* services,
        EfiFileProtocol* root,
        BootInfo* bootInfo)
    {
        if (services == null || root == null || bootInfo == null) return EfiInvalidParameter;

        // Read the FUSION OS splash first. Pre-rebrand installed media remain bootable
        // via the historical path; an invalid canonical image is never silently ignored.
        const string FusionSplashPath = "\\EFI\\DEFENDER\\FusionSplash.dfs";
        const string LegacySplashPath = "\\EFI\\DEFENDER\\DefenderSplash.dfs";
        EfiFileProtocol* file = null;
        ulong status;
        fixed (char* path = FusionSplashPath)
        {
            status = root->Open(root, &file, path, EfiFileModeRead, 0);
        }
        if (IsError(status) || file == null)
        {
            if (status != EfiNotFound) return IsError(status) ? status : EfiNotFound;
            fixed (char* oldPath = LegacySplashPath)
            {
                status = root->Open(root, &file, oldPath, EfiFileModeRead, 0);
            }
        }
        if (IsError(status) || file == null) return IsError(status) ? status : EfiNotFound;

        void* buffer = null;
        nuint size = 0;
        status = ReadWholeFile(services, file, &buffer, &size);
        file->Close(file);
        if (IsError(status) || buffer == null) return IsError(status) ? status : EfiLoadError;

        bool valid = false;
        if (size >= (nuint)sizeof(DefenderSplashHeader) && size <= MaximumSplashImageSize)
        {
            DefenderSplashHeader* header = (DefenderSplashHeader*)buffer;
            ulong requiredPixels = (ulong)header->Width * header->Height;
            ulong requiredBytes = requiredPixels * 2UL;
            valid = header->Signature == SplashImageSignature &&
                header->Version == SplashImageVersion &&
                header->HeaderSize == (uint)sizeof(DefenderSplashHeader) &&
                header->PixelFormat == SplashImageFormatRgb565 &&
                header->Width >= 320 && header->Width <= 1920 &&
                header->Height >= 180 && header->Height <= 1080 &&
                header->PixelBytes == requiredBytes &&
                (ulong)header->HeaderSize + header->PixelBytes <= (ulong)size;

            if (valid)
            {
                bootInfo->SplashImageAddress = (ulong)((byte*)buffer + header->HeaderSize);
                bootInfo->SplashImageBytes = header->PixelBytes;
                bootInfo->SplashImageWidth = header->Width;
                bootInfo->SplashImageHeight = header->Height;
                bootInfo->SplashImageFormat = header->PixelFormat;
                bootInfo->SplashImageReserved = 0;
            }
        }

        if (!valid)
        {
            services->FreePool(buffer);
            return EfiLoadError;
        }

        // The EfiLoaderData pool allocation intentionally survives ExitBootServices.
        // The kernel physical allocator only consumes conventional-memory descriptors,
        // so the immutable splash pixels cannot be recycled during early boot.
        return EfiSuccess;
    }

    // Keep the two immutable EFI LoaderData allocations after ExitBootServices.
    // The kernel validates SHA-256 against its separately compiled provider pins.
    private static ulong LoadSealedTlsBootAssets(
        EfiBootServices* services, EfiFileProtocol* root, BootInfo* bootInfo)
    {
        if (services == null || root == null || bootInfo == null) return EfiInvalidParameter;
        void* image = null;
        void* roots = null;
        nuint imageLength = 0;
        nuint rootsLength = 0;
        ulong status = LoadBoundedTlsFile(services, root,
            "\\SYSTEM\\CODECS\\TLSFETCH.ELF", 16UL * 1024 * 1024, &image, &imageLength);
        if (!IsError(status))
            status = LoadBoundedTlsFile(services, root,
                "\\CONFIG\\CERTS\\ROOTS.PEM", 512UL * 1024, &roots, &rootsLength);
        if (IsError(status) || image == null || roots == null)
        {
            if (image != null) services->FreePool(image);
            if (roots != null) services->FreePool(roots);
            return IsError(status) ? status : EfiLoadError;
        }
        bootInfo->TlsImageAddress = (ulong)image;
        bootInfo->TlsImageBytes = (uint)imageLength;
        bootInfo->TlsImageReserved = 0;
        bootInfo->TlsRootsAddress = (ulong)roots;
        bootInfo->TlsRootsBytes = (uint)rootsLength;
        bootInfo->TlsRootsReserved = 0;
        return EfiSuccess;
    }

    private static ulong LoadBoundedTlsFile(EfiBootServices* services, EfiFileProtocol* root,
        string sourcePath, ulong maximumBytes, void** data, nuint* length)
    {
        EfiFileProtocol* file = null;
        ulong status;
        fixed (char* chars = sourcePath)
            status = root->Open(root, &file, chars, EfiFileModeRead, 0);
        if (IsError(status) || file == null) return IsError(status) ? status : EfiNotFound;
        status = ReadWholeFile(services, file, data, length);
        file->Close(file);
        if (IsError(status)) return status;
        if (*data == null || *length < 128 || (ulong)*length > maximumBytes)
        {
            if (*data != null) services->FreePool(*data);
            *data = null;
            *length = 0;
            return EfiLoadError;
        }
        return EfiSuccess;
    }

    private static bool ReadInstallerMode(EfiFileProtocol* root)
    {
        if (root == null) return false;
        const string configPath = "\\EFI\\DEFENDER\\BOOT.CFG";
        EfiFileProtocol* file = null;
        ulong status;
        fixed (char* path = configPath)
            status = root->Open(root, &file, path, EfiFileModeRead, 0);
        if (IsError(status) || file == null) return false;
        byte* data = stackalloc byte[1025];
        nuint bytes = 1024;
        status = file->Read(file, &bytes, data);
        file->Close(file);
        if (IsError(status) || bytes == 0 || bytes > 1024) return false;
        // Match an entire MODE=INSTALL record; no prefix, CR/LF and bounds safe.
        // The freestanding System.String in the DefenderBoot module has no indexer.
        // Pin the ASCII literal and read its UTF-16 characters through a pointer,
        // as in the existing firmware-catalog and EFI-path readers.
        const string expected = "MODE=INSTALL";
        fixed (char* expectedChars = expected)
        {
            for (nuint i = 0; i + (nuint)expected.Length <= bytes; i++)
            {
                if (i != 0 && data[i - 1] != 10 && data[i - 1] != 13) continue;
                nuint end = i + (nuint)expected.Length;
                if (end < bytes && data[end] != 10 && data[end] != 13) continue;
                bool match = true;
                for (int j = 0; j < expected.Length; j++)
                    if (data[i + (nuint)j] != (byte)expectedChars[j]) { match = false; break; }
                if (match) return true;
            }
        }
        return false;
    }

    private static ulong ReadKernelPackage(
        EfiBootServices* services,
        EfiFileProtocol* root,
        KernelBootSlot slot,
        void** package,
        nuint* packageSize)
    {
        EfiFileProtocol* kernelFile = null;
        ulong status = OpenKernelFile(root, slot, &kernelFile);
        if (IsError(status) || kernelFile == null) return IsError(status) ? status : EfiNotFound;
        status = ReadWholeFile(services, kernelFile, package, packageSize);
        kernelFile->Close(kernelFile);
        return status;
    }

    private static ulong OpenKernelFile(
        EfiFileProtocol* root,
        KernelBootSlot slot,
        EfiFileProtocol** kernelFile)
    {
        const string SlotAKernelPath = "\\EFI\\DEFENDER\\SLOT-A\\DefenderKernel.dki";
        const string SlotBKernelPath = "\\EFI\\DEFENDER\\SLOT-B\\DefenderKernel.dki";
        const string RecoveryKernelPath = "\\EFI\\DEFENDER\\RECOVERY\\DefenderKernel.dki";
        string selected = slot == KernelBootSlot.SlotA ? SlotAKernelPath :
            slot == KernelBootSlot.SlotB ? SlotBKernelPath : RecoveryKernelPath;
        fixed (char* path = selected)
        {
            return root->Open(
                root,
                kernelFile,
                path,
                EfiFileModeRead,
                0);
        }
    }

    private static ulong ReadWholeFile(
        EfiBootServices* services,
        EfiFileProtocol* file,
        void** fileBuffer,
        nuint* fileSize)
    {
        EfiGuid infoGuid = FileInfoGuid;
        nuint infoSize = 0;
        ulong status = file->GetInfo(file, &infoGuid, &infoSize, null);

        if (status != EfiBufferTooSmall || infoSize < (nuint)sizeof(EfiFileInfo))
        {
            return status;
        }

        void* infoBuffer = null;
        status = services->AllocatePool(EfiLoaderData, infoSize, &infoBuffer);
        if (IsError(status) || infoBuffer == null)
        {
            return IsError(status) ? status : EfiOutOfResources;
        }

        status = file->GetInfo(file, &infoGuid, &infoSize, infoBuffer);
        if (IsError(status))
        {
            services->FreePool(infoBuffer);
            return status;
        }

        ulong fileSize64 = ((EfiFileInfo*)infoBuffer)->FileSize;
        services->FreePool(infoBuffer);

        if (fileSize64 < (ulong)sizeof(DefenderKernelHeader) ||
            fileSize64 > (ulong)MaximumKernelPackageSize)
        {
            return EfiLoadError;
        }

        nuint requestedSize = (nuint)fileSize64;
        void* buffer = null;
        status = services->AllocatePool(EfiLoaderData, requestedSize, &buffer);
        if (IsError(status) || buffer == null)
        {
            return IsError(status) ? status : EfiOutOfResources;
        }

        nuint bytesRead = requestedSize;
        status = file->Read(file, &bytesRead, buffer);
        if (IsError(status) || bytesRead != requestedSize)
        {
            services->FreePool(buffer);
            return IsError(status) ? status : EfiLoadError;
        }

        *fileBuffer = buffer;
        *fileSize = requestedSize;
        return EfiSuccess;
    }

    private static ulong ValidateAndLoadKernel(
        EfiBootServices* services,
        byte* package,
        nuint packageSize,
        BootInfo* bootInfo,
        bool recovery, bool installerMedia)
    {
        if (!ValidateKernelPackage(package, packageSize)) return EfiLoadError;
        DefenderKernelHeader* header = (DefenderKernelHeader*)package;
        byte* payload = package + header->HeaderSize;

        nuint pageCount = (nuint)((header->ImageSize + PageSize - 1) / PageSize);
        ulong kernelAddress = header->PreferredLoadAddress;
        ulong status = services->AllocatePages(
            AllocateAddress,
            EfiLoaderData,
            pageCount,
            &kernelAddress);

        if (IsError(status) || kernelAddress != header->PreferredLoadAddress)
        {
            return IsError(status) ? status : EfiLoadError;
        }

        nuint allocationBytes = pageCount * (nuint)PageSize;
        ZeroMemory((byte*)kernelAddress, allocationBytes);
        CopyMemory((byte*)kernelAddress, payload, (nuint)header->ImageSize);

        ulong stackAllocation = 0;
        status = services->AllocatePages(
            AllocateAnyPages,
            EfiLoaderData,
            KernelStackPageCount,
            &stackAllocation);

        if (IsError(status) || stackAllocation == 0)
        {
            services->FreePages(kernelAddress, pageCount);
            return IsError(status) ? status : EfiOutOfResources;
        }

        nuint stackAllocationBytes = KernelStackPageCount * (nuint)PageSize;
        ZeroMemory((byte*)stackAllocation, stackAllocationBytes);

        ulong stackBase = stackAllocation +
            ((ulong)KernelGuardPageCount * PageSize);
        nuint stackSize =
            (KernelStackPageCount - KernelGuardPageCount) * (nuint)PageSize;
        ulong stackTop = stackBase + (ulong)stackSize;
        stackTop &= ~0xFUL;

        bootInfo->KernelPhysicalBase = kernelAddress;
        bootInfo->KernelPreferredBase = header->PreferredLoadAddress;
        bootInfo->KernelImageSize = (nuint)header->ImageSize;
        bootInfo->KernelEntry = kernelAddress + header->EntryOffset;
        bootInfo->KernelStackAllocationBase = stackAllocation;
        bootInfo->KernelStackBase = stackBase;
        bootInfo->KernelStackTop = stackTop;
        bootInfo->KernelStackSize = stackSize;
        bootInfo->KernelPayloadCrc32 = header->PayloadCrc32;
        bootInfo->KernelImageVersion = header->Version;
        bootInfo->KernelFlags = header->Flags | (recovery ? KernelFlagClassicRecoveryShell : 0U) |
            (installerMedia && !recovery ? KernelFlagInstallerSession : 0U);
        return EfiSuccess;
    }

    private static bool ValidateKernelPackage(byte* package, nuint packageSize)
    {
        if (package == null || packageSize < (nuint)sizeof(DefenderKernelHeader)) return false;
        DefenderKernelHeader* header = (DefenderKernelHeader*)package;
        if (header->Signature != KernelPackageSignature ||
            header->Version != KernelPackageVersion ||
            header->HeaderSize != (uint)sizeof(DefenderKernelHeader) ||
            header->ImageSize == 0 ||
            header->ImageSize > (ulong)MaximumKernelPackageSize ||
            header->EntryOffset >= header->ImageSize ||
            header->PreferredLoadAddress == 0 ||
            (header->PreferredLoadAddress & (PageSize - 1)) != 0 ||
            (header->Flags & KernelFlagPreRelocatedImage) == 0 ||
            (header->Flags & ~KnownKernelPackageFlags) != 0) return false;
        ulong requiredPackageSize = (ulong)header->HeaderSize + header->ImageSize;
        if (requiredPackageSize < header->ImageSize || requiredPackageSize != (ulong)packageSize) return false;
        byte* payload = package + header->HeaderSize;
        return ComputeCrc32(payload, (nuint)header->ImageSize) == header->PayloadCrc32;
    }

    private static uint ComputeCrc32(byte* data, nuint length)
    {
        uint crc = 0xFFFFFFFFU;
        for (nuint index = 0; index < length; index++)
        {
            crc ^= data[index];
            for (int bit = 0; bit < 8; bit++)
            {
                uint mask = (uint)-(int)(crc & 1U);
                crc = (crc >> 1) ^ (0xEDB88320U & mask);
            }
        }
        return ~crc;
    }

    private static void CopyMemory(byte* destination, byte* source, nuint count)
    {
        for (nuint index = 0; index < count; index++)
        {
            destination[index] = source[index];
        }
    }
}
