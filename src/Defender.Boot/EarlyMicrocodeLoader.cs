using System;
using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal unsafe struct DefenderFirmwareCatalogHeader
{
    internal uint Magic;
    internal ushort Version;
    internal ushort HeaderBytes;
    internal uint EntryCount;
    internal uint EntryBytes;
    internal uint CatalogBytes;
    internal uint Flags;
    internal ulong Generation;
    internal fixed byte Reserved[32];
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal unsafe struct DefenderFirmwareCatalogEntry
{
    internal byte Vendor;
    internal byte Flags;
    internal ushort PathLength;
    internal uint CpuSignature;
    internal uint PlatformMask;
    internal uint Revision;
    internal uint PayloadBytes;
    internal fixed byte Sha256[32];
    internal fixed byte Path[96];
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal unsafe struct EfiSignatureListHeader
{
    internal EfiGuid SignatureType;
    internal uint SignatureListSize;
    internal uint SignatureHeaderSize;
    internal uint SignatureSize;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal struct EfiTcg2EventHeader
{
    internal uint HeaderSize;
    internal ushort HeaderVersion;
    internal uint PcrIndex;
    internal uint EventType;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal unsafe struct EfiTcg2Event
{
    internal uint Size;
    internal EfiTcg2EventHeader Header;
    internal fixed byte Event[96];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe readonly struct EfiPkcs7VerifyProtocol
{
    internal readonly delegate* unmanaged<EfiPkcs7VerifyProtocol*, void*, nuint, void*, nuint,
        void**, void**, void**, void*, nuint*, ulong> VerifyBuffer;
    internal readonly IntPtr VerifySignature;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe readonly struct EfiTcg2Protocol
{
    private readonly IntPtr _getCapability;
    private readonly IntPtr _getEventLog;
    internal readonly delegate* unmanaged<EfiTcg2Protocol*, ulong, ulong, ulong, EfiTcg2Event*, ulong>
        HashLogExtendEvent;
    private readonly IntPtr _submitCommand;
    private readonly IntPtr _getActivePcrBanks;
    private readonly IntPtr _setActivePcrBanks;
    private readonly IntPtr _getResultOfSetActivePcrBanks;
}

internal unsafe struct DefenderBootSha256Context
{
    internal fixed uint State[8];
    internal fixed byte Buffer[64];
    internal ulong TotalBytes;
    internal uint BufferedBytes;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal unsafe struct DefenderMicrocodeMeasurementRecord
{
    internal uint Magic;
    internal ushort Version;
    internal byte Vendor;
    internal byte Flags;
    internal ulong CatalogGeneration;
    internal uint CatalogVersion;
    internal uint CpuSignature;
    internal uint Platform;
    internal uint RequestedRevision;
    internal uint RevisionBefore;
    internal uint RevisionAfter;
    internal uint Status;
    internal fixed byte PayloadSha256[32];
}

internal static unsafe partial class Program
{
    private const uint EarlyMicrocodeNone = 0;
    private const uint EarlyMicrocodeCatalogVerified = 1;
    private const uint EarlyMicrocodeNoMatch = 2;
    private const uint EarlyMicrocodeRejected = 3;
    private const uint EarlyMicrocodeNotNewer = 4;
    private const uint EarlyMicrocodeApplied = 5;
    private const uint EarlyMicrocodeApplyFailed = 6;
    private const uint EarlyMicrocodeVerificationUnavailable = 7;

    private const byte FirmwareVendorIntel = 1;
    private const byte FirmwareVendorAmd = 2;
    private const uint FirmwareCatalogMagic = 0x31434644U; // DFC1
    private const ushort FirmwareCatalogVersion = 1;
    private const nuint MaximumCatalogBytes = 1024U * 1024U;
    private const nuint MaximumSignatureBytes = 1024U * 1024U;
    private const nuint MaximumCertificateBytes = 64U * 1024U;
    private const nuint MaximumEarlyMicrocodeBytes = 4U * 1024U * 1024U;

    private const uint IntelBiosSignIdMsr = 0x8BU;
    private const uint IntelBiosUpdateTriggerMsr = 0x79U;
    private const uint IntelPlatformIdMsr = 0x17U;
    private const uint AmdPatchLoaderMsr = 0xC0010020U;
    private const uint AmdPatchLevelMsr = 0x8BU;

    private static readonly EfiGuid Pkcs7VerifyProtocolGuid =
        new EfiGuid(0x47889FB2, 0xD671, 0x4FAB, 0xD670DF440EDFCaa0UL);
    private static readonly EfiGuid Tcg2ProtocolGuid =
        new EfiGuid(0x607F766C, 0x7455, 0x42BE, 0x0F72B26DD7E40B93UL);
    private static readonly EfiGuid X509CertificateGuid =
        new EfiGuid(0xA5C059A1, 0x94E4, 0x4AA7, 0x72F02B5C15ABB587UL);
    private static readonly EfiGuid DefenderCertificateOwnerGuid =
        new EfiGuid(0xD3F379A8, 0x512F, 0x4EB1, 0xBAFB5D9873301D71UL);

    private static bool TryStageAndApplyEarlyFirmware(EfiHandle imageHandle,
        EfiSystemTable* systemTable, BootInfo* bootInfo)
    {
        if (systemTable == null || systemTable->BootServices == null || bootInfo == null) return false;
        bootInfo->EarlyMicrocodeStatus = EarlyMicrocodeNone;
        EfiBootServices* services = systemTable->BootServices;
        EfiFileProtocol* root = null;
        if (!OpenBootVolume(imageHandle, services, &root)) return false;

        void* catalog = null; nuint catalogBytes = 0;
        void* signature = null; nuint signatureBytes = 0;
        void* certificate = null; nuint certificateBytes = 0;
        bool verified = ReadBoundedFile(services, root, "\\EFI\\DEFENDER\\FIRMWARE\\CATALOG.BIN",
                MaximumCatalogBytes, &catalog, &catalogBytes) &&
            ReadBoundedFile(services, root, "\\EFI\\DEFENDER\\FIRMWARE\\CATALOG.P7S",
                MaximumSignatureBytes, &signature, &signatureBytes) &&
            ReadBoundedFile(services, root, "\\EFI\\DEFENDER\\FIRMWARE\\ROOT.CER",
                MaximumCertificateBytes, &certificate, &certificateBytes) &&
            CertificateIsPinned((byte*)certificate, certificateBytes) &&
            VerifyCatalogSignature(services, catalog, catalogBytes, signature, signatureBytes,
                certificate, certificateBytes);
        if (!verified)
        {
            bootInfo->EarlyMicrocodeStatus = EarlyMicrocodeVerificationUnavailable;
            FreePoolIfPresent(services, catalog); FreePoolIfPresent(services, signature);
            FreePoolIfPresent(services, certificate); root->Close(root);
            return false;
        }

        DefenderFirmwareCatalogHeader* verifiedHeader = null;
        if (!ValidateCatalogLayout((byte*)catalog, catalogBytes, &verifiedHeader))
        {
            bootInfo->EarlyMicrocodeStatus = EarlyMicrocodeRejected;
            MeasureFirmwareOutcome(services, bootInfo, (byte*)catalog, catalogBytes, null, 0);
            FreePoolIfPresent(services, catalog); FreePoolIfPresent(services, signature);
            FreePoolIfPresent(services, certificate); root->Close(root);
            return false;
        }
        bootInfo->EarlyMicrocodeStatus = EarlyMicrocodeCatalogVerified;
        bootInfo->EarlyMicrocodeCatalogVersion = verifiedHeader->Version;
        bootInfo->EarlyMicrocodeCatalogGeneration = verifiedHeader->Generation;
        DefenderFirmwareCatalogEntry* selected = null;
        byte vendor = 0; uint cpuSignature = 0; uint platform = 0; uint currentRevision = 0;
        if (!DetectCpuIdentity(bootInfo, &vendor, &cpuSignature, &platform, &currentRevision) ||
            !SelectCatalogEntry((byte*)catalog, catalogBytes, vendor, cpuSignature, platform,
                currentRevision, &selected))
        {
            bootInfo->EarlyMicrocodeVendor = vendor;
            bootInfo->EarlyMicrocodeCpuSignature = cpuSignature;
            bootInfo->EarlyMicrocodePlatform = platform;
            bootInfo->EarlyMicrocodeRevisionBefore = currentRevision;
            bootInfo->EarlyMicrocodeRevisionAfter = currentRevision;
            bootInfo->EarlyMicrocodeRevision = currentRevision;
            bootInfo->EarlyMicrocodeStatus = EarlyMicrocodeNoMatch;
            MeasureFirmwareOutcome(services, bootInfo, (byte*)catalog, catalogBytes, null, 0);
            FreePoolIfPresent(services, catalog); FreePoolIfPresent(services, signature);
            FreePoolIfPresent(services, certificate); root->Close(root);
            return false;
        }

        char* payloadPath = stackalloc char[97];
        for (int i = 0; i < selected->PathLength; i++) payloadPath[i] = (char)selected->Path[i];
        payloadPath[selected->PathLength] = '\0';
        void* payloadPool = null; nuint payloadBytes = 0;
        bool payloadOk = ReadBoundedFile(services, root, payloadPath, MaximumEarlyMicrocodeBytes,
                &payloadPool, &payloadBytes) && payloadBytes == selected->PayloadBytes &&
            PayloadDigestMatches((byte*)payloadPool, payloadBytes, selected);
        root->Close(root);
        if (!payloadOk)
        {
            bootInfo->EarlyMicrocodeVendor = vendor;
            bootInfo->EarlyMicrocodeCpuSignature = cpuSignature;
            bootInfo->EarlyMicrocodePlatform = platform;
            bootInfo->EarlyMicrocodeRevision = currentRevision;
            bootInfo->EarlyMicrocodeRevisionBefore = currentRevision;
            bootInfo->EarlyMicrocodeRevisionAfter = currentRevision;
            bootInfo->EarlyMicrocodeRequestedRevision = selected->Revision;
            for (int i = 0; i < 32; i++) bootInfo->EarlyMicrocodeDigest[i] = selected->Sha256[i];
            bootInfo->EarlyMicrocodeStatus = EarlyMicrocodeRejected;
            MeasureFirmwareOutcome(services, bootInfo, (byte*)catalog, catalogBytes, null, 0);
            FreePoolIfPresent(services, payloadPool); FreePoolIfPresent(services, catalog);
            FreePoolIfPresent(services, signature); FreePoolIfPresent(services, certificate);
            return false;
        }

        nuint pages = (payloadBytes + (nuint)PageSize - 1U) / (nuint)PageSize;
        ulong payloadAddress = 0;
        ulong allocationStatus = services->AllocatePages(AllocateAnyPages, EfiLoaderData, pages, &payloadAddress);
        if (IsError(allocationStatus) || payloadAddress == 0)
        {
            bootInfo->EarlyMicrocodeVendor = vendor;
            bootInfo->EarlyMicrocodeCpuSignature = cpuSignature;
            bootInfo->EarlyMicrocodePlatform = platform;
            bootInfo->EarlyMicrocodeRevision = currentRevision;
            bootInfo->EarlyMicrocodeRevisionBefore = currentRevision;
            bootInfo->EarlyMicrocodeRevisionAfter = currentRevision;
            bootInfo->EarlyMicrocodeRequestedRevision = selected->Revision;
            bootInfo->EarlyMicrocodeStatus = EarlyMicrocodeApplyFailed;
            MeasureFirmwareOutcome(services, bootInfo, (byte*)catalog, catalogBytes, null, 0);
            FreePoolIfPresent(services, payloadPool); FreePoolIfPresent(services, catalog);
            FreePoolIfPresent(services, signature); FreePoolIfPresent(services, certificate);
            return false;
        }
        ZeroMemory((byte*)payloadAddress, pages * (nuint)PageSize);
        CopyBytes((byte*)payloadAddress, (byte*)payloadPool, payloadBytes);
        FreePoolIfPresent(services, payloadPool);

        bootInfo->EarlyMicrocodeAddress = payloadAddress;
        bootInfo->EarlyMicrocodeBytes = (uint)payloadBytes;
        bootInfo->EarlyMicrocodeVendor = vendor;
        bootInfo->EarlyMicrocodeCpuSignature = cpuSignature;
        bootInfo->EarlyMicrocodePlatform = platform;
        bootInfo->EarlyMicrocodeRevision = currentRevision;
        bootInfo->EarlyMicrocodeRevisionBefore = currentRevision;
        bootInfo->EarlyMicrocodeRevisionAfter = currentRevision;
        bootInfo->EarlyMicrocodeRequestedRevision = selected->Revision;
        byte* destination = bootInfo->EarlyMicrocodeDigest;
        for (int i = 0; i < 32; i++) destination[i] = selected->Sha256[i];

        bool applied = vendor == FirmwareVendorIntel ?
            TryStageEarlyIntelMicrocode(bootInfo, selected->Revision) :
            TryStageEarlyAmdMicrocode(bootInfo, selected->Revision);
        MeasureFirmwareOutcome(services, bootInfo, (byte*)catalog, catalogBytes,
            (byte*)payloadAddress, payloadBytes);
        FreePoolIfPresent(services, catalog); FreePoolIfPresent(services, signature);
        FreePoolIfPresent(services, certificate);
        return applied;
    }

    private static bool OpenBootVolume(EfiHandle imageHandle, EfiBootServices* services, EfiFileProtocol** root)
    {
        EfiLoadedImageProtocol* loadedImage = null;
        EfiGuid loadedImageGuid = LoadedImageProtocolGuid;
        if (IsError(services->HandleProtocol(imageHandle, &loadedImageGuid, (void**)&loadedImage)) || loadedImage == null)
            return false;
        EfiSimpleFileSystemProtocol* fileSystem = null;
        EfiGuid fileSystemGuid = SimpleFileSystemProtocolGuid;
        if (IsError(services->HandleProtocol(loadedImage->DeviceHandle, &fileSystemGuid, (void**)&fileSystem)) ||
            fileSystem == null || fileSystem->OpenVolume == null) return false;
        return !IsError(fileSystem->OpenVolume(fileSystem, root)) && *root != null;
    }

    private static bool ReadBoundedFile(EfiBootServices* services, EfiFileProtocol* root,
        string path, nuint maximumBytes, void** buffer, nuint* bytes)
    {
        fixed (char* chars = path) return ReadBoundedFile(services, root, chars, maximumBytes, buffer, bytes);
    }

    private static bool ReadBoundedFile(EfiBootServices* services, EfiFileProtocol* root,
        char* path, nuint maximumBytes, void** buffer, nuint* bytes)
    {
        *buffer = null; *bytes = 0;
        if (services == null || root == null || path == null || maximumBytes == 0) return false;
        EfiFileProtocol* file = null;
        if (IsError(root->Open(root, &file, path, EfiFileModeRead, 0)) || file == null) return false;
        EfiGuid infoGuid = FileInfoGuid;
        nuint infoBytes = 0;
        ulong status = file->GetInfo(file, &infoGuid, &infoBytes, null);
        if (status != EfiBufferTooSmall || infoBytes < (nuint)sizeof(EfiFileInfo))
        { file->Close(file); return false; }
        void* info = null;
        status = services->AllocatePool(EfiLoaderData, infoBytes, &info);
        if (IsError(status) || info == null) { file->Close(file); return false; }
        status = file->GetInfo(file, &infoGuid, &infoBytes, info);
        ulong fileBytes = IsError(status) ? 0 : ((EfiFileInfo*)info)->FileSize;
        services->FreePool(info);
        if (IsError(status) || fileBytes == 0 || fileBytes > maximumBytes)
        { file->Close(file); return false; }
        nuint requested = (nuint)fileBytes;
        void* allocation = null;
        status = services->AllocatePool(EfiLoaderData, requested, &allocation);
        if (IsError(status) || allocation == null) { file->Close(file); return false; }
        nuint actual = requested;
        status = file->Read(file, &actual, allocation);
        file->Close(file);
        if (IsError(status) || actual != requested)
        { services->FreePool(allocation); return false; }
        *buffer = allocation; *bytes = requested;
        return true;
    }

    private static bool VerifyCatalogSignature(EfiBootServices* services, void* catalog, nuint catalogBytes,
        void* signature, nuint signatureBytes, void* certificate, nuint certificateBytes)
    {
        EfiPkcs7VerifyProtocol* protocol = null;
        EfiGuid guid = Pkcs7VerifyProtocolGuid;
        if (IsError(services->LocateProtocol(&guid, null, (void**)&protocol)) ||
            protocol == null || protocol->VerifyBuffer == null) return false;
        nuint listBytes = (nuint)sizeof(EfiSignatureListHeader) + 16U + certificateBytes;
        void* listAllocation = null;
        if (IsError(services->AllocatePool(EfiLoaderData, listBytes, &listAllocation)) || listAllocation == null)
            return false;
        ZeroMemory((byte*)listAllocation, listBytes);
        EfiSignatureListHeader* list = (EfiSignatureListHeader*)listAllocation;
        list->SignatureType = X509CertificateGuid;
        list->SignatureListSize = (uint)listBytes;
        list->SignatureHeaderSize = 0;
        list->SignatureSize = (uint)(16U + certificateBytes);
        *(EfiGuid*)((byte*)listAllocation + sizeof(EfiSignatureListHeader)) = DefenderCertificateOwnerGuid;
        CopyBytes((byte*)listAllocation + sizeof(EfiSignatureListHeader) + 16U,
            (byte*)certificate, certificateBytes);
        void** allowed = stackalloc void*[2]; allowed[0] = listAllocation; allowed[1] = null;
        nuint contentBytes = 0;
        ulong status = protocol->VerifyBuffer(protocol, signature, signatureBytes, catalog, catalogBytes,
            allowed, null, null, null, &contentBytes);
        services->FreePool(listAllocation);
        return !IsError(status);
    }

    private static bool CertificateIsPinned(byte* certificate, nuint bytes)
    {
        if (certificate == null || bytes == 0 || !FirmwareTrustPinsGenerated.EarlyMicrocodeRootConfigured)
            return false;
        byte* expected = stackalloc byte[32];
        byte* digest = stackalloc byte[32];
        FirmwareTrustPinsGenerated.CopyEarlyMicrocodeRootSha256(expected);
        Sha256(certificate, bytes, digest);
        bool matched = ConstantTimeEqual(digest, expected, 32);
        ZeroMemory(expected, 32);
        ZeroMemory(digest, 32);
        return matched;
    }

    private static bool ValidateCatalogLayout(byte* catalog, nuint catalogBytes,
        DefenderFirmwareCatalogHeader** headerResult)
    {
        *headerResult = null;
        if (catalog == null || catalogBytes < (nuint)sizeof(DefenderFirmwareCatalogHeader)) return false;
        DefenderFirmwareCatalogHeader* header = (DefenderFirmwareCatalogHeader*)catalog;
        if (header->Magic != FirmwareCatalogMagic || header->Version != FirmwareCatalogVersion ||
            header->HeaderBytes != sizeof(DefenderFirmwareCatalogHeader) ||
            header->EntryBytes != sizeof(DefenderFirmwareCatalogEntry) ||
            header->EntryCount == 0 || header->EntryCount > 4096 ||
            header->CatalogBytes != catalogBytes) return false;
        nuint entryBytes = (nuint)header->EntryCount * header->EntryBytes;
        if (entryBytes / header->EntryBytes != header->EntryCount ||
            header->HeaderBytes > catalogBytes || entryBytes != catalogBytes - header->HeaderBytes) return false;
        *headerResult = header;
        return true;
    }

    private static bool SelectCatalogEntry(byte* catalog, nuint catalogBytes, byte vendor,
        uint cpuSignature, uint platform, uint currentRevision, DefenderFirmwareCatalogEntry** selected)
    {
        *selected = null;
        DefenderFirmwareCatalogHeader* header = null;
        if (!ValidateCatalogLayout(catalog, catalogBytes, &header)) return false;
        DefenderFirmwareCatalogEntry* entries = (DefenderFirmwareCatalogEntry*)(catalog + header->HeaderBytes);
        uint bestRevision = currentRevision;
        for (uint i = 0; i < header->EntryCount; i++)
        {
            DefenderFirmwareCatalogEntry* entry = &entries[i];
            if (entry->Vendor != vendor || entry->CpuSignature != cpuSignature ||
                entry->Revision <= bestRevision || entry->PayloadBytes < 48 ||
                entry->PayloadBytes > MaximumEarlyMicrocodeBytes || entry->PathLength == 0 ||
                entry->PathLength >= 96 || !CatalogPathIsSafe(entry)) continue;
            if (vendor == FirmwareVendorIntel && (entry->PlatformMask & (1U << (int)platform)) == 0) continue;
            bestRevision = entry->Revision; *selected = entry;
        }
        return *selected != null;
    }

    private static bool CatalogPathIsSafe(DefenderFirmwareCatalogEntry* entry)
    {
        const string prefix = "\\EFI\\DEFENDER\\FIRMWARE\\";
        if (entry == null || entry->PathLength <= prefix.Length || entry->PathLength >= 96) return false;
        fixed (char* expected = prefix)
        {
            for (int i = 0; i < prefix.Length; i++)
                if (entry->Path[i] != (byte)expected[i]) return false;
        }
        for (int i = 0; i < entry->PathLength; i++)
        {
            byte value = entry->Path[i];
            if (value < 0x20 || value > 0x7E || value == (byte)'/' || value == (byte)':') return false;
            if (value == (byte)'.' && i + 1 < entry->PathLength && entry->Path[i + 1] == (byte)'.') return false;
        }
        return true;
    }

    private static bool DetectCpuIdentity(BootInfo* bootInfo, byte* vendor, uint* signature,
        uint* platform, uint* revision)
    {
        if (bootInfo->RuntimeThunkPage == 0 || bootInfo->ReadMsrThunk == 0 || bootInfo->WriteMsrThunk == 0)
            return false;
        delegate* unmanaged<uint, uint, uint*, void> cpuid =
            (delegate* unmanaged<uint, uint, uint*, void>)(bootInfo->RuntimeThunkPage + 0x6C0);
        delegate* unmanaged<uint, ulong> readMsr = (delegate* unmanaged<uint, ulong>)bootInfo->ReadMsrThunk;
        delegate* unmanaged<uint, ulong, void> writeMsr = (delegate* unmanaged<uint, ulong, void>)bootInfo->WriteMsrThunk;
        uint* registers = stackalloc uint[4]; cpuid(0, 0, registers);
        bool intel = registers[1] == 0x756E6547U && registers[3] == 0x49656E69U && registers[2] == 0x6C65746EU;
        bool amd = registers[1] == 0x68747541U && registers[3] == 0x69746E65U && registers[2] == 0x444D4163U;
        if (!intel && !amd) return false;
        cpuid(1, 0, registers); *signature = registers[0];
        if (intel)
        {
            *vendor = FirmwareVendorIntel; *platform = (uint)((readMsr(IntelPlatformIdMsr) >> 50) & 7UL);
            writeMsr(IntelBiosSignIdMsr, 0); cpuid(1, 0, registers);
            *revision = (uint)(readMsr(IntelBiosSignIdMsr) >> 32);
        }
        else
        {
            *vendor = FirmwareVendorAmd; *platform = 0; *revision = (uint)readMsr(AmdPatchLevelMsr);
        }
        return true;
    }

    // Stable v0.48 vendor boundary retained by later catalog-driven firmware loaders.
    // The payload has already been copied into boot-owned pages; this gate verifies
    // the staged state before the architecture-specific validation and MSR update.
    private static bool TryStageEarlyIntelMicrocode(BootInfo* bootInfo, uint requestedRevision)
    {
        if (bootInfo == null || bootInfo->EarlyMicrocodeVendor != FirmwareVendorIntel ||
            bootInfo->EarlyMicrocodeAddress == 0 || bootInfo->EarlyMicrocodeBytes < 48 ||
            bootInfo->EarlyMicrocodeRequestedRevision != requestedRevision)
        {
            if (bootInfo != null) bootInfo->EarlyMicrocodeStatus = EarlyMicrocodeRejected;
            return false;
        }
        return ApplyIntelMicrocode(bootInfo, requestedRevision);
    }

    private static bool TryStageEarlyAmdMicrocode(BootInfo* bootInfo, uint requestedRevision)
    {
        if (bootInfo == null || bootInfo->EarlyMicrocodeVendor != FirmwareVendorAmd ||
            bootInfo->EarlyMicrocodeAddress == 0 || bootInfo->EarlyMicrocodeBytes < 64 ||
            bootInfo->EarlyMicrocodeRequestedRevision != requestedRevision)
        {
            if (bootInfo != null) bootInfo->EarlyMicrocodeStatus = EarlyMicrocodeRejected;
            return false;
        }
        return ApplyAmdMicrocode(bootInfo, requestedRevision);
    }

    private static bool ApplyIntelMicrocode(BootInfo* bootInfo, uint requestedRevision)
    {
        byte* image = (byte*)bootInfo->EarlyMicrocodeAddress;
        uint headerVersion = ReadMicrocode32(image, 0); uint revision = ReadMicrocode32(image, 4);
        uint processorSignature = ReadMicrocode32(image, 12); uint loaderRevision = ReadMicrocode32(image, 20);
        uint processorFlags = ReadMicrocode32(image, 24); uint dataSize = ReadMicrocode32(image, 28);
        uint totalSize = ReadMicrocode32(image, 32); if (dataSize == 0) dataSize = 2000; if (totalSize == 0) totalSize = 2048;
        if (headerVersion != 1 || loaderRevision != 1 || processorSignature != bootInfo->EarlyMicrocodeCpuSignature ||
            revision != requestedRevision || totalSize > bootInfo->EarlyMicrocodeBytes || totalSize < 48 ||
            (ulong)dataSize + 48UL > totalSize || (totalSize & 15U) != 0 ||
            (processorFlags & (1U << (int)bootInfo->EarlyMicrocodePlatform)) == 0)
        { bootInfo->EarlyMicrocodeStatus = EarlyMicrocodeRejected; return false; }
        uint checksum = 0; for (uint offset = 0; offset < totalSize; offset += 4) checksum += ReadMicrocode32(image, (int)offset);
        if (checksum != 0) { bootInfo->EarlyMicrocodeStatus = EarlyMicrocodeRejected; return false; }
        if (revision <= bootInfo->EarlyMicrocodeRevisionBefore)
        { bootInfo->EarlyMicrocodeRevision = bootInfo->EarlyMicrocodeRevisionBefore; bootInfo->EarlyMicrocodeStatus = EarlyMicrocodeNotNewer; return false; }
        delegate* unmanaged<uint, uint, uint*, void> cpuid =
            (delegate* unmanaged<uint, uint, uint*, void>)(bootInfo->RuntimeThunkPage + 0x6C0);
        delegate* unmanaged<uint, ulong> readMsr = (delegate* unmanaged<uint, ulong>)bootInfo->ReadMsrThunk;
        delegate* unmanaged<uint, ulong, void> writeMsr = (delegate* unmanaged<uint, ulong, void>)bootInfo->WriteMsrThunk;
        uint* registers = stackalloc uint[4]; writeMsr(IntelBiosUpdateTriggerMsr, bootInfo->EarlyMicrocodeAddress + 48);
        writeMsr(IntelBiosSignIdMsr, 0); cpuid(1, 0, registers);
        uint observed = (uint)(readMsr(IntelBiosSignIdMsr) >> 32);
        bootInfo->EarlyMicrocodeRevision = observed; bootInfo->EarlyMicrocodeRevisionAfter = observed;
        bootInfo->EarlyMicrocodeStatus = observed == revision ? EarlyMicrocodeApplied : EarlyMicrocodeApplyFailed;
        return observed == revision;
    }

    private static bool ApplyAmdMicrocode(BootInfo* bootInfo, uint requestedRevision)
    {
        if (requestedRevision <= bootInfo->EarlyMicrocodeRevisionBefore || bootInfo->EarlyMicrocodeBytes < 64)
        { bootInfo->EarlyMicrocodeStatus = EarlyMicrocodeNotNewer; return false; }
        delegate* unmanaged<uint, ulong> readMsr = (delegate* unmanaged<uint, ulong>)bootInfo->ReadMsrThunk;
        delegate* unmanaged<uint, ulong, void> writeMsr = (delegate* unmanaged<uint, ulong, void>)bootInfo->WriteMsrThunk;
        writeMsr(AmdPatchLoaderMsr, bootInfo->EarlyMicrocodeAddress);
        uint observed = (uint)readMsr(AmdPatchLevelMsr);
        bootInfo->EarlyMicrocodeRevision = observed; bootInfo->EarlyMicrocodeRevisionAfter = observed;
        bootInfo->EarlyMicrocodeStatus = observed == requestedRevision ? EarlyMicrocodeApplied : EarlyMicrocodeApplyFailed;
        return observed == requestedRevision;
    }

    private static void MeasureFirmwareOutcome(EfiBootServices* services, BootInfo* bootInfo,
        byte* catalog, nuint catalogBytes, byte* payload, nuint payloadBytes)
    {
        EfiTcg2Protocol* tcg2 = null; EfiGuid guid = Tcg2ProtocolGuid;
        if (IsError(services->LocateProtocol(&guid, null, (void**)&tcg2)) || tcg2 == null ||
            tcg2->HashLogExtendEvent == null) { bootInfo->EarlyMicrocodeMeasured = 0; return; }
        EfiTcg2Event* firmwareEvent = stackalloc EfiTcg2Event[1]; *firmwareEvent = default;
        const string label = "Fusion OS early CPU microcode catalog and result";
        int labelBytes = 0; fixed (char* chars = label)
        {
            int count = *(int*)((byte*)chars - sizeof(int));
            while (labelBytes < count && labelBytes < 95) { firmwareEvent->Event[labelBytes] = (byte)chars[labelBytes]; labelBytes++; }
        }
        firmwareEvent->Size = (uint)(sizeof(uint) + sizeof(EfiTcg2EventHeader) + labelBytes + 1);
        firmwareEvent->Header.HeaderSize = (uint)sizeof(EfiTcg2EventHeader);
        firmwareEvent->Header.HeaderVersion = 1; firmwareEvent->Header.PcrIndex = 1;
        firmwareEvent->Header.EventType = 0x00000009U; // EV_CPU_MICROCODE
        ulong status = tcg2->HashLogExtendEvent(tcg2, 0, (ulong)catalog, catalogBytes, firmwareEvent);
        if (!IsError(status) && payload != null && payloadBytes != 0)
            status = tcg2->HashLogExtendEvent(tcg2, 0, (ulong)payload, payloadBytes, firmwareEvent);
        DefenderMicrocodeMeasurementRecord record = default;
        record.Magic = 0x314D4344U; // DCM1
        record.Version = 1; record.Vendor = bootInfo->EarlyMicrocodeVendor;
        record.Flags = (byte)bootInfo->EarlyMicrocodeFlags;
        record.CatalogGeneration = bootInfo->EarlyMicrocodeCatalogGeneration;
        record.CatalogVersion = bootInfo->EarlyMicrocodeCatalogVersion;
        record.CpuSignature = bootInfo->EarlyMicrocodeCpuSignature;
        record.Platform = bootInfo->EarlyMicrocodePlatform;
        record.RequestedRevision = bootInfo->EarlyMicrocodeRequestedRevision;
        record.RevisionBefore = bootInfo->EarlyMicrocodeRevisionBefore;
        record.RevisionAfter = bootInfo->EarlyMicrocodeRevisionAfter;
        record.Status = bootInfo->EarlyMicrocodeStatus;
        for (int i = 0; i < 32; i++) record.PayloadSha256[i] = bootInfo->EarlyMicrocodeDigest[i];
        if (!IsError(status))
            status = tcg2->HashLogExtendEvent(tcg2, 0, (ulong)&record, (ulong)sizeof(DefenderMicrocodeMeasurementRecord), firmwareEvent);
        bootInfo->EarlyMicrocodeMeasured = IsError(status) ? (byte)0 : (byte)1;
    }

    private static bool PayloadDigestMatches(byte* payload, nuint bytes, DefenderFirmwareCatalogEntry* entry)
    {
        byte* digest = stackalloc byte[32]; Sha256(payload, bytes, digest);
        return ConstantTimeEqual(digest, entry->Sha256, 32);
    }

    private static void Sha256(byte* data, nuint bytes, byte* digest)
    {
        DefenderBootSha256Context context = default; Sha256Initialize(&context); Sha256Update(&context, data, bytes); Sha256Finalize(&context, digest);
    }

    private static void Sha256Initialize(DefenderBootSha256Context* context)
    {
        uint* s = context->State; s[0]=0x6A09E667U;s[1]=0xBB67AE85U;s[2]=0x3C6EF372U;s[3]=0xA54FF53AU;
        s[4]=0x510E527FU;s[5]=0x9B05688CU;s[6]=0x1F83D9ABU;s[7]=0x5BE0CD19U;
    }

    private static void Sha256Update(DefenderBootSha256Context* context, byte* data, nuint length)
    {
        context->TotalBytes += length;
        for (nuint i=0;i<length;i++) { context->Buffer[context->BufferedBytes++] = data[i]; if (context->BufferedBytes==64) { Sha256Transform(context, context->Buffer); context->BufferedBytes=0; } }
    }

    private static void Sha256Finalize(DefenderBootSha256Context* context, byte* digest)
    {
        ulong bits = context->TotalBytes * 8UL; context->Buffer[context->BufferedBytes++] = 0x80;
        if (context->BufferedBytes > 56) { while (context->BufferedBytes < 64) context->Buffer[context->BufferedBytes++] = 0; Sha256Transform(context, context->Buffer); context->BufferedBytes=0; }
        while (context->BufferedBytes < 56) context->Buffer[context->BufferedBytes++] = 0;
        for (int i=7;i>=0;i--) context->Buffer[context->BufferedBytes++] = (byte)(bits >> (i*8));
        Sha256Transform(context, context->Buffer);
        for (int i=0;i<8;i++) { uint value=context->State[i]; digest[i*4]=(byte)(value>>24);digest[i*4+1]=(byte)(value>>16);digest[i*4+2]=(byte)(value>>8);digest[i*4+3]=(byte)value; }
    }

    private static void Sha256Transform(DefenderBootSha256Context* context, byte* block)
    {
        uint* w = stackalloc uint[64];
        for (int i=0;i<16;i++) w[i]=((uint)block[i*4]<<24)|((uint)block[i*4+1]<<16)|((uint)block[i*4+2]<<8)|block[i*4+3];
        for (int i=16;i<64;i++) { uint x=w[i-15],y=w[i-2]; uint s0=RotateRight(x,7)^RotateRight(x,18)^(x>>3); uint s1=RotateRight(y,17)^RotateRight(y,19)^(y>>10); w[i]=w[i-16]+s0+w[i-7]+s1; }
        uint* k=stackalloc uint[64]{
            0x428A2F98U,0x71374491U,0xB5C0FBCFU,0xE9B5DBA5U,0x3956C25BU,0x59F111F1U,0x923F82A4U,0xAB1C5ED5U,
            0xD807AA98U,0x12835B01U,0x243185BEU,0x550C7DC3U,0x72BE5D74U,0x80DEB1FEU,0x9BDC06A7U,0xC19BF174U,
            0xE49B69C1U,0xEFBE4786U,0x0FC19DC6U,0x240CA1CCU,0x2DE92C6FU,0x4A7484AAU,0x5CB0A9DCU,0x76F988DAU,
            0x983E5152U,0xA831C66DU,0xB00327C8U,0xBF597FC7U,0xC6E00BF3U,0xD5A79147U,0x06CA6351U,0x14292967U,
            0x27B70A85U,0x2E1B2138U,0x4D2C6DFCU,0x53380D13U,0x650A7354U,0x766A0ABBU,0x81C2C92EU,0x92722C85U,
            0xA2BFE8A1U,0xA81A664BU,0xC24B8B70U,0xC76C51A3U,0xD192E819U,0xD6990624U,0xF40E3585U,0x106AA070U,
            0x19A4C116U,0x1E376C08U,0x2748774CU,0x34B0BCB5U,0x391C0CB3U,0x4ED8AA4AU,0x5B9CCA4FU,0x682E6FF3U,
            0x748F82EEU,0x78A5636FU,0x84C87814U,0x8CC70208U,0x90BEFFFAU,0xA4506CEBU,0xBEF9A3F7U,0xC67178F2U};
        uint a=context->State[0],b=context->State[1],c=context->State[2],d=context->State[3],e=context->State[4],f=context->State[5],g=context->State[6],h=context->State[7];
        for(int i=0;i<64;i++){uint s1=RotateRight(e,6)^RotateRight(e,11)^RotateRight(e,25);uint ch=(e&f)^((~e)&g);uint t1=h+s1+ch+k[i]+w[i];uint s0=RotateRight(a,2)^RotateRight(a,13)^RotateRight(a,22);uint maj=(a&b)^(a&c)^(b&c);uint t2=s0+maj;h=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;}
        context->State[0]+=a;context->State[1]+=b;context->State[2]+=c;context->State[3]+=d;context->State[4]+=e;context->State[5]+=f;context->State[6]+=g;context->State[7]+=h;
    }

    private static uint RotateRight(uint value,int bits)=>(value>>bits)|(value<<(32-bits));
    private static bool ConstantTimeEqual(byte* left, byte* right, int bytes){int difference=0;for(int i=0;i<bytes;i++)difference|=left[i]^right[i];return difference==0;}
    private static void CopyBytes(byte* destination, byte* source, nuint bytes){for(nuint i=0;i<bytes;i++)destination[i]=source[i];}
    private static void FreePoolIfPresent(EfiBootServices* services, void* pointer){if(pointer!=null)services->FreePool(pointer);}
    private static uint ReadMicrocode32(byte* data, int offset)=>(uint)(data[offset]|(data[offset+1]<<8)|(data[offset+2]<<16)|(data[offset+3]<<24));
}
