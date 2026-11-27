using System.Runtime.InteropServices;

internal enum CertifiedInstallCheckpoint : byte
{
    None = 0,
    PreimageCaptured = 1,
    RollbackRecordActivated = 2,
    BackupGptWritten = 3,
    PrimaryGptWritten = 4,
    EfiFormatted = 5,
    RecoveryFormatted = 6,
    Ext4Formatted = 7,
    JournalCreated = 8,
    DirectoriesCreated = 9,
    PayloadVerified = 10,
    SlotAInstalled = 11,
    SlotBInstalled = 12,
    UefiInstalled = 13,
    RecoveryInstalled = 14,
    JournalReplayed = 15,
    FinalVerification = 16,
    CommitIntent = 17,
    Committed = 18
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Ext4InstallerProviderRegistration
{
    internal uint AbiVersion;
    internal uint StructureBytes;
    internal fixed byte ImageSha256[32];
    internal delegate* unmanaged<byte*, int, ulong*, uint*, bool> VerifySourceManifest;
    internal delegate* unmanaged<int, ulong, ulong, uint, bool> FormatExt4;
    internal delegate* unmanaged<int, ulong, ulong, uint, bool> FormatFat32;
    internal delegate* unmanaged<int, ulong, ulong, bool> CreateJournal;
    internal delegate* unmanaged<int, ulong, ulong, bool> ReplayJournal;
    internal delegate* unmanaged<int, ulong, ulong, byte*, int, bool> CreateDirectory;
    internal delegate* unmanaged<int, ulong, ulong, byte*, int, byte*, int, bool> CopyVerifiedExt4File;
    internal delegate* unmanaged<int, ulong, ulong, byte*, int, byte*, int, bool> VerifyExt4File;
    internal delegate* unmanaged<int, ulong, ulong, byte*, int, byte*, int, bool> CopyVerifiedFat32File;
    internal delegate* unmanaged<int, ulong, ulong, byte*, int, byte*, int, bool> VerifyFat32File;
    internal delegate* unmanaged<int, ulong, ulong, bool> Flush;
    internal delegate* unmanaged<int, ulong, ulong, bool> Check;
    internal delegate* unmanaged<int, ulong, ulong, byte*, int, bool> InstallUefiBootEntry;
}

// Companion ABI, separately versioned so legacy ext4 provider v3 layout stays
// unchanged. Callbacks must authenticate the complete signed payload inventory
// and verify the installed tree; merely unpacking a SQFS image is NOT enough.
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct FusionRuntimePayloadProviderRegistration
{
    internal uint AbiVersion;
    internal uint StructureBytes;
    internal fixed byte ParentProviderImageSha256[32];
    internal delegate* unmanaged<uint, byte*, int, byte*, int, ulong*, bool> VerifySignedSource;
    internal delegate* unmanaged<int, ulong, ulong, uint, byte*, int, byte*, int, bool> InstallTree;
    internal delegate* unmanaged<int, ulong, ulong, uint, byte*, int, byte*, int, bool> VerifyInstalledTree;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal unsafe struct InstallerRollbackRecord
{
    internal uint Magic;
    internal ushort Version;
    internal CertifiedInstallCheckpoint Checkpoint;
    internal byte Flags;
    internal ulong TargetDeviceId;
    internal ulong TargetSectors;
    internal ulong TransactionId;
    internal uint SectorSize;
    internal uint PreimageSectors;
    internal uint PreimageCrc32;
    internal uint RecordCrc32;
}

internal static unsafe class CertifiedExt4InstallerRuntime
{
    private const uint ProviderAbiVersion = 3;
    private const uint RollbackMagic = 0x52494244U; // DBIR
    private const int SectorSize = 512;
    private const int PrimaryPreimageSectors = 34;
    private const int BackupPreimageSectors = 33;
    private const int TotalPreimageSectors = PrimaryPreimageSectors + BackupPreimageSectors;
    private const int GptEntryCount = 128;
    private const int GptEntryBytes = 128;
    private const int GptArrayBytes = GptEntryCount * GptEntryBytes;
    private const int GptArraySectors = GptArrayBytes / SectorSize;
    private const string RollbackRecordPath = "CONFIG/INSTALL-GPT.ROLLBACK";
    private const string SourceManifest = "INSTALL/PAYLOAD.MANIFEST";
    private static Ext4InstallerProviderRegistration s_provider;
    private static bool s_providerActive;
    private static FusionRuntimePayloadProviderRegistration s_runtimeProvider;
    private static bool s_runtimeProviderActive;
    private static byte* s_preimage;
    private static InstallerRollbackRecord s_record;
    private static CertifiedInstallCheckpoint s_checkpoint;

    internal static bool ProviderActive => s_providerActive;
    internal static bool RuntimePayloadProviderActive => s_runtimeProviderActive;

    internal static bool RegisterRuntimePayloadProvider(FusionRuntimePayloadProviderRegistration* registration)
    {
        if (!s_providerActive || s_runtimeProviderActive || registration == null ||
            registration->AbiVersion != 1 ||
            registration->StructureBytes < sizeof(FusionRuntimePayloadProviderRegistration) ||
            registration->VerifySignedSource == null || registration->InstallTree == null ||
            registration->VerifyInstalledTree == null ||
            !HasNonZeroDigest(registration->ParentProviderImageSha256))
            return false;
        fixed (byte* digest = s_provider.ImageSha256)
            if (!ConstantTimeEqual(registration->ParentProviderImageSha256, digest, 32)) return false;
        s_runtimeProvider = *registration;
        s_runtimeProviderActive = true;
        return true;
    }

    internal static CertifiedInstallCheckpoint CurrentCheckpoint => s_checkpoint;
    internal static uint AbiVersion => ProviderAbiVersion;

    internal static bool RegisterProvider(Ext4InstallerProviderRegistration* registration,
        DefenderFileSystemProviderAttestation* attestation)
    {
        if (s_providerActive || registration == null || attestation == null || registration->AbiVersion != ProviderAbiVersion ||
            registration->StructureBytes < sizeof(Ext4InstallerProviderRegistration) ||
            registration->VerifySourceManifest == null || registration->FormatExt4 == null ||
            registration->FormatFat32 == null || registration->CreateJournal == null ||
            registration->ReplayJournal == null || registration->CreateDirectory == null ||
            registration->CopyVerifiedExt4File == null || registration->VerifyExt4File == null ||
            registration->CopyVerifiedFat32File == null || registration->VerifyFat32File == null ||
            registration->Flush == null || registration->Check == null ||
            registration->InstallUefiBootEntry == null) return false;
        if (attestation->FileSystem != DefenderWritableFileSystem.Ext4 ||
            attestation->SignatureTrusted == 0 || attestation->SandboxVerified == 0 ||
            attestation->PowerLossCertified == 0 || attestation->MalformedImageCertified == 0 ||
            attestation->InteroperabilityCertified == 0 || attestation->ProductionApproved == 0)
            return false;
        if (!HasNonZeroDigest(registration->ImageSha256) ||
            !ConstantTimeEqual(registration->ImageSha256, attestation->ImageSha256, 32) ||
            !WritableFileSystemProviderRuntime.ActivateProvider(attestation)) return false;
        s_provider = *registration;
        s_providerActive = true;
        return true;
    }

    internal static bool Execute(DefenderInstallerPlan* plan)
    {
        if (plan == null || !s_providerActive || !s_runtimeProviderActive ||
            plan->FileSystem != DefenderWritableFileSystem.Ext4 ||
            plan->TargetDeviceIndex < 0 || plan->TargetSectors < 16UL * 1024UL * 1024UL) return false;
        BlockDeviceSnapshot target = default;
        if (!BlockDeviceManager.GetSnapshot(plan->TargetDeviceIndex, &target) || target.DeviceId != plan->TargetDeviceId ||
            target.CapacitySectors != plan->TargetSectors || target.SectorSize != SectorSize ||
            (target.Capabilities & BlockDeviceCapabilities.Write) == 0 ||
            (target.Capabilities & BlockDeviceCapabilities.Flush) == 0) return false;
        if (!RecoverInterruptedInstall(plan->TargetDeviceIndex, plan->TargetDeviceId)) return false;

        byte* manifestPath = stackalloc byte[64];
        int manifestPathLength = Copy(manifestPath, 64, SourceManifest);
        ulong payloadBytes = 0; uint payloadCrc = 0;
        if (!s_provider.VerifySourceManifest(manifestPath, manifestPathLength, &payloadBytes, &payloadCrc) ||
            payloadBytes == 0) return false;
        uint runtimeFormat = DefenderInstallerRuntime.CompactRuntimeMedia ? 1U : 0U;
        byte* runtimeSource = stackalloc byte[96]; byte* runtimeCatalog = stackalloc byte[96];
        int runtimeSourceLength = Copy(runtimeSource, 96, runtimeFormat == 1U ?
            "INSTALL/PACKAGES/COMPAT-RUNTIME.SQFS" : "INSTALL");
        int runtimeCatalogLength = runtimeFormat == 1U ? Copy(runtimeCatalog, 96,
            "INSTALL/PACKAGES/COMPAT-RUNTIME.CATALOG.json") : 0;
        ulong expandedBytes = 0;
        // All of these checks run before the first destructive disk operation.
        // The provider MUST authenticate the CMS manifest, archive SHA-256,
        // catalog, file entries, and required uncompressed disk capacity.
        if (!s_runtimeProvider.VerifySignedSource(runtimeFormat, runtimeSource,
            runtimeSourceLength, runtimeCatalog, runtimeCatalogLength, &expandedBytes) ||
            expandedBytes == 0) return false;
        if (expandedBytes > payloadBytes) payloadBytes = expandedBytes;
        byte* targetName = stackalloc byte[32]; int targetNameLength = Copy(targetName, 32, "FUSION OS SYSTEM");
        if (!InstallTransactionRuntime.Begin(plan->TargetDeviceId, (byte)plan->FileSystem,
            targetName, targetNameLength, payloadBytes, payloadCrc)) return false;

        s_checkpoint = CertifiedInstallCheckpoint.None;
        if (!CapturePreimage(plan)) return Rollback(plan);
        if (!Checkpoint(CertifiedInstallCheckpoint.RollbackRecordActivated)) return Rollback(plan);
        ulong efiStart, efiLast, recoveryStart, recoveryLast, systemStart, systemLast;
        if (!ComputeLayout(plan, out efiStart, out efiLast, out recoveryStart, out recoveryLast,
            out systemStart, out systemLast)) return Rollback(plan);
        if (!WriteTransactionalGpt(plan, efiStart, efiLast, recoveryStart, recoveryLast, systemStart, systemLast) ||
            !InstallTransactionRuntime.Advance(DefenderInstallPhase.PartitionTablePrepared)) return Rollback(plan);

        if (!s_provider.FormatFat32(plan->TargetDeviceIndex, efiStart, efiLast - efiStart + 1, 4096) ||
            !s_provider.Flush(plan->TargetDeviceIndex, efiStart, efiLast - efiStart + 1) ||
            !Checkpoint(CertifiedInstallCheckpoint.EfiFormatted)) return Rollback(plan);
        if (!s_provider.FormatFat32(plan->TargetDeviceIndex, recoveryStart, recoveryLast - recoveryStart + 1, 4096) ||
            !s_provider.Flush(plan->TargetDeviceIndex, recoveryStart, recoveryLast - recoveryStart + 1) ||
            !Checkpoint(CertifiedInstallCheckpoint.RecoveryFormatted)) return Rollback(plan);
        if (!s_provider.FormatExt4(plan->TargetDeviceIndex, systemStart, systemLast - systemStart + 1, 4096) ||
            !s_provider.Flush(plan->TargetDeviceIndex, systemStart, systemLast - systemStart + 1) ||
            !Checkpoint(CertifiedInstallCheckpoint.Ext4Formatted) ||
            !InstallTransactionRuntime.Advance(DefenderInstallPhase.FileSystemPrepared)) return Rollback(plan);
        if (!s_provider.CreateJournal(plan->TargetDeviceIndex, systemStart, systemLast - systemStart + 1) ||
            !Checkpoint(CertifiedInstallCheckpoint.JournalCreated)) return Rollback(plan);
        if (!CreateDirectories(plan->TargetDeviceIndex, systemStart, systemLast) ||
            !Checkpoint(CertifiedInstallCheckpoint.DirectoriesCreated)) return Rollback(plan);
        // Install and re-hash *every* universal-runtime file, not just the
        // EFI/kernel launch files. No successful installation is possible if
        // this ABI is absent or any compressed entry fails integrity checking.
        if (!s_runtimeProvider.InstallTree(plan->TargetDeviceIndex, systemStart,
            systemLast - systemStart + 1, runtimeFormat, runtimeSource,
            runtimeSourceLength, runtimeCatalog, runtimeCatalogLength) ||
            !s_runtimeProvider.VerifyInstalledTree(plan->TargetDeviceIndex, systemStart,
            systemLast - systemStart + 1, runtimeFormat, runtimeSource,
            runtimeSourceLength, runtimeCatalog, runtimeCatalogLength) ||
            !s_provider.Flush(plan->TargetDeviceIndex, systemStart,
                systemLast - systemStart + 1) ||
            !Checkpoint(CertifiedInstallCheckpoint.PayloadVerified)) return Rollback(plan);
        if (!CopyVerifiedExt4(plan->TargetDeviceIndex, systemStart, systemLast, SourceManifest, "/system/PAYLOAD.MANIFEST") ||
            !InstallSlot(plan->TargetDeviceIndex, systemStart, systemLast, false) ||
            !Checkpoint(CertifiedInstallCheckpoint.SlotAInstalled)) return Rollback(plan);
        if (!InstallSlot(plan->TargetDeviceIndex, systemStart, systemLast, true) ||
            !Checkpoint(CertifiedInstallCheckpoint.SlotBInstalled) ||
            !InstallTransactionRuntime.Advance(DefenderInstallPhase.PayloadCopied)) return Rollback(plan);
        if (!InstallUefiPayload(plan->TargetDeviceIndex, efiStart, efiLast) ||
            !Checkpoint(CertifiedInstallCheckpoint.UefiInstalled) ||
            !InstallTransactionRuntime.Advance(DefenderInstallPhase.BootloaderInstalled)) return Rollback(plan);
        if (!InstallRecoveryPayload(plan->TargetDeviceIndex, recoveryStart, recoveryLast) ||
            !Checkpoint(CertifiedInstallCheckpoint.RecoveryInstalled)) return Rollback(plan);
        if (!s_provider.ReplayJournal(plan->TargetDeviceIndex, systemStart, systemLast - systemStart + 1) ||
            !Checkpoint(CertifiedInstallCheckpoint.JournalReplayed)) return Rollback(plan);
        if (!s_provider.Check(plan->TargetDeviceIndex, systemStart, systemLast - systemStart + 1) ||
            !VerifyInstalledPayload(plan->TargetDeviceIndex, systemStart, systemLast, efiStart, efiLast,
                recoveryStart, recoveryLast) ||
            !Checkpoint(CertifiedInstallCheckpoint.FinalVerification) ||
            !InstallTransactionRuntime.Advance(DefenderInstallPhase.Verified)) return Rollback(plan);
        if (!BlockDeviceManager.FlushDevice(plan->TargetDeviceIndex) ||
            !Checkpoint(CertifiedInstallCheckpoint.CommitIntent)) return Rollback(plan);
        if (!InstallTransactionRuntime.Commit()) return Rollback(plan);

        // The durable install journal is now committed. From this point onward the
        // preimage must never be restored, even if rollback-record cleanup fails.
        s_record.Flags |= 1;
        if (!PersistCheckpoint(CertifiedInstallCheckpoint.Committed))
        {
            s_checkpoint = CertifiedInstallCheckpoint.Committed;
            return false;
        }
        bool rollbackRemoved = DeleteRollbackRecord();
        bool journalRemoved = InstallTransactionRuntime.FinalizeCommittedCleanup();
        s_checkpoint = CertifiedInstallCheckpoint.Committed;
        return rollbackRemoved && journalRemoved;
    }

    internal static bool RecoverInterruptedInstall(int deviceIndex, ulong expectedDeviceId)
    {
        if (!InstallTransactionRuntime.Initialized && !InstallTransactionRuntime.Initialize()) return false;
        DefenderInstallJournal journal = default;
        bool hasJournal = InstallTransactionRuntime.TryGet(out journal);
        if (hasJournal && journal.TargetDiskIdentity != expectedDeviceId) return false;

        InstallerRollbackRecord record = default;
        byte* path = stackalloc byte[64]; int pathLength = Copy(path, 64, RollbackRecordPath);
        uint recordBytes, recordCluster; byte recordAttributes;
        bool recordExists = StorageStack.GetFileInfo(path, pathLength, out recordBytes, out recordCluster, out recordAttributes);
        if (!recordExists)
        {
            if (!hasJournal) return DeleteRollbackRecord(); // removes an inert stale preimage, if present
            if (journal.Phase == DefenderInstallPhase.Committed)
            {
                bool artifactsRemoved = DeleteRollbackRecord();
                return artifactsRemoved && InstallTransactionRuntime.FinalizeCommittedCleanup();
            }
            if (!InstallTransactionRuntime.CanClearWithoutDiskRollback()) return false;
            bool journalCleared = InstallTransactionRuntime.AbortAndClear();
            return journalCleared && DeleteRollbackRecord();
        }
        if (recordBytes != sizeof(InstallerRollbackRecord)) return false;
        int read;
        if (!StorageStack.ReadFile(path, pathLength, (byte*)&record, sizeof(InstallerRollbackRecord), out read) ||
            read != sizeof(InstallerRollbackRecord) || record.Magic != RollbackMagic || record.Version != 1 ||
            record.TargetDeviceId != expectedDeviceId || record.SectorSize != SectorSize ||
            record.PreimageSectors != TotalPreimageSectors) return false;
        uint savedCrc = record.RecordCrc32; record.RecordCrc32 = 0;
        if (Crc32((byte*)&record, sizeof(InstallerRollbackRecord)) != savedCrc) return false;
        if (hasJournal && (journal.TransactionId != record.TransactionId ||
            journal.TargetDiskIdentity != record.TargetDeviceId)) return false;
        BlockDeviceSnapshot target = default;
        if (!BlockDeviceManager.GetSnapshot(deviceIndex, &target) || target.DeviceId != expectedDeviceId ||
            target.SectorSize != SectorSize || target.CapacitySectors != record.TargetSectors) return false;

        if ((record.Flags & 1) != 0 || record.Checkpoint == CertifiedInstallCheckpoint.Committed)
        {
            if (hasJournal && journal.Phase != DefenderInstallPhase.Committed) return false;
            bool removed = DeleteRollbackRecord();
            bool journalRemoved = !hasJournal || InstallTransactionRuntime.FinalizeCommittedCleanup();
            return removed && journalRemoved;
        }
        if (record.Checkpoint == CertifiedInstallCheckpoint.CommitIntent)
        {
            // CommitIntent alone is not proof of commit. A durable Committed
            // install journal is required to preserve the installed image.
            if (!hasJournal) return false;
            if (journal.Phase == DefenderInstallPhase.Committed)
            {
                bool removed = DeleteRollbackRecord();
                bool journalRemoved = InstallTransactionRuntime.FinalizeCommittedCleanup();
                return removed && journalRemoved;
            }
        }
        s_record = record;
        if (!RestorePreimage(deviceIndex, target.CapacitySectors)) return false;
        // Clear the rollback-required transaction before deleting its evidence.
        // A crash after journal removal leaves a self-describing rollback record
        // that can safely replay; the reverse order would leave an ambiguous
        // journal with no GPT preimage record.
        bool transactionCleared = InstallTransactionRuntime.AbortAndClear();
        return transactionCleared && DeleteRollbackRecord();
    }

    private static bool CapturePreimage(DefenderInstallerPlan* plan)
    {
        int bytes = TotalPreimageSectors * SectorSize;
        if (s_preimage == null) s_preimage = (byte*)Kernel.AllocateKernelMemory((nuint)bytes, 16);
        if (s_preimage == null) return false;
        for (int sector = 0; sector < PrimaryPreimageSectors; sector++)
            if (!BlockDeviceManager.ReadSector(plan->TargetDeviceIndex, (ulong)sector, s_preimage + sector * SectorSize)) return false;
        ulong backupStart = plan->TargetSectors - BackupPreimageSectors;
        for (int sector = 0; sector < BackupPreimageSectors; sector++)
            if (!BlockDeviceManager.ReadSector(plan->TargetDeviceIndex, backupStart + (ulong)sector,
                s_preimage + (PrimaryPreimageSectors + sector) * SectorSize)) return false;
        s_record = default; s_record.Magic = RollbackMagic; s_record.Version = 1;
        s_record.Checkpoint = CertifiedInstallCheckpoint.PreimageCaptured;
        s_record.TargetDeviceId = plan->TargetDeviceId; s_record.TargetSectors = plan->TargetSectors;
        DefenderInstallJournal journal;
        if (!InstallTransactionRuntime.TryGet(out journal) || journal.TargetDiskIdentity != plan->TargetDeviceId) return false;
        s_record.TransactionId = journal.TransactionId;
        s_record.SectorSize = SectorSize; s_record.PreimageSectors = TotalPreimageSectors;
        s_record.PreimageCrc32 = Crc32(s_preimage, bytes); s_record.RecordCrc32 = 0;
        InstallerRollbackRecord record = s_record;
        record.RecordCrc32 = Crc32((byte*)&record, sizeof(InstallerRollbackRecord));
        s_record = record;
        // Persist the inert preimage first. The rollback record is the activation
        // point; a crash before it is written leaves only a harmless stale image.
        byte* imagePath = stackalloc byte[64]; int imageLength = Copy(imagePath, 64, "CONFIG/INSTALL-GPT.PREIMAGE");
        if (!Fat32FileSystem.EnsureSystemFile(imagePath, imageLength, s_preimage, bytes)) return false;
        byte* path = stackalloc byte[64]; int pathLength = Copy(path, 64, RollbackRecordPath);
        return Fat32FileSystem.EnsureSystemFile(path, pathLength, (byte*)&record, sizeof(InstallerRollbackRecord));
    }

    private static bool WriteTransactionalGpt(DefenderInstallerPlan* plan, ulong efiStart, ulong efiLast,
        ulong recoveryStart, ulong recoveryLast, ulong systemStart, ulong systemLast)
    {
        byte* entries = (byte*)Kernel.AllocateKernelMemory(GptArrayBytes, 16);
        if (entries == null) return false;
        Zero(entries, GptArrayBytes);
        WritePartition(entries, 0, PartitionType.EfiSystem, efiStart, efiLast, "FUSION OS EFI", plan->TargetDeviceId ^ 0x454649UL);
        WritePartition(entries, 1, PartitionType.DefenderRecovery, recoveryStart, recoveryLast, "FUSION OS RECOVERY", plan->TargetDeviceId ^ 0x524543UL);
        WritePartition(entries, 2, PartitionType.LinuxFileSystem, systemStart, systemLast, "FUSION OS SYSTEM", plan->TargetDeviceId ^ 0x535953UL);
        uint entriesCrc = Crc32(entries, GptArrayBytes);
        byte* primary = stackalloc byte[SectorSize]; byte* backup = stackalloc byte[SectorSize];
        BuildGptHeader(primary, 1, plan->TargetSectors - 1, 34, plan->TargetSectors - 34,
            plan->TargetDeviceId, 2, entriesCrc);
        BuildGptHeader(backup, plan->TargetSectors - 1, 1, 34, plan->TargetSectors - 34,
            plan->TargetDeviceId, plan->TargetSectors - 33, entriesCrc);
        bool ok = WriteSectors(plan->TargetDeviceIndex, plan->TargetSectors - 33, entries, GptArraySectors) &&
            BlockDeviceManager.FlushDevice(plan->TargetDeviceIndex) &&
            BlockDeviceManager.WriteSector(plan->TargetDeviceIndex, plan->TargetSectors - 1, backup) &&
            BlockDeviceManager.FlushDevice(plan->TargetDeviceIndex) &&
            Checkpoint(CertifiedInstallCheckpoint.BackupGptWritten) &&
            WriteProtectiveMbr(plan->TargetDeviceIndex, plan->TargetSectors) &&
            WriteSectors(plan->TargetDeviceIndex, 2, entries, GptArraySectors) &&
            BlockDeviceManager.FlushDevice(plan->TargetDeviceIndex) &&
            BlockDeviceManager.WriteSector(plan->TargetDeviceIndex, 1, primary) &&
            BlockDeviceManager.FlushDevice(plan->TargetDeviceIndex) &&
            Checkpoint(CertifiedInstallCheckpoint.PrimaryGptWritten);
        Kernel.FreeKernelMemory(entries);
        return ok;
    }

    private static bool ComputeLayout(DefenderInstallerPlan* plan, out ulong efiStart, out ulong efiLast,
        out ulong recoveryStart, out ulong recoveryLast, out ulong systemStart, out ulong systemLast)
    {
        efiStart = efiLast = recoveryStart = recoveryLast = systemStart = systemLast = 0;
        if (plan == null || plan->EfiSectors < 65536 || plan->RecoverySectors < 131072 ||
            plan->TargetSectors <= 34 || plan->EfiSectors > plan->TargetSectors - 2048) return false;
        efiStart = 2048; efiLast = efiStart + plan->EfiSectors - 1;
        if (!TryAlignUp(efiLast + 1, 2048, out recoveryStart) || recoveryStart >= plan->TargetSectors ||
            plan->RecoverySectors > plan->TargetSectors - recoveryStart) return false;
        recoveryLast = recoveryStart + plan->RecoverySectors - 1;
        if (recoveryLast == ulong.MaxValue || !TryAlignUp(recoveryLast + 1, 2048, out systemStart) ||
            systemStart >= plan->TargetSectors - 34) return false;
        systemLast = plan->TargetSectors - 34;
        return systemLast - systemStart + 1 >= 8UL * 1024UL * 1024UL;
    }

    private static bool CreateDirectories(int device, ulong start, ulong last)
    {
        return CreateDirectory(device, start, last, "/boot") &&
            CreateDirectory(device, start, last, "/boot/slot-a") &&
            CreateDirectory(device, start, last, "/boot/slot-b") &&
            CreateDirectory(device, start, last, "/system") &&
            CreateDirectory(device, start, last, "/system/bin") &&
            CreateDirectory(device, start, last, "/system/lib") &&
            CreateDirectory(device, start, last, "/system/drivers") &&
            CreateDirectory(device, start, last, "/users") &&
            CreateDirectory(device, start, last, "/recovery") &&
            CreateDirectory(device, start, last, "/var") &&
            CreateDirectory(device, start, last, "/var/log") &&
            CreateDirectory(device, start, last, "/lost+found") &&
            s_provider.Flush(device, start, last - start + 1);
    }

    private static bool CreateDirectory(int device, ulong start, ulong last, string value)
    {
        byte* path = stackalloc byte[64]; int length = Copy(path, 64, value);
        return s_provider.CreateDirectory(device, start, last - start + 1, path, length);
    }


    private static bool InstallSlot(int device, ulong start, ulong last, bool slotB)
    {
        return CopyVerifiedExt4(device, start, last, "INSTALL/DefenderKernel.dki",
            slotB ? "/boot/slot-b/DefenderKernel.dki" : "/boot/slot-a/DefenderKernel.dki") &&
            CopyVerifiedExt4(device, start, last, SourceManifest,
            slotB ? "/boot/slot-b/PAYLOAD.MANIFEST" : "/boot/slot-a/PAYLOAD.MANIFEST");
    }

    private static bool InstallUefiPayload(int device, ulong start, ulong last)
    {
        if (!CopyVerifiedFat32(device, start, last, "INSTALL/BOOTX64.EFI", "/EFI/BOOT/BOOTX64.EFI") ||
            !CopyVerifiedFat32(device, start, last, "INSTALL/DefenderBoot.efi", "/EFI/DEFENDER/DefenderBoot.efi") ||
            !CopyVerifiedFat32(device, start, last, "INSTALL/DefenderKernel.dki", "/EFI/DEFENDER/SLOT-A/DefenderKernel.dki") ||
            !CopyVerifiedFat32(device, start, last, "INSTALL/DefenderKernel.dki", "/EFI/DEFENDER/SLOT-B/DefenderKernel.dki") ||
            !CopyVerifiedFat32(device, start, last, "INSTALL/BOOT.CFG", "/EFI/DEFENDER/BOOT.CFG")) return false;
        byte* loaderPath = stackalloc byte[64]; int loaderLength = Copy(loaderPath, 64, "\\EFI\\BOOT\\BOOTX64.EFI");
        return s_provider.InstallUefiBootEntry(device, start, last - start + 1, loaderPath, loaderLength);
    }

    private static bool InstallRecoveryPayload(int device, ulong start, ulong last)
    {
        return CopyVerifiedFat32(device, start, last, "INSTALL/RECOVERY/DefenderKernel.dki", "/EFI/DEFENDER/RECOVERY/DefenderKernel.dki") &&
            CopyVerifiedFat32(device, start, last, "INSTALL/RECOVERY/RECOVERY.MANIFEST", "/EFI/DEFENDER/RECOVERY/RECOVERY.MANIFEST");
    }

    private static bool VerifyInstalledPayload(int device, ulong systemStart, ulong systemLast,
        ulong efiStart, ulong efiLast, ulong recoveryStart, ulong recoveryLast)
    {
        return VerifyExt4(device, systemStart, systemLast, "/boot/slot-a/DefenderKernel.dki", "INSTALL/DefenderKernel.dki") &&
            VerifyExt4(device, systemStart, systemLast, "/boot/slot-b/DefenderKernel.dki", "INSTALL/DefenderKernel.dki") &&
            VerifyExt4(device, systemStart, systemLast, "/system/PAYLOAD.MANIFEST", SourceManifest) &&
            VerifyFat32(device, efiStart, efiLast, "/EFI/BOOT/BOOTX64.EFI", "INSTALL/BOOTX64.EFI") &&
            VerifyFat32(device, efiStart, efiLast, "/EFI/DEFENDER/DefenderBoot.efi", "INSTALL/DefenderBoot.efi") &&
            VerifyFat32(device, efiStart, efiLast, "/EFI/DEFENDER/SLOT-A/DefenderKernel.dki", "INSTALL/DefenderKernel.dki") &&
            VerifyFat32(device, efiStart, efiLast, "/EFI/DEFENDER/SLOT-B/DefenderKernel.dki", "INSTALL/DefenderKernel.dki") &&
            VerifyFat32(device, efiStart, efiLast, "/EFI/DEFENDER/BOOT.CFG", "INSTALL/BOOT.CFG") &&
            VerifyFat32(device, recoveryStart, recoveryLast, "/EFI/DEFENDER/RECOVERY/DefenderKernel.dki",
                "INSTALL/RECOVERY/DefenderKernel.dki") &&
            VerifyFat32(device, recoveryStart, recoveryLast, "/EFI/DEFENDER/RECOVERY/RECOVERY.MANIFEST",
                "INSTALL/RECOVERY/RECOVERY.MANIFEST");
    }

    private static bool CopyVerifiedExt4(int device, ulong start, ulong last, string source, string destination)
    {
        byte* sourcePath = stackalloc byte[128]; byte* destinationPath = stackalloc byte[128];
        int sourceLength = Copy(sourcePath, 128, source); int destinationLength = Copy(destinationPath, 128, destination);
        return s_provider.CopyVerifiedExt4File(device, start, last - start + 1, sourcePath, sourceLength,
            destinationPath, destinationLength);
    }

    private static bool CopyVerifiedFat32(int device, ulong start, ulong last, string source, string destination)
    {
        byte* sourcePath = stackalloc byte[128]; byte* destinationPath = stackalloc byte[128];
        int sourceLength = Copy(sourcePath, 128, source); int destinationLength = Copy(destinationPath, 128, destination);
        return s_provider.CopyVerifiedFat32File(device, start, last - start + 1, sourcePath, sourceLength,
            destinationPath, destinationLength);
    }

    private static bool VerifyExt4(int device, ulong start, ulong last, string destination, string source)
    {
        byte* destinationPath = stackalloc byte[128]; byte* sourcePath = stackalloc byte[128];
        int destinationLength = Copy(destinationPath, 128, destination); int sourceLength = Copy(sourcePath, 128, source);
        return s_provider.VerifyExt4File(device, start, last - start + 1, destinationPath, destinationLength,
            sourcePath, sourceLength);
    }

    private static bool VerifyFat32(int device, ulong start, ulong last, string destination, string source)
    {
        byte* destinationPath = stackalloc byte[128]; byte* sourcePath = stackalloc byte[128];
        int destinationLength = Copy(destinationPath, 128, destination); int sourceLength = Copy(sourcePath, 128, source);
        return s_provider.VerifyFat32File(device, start, last - start + 1, destinationPath, destinationLength,
            sourcePath, sourceLength);
    }

    private static bool Checkpoint(CertifiedInstallCheckpoint checkpoint)
    {
        bool persisted = PersistCheckpoint(checkpoint);
        return persisted;
    }

    private static bool PersistCheckpoint(CertifiedInstallCheckpoint checkpoint)
    {
        s_checkpoint = checkpoint;
        InstallerRollbackRecord record = s_record;
        record.Checkpoint = checkpoint;
        record.RecordCrc32 = 0;
        record.RecordCrc32 = Crc32((byte*)&record, sizeof(InstallerRollbackRecord));
        s_record = record;
        byte* path = stackalloc byte[64]; int pathLength = Copy(path, 64, RollbackRecordPath);
        return Fat32FileSystem.EnsureSystemFile(path, pathLength, (byte*)&record, sizeof(InstallerRollbackRecord));
    }

    private static bool Rollback(DefenderInstallerPlan* plan)
    {
        if ((s_record.Flags & 1) != 0 || s_record.Checkpoint == CertifiedInstallCheckpoint.Committed)
            return false;
        InstallTransactionRuntime.MarkRollbackRequired();
        if (RestorePreimage(plan->TargetDeviceIndex, plan->TargetSectors) &&
            InstallTransactionRuntime.AbortAndClear())
            DeleteRollbackRecord();
        return false;
    }

    private static bool RestorePreimage(int device, ulong sectors)
    {
        if (s_preimage == null || Crc32(s_preimage, TotalPreimageSectors * SectorSize) != s_record.PreimageCrc32)
        {
            byte* imagePath = stackalloc byte[64]; int imageLength = Copy(imagePath, 64, "CONFIG/INSTALL-GPT.PREIMAGE");
            int read;
            if (s_preimage == null) s_preimage = (byte*)Kernel.AllocateKernelMemory(TotalPreimageSectors * SectorSize, 16);
            if (s_preimage == null || !StorageStack.ReadFile(imagePath, imageLength, s_preimage,
                TotalPreimageSectors * SectorSize, out read) || read != TotalPreimageSectors * SectorSize ||
                Crc32(s_preimage, TotalPreimageSectors * SectorSize) != s_record.PreimageCrc32) return false;
        }
        if (sectors != s_record.TargetSectors || sectors < BackupPreimageSectors) return false;
        ulong backupStart = sectors - BackupPreimageSectors;
        for (int sector = 0; sector < BackupPreimageSectors; sector++)
            if (!BlockDeviceManager.WriteSector(device, backupStart + (ulong)sector,
                s_preimage + (PrimaryPreimageSectors + sector) * SectorSize)) return false;
        if (!BlockDeviceManager.FlushDevice(device)) return false;
        for (int sector = 0; sector < PrimaryPreimageSectors; sector++)
            if (!BlockDeviceManager.WriteSector(device, (ulong)sector, s_preimage + sector * SectorSize)) return false;
        return BlockDeviceManager.FlushDevice(device);
    }

    private static bool DeleteRollbackRecord()
    {
        byte* path = stackalloc byte[64]; int length = Copy(path, 64, RollbackRecordPath);
        bool record = DeleteIfPresent(path, length);
        length = Copy(path, 64, "CONFIG/INSTALL-GPT.PREIMAGE");
        bool image = DeleteIfPresent(path, length);
        return record && image;
    }

    private static bool DeleteIfPresent(byte* path, int length)
    {
        uint bytes, cluster; byte attributes;
        if (!StorageStack.GetFileInfo(path, length, out bytes, out cluster, out attributes)) return true;
        return Fat32FileSystem.DeleteSystemPath(path, length, (attributes & 0x10) != 0);
    }

    private static bool WriteProtectiveMbr(int device, ulong sectors)
    {
        byte* mbr = stackalloc byte[SectorSize]; Zero(mbr, SectorSize);
        mbr[446 + 4] = 0xEE; Write32(mbr + 446 + 8, 1);
        Write32(mbr + 446 + 12, sectors > 0xFFFFFFFFUL ? 0xFFFFFFFFU : (uint)(sectors - 1));
        mbr[510] = 0x55; mbr[511] = 0xAA;
        return BlockDeviceManager.WriteSector(device, 0, mbr);
    }

    private static bool WriteSectors(int device, ulong start, byte* data, int sectors)
    {
        for (int i = 0; i < sectors; i++)
            if (!BlockDeviceManager.WriteSector(device, start + (ulong)i, data + i * SectorSize)) return false;
        return true;
    }

    private static void BuildGptHeader(byte* header, ulong current, ulong alternate, ulong firstUsable,
        ulong lastUsable, ulong diskIdentity, ulong entriesLba, uint entriesCrc)
    {
        Zero(header, SectorSize); Write64(header, 0x5452415020494645UL); Write32(header + 8, 0x00010000);
        Write32(header + 12, 92); Write64(header + 24, current); Write64(header + 32, alternate);
        Write64(header + 40, firstUsable); Write64(header + 48, lastUsable);
        Write64(header + 56, diskIdentity); Write64(header + 64, diskIdentity ^ 0xA5A55A5AF0F00F0FUL);
        Write64(header + 72, entriesLba); Write32(header + 80, GptEntryCount); Write32(header + 84, GptEntryBytes);
        Write32(header + 88, entriesCrc); Write32(header + 16, 0); Write32(header + 16, Crc32(header, 92));
    }

    private enum PartitionType : byte { EfiSystem, LinuxFileSystem, DefenderRecovery }

    private static void WritePartition(byte* entries, int index, PartitionType type, ulong first, ulong last,
        string name, ulong unique)
    {
        byte* entry = entries + index * GptEntryBytes;
        WritePartitionType(entry, type);
        Write64(entry + 16, unique); Write64(entry + 24, unique ^ 0xC35A7E19D4B28F61UL);
        Write64(entry + 32, first); Write64(entry + 40, last);
        fixed (char* chars = name)
        {
            int length = *(int*)((byte*)chars - sizeof(int)); if (length > 36) length = 36;
            for (int i = 0; i < length; i++) { entry[56 + i * 2] = (byte)chars[i]; entry[57 + i * 2] = (byte)(chars[i] >> 8); }
        }
    }

    private static void WritePartitionType(byte* entry, PartitionType type)
    {
        if (type == PartitionType.EfiSystem)
        {
            entry[0]=0x28;entry[1]=0x73;entry[2]=0x2A;entry[3]=0xC1;entry[4]=0x1F;entry[5]=0xF8;entry[6]=0xD2;entry[7]=0x11;
            entry[8]=0xBA;entry[9]=0x4B;entry[10]=0x00;entry[11]=0xA0;entry[12]=0xC9;entry[13]=0x3E;entry[14]=0xC9;entry[15]=0x3B;
        }
        else if (type == PartitionType.LinuxFileSystem)
        {
            entry[0]=0xAF;entry[1]=0x3D;entry[2]=0xC6;entry[3]=0x0F;entry[4]=0x83;entry[5]=0x84;entry[6]=0x72;entry[7]=0x47;
            entry[8]=0x8E;entry[9]=0x79;entry[10]=0x3D;entry[11]=0x69;entry[12]=0xD8;entry[13]=0x47;entry[14]=0x7D;entry[15]=0xE4;
        }
        else
        {
            entry[0]=0xF2;entry[1]=0x6A;entry[2]=0x9D;entry[3]=0x44;entry[4]=0xE8;entry[5]=0x5A;entry[6]=0x4D;entry[7]=0x48;
            entry[8]=0xA6;entry[9]=0xB4;entry[10]=0x5F;entry[11]=0xD7;entry[12]=0x3A;entry[13]=0x9E;entry[14]=0xC1;entry[15]=0x77;
        }
    }

    private static uint Crc32(byte* data, int length){uint crc=0xFFFFFFFFU;for(int i=0;i<length;i++){crc^=data[i];for(int bit=0;bit<8;bit++)crc=(crc>>1)^(0xEDB88320U&(uint)-(int)(crc&1));}return ~crc;}
    private static bool ConstantTimeEqual(byte* a,byte* b,int length){int d=0;for(int i=0;i<length;i++)d|=a[i]^b[i];return d==0;}
    private static bool TryAlignUp(ulong value, ulong alignment, out ulong aligned)
    {
        aligned = 0;
        if (alignment == 0 || (alignment & (alignment - 1)) != 0 || value > ulong.MaxValue - (alignment - 1)) return false;
        aligned = (value + alignment - 1) & ~(alignment - 1);
        return true;
    }
    private static bool HasNonZeroDigest(byte* digest){for(int i=0;i<32;i++)if(digest[i]!=0)return true;return false;}
    private static void Zero(byte* data,int bytes){for(int i=0;i<bytes;i++)data[i]=0;}
    private static void Write32(byte* data,uint value){data[0]=(byte)value;data[1]=(byte)(value>>8);data[2]=(byte)(value>>16);data[3]=(byte)(value>>24);}
    private static void Write64(byte* data,ulong value){Write32(data,(uint)value);Write32(data+4,(uint)(value>>32));}
    private static int Copy(byte* destination,int capacity,string value){int position=0;fixed(char* chars=value){int length=*(int*)((byte*)chars-sizeof(int));while(position<length&&position<capacity-1){destination[position]=(byte)chars[position];position++;}}destination[position]=0;return position;}
}
