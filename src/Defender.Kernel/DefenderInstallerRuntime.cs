using System.Runtime.InteropServices;

internal enum DefenderInstallerStage : byte
{
    Welcome = 0,
    Keyboard = 1,
    DateTime = 2,
    Account = 3,
    Disk = 4,
    FileSystem = 5,
    Summary = 6,
    Installing = 7,
    Complete = 8,
    Failed = 9
}

internal enum DefenderKeyboardLayout : byte
{
    UnitedStates = 0,
    UnitedKingdom = 1,
    Spanish = 2,
    French = 3,
    German = 4,
    Italian = 5,
    PortugueseBrazil = 6,
    Japanese = 7
}

internal enum DefenderTimeZone : byte
{
    Utc = 0,
    AmericaNewYork = 1,
    AmericaChicago = 2,
    AmericaDenver = 3,
    AmericaLosAngeles = 4,
    AmericaAnchorage = 5,
    PacificHonolulu = 6,
    EuropeLondon = 7,
    EuropeParis = 8,
    EuropeBerlin = 9,
    AsiaDubai = 10,
    AsiaKolkata = 11,
    AsiaTokyo = 12,
    AsiaSingapore = 13,
    AustraliaSydney = 14,
    PacificAuckland = 15
}

internal enum DefenderInstallerResult : byte
{
    None = 0,
    Ready = 1,
    InvalidAccount = 2,
    NoTargetDisk = 3,
    TargetIsBootDisk = 4,
    TargetReadOnly = 5,
    TargetTooSmall = 6,
    ProviderUnavailable = 7,
    SourceMediaUnavailable = 8,
    DestructiveConfirmationRequired = 9,
    InstallationEngineNotCertified = 10,
    Completed = 11
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderInstallerPlan
{
    internal DefenderInstallerStage Stage;
    internal DefenderInstallerResult Result;
    internal DefenderKeyboardLayout Keyboard;
    internal DefenderTimeZone TimeZone;
    internal DefenderWritableFileSystem FileSystem;
    internal ushort Year;
    internal byte Month;
    internal byte Day;
    internal byte Hour;
    internal byte Minute;
    internal byte TimeFromRtc;
    internal int TargetDeviceIndex;
    internal ulong TargetDeviceId;
    internal ulong TargetSectors;
    internal ulong EfiSectors;
    internal ulong RecoverySectors;
    internal ulong SystemSectors;
    internal byte EraseConfirmed;
    internal byte LegacyBiosCompatibility;
    internal byte InstallMediaReady;
    internal byte Reserved;
    internal fixed byte UserName[32];
    internal fixed byte DisplayName[48];
    internal fixed byte Password[64];
}

/// <summary>
/// A bounded installer workflow modeled after the clear, progressive recovery
/// experience used by modern desktop operating systems. It deliberately separates
/// planning from destructive execution. v0.46 provides a complete disk/account/
/// locale plan and boot-media layout; destructive ext4/NTFS/APFS writes remain
/// unavailable until their isolated providers are certified.
/// </summary>
internal static unsafe class DefenderInstallerRuntime
{
    private const ulong MinimumInstallSectors = 16UL * 1024UL * 1024UL; // 8 GiB at 512 bytes
    private const ulong EfiPartitionSectors = 1024UL * 1024UL;          // 512 MiB
    private const ulong RecoveryPartitionSectors = 2UL * 1024UL * 1024UL; // 1 GiB
    private static DefenderInstallerPlan s_plan;
    private static bool s_initialized;
    private static bool s_compactRuntimeMedia;

    internal static DefenderInstallerStage Stage => s_plan.Stage;
    internal static DefenderInstallerResult Result => s_plan.Result;
    internal static DefenderWritableFileSystem FileSystem => s_plan.FileSystem;
    internal static int TargetDeviceIndex => s_plan.TargetDeviceIndex;
    internal static DefenderKeyboardLayout Keyboard => s_plan.Keyboard;
    internal static DefenderTimeZone TimeZone => s_plan.TimeZone;
    internal static int Year => s_plan.Year;
    internal static int Month => s_plan.Month;
    internal static int Day => s_plan.Day;
    internal static int Hour => s_plan.Hour;
    internal static int Minute => s_plan.Minute;
    internal static bool TimeFromRtc => s_plan.TimeFromRtc != 0;
    internal static bool Initialized => s_initialized;
    internal static bool EraseConfirmed => s_plan.EraseConfirmed != 0;
    internal static bool LegacyBiosCompatibility => s_plan.LegacyBiosCompatibility != 0;
    internal static bool InstallMediaReady => s_plan.InstallMediaReady != 0;
    internal static bool CompactRuntimeMedia => s_compactRuntimeMedia;
    internal static bool RuntimeInstallProviderReady => CertifiedExt4InstallerRuntime.RuntimePayloadProviderActive;

    internal static ulong TargetSectors => s_plan.TargetSectors;
    internal static ulong EfiSectors => s_plan.EfiSectors;
    internal static ulong RecoverySectors => s_plan.RecoverySectors;
    internal static ulong SystemSectors => s_plan.SystemSectors;

    internal static bool Initialize()
    {
        if (!WritableFileSystemProviderRuntime.Initialized && !WritableFileSystemProviderRuntime.Initialize())
            return false;
        s_plan = default;
        s_compactRuntimeMedia = false;
        s_plan.Stage = DefenderInstallerStage.Welcome;
        s_plan.Result = DefenderInstallerResult.None;
        s_plan.Keyboard = DefenderKeyboardLayout.UnitedStates;
        s_plan.TimeZone = DefenderTimeZone.AmericaNewYork;
        if (RtcClock.Read(out int year, out int month, out int day, out int hour,
            out int minute, out int second))
        {
            SetDateTime(year, month, day, hour, minute, true);
        }
        else
        {
            SetDateTime(2026, 1, 1, 0, 0, false);
        }
        s_plan.FileSystem = DefenderWritableFileSystem.Fat32;
        s_plan.TargetDeviceIndex = FindBestTargetDisk();
        RefreshTargetSnapshot();
        ProbeInstallMedia();
        s_initialized = true;
        return true;
    }

    internal static void Reset()
    {
        Initialize();
    }

    internal static bool Next()
    {
        if (!s_initialized && !Initialize()) return false;
        if (s_plan.Stage >= DefenderInstallerStage.Summary) return false;
        s_plan.Stage = (DefenderInstallerStage)((byte)s_plan.Stage + 1);
        return true;
    }

    internal static bool Back()
    {
        if (!s_initialized || s_plan.Stage == DefenderInstallerStage.Welcome ||
            s_plan.Stage >= DefenderInstallerStage.Installing) return false;
        s_plan.Stage = (DefenderInstallerStage)((byte)s_plan.Stage - 1);
        return true;
    }

    internal static bool SetKeyboard(DefenderKeyboardLayout layout)
    {
        if ((byte)layout > (byte)DefenderKeyboardLayout.Japanese) return false;
        s_plan.Keyboard = layout;
        Kernel.DesktopSettings.SetKeyboardLayout(layout);
        return true;
    }

    internal static bool SetTimeZone(DefenderTimeZone zone)
    {
        if ((byte)zone > (byte)DefenderTimeZone.PacificAuckland) return false;
        s_plan.TimeZone = zone;
        Kernel.DesktopSettings.SetTimeZone(zone);
        return true;
    }

    internal static bool SetDateTime(int year, int month, int day, int hour, int minute, bool fromRtc = false)
    {
        if (year < 2000 || year > 2099 || month < 1 || month > 12 ||
            day < 1 || day > DaysInMonth(year, month) || hour < 0 || hour > 23 ||
            minute < 0 || minute > 59) return false;
        s_plan.Year = (ushort)year;
        s_plan.Month = (byte)month;
        s_plan.Day = (byte)day;
        s_plan.Hour = (byte)hour;
        s_plan.Minute = (byte)minute;
        s_plan.TimeFromRtc = fromRtc ? (byte)1 : (byte)0;
        return true;
    }

    internal static bool CycleDate(int deltaDays)
    {
        if (deltaDays == 0) return true;
        int year = s_plan.Year;
        int month = s_plan.Month;
        int day = s_plan.Day;
        int step = deltaDays > 0 ? 1 : -1;
        int count = deltaDays > 0 ? deltaDays : -deltaDays;
        if (count > 366) count = 366;
        for (int index = 0; index < count; index++)
        {
            day += step;
            if (step > 0 && day > DaysInMonth(year, month))
            {
                day = 1;
                month++;
                if (month > 12) { month = 1; year++; }
            }
            else if (step < 0 && day < 1)
            {
                month--;
                if (month < 1) { month = 12; year--; }
                day = DaysInMonth(year, month);
            }
            if (year < 2000) { year = 2000; month = 1; day = 1; break; }
            if (year > 2099) { year = 2099; month = 12; day = 31; break; }
        }
        return SetDateTime(year, month, day, s_plan.Hour, s_plan.Minute, false);
    }

    internal static bool CycleTime(int deltaMinutes)
    {
        if (deltaMinutes == 0) return true;
        int total = s_plan.Hour * 60 + s_plan.Minute + deltaMinutes;
        while (total < 0) { total += 1440; CycleDate(-1); }
        while (total >= 1440) { total -= 1440; CycleDate(1); }
        return SetDateTime(s_plan.Year, s_plan.Month, s_plan.Day, total / 60, total % 60, false);
    }

    internal static bool CycleKeyboard(int delta)
    {
        int count = (int)DefenderKeyboardLayout.Japanese + 1;
        int value = ((int)s_plan.Keyboard + delta) % count;
        if (value < 0) value += count;
        return SetKeyboard((DefenderKeyboardLayout)value);
    }

    internal static bool CycleTimeZone(int delta)
    {
        int count = (int)DefenderTimeZone.PacificAuckland + 1;
        int value = ((int)s_plan.TimeZone + delta) % count;
        if (value < 0) value += count;
        return SetTimeZone((DefenderTimeZone)value);
    }

    internal static bool CycleFileSystem(int delta)
    {
        int count = (int)DefenderWritableFileSystem.Apfs + 1;
        int value = ((int)s_plan.FileSystem + delta) % count;
        if (value < 0) value += count;
        return SelectFileSystem((DefenderWritableFileSystem)value);
    }

    internal static bool SelectNextTargetDisk(int delta)
    {
        if (BlockDeviceManager.DeviceCount <= 0) return false;
        int start = s_plan.TargetDeviceIndex;
        if (start < 0) start = delta >= 0 ? -1 : 0;
        for (int attempt = 0; attempt < BlockDeviceManager.DeviceCount; attempt++)
        {
            int candidate = start + delta * (attempt + 1);
            while (candidate < 0) candidate += BlockDeviceManager.DeviceCount;
            candidate %= BlockDeviceManager.DeviceCount;
            BlockDeviceSnapshot snapshot = default;
            if (!BlockDeviceManager.GetSnapshot(candidate, &snapshot) || snapshot.State != BlockDeviceState.Active ||
                snapshot.Primary != 0 || (snapshot.Capabilities & BlockDeviceCapabilities.Write) == 0 ||
                snapshot.CapacitySectors < MinimumInstallSectors) continue;
            return SelectTargetDisk(candidate);
        }
        return false;
    }

    internal static bool SelectFileSystem(DefenderWritableFileSystem fileSystem)
    {
        if ((byte)fileSystem > (byte)DefenderWritableFileSystem.Apfs) return false;
        s_plan.FileSystem = fileSystem;
        s_plan.Result = WritableFileSystemProviderRuntime.IsInstallerSelectable(fileSystem) ?
            DefenderInstallerResult.Ready : DefenderInstallerResult.ProviderUnavailable;
        return true;
    }

    internal static bool SelectTargetDisk(int deviceIndex)
    {
        BlockDeviceSnapshot snapshot = default;
        if (!BlockDeviceManager.GetSnapshot(deviceIndex, &snapshot) ||
            snapshot.State != BlockDeviceState.Active) return false;
        s_plan.TargetDeviceIndex = deviceIndex;
        RefreshTargetSnapshot();
        return true;
    }

    internal static bool SetAccount(byte* userName, int userNameLength,
        byte* displayName, int displayNameLength, byte* password, int passwordLength)
    {
        if (!ValidateUserName(userName, userNameLength) || password == null || passwordLength < 8 || passwordLength > 63)
        {
            s_plan.Result = DefenderInstallerResult.InvalidAccount;
            return false;
        }
        fixed (byte* storedUser = s_plan.UserName) Copy(storedUser, 32, userName, userNameLength);
        fixed (byte* storedDisplay = s_plan.DisplayName)
        {
            if (displayName != null && displayNameLength > 0) Copy(storedDisplay, 48, displayName, displayNameLength);
            else Copy(storedDisplay, 48, userName, userNameLength);
        }
        fixed (byte* storedPassword = s_plan.Password) Copy(storedPassword, 64, password, passwordLength);
        s_plan.Result = DefenderInstallerResult.Ready;
        return true;
    }

    internal static void SetEraseConfirmation(bool confirmed) => s_plan.EraseConfirmed = confirmed ? (byte)1 : (byte)0;
    internal static void SetLegacyBiosCompatibility(bool enabled) => s_plan.LegacyBiosCompatibility = enabled ? (byte)1 : (byte)0;
    internal static bool ProbeInstallMedia()
    {
        // INSTALL is on the ISO9660 payload volume, not the FAT32 EFI boot image.
        // Detect both material files on the mounted, read-only optical source.
        // This is existence/size probing, NOT CMS trust or full hash verification:
        // the certified installation engine must authenticate all payload bytes.
        if (!Iso9660FileSystem.IsMounted) { s_compactRuntimeMedia = false; s_plan.InstallMediaReady = 0; return false; }
        const string manifest = "ISO9660/INSTALL/PAYLOAD.MANIFEST";
        const string signature = "ISO9660/INSTALL/PAYLOAD.MANIFEST.p7s";
        byte* path = stackalloc byte[64];
        uint fileBytes, cluster;
        byte attributes;
        for (int i = 0; i < manifest.Length; i++) path[i] = (byte)manifest[i];
        bool haveManifest = StorageStack.GetFileInfo(path, manifest.Length, out fileBytes, out cluster,
            out attributes) && fileBytes > 0 && (attributes & 0x10) == 0;
        for (int i = 0; i < signature.Length; i++) path[i] = (byte)signature[i];
        bool haveSignature = StorageStack.GetFileInfo(path, signature.Length, out fileBytes, out cluster,
            out attributes) && fileBytes > 0 && (attributes & 0x10) == 0;
        // A compact ISO keeps the original runtime only in its signed SQFS
        // image. Never claim source readiness if either component is absent.
        const string runtimeImage = "ISO9660/INSTALL/PACKAGES/COMPAT-RUNTIME.SQFS";
        const string runtimeCatalog = "ISO9660/INSTALL/PACKAGES/COMPAT-RUNTIME.CATALOG.json";
        const string runtimeMode = "ISO9660/INSTALL/RUNTIME-PAYLOAD.MODE";
        bool imageFound = HasRegularFile(runtimeImage);
        bool catalogFound = HasRegularFile(runtimeCatalog);
        bool modeFound = HasRegularFile(runtimeMode);
        s_compactRuntimeMedia = imageFound || catalogFound || modeFound;
        bool compactCoherent = !s_compactRuntimeMedia || (imageFound && catalogFound && modeFound);
        s_plan.InstallMediaReady = haveManifest && haveSignature && compactCoherent ? (byte)1 : (byte)0;
        return s_plan.InstallMediaReady != 0;
    }

    private static bool HasRegularFile(string name)
    {
        byte* bytes = stackalloc byte[96];
        if (name.Length > 96) return false;
        for (int i = 0; i < name.Length; i++) bytes[i] = (byte)name[i];
        uint length, cluster; byte attributes;
        return StorageStack.GetFileInfo(bytes, name.Length, out length, out cluster, out attributes) &&
            length > 0 && (attributes & 0x10) == 0;
    }

    internal static DefenderInstallerResult ValidatePlan()
    {
        if (!s_initialized) return DefenderInstallerResult.None;
        if (s_plan.TargetDeviceIndex < 0) return s_plan.Result = DefenderInstallerResult.NoTargetDisk;
        BlockDeviceSnapshot target = default;
        if (!BlockDeviceManager.GetSnapshot(s_plan.TargetDeviceIndex, &target))
            return s_plan.Result = DefenderInstallerResult.NoTargetDisk;
        if (target.Primary != 0 || target.DeviceId == BlockDeviceManager.PrimaryDeviceId)
            return s_plan.Result = DefenderInstallerResult.TargetIsBootDisk;
        if ((target.Capabilities & BlockDeviceCapabilities.Write) == 0)
            return s_plan.Result = DefenderInstallerResult.TargetReadOnly;
        if (target.CapacitySectors < MinimumInstallSectors)
            return s_plan.Result = DefenderInstallerResult.TargetTooSmall;
        if (!WritableFileSystemProviderRuntime.IsInstallerSelectable(s_plan.FileSystem))
            return s_plan.Result = DefenderInstallerResult.ProviderUnavailable;
        if (!ProbeInstallMedia())
            return s_plan.Result = DefenderInstallerResult.SourceMediaUnavailable;
        // A valid filesystem formatter alone cannot populate the installed OS.
        // Only a signed, attested complete-tree copy/extraction provider can.
        if (!CertifiedExt4InstallerRuntime.RuntimePayloadProviderActive)
            return s_plan.Result = DefenderInstallerResult.ProviderUnavailable;
        if (s_plan.EraseConfirmed == 0)
            return s_plan.Result = DefenderInstallerResult.DestructiveConfirmationRequired;
        fixed (byte* storedUser = s_plan.UserName)
        fixed (byte* storedPassword = s_plan.Password)
            if (storedUser[0] == 0 || storedPassword[0] == 0)
                return s_plan.Result = DefenderInstallerResult.InvalidAccount;
        return s_plan.Result = DefenderInstallerResult.Ready;
    }

    internal static DefenderInstallerResult Execute()
    {
        DefenderInstallerResult validation = ValidatePlan();
        if (validation != DefenderInstallerResult.Ready) return validation;
        s_plan.Stage = DefenderInstallerStage.Installing;

        DefenderInstallerPlan executionPlan = s_plan;
        if (!CertifiedExt4InstallerRuntime.Execute(&executionPlan))
        {
            s_plan.Stage = DefenderInstallerStage.Failed;
            return s_plan.Result = DefenderInstallerResult.InstallationEngineNotCertified;
        }
        s_plan.Stage = DefenderInstallerStage.Complete;
        return s_plan.Result = DefenderInstallerResult.Completed;
    }

    internal static bool GetPlan(DefenderInstallerPlan* destination)
    {
        if (!s_initialized || destination == null) return false;
        *destination = s_plan;
        return true;
    }

    internal static string KeyboardName(DefenderKeyboardLayout layout)
    {
        return layout switch
        {
            DefenderKeyboardLayout.UnitedKingdom => "English (United Kingdom)",
            DefenderKeyboardLayout.Spanish => "Spanish",
            DefenderKeyboardLayout.French => "French",
            DefenderKeyboardLayout.German => "German",
            DefenderKeyboardLayout.Italian => "Italian",
            DefenderKeyboardLayout.PortugueseBrazil => "Portuguese (Brazil)",
            DefenderKeyboardLayout.Japanese => "Japanese",
            _ => "English (United States)"
        };
    }

    internal static string TimeZoneName(DefenderTimeZone zone)
    {
        return zone switch
        {
            DefenderTimeZone.AmericaNewYork => "America/New_York",
            DefenderTimeZone.AmericaChicago => "America/Chicago",
            DefenderTimeZone.AmericaDenver => "America/Denver",
            DefenderTimeZone.AmericaLosAngeles => "America/Los_Angeles",
            DefenderTimeZone.AmericaAnchorage => "America/Anchorage",
            DefenderTimeZone.PacificHonolulu => "Pacific/Honolulu",
            DefenderTimeZone.EuropeLondon => "Europe/London",
            DefenderTimeZone.EuropeParis => "Europe/Paris",
            DefenderTimeZone.EuropeBerlin => "Europe/Berlin",
            DefenderTimeZone.AsiaDubai => "Asia/Dubai",
            DefenderTimeZone.AsiaKolkata => "Asia/Kolkata",
            DefenderTimeZone.AsiaTokyo => "Asia/Tokyo",
            DefenderTimeZone.AsiaSingapore => "Asia/Singapore",
            DefenderTimeZone.AustraliaSydney => "Australia/Sydney",
            DefenderTimeZone.PacificAuckland => "Pacific/Auckland",
            _ => "UTC"
        };
    }

    internal static string StageText(DefenderInstallerStage stage)
    {
        return stage switch
        {
            DefenderInstallerStage.Welcome => "WELCOME",
            DefenderInstallerStage.Keyboard => "KEYBOARD",
            DefenderInstallerStage.DateTime => "DATE AND TIME",
            DefenderInstallerStage.Account => "ACCOUNT",
            DefenderInstallerStage.Disk => "TARGET DISK",
            DefenderInstallerStage.FileSystem => "FILESYSTEM",
            DefenderInstallerStage.Summary => "SUMMARY",
            DefenderInstallerStage.Installing => "INSTALLING",
            DefenderInstallerStage.Complete => "COMPLETE",
            DefenderInstallerStage.Failed => "FAILED",
            _ => "UNKNOWN"
        };
    }

    internal static string ResultText(DefenderInstallerResult result)
    {
        return result switch
        {
            DefenderInstallerResult.Ready => "READY",
            DefenderInstallerResult.InvalidAccount => "ENTER A VALID USER NAME AND A PASSWORD OF AT LEAST 8 CHARACTERS",
            DefenderInstallerResult.NoTargetDisk => "NO INSTALLABLE TARGET DISK",
            DefenderInstallerResult.TargetIsBootDisk => "TARGET DISK IS THE CURRENT BOOT DEVICE",
            DefenderInstallerResult.TargetReadOnly => "TARGET DISK IS READ-ONLY",
            DefenderInstallerResult.TargetTooSmall => "TARGET DISK MUST BE AT LEAST 8 GIB",
            DefenderInstallerResult.ProviderUnavailable => "CERTIFIED FILESYSTEM/RUNTIME EXTRACTOR IS UNAVAILABLE",
            DefenderInstallerResult.SourceMediaUnavailable => "INSTALLATION MEDIA PAYLOAD IS NOT AVAILABLE",
            DefenderInstallerResult.DestructiveConfirmationRequired => "CONFIRM THAT THE TARGET DISK MAY BE ERASED",
            DefenderInstallerResult.InstallationEngineNotCertified => "CERTIFIED INSTALLATION FAILED OR A REQUIRED PROVIDER ATTESTATION IS MISSING",
            DefenderInstallerResult.Completed => "INSTALLATION COMPLETE",
            _ => "CONFIGURE INSTALLATION"
        };
    }

    private static int FindBestTargetDisk()
    {
        int best = -1;
        ulong bestCapacity = 0;
        for (int index = 0; index < BlockDeviceManager.DeviceCount; index++)
        {
            BlockDeviceSnapshot snapshot = default;
            if (!BlockDeviceManager.GetSnapshot(index, &snapshot) || snapshot.State != BlockDeviceState.Active ||
                snapshot.Primary != 0 || (snapshot.Capabilities & BlockDeviceCapabilities.Write) == 0 ||
                snapshot.CapacitySectors < MinimumInstallSectors) continue;
            if (best < 0 || snapshot.CapacitySectors > bestCapacity)
            {
                best = index;
                bestCapacity = snapshot.CapacitySectors;
            }
        }
        return best;
    }

    private static void RefreshTargetSnapshot()
    {
        s_plan.TargetDeviceId = 0;
        s_plan.TargetSectors = 0;
        s_plan.EfiSectors = EfiPartitionSectors;
        s_plan.RecoverySectors = RecoveryPartitionSectors;
        s_plan.SystemSectors = 0;
        if (s_plan.TargetDeviceIndex < 0) return;
        BlockDeviceSnapshot snapshot = default;
        if (!BlockDeviceManager.GetSnapshot(s_plan.TargetDeviceIndex, &snapshot)) return;
        s_plan.TargetDeviceId = snapshot.DeviceId;
        s_plan.TargetSectors = snapshot.CapacitySectors;
        ulong reserved = EfiPartitionSectors + RecoveryPartitionSectors + 65536;
        s_plan.SystemSectors = snapshot.CapacitySectors > reserved ? snapshot.CapacitySectors - reserved : 0;
    }

    private static int DaysInMonth(int year, int month)
    {
        if (month == 2) return ((year % 4 == 0 && year % 100 != 0) || year % 400 == 0) ? 29 : 28;
        if (month == 4 || month == 6 || month == 9 || month == 11) return 30;
        return 31;
    }

    private static bool ValidateUserName(byte* value, int length)
    {
        if (value == null || length < 1 || length > 31) return false;
        for (int index = 0; index < length; index++)
        {
            byte c = value[index];
            bool valid = (c >= (byte)'a' && c <= (byte)'z') ||
                (c >= (byte)'A' && c <= (byte)'Z') ||
                (c >= (byte)'0' && c <= (byte)'9') || c == (byte)'_' || c == (byte)'-';
            if (!valid) return false;
        }
        return true;
    }

    private static void Copy(byte* destination, int capacity, byte* source, int length)
    {
        int take = length < capacity - 1 ? length : capacity - 1;
        for (int index = 0; index < take; index++) destination[index] = source[index];
        destination[take] = 0;
    }
}
