using System;
using System.Runtime.InteropServices;

internal enum DefenderSecurityGroups : ulong
{
    None = 0,
    Root = 1UL << 0,
    Administrators = 1UL << 1,
    Users = 1UL << 2,
    Media = 1UL << 3,
    Network = 1UL << 4,
    Storage = 1UL << 5,
    SecureShell = 1UL << 6,
    PackageManagers = 1UL << 7,
    Auditors = 1UL << 8,
    FileSharing = 1UL << 9,
    Printing = 1UL << 10,
    Compatibility = 1UL << 11
}

[StructLayout(LayoutKind.Sequential)]
internal struct DefenderIdentityStatus
{
    internal uint AbiVersion;
    internal uint RealUid;
    internal uint EffectiveUid;
    internal uint RealGid;
    internal uint EffectiveGid;
    internal ulong SupplementaryGroups;
    internal uint CredentialGeneration;
    internal uint NoNewPrivileges;
    internal uint Elevated;
    internal uint ElevationGeneration;
    internal ulong ElevationExpiresAt;
}

internal static unsafe class SecurityIdentityFoundation
{
    internal const uint AbiVersion = 2;
    internal const uint RootUid = 0;
    internal const uint RootGid = 0;
    internal const uint UsersGid = 100;
    internal const uint NobodyUid = 65534;
    internal const uint NobodyGid = 65534;

    internal static void InitializeProcess(UserProcess* process)
    {
        if (process == null) return;
        Kernel.GetInteractiveIdentity(out uint uid, out uint gid, out ulong groups, out ulong nameHash);
        process->RealUserId = uid;
        process->EffectiveUserId = uid;
        process->RealGroupId = gid;
        process->EffectiveGroupId = gid;
        process->SupplementaryGroups = groups;
        process->UserNameHash = nameHash;
        process->CredentialGeneration = 1;
        process->NoNewPrivileges = 1;
        process->ElevationState = 0;
        process->ElevationGeneration = 0;
        process->ElevationExpiresAt = 0;
    }

    internal static long Query(UserProcess* process, ulong destination, ulong capacity)
    {
        if (process == null || destination == 0) return -22;
        if (capacity < (ulong)sizeof(DefenderIdentityStatus)) return -28;
        DefenderIdentityStatus status = default;
        status.AbiVersion = AbiVersion;
        status.RealUid = process->RealUserId;
        status.EffectiveUid = process->EffectiveUserId;
        status.RealGid = process->RealGroupId;
        status.EffectiveGid = process->EffectiveGroupId;
        status.SupplementaryGroups = process->SupplementaryGroups;
        status.CredentialGeneration = process->CredentialGeneration;
        status.NoNewPrivileges = process->NoNewPrivileges;
        status.Elevated = HasAdministratorAuthorization(process) ? 1U : 0U;
        status.ElevationGeneration = process->ElevationGeneration;
        status.ElevationExpiresAt = process->ElevationExpiresAt;
        return UserMemoryAccess.CopyToUser(process, destination, &status,
            (nuint)sizeof(DefenderIdentityStatus)) ? sizeof(DefenderIdentityStatus) : -14;
    }


    internal static long RequestAdministratorAuthorization(UserProcess* process, ulong reasonPointer,
        ulong reasonCapacity)
    {
        if (process == null || process->PolicySealed == 0 || process->SandboxLocked == 0) return -13;
        if (reasonPointer == 0 || reasonCapacity == 0 || reasonCapacity > 96) return -22;
        byte* reason = stackalloc byte[97];
        for (int index = 0; index < 97; index++) reason[index] = 0;
        if (!UserMemoryAccess.CopyStringFromUser(process, reasonPointer, reason, (nuint)(reasonCapacity + 1),
            out nuint length) || length == 0 || length > 96) return -14;
        for (nuint index = 0; index < length; index++)
        {
            byte value = reason[index];
            if (value < 0x20 || value > 0x7E) return -22;
        }
        if (!Kernel.AuthorizeApplicationElevation(process, reason, (int)length)) return -13;
        process->ElevationState = 1;
        process->ElevationGeneration++;
        if (process->ElevationGeneration == 0) process->ElevationGeneration = 1;
        ulong now = Kernel.ClockTicks;
        process->ElevationExpiresAt = now > ulong.MaxValue - 3000UL ? ulong.MaxValue : now + 3000UL;
        return process->ElevationGeneration;
    }

    internal static long ClearAdministratorAuthorization(UserProcess* process)
    {
        if (process == null) return -22;
        process->ElevationState = 0;
        process->ElevationExpiresAt = 0;
        process->ElevationGeneration++;
        if (process->ElevationGeneration == 0) process->ElevationGeneration = 1;
        return 0;
    }

    internal static bool HasAdministratorAuthorization(UserProcess* process)
    {
        if (process == null || process->ElevationState == 0) return false;
        if (Kernel.ClockTicks <= process->ElevationExpiresAt) return true;
        process->ElevationState = 0;
        process->ElevationExpiresAt = 0;
        return false;
    }

    internal static long SetUserId(UserProcess* process, uint uid)
    {
        if (process == null) return -22;
        if (process->EffectiveUserId == RootUid)
        {
            process->RealUserId = uid;
            process->EffectiveUserId = uid;
            process->CredentialGeneration++;
            return 0;
        }
        if (uid != process->RealUserId && uid != process->EffectiveUserId) return -1;
        process->EffectiveUserId = uid;
        process->CredentialGeneration++;
        return 0;
    }

    internal static long SetGroupId(UserProcess* process, uint gid)
    {
        if (process == null) return -22;
        if (process->EffectiveUserId == RootUid)
        {
            process->RealGroupId = gid;
            process->EffectiveGroupId = gid;
            process->CredentialGeneration++;
            return 0;
        }
        if (gid != process->RealGroupId && gid != process->EffectiveGroupId) return -1;
        process->EffectiveGroupId = gid;
        process->CredentialGeneration++;
        return 0;
    }

    internal static long GetGroups(UserProcess* process, ulong count, ulong destination)
    {
        if (process == null) return -22;
        uint* values = stackalloc uint[16];
        int used = 0;
        AddGroup(values, ref used, process->SupplementaryGroups, DefenderSecurityGroups.Root, 0);
        AddGroup(values, ref used, process->SupplementaryGroups, DefenderSecurityGroups.Administrators, 10);
        AddGroup(values, ref used, process->SupplementaryGroups, DefenderSecurityGroups.Users, 100);
        AddGroup(values, ref used, process->SupplementaryGroups, DefenderSecurityGroups.Media, 110);
        AddGroup(values, ref used, process->SupplementaryGroups, DefenderSecurityGroups.Network, 120);
        AddGroup(values, ref used, process->SupplementaryGroups, DefenderSecurityGroups.Storage, 130);
        AddGroup(values, ref used, process->SupplementaryGroups, DefenderSecurityGroups.SecureShell, 140);
        AddGroup(values, ref used, process->SupplementaryGroups, DefenderSecurityGroups.PackageManagers, 150);
        AddGroup(values, ref used, process->SupplementaryGroups, DefenderSecurityGroups.Auditors, 160);
        AddGroup(values, ref used, process->SupplementaryGroups, DefenderSecurityGroups.FileSharing, 170);
        AddGroup(values, ref used, process->SupplementaryGroups, DefenderSecurityGroups.Printing, 180);
        AddGroup(values, ref used, process->SupplementaryGroups, DefenderSecurityGroups.Compatibility, 190);
        if (count == 0) return used;
        if (count < (ulong)used || destination == 0) return -22;
        return UserMemoryAccess.CopyToUser(process, destination, values, (nuint)(used * sizeof(uint))) ? used : -14;
    }

    internal static bool CanAccessPath(UserProcess* process, byte* path, int length, bool write, bool execute)
    {
        if (process == null || path == null || length < 0) return false;
        if (process->EffectiveUserId == RootUid) return true;
        uint ownerUid = RootUid;
        uint groupGid = RootGid;
        uint mode = 0x1ED;
        if (HasTopLevel(path, length, "SYSTEM/SVC") || HasTopLevel(path, length, "SYSTEM/RUNTIME"))
        {
            groupGid = UsersGid;
            mode = 0x16D;
        }
        else if (HasTopLevel(path, length, "EFI") || HasTopLevel(path, length, "SYSTEM") ||
            HasTopLevel(path, length, "CONFIG") || HasTopLevel(path, length, "PROGRAMS") ||
            HasTopLevel(path, length, "PACKAGES"))
        {
            groupGid = 10;
            mode = 0x1E8;
        }
        else if (HasTopLevel(path, length, "PUBLIC"))
        {
            groupGid = UsersGid;
            mode = 0x1FD;
        }
        else if (HasTopLevel(path, length, "TEMP"))
        {
            groupGid = UsersGid;
            mode = 0x1FF;
        }
        else if (HasTopLevel(path, length, "MEDIA"))
        {
            groupGid = 110;
            mode = 0x1ED;
        }
        else if (HasTopLevel(path, length, "FONTS"))
        {
            groupGid = UsersGid;
            mode = 0x1ED;
        }
        else if (HasTopLevel(path, length, "USERS"))
        {
            ownerUid = process->RealUserId;
            groupGid = process->RealGroupId;
            mode = 0x1C0;
        }
        else if (HasTopLevel(path, length, "SHARES"))
        {
            groupGid = 170;
            mode = 0x1F8;
        }
        else if (HasTopLevel(path, length, "SPOOL"))
        {
            groupGid = 180;
            mode = 0x1F8;
        }
        else if (HasTopLevel(path, length, "PROGRAMDATA"))
        {
            groupGid = 190;
            mode = 0x1F8;
        }
        uint permission;
        if (process->EffectiveUserId == ownerUid) permission = (mode >> 6) & 7U;
        else if (IsInGroup(process, groupGid)) permission = (mode >> 3) & 7U;
        else permission = mode & 7U;
        if (write && (permission & 2U) == 0) return false;
        if (execute && (permission & 1U) == 0) return false;
        if (!write && !execute && (permission & 4U) == 0) return false;
        return true;
    }

    internal static ulong GroupsForRole(ChromiumProcessRole role, ulong baseGroups)
    {
        switch (role)
        {
            case ChromiumProcessRole.NetworkService: return baseGroups | (ulong)DefenderSecurityGroups.Network;
            case ChromiumProcessRole.StorageService: return baseGroups | (ulong)DefenderSecurityGroups.Storage;
            case ChromiumProcessRole.SecureShellService: return baseGroups | (ulong)DefenderSecurityGroups.SecureShell;
            case ChromiumProcessRole.MediaService: return baseGroups | (ulong)DefenderSecurityGroups.Media;
            case ChromiumProcessRole.MediaCodecService: return baseGroups | (ulong)DefenderSecurityGroups.Media;
            case ChromiumProcessRole.TlsService: return baseGroups | (ulong)DefenderSecurityGroups.Network;
            case ChromiumProcessRole.NetworkDiscoveryService:
                return baseGroups | (ulong)DefenderSecurityGroups.Network;
            case ChromiumProcessRole.FileSharingService:
                return baseGroups | (ulong)(DefenderSecurityGroups.Network |
                    DefenderSecurityGroups.Storage | DefenderSecurityGroups.FileSharing);
            case ChromiumProcessRole.FileTransferService:
                return baseGroups | (ulong)(DefenderSecurityGroups.Network | DefenderSecurityGroups.Storage);
            case ChromiumProcessRole.PrintService:
                return baseGroups | (ulong)(DefenderSecurityGroups.Network |
                    DefenderSecurityGroups.Storage | DefenderSecurityGroups.Printing);
            case ChromiumProcessRole.WindowsRuntimeService:
            case ChromiumProcessRole.MacRuntimeService:
            case ChromiumProcessRole.AndroidRuntimeService:
            case ChromiumProcessRole.DarwinRuntimeService:
            case ChromiumProcessRole.CompatibilityService:
            case ChromiumProcessRole.GraphicsRuntimeService:
            case ChromiumProcessRole.AudioRuntimeService:
            case ChromiumProcessRole.CameraRuntimeService:
            case ChromiumProcessRole.UsbRuntimeService:
            case ChromiumProcessRole.EnterpriseIdentityService:
                return baseGroups | (ulong)(DefenderSecurityGroups.Network |
                    DefenderSecurityGroups.Storage | DefenderSecurityGroups.PackageManagers |
                    DefenderSecurityGroups.Compatibility);
            default: return baseGroups;
        }
    }

    private static void AddGroup(uint* destination, ref int used, ulong mask,
        DefenderSecurityGroups group, uint gid)
    {
        if ((mask & (ulong)group) != 0 && used < 16) destination[used++] = gid;
    }

    private static bool IsInGroup(UserProcess* process, uint gid)
    {
        if (process->EffectiveGroupId == gid || process->RealGroupId == gid) return true;
        DefenderSecurityGroups group = gid switch
        {
            0 => DefenderSecurityGroups.Root,
            10 => DefenderSecurityGroups.Administrators,
            100 => DefenderSecurityGroups.Users,
            110 => DefenderSecurityGroups.Media,
            120 => DefenderSecurityGroups.Network,
            130 => DefenderSecurityGroups.Storage,
            140 => DefenderSecurityGroups.SecureShell,
            150 => DefenderSecurityGroups.PackageManagers,
            160 => DefenderSecurityGroups.Auditors,
            170 => DefenderSecurityGroups.FileSharing,
            180 => DefenderSecurityGroups.Printing,
            190 => DefenderSecurityGroups.Compatibility,
            _ => DefenderSecurityGroups.None
        };
        return group != DefenderSecurityGroups.None &&
            (process->SupplementaryGroups & (ulong)group) != 0;
    }

    private static bool HasTopLevel(byte* path, int length, string expected)
    {
        if (path == null || length <= 0 || expected == null) return false;
        fixed (char* characters = expected)
        {
            int expectedLength = expected.Length;
            if (length < expectedLength) return false;
            for (int index = 0; index < expectedLength; index++)
            {
                byte value = path[index];
                if (value >= (byte)'a' && value <= (byte)'z') value = (byte)(value - 32);
                byte target = (byte)characters[index];
                if (target >= (byte)'a' && target <= (byte)'z') target = (byte)(target - 32);
                if (value != target) return false;
            }
            return length == expectedLength || path[expectedLength] == (byte)'/';
        }
    }
}
