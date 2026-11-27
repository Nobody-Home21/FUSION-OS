using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal struct RecycleBinMetadata
{
    internal uint Magic;
    internal ushort Version;
    internal ushort Flags;
    internal ulong DeletedTick;
    internal ulong OriginalBytes;
    internal uint OriginalAttributes;
    internal uint Reserved;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal struct DesktopCustomizationPolicy
{
    internal uint Magic;
    internal ushort Version;
    internal byte AllowShortcutCreation;
    internal byte AllowShortcutEditing;
    internal byte AllowStartMenuOrganization;
    internal byte AllowRecycleRestore;
    internal byte ShowSystemIcons;
    internal byte LockWallpaper;
    internal uint RecycleRetentionDays;
    internal ulong RecycleCapacityBytes;
}

internal static unsafe class RecycleBinCompletionRuntime
{
    private const uint MetadataMagic = 0x31425244U; // DRB1
    private const int PathCapacity = 192;
    private const int EntryCapacity = 64;
    private const ulong TicksPerDay = 24UL * 60UL * 60UL * 100UL;

    internal static bool WriteMetadata(byte* entryPath, int entryLength, ulong originalBytes, byte attributes)
    {
        if (entryPath == null || entryLength <= 0) return false;
        RecycleBinMetadata metadata = default;
        metadata.Magic = MetadataMagic; metadata.Version = 1; metadata.DeletedTick = Kernel.ClockTicks;
        metadata.OriginalBytes = originalBytes; metadata.OriginalAttributes = attributes;
        byte* path = stackalloc byte[PathCapacity]; int length = Append(entryPath, entryLength, "META.BIN", path, PathCapacity);
        return length > 0 && Fat32FileSystem.EnsureSystemFile(path, length, (byte*)&metadata, sizeof(RecycleBinMetadata));
    }

    internal static bool Restore(int userIndex, byte* entryName, int entryNameLength, bool overwrite)
    {
        DesktopCustomizationPolicy policy = default;
        if (!ShortcutShellCompletionRuntime.LoadPolicy(userIndex, &policy) || policy.AllowRecycleRestore == 0 ||
            !StorageStack.IsWritable || !SafeLeafName(entryName, entryNameLength, 63)) return false;
        byte* root = stackalloc byte[PathCapacity]; int rootLength = UserProfileRuntime.BuildRecycleRoot(userIndex, root, PathCapacity);
        byte* entry = stackalloc byte[PathCapacity]; int entryLength = AppendBytes(root, rootLength, entryName, entryNameLength, entry, PathCapacity);
        byte* originPath = stackalloc byte[PathCapacity]; int originPathLength = Append(entry, entryLength, "ORIGIN.TXT", originPath, PathCapacity);
        byte* origin = stackalloc byte[PathCapacity]; int originLength;
        if (rootLength <= 0 || entryLength <= 0 || originPathLength <= 0 ||
            !StorageStack.ReadFile(originPath, originPathLength, origin, PathCapacity - 1, out originLength) ||
            originLength <= 0 || originLength >= PathCapacity || !ValidateRestoreTarget(userIndex, origin, originLength)) return false;
        origin[originLength] = 0;
        StorageDirectoryEntry* entries = stackalloc StorageDirectoryEntry[EntryCapacity]; int count;
        if (!StorageStack.ListDirectoryPage(entry, entryLength, entries, EntryCapacity,
            0, out count, out _, out bool truncated) || truncated) return false;
        byte* payload = stackalloc byte[PathCapacity]; int payloadLength = 0;
        for (int i = 0; i < count; i++)
        {
            int nameLength = NameLength(entries[i].Name);
            if (Equals(entries[i].Name, nameLength, "ORIGIN.TXT") || Equals(entries[i].Name, nameLength, "META.BIN")) continue;
            if (Equals(entries[i].Name, nameLength, "REPLACED.BAK") || payloadLength != 0) return false;
            payloadLength = AppendBytes(entry, entryLength, entries[i].Name, nameLength, payload, PathCapacity);
        }
        if (payloadLength <= 0) return false;
        uint existingSize, existingCluster; byte existingAttributes;
        bool targetExists = StorageStack.GetFileInfo(origin, originLength, out existingSize, out existingCluster, out existingAttributes);
        byte* backup = stackalloc byte[PathCapacity]; int backupLength = 0; bool backupMoved = false;
        if (targetExists)
        {
            if (!overwrite) return false;
            backupLength = Append(entry, entryLength, "REPLACED.BAK", backup, PathCapacity);
            uint backupSize, backupCluster; byte backupAttributes;
            if (backupLength <= 0 || StorageStack.GetFileInfo(backup, backupLength, out backupSize, out backupCluster, out backupAttributes) ||
                StorageStack.MovePath(origin, originLength, backup, backupLength) != StorageMoveResult.Success) return false;
            backupMoved = true;
        }
        if (StorageStack.MovePath(payload, payloadLength, origin, originLength) != StorageMoveResult.Success)
        {
            if (backupMoved) _ = StorageStack.MovePath(backup, backupLength, origin, originLength);
            return false;
        }
        if (backupMoved && !Fat32FileSystem.DeleteSystemPath(backup, backupLength, (existingAttributes & 0x10) != 0))
        {
            _ = StorageStack.MovePath(origin, originLength, payload, payloadLength);
            _ = StorageStack.MovePath(backup, backupLength, origin, originLength);
            return false;
        }
        return Fat32FileSystem.DeleteSystemPath(entry, entryLength, true);
    }

    internal static int EnforcePolicy(int userIndex, uint retentionDays, ulong capacityBytes)
    {
        byte* root = stackalloc byte[PathCapacity];
        int rootLength = UserProfileRuntime.BuildRecycleRoot(userIndex, root, PathCapacity);
        if (rootLength <= 0) return -1;
        StorageDirectoryEntry* page = stackalloc StorageDirectoryEntry[32];
        byte* entry = stackalloc byte[PathCapacity];
        int removed = 0;
        ulong now = Kernel.ClockTicks;
        while (true)
        {
            ulong total = 0;
            ulong oldestTick = ulong.MaxValue;
            bool foundExpired = false;
            bool foundOldest = false;
            StorageDirectoryEntry expiredEntry = default;
            StorageDirectoryEntry oldestEntry = default;
            int offset = 0;
            while (true)
            {
                if (!StorageStack.ListDirectoryPage(root, rootLength, page, 32, offset,
                    out int count, out _, out bool hasMore)) return -1;
                for (int i = 0; i < count; i++)
                {
                    RecycleBinMetadata metadata = default;
                    int nameLength = NameLength(page[i].Name);
                    int entryLength = AppendBytes(root, rootLength, page[i].Name,
                        nameLength, entry, PathCapacity);
                    bool validMetadata = entryLength > 0 && ReadMetadata(entry, entryLength, &metadata);
                    ulong size = validMetadata && metadata.OriginalBytes != 0 ? metadata.OriginalBytes : page[i].Size;
                    total = ulong.MaxValue - total < size ? ulong.MaxValue : total + size;
                    ulong stamp = validMetadata ? metadata.DeletedTick : 0;
                    if (!foundOldest || stamp < oldestTick)
                    { oldestTick = stamp; oldestEntry = page[i]; foundOldest = true; }
                    if (retentionDays != 0 && validMetadata && now >= stamp &&
                        now - stamp >= (ulong)retentionDays * TicksPerDay && !foundExpired)
                    { expiredEntry = page[i]; foundExpired = true; }
                }
                offset += count;
                if (!hasMore) break;
                if (count == 0) return -1;
            }
            if (foundExpired)
            {
                if (!DeleteEntry(root, rootLength, &expiredEntry)) return -1;
                removed++;
                continue; // rescan after a mutation, never use stale offsets
            }
            if (capacityBytes != 0 && total > capacityBytes && foundOldest)
            {
                if (!DeleteEntry(root, rootLength, &oldestEntry)) return -1;
                removed++;
                continue;
            }
            return removed;
        }
    }

    private static bool DeleteEntry(byte* root, int rootLength, StorageDirectoryEntry* entryRecord)
    {
        byte* path = stackalloc byte[PathCapacity];
        int nameLength = NameLength(entryRecord->Name);
        int length = AppendBytes(root, rootLength, entryRecord->Name, nameLength, path, PathCapacity);
        return length > 0 && Fat32FileSystem.DeleteSystemPath(path, length, true);
    }

    private static bool ReadMetadata(byte* entry, int entryLength, RecycleBinMetadata* metadata)
    {
        byte* path = stackalloc byte[PathCapacity]; int length = Append(entry, entryLength, "META.BIN", path, PathCapacity); int read;
        return length > 0 && StorageStack.ReadFile(path, length, (byte*)metadata, sizeof(RecycleBinMetadata), out read) &&
            read == sizeof(RecycleBinMetadata) && metadata->Magic == MetadataMagic && metadata->Version == 1;
    }

    private static bool ValidateRestoreTarget(int userIndex, byte* path, int length)
    {
        byte* profile = stackalloc byte[PathCapacity]; int profileLength = UserProfileRuntime.BuildProfileRoot(userIndex, profile, PathCapacity);
        if (profileLength <= 0 || length <= profileLength || !PathIsCanonical(path, length) ||
            !StartsWithAsciiInsensitive(path, length, profile, profileLength) || path[profileLength] != (byte)'/') return false;
        return !ContainsAsciiInsensitive(path, length, "/RECYCLE/") &&
            !ContainsAsciiInsensitive(path, length, "/EFI/") &&
            !ContainsAsciiInsensitive(path, length, "/CONFIG/");
    }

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

    private static bool SafeLeafName(byte* value, int length, int maximum)
    {
        if (value == null || length <= 0 || length > maximum ||
            (length == 1 && value[0] == (byte)'.') ||
            (length == 2 && value[0] == (byte)'.' && value[1] == (byte)'.')) return false;
        for (int i = 0; i < length; i++)
            if (value[i] < 0x20 || value[i] == (byte)'/' || value[i] == (byte)'\\' || value[i] == (byte)':') return false;
        return true;
    }

    private static int Append(byte* parent,int parentLength,string child,byte* destination,int capacity){if(parent==null||destination==null||parentLength<=0||parentLength>=capacity)return 0;for(int i=0;i<parentLength;i++)destination[i]=parent[i];int p=parentLength;if(destination[p-1]!=(byte)'/'){if(p>=capacity-1)return 0;destination[p++]=(byte)'/';}fixed(char* c=child){int n=*(int*)((byte*)c-sizeof(int));if(n<=0||p+n>=capacity)return 0;for(int i=0;i<n;i++)destination[p++]=(byte)c[i];}destination[p]=0;return p;}
    private static int AppendBytes(byte* parent,int parentLength,byte* child,int childLength,byte* destination,int capacity){if(parent==null||child==null||destination==null||parentLength<=0||childLength<=0||parentLength>=capacity)return 0;for(int i=0;i<parentLength;i++)destination[i]=parent[i];int p=parentLength;if(destination[p-1]!=(byte)'/'){if(p>=capacity-1)return 0;destination[p++]=(byte)'/';}if(p+childLength>=capacity)return 0;for(int i=0;i<childLength;i++)destination[p++]=child[i];destination[p]=0;return p;}
    private static int NameLength(byte* name){int n=0;while(n<63&&name[n]!=0)n++;return n;}
    private static bool Equals(byte* value,int length,string literal){fixed(char* c=literal){int n=*(int*)((byte*)c-sizeof(int));if(n!=length)return false;for(int i=0;i<n;i++)if(value[i]!=(byte)c[i])return false;return true;}}
    private static bool StartsWithAsciiInsensitive(byte* value,int length,byte* prefix,int prefixLength){if(length<prefixLength)return false;for(int i=0;i<prefixLength;i++)if(Upper(value[i])!=Upper(prefix[i]))return false;return true;}
    private static bool ContainsAsciiInsensitive(byte* value,int length,string literal){fixed(char* c=literal){int n=*(int*)((byte*)c-sizeof(int));for(int i=0;i+n<=length;i++){bool match=true;for(int j=0;j<n;j++)if(Upper(value[i+j])!=Upper((byte)c[j])){match=false;break;}if(match)return true;}return false;}}
    private static byte Upper(byte value)=>value>=(byte)'a'&&value<=(byte)'z'?(byte)(value-32):value;
}

[StructLayout(LayoutKind.Sequential, Pack = 1)]
internal unsafe struct ShortcutWizardState
{
    internal uint Magic;
    internal ushort Version;
    internal DefenderShortcutKind Kind;
    internal byte Destination;
    internal ushort TargetLength;
    internal ushort DisplayNameLength;
    internal ushort ArgumentsLength;
    internal ushort WorkingDirectoryLength;
    internal uint Icon;
    internal byte RunAsAdministrator;
    internal fixed byte Target[192];
    internal fixed byte DisplayName[64];
    internal fixed byte Arguments[192];
    internal fixed byte WorkingDirectory[192];
}

internal static unsafe class ShortcutWizardRuntime
{
    private const uint WizardMagic = 0x31575344U; // DSW1
    private const int PathCapacity = 192;

    internal static void Begin(ShortcutWizardState* state, bool desktop)
    {
        if (state == null) return;
        *state = default; state->Magic = WizardMagic; state->Version = 1;
        state->Kind = DefenderShortcutKind.FileOrFolder; state->Destination = desktop ? (byte)0 : (byte)1;
        state->Icon = 4;
    }

    internal static bool Finish(int userIndex, ShortcutWizardState* state)
    {
        if (state == null || state->Magic != WizardMagic || state->Version != 1 ||
            state->TargetLength == 0 || state->TargetLength > 191 ||
            state->DisplayNameLength == 0 || state->DisplayNameLength > 63 ||
            state->ArgumentsLength > 191 || state->WorkingDirectoryLength > 191 || state->Icon > 255 ||
            !ValidDisplayName(state->DisplayName, state->DisplayNameLength)) return false;
        DesktopCustomizationPolicy policy = default;
        if (!ShortcutShellCompletionRuntime.LoadPolicy(userIndex, &policy) || policy.AllowShortcutCreation == 0) return false;
        byte* destination = stackalloc byte[PathCapacity];
        int length = UserProfileRuntime.BuildProfilePath(userIndex, destination, PathCapacity,
            state->Destination == 0 ? "DESKTOP" : "STARTMENU/PROGRAMS");
        if (length <= 0 || length + state->DisplayNameLength + 5 >= PathCapacity) return false;
        destination[length++] = (byte)'/';
        for (int i = 0; i < state->DisplayNameLength; i++) destination[length++] = Sanitize(state->DisplayName[i]);
        destination[length++] = (byte)'.'; destination[length++] = (byte)'L'; destination[length++] = (byte)'N';
        destination[length++] = (byte)'K'; destination[length] = 0;
        return DefenderShortcutRuntime.Create(destination, length, state->Kind, state->Target, state->TargetLength,
            state->DisplayName, state->DisplayNameLength, (byte)state->Icon, state->Arguments, state->ArgumentsLength,
            state->WorkingDirectory, state->WorkingDirectoryLength, state->RunAsAdministrator != 0, false);
    }

    private static bool ValidDisplayName(byte* value, int length)
    {
        if (value == null || length <= 0 || (length == 1 && value[0] == (byte)'.') ||
            (length == 2 && value[0] == (byte)'.' && value[1] == (byte)'.')) return false;
        for (int i = 0; i < length; i++) if (value[i] < 0x20) return false;
        return true;
    }

    private static byte Sanitize(byte value) => value == (byte)'/' || value == (byte)'\\' || value == (byte)':' ||
        value == (byte)'*' || value == (byte)'?' ? (byte)'_' : value;
}

internal static unsafe class ShortcutShellCompletionRuntime
{
    private const int PathCapacity = 192;
    private const uint PolicyMagic = 0x31504444U; // DDP1

    internal static bool UpdateProperties(byte* shortcutPath, int shortcutLength, DefenderShortcutRecord* properties)
    {
        if (shortcutPath == null || shortcutLength <= 0 || properties == null ||
            !PathIsCanonical(shortcutPath, shortcutLength) ||
            properties->TargetLength == 0 || properties->TargetLength > 191 ||
            properties->DisplayNameLength > 63 || properties->ArgumentsLength > 127 ||
            properties->WorkingDirectoryLength > 127 ||
            ((properties->Kind == DefenderShortcutKind.FileOrFolder || properties->Kind == DefenderShortcutKind.Application) &&
                !PathIsCanonical(properties->Target, properties->TargetLength)) ||
            (properties->WorkingDirectoryLength != 0 &&
                !PathIsCanonical(properties->WorkingDirectory, properties->WorkingDirectoryLength))) return false;
        return DefenderShortcutRuntime.Create(shortcutPath, shortcutLength, properties->Kind,
            properties->Target, properties->TargetLength, properties->DisplayName, properties->DisplayNameLength,
            properties->Icon, properties->Arguments, properties->ArgumentsLength,
            properties->WorkingDirectory, properties->WorkingDirectoryLength,
            properties->RunAsAdministrator != 0, true);
    }

    internal static bool UpdatePropertiesForUser(int userIndex, byte* shortcutPath, int shortcutLength,
        DefenderShortcutRecord* properties)
    {
        DesktopCustomizationPolicy policy = default;
        return LoadPolicy(userIndex, &policy) && policy.AllowShortcutEditing != 0 &&
            UpdateProperties(shortcutPath, shortcutLength, properties);
    }

    internal static bool RepairBrokenLink(byte* shortcutPath, int shortcutLength,
        byte* replacementTarget, int replacementLength)
    {
        DefenderShortcutRecord record = default;
        if (!PathIsCanonical(shortcutPath, shortcutLength) ||
            !DefenderShortcutRuntime.Parse(shortcutPath, shortcutLength, &record) ||
            (record.Kind != DefenderShortcutKind.FileOrFolder && record.Kind != DefenderShortcutKind.Application) ||
            replacementTarget == null || replacementLength <= 0 || replacementLength > 191 ||
            !PathIsCanonical(replacementTarget, replacementLength)) return false;
        uint size, cluster; byte attributes;
        if (StorageStack.GetFileInfo(record.Target, record.TargetLength, out size, out cluster, out attributes)) return false;
        if (!StorageStack.GetFileInfo(replacementTarget, replacementLength, out size, out cluster, out attributes)) return false;
        record.TargetLength = (ushort)replacementLength;
        for (int i = 0; i < replacementLength; i++) record.Target[i] = replacementTarget[i];
        return DefenderShortcutRuntime.Create(shortcutPath, shortcutLength, record.Kind,
            record.Target, record.TargetLength, record.DisplayName, record.DisplayNameLength, record.Icon,
            record.Arguments, record.ArgumentsLength, record.WorkingDirectory, record.WorkingDirectoryLength,
            record.RunAsAdministrator != 0, true);
    }

    internal static bool CreateFromDragDrop(int userIndex, byte* target, int targetLength,
        byte* displayName, int displayNameLength, bool desktop)
    {
        DesktopCustomizationPolicy policy = default;
        if (!LoadPolicy(userIndex, &policy) || policy.AllowShortcutCreation == 0) return false;
        byte* path = stackalloc byte[PathCapacity];
        int rootLength = UserProfileRuntime.BuildProfilePath(userIndex, path, PathCapacity,
            desktop ? "DESKTOP" : "STARTMENU/PROGRAMS");
        if (rootLength <= 0 || target == null || targetLength <= 0 || targetLength > 191 ||
            !PathIsCanonical(target, targetLength) ||
            displayName == null || displayNameLength <= 0 || displayNameLength > 63 ||
            !ValidDisplayName(displayName, displayNameLength)) return false;
        if (rootLength >= PathCapacity - displayNameLength - 6) return false;
        path[rootLength++] = (byte)'/';
        for (int i = 0; i < displayNameLength; i++) path[rootLength++] = Sanitize(displayName[i]);
        path[rootLength++] = (byte)'.'; path[rootLength++] = (byte)'L'; path[rootLength++] = (byte)'N'; path[rootLength++] = (byte)'K'; path[rootLength] = 0;
        return DefenderShortcutRuntime.Create(path, rootLength, DefenderShortcutKind.FileOrFolder,
            target, targetLength, displayName, displayNameLength, 4, null, 0, null, 0, false, true);
    }

    internal static bool MoveStartMenuItem(int userIndex, byte* shortcutPath, int shortcutLength,
        string category)
    {
        DesktopCustomizationPolicy policy = default;
        if (!LoadPolicy(userIndex, &policy) || policy.AllowStartMenuOrganization == 0 ||
            !AllowedCategory(category) || !PathIsCanonical(shortcutPath, shortcutLength) ||
            !DefenderShortcutRuntime.IsShortcutName(shortcutPath, shortcutLength)) return false;
        byte* sourceRoot = stackalloc byte[PathCapacity];
        int sourceRootLength = UserProfileRuntime.BuildProfilePath(userIndex, sourceRoot, PathCapacity, "STARTMENU");
        if (sourceRootLength <= 0 || shortcutLength <= sourceRootLength ||
            !StartsWithAsciiInsensitive(shortcutPath, shortcutLength, sourceRoot, sourceRootLength) ||
            shortcutPath[sourceRootLength] != (byte)'/') return false;
        int nameStart = shortcutLength - 1; while (nameStart >= 0 && shortcutPath[nameStart] != (byte)'/') nameStart--; nameStart++;
        byte* destination = stackalloc byte[PathCapacity];
        int length = UserProfileRuntime.BuildProfilePath(userIndex, destination, PathCapacity, category);
        if (length <= 0 || length + shortcutLength - nameStart + 1 >= PathCapacity) return false;
        destination[length++] = (byte)'/'; for (int i = nameStart; i < shortcutLength; i++) destination[length++] = shortcutPath[i]; destination[length] = 0;
        return StorageStack.MovePath(shortcutPath, shortcutLength, destination, length) == StorageMoveResult.Success;
    }

    internal static bool SavePolicy(int userIndex, DesktopCustomizationPolicy* policy)
    {
        if (policy == null || policy->RecycleRetentionDays > 3650 ||
            policy->RecycleCapacityBytes > 1024UL * 1024UL * 1024UL * 1024UL) return false;
        policy->Magic = PolicyMagic; policy->Version = 1;
        byte* path = stackalloc byte[PathCapacity]; int length = UserProfileRuntime.BuildProfilePath(userIndex, path, PathCapacity, "APPDATA/LOCAL/DESKTOP.POL");
        return length > 0 && Fat32FileSystem.EnsureSystemFile(path, length, (byte*)policy, sizeof(DesktopCustomizationPolicy));
    }

    internal static bool LoadPolicy(int userIndex, DesktopCustomizationPolicy* policy)
    {
        if (policy == null) return false; *policy = default;
        byte* path = stackalloc byte[PathCapacity]; int length = UserProfileRuntime.BuildProfilePath(userIndex, path, PathCapacity, "APPDATA/LOCAL/DESKTOP.POL"); int read;
        if (length > 0 && StorageStack.ReadFile(path, length, (byte*)policy, sizeof(DesktopCustomizationPolicy), out read) &&
            read == sizeof(DesktopCustomizationPolicy) && policy->Magic == PolicyMagic && policy->Version == 1) return true;
        policy->Magic = PolicyMagic; policy->Version = 1; policy->AllowShortcutCreation = 1; policy->AllowShortcutEditing = 1;
        policy->AllowStartMenuOrganization = 1; policy->AllowRecycleRestore = 1; policy->ShowSystemIcons = 1;
        policy->RecycleRetentionDays = 30; policy->RecycleCapacityBytes = 1024UL * 1024UL * 1024UL;
        return SavePolicy(userIndex, policy);
    }

    private static bool AllowedCategory(string category) =>
        LiteralEquals(category, "STARTMENU/PROGRAMS") || LiteralEquals(category, "STARTMENU/GAMES") ||
        LiteralEquals(category, "STARTMENU/CONTROL") || LiteralEquals(category, "STARTMENU/STARTUP");

    private static bool LiteralEquals(string value, string literal)
    {
        fixed (char* valueChars = value)
        fixed (char* literalChars = literal)
        {
            if (valueChars == null) return false;
            int valueLength = *(int*)((byte*)valueChars - sizeof(int));
            int literalLength = *(int*)((byte*)literalChars - sizeof(int));
            if (valueLength != literalLength) return false;
            for (int index = 0; index < valueLength; index++)
                if (valueChars[index] != literalChars[index]) return false;
        }
        return true;
    }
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
    private static bool StartsWithAsciiInsensitive(byte* value,int length,byte* prefix,int prefixLength){if(value==null||prefix==null||length<prefixLength)return false;for(int i=0;i<prefixLength;i++)if(Upper(value[i])!=Upper(prefix[i]))return false;return true;}
    private static byte Upper(byte value)=>value>=(byte)'a'&&value<=(byte)'z'?(byte)(value-32):value;
    private static bool ValidDisplayName(byte* value,int length){if(value==null||length<=0||(length==1&&value[0]==(byte)'.')||(length==2&&value[0]==(byte)'.'&&value[1]==(byte)'.'))return false;for(int i=0;i<length;i++)if(value[i]<0x20)return false;return true;}
    private static byte Sanitize(byte value)=>value==(byte)'/'||value==(byte)'\\'||value==(byte)':'||value==(byte)'*'||value==(byte)'?'?(byte)'_':value;
}
