using System;
using System.Runtime.InteropServices;

internal enum DefenderShortcutKind : byte
{
    FileOrFolder,
    Application,
    ShellLocation,
    Url
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderShortcutRecord
{
    internal DefenderShortcutKind Kind;
    internal byte Icon;
    internal byte RunAsAdministrator;
    internal byte Reserved;
    internal ushort TargetLength;
    internal ushort ArgumentsLength;
    internal ushort WorkingDirectoryLength;
    internal ushort DisplayNameLength;
    internal fixed byte Target[192];
    internal fixed byte Arguments[128];
    internal fixed byte WorkingDirectory[128];
    internal fixed byte DisplayName[64];
}

internal static unsafe class DefenderShortcutRuntime
{
    internal const string Header = "DEFENDER-LINK-V1";
    private const int FileCapacity = 4096;
    private const int MaximumResolutionDepth = 8;

    internal static bool Create(byte* path, int pathLength, DefenderShortcutKind kind,
        byte* target, int targetLength, byte* displayName, int displayNameLength,
        byte icon, byte* arguments = null, int argumentsLength = 0,
        byte* workingDirectory = null, int workingDirectoryLength = 0,
        bool runAsAdministrator = false, bool systemWrite = false)
    {
        if (path == null || pathLength <= 0 || target == null || targetLength <= 0 ||
            targetLength > 191 || displayNameLength < 0 || displayNameLength > 63 ||
            argumentsLength < 0 || argumentsLength > 127 ||
            workingDirectoryLength < 0 || workingDirectoryLength > 127) return false;

        return MicrosoftShellLinkRuntime.Create(path, pathLength, kind, target, targetLength,
            displayName, displayNameLength, icon, arguments, argumentsLength,
            workingDirectory, workingDirectoryLength, runAsAdministrator, systemWrite);
    }

    internal static bool Parse(byte* path, int pathLength, DefenderShortcutRecord* record)
    {
        if (path == null || pathLength <= 0 || record == null) return false;
        *record = default;
        byte* file = stackalloc byte[FileCapacity];
        int read;
        if (!StorageStack.ReadFile(path, pathLength, file, FileCapacity, out read) || read <= 0) return false;
        if (MicrosoftShellLinkRuntime.IsBinary(file, read))
            return MicrosoftShellLinkRuntime.Parse(file, read, record);
        if (!StartsWith(file, read, Header)) return false;
        byte* temporary = stackalloc byte[192];
        int length = ReadValue(file, read, "TYPE", temporary, 32);
        record->Kind = ParseKind(temporary, length);
        length = ReadValue(file, read, "TARGET", temporary, 192);
        if (length <= 0 || length > 191) return false;
        record->TargetLength = (ushort)length;
        for (int i = 0; i < length; i++) record->Target[i] = temporary[i];
        length = ReadValue(file, read, "NAME", temporary, 64);
        if (length > 63) return false;
        record->DisplayNameLength = (ushort)length;
        for (int i = 0; i < length; i++) record->DisplayName[i] = temporary[i];
        length = ReadValue(file, read, "ARGS", temporary, 128);
        if (length > 127) return false;
        record->ArgumentsLength = (ushort)length;
        for (int i = 0; i < length; i++) record->Arguments[i] = temporary[i];
        length = ReadValue(file, read, "WORKDIR", temporary, 128);
        if (length > 127) return false;
        record->WorkingDirectoryLength = (ushort)length;
        for (int i = 0; i < length; i++) record->WorkingDirectory[i] = temporary[i];
        length = ReadValue(file, read, "ICON", temporary, 16);
        record->Icon = (byte)ParseUnsigned(temporary, length, 255);
        length = ReadValue(file, read, "ADMIN", temporary, 8);
        record->RunAsAdministrator = length > 0 && temporary[0] == (byte)'1' ? (byte)1 : (byte)0;
        return true;
    }

    internal static bool Resolve(byte* shortcutPath, int shortcutPathLength,
        byte* destination, int destinationCapacity, out DefenderShortcutKind kind,
        out byte icon, out bool runAsAdministrator)
    {
        kind = DefenderShortcutKind.FileOrFolder;
        icon = 0;
        runAsAdministrator = false;
        if (destination == null || destinationCapacity <= 1) return false;
        byte* current = stackalloc byte[192];
        if (shortcutPathLength <= 0 || shortcutPathLength >= 192) return false;
        for (int i = 0; i < shortcutPathLength; i++) current[i] = shortcutPath[i];
        int currentLength = shortcutPathLength;
        DefenderShortcutRecord* record = stackalloc DefenderShortcutRecord[1];
        for (int depth = 0; depth < MaximumResolutionDepth; depth++)
        {
            *record = default;
            if (!Parse(current, currentLength, record)) return false;
            kind = record->Kind;
            icon = record->Icon;
            runAsAdministrator = record->RunAsAdministrator != 0;
            int targetLength = record->TargetLength;
            if (targetLength <= 0 || targetLength >= 192) return false;
            byte* resolvedTarget = record->Target;
            bool nested = EndsWithLnk(resolvedTarget, targetLength) && kind == DefenderShortcutKind.FileOrFolder;
            if (!nested)
            {
                if (targetLength >= destinationCapacity) return false;
                for (int i = 0; i < targetLength; i++) destination[i] = resolvedTarget[i];
                destination[targetLength] = 0;
                return true;
            }
            for (int i = 0; i < targetLength; i++) current[i] = resolvedTarget[i];
            currentLength = targetLength;
        }
        return false;
    }

    internal static bool IsShortcutName(byte* name, int length) => EndsWithLnk(name, length);

    private static bool EndsWithLnk(byte* value, int length)
    {
        return value != null && length >= 4 && value[length - 4] == (byte)'.' &&
            Upper(value[length - 3]) == (byte)'L' && Upper(value[length - 2]) == (byte)'N' &&
            Upper(value[length - 1]) == (byte)'K';
    }

    private static DefenderShortcutKind ParseKind(byte* value, int length)
    {
        if (Equals(value, length, "APPLICATION")) return DefenderShortcutKind.Application;
        if (Equals(value, length, "SHELL")) return DefenderShortcutKind.ShellLocation;
        if (Equals(value, length, "URL")) return DefenderShortcutKind.Url;
        return DefenderShortcutKind.FileOrFolder;
    }

    private static string KindName(DefenderShortcutKind kind) => kind switch
    {
        DefenderShortcutKind.Application => "APPLICATION",
        DefenderShortcutKind.ShellLocation => "SHELL",
        DefenderShortcutKind.Url => "URL",
        _ => "PATH"
    };

    private static int ReadValue(byte* file, int length, string key, byte* destination, int capacity)
    {
        if (file == null || destination == null || capacity <= 0) return 0;
        fixed (char* keyChars = key)
        {
            int keyLength = *(int*)((byte*)keyChars - sizeof(int));
            int line = 0;
            while (line < length)
            {
                int end = line;
                while (end < length && file[end] != (byte)'\n' && file[end] != 0) end++;
                int contentEnd = end;
                if (contentEnd > line && file[contentEnd - 1] == (byte)'\r') contentEnd--;
                if (contentEnd - line > keyLength + 1 && file[line + keyLength] == (byte)'=')
                {
                    bool match = true;
                    for (int i = 0; i < keyLength; i++)
                        if (Upper(file[line + i]) != Upper((byte)keyChars[i])) match = false;
                    if (match)
                    {
                        int count = contentEnd - line - keyLength - 1;
                        if (count >= capacity) count = capacity - 1;
                        for (int i = 0; i < count; i++) destination[i] = file[line + keyLength + 1 + i];
                        destination[count] = 0;
                        return count;
                    }
                }
                line = end + 1;
            }
        }
        destination[0] = 0;
        return 0;
    }

    private static bool StartsWith(byte* data, int length, string literal)
    {
        fixed (char* chars = literal)
        {
            int count = *(int*)((byte*)chars - sizeof(int));
            if (length < count) return false;
            for (int i = 0; i < count; i++) if (data[i] != (byte)chars[i]) return false;
            return true;
        }
    }

    private static bool Equals(byte* data, int length, string literal)
    {
        fixed (char* chars = literal)
        {
            int count = *(int*)((byte*)chars - sizeof(int));
            if (length != count) return false;
            for (int i = 0; i < count; i++) if (Upper(data[i]) != Upper((byte)chars[i])) return false;
            return true;
        }
    }

    private static uint ParseUnsigned(byte* data, int length, uint maximum)
    {
        uint value = 0;
        for (int i = 0; i < length; i++)
        {
            if (data[i] < (byte)'0' || data[i] > (byte)'9') break;
            uint digit = (uint)(data[i] - (byte)'0');
            if (value > (maximum - digit) / 10U) return maximum;
            value = value * 10U + digit;
        }
        return value;
    }

    private static void Append(byte* destination, int capacity, ref int position, string value)
    {
        fixed (char* chars = value)
        {
            int length = *(int*)((byte*)chars - sizeof(int));
            for (int i = 0; i < length && position < capacity; i++) destination[position++] = (byte)chars[i];
        }
    }

    private static void AppendBytes(byte* destination, int capacity, ref int position, byte* value, int length)
    {
        for (int i = 0; i < length && position < capacity; i++)
        {
            byte c = value[i];
            if (c == 0 || c == (byte)'\r' || c == (byte)'\n') break;
            destination[position++] = c;
        }
    }

    private static void AppendUnsigned(byte* destination, int capacity, ref int position, uint value)
    {
        byte* digits = stackalloc byte[10];
        int count = 0;
        do { digits[count++] = (byte)('0' + value % 10); value /= 10; } while (value != 0 && count < 10);
        for (int i = count - 1; i >= 0 && position < capacity; i--) destination[position++] = digits[i];
    }

    private static byte Upper(byte value) => value >= (byte)'a' && value <= (byte)'z' ? (byte)(value - 32) : value;
}

internal static unsafe class UserProfileRuntime
{
    private const int MaximumUsers = 8;
    private const int PathCapacity = 192;
    private const int RecycleEntryCapacity = 64;
    private static bool s_initialized;
    private static uint s_recycleSequence;

    internal static bool Initialize()
    {
        if (s_initialized) return true;
        if (!StorageStack.IsWritable) return false;
        if (!EnsureDefaultTemplate()) return false;
        for (int user = 0; user < MaximumUsers; user++)
            if (Kernel.IsUserProfileActive(user) && !EnsureProfile(user)) return false;
        s_initialized = true;
        return true;
    }

    internal static bool EnsureProfile(int userIndex)
    {
        if (!StorageStack.IsWritable || userIndex < 0 || userIndex >= MaximumUsers) return false;
        byte* path = stackalloc byte[PathCapacity];
        int rootLength = BuildProfileRoot(userIndex, path, PathCapacity);
        if (rootLength <= 0 || !Fat32FileSystem.EnsureSystemDirectory(path, rootLength)) return false;
        if (!EnsureChild(path, rootLength, "DESKTOP") ||
            !EnsureChild(path, rootLength, "DOCUMENTS") ||
            !EnsureChild(path, rootLength, "PICTURES") ||
            !EnsureChild(path, rootLength, "MUSIC") ||
            !EnsureChild(path, rootLength, "DOWNLOADS") ||
            !EnsureChild(path, rootLength, "APPDATA") ||
            !EnsureChild(path, rootLength, "APPDATA/LOCAL") ||
            !EnsureChild(path, rootLength, "APPDATA/ROAMING") ||
            !EnsureChild(path, rootLength, "STARTMENU") ||
            !EnsureChild(path, rootLength, "STARTMENU/PROGRAMS") ||
            !EnsureChild(path, rootLength, "STARTMENU/GAMES") ||
            !EnsureChild(path, rootLength, "STARTMENU/CONTROL") ||
            !EnsureChild(path, rootLength, "STARTMENU/STARTUP")) return false;

        int recycleLength = BuildRecycleRoot(userIndex, path, PathCapacity);
        if (recycleLength <= 0 || !Fat32FileSystem.EnsureSystemDirectory(path, recycleLength)) return false;
        return SeedDefaultShortcuts(userIndex) && CopyDefaultShortcuts(userIndex);
    }

    internal static int BuildProfileRoot(int userIndex, byte* destination, int capacity)
    {
        if (destination == null || capacity < 16 || userIndex < 0 || userIndex >= MaximumUsers) return 0;
        int position = Copy(destination, capacity, "USERS/");
        if (userIndex == 0) position += Copy(destination + position, capacity - position, "ADMIN");
        else
        {
            position += Copy(destination + position, capacity - position, "USER");
            if (position >= capacity - 1) return 0;
            destination[position++] = (byte)('0' + userIndex);
            destination[position] = 0;
        }
        return position;
    }

    internal static int BuildProfilePath(int userIndex, byte* destination, int capacity, string child)
    {
        int position = BuildProfileRoot(userIndex, destination, capacity);
        if (position <= 0) return 0;
        if (child == null) return position;
        if (position >= capacity - 1) return 0;
        destination[position++] = (byte)'/';
        position += Copy(destination + position, capacity - position, child);
        return position;
    }

    internal static int BuildRecycleRoot(int userIndex, byte* destination, int capacity)
    {
        if (destination == null || capacity < 16 || userIndex < 0 || userIndex >= MaximumUsers) return 0;
        int position = Copy(destination, capacity, "RECYCLE/");
        position += Copy(destination + position, capacity - position, userIndex == 0 ? "ADMIN" : "USER");
        if (userIndex != 0 && position < capacity - 1) destination[position++] = (byte)('0' + userIndex);
        destination[position] = 0;
        return position;
    }

    internal static bool CreatePackageShortcuts(int userIndex, byte* packageId, int packageIdLength,
        byte* target, int targetLength, byte* displayName, int displayNameLength, byte icon,
        bool desktop, bool startMenu)
    {
        if (packageId == null || packageIdLength <= 0 || packageIdLength > 31 || target == null ||
            targetLength <= 0 || userIndex < 0 || userIndex >= MaximumUsers) return false;
        if (!desktop && !startMenu) return true;
        if (!EnsureProfile(userIndex) || !EnsureDefaultTemplate()) return false;
        if (desktop && !CreatePackageShortcutAt(userIndex, false, "DESKTOP", packageId, packageIdLength,
            target, targetLength, displayName, displayNameLength, icon)) return false;
        if (startMenu && !CreatePackageShortcutAt(userIndex, false, "STARTMENU/PROGRAMS", packageId, packageIdLength,
            target, targetLength, displayName, displayNameLength, icon)) return false;
        // The Default profile is a template for accounts created after installation.
        if (desktop && !CreatePackageShortcutAt(0, true, "DESKTOP", packageId, packageIdLength,
            target, targetLength, displayName, displayNameLength, icon)) return false;
        if (startMenu && !CreatePackageShortcutAt(0, true, "STARTMENU/PROGRAMS", packageId, packageIdLength,
            target, targetLength, displayName, displayNameLength, icon)) return false;
        return true;
    }

    internal static void RemovePackageShortcuts(int userIndex, byte* packageId, int packageIdLength)
    {
        if (packageId == null || packageIdLength <= 0 || packageIdLength > 31) return;
        DeletePackageShortcutAt(userIndex, false, "DESKTOP", packageId, packageIdLength);
        DeletePackageShortcutAt(userIndex, false, "STARTMENU/PROGRAMS", packageId, packageIdLength);
        DeletePackageShortcutAt(0, true, "DESKTOP", packageId, packageIdLength);
        DeletePackageShortcutAt(0, true, "STARTMENU/PROGRAMS", packageId, packageIdLength);
    }

    internal static bool MoveToRecycle(int userIndex, byte* sourcePath, int sourceLength)
    {
        if (!StorageStack.IsWritable || sourcePath == null || sourceLength <= 0 ||
            userIndex < 0 || userIndex >= MaximumUsers) return false;
        byte* root = stackalloc byte[PathCapacity];
        int rootLength = BuildRecycleRoot(userIndex, root, PathCapacity);
        if (rootLength <= 0 || !Fat32FileSystem.EnsureSystemDirectory(root, rootLength)) return false;
        uint sequence = ++s_recycleSequence;
        if (sequence == 0) sequence = ++s_recycleSequence;
        byte* entry = stackalloc byte[PathCapacity];
        byte* infoPath = stackalloc byte[PathCapacity];
        for (int attempt = 0; attempt < 64; attempt++)
        {
            int entryLength = BuildRecycleEntry(root, rootLength, sequence + (uint)attempt, entry, PathCapacity);
            if (entryLength <= 0) return false;
            uint size; uint cluster; byte attributes;
            if (StorageStack.GetFileInfo(entry, entryLength, out size, out cluster, out attributes)) continue;
            if (!Fat32FileSystem.EnsureSystemDirectory(entry, entryLength)) return false;
            StorageMoveResult moved = StorageStack.MovePath(sourcePath, sourceLength, entry, entryLength);
            if (moved != StorageMoveResult.Success)
            {
                Fat32FileSystem.DeleteSystemPath(entry, entryLength, true);
                return false;
            }
            int infoLength = AppendChild(entry, entryLength, "ORIGIN.TXT", infoPath, PathCapacity);
            if (infoLength <= 0 || !Fat32FileSystem.EnsureSystemFile(infoPath, infoLength, sourcePath, sourceLength)) return false;
            if (!RecycleBinCompletionRuntime.WriteMetadata(entry, entryLength, size, attributes)) return false;
            return true;
        }
        return false;
    }

    internal static int RecycleCount(int userIndex)
    {
        byte* path = stackalloc byte[PathCapacity];
        int length = BuildRecycleRoot(userIndex, path, PathCapacity);
        if (length <= 0) return 0;
        StorageDirectoryEntry* entries = stackalloc StorageDirectoryEntry[RecycleEntryCapacity];
        int count;
        if (!StorageStack.ListDirectoryPage(path, length, entries, RecycleEntryCapacity,
            0, out count, out int total, out _)) return 0;
        return total;
    }

    internal static bool EmptyRecycle(int userIndex)
    {
        byte* root = stackalloc byte[PathCapacity];
        int rootLength = BuildRecycleRoot(userIndex, root, PathCapacity);
        if (rootLength <= 0) return false;
        StorageDirectoryEntry* entries = stackalloc StorageDirectoryEntry[RecycleEntryCapacity];
        int count;
        byte* child = stackalloc byte[PathCapacity];
        // Enumerate repeatedly; ListDirectory returns only the first capacity
        // entries and a one-pass implementation silently left files behind.
        while (true)
        {
            if (!StorageStack.ListDirectory(root, rootLength, entries, RecycleEntryCapacity, out count)) return false;
            if (count == 0) return true;
            if (count > RecycleEntryCapacity) count = RecycleEntryCapacity;
            for (int i = 0; i < count; i++)
            {
                byte* name = entries[i].Name;
                int nameLength = 0;
                while (nameLength < 63 && name[nameLength] != 0) nameLength++;
                int childLength = AppendChildBytes(root, rootLength, name, nameLength, child, PathCapacity);
                if (childLength <= 0 || !Fat32FileSystem.DeleteSystemPath(child, childLength, true)) return false;
            }
        }
    }

    private static bool EnsureDefaultTemplate()
    {
        byte* path = stackalloc byte[PathCapacity];
        int root = Copy(path, PathCapacity, "USERS/DEFAULT");
        if (!Fat32FileSystem.EnsureSystemDirectory(path, root)) return false;
        return EnsureChild(path, root, "DESKTOP") && EnsureChild(path, root, "DOCUMENTS") &&
            EnsureChild(path, root, "PICTURES") && EnsureChild(path, root, "MUSIC") &&
            EnsureChild(path, root, "DOWNLOADS") && EnsureChild(path, root, "APPDATA") &&
            EnsureChild(path, root, "APPDATA/LOCAL") && EnsureChild(path, root, "APPDATA/ROAMING") &&
            EnsureChild(path, root, "STARTMENU") && EnsureChild(path, root, "STARTMENU/PROGRAMS") &&
            EnsureChild(path, root, "STARTMENU/GAMES") && EnsureChild(path, root, "STARTMENU/CONTROL") &&
            EnsureChild(path, root, "STARTMENU/STARTUP");
    }

    private static bool CopyDefaultShortcuts(int userIndex)
    {
        return CopyDefaultShortcutDirectory(userIndex, "DESKTOP") &&
            CopyDefaultShortcutDirectory(userIndex, "STARTMENU/PROGRAMS") &&
            CopyDefaultShortcutDirectory(userIndex, "STARTMENU/GAMES") &&
            CopyDefaultShortcutDirectory(userIndex, "STARTMENU/CONTROL");
    }

    private static bool CopyDefaultShortcutDirectory(int userIndex, string child)
    {
        byte* source = stackalloc byte[PathCapacity];
        int sourceLength = Copy(source, PathCapacity, "USERS/DEFAULT/");
        sourceLength += Copy(source + sourceLength, PathCapacity - sourceLength, child);
        StorageDirectoryEntry* entries = stackalloc StorageDirectoryEntry[32];
        int count;
        int pageOffset = 0;
        bool hasMore = false;
        byte* data = stackalloc byte[1024];
        byte* sourceFile = stackalloc byte[PathCapacity];
        byte* destinationFolder = stackalloc byte[PathCapacity];
        byte* destinationFile = stackalloc byte[PathCapacity];
        while (true)
        {
            if (!StorageStack.ListDirectoryPage(source, sourceLength, entries, 32,
                pageOffset, out count, out _, out hasMore)) return pageOffset == 0;
            for (int item = 0; item < count; item++)
            {
            StorageDirectoryEntry* entry = &entries[item];
            if ((entry->Attributes & 0x10) != 0 || entry->Size > 1024) continue;
            byte* name = entry->Name;
            int nameLength = 0;
            while (nameLength < 63 && name[nameLength] != 0) nameLength++;
            if (!DefenderShortcutRuntime.IsShortcutName(name, nameLength)) continue;
            int sourceFileLength = AppendChildBytes(source, sourceLength, name, nameLength, sourceFile, PathCapacity);
            int read;
            if (sourceFileLength <= 0 || !StorageStack.ReadFile(sourceFile, sourceFileLength, data, 1024, out read)) return false;
            int destinationFolderLength = BuildProfilePath(userIndex, destinationFolder, PathCapacity, child);
            int destinationLength = AppendChildBytes(destinationFolder, destinationFolderLength,
                name, nameLength, destinationFile, PathCapacity);
            uint size; uint cluster; byte attributes;
            if (StorageStack.GetFileInfo(destinationFile, destinationLength, out size, out cluster, out attributes)) continue;
            if (!Fat32FileSystem.EnsureSystemFile(destinationFile, destinationLength, data, read)) return false;
            }
            pageOffset += count;
            if (!hasMore) break;
            if (count == 0) return false;
        }
        return true;
    }

    private static bool SeedDefaultShortcuts(int userIndex)
    {
        byte* path = stackalloc byte[PathCapacity];
        byte* target = stackalloc byte[64];
        byte* name = stackalloc byte[64];
        int pathLength = BuildProfilePath(userIndex, path, PathCapacity, "STARTMENU/PROGRAMS/FUSION BROWSER.LNK");
        int targetLength = Copy(target, 64, "app:browser");
        int nameLength = Copy(name, 64, "Fusion Browser");
        if (!ShortcutExists(path, pathLength) && !DefenderShortcutRuntime.Create(path, pathLength,
            DefenderShortcutKind.Application, target, targetLength, name, nameLength, 21, null, 0, null, 0, false, true)) return false;

        pathLength = BuildProfilePath(userIndex, path, PathCapacity, "STARTMENU/PROGRAMS/FILE EXPLORER.LNK");
        targetLength = Copy(target, 64, "app:files");
        nameLength = Copy(name, 64, "File Explorer");
        if (!ShortcutExists(path, pathLength) && !DefenderShortcutRuntime.Create(path, pathLength,
            DefenderShortcutKind.Application, target, targetLength, name, nameLength, 4, null, 0, null, 0, false, true)) return false;

        pathLength = BuildProfilePath(userIndex, path, PathCapacity, "STARTMENU/CONTROL/CONTROL PANEL.LNK");
        targetLength = Copy(target, 64, "app:control");
        nameLength = Copy(name, 64, "Control Panel");
        if (!ShortcutExists(path, pathLength) && !DefenderShortcutRuntime.Create(path, pathLength,
            DefenderShortcutKind.Application, target, targetLength, name, nameLength, 3, null, 0, null, 0, false, true)) return false;
        return true;
    }

    private static bool CreatePackageShortcutAt(int userIndex, bool defaultTemplate, string folder,
        byte* packageId, int packageIdLength, byte* target, int targetLength,
        byte* displayName, int displayNameLength, byte icon)
    {
        byte* path = stackalloc byte[PathCapacity];
        int position = defaultTemplate ? Copy(path, PathCapacity, "USERS/DEFAULT") :
            BuildProfileRoot(userIndex, path, PathCapacity);
        if (position <= 0 || position >= PathCapacity - 2) return false;
        path[position++] = (byte)'/';
        position += Copy(path + position, PathCapacity - position, folder);
        if (position <= 0 || position >= PathCapacity - packageIdLength - 6) return false;
        path[position++] = (byte)'/';
        for (int index = 0; index < packageIdLength; index++) path[position++] = packageId[index];
        path[position++] = (byte)'.'; path[position++] = (byte)'L'; path[position++] = (byte)'N'; path[position++] = (byte)'K';
        path[position] = 0;
        return DefenderShortcutRuntime.Create(path, position, DefenderShortcutKind.FileOrFolder,
            target, targetLength, displayName, displayNameLength, icon, null, 0, null, 0, false, true);
    }

    private static void DeletePackageShortcutAt(int userIndex, bool defaultTemplate, string folder,
        byte* packageId, int packageIdLength)
    {
        byte* path = stackalloc byte[PathCapacity];
        int position = defaultTemplate ? Copy(path, PathCapacity, "USERS/DEFAULT") :
            BuildProfileRoot(userIndex, path, PathCapacity);
        if (position <= 0 || position >= PathCapacity - 2) return;
        path[position++] = (byte)'/';
        position += Copy(path + position, PathCapacity - position, folder);
        if (position <= 0 || position >= PathCapacity - packageIdLength - 6) return;
        path[position++] = (byte)'/';
        for (int index = 0; index < packageIdLength; index++) path[position++] = packageId[index];
        path[position++] = (byte)'.'; path[position++] = (byte)'L'; path[position++] = (byte)'N'; path[position++] = (byte)'K';
        path[position] = 0;
        Fat32FileSystem.DeleteSystemPath(path, position, false);
    }

    private static bool ShortcutExists(byte* path, int length)
    {
        uint size; uint cluster; byte attributes;
        return StorageStack.GetFileInfo(path, length, out size, out cluster, out attributes);
    }

    private static bool EnsureChild(byte* root, int rootLength, string child)
    {
        byte* path = stackalloc byte[PathCapacity];
        int length = AppendChild(root, rootLength, child, path, PathCapacity);
        return length > 0 && Fat32FileSystem.EnsureSystemDirectory(path, length);
    }

    private static int BuildRecycleEntry(byte* root, int rootLength, uint sequence,
        byte* destination, int capacity)
    {
        if (rootLength + 12 >= capacity) return 0;
        for (int i = 0; i < rootLength; i++) destination[i] = root[i];
        int position = rootLength;
        destination[position++] = (byte)'/';
        destination[position++] = (byte)'R';
        byte* digits = stackalloc byte[8];
        int count = 0;
        do { digits[count++] = (byte)('0' + sequence % 10); sequence /= 10; } while (sequence != 0 && count < 8);
        for (int i = count; i < 6; i++) destination[position++] = (byte)'0';
        for (int i = count - 1; i >= 0; i--) destination[position++] = digits[i];
        destination[position] = 0;
        return position;
    }

    private static int AppendChild(byte* root, int rootLength, string child, byte* destination, int capacity)
    {
        if (root == null || destination == null || rootLength <= 0 || rootLength >= capacity - 2) return 0;
        for (int i = 0; i < rootLength; i++) destination[i] = root[i];
        int position = rootLength;
        destination[position++] = (byte)'/';
        position += Copy(destination + position, capacity - position, child);
        return position;
    }

    private static int AppendChildBytes(byte* root, int rootLength, byte* child, int childLength,
        byte* destination, int capacity)
    {
        if (root == null || child == null || destination == null || rootLength <= 0 ||
            childLength <= 0 || rootLength + childLength + 1 >= capacity) return 0;
        for (int i = 0; i < rootLength; i++) destination[i] = root[i];
        int position = rootLength;
        destination[position++] = (byte)'/';
        for (int i = 0; i < childLength; i++) destination[position++] = child[i];
        destination[position] = 0;
        return position;
    }

    private static int Copy(byte* destination, int capacity, string text)
    {
        if (destination == null || capacity <= 0) return 0;
        int position = 0;
        fixed (char* chars = text)
        {
            int length = *(int*)((byte*)chars - sizeof(int));
            while (position < length && position < capacity - 1)
            {
                destination[position] = (byte)chars[position];
                position++;
            }
        }
        destination[position] = 0;
        return position;
    }
}
