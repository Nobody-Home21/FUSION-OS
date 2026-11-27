using System;

// Binary-compatible Microsoft Shell Link (.LNK) reader/writer for the subset
// required by DefenderOS desktop, Start Menu, MSI shortcuts, and interchange
// with Windows Explorer. The implementation follows MS-SHLLINK structures,
// validates all offsets and lengths, and keeps the legacy text parser only as
// a migration fallback in DefenderShortcutRuntime.
internal static unsafe class MicrosoftShellLinkRuntime
{
    internal const uint HeaderSize = 0x4C;
    private const uint HasLinkTargetIdList = 0x00000001;
    private const uint HasLinkInfo = 0x00000002;
    private const uint HasName = 0x00000004;
    private const uint HasRelativePath = 0x00000008;
    private const uint HasWorkingDir = 0x00000010;
    private const uint HasArguments = 0x00000020;
    private const uint HasIconLocation = 0x00000040;
    private const uint IsUnicode = 0x00000080;
    private const uint RunAsUser = 0x00002000;
    private const uint FileAttributeDirectory = 0x00000010;
    private const uint FileAttributeArchive = 0x00000020;
    private const int MaximumFileBytes = 4096;

    private static byte ClsidByte(int index) => index switch
    {
        0 => 0x01, 1 => 0x14, 2 => 0x02, 3 => 0x00,
        4 => 0x00, 5 => 0x00, 6 => 0x00, 7 => 0x00,
        8 => 0xC0, 9 => 0x00, 10 => 0x00, 11 => 0x00,
        12 => 0x00, 13 => 0x00, 14 => 0x00, 15 => 0x46, _ => 0
    };

    internal static bool IsBinary(byte* file, int length)
    {
        if (file == null || length < (int)HeaderSize || Read32(file) != HeaderSize) return false;
        for (int i = 0; i < 16; i++) if (file[4 + i] != ClsidByte(i)) return false;
        return true;
    }

    internal static bool Create(byte* path, int pathLength, DefenderShortcutKind kind,
        byte* target, int targetLength, byte* displayName, int displayNameLength,
        byte icon, byte* arguments, int argumentsLength, byte* workingDirectory,
        int workingDirectoryLength, bool runAsAdministrator, bool systemWrite)
    {
        if (path == null || pathLength <= 0 || target == null || targetLength <= 0 ||
            targetLength > 191 || displayNameLength < 0 || displayNameLength > 63 ||
            argumentsLength < 0 || argumentsLength > 127 || workingDirectoryLength < 0 ||
            workingDirectoryLength > 127) return false;

        byte* file = stackalloc byte[MaximumFileBytes];
        for (int i = 0; i < MaximumFileBytes; i++) file[i] = 0;
        uint flags = IsUnicode | HasRelativePath;
        if (displayName != null && displayNameLength > 0) flags |= HasName;
        if (workingDirectory != null && workingDirectoryLength > 0) flags |= HasWorkingDir;
        if (arguments != null && argumentsLength > 0) flags |= HasArguments;
        if (runAsAdministrator) flags |= RunAsUser;

        Write32(file, HeaderSize);
        for (int i = 0; i < 16; i++) file[4 + i] = ClsidByte(i);
        Write32(file + 20, flags);
        Write32(file + 24, kind == DefenderShortcutKind.FileOrFolder ? FileAttributeArchive : FileAttributeArchive);
        Write32(file + 56, icon); // IconIndex
        Write32(file + 60, 1);    // SW_SHOWNORMAL

        int position = (int)HeaderSize;
        // StringData has a fixed MS-SHLLINK order: NAME, RELATIVE_PATH,
        // WORKING_DIR, COMMAND_LINE_ARGUMENTS, ICON_LOCATION.
        if ((flags & HasName) != 0 && !WriteUnicodeString(file, MaximumFileBytes, ref position,
            displayName, displayNameLength, false)) return false;
        if (!WriteUnicodeString(file, MaximumFileBytes, ref position, target, targetLength, true)) return false;
        if ((flags & HasWorkingDir) != 0 && !WriteUnicodeString(file, MaximumFileBytes, ref position,
            workingDirectory, workingDirectoryLength, true)) return false;
        if ((flags & HasArguments) != 0 && !WriteUnicodeString(file, MaximumFileBytes, ref position,
            arguments, argumentsLength, false)) return false;
        if (position + 4 > MaximumFileBytes) return false;
        Write32(file + position, 0); // TerminalBlock
        position += 4;

        if (systemWrite) return Fat32FileSystem.EnsureSystemFile(path, pathLength, file, position);
        return StorageStack.CreateFile(path, pathLength, file, position, true) == StorageOperationResult.Success;
    }

    internal static bool Parse(byte* file, int length, DefenderShortcutRecord* record)
    {
        if (!IsBinary(file, length) || record == null) return false;
        *record = default;
        uint flags = Read32(file + 20);
        record->Icon = (byte)(Read32(file + 56) & 0xFF);
        record->RunAsAdministrator = (flags & RunAsUser) != 0 ? (byte)1 : (byte)0;
        int position = (int)HeaderSize;

        if ((flags & HasLinkTargetIdList) != 0)
        {
            if (position + 2 > length) return false;
            int bytes = Read16(file + position);
            position += 2;
            if (bytes < 0 || position > length - bytes) return false;
            position += bytes;
        }

        byte* linkInfoTarget = stackalloc byte[192];
        int linkInfoTargetLength = 0;
        if ((flags & HasLinkInfo) != 0)
        {
            if (position + 4 > length) return false;
            uint linkInfoBytes = Read32(file + position);
            if (linkInfoBytes < 0x1C || linkInfoBytes > (uint)(length - position)) return false;
            linkInfoTargetLength = ReadLinkInfoTarget(file + position, (int)linkInfoBytes,
                linkInfoTarget, 192);
            position += (int)linkInfoBytes;
        }

        bool unicode = (flags & IsUnicode) != 0;
        byte* name = stackalloc byte[64];
        byte* relative = stackalloc byte[192];
        byte* workdir = stackalloc byte[128];
        byte* arguments = stackalloc byte[128];
        int nameLength = 0, relativeLength = 0, workdirLength = 0, argumentsLength = 0;

        if ((flags & HasName) != 0 && !ReadStringData(file, length, ref position, unicode,
            name, 64, out nameLength)) return false;
        if ((flags & HasRelativePath) != 0 && !ReadStringData(file, length, ref position, unicode,
            relative, 192, out relativeLength)) return false;
        if ((flags & HasWorkingDir) != 0 && !ReadStringData(file, length, ref position, unicode,
            workdir, 128, out workdirLength)) return false;
        if ((flags & HasArguments) != 0 && !ReadStringData(file, length, ref position, unicode,
            arguments, 128, out argumentsLength)) return false;
        if ((flags & HasIconLocation) != 0)
        {
            byte* ignored = stackalloc byte[2]; int ignoredLength;
            if (!ReadStringData(file, length, ref position, unicode, ignored, 2, out ignoredLength)) return false;
        }

        byte* selected = linkInfoTargetLength > 0 ? linkInfoTarget : relative;
        int selectedLength = linkInfoTargetLength > 0 ? linkInfoTargetLength : relativeLength;
        if (selectedLength <= 0 || selectedLength > 191) return false;
        NormalizeDefenderPath(selected, selectedLength);
        record->TargetLength = (ushort)selectedLength;
        for (int i = 0; i < selectedLength; i++) record->Target[i] = selected[i];
        record->DisplayNameLength = (ushort)nameLength;
        for (int i = 0; i < nameLength; i++) record->DisplayName[i] = name[i];
        record->ArgumentsLength = (ushort)argumentsLength;
        for (int i = 0; i < argumentsLength; i++) record->Arguments[i] = arguments[i];
        record->WorkingDirectoryLength = (ushort)workdirLength;
        for (int i = 0; i < workdirLength; i++) record->WorkingDirectory[i] = workdir[i];
        record->Kind = ClassifyTarget(selected, selectedLength);
        return true;
    }

    private static int ReadLinkInfoTarget(byte* linkInfo, int length, byte* destination, int capacity)
    {
        if (length < 0x1C || destination == null || capacity <= 1) return 0;
        uint headerSize = Read32(linkInfo + 4);
        if (headerSize < 0x1C || headerSize > (uint)length) return 0;
        uint ansiOffset = Read32(linkInfo + 16);
        uint unicodeOffset = headerSize >= 0x24 ? Read32(linkInfo + 28) : 0;
        if (unicodeOffset != 0 && unicodeOffset < (uint)length)
            return ReadTerminatedUtf16(linkInfo + unicodeOffset, length - (int)unicodeOffset,
                destination, capacity, true);
        if (ansiOffset != 0 && ansiOffset < (uint)length)
            return ReadTerminatedAnsi(linkInfo + ansiOffset, length - (int)ansiOffset,
                destination, capacity, true);
        return 0;
    }

    private static bool ReadStringData(byte* file, int length, ref int position, bool unicode,
        byte* destination, int capacity, out int written)
    {
        written = 0;
        if (position + 2 > length || destination == null || capacity <= 0) return false;
        int characters = Read16(file + position);
        position += 2;
        int bytes = unicode ? characters * 2 : characters;
        if (characters < 0 || bytes < 0 || position > length - bytes) return false;
        written = unicode
            ? DecodeUtf16(file + position, bytes, destination, capacity)
            : DecodeAnsi(file + position, bytes, destination, capacity);
        position += bytes;
        return written >= 0;
    }

    private static bool WriteUnicodeString(byte* file, int capacity, ref int position,
        byte* utf8, int utf8Length, bool normalizePath)
    {
        if (position + 2 > capacity) return false;
        int countPosition = position;
        position += 2;
        int characters = 0;
        int source = 0;
        while (source < utf8Length)
        {
            uint codepoint = DecodeUtf8(utf8, utf8Length, ref source);
            if (codepoint == 0 || codepoint > 0x10FFFFU || (codepoint >= 0xD800U && codepoint <= 0xDFFFU))
                codepoint = 0xFFFDU;
            if (normalizePath && codepoint == '/') codepoint = '\\';
            if (codepoint <= 0xFFFFU)
            {
                if (position + 2 > capacity || characters == 0xFFFF) return false;
                Write16(file + position, (ushort)codepoint); position += 2; characters++;
            }
            else
            {
                if (position + 4 > capacity || characters > 0xFFFD) return false;
                codepoint -= 0x10000U;
                Write16(file + position, (ushort)(0xD800U | (codepoint >> 10)));
                Write16(file + position + 2, (ushort)(0xDC00U | (codepoint & 0x3FFU)));
                position += 4; characters += 2;
            }
        }
        Write16(file + countPosition, (ushort)characters);
        return true;
    }

    private static int DecodeUtf16(byte* data, int bytes, byte* destination, int capacity)
    {
        int output = 0;
        for (int position = 0; position + 1 < bytes; position += 2)
        {
            uint codepoint = Read16(data + position);
            if (codepoint >= 0xD800U && codepoint <= 0xDBFFU && position + 3 < bytes)
            {
                uint low = Read16(data + position + 2);
                if (low >= 0xDC00U && low <= 0xDFFFU)
                {
                    codepoint = 0x10000U + ((codepoint - 0xD800U) << 10) + (low - 0xDC00U);
                    position += 2;
                }
            }
            if (!AppendUtf8(destination, capacity, ref output, codepoint)) return -1;
        }
        if (output < capacity) destination[output] = 0;
        return output;
    }

    private static int DecodeAnsi(byte* data, int bytes, byte* destination, int capacity)
    {
        if (bytes >= capacity) return -1;
        for (int i = 0; i < bytes; i++) destination[i] = data[i] == (byte)'\\' ? (byte)'/' : data[i];
        destination[bytes] = 0;
        return bytes;
    }

    private static int ReadTerminatedUtf16(byte* data, int bytes, byte* destination, int capacity,
        bool normalizePath)
    {
        int end = 0;
        while (end + 1 < bytes && Read16(data + end) != 0) end += 2;
        int written = DecodeUtf16(data, end, destination, capacity);
        if (written > 0 && normalizePath) NormalizeDefenderPath(destination, written);
        return written;
    }

    private static int ReadTerminatedAnsi(byte* data, int bytes, byte* destination, int capacity,
        bool normalizePath)
    {
        int end = 0;
        while (end < bytes && data[end] != 0) end++;
        int written = DecodeAnsi(data, end, destination, capacity);
        if (written > 0 && normalizePath) NormalizeDefenderPath(destination, written);
        return written;
    }

    private static void NormalizeDefenderPath(byte* value, int length)
    {
        for (int i = 0; i < length; i++) if (value[i] == (byte)'\\') value[i] = (byte)'/';
    }

    private static DefenderShortcutKind ClassifyTarget(byte* target, int length)
    {
        if (StartsWithIgnoreCase(target, length, "HTTP:") || StartsWithIgnoreCase(target, length, "HTTPS:"))
            return DefenderShortcutKind.Url;
        if (StartsWithIgnoreCase(target, length, "SHELL:")) return DefenderShortcutKind.ShellLocation;
        if (EndsWithIgnoreCase(target, length, ".EXE") || EndsWithIgnoreCase(target, length, ".DEXE") ||
            EndsWithIgnoreCase(target, length, ".APP")) return DefenderShortcutKind.Application;
        return DefenderShortcutKind.FileOrFolder;
    }

    private static bool StartsWithIgnoreCase(byte* value, int length, string literal)
    {
        fixed (char* chars = literal)
        {
            int count = *(int*)((byte*)chars - sizeof(int));
            if (length < count) return false;
            for (int i = 0; i < count; i++) if (Upper(value[i]) != Upper((byte)chars[i])) return false;
            return true;
        }
    }

    private static bool EndsWithIgnoreCase(byte* value, int length, string literal)
    {
        fixed (char* chars = literal)
        {
            int count = *(int*)((byte*)chars - sizeof(int));
            if (length < count) return false;
            int start = length - count;
            for (int i = 0; i < count; i++) if (Upper(value[start + i]) != Upper((byte)chars[i])) return false;
            return true;
        }
    }

    private static uint DecodeUtf8(byte* data, int length, ref int position)
    {
        byte first = data[position++];
        if (first < 0x80) return first;
        if ((first & 0xE0) == 0xC0 && position < length)
            return (uint)((first & 0x1F) << 6) | (uint)(data[position++] & 0x3F);
        if ((first & 0xF0) == 0xE0 && position + 1 < length)
        {
            uint value = (uint)((first & 0x0F) << 12) |
                (uint)((data[position] & 0x3F) << 6) | (uint)(data[position + 1] & 0x3F);
            position += 2; return value;
        }
        if ((first & 0xF8) == 0xF0 && position + 2 < length)
        {
            uint value = (uint)((first & 0x07) << 18) |
                (uint)((data[position] & 0x3F) << 12) |
                (uint)((data[position + 1] & 0x3F) << 6) | (uint)(data[position + 2] & 0x3F);
            position += 3; return value;
        }
        return 0xFFFDU;
    }

    private static bool AppendUtf8(byte* destination, int capacity, ref int position, uint value)
    {
        if (value <= 0x7FU)
        {
            if (position + 1 >= capacity) return false;
            destination[position++] = (byte)value; return true;
        }
        if (value <= 0x7FFU)
        {
            if (position + 2 >= capacity) return false;
            destination[position++] = (byte)(0xC0U | (value >> 6));
            destination[position++] = (byte)(0x80U | (value & 0x3FU)); return true;
        }
        if (value <= 0xFFFFU)
        {
            if (position + 3 >= capacity) return false;
            destination[position++] = (byte)(0xE0U | (value >> 12));
            destination[position++] = (byte)(0x80U | ((value >> 6) & 0x3FU));
            destination[position++] = (byte)(0x80U | (value & 0x3FU)); return true;
        }
        if (position + 4 >= capacity) return false;
        destination[position++] = (byte)(0xF0U | (value >> 18));
        destination[position++] = (byte)(0x80U | ((value >> 12) & 0x3FU));
        destination[position++] = (byte)(0x80U | ((value >> 6) & 0x3FU));
        destination[position++] = (byte)(0x80U | (value & 0x3FU)); return true;
    }

    private static byte Upper(byte value) => value >= (byte)'a' && value <= (byte)'z' ? (byte)(value - 32) : value;
    private static ushort Read16(byte* p) => (ushort)(p[0] | p[1] << 8);
    private static uint Read32(byte* p) => (uint)(p[0] | p[1] << 8 | p[2] << 16 | p[3] << 24);
    private static void Write16(byte* p, ushort v) { p[0] = (byte)v; p[1] = (byte)(v >> 8); }
    private static void Write32(byte* p, uint v) { p[0]=(byte)v; p[1]=(byte)(v>>8); p[2]=(byte)(v>>16); p[3]=(byte)(v>>24); }
}
