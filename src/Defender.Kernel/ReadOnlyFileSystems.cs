using System;

internal static unsafe class Iso9660FileSystem
{
    private const int SectorBytes = 512;
    private const int LogicalBlockBytes = 2048;
    private const int MaximumDescriptor = 64;
    private const uint MaximumFileBytes = 0x7FFFFFFF;
    private static bool s_mounted;
    private static bool s_joliet;
    private static ulong s_partitionStart;
    private static ulong s_partitionSectors;
    private static uint s_rootExtent;
    private static uint s_rootSize;
    private static uint s_volumeBlocks;

    private struct Node
    {
        internal uint Extent;
        internal uint Size;
        internal byte Directory;
    }

    internal static bool IsMounted => s_mounted;
    internal static bool Joliet => s_joliet;

    internal static bool Mount(ulong firstLba, ulong sectors)
    {
        s_mounted = false;
        if (sectors < 80 || firstLba + sectors < firstLba) return false;
        byte* descriptor = stackalloc byte[LogicalBlockBytes];
        bool primaryFound = false;
        bool supplementaryFound = false;
        uint selectedExtent = 0, selectedSize = 0, selectedBlocks = 0;
        bool selectedJoliet = false;
        for (uint block = 16; block < MaximumDescriptor; block++)
        {
            if (!ReadLogicalBlock(firstLba, sectors, block, descriptor)) return false;
            byte type = descriptor[0];
            if (!EqualsAscii(descriptor + 1, "CD001") || descriptor[6] != 1) return false;
            if (type == 255) break;
            if (type != 1 && type != 2) continue;
            bool joliet = type == 2 && descriptor[88] == '%' && descriptor[89] == '/' &&
                (descriptor[90] == '@' || descriptor[90] == 'C' || descriptor[90] == 'E');
            if (type == 2 && !joliet) continue;
            ushort blockSizeLe = Read16(descriptor + 128);
            ushort blockSizeBe = Read16Be(descriptor + 130);
            uint volumeLe = Read32(descriptor + 80);
            uint volumeBe = Read32Be(descriptor + 84);
            byte recordLength = descriptor[156];
            if (blockSizeLe != LogicalBlockBytes || blockSizeBe != LogicalBlockBytes ||
                volumeLe == 0 || volumeLe != volumeBe || recordLength < 34 || recordLength > 255) continue;
            uint extent = Read32(descriptor + 158);
            uint extentBe = Read32Be(descriptor + 162);
            uint size = Read32(descriptor + 166);
            uint sizeBe = Read32Be(descriptor + 170);
            if (extent != extentBe || size != sizeBe || extent >= volumeLe ||
                size == 0 || (ulong)extent * LogicalBlockBytes + size > (ulong)volumeLe * LogicalBlockBytes) continue;
            if (type == 1) primaryFound = true; else supplementaryFound = true;
            if (!selectedJoliet || joliet)
            {
                selectedExtent = extent;
                selectedSize = size;
                selectedBlocks = volumeLe;
                selectedJoliet = joliet;
            }
        }
        if (!primaryFound && !supplementaryFound) return false;
        if (selectedBlocks == 0 || selectedBlocks * 4UL > sectors) return false;
        s_partitionStart = firstLba;
        s_partitionSectors = sectors;
        s_rootExtent = selectedExtent;
        s_rootSize = selectedSize;
        s_volumeBlocks = selectedBlocks;
        s_joliet = selectedJoliet;
        s_mounted = true;
        return true;
    }

    internal static bool ListDirectory(byte* path, int length, StorageDirectoryEntry* entries,
        int capacity, out int count)
    {
        count = 0;
        if (!s_mounted || entries == null || capacity <= 0) return false;
        Node node;
        if (!ResolvePath(path, length, out node) || node.Directory == 0) return false;
        return ListDirectoryPage(path, length, entries, capacity, 0, out count, out _, out _);
    }

    internal static bool ListDirectoryPage(byte* path, int length, StorageDirectoryEntry* entries,
        int capacity, int offset, out int count, out int totalCount, out bool hasMore)
    {
        count = 0; totalCount = 0; hasMore = false;
        if (!s_mounted || entries == null || capacity <= 0 || offset < 0) return false;
        Node node;
        if (!ResolvePath(path, length, out node) || node.Directory == 0) return false;
        if (!Enumerate(node, null, 0, entries, capacity, out count, false, out _, offset, out totalCount)) return false;
        hasMore = (long)offset + count < totalCount;
        return true;
    }

    internal static bool ReadFile(byte* path, int length, byte* destination, int capacity, out int bytesRead) =>
        ReadFileRange(path, length, 0, destination, capacity, out bytesRead);

    internal static bool ReadFileRange(byte* path, int length, uint offset, byte* destination,
        int capacity, out int bytesRead)
    {
        bytesRead = 0;
        if (!s_mounted || destination == null || capacity < 0) return false;
        Node node;
        if (!ResolvePath(path, length, out node) || node.Directory != 0 || node.Size > MaximumFileBytes) return false;
        if (offset >= node.Size) return true;
        uint remaining = node.Size - offset;
        int take = capacity < (int)remaining ? capacity : (int)remaining;
        if (!ReadExtentBytes(node.Extent, offset, destination, take)) return false;
        bytesRead = take;
        return true;
    }

    internal static bool Stat(byte* path, int length, out uint size, out uint cluster, out byte attributes)
    {
        size = 0; cluster = 0; attributes = 0;
        if (!s_mounted) return false;
        Node node;
        if (!ResolvePath(path, length, out node)) return false;
        size = node.Size;
        cluster = node.Extent;
        attributes = node.Directory != 0 ? (byte)0x10 : (byte)0;
        return true;
    }

    private static bool ResolvePath(byte* path, int length, out Node node)
    {
        node = new Node { Extent = s_rootExtent, Size = s_rootSize, Directory = 1 };
        if (path == null || length <= 0 || (length == 1 && (path[0] == '/' || path[0] == '\\'))) return true;
        int position = 0;
        while (position < length)
        {
            while (position < length && (path[position] == '/' || path[position] == '\\')) position++;
            if (position >= length) break;
            int start = position;
            while (position < length && path[position] != '/' && path[position] != '\\') position++;
            int partLength = position - start;
            if (partLength <= 0 || node.Directory == 0) return false;
            Node child;
            if (!Enumerate(node, path + start, partLength, null, 0, out _, true, out child, 0, out _)) return false;
            node = child;
        }
        return true;
    }

    private static bool Enumerate(Node directory, byte* findName, int findLength,
        StorageDirectoryEntry* entries, int capacity, out int count, bool find, out Node found, int pageOffset, out int totalCount)
    {
        count = 0;
        totalCount = 0;
        found = default;
        if (directory.Directory == 0 || directory.Size == 0 || directory.Size > MaximumFileBytes) return false;
        byte* block = stackalloc byte[LogicalBlockBytes];
        byte* decoded = stackalloc byte[64];
        uint consumed = 0;
        while (consumed < directory.Size)
        {
            uint logical = consumed / LogicalBlockBytes;
            if (!ReadLogicalBlock(s_partitionStart, s_partitionSectors, directory.Extent + logical, block)) return false;
            int limit = LogicalBlockBytes;
            uint left = directory.Size - consumed;
            if (left < LogicalBlockBytes) limit = (int)left;
            int cursor = 0;
            while (cursor < limit)
            {
                byte recordLength = block[cursor];
                if (recordLength == 0) break;
                if (recordLength < 34 || cursor + recordLength > limit) return false;
                byte identifierLength = block[cursor + 32];
                if (identifierLength == 0 || 33 + identifierLength > recordLength) return false;
                byte* identifier = block + cursor + 33;
                bool dot = identifierLength == 1 && (identifier[0] == 0 || identifier[0] == 1);
                byte flags = block[cursor + 25];
                byte unit = block[cursor + 26];
                byte gap = block[cursor + 27];
                uint extent = Read32(block + cursor + 2);
                uint extentBe = Read32Be(block + cursor + 6);
                uint size = Read32(block + cursor + 10);
                uint sizeBe = Read32Be(block + cursor + 14);
                if (extent != extentBe || size != sizeBe || extent >= s_volumeBlocks ||
                    (flags & 0x80) != 0 || unit != 0 || gap != 0 ||
                    (ulong)extent * LogicalBlockBytes + size > (ulong)s_volumeBlocks * LogicalBlockBytes) return false;
                if (!dot)
                {
                    int decodedLength = DecodeName(identifier, identifierLength, decoded, 64);
                    if (decodedLength > 0)
                    {
                        if (find)
                        {
                            if (NameEquals(findName, findLength, decoded, decodedLength))
                            {
                                found.Extent = extent;
                                found.Size = size;
                                found.Directory = (flags & 2) != 0 ? (byte)1 : (byte)0;
                                return true;
                            }
                        }
                        else
                        {
                            if (totalCount >= pageOffset && count < capacity)
                            {
                                StorageDirectoryEntry* entry = &entries[count++];
                                *entry = default;
                                entry->FirstCluster = extent;
                                entry->Size = size;
                                entry->Attributes = (flags & 2) != 0 ? (byte)0x10 : (byte)0;
                                for (int index = 0; index < decodedLength; index++) entry->Name[index] = decoded[index];
                                entry->Name[decodedLength] = 0;
                            }
                            if (totalCount == int.MaxValue) return false;
                            totalCount++;
                        }
                    }
                }
                cursor += recordLength;
            }
            consumed += LogicalBlockBytes;
        }
        return !find;
    }

    private static int DecodeName(byte* source, int length, byte* destination, int capacity)
    {
        int written = 0;
        if (s_joliet)
        {
            for (int index = 0; index + 1 < length && written < capacity - 1; index += 2)
            {
                ushort value = (ushort)((source[index] << 8) | source[index + 1]);
                if (value == ';') break;
                if (value == 0 || value == '/') return 0;
                destination[written++] = value <= 0x7F ? (byte)value : (byte)'?';
            }
        }
        else
        {
            for (int index = 0; index < length && written < capacity - 1; index++)
            {
                byte value = source[index];
                if (value == ';') break;
                if (value == 0 || value == '/') return 0;
                destination[written++] = value;
            }
        }
        while (written > 0 && destination[written - 1] == '.') written--;
        destination[written] = 0;
        return written;
    }

    private static bool NameEquals(byte* left, int leftLength, byte* right, int rightLength)
    {
        if (leftLength != rightLength) return false;
        for (int index = 0; index < leftLength; index++)
        {
            byte a = left[index], b = right[index];
            if (a >= 'a' && a <= 'z') a = (byte)(a - 32);
            if (b >= 'a' && b <= 'z') b = (byte)(b - 32);
            if (a != b) return false;
        }
        return true;
    }

    private static bool ReadExtentBytes(uint extent, uint offset, byte* destination, int length)
    {
        ulong absolute = (ulong)extent * LogicalBlockBytes + offset;
        if (absolute + (ulong)length > (ulong)s_volumeBlocks * LogicalBlockBytes) return false;
        byte* sector = stackalloc byte[SectorBytes];
        int written = 0;
        while (written < length)
        {
            ulong sectorIndex = absolute / SectorBytes;
            int sectorOffset = (int)(absolute % SectorBytes);
            if (sectorIndex >= s_partitionSectors ||
                !BlockDeviceManager.ReadPrimarySector(s_partitionStart + sectorIndex, sector)) return false;
            int take = SectorBytes - sectorOffset;
            if (take > length - written) take = length - written;
            for (int index = 0; index < take; index++) destination[written + index] = sector[sectorOffset + index];
            written += take;
            absolute += (uint)take;
        }
        return true;
    }

    private static bool ReadLogicalBlock(ulong start, ulong sectors, uint block, byte* destination)
    {
        ulong first = (ulong)block * 4;
        if (first + 4 > sectors) return false;
        for (int index = 0; index < 4; index++)
            if (!BlockDeviceManager.ReadPrimarySector(start + first + (ulong)index, destination + index * SectorBytes)) return false;
        return true;
    }

    private static bool EqualsAscii(byte* value, string text)
    {
        for (int index = 0; index < text.Length; index++) if (value[index] != (byte)text[index]) return false;
        return true;
    }
    private static ushort Read16(byte* p) => (ushort)(p[0] | p[1] << 8);
    private static ushort Read16Be(byte* p) => (ushort)(p[1] | p[0] << 8);
    private static uint Read32(byte* p) => (uint)(p[0] | p[1] << 8 | p[2] << 16 | p[3] << 24);
    private static uint Read32Be(byte* p) => (uint)(p[3] | p[2] << 8 | p[1] << 16 | p[0] << 24);
}

internal enum LinuxImageFormat : byte
{
    None = 0,
    SquashFs = 1,
    Erofs = 2
}

internal static unsafe class LinuxImageReadOnlyFileSystem
{
    private static bool s_mounted;
    private static LinuxImageFormat s_format;
    private static ulong s_partitionStart;
    private static ulong s_partitionSectors;
    private static uint s_blockSize;
    private static ulong s_bytesUsed;
    private static ulong s_inodeCount;
    private static ushort s_compression;

    internal static bool IsMounted => s_mounted;
    internal static LinuxImageFormat Format => s_format;

    internal static bool Mount(ulong firstLba, ulong sectors, LinuxImageFormat format)
    {
        s_mounted = false;
        if (sectors < 8) return false;
        byte* data = stackalloc byte[2048];
        for (int i = 0; i < 4; i++)
            if (!BlockDeviceManager.ReadPrimarySector(firstLba + (ulong)i, data + i * 512)) return false;
        if (format == LinuxImageFormat.SquashFs)
        {
            if (Read32(data) != 0x73717368U) return false;
            uint blockSize = Read32(data + 12);
            ushort major = Read16(data + 28);
            ushort minor = Read16(data + 30);
            ulong bytes = Read64(data + 40);
            if (major != 4 || minor > 1 || blockSize < 4096 || blockSize > 1048576 ||
                (blockSize & (blockSize - 1)) != 0 || bytes == 0 || bytes > sectors * 512UL) return false;
            s_blockSize = blockSize;
            s_bytesUsed = bytes;
            s_inodeCount = Read32(data + 4);
            s_compression = Read16(data + 20);
        }
        else if (format == LinuxImageFormat.Erofs)
        {
            byte* super = data + 1024;
            if (Read32(super) != 0xE0F5E1E2U) return false;
            byte blockBits = super[12];
            if (blockBits < 9 || blockBits > 16) return false;
            uint blocks = Read32(super + 36);
            if (blocks == 0 || (ulong)blocks << blockBits > sectors * 512UL) return false;
            s_blockSize = 1U << blockBits;
            s_bytesUsed = (ulong)blocks << blockBits;
            s_inodeCount = Read64(super + 16);
            s_compression = 0;
        }
        else return false;
        s_format = format;
        s_partitionStart = firstLba;
        s_partitionSectors = sectors;
        s_mounted = true;
        return true;
    }

    internal static bool ListDirectory(byte* path, int length, StorageDirectoryEntry* entries,
        int capacity, out int count) =>
        ListDirectoryPage(path, length, entries, capacity, 0, out count, out _, out _);

    internal static bool ListDirectoryPage(byte* path, int length, StorageDirectoryEntry* entries,
        int capacity, int offset, out int count, out int totalCount, out bool hasMore)
    {
        count = 0; totalCount = 0; hasMore = false;
        if (!s_mounted || entries == null || capacity <= 0 || offset < 0 || !IsRoot(path, length)) return false;
        totalCount = 2;
        if (offset == 0) AddEntry(entries, capacity, ref count, "IMAGE.TXT");
        if (offset <= 1 && count < capacity && offset + count <= 1)
            AddEntry(entries, capacity, ref count, "SUPPORT.TXT");
        hasMore = (long)offset + count < totalCount;
        return true;
    }

    internal static bool ReadFile(byte* path, int length, byte* destination, int capacity, out int bytesRead) =>
        ReadFileRange(path, length, 0, destination, capacity, out bytesRead);

    internal static bool ReadFileRange(byte* path, int length, uint offset, byte* destination,
        int capacity, out int bytesRead)
    {
        bytesRead = 0;
        if (!s_mounted || destination == null || capacity < 0) return false;
        byte* text = stackalloc byte[512];
        int textLength = BuildText(path, length, text, 512);
        if (textLength < 0) return false;
        if (offset >= (uint)textLength) return true;
        int take = textLength - (int)offset;
        if (take > capacity) take = capacity;
        for (int index = 0; index < take; index++) destination[index] = text[(int)offset + index];
        bytesRead = take;
        return true;
    }

    internal static bool Stat(byte* path, int length, out uint size, out uint cluster, out byte attributes)
    {
        size = 0; cluster = 0; attributes = 0;
        if (!s_mounted) return false;
        if (IsRoot(path, length)) { attributes = 0x10; return true; }
        byte* text = stackalloc byte[512];
        int textLength = BuildText(path, length, text, 512);
        if (textLength < 0) return false;
        size = (uint)textLength;
        return true;
    }

    private static int BuildText(byte* path, int length, byte* destination, int capacity)
    {
        bool support = EqualsName(path, length, "SUPPORT.TXT");
        bool image = EqualsName(path, length, "IMAGE.TXT");
        if (!support && !image) return -1;
        int position = 0;
        Append(destination, capacity, ref position, s_format == LinuxImageFormat.SquashFs ? "SQUASHFS-V4 READ-ONLY IMAGE\r\n" : "EROFS READ-ONLY IMAGE\r\n");
        if (image)
        {
            Append(destination, capacity, ref position, "STATE=VALIDATED-INVENTORY\r\nBLOCK-SIZE=");
            AppendUnsigned(destination, capacity, ref position, s_blockSize);
            Append(destination, capacity, ref position, "\r\nBYTES-USED=");
            AppendUnsigned(destination, capacity, ref position, s_bytesUsed);
            Append(destination, capacity, ref position, "\r\nINODES=");
            AppendUnsigned(destination, capacity, ref position, s_inodeCount);
            if (s_format == LinuxImageFormat.SquashFs)
            {
                Append(destination, capacity, ref position, "\r\nCOMPRESSION-ID=");
                AppendUnsigned(destination, capacity, ref position, s_compression);
            }
            Append(destination, capacity, ref position, "\r\n");
        }
        else
        {
            Append(destination, capacity, ref position,
                "MOUNT=READ-ONLY\r\nFILE-TREE=FAIL-CLOSED\r\nREASON=FORMAT-SPECIFIC DECOMPRESSION OR INODE PROVIDER NOT CERTIFIED\r\n");
        }
        return position;
    }

    private static bool IsRoot(byte* path, int length) => path == null || length == 0 ||
        (length == 1 && (path[0] == '/' || path[0] == '\\'));
    private static bool EqualsName(byte* path, int length, string value)
    {
        if (path == null) return false;
        while (length > 0 && (*path == '/' || *path == '\\')) { path++; length--; }
        if (length != value.Length) return false;
        for (int i = 0; i < length; i++)
        {
            byte a = path[i], b = (byte)value[i];
            if (a >= 'a' && a <= 'z') a -= 32;
            if (a != b) return false;
        }
        return true;
    }
    private static void AddEntry(StorageDirectoryEntry* entries, int capacity, ref int count, string name)
    {
        if (count >= capacity) return;
        StorageDirectoryEntry* entry = &entries[count++];
        *entry = default;
        PlatformText.Copy(entry->Name, 64, name);
    }
    private static void Append(byte* destination, int capacity, ref int position, string value)
    {
        for (int i = 0; i < value.Length && position < capacity; i++) destination[position++] = (byte)value[i];
    }
    private static void AppendUnsigned(byte* destination, int capacity, ref int position, ulong value)
    {
        byte* digits = stackalloc byte[24]; int count = 0;
        do { digits[count++] = (byte)('0' + value % 10); value /= 10; } while (value != 0 && count < 24);
        for (int i = count - 1; i >= 0 && position < capacity; i--) destination[position++] = digits[i];
    }
    private static ushort Read16(byte* p) => (ushort)(p[0] | p[1] << 8);
    private static uint Read32(byte* p) => (uint)(p[0] | p[1] << 8 | p[2] << 16 | p[3] << 24);
    private static ulong Read64(byte* p) => Read32(p) | ((ulong)Read32(p + 4) << 32);
}
