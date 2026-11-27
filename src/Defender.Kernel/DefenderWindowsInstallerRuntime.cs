using System.Runtime.InteropServices;

internal enum DefenderMsiResult : byte
{
    Success = 0,
    InvalidPackage = 1,
    UnsupportedStorage = 2,
    UnsupportedSchema = 3,
    UnsafePackage = 4,
    IoFailure = 5,
    NoSpace = 6,
    AlreadyInstalled = 7,
    NotInstalled = 8,
    TransactionFailure = 9
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderMsiColumn
{
    internal ushort TableIndex;
    internal ushort Number;
    internal ushort Type;
    internal ushort StorageOffset;
    internal byte Width;
    internal byte Reserved0;
    internal ushort Reserved1;
    internal uint NameStringId;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderMsiTable
{
    internal uint NameStringId;
    internal int FirstColumn;
    internal ushort ColumnCount;
    internal ushort RowBytes;
    internal uint RowCount;
    internal byte* Stream;
    internal int StreamBytes;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderCompoundStorage
{
    internal byte* File;
    internal int FileBytes;
    internal int SectorBytes;
    internal int MiniSectorBytes;
    internal uint MiniStreamCutoff;
    internal uint FirstDirectorySector;
    internal uint FirstMiniFatSector;
    internal uint MiniFatSectorCount;
    internal uint FirstDifatSector;
    internal uint DifatSectorCount;
    internal uint* FatSectorIds;
    internal int FatSectorCount;
    internal byte* Directory;
    internal int DirectoryBytes;
    internal byte* MiniFat;
    internal int MiniFatBytes;
    internal byte* MiniStream;
    internal int MiniStreamBytes;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderMsiDatabase
{
    internal DefenderCompoundStorage Storage;
    internal byte* StringPool;
    internal int StringPoolBytes;
    internal byte* StringData;
    internal int StringDataBytes;
    internal int StringReferenceBytes;
    internal int StringCount;
    internal DefenderMsiTable* Tables;
    internal int TableCount;
    internal DefenderMsiColumn* Columns;
    internal int ColumnCount;
}

internal static unsafe class DefenderWindowsInstallerRuntime
{
    private const int MaximumPackageBytes = 64 * 1024 * 1024;
    private const int MaximumTables = 128;
    private const int MaximumColumns = 768;
    private const int MaximumStreamBytes = 64 * 1024 * 1024;
    private const int MaximumChainSectors = 131072;
    private const int RegistryCapacity = 32768;
    private const uint FreeSector = 0xFFFFFFFFU;
    private const uint EndOfChain = 0xFFFFFFFEU;
    private const uint FatSector = 0xFFFFFFFDU;
    private const uint DifatSector = 0xFFFFFFFCU;
    private const ushort MsiTypeString = 0x0800;

    internal static DefenderMsiResult Inspect(byte* path, int pathLength, bool verbose)
    {
        DefenderMsiDatabase database = default;
        DefenderMsiResult result = Open(path, pathLength, &database);
        if (result != DefenderMsiResult.Success)
        {
            if (verbose) Kernel.ConsoleWriteLine(Describe(result));
            Close(&database);
            return result;
        }
        if (verbose) PrintSummary(&database);
        Close(&database);
        return DefenderMsiResult.Success;
    }

    internal static DefenderMsiResult Install(byte* path, int pathLength)
    {
        DefenderMsiTransactionRuntime.RecoverIfRequired();
        DefenderMsiDatabase database = default;
        DefenderMsiResult result = Open(path, pathLength, &database);
        if (result != DefenderMsiResult.Success) { Close(&database); return result; }
        if (ContainsUnsafeActions(&database)) { Close(&database); return DefenderMsiResult.UnsafePackage; }

        byte* productCode = stackalloc byte[80];
        byte* productName = stackalloc byte[96];
        byte* productVersion = stackalloc byte[48];
        int productCodeLength = ReadProperty(&database, "ProductCode", productCode, 80);
        int productNameLength = ReadProperty(&database, "ProductName", productName, 96);
        int productVersionLength = ReadProperty(&database, "ProductVersion", productVersion, 48);
        if (productCodeLength <= 0) { Close(&database); return DefenderMsiResult.UnsupportedSchema; }
        if (productNameLength <= 0) productNameLength = CopyLiteral(productName, 96, "Unnamed Windows Product");
        if (IsRegistered(productCode, productCodeLength)) { Close(&database); return DefenderMsiResult.AlreadyInstalled; }

        byte* cacheDirectory = stackalloc byte[64];
        int cacheDirectoryLength = CopyLiteral(cacheDirectory, 64, "PROGRAMS/COMPAT/WINDOWS/INSTALLER");
        StorageOperationResult createDirectory = StorageStack.CreateDirectory(cacheDirectory, cacheDirectoryLength);
        if (createDirectory != StorageOperationResult.Success &&
            createDirectory != StorageOperationResult.DestinationExists)
        {
            Close(&database);
            return DefenderMsiResult.IoFailure;
        }

        byte* cachedPath = stackalloc byte[192];
        int cachedPathLength = JoinBaseName(cachedPath, 192, cacheDirectory, cacheDirectoryLength, path, pathLength);
        if (cachedPathLength <= 0 || !DefenderMsiTransactionRuntime.Begin(productCode, productCodeLength,
            productName, productNameLength, cachedPath, cachedPathLength))
        {
            Close(&database);
            return DefenderMsiResult.TransactionFailure;
        }

        StorageOperationResult copied = StorageStack.CopyPath(path, pathLength,
            cacheDirectory, cacheDirectoryLength);
        if (copied != StorageOperationResult.Success)
        {
            DefenderMsiTransactionRuntime.Abort();
            Close(&database);
            return copied == StorageOperationResult.NoSpace ? DefenderMsiResult.NoSpace : DefenderMsiResult.IoFailure;
        }
        if (!DefenderMsiTransactionRuntime.Advance(DefenderMsiTransactionPhase.PackageCached))
        {
            DefenderMsiTransactionRuntime.Abort(); Close(&database);
            return DefenderMsiResult.TransactionFailure;
        }
        result = DefenderMsiDeploymentRuntime.Install(&database, path, pathLength, productCode,
            productCodeLength, productName, productNameLength);
        if (result != DefenderMsiResult.Success ||
            !DefenderMsiTransactionRuntime.Advance(DefenderMsiTransactionPhase.PayloadDeployed))
        {
            DefenderMsiTransactionRuntime.Abort(); Close(&database);
            return result == DefenderMsiResult.Success ? DefenderMsiResult.TransactionFailure : result;
        }
        if (!RegisterProduct(productCode, productCodeLength, productName, productNameLength,
                productVersion, productVersionLength, cachedPath, cachedPathLength) ||
            !DefenderMsiTransactionRuntime.Advance(DefenderMsiTransactionPhase.ProductRegistered) ||
            !DefenderMsiTransactionRuntime.Commit())
        {
            DefenderMsiTransactionRuntime.Abort();
            Close(&database);
            return DefenderMsiResult.TransactionFailure;
        }
        Close(&database);
        return DefenderMsiResult.Success;
    }

    internal static void RollbackProductRegistration(byte* productCode, int productCodeLength)
    {
        DefenderMsiResult result = Uninstall(productCode, productCodeLength);
        _ = result;
    }

    internal static DefenderMsiResult Uninstall(byte* productCode, int productCodeLength)
    {
        if (productCode == null || productCodeLength <= 0 || productCodeLength >= 80)
            return DefenderMsiResult.InvalidPackage;
        byte* registryPath = stackalloc byte[40];
        int registryPathLength = CopyLiteral(registryPath, 40, "CONFIG/MSIPRODUCTS.CFG");
        byte* registry = (byte*)Kernel.AllocateKernelMemory(RegistryCapacity, 16);
        byte* rewritten = (byte*)Kernel.AllocateKernelMemory(RegistryCapacity, 16);
        if (registry == null || rewritten == null)
        {
            if (registry != null) Kernel.FreeKernelMemory(registry);
            if (rewritten != null) Kernel.FreeKernelMemory(rewritten);
            return DefenderMsiResult.NoSpace;
        }
        int read;
        if (!StorageStack.ReadFile(registryPath, registryPathLength, registry, RegistryCapacity, out read))
        {
            Kernel.FreeKernelMemory(registry); Kernel.FreeKernelMemory(rewritten);
            return DefenderMsiResult.NotInstalled;
        }
        int source = 0, destination = 0;
        bool found = false;
        byte* cachePath = stackalloc byte[192];
        int cachePathLength = 0;
        while (source < read)
        {
            int lineStart = source;
            while (source < read && registry[source] != (byte)'\n') source++;
            int lineEnd = source < read ? source + 1 : source;
            int lineLength = lineEnd - lineStart;
            if (LineHasCode(registry + lineStart, lineLength, productCode, productCodeLength))
            {
                found = true;
                cachePathLength = CopyField(registry + lineStart, lineLength, "CACHE=", cachePath, 192);
            }
            else
            {
                if (destination + lineLength > RegistryCapacity) { found = false; break; }
                for (int index = 0; index < lineLength; index++) rewritten[destination++] = registry[lineStart + index];
            }
            source = lineEnd;
        }
        if (!found)
        {
            Kernel.FreeKernelMemory(registry); Kernel.FreeKernelMemory(rewritten);
            return DefenderMsiResult.NotInstalled;
        }
        DefenderMsiDeploymentRuntime.Uninstall(productCode, productCodeLength);
        if (cachePathLength > 0) StorageStack.DeletePath(cachePath, cachePathLength, false);
        StorageOperationResult update = StorageStack.CreateFile(registryPath, registryPathLength,
            rewritten, destination, true);
        Kernel.FreeKernelMemory(registry); Kernel.FreeKernelMemory(rewritten);
        return update == StorageOperationResult.Success ? DefenderMsiResult.Success : DefenderMsiResult.IoFailure;
    }

    internal static string Describe(DefenderMsiResult result)
    {
        switch (result)
        {
            case DefenderMsiResult.Success: return "msi: package database validated and transaction completed";
            case DefenderMsiResult.InvalidPackage: return "msi: invalid or malformed compound-file package";
            case DefenderMsiResult.UnsupportedStorage: return "msi: unsupported compound-file storage version or chain";
            case DefenderMsiResult.UnsupportedSchema: return "msi: required MSI relational tables or product metadata are missing";
            case DefenderMsiResult.UnsafePackage: return "msi: package rejected because an action or registration type cannot be isolated safely";
            case DefenderMsiResult.IoFailure: return "msi: storage operation failed";
            case DefenderMsiResult.NoSpace: return "msi: insufficient memory or storage";
            case DefenderMsiResult.AlreadyInstalled: return "msi: product is already registered";
            case DefenderMsiResult.NotInstalled: return "msi: product is not registered";
            case DefenderMsiResult.TransactionFailure: return "msi: transaction journal, registration, or rollback failed";
            default: return "msi: unknown result";
        }
    }

    internal static DefenderMsiResult Open(byte* path, int pathLength, DefenderMsiDatabase* database)
    {
        if (path == null || pathLength <= 0 || database == null) return DefenderMsiResult.InvalidPackage;
        *database = default;
        uint fileBytes, cluster; byte attributes;
        if (!StorageStack.GetFileInfo(path, pathLength, out fileBytes, out cluster, out attributes) ||
            (attributes & 0x10) != 0 || fileBytes < 512 || fileBytes > MaximumPackageBytes)
            return DefenderMsiResult.InvalidPackage;
        database->Storage.File = (byte*)Kernel.AllocateKernelMemory(fileBytes, 16);
        if (database->Storage.File == null) return DefenderMsiResult.NoSpace;
        database->Storage.FileBytes = (int)fileBytes;
        int read;
        if (!StorageStack.ReadFile(path, pathLength, database->Storage.File, (int)fileBytes, out read) ||
            read != (int)fileBytes) return DefenderMsiResult.IoFailure;
        DefenderMsiResult storageResult = OpenCompoundStorage(&database->Storage);
        if (storageResult != DefenderMsiResult.Success) return storageResult;
        if (!ReadNamedStream(&database->Storage, "_StringPool", false,
            &database->StringPool, &database->StringPoolBytes) ||
            !ReadNamedStream(&database->Storage, "_StringData", false,
            &database->StringData, &database->StringDataBytes))
            return DefenderMsiResult.UnsupportedSchema;
        if (database->StringPoolBytes < 4) return DefenderMsiResult.UnsupportedSchema;
        database->StringReferenceBytes = (Read16(database->StringPool + 2) & 0x8000) != 0 ? 3 : 2;
        database->StringCount = (database->StringPoolBytes - 4) / 4;
        if (database->StringReferenceBytes < 2 || database->StringCount <= 0)
            return DefenderMsiResult.UnsupportedSchema;
        return LoadSchema(database);
    }

    private static DefenderMsiResult OpenCompoundStorage(DefenderCompoundStorage* storage)
    {
        byte* file = storage->File;
        if (file == null || storage->FileBytes < 512 || file[0] != 0xD0 || file[1] != 0xCF ||
            file[2] != 0x11 || file[3] != 0xE0 || file[4] != 0xA1 || file[5] != 0xB1 ||
            file[6] != 0x1A || file[7] != 0xE1 || Read16(file + 28) != 0xFFFE)
            return DefenderMsiResult.InvalidPackage;
        ushort major = Read16(file + 26);
        ushort sectorShift = Read16(file + 30);
        ushort miniShift = Read16(file + 32);
        if (!((major == 3 && sectorShift == 9) || (major == 4 && sectorShift == 12)) || miniShift != 6)
            return DefenderMsiResult.UnsupportedStorage;
        storage->SectorBytes = 1 << sectorShift;
        storage->MiniSectorBytes = 1 << miniShift;
        if (storage->FileBytes < storage->SectorBytes || storage->FileBytes % storage->SectorBytes != 0)
            return DefenderMsiResult.InvalidPackage;
        storage->FirstDirectorySector = Read32(file + 48);
        storage->MiniStreamCutoff = Read32(file + 56);
        storage->FirstMiniFatSector = Read32(file + 60);
        storage->MiniFatSectorCount = Read32(file + 64);
        storage->FirstDifatSector = Read32(file + 68);
        storage->DifatSectorCount = Read32(file + 72);
        uint declaredFatSectors = Read32(file + 44);
        if (declaredFatSectors == 0 || declaredFatSectors > 4096) return DefenderMsiResult.UnsupportedStorage;
        storage->FatSectorIds = (uint*)Kernel.AllocateKernelMemory((nuint)(declaredFatSectors * 4U), 16);
        if (storage->FatSectorIds == null) return DefenderMsiResult.NoSpace;
        int fatCount = 0;
        for (int index = 0; index < 109 && fatCount < (int)declaredFatSectors; index++)
        {
            uint sector = Read32(file + 76 + index * 4);
            if (sector != FreeSector) storage->FatSectorIds[fatCount++] = sector;
        }
        uint difat = storage->FirstDifatSector;
        int difatEntries = storage->SectorBytes / 4 - 1;
        for (uint chain = 0; chain < storage->DifatSectorCount && difat != EndOfChain &&
            difat != FreeSector && fatCount < (int)declaredFatSectors; chain++)
        {
            byte* sector = SectorPointer(storage, difat);
            if (sector == null) return DefenderMsiResult.UnsupportedStorage;
            for (int index = 0; index < difatEntries && fatCount < (int)declaredFatSectors; index++)
            {
                uint fat = Read32(sector + index * 4);
                if (fat != FreeSector) storage->FatSectorIds[fatCount++] = fat;
            }
            difat = Read32(sector + difatEntries * 4);
        }
        if (fatCount != (int)declaredFatSectors) return DefenderMsiResult.UnsupportedStorage;
        storage->FatSectorCount = fatCount;

        int directoryBytes = MeasureRegularChain(storage, storage->FirstDirectorySector);
        if (directoryBytes <= 0 || directoryBytes > MaximumStreamBytes) return DefenderMsiResult.UnsupportedStorage;
        storage->Directory = ReadRegularChain(storage, storage->FirstDirectorySector, directoryBytes);
        storage->DirectoryBytes = directoryBytes;
        if (storage->Directory == null) return DefenderMsiResult.UnsupportedStorage;

        byte* root = FindRootEntry(storage);
        if (root == null) return DefenderMsiResult.UnsupportedStorage;
        uint rootStart = Read32(root + 116);
        ulong rootBytes64 = Read64(root + 120);
        if (rootBytes64 > MaximumStreamBytes) return DefenderMsiResult.UnsupportedStorage;
        storage->MiniStreamBytes = (int)rootBytes64;
        if (storage->MiniStreamBytes > 0)
        {
            storage->MiniStream = ReadRegularChain(storage, rootStart, storage->MiniStreamBytes);
            if (storage->MiniStream == null) return DefenderMsiResult.UnsupportedStorage;
        }
        if (storage->MiniFatSectorCount > 0)
        {
            ulong miniFatBytes64 = (ulong)storage->MiniFatSectorCount * (ulong)storage->SectorBytes;
            if (miniFatBytes64 > MaximumStreamBytes) return DefenderMsiResult.UnsupportedStorage;
            storage->MiniFatBytes = (int)miniFatBytes64;
            storage->MiniFat = ReadRegularChain(storage, storage->FirstMiniFatSector, storage->MiniFatBytes);
            if (storage->MiniFat == null) return DefenderMsiResult.UnsupportedStorage;
        }
        return DefenderMsiResult.Success;
    }

    private static DefenderMsiResult LoadSchema(DefenderMsiDatabase* database)
    {
        byte* tablesStream = null; int tablesBytes = 0;
        byte* columnsStream = null; int columnsBytes = 0;
        if (!ReadNamedStream(&database->Storage, "_Tables", true, &tablesStream, &tablesBytes) ||
            !ReadNamedStream(&database->Storage, "_Columns", true, &columnsStream, &columnsBytes))
        {
            if (tablesStream != null) Kernel.FreeKernelMemory(tablesStream);
            if (columnsStream != null) Kernel.FreeKernelMemory(columnsStream);
            return DefenderMsiResult.UnsupportedSchema;
        }
        int referenceBytes = database->StringReferenceBytes;
        if (tablesBytes <= 0 || tablesBytes % referenceBytes != 0)
        {
            Kernel.FreeKernelMemory(tablesStream); Kernel.FreeKernelMemory(columnsStream);
            return DefenderMsiResult.UnsupportedSchema;
        }
        int tableCount = tablesBytes / referenceBytes;
        if (tableCount <= 0 || tableCount > MaximumTables)
        {
            Kernel.FreeKernelMemory(tablesStream); Kernel.FreeKernelMemory(columnsStream);
            return DefenderMsiResult.UnsupportedSchema;
        }
        database->Tables = (DefenderMsiTable*)Kernel.AllocateKernelMemory(
            (nuint)(tableCount * sizeof(DefenderMsiTable)), 16);
        if (database->Tables == null)
        {
            Kernel.FreeKernelMemory(tablesStream); Kernel.FreeKernelMemory(columnsStream);
            return DefenderMsiResult.NoSpace;
        }
        database->TableCount = tableCount;
        for (int tableIndex = 0; tableIndex < tableCount; tableIndex++)
        {
            database->Tables[tableIndex] = default;
            database->Tables[tableIndex].NameStringId = ReadReference(tablesStream + tableIndex * referenceBytes, referenceBytes);
            database->Tables[tableIndex].FirstColumn = -1;
            if (database->Tables[tableIndex].NameStringId == 0)
            {
                Kernel.FreeKernelMemory(tablesStream); Kernel.FreeKernelMemory(columnsStream);
                return DefenderMsiResult.UnsupportedSchema;
            }
        }
        int columnRowBytes = referenceBytes + 2 + referenceBytes + 2;
        if (columnsBytes <= 0 || columnsBytes % columnRowBytes != 0)
        {
            Kernel.FreeKernelMemory(tablesStream); Kernel.FreeKernelMemory(columnsStream);
            return DefenderMsiResult.UnsupportedSchema;
        }
        int columnCount = columnsBytes / columnRowBytes;
        if (columnCount <= 0 || columnCount > MaximumColumns)
        {
            Kernel.FreeKernelMemory(tablesStream); Kernel.FreeKernelMemory(columnsStream);
            return DefenderMsiResult.UnsupportedSchema;
        }
        database->Columns = (DefenderMsiColumn*)Kernel.AllocateKernelMemory(
            (nuint)(columnCount * sizeof(DefenderMsiColumn)), 16);
        if (database->Columns == null)
        {
            Kernel.FreeKernelMemory(tablesStream); Kernel.FreeKernelMemory(columnsStream);
            return DefenderMsiResult.NoSpace;
        }
        database->ColumnCount = columnCount;
        int tableFieldOffset = 0;
        int numberFieldOffset = referenceBytes * columnCount;
        int nameFieldOffset = numberFieldOffset + 2 * columnCount;
        int typeFieldOffset = nameFieldOffset + referenceBytes * columnCount;
        for (int columnIndex = 0; columnIndex < columnCount; columnIndex++)
        {
            uint tableName = ReadReference(columnsStream + tableFieldOffset + columnIndex * referenceBytes, referenceBytes);
            ushort encodedNumber = Read16(columnsStream + numberFieldOffset + columnIndex * 2);
            uint columnName = ReadReference(columnsStream + nameFieldOffset + columnIndex * referenceBytes, referenceBytes);
            ushort encodedType = Read16(columnsStream + typeFieldOffset + columnIndex * 2);
            int tableIndex = FindTableByStringId(database, tableName);
            int number = (short)(encodedNumber ^ 0x8000);
            ushort type = (ushort)(encodedType ^ 0x8000);
            if (tableIndex < 0 || number <= 0 || number > 64 || columnName == 0)
            {
                Kernel.FreeKernelMemory(tablesStream); Kernel.FreeKernelMemory(columnsStream);
                return DefenderMsiResult.UnsupportedSchema;
            }
            DefenderMsiTable* table = &database->Tables[tableIndex];
            if (number != table->ColumnCount + 1)
            {
                Kernel.FreeKernelMemory(tablesStream); Kernel.FreeKernelMemory(columnsStream);
                return DefenderMsiResult.UnsupportedSchema;
            }
            DefenderMsiColumn* column = &database->Columns[columnIndex];
            *column = default;
            column->TableIndex = (ushort)tableIndex;
            column->Number = (ushort)number;
            column->Type = type;
            column->StorageOffset = table->RowBytes;
            column->Width = (type & MsiTypeString) != 0 ? (byte)referenceBytes :
                (byte)(((type & 0x00FF) <= 2) ? 2 : 4);
            column->NameStringId = columnName;
            if (table->FirstColumn < 0) table->FirstColumn = columnIndex;
            table->ColumnCount++;
            table->RowBytes = (ushort)(table->RowBytes + column->Width);
        }
        Kernel.FreeKernelMemory(tablesStream); Kernel.FreeKernelMemory(columnsStream);

        byte* tableNameBuffer = stackalloc byte[96];
        for (int tableIndex = 0; tableIndex < database->TableCount; tableIndex++)
        {
            DefenderMsiTable* table = &database->Tables[tableIndex];
            int tableNameLength = CopyString(database, table->NameStringId, tableNameBuffer, 96);
            if (tableNameLength <= 0 || table->ColumnCount == 0 || table->RowBytes == 0)
                return DefenderMsiResult.UnsupportedSchema;
            byte* stream = null; int streamBytes = 0;
            if (!ReadNamedStream(&database->Storage, tableNameBuffer, tableNameLength, true,
                &stream, &streamBytes))
            {
                table->Stream = null; table->StreamBytes = 0; table->RowCount = 0;
                continue;
            }
            if (streamBytes % table->RowBytes != 0)
            {
                Kernel.FreeKernelMemory(stream);
                return DefenderMsiResult.UnsupportedSchema;
            }
            table->Stream = stream;
            table->StreamBytes = streamBytes;
            table->RowCount = (uint)(streamBytes / table->RowBytes);
        }
        return FindTable(database, "Property") >= 0 ? DefenderMsiResult.Success : DefenderMsiResult.UnsupportedSchema;
    }

    private static void PrintSummary(DefenderMsiDatabase* database)
    {
        byte* value = stackalloc byte[160];
        Kernel.ConsoleWriteLine("format: Windows Installer relational database (compound file)");
        PrintProperty(database, "ProductName", value, 160);
        PrintProperty(database, "ProductVersion", value, 160);
        PrintProperty(database, "Manufacturer", value, 160);
        PrintProperty(database, "ProductCode", value, 160);
        Kernel.ConsoleWrite("msi tables: "); Kernel.ConsoleWriteUnsigned((ulong)(uint)database->TableCount);
        Kernel.ConsoleWrite("  columns: "); Kernel.ConsoleWriteUnsigned((ulong)(uint)database->ColumnCount);
        Kernel.ConsoleWriteLine("");
        PrintActionCount(database, "InstallExecuteSequence");
        PrintActionCount(database, "InstallUISequence");
        PrintActionCount(database, "CustomAction");
        Kernel.ConsoleWriteLine(ContainsUnsafeActions(database)
            ? "policy: rejected because an unsupported privileged registration table is present"
            : "policy: transactional payload, registry, shortcut, service, and isolated custom-action deployment permitted");
    }

    private static void PrintProperty(DefenderMsiDatabase* database, string name, byte* value, int capacity)
    {
        int length = ReadProperty(database, name, value, capacity);
        if (length <= 0) return;
        Kernel.ConsoleWrite(name); Kernel.ConsoleWrite(": "); Kernel.ConsoleWriteAscii(value, length); Kernel.ConsoleWriteLine("");
    }

    private static void PrintActionCount(DefenderMsiDatabase* database, string tableName)
    {
        int tableIndex = FindTable(database, tableName);
        if (tableIndex < 0) return;
        Kernel.ConsoleWrite(tableName); Kernel.ConsoleWrite(" rows: ");
        Kernel.ConsoleWriteUnsigned(database->Tables[tableIndex].RowCount); Kernel.ConsoleWriteLine("");
    }

    internal static bool ContainsUnsafeActions(DefenderMsiDatabase* database)
    {
        return TableHasRows(database, "ODBCDriver") || TableHasRows(database, "ODBCTranslator") ||
            TableHasRows(database, "ODBCDataSource") || TableHasRows(database, "Class") ||
            TableHasRows(database, "TypeLib");
    }

    internal static bool TableHasRows(DefenderMsiDatabase* database, string name)
    {
        int index = FindTable(database, name);
        return index >= 0 && database->Tables[index].RowCount > 0;
    }

    internal static int ReadProperty(DefenderMsiDatabase* database, string propertyName,
        byte* destination, int capacity)
    {
        int tableIndex = FindTable(database, "Property");
        if (tableIndex < 0) return 0;
        int propertyColumn = FindColumn(database, tableIndex, "Property");
        int valueColumn = FindColumn(database, tableIndex, "Value");
        if (propertyColumn < 0 || valueColumn < 0) return 0;
        byte* name = stackalloc byte[96];
        DefenderMsiTable* table = &database->Tables[tableIndex];
        for (uint row = 0; row < table->RowCount; row++)
        {
            uint nameId = ReadStringCell(database, tableIndex, row, propertyColumn);
            int nameLength = CopyString(database, nameId, name, 96);
            if (!EqualsAscii(name, nameLength, propertyName)) continue;
            uint valueId = ReadStringCell(database, tableIndex, row, valueColumn);
            return CopyString(database, valueId, destination, capacity);
        }
        return 0;
    }

    internal static int FindTable(DefenderMsiDatabase* database, string name)
    {
        byte* buffer = stackalloc byte[96];
        for (int index = 0; index < database->TableCount; index++)
        {
            int length = CopyString(database, database->Tables[index].NameStringId, buffer, 96);
            if (EqualsAscii(buffer, length, name)) return index;
        }
        return -1;
    }

    private static int FindTableByStringId(DefenderMsiDatabase* database, uint stringId)
    {
        for (int index = 0; index < database->TableCount; index++)
            if (database->Tables[index].NameStringId == stringId) return index;
        return -1;
    }

    internal static int FindColumn(DefenderMsiDatabase* database, int tableIndex, string name)
    {
        if (tableIndex < 0 || tableIndex >= database->TableCount) return -1;
        DefenderMsiTable* table = &database->Tables[tableIndex];
        byte* buffer = stackalloc byte[96];
        for (int offset = 0; offset < table->ColumnCount; offset++)
        {
            int columnIndex = table->FirstColumn + offset;
            if (columnIndex < 0 || columnIndex >= database->ColumnCount) return -1;
            DefenderMsiColumn* column = &database->Columns[columnIndex];
            int length = CopyString(database, column->NameStringId, buffer, 96);
            if (EqualsAscii(buffer, length, name)) return columnIndex;
        }
        return -1;
    }

    internal static uint ReadStringCell(DefenderMsiDatabase* database, int tableIndex,
        uint row, int columnIndex)
    {
        if (tableIndex < 0 || tableIndex >= database->TableCount || columnIndex < 0 ||
            columnIndex >= database->ColumnCount) return 0;
        DefenderMsiTable* table = &database->Tables[tableIndex];
        DefenderMsiColumn* column = &database->Columns[columnIndex];
        if (table->Stream == null || row >= table->RowCount || column->Width != database->StringReferenceBytes)
            return 0;
        ulong offset = (ulong)column->StorageOffset * table->RowCount + (ulong)row * column->Width;
        if (offset + column->Width > (ulong)table->StreamBytes) return 0;
        return ReadReference(table->Stream + offset, column->Width);
    }

    internal static int ReadIntegerCell(DefenderMsiDatabase* database, int tableIndex,
        uint row, int columnIndex, int defaultValue = 0)
    {
        if (tableIndex < 0 || tableIndex >= database->TableCount || columnIndex < 0 ||
            columnIndex >= database->ColumnCount) return defaultValue;
        DefenderMsiTable* table = &database->Tables[tableIndex];
        DefenderMsiColumn* column = &database->Columns[columnIndex];
        if (table->Stream == null || row >= table->RowCount || (column->Width != 2 && column->Width != 4))
            return defaultValue;
        ulong offset = (ulong)column->StorageOffset * table->RowCount + (ulong)row * column->Width;
        if (offset + column->Width > (ulong)table->StreamBytes) return defaultValue;
        if (column->Width == 2)
        {
            ushort encoded = Read16(table->Stream + offset);
            return encoded == 0 ? defaultValue : (short)(encoded ^ 0x8000);
        }
        uint encoded32 = Read32(table->Stream + offset);
        return encoded32 == 0 ? defaultValue : unchecked((int)(encoded32 ^ 0x80000000U));
    }

    internal static int ReadTextCell(DefenderMsiDatabase* database, int tableIndex, uint row,
        int columnIndex, byte* destination, int capacity)
    {
        return CopyString(database, ReadStringCell(database, tableIndex, row, columnIndex), destination, capacity);
    }

    internal static int CopyString(DefenderMsiDatabase* database, uint stringId, byte* destination, int capacity)
    {
        if (destination == null || capacity <= 0) return 0;
        destination[0] = 0;
        if (stringId == 0 || stringId > (uint)database->StringCount) return 0;
        int dataOffset = 0;
        for (uint index = 1; index <= stringId; index++)
        {
            byte* entry = database->StringPool + 4 + (index - 1) * 4;
            int length = Read16(entry);
            ushort references = Read16(entry + 2);
            if (length == 0 && references != 0) length = 65536;
            if (dataOffset < 0 || length < 0 || dataOffset > database->StringDataBytes - length) return 0;
            if (index == stringId)
            {
                int copy = length;
                if (copy >= capacity) copy = capacity - 1;
                for (int character = 0; character < copy; character++)
                {
                    byte value = database->StringData[dataOffset + character];
                    destination[character] = value >= 0x20 && value < 0x7F ? value : (byte)'?';
                }
                destination[copy] = 0;
                return copy;
            }
            dataOffset += length;
        }
        return 0;
    }

    internal static bool ReadNamedStream(DefenderCompoundStorage* storage, string name, bool table,
        byte** stream, int* streamBytes)
    {
        byte* value = stackalloc byte[96];
        int length = CopyLiteral(value, 96, name);
        return ReadNamedStream(storage, value, length, table, stream, streamBytes);
    }

    internal static bool ReadNamedStream(DefenderCompoundStorage* storage, byte* name, int nameLength,
        bool table, byte** stream, int* streamBytes)
    {
        *stream = null; *streamBytes = 0;
        byte* entry = FindDirectoryEntry(storage, name, nameLength, table);
        if (entry == null || entry[66] != 2) return false;
        uint start = Read32(entry + 116);
        ulong bytes64 = Read64(entry + 120);
        if (bytes64 > MaximumStreamBytes) return false;
        int bytes = (int)bytes64;
        if (bytes == 0)
        {
            *stream = (byte*)Kernel.AllocateKernelMemory(1, 16);
            if (*stream == null) return false;
            (*stream)[0] = 0; *streamBytes = 0; return true;
        }
        byte* result = bytes < (int)storage->MiniStreamCutoff
            ? ReadMiniChain(storage, start, bytes) : ReadRegularChain(storage, start, bytes);
        if (result == null) return false;
        *stream = result; *streamBytes = bytes;
        return true;
    }

    private static byte* FindRootEntry(DefenderCompoundStorage* storage)
    {
        for (int offset = 0; offset + 128 <= storage->DirectoryBytes; offset += 128)
        {
            byte* entry = storage->Directory + offset;
            if (entry[66] == 5) return entry;
        }
        return null;
    }

    private static byte* FindDirectoryEntry(DefenderCompoundStorage* storage, byte* name,
        int nameLength, bool table)
    {
        byte* decoded = stackalloc byte[128];
        for (int offset = 0; offset + 128 <= storage->DirectoryBytes; offset += 128)
        {
            byte* entry = storage->Directory + offset;
            if (entry[66] != 2) continue;
            int decodedLength = DecodeDirectoryName(entry, decoded, 128, out bool tableStream);
            if (decodedLength == nameLength && tableStream == table && BytesEqual(decoded, name, nameLength))
                return entry;
            if (decodedLength == nameLength && BytesEqual(decoded, name, nameLength))
                return entry;
        }
        return null;
    }

    private static int DecodeDirectoryName(byte* entry, byte* destination, int capacity, out bool table)
    {
        table = false;
        if (entry == null || destination == null || capacity <= 0) return 0;
        int nameBytes = Read16(entry + 64);
        if (nameBytes < 2 || nameBytes > 64) return 0;
        int characters = nameBytes / 2 - 1;
        int position = 0;
        const string alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";
        for (int index = 0; index < characters && position < capacity - 1; index++)
        {
            ushort value = Read16(entry + index * 2);
            if (value == 0x4840) { table = true; continue; }
            if (value >= 0x3800 && value < 0x4800)
            {
                int encoded = value - 0x3800;
                destination[position++] = AlphabetAt(alphabet, encoded & 0x3F);
                if (position < capacity - 1) destination[position++] = AlphabetAt(alphabet, (encoded >> 6) & 0x3F);
            }
            else if (value >= 0x4800 && value < 0x4840)
                destination[position++] = AlphabetAt(alphabet, value - 0x4800);
            else if (value > 0 && value < 0x80)
                destination[position++] = (byte)value;
            else destination[position++] = (byte)'?';
        }
        destination[position] = 0;
        return position;
    }

    private static byte AlphabetAt(string alphabet, int index)
    {
        if (index < 0 || index >= 64) return (byte)'?';
        fixed (char* characters = alphabet) return (byte)characters[index];
    }

    private static byte* ReadMiniChain(DefenderCompoundStorage* storage, uint first, int bytes)
    {
        if (bytes <= 0 || storage->MiniStream == null || storage->MiniFat == null) return null;
        byte* result = (byte*)Kernel.AllocateKernelMemory((nuint)bytes, 16);
        if (result == null) return null;
        int copied = 0, guard = 0;
        uint current = first;
        int miniFatEntries = storage->MiniFatBytes / 4;
        while (copied < bytes && current != EndOfChain && current != FreeSector && guard++ < MaximumChainSectors)
        {
            if (current >= (uint)miniFatEntries) { Kernel.FreeKernelMemory(result); return null; }
            ulong sourceOffset = (ulong)current * (ulong)storage->MiniSectorBytes;
            if (sourceOffset >= (ulong)storage->MiniStreamBytes) { Kernel.FreeKernelMemory(result); return null; }
            int copy = bytes - copied;
            if (copy > storage->MiniSectorBytes) copy = storage->MiniSectorBytes;
            if (sourceOffset + (ulong)copy > (ulong)storage->MiniStreamBytes) { Kernel.FreeKernelMemory(result); return null; }
            for (int index = 0; index < copy; index++) result[copied + index] = storage->MiniStream[sourceOffset + (ulong)index];
            copied += copy;
            current = Read32(storage->MiniFat + current * 4U);
        }
        if (copied != bytes) { Kernel.FreeKernelMemory(result); return null; }
        return result;
    }

    private static byte* ReadRegularChain(DefenderCompoundStorage* storage, uint first, int bytes)
    {
        if (bytes <= 0) return null;
        byte* result = (byte*)Kernel.AllocateKernelMemory((nuint)bytes, 16);
        if (result == null) return null;
        int copied = 0, guard = 0;
        uint current = first;
        while (copied < bytes && current != EndOfChain && current != FreeSector && guard++ < MaximumChainSectors)
        {
            byte* sector = SectorPointer(storage, current);
            if (sector == null) { Kernel.FreeKernelMemory(result); return null; }
            int copy = bytes - copied;
            if (copy > storage->SectorBytes) copy = storage->SectorBytes;
            for (int index = 0; index < copy; index++) result[copied + index] = sector[index];
            copied += copy;
            current = ReadFatEntry(storage, current);
        }
        if (copied != bytes) { Kernel.FreeKernelMemory(result); return null; }
        return result;
    }

    private static int MeasureRegularChain(DefenderCompoundStorage* storage, uint first)
    {
        uint current = first;
        int sectors = 0;
        while (current != EndOfChain && current != FreeSector && sectors < MaximumChainSectors)
        {
            if (SectorPointer(storage, current) == null) return -1;
            sectors++;
            current = ReadFatEntry(storage, current);
        }
        if (current != EndOfChain || sectors <= 0 || sectors > MaximumStreamBytes / storage->SectorBytes) return -1;
        return sectors * storage->SectorBytes;
    }

    private static uint ReadFatEntry(DefenderCompoundStorage* storage, uint sectorId)
    {
        int entriesPerSector = storage->SectorBytes / 4;
        uint fatIndex = sectorId / (uint)entriesPerSector;
        uint entryIndex = sectorId % (uint)entriesPerSector;
        if (fatIndex >= (uint)storage->FatSectorCount) return FreeSector;
        byte* fat = SectorPointer(storage, storage->FatSectorIds[fatIndex]);
        return fat == null ? FreeSector : Read32(fat + entryIndex * 4U);
    }

    private static byte* SectorPointer(DefenderCompoundStorage* storage, uint sectorId)
    {
        if (sectorId >= FatSector) return null;
        ulong offset = ((ulong)sectorId + 1UL) * (ulong)storage->SectorBytes;
        if (offset + (ulong)storage->SectorBytes > (ulong)storage->FileBytes) return null;
        return storage->File + offset;
    }

    internal static void Close(DefenderMsiDatabase* database)
    {
        if (database == null) return;
        if (database->Tables != null)
        {
            for (int index = 0; index < database->TableCount; index++)
                if (database->Tables[index].Stream != null) Kernel.FreeKernelMemory(database->Tables[index].Stream);
            Kernel.FreeKernelMemory(database->Tables);
        }
        if (database->Columns != null) Kernel.FreeKernelMemory(database->Columns);
        if (database->StringPool != null) Kernel.FreeKernelMemory(database->StringPool);
        if (database->StringData != null) Kernel.FreeKernelMemory(database->StringData);
        DefenderCompoundStorage* storage = &database->Storage;
        if (storage->MiniStream != null) Kernel.FreeKernelMemory(storage->MiniStream);
        if (storage->MiniFat != null) Kernel.FreeKernelMemory(storage->MiniFat);
        if (storage->Directory != null) Kernel.FreeKernelMemory(storage->Directory);
        if (storage->FatSectorIds != null) Kernel.FreeKernelMemory(storage->FatSectorIds);
        if (storage->File != null) Kernel.FreeKernelMemory(storage->File);
        *database = default;
    }

    private static bool RegisterProduct(byte* productCode, int productCodeLength, byte* productName,
        int productNameLength, byte* productVersion, int productVersionLength, byte* cachedPath, int cachedPathLength)
    {
        byte* registryPath = stackalloc byte[40];
        int registryPathLength = CopyLiteral(registryPath, 40, "CONFIG/MSIPRODUCTS.CFG");
        byte* registry = (byte*)Kernel.AllocateKernelMemory(RegistryCapacity, 16);
        if (registry == null) return false;
        int read = 0;
        uint size, cluster; byte attributes;
        if (StorageStack.GetFileInfo(registryPath, registryPathLength, out size, out cluster, out attributes) &&
            (attributes & 0x10) == 0 && size < RegistryCapacity)
            StorageStack.ReadFile(registryPath, registryPathLength, registry, RegistryCapacity, out read);
        int position = read;
        if (position > 0 && registry[position - 1] != (byte)'\n' && position < RegistryCapacity - 2)
        { registry[position++] = (byte)'\r'; registry[position++] = (byte)'\n'; }
        AppendLiteral(registry, RegistryCapacity, ref position, "PRODUCT=");
        AppendBytes(registry, RegistryCapacity, ref position, productCode, productCodeLength);
        AppendLiteral(registry, RegistryCapacity, ref position, ";NAME=");
        AppendBytes(registry, RegistryCapacity, ref position, productName, productNameLength);
        AppendLiteral(registry, RegistryCapacity, ref position, ";VERSION=");
        AppendBytes(registry, RegistryCapacity, ref position, productVersion, productVersionLength);
        AppendLiteral(registry, RegistryCapacity, ref position, ";CACHE=");
        AppendBytes(registry, RegistryCapacity, ref position, cachedPath, cachedPathLength);
        AppendLiteral(registry, RegistryCapacity, ref position, ";MODE=REGISTERED-PAYLOAD-DEFERRED\r\n");
        if (position >= RegistryCapacity)
        { Kernel.FreeKernelMemory(registry); return false; }
        StorageOperationResult result = StorageStack.CreateFile(registryPath, registryPathLength,
            registry, position, true);
        Kernel.FreeKernelMemory(registry);
        return result == StorageOperationResult.Success;
    }

    private static bool IsRegistered(byte* productCode, int productCodeLength)
    {
        byte* registryPath = stackalloc byte[40];
        int registryPathLength = CopyLiteral(registryPath, 40, "CONFIG/MSIPRODUCTS.CFG");
        byte* registry = (byte*)Kernel.AllocateKernelMemory(RegistryCapacity, 16);
        if (registry == null) return false;
        int read;
        bool found = false;
        if (StorageStack.ReadFile(registryPath, registryPathLength, registry, RegistryCapacity, out read))
        {
            for (int position = 0; position < read;)
            {
                int start = position;
                while (position < read && registry[position] != (byte)'\n') position++;
                if (LineHasCode(registry + start, position - start, productCode, productCodeLength))
                { found = true; break; }
                position++;
            }
        }
        Kernel.FreeKernelMemory(registry);
        return found;
    }

    private static bool LineHasCode(byte* line, int lineLength, byte* code, int codeLength)
    {
        const string prefix = "PRODUCT=";
        int prefixLength = 8;
        if (line == null || lineLength < prefixLength + codeLength || code == null) return false;
        if (!EqualsAscii(line, prefixLength, prefix)) return false;
        for (int index = 0; index < codeLength; index++) if (line[prefixLength + index] != code[index]) return false;
        int end = prefixLength + codeLength;
        return end >= lineLength || line[end] == (byte)';' || line[end] == (byte)'\r' || line[end] == (byte)'\n';
    }

    private static int CopyField(byte* line, int lineLength, string field, byte* destination, int capacity)
    {
        byte* fieldBytes = stackalloc byte[32];
        int fieldLength = CopyLiteral(fieldBytes, 32, field);
        for (int index = 0; index + fieldLength <= lineLength; index++)
        {
            if (!BytesEqual(line + index, fieldBytes, fieldLength)) continue;
            int source = index + fieldLength, position = 0;
            while (source < lineLength && line[source] != (byte)';' && line[source] != (byte)'\r' &&
                line[source] != (byte)'\n' && position < capacity - 1)
                destination[position++] = line[source++];
            destination[position] = 0;
            return position;
        }
        if (capacity > 0) destination[0] = 0;
        return 0;
    }

    private static int JoinBaseName(byte* destination, int capacity, byte* directory,
        int directoryLength, byte* source, int sourceLength)
    {
        if (destination == null || capacity <= 1 || directory == null || directoryLength <= 0 ||
            source == null || sourceLength <= 0) return 0;
        int position = 0;
        for (int index = 0; index < directoryLength && position < capacity - 1; index++) destination[position++] = directory[index];
        if (position < capacity - 1 && destination[position - 1] != (byte)'/') destination[position++] = (byte)'/';
        int baseStart = 0;
        for (int index = 0; index < sourceLength; index++) if (source[index] == (byte)'/' || source[index] == (byte)'\\') baseStart = index + 1;
        for (int index = baseStart; index < sourceLength && position < capacity - 1; index++) destination[position++] = source[index];
        destination[position] = 0;
        return position;
    }

    private static uint ReadReference(byte* value, int width)
    {
        if (width == 2) return Read16(value);
        if (width == 3) return (uint)(value[0] | (value[1] << 8) | (value[2] << 16));
        return 0;
    }

    private static ushort Read16(byte* value) => (ushort)(value[0] | (value[1] << 8));
    private static uint Read32(byte* value) => (uint)(value[0] | (value[1] << 8) | (value[2] << 16) | (value[3] << 24));
    private static ulong Read64(byte* value) => Read32(value) | ((ulong)Read32(value + 4) << 32);

    private static bool BytesEqual(byte* left, byte* right, int length)
    {
        if (left == null || right == null || length < 0) return false;
        for (int index = 0; index < length; index++) if (left[index] != right[index]) return false;
        return true;
    }

    internal static bool EqualsAscii(byte* value, int length, string text)
    {
        if (value == null || text == null) return false;
        fixed (char* characters = text)
        {
            int textLength = text.Length;
            if (length != textLength) return false;
            for (int index = 0; index < length; index++) if (value[index] != (byte)characters[index]) return false;
        }
        return true;
    }

    internal static int CopyLiteral(byte* destination, int capacity, string value)
    {
        if (destination == null || capacity <= 0 || value == null) return 0;
        int position = 0;
        fixed (char* characters = value)
        {
            int length = value.Length;
            while (position < length && position < capacity - 1)
            { destination[position] = (byte)characters[position]; position++; }
        }
        destination[position] = 0;
        return position;
    }

    private static void AppendLiteral(byte* destination, int capacity, ref int position, string value)
    {
        if (destination == null || value == null) return;
        fixed (char* characters = value)
        {
            int length = value.Length;
            for (int index = 0; index < length && position < capacity; index++) destination[position++] = (byte)characters[index];
        }
    }

    private static void AppendBytes(byte* destination, int capacity, ref int position, byte* value, int length)
    {
        if (destination == null || value == null || length <= 0) return;
        for (int index = 0; index < length && position < capacity; index++) destination[position++] = value[index];
    }
}
