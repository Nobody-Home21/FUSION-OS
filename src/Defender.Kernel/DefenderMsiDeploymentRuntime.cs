using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderMsiDirectoryMapEntry
{
    internal byte Resolved;
    internal fixed byte Key[72];
    internal fixed byte Parent[72];
    internal fixed byte Segment[96];
    internal fixed byte Path[192];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderMsiComponentMapEntry
{
    internal fixed byte Key[72];
    internal fixed byte DirectoryKey[72];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderMsiFileMapEntry
{
    internal byte Installed;
    internal int Sequence;
    internal int DeclaredBytes;
    internal fixed byte Key[72];
    internal fixed byte ComponentKey[72];
    internal fixed byte SourceName[128];
    internal fixed byte Destination[192];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderMsiDeploymentContext
{
    internal DefenderMsiDatabase* Database;
    internal DefenderMsiDirectoryMapEntry* Directories;
    internal int DirectoryCount;
    internal DefenderMsiComponentMapEntry* Components;
    internal int ComponentCount;
    internal DefenderMsiFileMapEntry* Files;
    internal int FileCount;
    internal byte* Manifest;
    internal int ManifestLength;
    internal int ManifestCapacity;
    internal fixed byte ProductCode[80];
    internal fixed byte ProductName[96];
    internal fixed byte ProductRoot[192];
    internal fixed byte ManifestPath[192];
    internal fixed byte PackagePath[192];
}

internal static unsafe class DefenderMsiDeploymentRuntime
{
    private const int MaximumDirectories = 256;
    private const int MaximumComponents = 1024;
    private const int MaximumFiles = 4096;
    private const int ManifestCapacity = 128 * 1024;
    private const int MaximumPayloadBytes = 128 * 1024 * 1024;
    private static DefenderMsiDeploymentContext* s_activeContext;

    internal static DefenderMsiResult Install(DefenderMsiDatabase* database, byte* packagePath,
        int packagePathLength, byte* productCode, int productCodeLength,
        byte* productName, int productNameLength)
    {
        if (database == null || packagePath == null || packagePathLength <= 0 ||
            productCode == null || productCodeLength <= 0) return DefenderMsiResult.InvalidPackage;

        DefenderMsiDeploymentContext* context = CreateContext(database, packagePath, packagePathLength,
            productCode, productCodeLength, productName, productNameLength);
        if (context == null) return DefenderMsiResult.NoSpace;

        s_activeContext = context;
        DefenderMsiResult result = BuildDirectories(context);
        if (result == DefenderMsiResult.Success) result = BuildComponents(context);
        if (result == DefenderMsiResult.Success) result = BuildFiles(context);
        if (result == DefenderMsiResult.Success) result = InstallFiles(context);
        if (result == DefenderMsiResult.Success) result = WriteRegistry(context);
        if (result == DefenderMsiResult.Success) result = CreateShortcuts(context);
        if (result == DefenderMsiResult.Success) result = InstallServices(context);
        if (result == DefenderMsiResult.Success) result = DefenderMsiUniversalActionRuntime.ExecuteStandardSequence(context);
        if (result == DefenderMsiResult.Success) result = DefenderMsiCustomActionRuntime.ExecuteInstall(context);
        if (result == DefenderMsiResult.Success && !PersistManifest(context))
            result = DefenderMsiResult.TransactionFailure;

        if (result != DefenderMsiResult.Success)
        {
            DefenderMsiCustomActionRuntime.ExecuteRollback(context);
            RollbackContext(context);
        }
        s_activeContext = null;
        DestroyContext(context);
        return result;
    }

    internal static DefenderMsiResult Uninstall(byte* productCode, int productCodeLength)
    {
        if (productCode == null || productCodeLength <= 0 || productCodeLength >= 80)
            return DefenderMsiResult.InvalidPackage;

        byte* manifestPath = stackalloc byte[192];
        int manifestPathLength = BuildManifestPath(productCode, productCodeLength, manifestPath, 192);
        byte* root = stackalloc byte[192];
        int rootLength = BuildProductRoot(productCode, productCodeLength, root, 192);
        uint size; uint cluster; byte attributes;
        if (!StorageStack.GetFileInfo(manifestPath, manifestPathLength, out size, out cluster, out attributes) ||
            (attributes & 0x10) != 0 || size > ManifestCapacity)
        {
            StorageStack.DeletePath(root, rootLength, true);
            return DefenderMsiResult.NotInstalled;
        }

        byte* manifest = (byte*)Kernel.AllocateKernelMemory(size == 0 ? 1U : size, 16);
        if (manifest == null) return DefenderMsiResult.NoSpace;
        int read;
        if (!StorageStack.ReadFile(manifestPath, manifestPathLength, manifest, (int)size, out read) ||
            read != (int)size)
        {
            Kernel.FreeKernelMemory(manifest);
            return DefenderMsiResult.IoFailure;
        }

        int position = 0;
        while (position < read)
        {
            int start = position;
            while (position < read && manifest[position] != '\r' && manifest[position] != '\n') position++;
            int length = position - start;
            while (position < read && (manifest[position] == '\r' || manifest[position] == '\n')) position++;
            byte* line = manifest + start;
            if (Starts(line, length, "FILE=")) StorageStack.DeletePath(line + 5, length - 5, false);
            else if (Starts(line, length, "LINK=")) StorageStack.DeletePath(line + 5, length - 5, false);
            else if (Starts(line, length, "REG=")) DeleteRegistryManifest(line + 4, length - 4);
            else if (Starts(line, length, "SERVICE="))
                DefenderWindowsServiceRuntime.RemoveInstalledService(line + 8, length - 8);
            else if (Starts(line, length, "ROOT="))
                rootLength = CopyOut(root, 192, line + 5, length - 5);
        }
        Kernel.FreeKernelMemory(manifest);
        StorageStack.DeletePath(manifestPath, manifestPathLength, false);
        StorageStack.DeletePath(root, rootLength, true);
        return DefenderMsiResult.Success;
    }

    internal static void Rollback(byte* productCode, int productCodeLength)
    {
        DefenderMsiResult ignored = Uninstall(productCode, productCodeLength);
        _ = ignored;
    }

    internal static bool TryFindInstalledFile(byte* key, int keyLength, byte* destination,
        int capacity, out int length)
    {
        length = 0;
        DefenderMsiDeploymentContext* context = s_activeContext;
        if (context == null || key == null || keyLength <= 0 || destination == null || capacity <= 1)
            return false;
        for (int index = 0; index < context->FileCount; index++)
        {
            DefenderMsiFileMapEntry* file = &context->Files[index];
            if (!EqualsIgnoreCase(file->Key, Length(file->Key, 72), key, keyLength) &&
                !PathNameEquals(file->SourceName, Length(file->SourceName, 128), key, keyLength)) continue;
            length = CopyOut(destination, capacity, file->Destination, Length(file->Destination, 192));
            return length > 0;
        }
        return false;
    }

    internal static bool TryResolveDirectory(byte* key, int keyLength, byte* destination,
        int capacity, out int length)
    {
        length = 0;
        DefenderMsiDeploymentContext* context = s_activeContext;
        if (context == null || key == null || keyLength <= 0 || destination == null || capacity <= 1)
            return false;
        DefenderMsiDirectoryMapEntry* directory = FindDirectory(context, key, keyLength);
        if (directory == null || directory->Resolved == 0) return false;
        length = CopyOut(destination, capacity, directory->Path, Length(directory->Path, 192));
        return length > 0;
    }

    internal static bool ReadBinaryStream(DefenderMsiDatabase* database, byte* key, int keyLength,
        byte** data, int* bytes)
    {
        if (data == null || bytes == null) return false;
        *data = null; *bytes = 0;
        if (database == null || key == null || keyLength <= 0) return false;
        if (DefenderWindowsInstallerRuntime.ReadNamedStream(&database->Storage, key, keyLength, false, data, bytes))
            return true;
        byte* streamName = stackalloc byte[192];
        int position = Literal(streamName, 192, "Binary.");
        Append(streamName, 192, &position, key, keyLength);
        if (DefenderWindowsInstallerRuntime.ReadNamedStream(&database->Storage, streamName, position,
            false, data, bytes)) return true;
        position = Literal(streamName, 192, "Binary");
        Append(streamName, 192, &position, key, keyLength);
        return DefenderWindowsInstallerRuntime.ReadNamedStream(&database->Storage, streamName, position,
            false, data, bytes);
    }

    private static DefenderMsiDeploymentContext* CreateContext(DefenderMsiDatabase* database,
        byte* packagePath, int packagePathLength, byte* productCode, int productCodeLength,
        byte* productName, int productNameLength)
    {
        DefenderMsiDeploymentContext* context = (DefenderMsiDeploymentContext*)Kernel.AllocateKernelMemory(
            (nuint)sizeof(DefenderMsiDeploymentContext), 16);
        if (context == null) return null;
        *context = default;
        context->Database = database;
        context->ManifestCapacity = ManifestCapacity;
        context->Manifest = (byte*)Kernel.AllocateKernelMemory(ManifestCapacity, 16);
        context->Directories = (DefenderMsiDirectoryMapEntry*)Kernel.AllocateKernelMemory(
            (nuint)(MaximumDirectories * sizeof(DefenderMsiDirectoryMapEntry)), 16);
        context->Components = (DefenderMsiComponentMapEntry*)Kernel.AllocateKernelMemory(
            (nuint)(MaximumComponents * sizeof(DefenderMsiComponentMapEntry)), 16);
        context->Files = (DefenderMsiFileMapEntry*)Kernel.AllocateKernelMemory(
            (nuint)(MaximumFiles * sizeof(DefenderMsiFileMapEntry)), 16);
        if (context->Manifest == null || context->Directories == null || context->Components == null ||
            context->Files == null)
        {
            DestroyContext(context);
            return null;
        }
        for (int index = 0; index < MaximumDirectories; index++) context->Directories[index] = default;
        for (int index = 0; index < MaximumComponents; index++) context->Components[index] = default;
        for (int index = 0; index < MaximumFiles; index++) context->Files[index] = default;
        for (int index = 0; index < ManifestCapacity; index++) context->Manifest[index] = 0;
        Copy(context->ProductCode, 80, productCode, productCodeLength);
        Copy(context->ProductName, 96, productName, productNameLength);
        Copy(context->PackagePath, 192, packagePath, packagePathLength);
        int rootLength = BuildProductRoot(productCode, productCodeLength, context->ProductRoot, 192);
        int manifestLength = BuildManifestPath(productCode, productCodeLength, context->ManifestPath, 192);
        byte* manifestDirectory = stackalloc byte[96];
        int manifestDirectoryLength = Literal(manifestDirectory, 96, "PROGRAMS/COMPAT/WINDOWS/UNINSTALL");
        if (rootLength <= 0 || manifestLength <= 0 || !EnsureDirectory(context->ProductRoot, rootLength) ||
            !EnsureDirectory(manifestDirectory, manifestDirectoryLength))
        {
            DestroyContext(context);
            return null;
        }
        AppendManifest(context, "ROOT=", context->ProductRoot, rootLength);
        if (!PersistManifest(context))
        {
            DestroyContext(context);
            return null;
        }
        return context;
    }

    private static DefenderMsiResult BuildDirectories(DefenderMsiDeploymentContext* context)
    {
        int table = DefenderWindowsInstallerRuntime.FindTable(context->Database, "Directory");
        if (table < 0) return DefenderMsiResult.UnsupportedSchema;
        DefenderMsiTable* rows = &context->Database->Tables[table];
        if (rows->RowCount == 0 || rows->RowCount > MaximumDirectories)
            return DefenderMsiResult.UnsupportedSchema;
        int keyColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "Directory");
        int parentColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "Directory_Parent");
        int defaultColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "DefaultDir");
        if (keyColumn < 0 || defaultColumn < 0) return DefenderMsiResult.UnsupportedSchema;

        byte* buffer = stackalloc byte[192];
        byte* segment = stackalloc byte[96];
        context->DirectoryCount = (int)rows->RowCount;
        for (uint row = 0; row < rows->RowCount; row++)
        {
            DefenderMsiDirectoryMapEntry* entry = &context->Directories[row];
            *entry = default;
            int length = DefenderWindowsInstallerRuntime.ReadTextCell(context->Database, table, row,
                keyColumn, buffer, 192);
            if (length <= 0) return DefenderMsiResult.UnsupportedSchema;
            Copy(entry->Key, 72, buffer, length);
            length = parentColumn < 0 ? 0 : DefenderWindowsInstallerRuntime.ReadTextCell(context->Database,
                table, row, parentColumn, buffer, 192);
            Copy(entry->Parent, 72, buffer, length);
            length = DefenderWindowsInstallerRuntime.ReadTextCell(context->Database, table, row,
                defaultColumn, buffer, 192);
            int segmentLength = NormalizeDefaultDirectory(buffer, length, segment, 96);
            Copy(entry->Segment, 96, segment, segmentLength);
            if (SetSpecialDirectory(context, entry)) entry->Resolved = 1;
        }

        for (int pass = 0; pass < context->DirectoryCount; pass++)
        {
            bool changed = false;
            for (int index = 0; index < context->DirectoryCount; index++)
            {
                DefenderMsiDirectoryMapEntry* entry = &context->Directories[index];
                if (entry->Resolved != 0) continue;
                int parentLength = Length(entry->Parent, 72);
                byte* basePath = context->ProductRoot;
                int baseLength = Length(context->ProductRoot, 192);
                if (parentLength > 0)
                {
                    DefenderMsiDirectoryMapEntry* parent = FindDirectory(context, entry->Parent, parentLength);
                    if (parent == null || parent->Resolved == 0) continue;
                    basePath = parent->Path;
                    baseLength = Length(parent->Path, 192);
                }
                int pathLength = CopyOut(entry->Path, 192, basePath, baseLength);
                int childLength = Length(entry->Segment, 96);
                if (childLength > 0)
                {
                    if (pathLength > 0 && entry->Path[pathLength - 1] != '/' && pathLength < 191)
                        entry->Path[pathLength++] = (byte)'/';
                    Append(entry->Path, 192, &pathLength, entry->Segment, childLength);
                }
                if (!EnsureDirectory(entry->Path, pathLength)) return DefenderMsiResult.IoFailure;
                entry->Resolved = 1;
                changed = true;
            }
            if (!changed) break;
        }
        for (int index = 0; index < context->DirectoryCount; index++)
            if (context->Directories[index].Resolved == 0) return DefenderMsiResult.UnsupportedSchema;
        return DefenderMsiResult.Success;
    }

    private static DefenderMsiResult BuildComponents(DefenderMsiDeploymentContext* context)
    {
        int table = DefenderWindowsInstallerRuntime.FindTable(context->Database, "Component");
        if (table < 0) return DefenderMsiResult.UnsupportedSchema;
        DefenderMsiTable* rows = &context->Database->Tables[table];
        if (rows->RowCount > MaximumComponents) return DefenderMsiResult.UnsupportedSchema;
        int keyColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "Component");
        int directoryColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "Directory_");
        if (keyColumn < 0 || directoryColumn < 0) return DefenderMsiResult.UnsupportedSchema;
        byte* buffer = stackalloc byte[192];
        context->ComponentCount = (int)rows->RowCount;
        for (uint row = 0; row < rows->RowCount; row++)
        {
            DefenderMsiComponentMapEntry* entry = &context->Components[row];
            *entry = default;
            int length = DefenderWindowsInstallerRuntime.ReadTextCell(context->Database, table, row,
                keyColumn, buffer, 192);
            if (length <= 0) return DefenderMsiResult.UnsupportedSchema;
            Copy(entry->Key, 72, buffer, length);
            length = DefenderWindowsInstallerRuntime.ReadTextCell(context->Database, table, row,
                directoryColumn, buffer, 192);
            if (length <= 0 || FindDirectory(context, buffer, length) == null)
                return DefenderMsiResult.UnsupportedSchema;
            Copy(entry->DirectoryKey, 72, buffer, length);
        }
        return DefenderMsiResult.Success;
    }

    private static DefenderMsiResult BuildFiles(DefenderMsiDeploymentContext* context)
    {
        int table = DefenderWindowsInstallerRuntime.FindTable(context->Database, "File");
        if (table < 0) return DefenderMsiResult.Success;
        DefenderMsiTable* rows = &context->Database->Tables[table];
        if (rows->RowCount > MaximumFiles) return DefenderMsiResult.UnsupportedSchema;
        int keyColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "File");
        int componentColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "Component_");
        int nameColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "FileName");
        int sizeColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "FileSize");
        int sequenceColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "Sequence");
        if (keyColumn < 0 || componentColumn < 0 || nameColumn < 0 || sequenceColumn < 0)
            return DefenderMsiResult.UnsupportedSchema;

        byte* buffer = stackalloc byte[192];
        byte* fileName = stackalloc byte[128];
        context->FileCount = (int)rows->RowCount;
        for (uint row = 0; row < rows->RowCount; row++)
        {
            DefenderMsiFileMapEntry* entry = &context->Files[row];
            *entry = default;
            int length = DefenderWindowsInstallerRuntime.ReadTextCell(context->Database, table, row,
                keyColumn, buffer, 192);
            if (length <= 0) return DefenderMsiResult.UnsupportedSchema;
            Copy(entry->Key, 72, buffer, length);
            length = DefenderWindowsInstallerRuntime.ReadTextCell(context->Database, table, row,
                componentColumn, buffer, 192);
            DefenderMsiComponentMapEntry* component = FindComponent(context, buffer, length);
            if (component == null) return DefenderMsiResult.UnsupportedSchema;
            Copy(entry->ComponentKey, 72, buffer, length);
            length = DefenderWindowsInstallerRuntime.ReadTextCell(context->Database, table, row,
                nameColumn, buffer, 192);
            int fileNameLength = LongFileName(buffer, length, fileName, 128);
            if (fileNameLength <= 0) return DefenderMsiResult.UnsupportedSchema;
            Copy(entry->SourceName, 128, fileName, fileNameLength);
            entry->DeclaredBytes = sizeColumn < 0 ? 0 : DefenderWindowsInstallerRuntime.ReadIntegerCell(
                context->Database, table, row, sizeColumn, 0);
            entry->Sequence = DefenderWindowsInstallerRuntime.ReadIntegerCell(context->Database, table,
                row, sequenceColumn, 0);
            DefenderMsiDirectoryMapEntry* directory = FindDirectory(context, component->DirectoryKey,
                Length(component->DirectoryKey, 72));
            if (directory == null || directory->Resolved == 0) return DefenderMsiResult.UnsupportedSchema;
            int destinationLength = CopyOut(entry->Destination, 192, directory->Path,
                Length(directory->Path, 192));
            if (destinationLength > 0 && entry->Destination[destinationLength - 1] != '/' &&
                destinationLength < 191) entry->Destination[destinationLength++] = (byte)'/';
            Append(entry->Destination, 192, &destinationLength, fileName, fileNameLength);
        }
        return DefenderMsiResult.Success;
    }

    private static DefenderMsiResult InstallFiles(DefenderMsiDeploymentContext* context)
    {
        for (int index = 0; index < context->FileCount; index++)
        {
            DefenderMsiFileMapEntry* file = &context->Files[index];
            byte* data = null;
            int bytes = 0;
            DefenderMsiResult extracted = ExtractPayload(context, file, &data, &bytes);
            if (extracted != DefenderMsiResult.Success) return extracted;
            if (file->DeclaredBytes > 0 && bytes != file->DeclaredBytes)
            {
                Kernel.FreeKernelMemory(data);
                return DefenderMsiResult.InvalidPackage;
            }
            int destinationLength = Length(file->Destination, 192);
            if (!EnsureParent(file->Destination, destinationLength) ||
                StorageStack.CreateFile(file->Destination, destinationLength, data, bytes, true) !=
                    StorageOperationResult.Success)
            {
                Kernel.FreeKernelMemory(data);
                return DefenderMsiResult.IoFailure;
            }
            Kernel.FreeKernelMemory(data);
            file->Installed = 1;
            AppendManifest(context, "FILE=", file->Destination, destinationLength);
            if (!PersistManifest(context)) return DefenderMsiResult.TransactionFailure;
        }
        return DefenderMsiResult.Success;
    }

    private static DefenderMsiResult ExtractPayload(DefenderMsiDeploymentContext* context,
        DefenderMsiFileMapEntry* file, byte** data, int* bytes)
    {
        *data = null; *bytes = 0;
        byte* cabinet = stackalloc byte[128];
        int cabinetLength = FindCabinetForSequence(context, file->Sequence, cabinet, 128);
        if (cabinetLength <= 0)
        {
            byte* loosePath = stackalloc byte[192];
            int looseLength = SiblingPath(context->PackagePath, Length(context->PackagePath, 192),
                file->SourceName, Length(file->SourceName, 128), loosePath, 192);
            return ReadStorageFile(loosePath, looseLength, data, bytes)
                ? DefenderMsiResult.Success : DefenderMsiResult.IoFailure;
        }

        byte* cabinetImage = null;
        int cabinetBytes = 0;
        if (!ReadCabinetImage(context, cabinet, cabinetLength, &cabinetImage, &cabinetBytes))
            return DefenderMsiResult.IoFailure;
        DefenderCabinetArchive archive = default;
        if (!DefenderCabinetRuntime.Open(cabinetImage, cabinetBytes, &archive))
        {
            Kernel.FreeKernelMemory(cabinetImage);
            return DefenderMsiResult.UnsupportedStorage;
        }
        int fileIndex = DefenderCabinetRuntime.FindFile(&archive, file->SourceName,
            Length(file->SourceName, 128));
        if (fileIndex < 0)
            fileIndex = DefenderCabinetRuntime.FindFile(&archive, file->Key, Length(file->Key, 72));
        bool success = fileIndex >= 0 && DefenderCabinetRuntime.ExtractFile(&archive, fileIndex, data, bytes);
        DefenderCabinetRuntime.Close(&archive);
        Kernel.FreeKernelMemory(cabinetImage);
        return success ? DefenderMsiResult.Success : DefenderMsiResult.InvalidPackage;
    }

    private static int FindCabinetForSequence(DefenderMsiDeploymentContext* context, int sequence,
        byte* destination, int capacity)
    {
        int table = DefenderWindowsInstallerRuntime.FindTable(context->Database, "Media");
        if (table < 0) return 0;
        int lastSequenceColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table,
            "LastSequence");
        int cabinetColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "Cabinet");
        if (lastSequenceColumn < 0 || cabinetColumn < 0) return 0;
        DefenderMsiTable* rows = &context->Database->Tables[table];
        int selectedLast = int.MaxValue;
        int selectedLength = 0;
        byte* candidate = stackalloc byte[128];
        for (uint row = 0; row < rows->RowCount; row++)
        {
            int last = DefenderWindowsInstallerRuntime.ReadIntegerCell(context->Database, table, row,
                lastSequenceColumn, 0);
            if (last < sequence || last >= selectedLast) continue;
            int length = DefenderWindowsInstallerRuntime.ReadTextCell(context->Database, table, row,
                cabinetColumn, candidate, 128);
            selectedLast = last;
            selectedLength = CopyOut(destination, capacity, candidate, length);
        }
        return selectedLength;
    }

    private static bool ReadCabinetImage(DefenderMsiDeploymentContext* context, byte* cabinet,
        int cabinetLength, byte** data, int* bytes)
    {
        if (cabinetLength > 1 && cabinet[0] == '#')
        {
            if (DefenderWindowsInstallerRuntime.ReadNamedStream(&context->Database->Storage,
                cabinet + 1, cabinetLength - 1, false, data, bytes)) return true;
            byte* streamName = stackalloc byte[160];
            int streamLength = Literal(streamName, 160, "Media.");
            Append(streamName, 160, &streamLength, cabinet + 1, cabinetLength - 1);
            return DefenderWindowsInstallerRuntime.ReadNamedStream(&context->Database->Storage,
                streamName, streamLength, false, data, bytes);
        }
        byte* path = stackalloc byte[192];
        int pathLength = SiblingPath(context->PackagePath, Length(context->PackagePath, 192),
            cabinet, cabinetLength, path, 192);
        return ReadStorageFile(path, pathLength, data, bytes);
    }

    private static DefenderMsiResult WriteRegistry(DefenderMsiDeploymentContext* context)
    {
        int table = DefenderWindowsInstallerRuntime.FindTable(context->Database, "Registry");
        if (table < 0) return DefenderMsiResult.Success;
        DefenderMsiTable* rows = &context->Database->Tables[table];
        int rootColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "Root");
        int keyColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "Key");
        int nameColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "Name");
        int valueColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "Value");
        if (rootColumn < 0 || keyColumn < 0) return DefenderMsiResult.UnsupportedSchema;

        byte* raw = stackalloc byte[512];
        byte* key = stackalloc byte[96];
        byte* name = stackalloc byte[40];
        byte* value = stackalloc byte[160];
        byte* decoded = stackalloc byte[160];
        for (uint row = 0; row < rows->RowCount; row++)
        {
            int root = DefenderWindowsInstallerRuntime.ReadIntegerCell(context->Database, table, row,
                rootColumn, 1);
            int keyLength = RegistryRoot(root, key, 96);
            if (keyLength < 95) key[keyLength++] = (byte)'\\';
            int rawLength = DefenderWindowsInstallerRuntime.ReadTextCell(context->Database, table, row,
                keyColumn, raw, 512);
            int expandedLength = ExpandFormatted(context, raw, rawLength, decoded, 160);
            Append(key, 96, &keyLength, decoded, expandedLength);
            int nameLength = nameColumn < 0 ? 0 : DefenderWindowsInstallerRuntime.ReadTextCell(
                context->Database, table, row, nameColumn, raw, 512);
            if (nameLength <= 0) nameLength = Literal(name, 40, "(Default)");
            else nameLength = CopyOut(name, 40, raw, nameLength);
            int valueLength = valueColumn < 0 ? 0 : DefenderWindowsInstallerRuntime.ReadTextCell(
                context->Database, table, row, valueColumn, raw, 512);
            valueLength = ExpandFormatted(context, raw, valueLength, value, 160);
            RegistryValueType type = RegistryValueType.String;
            byte* stored = value;
            int storedLength = valueLength;
            if (valueLength >= 2 && value[0] == '#' && (value[1] == 'x' || value[1] == 'X'))
            {
                type = RegistryValueType.Binary;
                storedLength = DecodeHex(value + 2, valueLength - 2, decoded, 160);
                stored = decoded;
            }
            else if (valueLength >= 1 && value[0] == '#')
            {
                type = RegistryValueType.Dword;
                stored = value + 1;
                storedLength = valueLength - 1;
            }
            if (storedLength <= 0) { decoded[0] = 0; stored = decoded; storedLength = 1; }
            if (!SystemRegistry.SetValue(key, keyLength, name, nameLength, type, stored, storedLength))
                return DefenderMsiResult.TransactionFailure;
            AppendRegistryManifest(context, key, keyLength, name, nameLength);
            if (!PersistManifest(context)) return DefenderMsiResult.TransactionFailure;
        }
        return DefenderMsiResult.Success;
    }

    private static DefenderMsiResult CreateShortcuts(DefenderMsiDeploymentContext* context)
    {
        int table = DefenderWindowsInstallerRuntime.FindTable(context->Database, "Shortcut");
        if (table < 0) return DefenderMsiResult.Success;
        DefenderMsiTable* rows = &context->Database->Tables[table];
        int directoryColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "Directory_");
        int nameColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "Name");
        int componentColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "Component_");
        int targetColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "Target");
        int argumentsColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "Arguments");
        int descriptionColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "Description");
        if (directoryColumn < 0 || nameColumn < 0 || componentColumn < 0)
            return DefenderMsiResult.UnsupportedSchema;

        byte* raw = stackalloc byte[512];
        byte* directoryKey = stackalloc byte[72];
        byte* componentKey = stackalloc byte[72];
        byte* shortcutName = stackalloc byte[96];
        byte* shortcutPath = stackalloc byte[192];
        byte* target = stackalloc byte[192];
        byte* arguments = stackalloc byte[128];
        byte* display = stackalloc byte[64];
        byte* extension = stackalloc byte[5];
        int extensionLength = Literal(extension, 5, ".LNK");
        for (uint row = 0; row < rows->RowCount; row++)
        {
            int directoryKeyLength = DefenderWindowsInstallerRuntime.ReadTextCell(context->Database,
                table, row, directoryColumn, directoryKey, 72);
            DefenderMsiDirectoryMapEntry* directory = FindDirectory(context, directoryKey, directoryKeyLength);
            if (directory == null)
            {
                int specialLength = SpecialShortcutDirectory(directoryKey, directoryKeyLength, shortcutPath, 192);
                if (specialLength <= 0) return DefenderMsiResult.UnsupportedSchema;
            }
            int nameLength = DefenderWindowsInstallerRuntime.ReadTextCell(context->Database, table, row,
                nameColumn, raw, 512);
            nameLength = LongFileName(raw, nameLength, shortcutName, 96);
            if (nameLength <= 0) return DefenderMsiResult.UnsupportedSchema;
            int pathLength = directory == null ? Length(shortcutPath, 192) : CopyOut(shortcutPath, 192,
                directory->Path, Length(directory->Path, 192));
            if (pathLength > 0 && shortcutPath[pathLength - 1] != '/' && pathLength < 191)
                shortcutPath[pathLength++] = (byte)'/';
            Append(shortcutPath, 192, &pathLength, shortcutName, nameLength);
            if (!EndsWithIgnoreCase(shortcutPath, pathLength, ".LNK"))
                Append(shortcutPath, 192, &pathLength, extension, extensionLength);

            int componentLength = DefenderWindowsInstallerRuntime.ReadTextCell(context->Database, table,
                row, componentColumn, componentKey, 72);
            DefenderMsiFileMapEntry* componentFile = FindFirstComponentFile(context, componentKey,
                componentLength);
            int targetLength = targetColumn < 0 ? 0 : DefenderWindowsInstallerRuntime.ReadTextCell(
                context->Database, table, row, targetColumn, raw, 512);
            targetLength = ExpandFormatted(context, raw, targetLength, target, 192);
            if (targetLength <= 0 && componentFile != null)
                targetLength = CopyOut(target, 192, componentFile->Destination,
                    Length(componentFile->Destination, 192));
            if (targetLength <= 0) return DefenderMsiResult.UnsupportedSchema;
            int argumentsLength = argumentsColumn < 0 ? 0 : DefenderWindowsInstallerRuntime.ReadTextCell(
                context->Database, table, row, argumentsColumn, raw, 512);
            argumentsLength = ExpandFormatted(context, raw, argumentsLength, arguments, 128);
            int displayLength = descriptionColumn < 0 ? 0 : DefenderWindowsInstallerRuntime.ReadTextCell(
                context->Database, table, row, descriptionColumn, display, 64);
            if (displayLength <= 0) displayLength = CopyOut(display, 64, shortcutName, nameLength);
            byte* workingDirectory = directory == null ? null : directory->Path;
            int workingLength = directory == null ? 0 : Length(directory->Path, 192);
            if (workingLength > 127) workingLength = 127;
            if (!EnsureParent(shortcutPath, pathLength) ||
                !DefenderShortcutRuntime.Create(shortcutPath, pathLength,
                    DefenderShortcutKind.FileOrFolder, target, targetLength, display, displayLength,
                    0, arguments, argumentsLength, workingDirectory, workingLength, false, false))
                return DefenderMsiResult.IoFailure;
            AppendManifest(context, "LINK=", shortcutPath, pathLength);
            if (!PersistManifest(context)) return DefenderMsiResult.TransactionFailure;
        }
        return DefenderMsiResult.Success;
    }

    private static DefenderMsiResult InstallServices(DefenderMsiDeploymentContext* context)
    {
        int table = DefenderWindowsInstallerRuntime.FindTable(context->Database, "ServiceInstall");
        if (table < 0) return DefenderMsiResult.Success;
        DefenderMsiTable* rows = &context->Database->Tables[table];
        int nameColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "Name");
        int displayColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "DisplayName");
        int typeColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "ServiceType");
        int startColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "StartType");
        int componentColumn = DefenderWindowsInstallerRuntime.FindColumn(context->Database, table, "Component_");
        if (nameColumn < 0 || componentColumn < 0) return DefenderMsiResult.UnsupportedSchema;
        byte* buffer = stackalloc byte[128];
        byte* serviceName = stackalloc byte[64];
        byte* displayName = stackalloc byte[96];
        for (uint row = 0; row < rows->RowCount; row++)
        {
            int nameLength = DefenderWindowsInstallerRuntime.ReadTextCell(context->Database, table, row,
                nameColumn, buffer, 128);
            Copy(serviceName, 64, buffer, nameLength);
            int displayLength = displayColumn < 0 ? 0 : DefenderWindowsInstallerRuntime.ReadTextCell(
                context->Database, table, row, displayColumn, buffer, 128);
            Copy(displayName, 96, buffer, displayLength);
            int componentLength = DefenderWindowsInstallerRuntime.ReadTextCell(context->Database, table,
                row, componentColumn, buffer, 128);
            DefenderMsiFileMapEntry* executable = FindFirstComponentFile(context, buffer, componentLength);
            if (executable == null) return DefenderMsiResult.UnsupportedSchema;
            int serviceType = typeColumn < 0 ? 0x10 : DefenderWindowsInstallerRuntime.ReadIntegerCell(
                context->Database, table, row, typeColumn, 0x10);
            int startType = startColumn < 0 ? 3 : DefenderWindowsInstallerRuntime.ReadIntegerCell(
                context->Database, table, row, startColumn, 3);
            bool driver = (serviceType & 3) != 0;
            if (!DefenderWindowsServiceRuntime.InstallService(serviceName, Length(serviceName, 64),
                displayName, Length(displayName, 96), executable->Destination,
                Length(executable->Destination, 192), driver, startType == 2))
                return DefenderMsiResult.TransactionFailure;
            AppendManifest(context, "SERVICE=", serviceName, Length(serviceName, 64));
            if (startType == 2 && !driver)
                DefenderWindowsServiceRuntime.StartInstalledService(serviceName, Length(serviceName, 64), 1);
            if (!PersistManifest(context)) return DefenderMsiResult.TransactionFailure;
        }
        return DefenderMsiResult.Success;
    }

    private static DefenderMsiResult BuildManifestRead(byte* productCode, int productCodeLength,
        byte** manifest, int* manifestBytes)
    {
        byte* path = stackalloc byte[192];
        int pathLength = BuildManifestPath(productCode, productCodeLength, path, 192);
        return ReadStorageFile(path, pathLength, manifest, manifestBytes)
            ? DefenderMsiResult.Success : DefenderMsiResult.NotInstalled;
    }

    private static void RollbackContext(DefenderMsiDeploymentContext* context)
    {
        if (context == null) return;
        DefenderMsiResult ignored = Uninstall(context->ProductCode, Length(context->ProductCode, 80));
        _ = ignored;
        StorageStack.DeletePath(context->ProductRoot, Length(context->ProductRoot, 192), true);
    }

    private static void DestroyContext(DefenderMsiDeploymentContext* context)
    {
        if (context == null) return;
        if (context->Directories != null) Kernel.FreeKernelMemory(context->Directories);
        if (context->Components != null) Kernel.FreeKernelMemory(context->Components);
        if (context->Files != null) Kernel.FreeKernelMemory(context->Files);
        if (context->Manifest != null) Kernel.FreeKernelMemory(context->Manifest);
        Kernel.FreeKernelMemory(context);
    }

    private static bool PersistManifest(DefenderMsiDeploymentContext* context)
    {
        return StorageStack.CreateFile(context->ManifestPath, Length(context->ManifestPath, 192),
            context->Manifest, context->ManifestLength, true) == StorageOperationResult.Success;
    }

    private static void AppendManifest(DefenderMsiDeploymentContext* context, string prefix,
        byte* value, int valueLength)
    {
        if (context == null || context->Manifest == null) return;
        AppendLiteral(context->Manifest, context->ManifestCapacity, &context->ManifestLength, prefix);
        Append(context->Manifest, context->ManifestCapacity, &context->ManifestLength, value, valueLength);
        if (context->ManifestLength < context->ManifestCapacity)
            context->Manifest[context->ManifestLength++] = (byte)'\n';
    }

    private static void AppendRegistryManifest(DefenderMsiDeploymentContext* context,
        byte* key, int keyLength, byte* name, int nameLength)
    {
        AppendLiteral(context->Manifest, context->ManifestCapacity, &context->ManifestLength, "REG=");
        Append(context->Manifest, context->ManifestCapacity, &context->ManifestLength, key, keyLength);
        if (context->ManifestLength < context->ManifestCapacity)
            context->Manifest[context->ManifestLength++] = (byte)'|';
        Append(context->Manifest, context->ManifestCapacity, &context->ManifestLength, name, nameLength);
        if (context->ManifestLength < context->ManifestCapacity)
            context->Manifest[context->ManifestLength++] = (byte)'\n';
    }

    private static void DeleteRegistryManifest(byte* data, int length)
    {
        int separator = -1;
        for (int index = 0; index < length; index++) if (data[index] == '|') { separator = index; break; }
        if (separator > 0 && separator < length - 1)
            SystemRegistry.DeleteValue(data, separator, data + separator + 1, length - separator - 1);
    }

    private static bool SetSpecialDirectory(DefenderMsiDeploymentContext* context,
        DefenderMsiDirectoryMapEntry* directory)
    {
        int keyLength = Length(directory->Key, 72);
        if (EqualsText(directory->Key, keyLength, "TARGETDIR") ||
            EqualsText(directory->Key, keyLength, "SourceDir") ||
            EqualsText(directory->Key, keyLength, "ProgramFilesFolder") ||
            EqualsText(directory->Key, keyLength, "ProgramFiles64Folder"))
        {
            Copy(directory->Path, 192, context->ProductRoot, Length(context->ProductRoot, 192));
            return true;
        }
        if (EqualsText(directory->Key, keyLength, "DesktopFolder") ||
            EqualsText(directory->Key, keyLength, "CommonDesktopFolder"))
        {
            int length = Literal(directory->Path, 192, "USERS/DEFAULT/DESKTOP");
            EnsureDirectory(directory->Path, length);
            return true;
        }
        if (EqualsText(directory->Key, keyLength, "ProgramMenuFolder") ||
            EqualsText(directory->Key, keyLength, "StartMenuFolder") ||
            EqualsText(directory->Key, keyLength, "CommonProgramsFolder"))
        {
            int length = Literal(directory->Path, 192, "PROGRAMS/COMPAT/WINDOWS/STARTMENU");
            EnsureDirectory(directory->Path, length);
            return true;
        }
        if (EqualsText(directory->Key, keyLength, "WindowsFolder"))
        {
            int length = Literal(directory->Path, 192, "SYSTEM/COMPAT/WINDOWS");
            EnsureDirectory(directory->Path, length);
            return true;
        }
        if (EqualsText(directory->Key, keyLength, "SystemFolder") ||
            EqualsText(directory->Key, keyLength, "System64Folder"))
        {
            int length = Literal(directory->Path, 192, "SYSTEM/COMPAT/WINDOWS/SYSTEM32");
            EnsureDirectory(directory->Path, length);
            return true;
        }
        if (EqualsText(directory->Key, keyLength, "CommonAppDataFolder"))
        {
            int length = Literal(directory->Path, 192, "PROGRAMDATA/COMPAT/WINDOWS");
            EnsureDirectory(directory->Path, length);
            return true;
        }
        return false;
    }

    private static DefenderMsiDirectoryMapEntry* FindDirectory(DefenderMsiDeploymentContext* context,
        byte* key, int keyLength)
    {
        if (context == null || key == null || keyLength <= 0) return null;
        for (int index = 0; index < context->DirectoryCount; index++)
            if (EqualsIgnoreCase(context->Directories[index].Key,
                Length(context->Directories[index].Key, 72), key, keyLength))
                return &context->Directories[index];
        return null;
    }

    private static DefenderMsiComponentMapEntry* FindComponent(DefenderMsiDeploymentContext* context,
        byte* key, int keyLength)
    {
        for (int index = 0; index < context->ComponentCount; index++)
            if (EqualsIgnoreCase(context->Components[index].Key,
                Length(context->Components[index].Key, 72), key, keyLength))
                return &context->Components[index];
        return null;
    }

    private static DefenderMsiFileMapEntry* FindFirstComponentFile(DefenderMsiDeploymentContext* context,
        byte* key, int keyLength)
    {
        for (int index = 0; index < context->FileCount; index++)
            if (EqualsIgnoreCase(context->Files[index].ComponentKey,
                Length(context->Files[index].ComponentKey, 72), key, keyLength))
                return &context->Files[index];
        return null;
    }

    private static int ExpandFormatted(DefenderMsiDeploymentContext* context, byte* source,
        int sourceLength, byte* destination, int capacity)
    {
        int output = 0;
        byte* value = stackalloc byte[192];
        for (int index = 0; index < sourceLength && output < capacity - 1; index++)
        {
            if (source[index] == '[')
            {
                int end = index + 1;
                while (end < sourceLength && source[end] != ']') end++;
                if (end < sourceLength)
                {
                    byte* token = source + index + 1;
                    int tokenLength = end - index - 1;
                    int valueLength = 0;
                    if (tokenLength > 1 && token[0] == '#')
                        TryFindInstalledFile(token + 1, tokenLength - 1, value, 192, out valueLength);
                    else
                    {
                        DefenderMsiDirectoryMapEntry* directory = FindDirectory(context, token, tokenLength);
                        if (directory != null)
                            valueLength = CopyOut(value, 192, directory->Path, Length(directory->Path, 192));
                        else if (EqualsText(token, tokenLength, "INSTALLDIR") ||
                            EqualsText(token, tokenLength, "TARGETDIR"))
                            valueLength = CopyOut(value, 192, context->ProductRoot,
                                Length(context->ProductRoot, 192));
                        else if (!DefenderMsiCustomActionRuntime.TryGetProperty(token, tokenLength,
                            value, 192, out valueLength))
                        {
                            string property = ToStringToken(token, tokenLength);
                            valueLength = property.Length == 0 ? 0 : DefenderWindowsInstallerRuntime.ReadProperty(
                                context->Database, property, value, 192);
                        }
                    }
                    Append(destination, capacity, &output, value, valueLength);
                    index = end;
                    continue;
                }
            }
            destination[output++] = source[index];
        }
        destination[output] = 0;
        return output;
    }

    private static string ToStringToken(byte* token, int length)
    {
        if (EqualsText(token, length, "ProductName")) return "ProductName";
        if (EqualsText(token, length, "ProductVersion")) return "ProductVersion";
        if (EqualsText(token, length, "Manufacturer")) return "Manufacturer";
        if (EqualsText(token, length, "ProductCode")) return "ProductCode";
        return "";
    }

    private static int RegistryRoot(int root, byte* destination, int capacity)
    {
        if (root == 0) return Literal(destination, capacity, "HKCR");
        if (root == 1) return Literal(destination, capacity, "HKCU");
        if (root == 2) return Literal(destination, capacity, "HKLM");
        if (root == 3) return Literal(destination, capacity, "HKU");
        return Literal(destination, capacity, "HKCU");
    }

    private static int SpecialShortcutDirectory(byte* key, int keyLength, byte* destination, int capacity)
    {
        if (EqualsText(key, keyLength, "DesktopFolder"))
            return Literal(destination, capacity, "USERS/DEFAULT/DESKTOP");
        if (EqualsText(key, keyLength, "ProgramMenuFolder") ||
            EqualsText(key, keyLength, "StartMenuFolder"))
            return Literal(destination, capacity, "PROGRAMS/COMPAT/WINDOWS/STARTMENU");
        return 0;
    }

    private static int BuildProductRoot(byte* code, int codeLength, byte* destination, int capacity)
    {
        int position = Literal(destination, capacity, "PROGRAMS/COMPAT/WINDOWS/APPS/");
        byte* safe = stackalloc byte[96];
        int safeLength = SanitizeSegment(code, codeLength, safe, 96);
        Append(destination, capacity, &position, safe, safeLength);
        return position;
    }

    private static int BuildManifestPath(byte* code, int codeLength, byte* destination, int capacity)
    {
        int position = Literal(destination, capacity, "PROGRAMS/COMPAT/WINDOWS/UNINSTALL/");
        byte* safe = stackalloc byte[96];
        int safeLength = SanitizeSegment(code, codeLength, safe, 96);
        Append(destination, capacity, &position, safe, safeLength);
        byte* extension = stackalloc byte[5];
        int extensionLength = Literal(extension, 5, ".MNF");
        Append(destination, capacity, &position, extension, extensionLength);
        return position;
    }

    private static int SiblingPath(byte* package, int packageLength, byte* name, int nameLength,
        byte* destination, int capacity)
    {
        int slash = -1;
        for (int index = 0; index < packageLength; index++)
            if (package[index] == '/' || package[index] == '\\') slash = index;
        int position = 0;
        if (slash >= 0)
            for (int index = 0; index <= slash && position < capacity - 1; index++)
                destination[position++] = package[index];
        Append(destination, capacity, &position, name, nameLength);
        return position;
    }

    private static int NormalizeDefaultDirectory(byte* source, int length, byte* destination, int capacity)
    {
        int end = length;
        for (int index = 0; index < end; index++) if (source[index] == ':') { end = index; break; }
        int bar = -1;
        for (int index = 0; index < end; index++) if (source[index] == '|') bar = index;
        int start = bar >= 0 ? bar + 1 : 0;
        if (end - start == 1 && source[start] == '.') { destination[0] = 0; return 0; }
        return SanitizeSegment(source + start, end - start, destination, capacity);
    }

    private static int LongFileName(byte* source, int length, byte* destination, int capacity)
    {
        int bar = -1;
        for (int index = 0; index < length; index++) if (source[index] == '|') bar = index;
        int start = bar >= 0 ? bar + 1 : 0;
        return SanitizeSegment(source + start, length - start, destination, capacity);
    }

    private static int SanitizeSegment(byte* source, int length, byte* destination, int capacity)
    {
        int output = 0;
        for (int index = 0; index < length && output < capacity - 1; index++)
        {
            byte character = source[index];
            if (character < 0x20 || character == '/' || character == '\\' || character == ':' ||
                character == '*' || character == '?' || character == '"' || character == '<' ||
                character == '>' || character == '|') character = (byte)'_';
            destination[output++] = character;
        }
        while (output > 0 && (destination[output - 1] == '.' || destination[output - 1] == ' ')) output--;
        destination[output] = 0;
        return output;
    }

    private static bool EnsureParent(byte* path, int length)
    {
        int slash = -1;
        for (int index = 0; index < length; index++)
            if (path[index] == '/' || path[index] == '\\') slash = index;
        return slash <= 0 || EnsureDirectory(path, slash);
    }

    private static bool EnsureDirectory(byte* path, int length)
    {
        byte* partial = stackalloc byte[192];
        int position = 0;
        for (int index = 0; index < length && position < 191; index++)
        {
            byte character = path[index] == '\\' ? (byte)'/' : path[index];
            partial[position++] = character;
            if (character == '/' && position > 1)
            {
                StorageOperationResult result = StorageStack.CreateDirectory(partial, position - 1);
                if (result != StorageOperationResult.Success && result != StorageOperationResult.DestinationExists)
                    return false;
            }
        }
        StorageOperationResult final = StorageStack.CreateDirectory(partial, position);
        return final == StorageOperationResult.Success || final == StorageOperationResult.DestinationExists;
    }

    private static bool ReadStorageFile(byte* path, int pathLength, byte** data, int* bytes)
    {
        if (data == null || bytes == null) return false;
        *data = null; *bytes = 0;
        uint size; uint cluster; byte attributes;
        if (!StorageStack.GetFileInfo(path, pathLength, out size, out cluster, out attributes) ||
            (attributes & 0x10) != 0 || size > MaximumPayloadBytes) return false;
        byte* buffer = (byte*)Kernel.AllocateKernelMemory(size == 0 ? 1U : size, 16);
        if (buffer == null) return false;
        int read;
        if (!StorageStack.ReadFile(path, pathLength, buffer, (int)size, out read) || read != (int)size)
        {
            Kernel.FreeKernelMemory(buffer);
            return false;
        }
        *data = buffer; *bytes = read;
        return true;
    }

    private static int DecodeHex(byte* source, int length, byte* destination, int capacity)
    {
        int output = 0;
        for (int index = 0; index + 1 < length && output < capacity; index += 2)
        {
            int high = Hex(source[index]);
            int low = Hex(source[index + 1]);
            if (high < 0 || low < 0) break;
            destination[output++] = (byte)((high << 4) | low);
        }
        return output;
    }

    private static int Hex(byte value)
    {
        if (value >= '0' && value <= '9') return value - '0';
        if (value >= 'A' && value <= 'F') return value - 'A' + 10;
        if (value >= 'a' && value <= 'f') return value - 'a' + 10;
        return -1;
    }

    private static bool PathNameEquals(byte* first, int firstLength, byte* second, int secondLength)
    {
        int firstBase = 0;
        int secondBase = 0;
        for (int index = 0; index < firstLength; index++)
            if (first[index] == '/' || first[index] == '\\') firstBase = index + 1;
        for (int index = 0; index < secondLength; index++)
            if (second[index] == '/' || second[index] == '\\') secondBase = index + 1;
        return EqualsIgnoreCase(first + firstBase, firstLength - firstBase,
            second + secondBase, secondLength - secondBase);
    }

    private static bool EndsWithIgnoreCase(byte* value, int length, string text)
    {
        if (text.Length > length) return false;
        fixed (char* characters = text)
        {
            for (int index = 0; index < text.Length; index++)
            {
                byte first = value[length - text.Length + index];
                byte second = (byte)characters[index];
                if (first >= 'a' && first <= 'z') first -= 32;
                if (second >= 'a' && second <= 'z') second -= 32;
                if (first != second) return false;
            }
        }
        return true;
    }

    private static bool Starts(byte* value, int length, string text)
    {
        if (text.Length > length) return false;
        fixed (char* characters = text)
            for (int index = 0; index < text.Length; index++)
                if (value[index] != (byte)characters[index]) return false;
        return true;
    }

    private static bool EqualsText(byte* value, int length, string text)
    {
        return DefenderWindowsInstallerRuntime.EqualsAscii(value, length, text);
    }

    private static bool EqualsIgnoreCase(byte* first, int firstLength, byte* second, int secondLength)
    {
        if (firstLength != secondLength) return false;
        for (int index = 0; index < firstLength; index++)
        {
            byte a = first[index];
            byte b = second[index];
            if (a >= 'a' && a <= 'z') a -= 32;
            if (b >= 'a' && b <= 'z') b -= 32;
            if (a != b) return false;
        }
        return true;
    }

    private static int Length(byte* value, int capacity)
    {
        int length = 0;
        while (length < capacity && value[length] != 0) length++;
        return length;
    }

    private static void Copy(byte* destination, int capacity, byte* source, int length)
    {
        int copy = source == null ? 0 : (length < capacity - 1 ? length : capacity - 1);
        for (int index = 0; index < copy; index++) destination[index] = source[index];
        destination[copy] = 0;
    }

    private static int CopyOut(byte* destination, int capacity, byte* source, int length)
    {
        Copy(destination, capacity, source, length);
        return length < capacity - 1 ? length : capacity - 1;
    }

    private static int Literal(byte* destination, int capacity, string value)
    {
        return DefenderWindowsInstallerRuntime.CopyLiteral(destination, capacity, value);
    }

    private static void Append(byte* destination, int capacity, int* position, byte* source, int length)
    {
        for (int index = 0; index < length && *position < capacity - 1; index++)
            destination[(*position)++] = source[index];
        destination[*position] = 0;
    }

    private static void AppendLiteral(byte* destination, int capacity, int* position, string value)
    {
        fixed (char* characters = value)
            for (int index = 0; index < value.Length && *position < capacity - 1; index++)
                destination[(*position)++] = (byte)characters[index];
        destination[*position] = 0;
    }
}
