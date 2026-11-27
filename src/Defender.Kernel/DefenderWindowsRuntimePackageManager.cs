using System.Runtime.InteropServices;

internal enum DefenderWindowsRuntimePackageResult : byte
{
    Success,
    InvalidPackage,
    UnsupportedVersion,
    IntegrityFailure,
    SignatureFailure,
    ResourceLimit,
    StorageFailure,
    PolicyDenied
}

internal static unsafe class DefenderWindowsRuntimePackageManager
{
    private const int HeaderBytes = 160;
    private const uint Magic = 0x34525744U;
    private const int MaximumManifestBytes = 64 * 1024;
    private const ulong MaximumImageBytes = 256UL * 1024UL * 1024UL;
    private const int TransferBytes = 64 * 1024;
    private const int RuntimeDirectoryLength = 17;
    private const int TrustKeyPathLength = 19;

    internal static string Describe(DefenderWindowsRuntimePackageResult result)
    {
        if (result == DefenderWindowsRuntimePackageResult.Success) return "Windows runtime provider package installed successfully.";
        if (result == DefenderWindowsRuntimePackageResult.InvalidPackage) return "Invalid Windows runtime provider package.";
        if (result == DefenderWindowsRuntimePackageResult.UnsupportedVersion) return "Unsupported Windows runtime provider package version.";
        if (result == DefenderWindowsRuntimePackageResult.IntegrityFailure) return "Windows runtime provider package integrity verification failed.";
        if (result == DefenderWindowsRuntimePackageResult.SignatureFailure) return "Windows runtime provider package signature verification failed.";
        if (result == DefenderWindowsRuntimePackageResult.ResourceLimit) return "Windows runtime provider package exceeds resource limits.";
        if (result == DefenderWindowsRuntimePackageResult.StorageFailure) return "Windows runtime provider package could not be stored.";
        return "Windows runtime provider package was denied by policy.";
    }

    internal static DefenderWindowsRuntimePackageResult Install(byte* packagePath, int packagePathLength)
    {
        if (packagePath == null || packagePathLength <= 0) return DefenderWindowsRuntimePackageResult.InvalidPackage;
        uint packageSize, cluster; byte attributes;
        if (!StorageStack.GetFileInfo(packagePath, packagePathLength, out packageSize, out cluster, out attributes) ||
            (attributes & 0x10) != 0 || packageSize < HeaderBytes)
            return DefenderWindowsRuntimePackageResult.InvalidPackage;
        byte* header = stackalloc byte[HeaderBytes];
        int read;
        if (!StorageStack.ReadFileRange(packagePath, packagePathLength, 0, header, HeaderBytes, out read) ||
            read != HeaderBytes || Read32(header) != Magic || Read16(header + 6) != HeaderBytes)
            return DefenderWindowsRuntimePackageResult.InvalidPackage;
        if (Read16(header + 4) != 1) return DefenderWindowsRuntimePackageResult.UnsupportedVersion;
        byte kind = header[8]; ushort priority = Read16(header + 10);
        ulong capabilities = Read64(header + 12); ulong imageOffset = Read64(header + 20);
        ulong imageBytes = Read64(header + 28); ulong manifestOffset = Read64(header + 36);
        ulong manifestBytes = Read64(header + 44);
        if (kind < 1 || kind > 6 || priority == 0 || capabilities == 0 || imageBytes == 0 ||
            imageBytes > MaximumImageBytes || manifestBytes == 0 || manifestBytes > MaximumManifestBytes ||
            manifestOffset != HeaderBytes || imageOffset != manifestOffset + manifestBytes ||
            imageOffset + imageBytes != packageSize || !SafeProviderName(header + 52, 32))
            return DefenderWindowsRuntimePackageResult.InvalidPackage;
        byte* key = stackalloc byte[32];
        byte* trustKeyPath = stackalloc byte[TrustKeyPathLength];
        WriteTrustKeyPath(trustKeyPath);
        if (!StorageStack.ReadFile(trustKeyPath, TrustKeyPathLength, key, 32, out read) || read != 32)
            return DefenderWindowsRuntimePackageResult.SignatureFailure;
        if (!VerifyPackage(packagePath, packagePathLength, header, packageSize, key))
            return DefenderWindowsRuntimePackageResult.SignatureFailure;
        byte* image = (byte*)Kernel.AllocateKernelMemory((nuint)imageBytes, 4096);
        byte* manifest = (byte*)Kernel.AllocateKernelMemory((nuint)manifestBytes, 16);
        if (image == null || manifest == null)
        {
            if (image != null) Kernel.FreeKernelMemory(image);
            if (manifest != null) Kernel.FreeKernelMemory(manifest);
            return DefenderWindowsRuntimePackageResult.ResourceLimit;
        }
        bool loaded = StorageStack.ReadFileRange(packagePath, packagePathLength, (uint)manifestOffset,
            manifest, (int)manifestBytes, out read) && read == (int)manifestBytes &&
            StorageStack.ReadFileRange(packagePath, packagePathLength, (uint)imageOffset,
                image, (int)imageBytes, out read) && read == (int)imageBytes &&
            VerifyImage(image, (int)imageBytes, header + 84);
        if (!loaded)
        {
            Kernel.FreeKernelMemory(image); Kernel.FreeKernelMemory(manifest);
            return DefenderWindowsRuntimePackageResult.IntegrityFailure;
        }
        byte* imagePath = stackalloc byte[96]; byte* manifestPath = stackalloc byte[96];
        int imagePathLength = BuildPath(header + 52, 32, (byte)'.', (byte)'e', (byte)'l', (byte)'f', imagePath);
        int manifestPathLength = BuildPath(header + 52, 32, (byte)'.', (byte)'j', (byte)'s', (byte)'n', manifestPath);
        byte* runtimeDirectory = stackalloc byte[RuntimeDirectoryLength];
        WriteRuntimeDirectory(runtimeDirectory);
        bool stored = Fat32FileSystem.EnsureSystemDirectory(runtimeDirectory, RuntimeDirectoryLength) &&
            Fat32FileSystem.EnsureSystemFile(imagePath, imagePathLength, image, (int)imageBytes) &&
            Fat32FileSystem.EnsureSystemFile(manifestPath, manifestPathLength, manifest, (int)manifestBytes);
        Kernel.FreeKernelMemory(image); Kernel.FreeKernelMemory(manifest);
        if (!stored) return DefenderWindowsRuntimePackageResult.StorageFailure;
        if (!PersistServiceAuthorization(header + 52, 32, kind, capabilities, header + 84))
            return DefenderWindowsRuntimePackageResult.StorageFailure;
        byte* serviceName = stackalloc byte[64];
        int serviceNameLength = BuildServiceName(header + 52, 32, serviceName);
        bool serviceRegistered = DefenderWindowsServiceRuntime.InstallService(serviceName, serviceNameLength,
            header + 52, ProviderNameLength(header + 52, 32), imagePath, imagePathLength, false, true);
        if (!serviceRegistered)
        {
            RemoveServiceAuthorization(header + 52, 32);
            return DefenderWindowsRuntimePackageResult.StorageFailure;
        }
        bool started = DefenderWindowsServiceRuntime.StartInstalledService(serviceName, serviceNameLength, 1);
        SystemLogManager.Log(SystemLogLevel.Audit, "winprovider", started
            ? "Signed DWR4 provider package installed and runtime service started."
            : "Signed DWR4 provider package installed; runtime service activation is pending.");
        return DefenderWindowsRuntimePackageResult.Success;
    }

    internal static bool IsAuthorizedServiceRegistration(byte* providerName, int providerNameCapacity,
        DefenderWindowsRuntimeProviderKindV4 kind, DefenderWindowsRuntimeCapabilityV4 capabilities,
        byte* imageSha256)
    {
        if (providerName == null || imageSha256 == null || providerNameCapacity <= 0 ||
            kind < DefenderWindowsRuntimeProviderKindV4.CpuTranslator ||
            kind > DefenderWindowsRuntimeProviderKindV4.DriverTranslator || capabilities == 0) return false;
        byte* key = stackalloc byte[96];
        int keyLength = BuildAuthorizationKey(providerName, providerNameCapacity, key);
        if (keyLength <= 0) return false;
        byte* valueName = stackalloc byte[16];
        int valueNameLength = WriteLiteral(valueName, 16, "Attestation");
        RegistryEntrySnapshot snapshot = default;
        if (!SystemRegistry.TryGetValue(key, keyLength, valueName, valueNameLength, &snapshot) ||
            snapshot.Type != RegistryValueType.Binary || snapshot.Value[0] != (byte)kind ||
            Read64(snapshot.Value + 1) != (ulong)capabilities) return false;
        return ConstantTimeEqual(snapshot.Value + 9, imageSha256, 32);
    }

    private static bool PersistServiceAuthorization(byte* providerName, int providerNameCapacity,
        byte kind, ulong capabilities, byte* imageSha256)
    {
        byte* key = stackalloc byte[96];
        int keyLength = BuildAuthorizationKey(providerName, providerNameCapacity, key);
        if (keyLength <= 0) return false;
        byte* valueName = stackalloc byte[16];
        int valueNameLength = WriteLiteral(valueName, 16, "Attestation");
        byte* value = stackalloc byte[41];
        value[0] = kind;
        Write64(value + 1, capabilities);
        for (int index = 0; index < 32; index++) value[9 + index] = imageSha256[index];
        return SystemRegistry.SetValue(key, keyLength, valueName, valueNameLength,
            RegistryValueType.Binary, value, 41);
    }

    private static void RemoveServiceAuthorization(byte* providerName, int providerNameCapacity)
    {
        byte* key = stackalloc byte[96];
        int keyLength = BuildAuthorizationKey(providerName, providerNameCapacity, key);
        if (keyLength <= 0) return;
        byte* valueName = stackalloc byte[16];
        int valueNameLength = WriteLiteral(valueName, 16, "Attestation");
        SystemRegistry.DeleteValue(key, keyLength, valueName, valueNameLength);
    }

    private static int BuildAuthorizationKey(byte* providerName, int providerNameCapacity, byte* output)
    {
        int position = WriteLiteral(output, 96, "HKLM\\SOFTWARE\\DEFENDEROS\\WINRUNTIME\\");
        int nameLength = ProviderNameLength(providerName, providerNameCapacity);
        if (nameLength <= 0 || position + nameLength >= 96) return 0;
        for (int index = 0; index < nameLength; index++) output[position++] = providerName[index];
        output[position] = 0;
        return position;
    }

    private static bool VerifyPackage(byte* path, int pathLength, byte* header, uint packageBytes, byte* key)
    {
        byte* expected = stackalloc byte[32]; byte* actual = stackalloc byte[32]; byte* outer = stackalloc byte[64];
        for (int index = 0; index < 32; index++) expected[index] = header[116 + index];
        Sha256Context context = default;
        DefenderCrypto.HmacSha256Initialize(&context, key, 32, outer);
        byte* authenticatedHeader = stackalloc byte[HeaderBytes];
        for (int index = 0; index < HeaderBytes; index++) authenticatedHeader[index] = header[index];
        for (int index = 116; index < 148; index++) authenticatedHeader[index] = 0;
        DefenderCrypto.Sha256Update(&context, authenticatedHeader, HeaderBytes);
        byte* transfer = (byte*)Kernel.AllocateKernelMemory(TransferBytes, 16);
        if (transfer == null) return false;
        uint offset = HeaderBytes;
        bool ok = true;
        while (offset < packageBytes)
        {
            int take = (int)(packageBytes - offset); if (take > TransferBytes) take = TransferBytes;
            int read;
            if (!StorageStack.ReadFileRange(path, pathLength, offset, transfer, take, out read) || read != take)
            { ok = false; break; }
            DefenderCrypto.Sha256Update(&context, transfer, take); offset += (uint)take;
        }
        Kernel.FreeKernelMemory(transfer);
        if (!ok) return false;
        DefenderCrypto.HmacSha256Finalize(&context, outer, actual);
        return ConstantTimeEqual(actual, expected, 32);
    }

    private static bool VerifyImage(byte* image, int imageBytes, byte* expected)
    {
        byte* actual = stackalloc byte[32]; Sha256Context context = default;
        DefenderCrypto.Sha256Initialize(&context); DefenderCrypto.Sha256Update(&context, image, imageBytes);
        DefenderCrypto.Sha256Finalize(&context, actual); return ConstantTimeEqual(actual, expected, 32);
    }

    private static int BuildServiceName(byte* name, int capacity, byte* output)
    {
        output[0] = (byte)'d'; output[1] = (byte)'w'; output[2] = (byte)'r'; output[3] = (byte)'-';
        int position = 4;
        for (int index = 0; index < capacity && name[index] != 0 && position < 63; index++)
            output[position++] = name[index];
        output[position] = 0;
        return position;
    }

    private static int ProviderNameLength(byte* name, int capacity)
    {
        int length = 0; while (length < capacity && name[length] != 0) length++; return length;
    }

    private static int BuildPath(byte* name, int capacity, byte a, byte b, byte c, byte d, byte* output)
    {
        int position = 0;
        WriteRuntimeDirectory(output);
        position = RuntimeDirectoryLength;
        output[position++] = (byte)'/';
        for (int index = 0; index < capacity && name[index] != 0; index++) output[position++] = name[index];
        output[position++] = a; output[position++] = b; output[position++] = c; output[position++] = d;
        return position;
    }

    private static void WriteRuntimeDirectory(byte* output)
    {
        byte* value = stackalloc byte[RuntimeDirectoryLength]
        { (byte)'S',(byte)'Y',(byte)'S',(byte)'T',(byte)'E',(byte)'M',(byte)'/',
          (byte)'W',(byte)'I',(byte)'N',(byte)'R',(byte)'U',(byte)'N',(byte)'T',(byte)'I',(byte)'M',(byte)'E' };
        for (int index = 0; index < RuntimeDirectoryLength; index++) output[index] = value[index];
    }

    private static void WriteTrustKeyPath(byte* output)
    {
        byte* value = stackalloc byte[TrustKeyPathLength]
        { (byte)'C',(byte)'O',(byte)'N',(byte)'F',(byte)'I',(byte)'G',(byte)'/',
          (byte)'T',(byte)'R',(byte)'U',(byte)'S',(byte)'T',(byte)'K',(byte)'E',(byte)'Y',(byte)'.',(byte)'B',(byte)'I',(byte)'N' };
        for (int index = 0; index < TrustKeyPathLength; index++) output[index] = value[index];
    }

    private static bool SafeProviderName(byte* name, int capacity)
    {
        int length = 0;
        for (; length < capacity && name[length] != 0; length++)
        {
            byte value = name[length];
            bool safe = value >= (byte)'a' && value <= (byte)'z' || value >= (byte)'0' && value <= (byte)'9' || value == (byte)'-';
            if (!safe) return false;
        }
        return length > 0 && length < capacity;
    }

    private static bool ConstantTimeEqual(byte* left, byte* right, int length)
    { byte difference = 0; for (int index = 0; index < length; index++) difference |= (byte)(left[index] ^ right[index]); return difference == 0; }
    private static ushort Read16(byte* value) => (ushort)(value[0] | value[1] << 8);
    private static uint Read32(byte* value) => (uint)(value[0] | value[1] << 8 | value[2] << 16 | value[3] << 24);
    private static ulong Read64(byte* value) => Read32(value) | (ulong)Read32(value + 4) << 32;
    private static void Write64(byte* value, ulong number)
    { for (int index = 0; index < 8; index++) value[index] = (byte)(number >> (index * 8)); }
    private static int WriteLiteral(byte* destination, int capacity, string value)
    {
        if (destination == null || capacity <= 0) return 0;
        int length = value.Length < capacity - 1 ? value.Length : capacity - 1;
        for (int index = 0; index < length; index++) destination[index] = (byte)value[index];
        destination[length] = 0;
        return length;
    }
}
