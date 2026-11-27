using System;
using System.Runtime.InteropServices;

internal enum DefenderPackageResult : byte
{
    Success,
    StorageUnavailable,
    InvalidPackage,
    UntrustedPackage,
    UnsupportedTarget,
    DependencyMissing,
    AlreadyInstalled,
    NotInstalled,
    NoSpace,
    TransactionFailure,
    IoFailure
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Sha256Context
{
    internal fixed uint State[8];
    internal ulong TotalBytes;
    internal uint BufferLength;
    internal fixed byte Buffer[64];
}

internal static unsafe class DefenderCrypto
{
    internal static void Sha256Initialize(Sha256Context* context)
    {
        if (context == null) return;
        context->State[0] = 0x6A09E667U;
        context->State[1] = 0xBB67AE85U;
        context->State[2] = 0x3C6EF372U;
        context->State[3] = 0xA54FF53AU;
        context->State[4] = 0x510E527FU;
        context->State[5] = 0x9B05688CU;
        context->State[6] = 0x1F83D9ABU;
        context->State[7] = 0x5BE0CD19U;
        context->TotalBytes = 0;
        context->BufferLength = 0;
        for (int index = 0; index < 64; index++) context->Buffer[index] = 0;
    }

    internal static void Sha256Update(Sha256Context* context, byte* data, int length)
    {
        if (context == null || data == null || length <= 0) return;
        context->TotalBytes += (ulong)length;
        int position = 0;
        if (context->BufferLength != 0)
        {
            int needed = 64 - (int)context->BufferLength;
            int take = length < needed ? length : needed;
            for (int index = 0; index < take; index++)
                context->Buffer[(int)context->BufferLength + index] = data[index];
            context->BufferLength += (uint)take;
            position += take;
            if (context->BufferLength == 64)
            {
                Transform(context, context->Buffer);
                context->BufferLength = 0;
            }
        }
        while (position + 64 <= length)
        {
            Transform(context, data + position);
            position += 64;
        }
        while (position < length)
        {
            context->Buffer[(int)context->BufferLength] = data[position++];
            context->BufferLength++;
        }
    }

    internal static void Sha256Finalize(Sha256Context* context, byte* digest)
    {
        if (context == null || digest == null) return;
        ulong bitLength = context->TotalBytes * 8UL;
        uint position = context->BufferLength;
        context->Buffer[position++] = 0x80;
        if (position > 56)
        {
            while (position < 64) context->Buffer[position++] = 0;
            Transform(context, context->Buffer);
            position = 0;
        }
        while (position < 56) context->Buffer[position++] = 0;
        for (int index = 0; index < 8; index++)
            context->Buffer[56 + index] = (byte)(bitLength >> (56 - index * 8));
        Transform(context, context->Buffer);
        for (int index = 0; index < 8; index++)
        {
            uint value = context->State[index];
            digest[index * 4] = (byte)(value >> 24);
            digest[index * 4 + 1] = (byte)(value >> 16);
            digest[index * 4 + 2] = (byte)(value >> 8);
            digest[index * 4 + 3] = (byte)value;
        }
    }

    internal static void HmacSha256Initialize(Sha256Context* inner, byte* key, int keyLength,
        byte* outerPad)
    {
        byte* normalized = stackalloc byte[64];
        for (int index = 0; index < 64; index++) normalized[index] = 0;
        if (keyLength > 64)
        {
            Sha256Context keyContext = default;
            byte* keyDigest = stackalloc byte[32];
            Sha256Initialize(&keyContext);
            Sha256Update(&keyContext, key, keyLength);
            Sha256Finalize(&keyContext, keyDigest);
            for (int index = 0; index < 32; index++) normalized[index] = keyDigest[index];
        }
        else
        {
            for (int index = 0; index < keyLength; index++) normalized[index] = key[index];
        }
        byte* innerPad = stackalloc byte[64];
        for (int index = 0; index < 64; index++)
        {
            innerPad[index] = (byte)(normalized[index] ^ 0x36);
            outerPad[index] = (byte)(normalized[index] ^ 0x5C);
        }
        Sha256Initialize(inner);
        Sha256Update(inner, innerPad, 64);
    }

    internal static void HmacSha256Finalize(Sha256Context* inner, byte* outerPad, byte* digest)
    {
        byte* innerDigest = stackalloc byte[32];
        Sha256Finalize(inner, innerDigest);
        Sha256Context outer = default;
        Sha256Initialize(&outer);
        Sha256Update(&outer, outerPad, 64);
        Sha256Update(&outer, innerDigest, 32);
        Sha256Finalize(&outer, digest);
    }


    internal static bool VerifyPrimitiveIntegrity()
    {
        byte* message = stackalloc byte[3];
        message[0] = (byte)'a'; message[1] = (byte)'b'; message[2] = (byte)'c';
        byte* digest = stackalloc byte[32];
        Sha256Context sha = default;
        Sha256Initialize(&sha);
        Sha256Update(&sha, message, 3);
        Sha256Finalize(&sha, digest);
        byte* expectedSha = stackalloc byte[32];
        expectedSha[0] = 0xBA; expectedSha[1] = 0x78; expectedSha[2] = 0x16; expectedSha[3] = 0xBF;
        expectedSha[4] = 0x8F; expectedSha[5] = 0x01; expectedSha[6] = 0xCF; expectedSha[7] = 0xEA;
        expectedSha[8] = 0x41; expectedSha[9] = 0x41; expectedSha[10] = 0x40; expectedSha[11] = 0xDE;
        expectedSha[12] = 0x5D; expectedSha[13] = 0xAE; expectedSha[14] = 0x22; expectedSha[15] = 0x23;
        expectedSha[16] = 0xB0; expectedSha[17] = 0x03; expectedSha[18] = 0x61; expectedSha[19] = 0xA3;
        expectedSha[20] = 0x96; expectedSha[21] = 0x17; expectedSha[22] = 0x7A; expectedSha[23] = 0x9C;
        expectedSha[24] = 0xB4; expectedSha[25] = 0x10; expectedSha[26] = 0xFF; expectedSha[27] = 0x61;
        expectedSha[28] = 0xF2; expectedSha[29] = 0x00; expectedSha[30] = 0x15; expectedSha[31] = 0xAD;
        if (!ConstantTimeEquals(digest, expectedSha, 32)) return false;

        byte* key = stackalloc byte[3];
        key[0] = (byte)'k'; key[1] = (byte)'e'; key[2] = (byte)'y';
        byte* outerPad = stackalloc byte[64];
        Sha256Context hmac = default;
        HmacSha256Initialize(&hmac, key, 3, outerPad);
        Sha256Update(&hmac, message, 3);
        HmacSha256Finalize(&hmac, outerPad, digest);
        byte* expectedHmac = stackalloc byte[32];
        expectedHmac[0] = 0x9C; expectedHmac[1] = 0x19; expectedHmac[2] = 0x6E; expectedHmac[3] = 0x32;
        expectedHmac[4] = 0xDC; expectedHmac[5] = 0x01; expectedHmac[6] = 0x75; expectedHmac[7] = 0xF8;
        expectedHmac[8] = 0x6F; expectedHmac[9] = 0x4B; expectedHmac[10] = 0x1C; expectedHmac[11] = 0xB8;
        expectedHmac[12] = 0x92; expectedHmac[13] = 0x89; expectedHmac[14] = 0xD6; expectedHmac[15] = 0x61;
        expectedHmac[16] = 0x9D; expectedHmac[17] = 0xE6; expectedHmac[18] = 0xBE; expectedHmac[19] = 0xE6;
        expectedHmac[20] = 0x99; expectedHmac[21] = 0xE4; expectedHmac[22] = 0xC3; expectedHmac[23] = 0x78;
        expectedHmac[24] = 0xE6; expectedHmac[25] = 0x83; expectedHmac[26] = 0x09; expectedHmac[27] = 0xED;
        expectedHmac[28] = 0x97; expectedHmac[29] = 0xA1; expectedHmac[30] = 0xA6; expectedHmac[31] = 0xAB;
        return ConstantTimeEquals(digest, expectedHmac, 32);
    }

    internal static bool ConstantTimeEquals(byte* left, byte* right, int length)
    {
        if (left == null || right == null || length < 0) return false;
        byte difference = 0;
        for (int index = 0; index < length; index++) difference |= (byte)(left[index] ^ right[index]);
        return difference == 0;
    }

    private static void Transform(Sha256Context* context, byte* block)
    {
        uint* schedule = stackalloc uint[64];
        for (int index = 0; index < 16; index++)
        {
            int offset = index * 4;
            schedule[index] = ((uint)block[offset] << 24) |
                ((uint)block[offset + 1] << 16) |
                ((uint)block[offset + 2] << 8) | block[offset + 3];
        }
        for (int index = 16; index < 64; index++)
        {
            uint x = schedule[index - 15];
            uint y = schedule[index - 2];
            uint sigma0 = RotateRight(x, 7) ^ RotateRight(x, 18) ^ (x >> 3);
            uint sigma1 = RotateRight(y, 17) ^ RotateRight(y, 19) ^ (y >> 10);
            schedule[index] = schedule[index - 16] + sigma0 + schedule[index - 7] + sigma1;
        }
        uint a = context->State[0];
        uint b = context->State[1];
        uint c = context->State[2];
        uint d = context->State[3];
        uint e = context->State[4];
        uint f = context->State[5];
        uint g = context->State[6];
        uint h = context->State[7];
        for (int index = 0; index < 64; index++)
        {
            uint sum1 = RotateRight(e, 6) ^ RotateRight(e, 11) ^ RotateRight(e, 25);
            uint choose = (e & f) ^ (~e & g);
            uint temp1 = h + sum1 + choose + RoundConstant(index) + schedule[index];
            uint sum0 = RotateRight(a, 2) ^ RotateRight(a, 13) ^ RotateRight(a, 22);
            uint majority = (a & b) ^ (a & c) ^ (b & c);
            uint temp2 = sum0 + majority;
            h = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        context->State[0] += a;
        context->State[1] += b;
        context->State[2] += c;
        context->State[3] += d;
        context->State[4] += e;
        context->State[5] += f;
        context->State[6] += g;
        context->State[7] += h;
    }

    private static uint RotateRight(uint value, int count) => (value >> count) | (value << (32 - count));

    private static uint RoundConstant(int index)
    {
        return index switch
        {
            0 => 0x428A2F98U, 1 => 0x71374491U, 2 => 0xB5C0FBCFU, 3 => 0xE9B5DBA5U,
            4 => 0x3956C25BU, 5 => 0x59F111F1U, 6 => 0x923F82A4U, 7 => 0xAB1C5ED5U,
            8 => 0xD807AA98U, 9 => 0x12835B01U, 10 => 0x243185BEU, 11 => 0x550C7DC3U,
            12 => 0x72BE5D74U, 13 => 0x80DEB1FEU, 14 => 0x9BDC06A7U, 15 => 0xC19BF174U,
            16 => 0xE49B69C1U, 17 => 0xEFBE4786U, 18 => 0x0FC19DC6U, 19 => 0x240CA1CCU,
            20 => 0x2DE92C6FU, 21 => 0x4A7484AAU, 22 => 0x5CB0A9DCU, 23 => 0x76F988DAU,
            24 => 0x983E5152U, 25 => 0xA831C66DU, 26 => 0xB00327C8U, 27 => 0xBF597FC7U,
            28 => 0xC6E00BF3U, 29 => 0xD5A79147U, 30 => 0x06CA6351U, 31 => 0x14292967U,
            32 => 0x27B70A85U, 33 => 0x2E1B2138U, 34 => 0x4D2C6DFCU, 35 => 0x53380D13U,
            36 => 0x650A7354U, 37 => 0x766A0ABBU, 38 => 0x81C2C92EU, 39 => 0x92722C85U,
            40 => 0xA2BFE8A1U, 41 => 0xA81A664BU, 42 => 0xC24B8B70U, 43 => 0xC76C51A3U,
            44 => 0xD192E819U, 45 => 0xD6990624U, 46 => 0xF40E3585U, 47 => 0x106AA070U,
            48 => 0x19A4C116U, 49 => 0x1E376C08U, 50 => 0x2748774CU, 51 => 0x34B0BCB5U,
            52 => 0x391C0CB3U, 53 => 0x4ED8AA4AU, 54 => 0x5B9CCA4FU, 55 => 0x682E6FF3U,
            56 => 0x748F82EEU, 57 => 0x78A5636FU, 58 => 0x84C87814U, 59 => 0x8CC70208U,
            60 => 0x90BEFFFAU, 61 => 0xA4506CEBU, 62 => 0xBEF9A3F7U, _ => 0xC67178F2U
        };
    }
}

internal static unsafe class NativePackageManager
{
    private const uint PackageMagic = 0x324B5044U; // DPK2
    private const ushort PackageVersion = 2;
    private const ushort PackageHeaderSize = 256;
    private const uint TargetDefenderX64 = 1;
    private const uint MaximumPayloadBytes = 64U * 1024U * 1024U;
    private const int MaximumManifestBytes = 2048;
    private const int RegistryCapacity = 16384;
    private const int TransactionCapacity = 4096;
    private static bool s_cryptoReady;

    internal static void Initialize()
    {
        s_cryptoReady = DefenderCrypto.VerifyPrimitiveIntegrity();
        Kernel.ConsoleWriteLine(s_cryptoReady
            ? "[PKG] SHA-256 and HMAC-SHA256 primitives verified."
            : "[PKG] Cryptographic primitive verification failed; package installation is disabled.");
        if (!StorageStack.IsMounted) return;
        RecoverTransaction();
    }

    internal static DefenderPackageResult Inspect(byte* path, int pathLength, bool verbose)
    {
        if (!s_cryptoReady) return DefenderPackageResult.UntrustedPackage;
        byte* header = stackalloc byte[PackageHeaderSize];
        PackageHeaderFields fields = default;
        DefenderPackageResult result = ReadAndValidateHeader(path, pathLength, header, &fields);
        if (result != DefenderPackageResult.Success) return result;
        result = VerifyPackage(path, pathLength, header, &fields);
        if (verbose)
        {
            Kernel.ConsoleWrite("DPK2 id: "); PrintBytes(fields.PackageId, fields.PackageIdLength); Kernel.ConsoleWriteLine("");
            Kernel.ConsoleWrite("version: "); PrintBytes(fields.Version, fields.VersionLength); Kernel.ConsoleWriteLine("");
            Kernel.ConsoleWrite("payload: "); Kernel.ConsoleWriteUnsigned(fields.PayloadLength); Kernel.ConsoleWriteLine(" bytes");
            Kernel.ConsoleWriteLine(result == DefenderPackageResult.Success
                ? "signature: trusted HMAC-SHA256; payload SHA-256 verified"
                : "signature or payload integrity validation failed");
        }
        return result;
    }

    internal static DefenderPackageResult InspectDriverPackage(byte* path, int pathLength,
        ushort vendorId, ushort deviceId)
    {
        if (!s_cryptoReady) return DefenderPackageResult.UntrustedPackage;
        byte* header = stackalloc byte[PackageHeaderSize];
        PackageHeaderFields fields = default;
        DefenderPackageResult result = ReadAndValidateHeader(path, pathLength, header, &fields);
        if (result != DefenderPackageResult.Success) return result;
        result = VerifyPackage(path, pathLength, header, &fields);
        if (result != DefenderPackageResult.Success) return result;

        byte* expectedId = stackalloc byte[32];
        int expectedLength = BuildDriverPackageId(expectedId, 32, vendorId, deviceId);
        if (expectedLength <= 0 || fields.PackageIdLength != expectedLength)
            return DefenderPackageResult.InvalidPackage;
        for (int index = 0; index < expectedLength; index++)
            if (fields.PackageId[index] != expectedId[index])
                return DefenderPackageResult.InvalidPackage;
        return DefenderPackageResult.Success;
    }

    internal static DefenderPackageResult Install(byte* path, int pathLength)
    {
        if (!s_cryptoReady) return DefenderPackageResult.UntrustedPackage;
        if (!StorageStack.IsMounted) return DefenderPackageResult.StorageUnavailable;
        byte* header = stackalloc byte[PackageHeaderSize];
        PackageHeaderFields fields = default;
        DefenderPackageResult result = ReadAndValidateHeader(path, pathLength, header, &fields);
        if (result != DefenderPackageResult.Success) return result;
        result = VerifyPackage(path, pathLength, header, &fields);
        if (result != DefenderPackageResult.Success) return result;
        if (!DependenciesSatisfied(fields.Dependencies, fields.DependenciesLength))
            return DefenderPackageResult.DependencyMissing;

        byte* packageId = fields.PackageId;
        int packageIdLength = fields.PackageIdLength;
        byte* newPath = stackalloc byte[128];
        byte* finalPath = stackalloc byte[128];
        byte* oldPath = stackalloc byte[128];
        int newLength = BuildProgramPath(newPath, 128, packageId, packageIdLength, ".NEW");
        int finalLength = BuildProgramPath(finalPath, 128, packageId, packageIdLength, ".DAPP");
        int oldLength = BuildProgramPath(oldPath, 128, packageId, packageIdLength, ".OLD");
        if (newLength <= 0 || finalLength <= 0 || oldLength <= 0) return DefenderPackageResult.InvalidPackage;

        CleanupIfExists(newPath, newLength);
        CleanupIfExists(oldPath, oldLength);
        bool hadExisting = PathExists(finalPath, finalLength);
        if (!WriteTransaction(1, packageId, packageIdLength)) return DefenderPackageResult.TransactionFailure;
        if (hadExisting)
        {
            byte* oldName = stackalloc byte[64];
            int oldNameLength = BuildName(oldName, 64, packageId, packageIdLength, ".OLD");
            if (StorageStack.RenamePath(finalPath, finalLength, oldName, oldNameLength) != StorageOperationResult.Success)
            {
                ClearTransaction();
                return DefenderPackageResult.TransactionFailure;
            }
        }

        StorageOperationResult createDirectory = StorageStack.CreateDirectory(newPath, newLength);
        if (createDirectory != StorageOperationResult.Success)
        {
            RestoreOld(packageId, packageIdLength, finalPath, finalLength, oldPath, oldLength);
            ClearTransaction();
            return MapStorage(createDirectory);
        }
        if (!WriteTransaction(2, packageId, packageIdLength))
        {
            CleanupIfExists(newPath, newLength);
            RestoreOld(packageId, packageIdLength, finalPath, finalLength, oldPath, oldLength);
            return DefenderPackageResult.TransactionFailure;
        }

        byte* appPath = stackalloc byte[160];
        int appLength = JoinPath(appPath, 160, newPath, newLength, "APP.DEXE");
        byte* payload = (byte*)Kernel.AllocateKernelMemory((nuint)fields.PayloadLength, 16);
        if (payload == null)
        {
            RollbackInstall(packageId, packageIdLength, newPath, newLength, finalPath, finalLength, oldPath, oldLength);
            return DefenderPackageResult.NoSpace;
        }
        int read;
        bool payloadRead = StorageStack.ReadFileRange(path, pathLength, fields.PayloadOffset,
            payload, (int)fields.PayloadLength, out read) && read == (int)fields.PayloadLength;
        Elf64Loader.Header* validatedHeader;
        bool nativePayload = payloadRead &&
            Elf64Loader.HasDefenderIdentity(payload, (nuint)fields.PayloadLength) &&
            Elf64Loader.Validate(payload, (nuint)fields.PayloadLength, out validatedHeader);
        StorageOperationResult appWritten = nativePayload
            ? StorageStack.CreateFile(appPath, appLength, payload, (int)fields.PayloadLength, false)
            : StorageOperationResult.IoFailure;
        Kernel.FreeKernelMemory(payload);
        if (appWritten != StorageOperationResult.Success)
        {
            RollbackInstall(packageId, packageIdLength, newPath, newLength, finalPath, finalLength, oldPath, oldLength);
            return MapStorage(appWritten);
        }

        byte* manifest = (byte*)Kernel.AllocateKernelMemory((nuint)fields.ManifestLength, 16);
        if (manifest == null)
        {
            RollbackInstall(packageId, packageIdLength, newPath, newLength, finalPath, finalLength, oldPath, oldLength);
            return DefenderPackageResult.NoSpace;
        }
        bool manifestRead = StorageStack.ReadFileRange(path, pathLength, PackageHeaderSize,
            manifest, (int)fields.ManifestLength, out read) && read == (int)fields.ManifestLength;
        byte* manifestPath = stackalloc byte[160];
        int manifestPathLength = JoinPath(manifestPath, 160, newPath, newLength, "MANIFEST.CFG");
        StorageOperationResult manifestWritten = manifestRead
            ? StorageStack.CreateFile(manifestPath, manifestPathLength, manifest, (int)fields.ManifestLength, false)
            : StorageOperationResult.IoFailure;
        Kernel.FreeKernelMemory(manifest);
        if (manifestWritten != StorageOperationResult.Success)
        {
            RollbackInstall(packageId, packageIdLength, newPath, newLength, finalPath, finalLength, oldPath, oldLength);
            return MapStorage(manifestWritten);
        }

        byte* finalName = stackalloc byte[64];
        int finalNameLength = BuildName(finalName, 64, packageId, packageIdLength, ".DAPP");
        if (StorageStack.RenamePath(newPath, newLength, finalName, finalNameLength) != StorageOperationResult.Success)
        {
            RollbackInstall(packageId, packageIdLength, newPath, newLength, finalPath, finalLength, oldPath, oldLength);
            return DefenderPackageResult.TransactionFailure;
        }
        if (!InstallDeclaredShortcuts(finalPath, finalLength, fields.PackageId, fields.PackageIdLength))
        {
            UserProfileRuntime.RemovePackageShortcuts(Kernel.CurrentUserProfileIndex, packageId, packageIdLength);
            CleanupIfExists(finalPath, finalLength);
            RestoreOld(packageId, packageIdLength, finalPath, finalLength, oldPath, oldLength);
            ClearTransaction();
            return DefenderPackageResult.TransactionFailure;
        }
        if (!AppendRegistry(fields.PackageId, fields.PackageIdLength, fields.Version, fields.VersionLength,
            finalPath, finalLength, header + 32, "INSTALLED"))
        {
            // The package database is part of the installation transaction.
            // Do not expose an unowned application if registry persistence fails.
            UserProfileRuntime.RemovePackageShortcuts(Kernel.CurrentUserProfileIndex, packageId, packageIdLength);
            CleanupIfExists(finalPath, finalLength);
            RestoreOld(packageId, packageIdLength, finalPath, finalLength, oldPath, oldLength);
            ClearTransaction();
            return DefenderPackageResult.TransactionFailure;
        }
        CleanupIfExists(oldPath, oldLength);
        ClearTransaction();
        return DefenderPackageResult.Success;
    }

    internal static DefenderPackageResult Uninstall(byte* packageId, int packageIdLength)
    {
        if (!StorageStack.IsMounted) return DefenderPackageResult.StorageUnavailable;
        if (!ValidateIdentifier(packageId, packageIdLength)) return DefenderPackageResult.InvalidPackage;
        byte* finalPath = stackalloc byte[128];
        byte* oldPath = stackalloc byte[128];
        int finalLength = BuildProgramPath(finalPath, 128, packageId, packageIdLength, ".DAPP");
        int oldLength = BuildProgramPath(oldPath, 128, packageId, packageIdLength, ".OLD");
        if (!PathExists(finalPath, finalLength)) return DefenderPackageResult.NotInstalled;
        CleanupIfExists(oldPath, oldLength);
        if (!WriteTransaction(3, packageId, packageIdLength)) return DefenderPackageResult.TransactionFailure;
        byte* oldName = stackalloc byte[64];
        int oldNameLength = BuildName(oldName, 64, packageId, packageIdLength, ".OLD");
        if (StorageStack.RenamePath(finalPath, finalLength, oldName, oldNameLength) != StorageOperationResult.Success)
        {
            ClearTransaction();
            return DefenderPackageResult.TransactionFailure;
        }
        byte* emptyHash = stackalloc byte[32];
        for (int index = 0; index < 32; index++) emptyHash[index] = 0;
        if (!AppendRegistry(packageId, packageIdLength, null, 0, finalPath, finalLength, emptyHash, "REMOVED"))
        {
            byte* finalName = stackalloc byte[64];
            int finalNameLength = BuildName(finalName, 64, packageId, packageIdLength, ".DAPP");
            StorageStack.RenamePath(oldPath, oldLength, finalName, finalNameLength);
            ClearTransaction();
            return DefenderPackageResult.TransactionFailure;
        }
        // The registry commit makes the package inactive. Clear recovery state
        // before deleting the retired tree so a cleanup failure cannot reactivate
        // an application that was already recorded as removed.
        UserProfileRuntime.RemovePackageShortcuts(Kernel.CurrentUserProfileIndex, packageId, packageIdLength);
        ClearTransaction();
        StorageOperationResult deleted = StorageStack.DeletePath(oldPath, oldLength, true);
        return deleted == StorageOperationResult.Success
            ? DefenderPackageResult.Success : MapStorage(deleted);
    }

    private static bool InstallDeclaredShortcuts(byte* packagePath, int packagePathLength,
        byte* packageId, int packageIdLength)
    {
        byte* manifestPath = stackalloc byte[160];
        int manifestPathLength = JoinPath(manifestPath, 160, packagePath, packagePathLength, "MANIFEST.CFG");
        byte* manifest = stackalloc byte[MaximumManifestBytes];
        int read;
        if (!StorageStack.ReadFile(manifestPath, manifestPathLength, manifest, MaximumManifestBytes, out read)) return false;
        byte* desktopValue = stackalloc byte[8];
        byte* startValue = stackalloc byte[8];
        byte* name = stackalloc byte[64];
        byte* iconText = stackalloc byte[8];
        int desktopLength = ReadManifestValue(manifest, read, "SHORTCUT_DESKTOP", desktopValue, 8);
        int startLength = ReadManifestValue(manifest, read, "SHORTCUT_START", startValue, 8);
        bool desktop = IsTrue(desktopValue, desktopLength);
        bool start = IsTrue(startValue, startLength);
        if (!desktop && !start) return true;
        int nameLength = ReadManifestValue(manifest, read, "SHORTCUT_NAME", name, 64);
        if (nameLength <= 0)
        {
            nameLength = packageIdLength > 63 ? 63 : packageIdLength;
            for (int index = 0; index < nameLength; index++) name[index] = packageId[index];
        }
        int iconLength = ReadManifestValue(manifest, read, "SHORTCUT_ICON", iconText, 8);
        byte icon = ParseByte(iconText, iconLength, 9);
        byte* target = stackalloc byte[160];
        int targetLength = JoinPath(target, 160, packagePath, packagePathLength, "APP.DEXE");
        int user = Kernel.CurrentUserProfileIndex;
        if (user < 0) user = 0;
        return UserProfileRuntime.CreatePackageShortcuts(user, packageId, packageIdLength,
            target, targetLength, name, nameLength, icon, desktop, start);
    }

    private static bool IsTrue(byte* value, int length)
    {
        return length == 1 && value[0] == (byte)'1' ||
            length == 3 && Upper(value[0]) == (byte)'Y' && Upper(value[1]) == (byte)'E' && Upper(value[2]) == (byte)'S' ||
            length == 4 && Upper(value[0]) == (byte)'T' && Upper(value[1]) == (byte)'R' &&
                Upper(value[2]) == (byte)'U' && Upper(value[3]) == (byte)'E';
    }

    private static byte ParseByte(byte* value, int length, byte fallback)
    {
        if (value == null || length <= 0) return fallback;
        uint parsed = 0;
        for (int index = 0; index < length; index++)
        {
            if (value[index] < (byte)'0' || value[index] > (byte)'9') return fallback;
            parsed = parsed * 10 + (uint)(value[index] - (byte)'0');
            if (parsed > 255) return fallback;
        }
        return (byte)parsed;
    }

    private static byte Upper(byte value) => value >= (byte)'a' && value <= (byte)'z' ? (byte)(value - 32) : value;

    internal static string Describe(DefenderPackageResult result)
    {
        return result switch
        {
            DefenderPackageResult.Success => "PACKAGE TRANSACTION COMPLETED",
            DefenderPackageResult.StorageUnavailable => "PACKAGE STORAGE IS UNAVAILABLE",
            DefenderPackageResult.InvalidPackage => "INVALID OR MALFORMED DPK2 PACKAGE",
            DefenderPackageResult.UntrustedPackage => "PACKAGE SIGNATURE OR PAYLOAD HASH IS NOT TRUSTED",
            DefenderPackageResult.UnsupportedTarget => "PACKAGE TARGET IS NOT DEFENDER-X64",
            DefenderPackageResult.DependencyMissing => "ONE OR MORE PACKAGE DEPENDENCIES ARE NOT INSTALLED",
            DefenderPackageResult.AlreadyInstalled => "PACKAGE IS ALREADY INSTALLED",
            DefenderPackageResult.NotInstalled => "PACKAGE IS NOT INSTALLED",
            DefenderPackageResult.NoSpace => "INSUFFICIENT MEMORY OR DISK SPACE",
            DefenderPackageResult.TransactionFailure => "PACKAGE TRANSACTION COULD NOT BE COMMITTED SAFELY",
            _ => "PACKAGE I/O FAILURE"
        };
    }

    private unsafe struct PackageHeaderFields
    {
        internal uint ManifestLength;
        internal uint PayloadLength;
        internal uint PayloadOffset;
        internal byte* PackageId;
        internal int PackageIdLength;
        internal byte* Version;
        internal int VersionLength;
        internal byte* Dependencies;
        internal int DependenciesLength;
    }

    private static int BuildDriverPackageId(byte* destination, int capacity, ushort vendorId, ushort deviceId)
    {
        if (destination == null || capacity < 21) return -1;
        int position = CopyAscii(destination, capacity, "DRIVER-");
        if (position < 0 || position + 9 >= capacity) return -1;
        WriteHex16(destination + position, vendorId);
        position += 4;
        destination[position++] = (byte)'-';
        WriteHex16(destination + position, deviceId);
        position += 4;
        return position;
    }

    private static void WriteHex16(byte* destination, ushort value)
    {
        for (int index = 0; index < 4; index++)
        {
            int shift = (3 - index) * 4;
            int digit = (value >> shift) & 15;
            destination[index] = (byte)(digit < 10 ? '0' + digit : 'A' + digit - 10);
        }
    }

    private static DefenderPackageResult ReadAndValidateHeader(byte* path, int pathLength,
        byte* header, PackageHeaderFields* fields)
    {
        if (path == null || pathLength <= 0 || header == null || fields == null)
            return DefenderPackageResult.InvalidPackage;
        uint size, cluster; byte attributes;
        if (!StorageStack.GetFileInfo(path, pathLength, out size, out cluster, out attributes) ||
            (attributes & 0x10) != 0 || size < PackageHeaderSize) return DefenderPackageResult.InvalidPackage;
        int read;
        if (!StorageStack.ReadFileRange(path, pathLength, 0, header, PackageHeaderSize, out read) ||
            read != PackageHeaderSize) return DefenderPackageResult.IoFailure;
        if (Read32(header) != PackageMagic || Read16(header + 4) != PackageVersion ||
            Read16(header + 6) != PackageHeaderSize) return DefenderPackageResult.InvalidPackage;
        uint declaredSize = Read32(header + 8);
        uint manifestLength = Read32(header + 12);
        uint payloadLength = Read32(header + 16);
        uint target = Read32(header + 20);
        uint payloadOffset = Read32(header + 24);
        uint minimumPayloadOffset = PackageHeaderSize + manifestLength;
        if (target != TargetDefenderX64) return DefenderPackageResult.UnsupportedTarget;
        if (declaredSize != size || manifestLength == 0 || manifestLength > MaximumManifestBytes ||
            payloadLength == 0 || payloadLength > MaximumPayloadBytes ||
            (payloadOffset & 15U) != 0 || payloadOffset < minimumPayloadOffset ||
            payloadOffset - minimumPayloadOffset > 15U || payloadOffset > size ||
            payloadLength != size - payloadOffset)
            return DefenderPackageResult.InvalidPackage;
        byte* manifest = (byte*)Kernel.AllocateKernelMemory((nuint)manifestLength, 16);
        if (manifest == null) return DefenderPackageResult.NoSpace;
        bool ok = StorageStack.ReadFileRange(path, pathLength, PackageHeaderSize, manifest,
            (int)manifestLength, out read) && read == (int)manifestLength;
        if (!ok)
        {
            Kernel.FreeKernelMemory(manifest);
            return DefenderPackageResult.IoFailure;
        }
        byte* id = stackalloc byte[32];
        byte* version = stackalloc byte[24];
        byte* dependencies = stackalloc byte[256];
        int idLength = ReadManifestValue(manifest, (int)manifestLength, "ID", id, 32);
        int versionLength = ReadManifestValue(manifest, (int)manifestLength, "VERSION", version, 24);
        int dependenciesLength = ReadManifestValue(manifest, (int)manifestLength, "DEPENDS", dependencies, 256);
        if (!ValidateIdentifier(id, idLength) || !ValidateVersion(version, versionLength) ||
            dependenciesLength < 0 || dependenciesLength > 64)
        {
            Kernel.FreeKernelMemory(manifest);
            return DefenderPackageResult.InvalidPackage;
        }
        // Persist parsed values in header scratch space so the caller owns stable
        // pointers after the temporary manifest allocation is released.
        for (int index = 0; index < 32; index++) header[128 + index] = index < idLength ? id[index] : (byte)0;
        for (int index = 0; index < 24; index++) header[160 + index] = index < versionLength ? version[index] : (byte)0;
        for (int index = 0; index < 64; index++) header[184 + index] = index < dependenciesLength ? dependencies[index] : (byte)0;
        fields->ManifestLength = manifestLength;
        fields->PayloadLength = payloadLength;
        fields->PayloadOffset = payloadOffset;
        fields->PackageId = header + 128;
        fields->PackageIdLength = idLength;
        fields->Version = header + 160;
        fields->VersionLength = versionLength;
        fields->Dependencies = header + 184;
        fields->DependenciesLength = dependenciesLength;
        Kernel.FreeKernelMemory(manifest);
        return DefenderPackageResult.Success;
    }

    private static DefenderPackageResult VerifyPackage(byte* path, int pathLength,
        byte* header, PackageHeaderFields* fields)
    {
        byte* trustPath = stackalloc byte[32];
        int trustLength = CopyAscii(trustPath, 32, "CONFIG/TRUSTKEY.BIN");
        byte* key = stackalloc byte[32];
        int read;
        if (!StorageStack.ReadFile(trustPath, trustLength, key, 32, out read) || read != 32)
            return DefenderPackageResult.UntrustedPackage;

        byte* chunk = (byte*)Kernel.AllocateKernelMemory(4096, 16);
        if (chunk == null) return DefenderPackageResult.NoSpace;
        Sha256Context payloadHash = default;
        DefenderCrypto.Sha256Initialize(&payloadHash);
        uint offset = fields->PayloadOffset;
        uint remaining = fields->PayloadLength;
        while (remaining > 0)
        {
            int take = remaining > 4096 ? 4096 : (int)remaining;
            if (!StorageStack.ReadFileRange(path, pathLength, offset, chunk, take, out read) || read != take)
            {
                Kernel.FreeKernelMemory(chunk);
                return DefenderPackageResult.IoFailure;
            }
            DefenderCrypto.Sha256Update(&payloadHash, chunk, take);
            offset += (uint)take;
            remaining -= (uint)take;
        }
        byte* actualPayloadHash = stackalloc byte[32];
        DefenderCrypto.Sha256Finalize(&payloadHash, actualPayloadHash);
        if (!DefenderCrypto.ConstantTimeEquals(actualPayloadHash, header + 32, 32))
        {
            Kernel.FreeKernelMemory(chunk);
            return DefenderPackageResult.UntrustedPackage;
        }

        Sha256Context hmac = default;
        byte* outerPad = stackalloc byte[64];
        DefenderCrypto.HmacSha256Initialize(&hmac, key, 32, outerPad);
        uint fileSize, cluster; byte attr;
        if (!StorageStack.GetFileInfo(path, pathLength, out fileSize, out cluster, out attr))
        {
            Kernel.FreeKernelMemory(chunk);
            return DefenderPackageResult.IoFailure;
        }
        offset = 0;
        while (offset < fileSize)
        {
            int take = fileSize - offset > 4096 ? 4096 : (int)(fileSize - offset);
            if (!StorageStack.ReadFileRange(path, pathLength, offset, chunk, take, out read) || read != take)
            {
                Kernel.FreeKernelMemory(chunk);
                return DefenderPackageResult.IoFailure;
            }
            uint start = offset;
            uint end = offset + (uint)take;
            if (start < 96 && end > 64)
            {
                uint zeroStart = start < 64 ? 64 : start;
                uint zeroEnd = end > 96 ? 96 : end;
                for (uint absolute = zeroStart; absolute < zeroEnd; absolute++)
                    chunk[absolute - start] = 0;
            }
            DefenderCrypto.Sha256Update(&hmac, chunk, take);
            offset += (uint)take;
        }
        byte* actualHmac = stackalloc byte[32];
        DefenderCrypto.HmacSha256Finalize(&hmac, outerPad, actualHmac);
        Kernel.FreeKernelMemory(chunk);
        return DefenderCrypto.ConstantTimeEquals(actualHmac, header + 64, 32)
            ? DefenderPackageResult.Success : DefenderPackageResult.UntrustedPackage;
    }

    private static bool DependenciesSatisfied(byte* dependencies, int length)
    {
        if (dependencies == null || length <= 0) return true;
        int start = 0;
        for (int index = 0; index <= length; index++)
        {
            bool end = index == length || dependencies[index] == (byte)',';
            if (!end) continue;
            int tokenLength = index - start;
            while (tokenLength > 0 && dependencies[start] == (byte)' ') { start++; tokenLength--; }
            while (tokenLength > 0 && dependencies[start + tokenLength - 1] == (byte)' ') tokenLength--;
            if (tokenLength > 0 && !RegistryContainsInstalled(dependencies + start, tokenLength)) return false;
            start = index + 1;
        }
        return true;
    }

    private static bool RegistryContainsInstalled(byte* id, int idLength)
    {
        byte* path = stackalloc byte[32];
        int pathLength = CopyAscii(path, 32, "CONFIG/PKGDB.CFG");
        byte* buffer = (byte*)Kernel.AllocateKernelMemory(RegistryCapacity, 16);
        if (buffer == null) return false;
        int read;
        bool found = false;
        if (StorageStack.ReadFile(path, pathLength, buffer, RegistryCapacity, out read))
        {
            int lineStart = 0;
            for (int index = 0; index <= read; index++)
            {
                bool end = index == read || buffer[index] == (byte)'\n';
                if (!end) continue;
                int lineLength = index - lineStart;
                if (LineFieldEquals(buffer + lineStart, lineLength, "ID", id, idLength))
                {
                    // Registry entries are append-only; the newest matching
                    // state supersedes earlier install/remove records.
                    found = LineContains(buffer + lineStart, lineLength, "STATE=INSTALLED");
                }
                lineStart = index + 1;
            }
        }
        Kernel.FreeKernelMemory(buffer);
        return found;
    }

    private static bool AppendRegistry(byte* id, int idLength, byte* version, int versionLength,
        byte* path, int pathLength, byte* hash, string state)
    {
        byte* registryPath = stackalloc byte[32];
        int registryPathLength = CopyAscii(registryPath, 32, "CONFIG/PKGDB.CFG");
        byte* buffer = (byte*)Kernel.AllocateKernelMemory(RegistryCapacity, 16);
        if (buffer == null) return false;
        int read;
        if (!StorageStack.ReadFile(registryPath, registryPathLength, buffer, RegistryCapacity, out read))
        {
            Kernel.FreeKernelMemory(buffer);
            return false;
        }
        int position = 0;
        while (position < RegistryCapacity && buffer[position] != 0) position++;
        if (position > RegistryCapacity - 320)
        {
            Kernel.FreeKernelMemory(buffer);
            return false;
        }
        AppendAscii(buffer, RegistryCapacity, ref position, "STATE=");
        AppendAscii(buffer, RegistryCapacity, ref position, state);
        AppendAscii(buffer, RegistryCapacity, ref position, ";ID=");
        AppendBytes(buffer, RegistryCapacity, ref position, id, idLength);
        AppendAscii(buffer, RegistryCapacity, ref position, ";VERSION=");
        AppendBytes(buffer, RegistryCapacity, ref position, version, versionLength);
        AppendAscii(buffer, RegistryCapacity, ref position, ";PATH=");
        AppendBytes(buffer, RegistryCapacity, ref position, path, pathLength);
        AppendAscii(buffer, RegistryCapacity, ref position, ";SHA256=");
        AppendHex(buffer, RegistryCapacity, ref position, hash, 32);
        if (position + 2 < RegistryCapacity)
        {
            buffer[position++] = (byte)'\r';
            buffer[position++] = (byte)'\n';
        }
        bool committed = StorageStack.WriteExistingFile(registryPath, registryPathLength,
            buffer, RegistryCapacity);
        Kernel.FreeKernelMemory(buffer);
        return committed;
    }

    private static bool WriteTransaction(byte state, byte* id, int idLength)
    {
        byte* buffer = stackalloc byte[TransactionCapacity];
        for (int index = 0; index < TransactionCapacity; index++) buffer[index] = 0;
        buffer[0] = (byte)'D'; buffer[1] = (byte)'P'; buffer[2] = (byte)'K'; buffer[3] = (byte)'T';
        buffer[4] = (byte)'R'; buffer[5] = (byte)'N'; buffer[6] = (byte)'2';
        buffer[8] = state;
        buffer[9] = (byte)idLength;
        for (int index = 0; index < idLength && index < 32; index++) buffer[16 + index] = id[index];
        Write32(buffer + 12, 0);
        Write32(buffer + 12, Fnv1a(buffer, TransactionCapacity));
        byte* path = stackalloc byte[32];
        int pathLength = CopyAscii(path, 32, "CONFIG/PKGTRN.BIN");
        return StorageStack.WriteExistingFile(path, pathLength, buffer, TransactionCapacity);
    }

    private static void ClearTransaction()
    {
        byte* buffer = stackalloc byte[TransactionCapacity];
        for (int index = 0; index < TransactionCapacity; index++) buffer[index] = 0;
        byte* path = stackalloc byte[32];
        int pathLength = CopyAscii(path, 32, "CONFIG/PKGTRN.BIN");
        StorageStack.WriteExistingFile(path, pathLength, buffer, TransactionCapacity);
    }

    private static void RecoverTransaction()
    {
        byte* buffer = stackalloc byte[TransactionCapacity];
        byte* transactionPath = stackalloc byte[32];
        int transactionPathLength = CopyAscii(transactionPath, 32, "CONFIG/PKGTRN.BIN");
        int read;
        if (!StorageStack.ReadFile(transactionPath, transactionPathLength, buffer,
            TransactionCapacity, out read) || read != TransactionCapacity || buffer[8] == 0) return;
        uint stored = Read32(buffer + 12);
        Write32(buffer + 12, 0);
        uint actual = Fnv1a(buffer, TransactionCapacity);
        Write32(buffer + 12, stored);
        int idLength = buffer[9];
        if (stored != actual || idLength <= 0 || idLength > 31 || !ValidateIdentifier(buffer + 16, idLength))
        {
            ClearTransaction();
            return;
        }
        byte* newPath = stackalloc byte[128];
        byte* finalPath = stackalloc byte[128];
        byte* oldPath = stackalloc byte[128];
        int newLength = BuildProgramPath(newPath, 128, buffer + 16, idLength, ".NEW");
        int finalLength = BuildProgramPath(finalPath, 128, buffer + 16, idLength, ".DAPP");
        int oldLength = BuildProgramPath(oldPath, 128, buffer + 16, idLength, ".OLD");
        if (!PathExists(finalPath, finalLength) && PathExists(oldPath, oldLength))
        {
            byte* finalName = stackalloc byte[64];
            int finalNameLength = BuildName(finalName, 64, buffer + 16, idLength, ".DAPP");
            StorageStack.RenamePath(oldPath, oldLength, finalName, finalNameLength);
        }
        CleanupIfExists(newPath, newLength);
        if (PathExists(finalPath, finalLength)) CleanupIfExists(oldPath, oldLength);
        ClearTransaction();
    }

    private static void RollbackInstall(byte* id, int idLength, byte* newPath, int newLength,
        byte* finalPath, int finalLength, byte* oldPath, int oldLength)
    {
        CleanupIfExists(newPath, newLength);
        RestoreOld(id, idLength, finalPath, finalLength, oldPath, oldLength);
        ClearTransaction();
    }

    private static void RestoreOld(byte* id, int idLength, byte* finalPath, int finalLength,
        byte* oldPath, int oldLength)
    {
        if (!PathExists(finalPath, finalLength) && PathExists(oldPath, oldLength))
        {
            byte* finalName = stackalloc byte[64];
            int finalNameLength = BuildName(finalName, 64, id, idLength, ".DAPP");
            StorageStack.RenamePath(oldPath, oldLength, finalName, finalNameLength);
        }
    }

    private static void CleanupIfExists(byte* path, int length)
    {
        if (PathExists(path, length)) StorageStack.DeletePath(path, length, true);
    }

    private static bool PathExists(byte* path, int length)
    {
        uint size, cluster; byte attributes;
        return length > 0 && StorageStack.GetFileInfo(path, length, out size, out cluster, out attributes);
    }

    private static DefenderPackageResult MapStorage(StorageOperationResult result)
    {
        return result switch
        {
            StorageOperationResult.Success => DefenderPackageResult.Success,
            StorageOperationResult.NoSpace => DefenderPackageResult.NoSpace,
            StorageOperationResult.NotMounted => DefenderPackageResult.StorageUnavailable,
            StorageOperationResult.JournalUnavailable => DefenderPackageResult.TransactionFailure,
            _ => DefenderPackageResult.IoFailure
        };
    }

    private static int BuildProgramPath(byte* destination, int capacity, byte* id, int idLength, string suffix)
    {
        int position = CopyAscii(destination, capacity, "PROGRAMS/");
        if (position <= 0 || position + idLength + 5 >= capacity) return 0;
        for (int index = 0; index < idLength; index++) destination[position++] = id[index];
        fixed (char* characters = suffix)
        {
            int length = suffix.Length;
            for (int index = 0; index < length && position < capacity - 1; index++)
                destination[position++] = (byte)characters[index];
        }
        destination[position] = 0;
        return position;
    }

    private static int BuildName(byte* destination, int capacity, byte* id, int idLength, string suffix)
    {
        int position = 0;
        for (int index = 0; index < idLength && position < capacity - 1; index++) destination[position++] = id[index];
        fixed (char* characters = suffix)
        {
            int length = suffix.Length;
            for (int index = 0; index < length && position < capacity - 1; index++)
                destination[position++] = (byte)characters[index];
        }
        destination[position] = 0;
        return position;
    }

    private static int JoinPath(byte* destination, int capacity, byte* parent, int parentLength, string child)
    {
        if (destination == null || parent == null || capacity <= 0 || parentLength <= 0) return 0;
        int position = 0;
        for (int index = 0; index < parentLength && position < capacity - 1; index++) destination[position++] = parent[index];
        if (position < capacity - 1) destination[position++] = (byte)'/';
        fixed (char* characters = child)
        {
            int length = child.Length;
            for (int index = 0; index < length && position < capacity - 1; index++) destination[position++] = (byte)characters[index];
        }
        destination[position] = 0;
        return position;
    }

    private static int ReadManifestValue(byte* manifest, int length, string key, byte* destination, int capacity)
    {
        if (manifest == null || destination == null || capacity <= 0) return 0;
        fixed (char* keyCharacters = key)
        {
            int keyLength = *(int*)((byte*)keyCharacters - sizeof(int));
            int lineStart = 0;
            for (int index = 0; index <= length; index++)
            {
                bool end = index == length || manifest[index] == (byte)'\n';
                if (!end) continue;
                int lineLength = index - lineStart;
                if (lineLength > 0 && manifest[lineStart + lineLength - 1] == (byte)'\r') lineLength--;
                if (lineLength > keyLength + 1)
                {
                    bool match = manifest[lineStart + keyLength] == (byte)'=';
                    for (int character = 0; match && character < keyLength; character++)
                        if (ToUpper(manifest[lineStart + character]) != ToUpper((byte)keyCharacters[character])) match = false;
                    if (match)
                    {
                        int valueLength = lineLength - keyLength - 1;
                        if (valueLength >= capacity)
                        {
                            destination[0] = 0;
                            return -1;
                        }
                        for (int character = 0; character < valueLength; character++)
                            destination[character] = manifest[lineStart + keyLength + 1 + character];
                        destination[valueLength] = 0;
                        return valueLength;
                    }
                }
                lineStart = index + 1;
            }
        }
        destination[0] = 0;
        return 0;
    }

    private static bool ValidateIdentifier(byte* value, int length)
    {
        if (value == null || length <= 0 || length > 24) return false;
        for (int index = 0; index < length; index++)
        {
            byte character = value[index];
            bool valid = character >= (byte)'A' && character <= (byte)'Z' ||
                character >= (byte)'a' && character <= (byte)'z' ||
                character >= (byte)'0' && character <= (byte)'9' || character == (byte)'-' || character == (byte)'_';
            if (!valid) return false;
        }
        return true;
    }

    private static bool ValidateVersion(byte* value, int length)
    {
        if (value == null || length <= 0 || length > 23) return false;
        for (int index = 0; index < length; index++)
        {
            byte character = value[index];
            bool valid = character >= (byte)'A' && character <= (byte)'Z' ||
                character >= (byte)'a' && character <= (byte)'z' ||
                character >= (byte)'0' && character <= (byte)'9' ||
                character == (byte)'.' || character == (byte)'-' || character == (byte)'+' ||
                character == (byte)'_';
            if (!valid) return false;
        }
        return true;
    }

    private static bool LineContains(byte* line, int length, string token)
    {
        fixed (char* characters = token)
        {
            int tokenLength = token.Length;
            for (int start = 0; start <= length - tokenLength; start++)
            {
                bool match = true;
                for (int index = 0; index < tokenLength; index++)
                    if (ToUpper(line[start + index]) != ToUpper((byte)characters[index])) { match = false; break; }
                if (match) return true;
            }
        }
        return false;
    }

    private static bool LineFieldEquals(byte* line, int length, string field, byte* value, int valueLength)
    {
        fixed (char* characters = field)
        {
            int fieldLength = field.Length;
            for (int start = 0; start + fieldLength + 1 + valueLength <= length; start++)
            {
                bool match = true;
                for (int index = 0; index < fieldLength; index++)
                    if (ToUpper(line[start + index]) != ToUpper((byte)characters[index])) { match = false; break; }
                if (!match || line[start + fieldLength] != (byte)'=') continue;
                for (int index = 0; index < valueLength; index++)
                    if (ToUpper(line[start + fieldLength + 1 + index]) != ToUpper(value[index])) { match = false; break; }
                int end = start + fieldLength + 1 + valueLength;
                if (match && (end == length || line[end] == (byte)';' || line[end] == (byte)'\r')) return true;
            }
        }
        return false;
    }

    private static void PrintBytes(byte* value, int length)
    {
        if (value == null || length <= 0) return;
        for (int index = 0; index < length; index++) Kernel.ConsoleWriteByte(value[index]);
    }

    private static int CopyAscii(byte* destination, int capacity, string value)
    {
        fixed (char* characters = value)
        {
            int length = value.Length;
            if (length >= capacity) length = capacity - 1;
            for (int index = 0; index < length; index++) destination[index] = (byte)characters[index];
            destination[length] = 0;
            return length;
        }
    }

    private static void AppendAscii(byte* destination, int capacity, ref int position, string value)
    {
        fixed (char* characters = value)
        {
            int length = value.Length;
            for (int index = 0; index < length && position < capacity; index++) destination[position++] = (byte)characters[index];
        }
    }

    private static void AppendBytes(byte* destination, int capacity, ref int position, byte* value, int length)
    {
        if (value == null || length <= 0) return;
        for (int index = 0; index < length && position < capacity; index++) destination[position++] = value[index];
    }

    private static void AppendHex(byte* destination, int capacity, ref int position, byte* value, int length)
    {
        if (value == null) return;
        for (int index = 0; index < length && position + 2 <= capacity; index++)
        {
            destination[position++] = Hex((byte)(value[index] >> 4));
            destination[position++] = Hex((byte)(value[index] & 0x0F));
        }
    }

    private static byte Hex(byte value) => (byte)(value < 10 ? '0' + value : 'A' + value - 10);
    private static byte ToUpper(byte value) => value >= (byte)'a' && value <= (byte)'z' ? (byte)(value - 32) : value;
    private static ushort Read16(byte* data) => (ushort)(data[0] | data[1] << 8);
    private static uint Read32(byte* data) => (uint)(data[0] | data[1] << 8 | data[2] << 16 | data[3] << 24);
    private static void Write32(byte* data, uint value)
    {
        data[0] = (byte)value; data[1] = (byte)(value >> 8); data[2] = (byte)(value >> 16); data[3] = (byte)(value >> 24);
    }

    private static uint Fnv1a(byte* data, int length)
    {
        uint hash = 2166136261U;
        for (int index = 0; index < length; index++) { hash ^= data[index]; hash *= 16777619U; }
        return hash;
    }
}
