using System;

internal enum TrustedRootStoreStatus : byte
{
    NotLoaded = 0,
    Ready = 1,
    Missing = 2,
    InvalidSize = 3,
    HashMismatch = 4,
    InvalidPem = 5,
    CountMismatch = 6
}

internal static unsafe class TrustedRootStore
{
    private const int MaximumBundleBytes = 512 * 1024;
    private const int MaximumCertificateBytes = 48 * 1024;
    private static TrustedRootStoreStatus s_status;
    private static int s_loadedBytes;
    private static int s_certificateCount;
    private static uint s_generation;

    internal static TrustedRootStoreStatus Status => s_status;
    internal static bool Ready => s_status == TrustedRootStoreStatus.Ready;
    internal static int LoadedBytes => s_loadedBytes;
    internal static int CertificateCount => s_certificateCount;
    internal static uint Generation => s_generation;
    internal static string SourcePackage => TrustedRootStoreGenerated.SourcePackage;
    internal static string SourceVersion => TrustedRootStoreGenerated.SourceVersion;

    internal static bool LoadInto(byte* destination, int capacity, out int loadedBytes)
    {
        loadedBytes = 0;
        s_loadedBytes = 0;
        s_certificateCount = 0;
        if (destination == null || capacity <= 0 || capacity > MaximumBundleBytes)
        {
            s_status = TrustedRootStoreStatus.InvalidSize;
            return false;
        }

        byte* path = stackalloc byte[64];
        int pathLength = PlatformText.Copy(path, 64, "CONFIG/CERTS/ROOTS.PEM");
        uint fileSize, cluster;
        byte attributes;
        if (!StorageStack.GetFileInfo(path, pathLength, out fileSize, out cluster, out attributes) ||
            (attributes & 0x10) != 0)
        {
            s_status = TrustedRootStoreStatus.Missing;
            return false;
        }
        _ = cluster;
        if (fileSize == 0 || fileSize > (uint)capacity || fileSize > MaximumBundleBytes ||
            fileSize != TrustedRootStoreGenerated.BundleLength)
        {
            s_status = TrustedRootStoreStatus.InvalidSize;
            return false;
        }

        int read;
        if (!StorageStack.ReadFile(path, pathLength, destination, (int)fileSize, out read) ||
            read != (int)fileSize)
        {
            s_status = TrustedRootStoreStatus.Missing;
            return false;
        }

        return ValidateLoadedBundle(destination, read, out loadedBytes);
    }

    internal static bool LoadFromBootBuffer(byte* source, int length, byte* destination,
        int capacity, out int loadedBytes)
    {
        loadedBytes = 0;
        s_loadedBytes = 0;
        s_certificateCount = 0;
        if (source == null || destination == null || length <= 0 || length > MaximumBundleBytes ||
            length > capacity || capacity > MaximumBundleBytes ||
            length != TrustedRootStoreGenerated.BundleLength)
        {
            s_status = TrustedRootStoreStatus.InvalidSize;
            return false;
        }
        for (int index = 0; index < length; index++) destination[index] = source[index];
        return ValidateLoadedBundle(destination, length, out loadedBytes);
    }

    private static bool ValidateLoadedBundle(byte* destination, int read, out int loadedBytes)
    {
        loadedBytes = 0;
        byte* expected = stackalloc byte[32];
        TrustedRootStoreGenerated.CopyExpectedSha256(expected);
        if (!VerifySha256(destination, read, expected))
        {
            Zero(destination, read);
            s_status = TrustedRootStoreStatus.HashMismatch;
            return false;
        }

        int count;
        if (!ValidatePemBundle(destination, read, out count))
        {
            Zero(destination, read);
            s_status = TrustedRootStoreStatus.InvalidPem;
            return false;
        }
        if (count != TrustedRootStoreGenerated.CertificateCount)
        {
            Zero(destination, read);
            s_status = TrustedRootStoreStatus.CountMismatch;
            return false;
        }

        s_loadedBytes = read;
        s_certificateCount = count;
        s_status = TrustedRootStoreStatus.Ready;
        s_generation++;
        if (s_generation == 0) s_generation = 1;
        loadedBytes = read;
        return true;
    }

    private static bool ValidatePemBundle(byte* data, int length, out int count)
    {
        count = 0;
        if (data == null || length < 128) return false;
        byte* begin = stackalloc byte[28]
        {
            (byte)'-',(byte)'-',(byte)'-',(byte)'-',(byte)'-',(byte)'B',(byte)'E',(byte)'G',
            (byte)'I',(byte)'N',(byte)' ',(byte)'C',(byte)'E',(byte)'R',(byte)'T',(byte)'I',
            (byte)'F',(byte)'I',(byte)'C',(byte)'A',(byte)'T',(byte)'E',(byte)'-',(byte)'-',
            (byte)'-',(byte)'-',(byte)'-',(byte)'\n'
        };
        byte* end = stackalloc byte[26]
        {
            (byte)'-',(byte)'-',(byte)'-',(byte)'-',(byte)'-',(byte)'E',(byte)'N',(byte)'D',
            (byte)' ',(byte)'C',(byte)'E',(byte)'R',(byte)'T',(byte)'I',(byte)'F',(byte)'I',
            (byte)'C',(byte)'A',(byte)'T',(byte)'E',(byte)'-',(byte)'-',(byte)'-',(byte)'-',
            (byte)'-',(byte)'\n'
        };
        bool inCertificate = false;
        int certificateStart = 0;
        int lineStart = 0;
        for (int index = 0; index <= length; index++)
        {
            if (index < length && data[index] != (byte)'\n') continue;
            int lineLength = index - lineStart + (index < length ? 1 : 0);
            if (!inCertificate && lineLength == 28 && Equals(data + lineStart, begin, 28))
            {
                inCertificate = true;
                certificateStart = lineStart;
            }
            else if (inCertificate && lineLength == 26 && Equals(data + lineStart, end, 26))
            {
                if (index + 1 - certificateStart > MaximumCertificateBytes) return false;
                count++;
                inCertificate = false;
            }
            else if (inCertificate && !ValidatePemLine(data + lineStart, lineLength)) return false;
            lineStart = index + 1;
        }
        return !inCertificate && count > 0;
    }

    private static bool ValidatePemLine(byte* line, int length)
    {
        if (line == null || length <= 0 || length > 80) return false;
        for (int index = 0; index < length; index++)
        {
            byte value = line[index];
            if (value == (byte)'\r' || value == (byte)'\n') continue;
            bool base64 = (value >= (byte)'A' && value <= (byte)'Z') ||
                (value >= (byte)'a' && value <= (byte)'z') ||
                (value >= (byte)'0' && value <= (byte)'9') ||
                value == (byte)'+' || value == (byte)'/' || value == (byte)'=';
            if (!base64) return false;
        }
        return true;
    }

    private static bool VerifySha256(byte* data, int length, byte* expected)
    {
        byte* digest = stackalloc byte[32];
        Sha256Context context = default;
        DefenderCrypto.Sha256Initialize(&context);
        DefenderCrypto.Sha256Update(&context, data, length);
        DefenderCrypto.Sha256Finalize(&context, digest);
        uint difference = 0;
        for (int index = 0; index < 32; index++) difference |= (uint)(digest[index] ^ expected[index]);
        Zero(digest, 32);
        return difference == 0;
    }

    private static bool Equals(byte* left, byte* right, int length)
    {
        for (int index = 0; index < length; index++) if (left[index] != right[index]) return false;
        return true;
    }

    private static void Zero(byte* memory, int length)
    {
        if (memory == null || length <= 0) return;
        for (int index = 0; index < length; index++) memory[index] = 0;
    }
}
