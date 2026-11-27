using System;
using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderTlsProviderRequest
{
    internal uint Magic;
    internal uint AbiVersion;
    internal uint Operation;
    internal uint Ipv4NetworkOrder;
    internal uint Port;
    internal uint Flags;
    internal uint HostLength;
    internal uint PathLength;
    internal uint CaLength;
    internal uint OutputCapacity;
    internal uint TimeoutMilliseconds;
    internal uint RangeStartLow;
    internal uint RangeStartHigh;
    internal uint RangeEndLow;
    internal uint RangeEndHigh;
    internal uint Reserved;
    internal fixed byte Host[256];
    internal fixed byte Path[2048];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DefenderTlsProviderResult
{
    internal uint Magic;
    internal uint AbiVersion;
    internal int Status;
    internal uint HttpStatus;
    internal uint ResponseLength;
    internal uint TlsVersion;
    internal uint CipherBits;
    internal uint CertificateVerified;
    internal uint HostnameVerified;
    internal uint PeerClosedCleanly;
    internal uint EntityLengthLow;
    internal uint EntityLengthHigh;
    internal uint ContentRangeStartLow;
    internal uint ContentRangeStartHigh;
    internal uint ContentRangeEndLow;
    internal uint ContentRangeEndHigh;
    internal uint FailureStage;
    internal int SystemError;
    internal int SslError;
    internal int VerifyResult;
    internal uint OpenSslErrorLow;
    internal uint OpenSslErrorHigh;
    internal uint WallClockLow;
    internal uint WallClockHigh;
}

internal static unsafe class ChromiumTlsRuntime
{
    private const uint ProviderAbi = 3;
    private const uint RequestMagic = 0x36524C54U;
    private const uint ResultMagic = 0x36534C54U;
    private const uint GetOperation = 1;
    private const uint AllowTls12 = 2;
    private const uint RangeFlag = 4;
    private const ulong ControlAddress = 0x0000008003600000UL;
    private const ulong OutputAddress = 0x0000008003800000UL;
    private const ulong CaAddress = 0x0000008005000000UL;
    private const int ControlCapacity = 16 * 1024;
    private const int OutputCapacity = 4 * 1024 * 1024;
    private const int CaCapacity = 512 * 1024;
    private const int MaximumProviderImage = 16 * 1024 * 1024;
    private const int MaximumHostLength = 253;
    private const int MaximumPathLength = 2047;
    private const int FailureStageDns = 100;
    private const int FailureStageProviderImage = 101;
    private const int FailureStageProcessPreparation = 102;
    private const int FailureStageResultAbi = 103;

    private static KernelMutex s_mutex;
    private static ulong s_controlPhysical;
    private static ulong s_outputPhysical;
    private static ulong s_caPhysical;
    private static int s_caLength;
    private static byte s_initialized;
    private static byte s_providerVerified;
    private static byte s_trustStoreVerified;
    private static uint s_generation;
    private static int s_lastProviderStatus;
    private static int s_lastFailureStage;
    private static int s_lastSystemError;
    private static int s_lastSslError;
    private static int s_lastVerifyResult;
    private static ulong s_lastOpenSslError;
    private static ulong s_lastWallClock;

    private static bool IsReady =>
        s_providerVerified != 0 && s_trustStoreVerified != 0 && CryptographicEntropy.Ready &&
        ExecutionReady;

    internal static bool ProviderReady
    {
        get
        {
            // Do not allocate, load, or hash the large external TLS image when
            // the process cannot be isolated by the native scheduler.
            if (!ExecutionReady) return false;
            if (s_initialized == 0) Initialize();
            return IsReady;
        }
    }

    internal static uint Generation => s_generation;
    internal static int LastProviderStatus => s_lastProviderStatus;
    internal static int LastFailureStage => s_lastFailureStage;
    internal static int LastSystemError => s_lastSystemError;
    internal static int LastSslError => s_lastSslError;
    internal static int LastVerifyResult => s_lastVerifyResult;
    internal static ulong LastOpenSslError => s_lastOpenSslError;
    internal static ulong LastWallClock => s_lastWallClock;
    internal static string LastFailureStageName => FailureStageName(s_lastFailureStage);
    internal static bool LastFailureWasDns => s_lastFailureStage == FailureStageDns;
    internal static bool LastFailureWasTcp => s_lastFailureStage == 5 || s_lastFailureStage == 6;
    internal static bool ProviderImageVerified
    {
        get { if (!ExecutionReady) return false; if (s_initialized == 0) Initialize(); return s_providerVerified != 0; }
    }
    internal static bool TrustStoreVerified
    {
        get { if (!ExecutionReady) return false; if (s_initialized == 0) Initialize(); return s_trustStoreVerified != 0; }
    }
    internal static bool EntropyReady => CryptographicEntropy.Ready;
    // Boot diagnostics must not change TLS policy or report a missing provider
    // as working. Every message below maps to a verified runtime predicate.
    internal static void PrintBootReadinessDiagnostic()
    {
        if (!ExecutionReady)
        {
            Kernel.ConsoleWriteLine("[TLS] Isolated native service execution is unavailable.");
            return;
        }
        if (!StorageStack.IsMounted && !FusionBootTlsAssets.Available)
        {
            Kernel.ConsoleWriteLine("[TLS] Neither authenticated EFI boot assets nor installed FAT32 TLS files are available.");
            return;
        }
        if (s_controlPhysical == 0 || s_caPhysical == 0)
        {
            Kernel.ConsoleWriteLine("[TLS] Provider control or CA buffer allocation failed.");
            return;
        }
        if (s_providerVerified == 0)
        {
            Kernel.ConsoleWriteLine("[TLS] SYSTEM/CODECS/TLSFETCH.ELF unavailable, invalid ELF, or SHA-256 pin mismatch.");
            return;
        }
        if (s_trustStoreVerified == 0)
        {
            Kernel.ConsoleWrite("[TLS] CONFIG/CERTS/ROOTS.PEM failed verification: ");
            Kernel.ConsoleWriteLine(TrustedRootStore.Status switch
            {
                TrustedRootStoreStatus.NotLoaded => "NOT LOADED",
                TrustedRootStoreStatus.Missing => "MISSING / UNREADABLE",
                TrustedRootStoreStatus.InvalidSize => "INVALID LENGTH",
                TrustedRootStoreStatus.HashMismatch => "SHA-256 HASH MISMATCH",
                TrustedRootStoreStatus.InvalidPem => "INVALID PEM",
                TrustedRootStoreStatus.CountMismatch => "CERTIFICATE COUNT MISMATCH",
                _ => "UNAVAILABLE"
            });
            return;
        }
        if (!CryptographicEntropy.Ready)
            Kernel.ConsoleWriteLine("[TLS] Secure hardware entropy is unavailable.");
        else
            Kernel.ConsoleWriteLine("[TLS] Native provider is not available; HTTPS remains blocked.");
    }

    // HTTPS requires an armed native user-service scheduler. The full timer
    // context-switch path is activated only for the lifetime of the isolated
    // TLS process and is disabled before control returns to the desktop.
    internal static bool ExecutionReady => ProtectedExecution.DirectServiceExecutionReady;

    internal static bool Initialize()
    {
        if (s_initialized != 0)
        {
            if (IsReady) return true;
            // Platform services probe TLS before the scheduler is promoted. Once
            // the protected desktop boundary activates native user threads, retry
            // the sealed provider and root-store verification instead of latching
            // the early deferred state for the lifetime of the boot.
            if (!ExecutionReady) return false;
            return RefreshAvailability();
        }
        s_initialized = 1;
        s_outputPhysical = 0;
        if (!ExecutionReady)
        {
            Kernel.ConsoleWriteLine("[TLS] Native user-thread isolation unavailable; provider loading deferred.");
            return false;
        }
        if (!EnsureControlBuffers()) return false;
        return RefreshAvailability();
    }

    private static bool EnsureControlBuffers()
    {
        if (s_controlPhysical != 0 && s_caPhysical != 0) return true;
        ulong control = Kernel.AllocateContiguousPhysicalPagesForDma((nuint)(ControlCapacity / 4096));
        ulong ca = Kernel.AllocateContiguousPhysicalPagesForDma((nuint)(CaCapacity / 4096));
        if (control == 0 || ca == 0)
        {
            if (control != 0) Kernel.FreeContiguousPhysicalPages(
                control, (nuint)(ControlCapacity / 4096));
            if (ca != 0) Kernel.FreeContiguousPhysicalPages(
                ca, (nuint)(CaCapacity / 4096));
            Kernel.ConsoleWriteLine("[TLS] Provider DMA allocation failed; HTTPS remains blocked.");
            return false;
        }
        s_controlPhysical = control;
        s_caPhysical = ca;
        Zero((byte*)s_controlPhysical, ControlCapacity);
        Zero((byte*)s_caPhysical, CaCapacity);
        return true;
    }

    // A first status query can occur before a removable/development boot volume
    // is mounted. Do not permanently latch that transient absence. HTTPS remains
    // fail-closed, but an explicit navigation attempt may revalidate the sealed
    // provider and root store after storage becomes available.
    internal static bool RefreshAvailability()
    {
        if (!ExecutionReady) return false;
        if (s_initialized == 0) s_initialized = 1;
        if (!EnsureControlBuffers() || (!FusionBootTlsAssets.Available && !StorageStack.IsMounted)) return false;

        bool wasProviderVerified = s_providerVerified != 0;
        bool wasTrustStoreVerified = s_trustStoreVerified != 0;
        Kernel.ReportBootProgress(98, DefenderBootProgressStage.VerifyingTlsProvider);
        Kernel.ConsoleWriteLine("[TLS] Loading and hashing sealed TLS provider image.");
        s_providerVerified = VerifyProviderImage() ? (byte)1 : (byte)0;
        if (s_providerVerified != 0) Kernel.ConsoleWriteLine("[TLS] Sealed provider image verified.");
        Kernel.ReportBootProgress(98, DefenderBootProgressStage.VerifyingTrustedRoots);
        Kernel.ConsoleWriteLine("[TLS] Loading and validating trusted root store.");
        Zero((byte*)s_caPhysical, CaCapacity);
        s_caLength = 0;
        s_trustStoreVerified = LoadAndVerifyTrustStore() ? (byte)1 : (byte)0;
        if (s_trustStoreVerified != 0) Kernel.ConsoleWriteLine("[TLS] Trusted root store verified.");

        bool availabilityChanged = wasProviderVerified != (s_providerVerified != 0) ||
            wasTrustStoreVerified != (s_trustStoreVerified != 0);
        if (availabilityChanged)
        {
            s_generation++;
            if (s_generation == 0) s_generation = 1;
        }

        if (IsReady)
        {
            Kernel.ConsoleWrite("[TLS] Hash-pinned TLS 1.2/1.3 provider ready with ");
            Kernel.ConsoleWriteUnsigned((ulong)TrustedRootStore.CertificateCount);
            Kernel.ConsoleWrite(" Mozilla public roots from ");
            Kernel.ConsoleWriteLine(TrustedRootStore.SourceVersion);
        }
        else if (s_providerVerified == 0 || s_trustStoreVerified == 0)
        {
            Kernel.ConsoleWriteLine("[TLS] Provider or trust store unavailable; HTTPS remains fail closed.");
        }
        else if (!CryptographicEntropy.Ready)
        {
            Kernel.ConsoleWriteLine("[TLS] Cryptographic entropy unavailable; HTTPS remains fail closed.");
        }
        else
        {
            Kernel.ConsoleWriteLine("[TLS] Qualified native user-thread execution is unavailable; HTTPS remains fail closed.");
        }
        return IsReady;
    }

    internal static bool TryGet(byte* host, int hostLength, byte* path, int pathLength,
        byte* destination, int capacity, out int received, out int statusCode)
    {
        return TryGetCore(host, hostLength, path, pathLength, destination, capacity, false, 0, 0,
            out received, out statusCode, out _);
    }

    internal static bool TryGetRange(byte* host, int hostLength, byte* path, int pathLength,
        ulong rangeStart, ulong rangeEnd, byte* destination, int capacity, out int received,
        out int statusCode, out ulong entityLength)
    {
        if (rangeEnd < rangeStart || rangeEnd - rangeStart + 1UL > (ulong)OutputCapacity)
        {
            received = 0;
            statusCode = 0;
            entityLength = 0;
            return false;
        }
        return TryGetCore(host, hostLength, path, pathLength, destination, capacity, true, rangeStart,
            rangeEnd, out received, out statusCode, out entityLength);
    }

    private static bool TryGetCore(byte* host, int hostLength, byte* path, int pathLength,
        byte* destination, int capacity, bool useRange, ulong rangeStart, ulong rangeEnd,
        out int received, out int statusCode, out ulong entityLength)
    {
        received = 0;
        statusCode = 0;
        entityLength = 0;
        ResetLastFailure();
        if (!ExecutionReady || (!ProviderReady && !RefreshAvailability()) || host == null ||
            hostLength <= 0 || hostLength > MaximumHostLength ||
            path == null || pathLength <= 0 || pathLength > MaximumPathLength || path[0] != (byte)'/' ||
            destination == null || capacity <= 0 || capacity > OutputCapacity ||
            ContainsControl(host, hostLength) || ContainsControl(path, pathLength) ||
            ContainsParentTraversal(path, pathLength) || !ExecutionReady) return false;
        uint address;
        if (!NetworkStack.ResolveName(host, hostLength, out address, 300))
        {
            s_lastFailureStage = FailureStageDns;
            s_lastProviderStatus = -5;
            return false;
        }

        s_mutex.Acquire();
        byte* providerImage;
        bool success = TryGetCoreLocked(host, hostLength, path, pathLength, destination, capacity,
            useRange, rangeStart, rangeEnd, address, out received, out statusCode, out entityLength,
            out providerImage);
        if (providerImage != null) Kernel.FreeKernelMemory(providerImage);
        Zero((byte*)s_controlPhysical, ControlCapacity);
        if (s_outputPhysical != 0)
            Zero((byte*)s_outputPhysical,
                capacity > 0 && capacity <= OutputCapacity ? capacity : OutputCapacity);
        s_mutex.Release(Kernel.CurrentKernelThreadId);
        return success;
    }

    private static bool TryGetCoreLocked(byte* host, int hostLength, byte* path, int pathLength,
        byte* destination, int capacity, bool useRange, ulong rangeStart, ulong rangeEnd,
        uint address, out int received, out int statusCode, out ulong entityLength,
        out byte* providerImage)
    {
        received = 0;
        statusCode = 0;
        entityLength = 0;
        providerImage = null;
        if (!EnsureOutputBuffer()) return false;
        Zero((byte*)s_controlPhysical, ControlCapacity);
        Zero((byte*)s_outputPhysical, capacity);
        DefenderTlsProviderRequest* request = (DefenderTlsProviderRequest*)s_controlPhysical;
        request->Magic = RequestMagic;
        request->AbiVersion = ProviderAbi;
        request->Operation = GetOperation;
        request->Ipv4NetworkOrder = Swap32(address);
        request->Port = 443;
        request->Flags = AllowTls12 | (useRange ? RangeFlag : 0U);
        request->HostLength = (uint)hostLength;
        request->PathLength = (uint)pathLength;
        request->CaLength = (uint)s_caLength;
        request->OutputCapacity = (uint)capacity;
        request->TimeoutMilliseconds = 15000;
        if (useRange)
        {
            request->RangeStartLow = (uint)rangeStart;
            request->RangeStartHigh = (uint)(rangeStart >> 32);
            request->RangeEndLow = (uint)rangeEnd;
            request->RangeEndHigh = (uint)(rangeEnd >> 32);
        }
        for (int index = 0; index < hostLength; index++) request->Host[index] = host[index];
        request->Host[hostLength] = 0;
        for (int index = 0; index < pathLength; index++) request->Path[index] = path[index];
        request->Path[pathLength] = 0;

        int imageLength;
        if (!LoadProviderImage(out providerImage, out imageLength))
        {
            s_lastFailureStage = FailureStageProviderImage;
            s_lastProviderStatus = -2;
            return false;
        }
        byte* name = stackalloc byte[11]
        {
            (byte)'t',(byte)'l',(byte)'s',(byte)'_',(byte)'f',(byte)'e',(byte)'t',(byte)'c',(byte)'h',(byte)'d',0
        };
        UserProcess* process = ProtectedExecution.CreateChromiumProcess(
            name, 10, 0, ChromiumProcessRole.TlsService);
        bool prepared = process != null &&
            ProtectedExecution.PrepareElfProcess(process, providerImage, (nuint)imageLength) &&
            UserAddressSpaceManager.MapPhysicalRange(process, ControlAddress, s_controlPhysical,
                ControlCapacity, true) &&
            UserAddressSpaceManager.MapPhysicalRange(process, OutputAddress, s_outputPhysical,
                OutputCapacity, true) &&
            UserAddressSpaceManager.MapPhysicalRange(process, CaAddress, s_caPhysical,
                CaCapacity, false);
        if (!prepared)
        {
            s_lastFailureStage = FailureStageProcessPreparation;
            s_lastProviderStatus = -8;
            return false;
        }
        int exitCode = ProtectedExecution.Enter(process);
        DefenderTlsProviderResult* result = (DefenderTlsProviderResult*)(s_controlPhysical + 4096);
        bool resultAbiValid = result->Magic == ResultMagic && result->AbiVersion == ProviderAbi;
        if (resultAbiValid)
        {
            s_lastProviderStatus = result->Status;
            s_lastFailureStage = (int)result->FailureStage;
            s_lastSystemError = result->SystemError;
            s_lastSslError = result->SslError;
            s_lastVerifyResult = result->VerifyResult;
            s_lastOpenSslError = (ulong)result->OpenSslErrorLow |
                ((ulong)result->OpenSslErrorHigh << 32);
            s_lastWallClock = (ulong)result->WallClockLow |
                ((ulong)result->WallClockHigh << 32);
        }
        else
        {
            s_lastProviderStatus = exitCode != 0 ? exitCode : -71;
            s_lastFailureStage = FailureStageResultAbi;
        }
        if (exitCode != 0 || !resultAbiValid || result->Status != 0 ||
            result->ResponseLength == 0 || result->ResponseLength > (uint)capacity ||
            result->CertificateVerified != 1 || result->HostnameVerified != 1 ||
            result->TlsVersion < 0x0303U || result->TlsVersion > 0x0304U ||
            result->CipherBits < 128U) return false;
        for (uint index = 0; index < result->ResponseLength; index++)
            destination[index] = ((byte*)s_outputPhysical)[index];
        received = (int)result->ResponseLength;
        statusCode = (int)result->HttpStatus;
        entityLength = (ulong)result->EntityLengthLow | ((ulong)result->EntityLengthHigh << 32);
        s_generation++;
        if (s_generation == 0) s_generation = 1;
        return true;
    }

    private static bool EnsureOutputBuffer()
    {
        if (s_outputPhysical != 0) return true;
        s_outputPhysical = Kernel.AllocateContiguousPhysicalPagesForDma(
            (nuint)(OutputCapacity / 4096));
        if (s_outputPhysical == 0)
        {
            Kernel.ConsoleWriteLine("[TLS] Request output arena unavailable; HTTPS request rejected.");
            return false;
        }
        return true;
    }

    private static bool VerifyProviderImage()
    {
        byte* image;
        int length;
        if (!LoadProviderImage(out image, out length)) return false;
        bool valid = false;
        if (length > 0 && length <= MaximumProviderImage &&
            Elf64Loader.HasDefenderIdentity(image, (nuint)length) &&
            ValidateStaticPie(image, length))
        {
            byte* expected = stackalloc byte[32];
            TlsProviderPinsGenerated.CopyExpectedSha256(expected);
            valid = VerifySha256(image, length, expected);
        }
        Kernel.FreeKernelMemory(image);
        return valid;
    }

    private static bool LoadAndVerifyTrustStore()
    {
        int loaded;
        bool verified;
        if (FusionBootTlsAssets.Available)
        {
            int sourceLength;
            byte* source = FusionBootTlsAssets.Roots(out sourceLength);
            verified = TrustedRootStore.LoadFromBootBuffer(source, sourceLength,
                (byte*)s_caPhysical, CaCapacity, out loaded);
        }
        else verified = TrustedRootStore.LoadInto((byte*)s_caPhysical, CaCapacity, out loaded);
        if (!verified) return false;
        s_caLength = loaded;
        return true;
    }

    private static bool ValidateStaticPie(byte* image, int length)
    {
        Elf64Loader.Header* header;
        if (!Elf64Loader.Validate(image, (nuint)length, out header) ||
            header->Type != Elf64Loader.SharedObjectType) return false;
        bool dynamic = false;
        for (ushort index = 0; index < header->ProgramHeaderCount; index++)
        {
            Elf64Loader.ProgramHeader* segment = (Elf64Loader.ProgramHeader*)(image +
                header->ProgramHeaderOffset + (ulong)index * header->ProgramHeaderEntrySize);
            if (segment->Type == Elf64Loader.InterpreterSegment) return false;
            if (segment->Type == Elf64Loader.DynamicSegment) dynamic = true;
        }
        return dynamic;
    }

    private static bool LoadProviderImage(out byte* image, out int length)
    {
        image = null;
        length = 0;
        if (FusionBootTlsAssets.Available)
        {
            int sourceLength;
            byte* source = FusionBootTlsAssets.Provider(out sourceLength);
            if (source == null || sourceLength <= 0 || sourceLength > MaximumProviderImage) return false;
            image = (byte*)Kernel.AllocateKernelMemory((nuint)sourceLength, 16);
            if (image == null) return false;
            for (int index = 0; index < sourceLength; index++) image[index] = source[index];
            length = sourceLength;
            return true;
        }
        byte* path = stackalloc byte[64];
        int pathLength = PlatformText.Copy(path, 64, "SYSTEM/CODECS/TLSFETCH.ELF");
        uint fileSize, cluster;
        byte attributes;
        if (!StorageStack.GetFileInfo(path, pathLength, out fileSize, out cluster, out attributes) ||
            (attributes & 0x10) != 0 || fileSize == 0 || fileSize > MaximumProviderImage) return false;
        _ = cluster;
        image = (byte*)Kernel.AllocateKernelMemory(fileSize, 16);
        if (image == null) return false;
        int read;
        if (!StorageStack.ReadFile(path, pathLength, image, (int)fileSize, out read) ||
            read != (int)fileSize)
        {
            Kernel.FreeKernelMemory(image);
            image = null;
            return false;
        }
        length = read;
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

    private static void ResetLastFailure()
    {
        s_lastProviderStatus = 0;
        s_lastFailureStage = 0;
        s_lastSystemError = 0;
        s_lastSslError = 0;
        s_lastVerifyResult = 0;
        s_lastOpenSslError = 0;
        s_lastWallClock = 0;
    }

    private static string FailureStageName(int stage) => stage switch
    {
        0 => "NONE",
        1 => "REQUEST ABI",
        2 => "WALL CLOCK",
        3 => "TLS CONTEXT",
        4 => "TRUST STORE",
        5 => "SOCKET",
        6 => "TCP CONNECT",
        7 => "SSL SESSION",
        8 => "TLS HANDSHAKE",
        9 => "CERTIFICATE VERIFICATION",
        10 => "TLS WRITE",
        11 => "TLS READ",
        12 => "HTTP RESPONSE",
        FailureStageDns => "DNS RESOLUTION",
        FailureStageProviderImage => "PROVIDER IMAGE",
        FailureStageProcessPreparation => "TLS PROCESS PREPARATION",
        FailureStageResultAbi => "PROVIDER RESULT ABI",
        _ => "UNKNOWN TLS STAGE"
    };

    private static uint Swap32(uint value) =>
        (value << 24) | ((value & 0x0000FF00U) << 8) |
        ((value & 0x00FF0000U) >> 8) | (value >> 24);

    private static bool ContainsControl(byte* value, int length)
    {
        for (int index = 0; index < length; index++)
            if (value[index] < 0x20 || value[index] == 0x7F) return true;
        return false;
    }

    private static bool ContainsParentTraversal(byte* value, int length)
    {
        for (int index = 0; index + 1 < length; index++)
            if (value[index] == (byte)'.' && value[index + 1] == (byte)'.' &&
                (index == 0 || value[index - 1] == (byte)'/') &&
                (index + 2 == length || value[index + 2] == (byte)'/')) return true;
        return false;
    }

    private static void Zero(byte* memory, int length)
    {
        if (memory == null || length <= 0) return;
        for (int index = 0; index < length; index++) memory[index] = 0;
    }
}
