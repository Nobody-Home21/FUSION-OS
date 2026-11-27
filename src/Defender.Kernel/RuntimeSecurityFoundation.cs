using System;
using System.Runtime.InteropServices;

[Flags]
internal enum SecureHandleRights : ushort
{
    None = 0,
    Read = 1 << 0,
    Write = 1 << 1,
    Map = 1 << 2,
    Transfer = 1 << 3,
    Inspect = 1 << 4,
    Manage = 1 << 5
}

internal enum SecureObjectType : byte
{
    None = 0,
    SharedMemory = 1
}

[StructLayout(LayoutKind.Sequential)]
internal struct SecureSharedMemoryDescriptor
{
    internal int Descriptor;
    internal uint ObjectToken;
    internal ulong Address;
    internal ulong Length;
    internal uint Rights;
    internal uint Generation;
}

[StructLayout(LayoutKind.Sequential)]
internal struct SecureHandleOffer
{
    internal ulong TransferToken;
    internal int TargetProcessId;
    internal uint Rights;
    internal ulong ExpiresAtTick;
}

internal enum BrokerOperation : ushort
{
    None = 0,
    DescribeHandle = 1,
    OfferHandle = 2,
    AcceptHandle = 3,
    QueryEntropy = 4,
    QueryThreadPolicy = 5
}

[StructLayout(LayoutKind.Sequential)]
internal struct BrokerRequest
{
    internal ushort Version;
    internal BrokerOperation Operation;
    internal uint StructureSize;
    internal int SourceProcessId;
    internal int TargetProcessId;
    internal ulong CorrelationId;
    internal int Descriptor;
    internal uint Rights;
    internal ulong TransferToken;
    internal ulong PayloadPointer;
    internal uint PayloadLength;
    internal uint Reserved;
}

[StructLayout(LayoutKind.Sequential)]
internal struct BrokerResponse
{
    internal ushort Version;
    internal ushort StatusClass;
    internal uint StructureSize;
    internal long Result;
    internal ulong CorrelationId;
    internal ulong ObjectToken;
    internal ulong Address;
    internal ulong Length;
    internal uint Rights;
    internal uint Reserved;
}

[StructLayout(LayoutKind.Sequential)]
internal struct UserThreadPolicyInfo
{
    internal uint ContainmentEnforced;
    internal uint NativeExecutionReady;
    internal uint MaximumThreads;
    internal uint LiveThreads;
    internal uint MainThreadId;
    internal uint PolicyGeneration;
    internal ulong Reserved;
}

internal static unsafe class CryptographicEntropy
{
    private const uint CpuidLeafBasicFeatures = 1;
    private const uint CpuidLeafStructuredFeatures = 7;
    private const uint CpuidLeafMaximumExtended = 0x80000000U;
    private const uint CpuidLeafExtendedFeatures = 0x80000001U;
    private const uint RdrandBit = 1U << 30;
    private const uint RdseedBit = 1U << 18;
    private const uint NoExecuteBit = 1U << 20;
    private const ulong MaximumBytesBeforeReseed = 1024UL * 1024UL;
    private const int HardwareRetryLimit = 64;

    private static delegate* unmanaged<uint, uint, uint*, void> s_cpuid;
    private static delegate* unmanaged<ulong*, int> s_rdrand;
    private static delegate* unmanaged<ulong*, int> s_rdseed;
    private static SpinLock s_guard;
    private static uint s_key0;
    private static uint s_key1;
    private static uint s_key2;
    private static uint s_key3;
    private static uint s_key4;
    private static uint s_key5;
    private static uint s_key6;
    private static uint s_key7;
    private static uint s_nonce0;
    private static uint s_nonce1;
    private static uint s_nonce2;
    private static uint s_counter;
    private static ulong s_generatedBytes;
    private static ulong s_lastHardwareSample;
    private static byte s_hasLastHardwareSample;
    private static byte s_hasRdrand;
    private static byte s_hasRdseed;
    private static byte s_hasNx;
    private static byte s_ready;

    internal static bool Ready => s_ready != 0;
    internal static bool HardwareRdrandAvailable => s_hasRdrand != 0;
    internal static bool HardwareRdseedAvailable => s_hasRdseed != 0;
    internal static bool HardwareNxAvailable => s_hasNx != 0;

    internal static bool Initialize(ulong runtimeThunkPage)
    {
        s_ready = 0;
        s_hasRdrand = 0;
        s_hasRdseed = 0;
        s_hasNx = 0;
        s_generatedBytes = 0;
        s_lastHardwareSample = 0;
        s_hasLastHardwareSample = 0;
        if (runtimeThunkPage == 0 || !VerifyChaCha20Core()) return false;

        s_cpuid = (delegate* unmanaged<uint, uint, uint*, void>)(runtimeThunkPage + 0x6C0);
        s_rdrand = (delegate* unmanaged<ulong*, int>)(runtimeThunkPage + 0x700);
        s_rdseed = (delegate* unmanaged<ulong*, int>)(runtimeThunkPage + 0x740);

        uint* registers = stackalloc uint[4];
        for (int i = 0; i < 4; i++) registers[i] = 0;
        s_cpuid(0, 0, registers);
        uint maximumBasicLeaf = registers[0];
        if (maximumBasicLeaf < CpuidLeafBasicFeatures) return false;
        for (int i = 0; i < 4; i++) registers[i] = 0;
        s_cpuid(CpuidLeafBasicFeatures, 0, registers);
        if ((registers[2] & RdrandBit) != 0) s_hasRdrand = 1;

        if (maximumBasicLeaf >= CpuidLeafStructuredFeatures)
        {
            for (int i = 0; i < 4; i++) registers[i] = 0;
            s_cpuid(CpuidLeafStructuredFeatures, 0, registers);
            if ((registers[1] & RdseedBit) != 0) s_hasRdseed = 1;
        }

        for (int i = 0; i < 4; i++) registers[i] = 0;
        s_cpuid(CpuidLeafMaximumExtended, 0, registers);
        if (registers[0] >= CpuidLeafExtendedFeatures)
        {
            for (int i = 0; i < 4; i++) registers[i] = 0;
            s_cpuid(CpuidLeafExtendedFeatures, 0, registers);
            if ((registers[3] & NoExecuteBit) != 0) s_hasNx = 1;
        }
        if (s_hasRdrand == 0 && s_hasRdseed == 0) return false;

        ulong* seed = stackalloc ulong[6];
        for (int i = 0; i < 6; i++)
        {
            ulong sample;
            if (!TryHardwareSample(out sample))
            {
                Zero(seed, 6);
                return false;
            }
            seed[i] = sample;
        }

        s_key0 = (uint)seed[0];
        s_key1 = (uint)(seed[0] >> 32);
        s_key2 = (uint)seed[1];
        s_key3 = (uint)(seed[1] >> 32);
        s_key4 = (uint)seed[2];
        s_key5 = (uint)(seed[2] >> 32);
        s_key6 = (uint)seed[3];
        s_key7 = (uint)(seed[3] >> 32);
        s_nonce0 = (uint)seed[4];
        s_nonce1 = (uint)(seed[4] >> 32);
        s_nonce2 = (uint)seed[5];
        s_counter = (uint)(seed[5] >> 32);
        if (s_counter == 0) s_counter = 1;
        Zero(seed, 6);

        byte* health = stackalloc byte[64];
        GenerateLocked(health, 64);
        RekeyLocked();
        bool nonzero = false;
        for (int i = 0; i < 64; i++) nonzero |= health[i] != 0;
        ZeroBytes(health, 64);
        if (!nonzero) return false;
        s_ready = 1;
        return true;
    }

    internal static long GetRandom(UserProcess* process, ulong destination, ulong length, ulong flags)
    {
        const ulong GrndNonblock = 1;
        const ulong GrndRandom = 2;
        if ((flags & ~(GrndNonblock | GrndRandom)) != 0) return -22;
        if (length > 1024UL * 1024UL) return -22;
        if (length == 0) return 0;
        if (!Ready) return (flags & GrndNonblock) != 0 ? -11 : -5;
        if (!UserAddressSpaceManager.IsMapped(process, destination, (nuint)length, true)) return -14;

        byte* temporary = stackalloc byte[256];
        ulong completed = 0;
        while (completed < length)
        {
            nuint chunk = (nuint)(length - completed > 256 ? 256 : length - completed);
            if (!Fill(temporary, chunk))
            {
                ZeroBytes(temporary, 256);
                return completed == 0 ? -5 : (long)completed;
            }
            if (!UserMemoryAccess.CopyToUser(process, destination + completed, temporary, chunk))
            {
                ZeroBytes(temporary, 256);
                return completed == 0 ? -14 : (long)completed;
            }
            ZeroBytes(temporary, 256);
            completed += (ulong)chunk;
        }
        return (long)completed;
    }

    internal static bool Fill(void* destination, nuint length)
    {
        if (!Ready || destination == null || (ulong)length > MaximumBytesBeforeReseed) return false;
        s_guard.Enter();
        bool success = true;
        // Reseed before a request would cross the output budget. This keeps a
        // single Fill operation atomic from the caller's perspective: either the
        // full buffer is generated under one seeded state or no bytes are used.
        if (s_generatedBytes > MaximumBytesBeforeReseed - (ulong)length && !ReseedLocked())
        {
            s_ready = 0;
            success = false;
        }
        if (success)
        {
            GenerateLocked((byte*)destination, length);
            RekeyLocked();
        }
        s_guard.Exit();
        return success;
    }

    internal static bool TryGetUInt64(out ulong value)
    {
        ulong generated = 0;
        bool success = Fill(&generated, 8);
        value = success ? generated : 0;
        return success;
    }

    private static bool ReseedLocked()
    {
        ulong* seed = stackalloc ulong[4];
        for (int i = 0; i < 4; i++)
        {
            ulong sample;
            if (!TryHardwareSample(out sample))
            {
                Zero(seed, 4);
                return false;
            }
            seed[i] = sample;
        }
        s_key0 ^= (uint)seed[0];
        s_key1 ^= (uint)(seed[0] >> 32);
        s_key2 ^= (uint)seed[1];
        s_key3 ^= (uint)(seed[1] >> 32);
        s_key4 ^= (uint)seed[2];
        s_key5 ^= (uint)(seed[2] >> 32);
        s_key6 ^= (uint)seed[3];
        s_key7 ^= (uint)(seed[3] >> 32);
        s_nonce0 ^= (uint)(seed[1] >> 13);
        s_nonce1 ^= (uint)(seed[2] >> 17);
        s_nonce2 ^= (uint)(seed[3] >> 19);
        s_counter++;
        if (s_counter == 0) s_counter = 1;
        s_generatedBytes = 0;
        Zero(seed, 4);
        return true;
    }

    private static bool TryHardwareSample(out ulong value)
    {
        value = 0;
        for (int attempt = 0; attempt < HardwareRetryLimit; attempt++)
        {
            int success = 0;
            ulong sample = 0;
            if (s_hasRdseed != 0) success = s_rdseed(&sample);
            if (success == 0 && s_hasRdrand != 0) success = s_rdrand(&sample);
            if (success == 0) continue;
            if (s_hasLastHardwareSample != 0 && sample == s_lastHardwareSample)
            {
                // A continuous health-check failure disables the source for this boot.
                s_hasRdseed = 0;
                s_hasRdrand = 0;
                return false;
            }
            s_lastHardwareSample = sample;
            s_hasLastHardwareSample = 1;
            value = sample;
            return true;
        }
        return false;
    }

    private static void GenerateLocked(byte* destination, nuint length)
    {
        uint* block = stackalloc uint[16];
        byte* bytes = (byte*)block;
        nuint completed = 0;
        while (completed < length)
        {
            GenerateBlock(block);
            nuint chunk = length - completed > 64 ? 64 : length - completed;
            for (nuint i = 0; i < chunk; i++) destination[completed + i] = bytes[i];
            ZeroBytes(bytes, 64);
            completed += chunk;
            s_generatedBytes += (ulong)chunk;
        }
    }

    private static void RekeyLocked()
    {
        uint* material = stackalloc uint[16];
        GenerateBlock(material);
        s_key0 = material[0];
        s_key1 = material[1];
        s_key2 = material[2];
        s_key3 = material[3];
        s_key4 = material[4];
        s_key5 = material[5];
        s_key6 = material[6];
        s_key7 = material[7];
        s_nonce0 = material[8];
        s_nonce1 = material[9];
        s_nonce2 = material[10];
        Zero((ulong*)material, 8);
    }

    private static void GenerateBlock(uint* output)
    {
        uint* state = stackalloc uint[16];
        state[0] = 0x61707865U;
        state[1] = 0x3320646EU;
        state[2] = 0x79622D32U;
        state[3] = 0x6B206574U;
        state[4] = s_key0;
        state[5] = s_key1;
        state[6] = s_key2;
        state[7] = s_key3;
        state[8] = s_key4;
        state[9] = s_key5;
        state[10] = s_key6;
        state[11] = s_key7;
        state[12] = s_counter++;
        state[13] = s_nonce0;
        state[14] = s_nonce1;
        state[15] = s_nonce2;
        if (s_counter == 0)
        {
            s_nonce0++;
            if (s_nonce0 == 0) s_nonce1++;
            s_counter = 1;
        }
        for (int i = 0; i < 16; i++) output[i] = state[i];
        for (int round = 0; round < 10; round++)
        {
            Quarter(output, 0, 4, 8, 12);
            Quarter(output, 1, 5, 9, 13);
            Quarter(output, 2, 6, 10, 14);
            Quarter(output, 3, 7, 11, 15);
            Quarter(output, 0, 5, 10, 15);
            Quarter(output, 1, 6, 11, 12);
            Quarter(output, 2, 7, 8, 13);
            Quarter(output, 3, 4, 9, 14);
        }
        for (int i = 0; i < 16; i++) output[i] += state[i];
        Zero((ulong*)state, 8);
    }

    private static bool VerifyChaCha20Core()
    {
        uint* block = stackalloc uint[16];
        block[0] = 0x61707865U;
        block[1] = 0x3320646EU;
        block[2] = 0x79622D32U;
        block[3] = 0x6B206574U;
        for (int i = 4; i < 16; i++) block[i] = 0;
        uint* initial = stackalloc uint[16];
        for (int i = 0; i < 16; i++) initial[i] = block[i];
        for (int round = 0; round < 10; round++)
        {
            Quarter(block, 0, 4, 8, 12);
            Quarter(block, 1, 5, 9, 13);
            Quarter(block, 2, 6, 10, 14);
            Quarter(block, 3, 7, 11, 15);
            Quarter(block, 0, 5, 10, 15);
            Quarter(block, 1, 6, 11, 12);
            Quarter(block, 2, 7, 8, 13);
            Quarter(block, 3, 4, 9, 14);
        }
        for (int i = 0; i < 16; i++) block[i] += initial[i];
        uint* expected = stackalloc uint[16]
        {
            0xADE0B876U, 0x903DF1A0U, 0xE56A5D40U, 0x28BD8653U,
            0xB819D2BDU, 0x1AED8DA0U, 0xCCEF36A8U, 0xC70D778BU,
            0x7C5941DAU, 0x8D485751U, 0x3FE02477U, 0x374AD8B8U,
            0xF4B8436AU, 0x1CA11815U, 0x69B687C3U, 0x8665EEB2U
        };
        bool valid = true;
        for (int i = 0; i < 16; i++) valid &= block[i] == expected[i];
        Zero((ulong*)block, 8);
        Zero((ulong*)initial, 8);
        Zero((ulong*)expected, 8);
        return valid;
    }

    private static void Quarter(uint* state, int a, int b, int c, int d)
    {
        state[a] += state[b]; state[d] ^= state[a]; state[d] = RotateLeft(state[d], 16);
        state[c] += state[d]; state[b] ^= state[c]; state[b] = RotateLeft(state[b], 12);
        state[a] += state[b]; state[d] ^= state[a]; state[d] = RotateLeft(state[d], 8);
        state[c] += state[d]; state[b] ^= state[c]; state[b] = RotateLeft(state[b], 7);
    }

    private static uint RotateLeft(uint value, int count) => (value << count) | (value >> (32 - count));

    private static void Zero(ulong* values, int count)
    {
        if (values == null) return;
        for (int i = 0; i < count; i++) values[i] = 0;
    }

    private static void ZeroBytes(byte* values, nuint count)
    {
        if (values == null) return;
        for (nuint i = 0; i < count; i++) values[i] = 0;
    }
}

internal static unsafe class ChromiumSyscallPolicy
{
    internal static bool IsAllowed(UserProcess* process, ulong number)
    {
        if (process == null) return false;
        if (process->PolicySealed == 0 && process->SandboxLocked == 0) return true;
        if (process->PolicySealed == 0 || process->SandboxLocked == 0 ||
            process->SyscallPolicyId == 0 || process->SyscallPolicyId != (byte)process->SandboxRole) return false;
        if (number >= ChromiumCompatibilityRuntime.PlatformSystemCallBase &&
            number <= ChromiumCompatibilityRuntime.PlatformSystemCallLast)
            return IsPlatformCallAllowed(process, number - ChromiumCompatibilityRuntime.PlatformSystemCallBase);

        switch (number)
        {
            case 0: case 1: case 3: case 5: case 7: case 8: case 9:
            case 10: case 11: case 12: case 13: case 14: case 16: case 17: case 18: case 19:
            case 20: case 24: case 25: case 26: case 27: case 28: case 32: case 33: case 35: case 39:
            case 46: case 47: case 53: case 57: case 58: case 59: case 60: case 61: case 62: case 63:
            case 72: case 74: case 75: case 79: case 89: case 95: case 98: case 99: case 100: case 110: case 131: case 135:
            case 140: case 141: case 142: case 143: case 144: case 145: case 146: case 147: case 148: case 157:
            case 96: case 97: case 102: case 104: case 105: case 106: case 107: case 108:
            case 109: case 111: case 112: case 115: case 116: case 117: case 118: case 119: case 120:
            case 121: case 124: case 125: case 126:
            case 158: case 186: case 201: case 202:
            case 200: case 203: case 204: case 217: case 218:
            case 228: case 229: case 230: case 231: case 232: case 233: case 234: case 271:
            case 272: case 273: case 274: case 281: case 283: case 286: case 287: case 289: case 290: case 291: case 292: case 293:
            case 295: case 296: case 302: case 309: case 317: case 318: case 319: case 324: case 327: case 328: case 332: case 334:
            case 436: case 439: case 441:
                return true;
            case 2: case 4: case 21: case 80: case 257: case 262: case 267: case 269:
                return ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileRead) ||
                    ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileWrite);
            case 76: case 77: case 82: case 83: case 84: case 87:
            case 258: case 263: case 264: case 316:
                return ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileWrite);
            case 41: case 42: case 43: case 44: case 45: case 48:
            case 49: case 50: case 51: case 52: case 54: case 55: case 288:
                return ChromiumSandboxManager.HasCapability(process, ProcessCapability.Network);
            case 56: case 435:
                return UserThreadContainment.NativeExecutionReady &&
                    ChromiumSandboxManager.HasCapability(process, ProcessCapability.ThreadCreate);
            default:
                return false;
        }
    }

    private static bool IsPlatformCallAllowed(UserProcess* process, ulong operation)
    {
        ChromiumProcessRole role = (ChromiumProcessRole)process->SyscallPolicyId;
        switch (operation)
        {
            case 0: case 7: case 8: case 15: case 16:
                return true;
            case 1:
                // A sealed Utility-role zygote child may perform one kernel-validated
                // specialization to Renderer after fork. The dispatcher verifies the
                // executable lineage, parent role, single-threaded state, and one-shot marker.
                return role == ChromiumProcessRole.Utility;
            case 2: case 3: case 9:
                return (role == ChromiumProcessRole.Browser || role == ChromiumProcessRole.Renderer ||
                    role == ChromiumProcessRole.Gpu || role == ChromiumProcessRole.NativeApplication) &&
                    ChromiumSandboxManager.HasCapability(process, ProcessCapability.Graphics);
            case 4: case 10:
                return (role == ChromiumProcessRole.Browser || role == ChromiumProcessRole.Renderer ||
                    role == ChromiumProcessRole.FontService || role == ChromiumProcessRole.NativeApplication) &&
                    ChromiumSandboxManager.HasCapability(process, ProcessCapability.FontAccess);
            case 5:
                return true;
            case 6:
                return role != ChromiumProcessRole.None &&
                    ChromiumSandboxManager.HasCapability(process, ProcessCapability.Tls);
            case 11:
                return role != ChromiumProcessRole.None &&
                    ChromiumSandboxManager.HasCapability(process, ProcessCapability.SharedMemory) &&
                    ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc);
            case 12: case 13:
                // Once a role is sealed, all cross-process ownership changes
                // must pass through operation 14 so route policy and caller
                // identity cannot be bypassed through the raw handle ABI.
                return false;
            case 14:
                return role != ChromiumProcessRole.None &&
                    ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc);
            case 17: case 18: case 19: case 20: case 21:
                return role != ChromiumProcessRole.None &&
                    ChromiumSandboxManager.HasCapability(process, ProcessCapability.Network);
            case 22:
                return role != ChromiumProcessRole.None;
            case 23:
                return role != ChromiumProcessRole.None &&
                    ChromiumSandboxManager.HasCapability(process, ProcessCapability.FileRead);
            case 24: case 25: case 26: case 27:
                return role == ChromiumProcessRole.SecureShellService &&
                    ChromiumSandboxManager.HasCapability(process, ProcessCapability.Network);
            case 28: case 29: case 38:
                return role != ChromiumProcessRole.None;
            case 39: case 40:
                return role == ChromiumProcessRole.Utility || role == ChromiumProcessRole.StorageService ||
                    role == ChromiumProcessRole.SecureShellService || role == ChromiumProcessRole.MediaService ||
                    ChromiumSandboxManager.HasCapability(process, ProcessCapability.ServiceControl) ||
                    ChromiumSandboxManager.HasCapability(process, ProcessCapability.PackageManagement);
            case 30: case 31: case 32: case 33: case 34: case 35: case 36: case 37:
                return role == ChromiumProcessRole.Browser || role == ChromiumProcessRole.MediaService;
            case 42: case 43:
                return role != ChromiumProcessRole.None;
            case 44: case 45:
                return role != ChromiumProcessRole.None &&
                    (ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc) ||
                     ChromiumSandboxManager.HasCapability(process, ProcessCapability.DeviceControl));
            case 64: case 65: case 69: case 70:
                return (role == ChromiumProcessRole.Browser || role == ChromiumProcessRole.Renderer ||
                    role == ChromiumProcessRole.Gpu || role == ChromiumProcessRole.NativeApplication) &&
                    ChromiumSandboxManager.HasCapability(process, ProcessCapability.Graphics);
            case 66: case 67: case 68:
                return (role == ChromiumProcessRole.Browser || role == ChromiumProcessRole.NativeApplication) &&
                    ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc);
            default:
                return false;
        }
    }
}

internal static unsafe class UserThreadContainment
{
    internal static bool NativeExecutionReady => UserThreadRuntime.NativeSchedulerReady;

    internal static void InitializeProcess(UserProcess* process)
    {
        if (process == null) return;
        process->MainThreadId = 0;
        process->LiveThreadCount = 0;
        process->ThreadLimit = 1;
    }

    internal static void SealForRole(UserProcess* process, ChromiumProcessRole role)
    {
        if (process == null) return;
        UserThreadRuntime.SealForRole(process, MaximumForRole(role));
    }

    internal static long Query(UserProcess* process, ulong destination, ulong capacity)
    {
        if (process == null) return -22;
        if (capacity < (ulong)sizeof(UserThreadPolicyInfo)) return -28;
        UserThreadPolicyInfo info = default;
        info.ContainmentEnforced = 1;
        info.NativeExecutionReady = NativeExecutionReady ? 1U : 0U;
        info.MaximumThreads = process->ThreadLimit;
        info.LiveThreads = process->LiveThreadCount;
        info.MainThreadId = process->MainThreadId;
        info.PolicyGeneration = process->PolicyGeneration;
        return UserMemoryAccess.CopyToUser(process, destination, &info, (nuint)sizeof(UserThreadPolicyInfo))
            ? sizeof(UserThreadPolicyInfo) : -14;
    }

    internal static long RejectClone(UserProcess* process)
    {
        if (process == null) return -22;
        if (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.ThreadCreate)) return -1;
        return NativeExecutionReady ? -22 : -38;
    }

    private static ushort MaximumForRole(ChromiumProcessRole role)
    {
        switch (role)
        {
            case ChromiumProcessRole.Browser: return 8;
            case ChromiumProcessRole.Renderer: return 4;
            case ChromiumProcessRole.Gpu: return 4;
            case ChromiumProcessRole.NetworkService: return 4;
            case ChromiumProcessRole.FontService: return 2;
            case ChromiumProcessRole.Utility: return 2;
            case ChromiumProcessRole.StorageService: return 4;
            case ChromiumProcessRole.SecureShellService: return 8;
            case ChromiumProcessRole.MediaService: return 8;
            case ChromiumProcessRole.MediaCodecService: return 1;
            case ChromiumProcessRole.TlsService: return 1;
            case ChromiumProcessRole.LinuxApplication: return 32;
            case ChromiumProcessRole.NetworkDiscoveryService: return 8;
            case ChromiumProcessRole.FileSharingService: return 64;
            case ChromiumProcessRole.FileTransferService: return 32;
            case ChromiumProcessRole.PrintService: return 32;
            case ChromiumProcessRole.WindowsRuntimeService: return 64;
            case ChromiumProcessRole.MacRuntimeService: return 64;
            case ChromiumProcessRole.AndroidRuntimeService: return 96;
            case ChromiumProcessRole.DarwinRuntimeService: return 96;
            case ChromiumProcessRole.CompatibilityService: return 64;
            case ChromiumProcessRole.GraphicsRuntimeService: return 32;
            case ChromiumProcessRole.AudioRuntimeService: return 32;
            case ChromiumProcessRole.CameraRuntimeService: return 32;
            case ChromiumProcessRole.UsbRuntimeService: return 16;
            case ChromiumProcessRole.EnterpriseIdentityService: return 32;
            case ChromiumProcessRole.NativeApplication: return 8;
            default: return 1;
        }
    }
}

internal static unsafe class SecureHandleManager
{
    internal const int MaximumObjects = 32;
    internal const int MaximumPendingTransfers = 32;
    internal const ulong MaximumSharedMemoryBytes = 4UL * 1024UL * 1024UL;
    private const ulong PageSize = 4096;
    private const ulong TransferLifetimeTicks = 500;
    private const ushort TransferableRightsMask = (ushort)(SecureHandleRights.Read |
        SecureHandleRights.Write | SecureHandleRights.Map | SecureHandleRights.Transfer |
        SecureHandleRights.Inspect);

    [StructLayout(LayoutKind.Sequential)]
    private struct SecureObject
    {
        internal byte Used;
        internal SecureObjectType Type;
        internal ushort Reserved;
        internal uint Generation;
        internal int OwnerProcessId;
        internal uint ReferenceCount;
        internal ulong PhysicalAddress;
        internal ulong Length;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PendingTransfer
    {
        internal byte Used;
        internal byte Reserved0;
        internal ushort Rights;
        internal uint ObjectToken;
        internal int SourceProcessId;
        internal int TargetProcessId;
        internal ulong Token;
        internal ulong ExpiresAtTick;
    }

    private static SecureObject* s_objects;
    private static PendingTransfer* s_transfers;
    private static SpinLock s_guard;
    private static uint s_nextGeneration = 1;

    internal static long CreateSharedMemory(UserProcess* process, ulong requestedLength,
        ulong requestedRights, ulong descriptorPointer)
    {
        if (process == null || !ChromiumSandboxManager.HasCapability(process, ProcessCapability.SharedMemory) ||
            !ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc)) return -13;
        if (!UserAddressSpaceManager.IsMapped(process, descriptorPointer,
            (nuint)sizeof(SecureSharedMemoryDescriptor), true)) return -14;
        ulong length = AlignUp(requestedLength, PageSize);
        if (requestedLength == 0 || length == 0 || length > MaximumSharedMemoryBytes) return -22;
        if ((requestedRights & ~0xFFFFUL) != 0) return -22;
        ushort rights = (ushort)requestedRights;
        ushort allowed = (ushort)(TransferableRightsMask | (ushort)SecureHandleRights.Manage);
        ushort requiredMappingRights = (ushort)(SecureHandleRights.Read | SecureHandleRights.Map);
        if ((rights & ~allowed) != 0 || (rights & requiredMappingRights) != requiredMappingRights) return -22;
        rights |= (ushort)(SecureHandleRights.Inspect | SecureHandleRights.Manage);

        EnsureStorage();
        if (s_objects == null || s_transfers == null) return -12;
        CleanupExpired();
        nuint pages = (nuint)(length / PageSize);
        ulong physical = Kernel.AllocateContiguousPhysicalPagesForDma(pages);
        if (physical == 0) return -12;

        s_guard.Enter();
        int slot = FindFreeObject();
        if (slot < 0)
        {
            s_guard.Exit();
            Scrub(physical, length);
            return -24;
        }
        uint generation = NextGeneration();
        SecureObject* item = &s_objects[slot];
        *item = default;
        item->Used = 1;
        item->Type = SecureObjectType.SharedMemory;
        item->Generation = generation;
        item->OwnerProcessId = process->ProcessId;
        item->ReferenceCount = 1;
        item->PhysicalAddress = physical;
        item->Length = length;
        uint objectToken = EncodeObjectToken(slot, generation);
        s_guard.Exit();

        if (!MapIntoProcess(process, objectToken, rights, out int descriptor, out ulong address))
        {
            s_guard.Enter();
            item = ResolveObject(objectToken);
            if (item != null) *item = default;
            s_guard.Exit();
            Scrub(physical, length);
            return -24;
        }

        SecureSharedMemoryDescriptor result = default;
        result.Descriptor = descriptor;
        result.ObjectToken = objectToken;
        result.Address = address;
        result.Length = length;
        result.Rights = rights;
        result.Generation = generation;
        if (!UserMemoryAccess.CopyToUser(process, descriptorPointer, &result,
            (nuint)sizeof(SecureSharedMemoryDescriptor)))
        {
            UserDescriptorTable.Close(process, descriptor);
            return -14;
        }
        return descriptor;
    }

    internal static long Offer(UserProcess* process, int descriptor, int targetProcessId,
        ulong requestedRights, ulong offerPointer)
    {
        if (process == null || targetProcessId <= 0 || targetProcessId == process->ProcessId) return -22;
        if (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.SharedMemory) ||
            !ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc)) return -13;
        if (!UserAddressSpaceManager.IsMapped(process, offerPointer,
            (nuint)sizeof(SecureHandleOffer), true)) return -14;
        if (!UserDescriptorTable.TryGetCapability(process, descriptor, out uint objectToken,
            out ulong address, out ushort heldRights)) return -9;
        if ((requestedRights & ~0xFFFFUL) != 0) return -22;
        ushort rights = (ushort)requestedRights;
        ushort requiredMappingRights = (ushort)(SecureHandleRights.Read | SecureHandleRights.Map);
        if (rights == 0 || (rights & ~TransferableRightsMask) != 0 || (rights & ~heldRights) != 0) return -13;
        if ((rights & requiredMappingRights) != requiredMappingRights ||
            (heldRights & (ushort)SecureHandleRights.Transfer) == 0) return -13;
        UserProcess* target = ProtectedExecution.FindProcessById(targetProcessId);
        if (target == null || target->State == UserProcessState.Exited || target->State == UserProcessState.Faulted) return -3;
        if (!ChromiumSandboxManager.HasCapability(target, ProcessCapability.SharedMemory) ||
            !ChromiumSandboxManager.HasCapability(target, ProcessCapability.Ipc)) return -13;
        if (!CryptographicEntropy.Ready) return -5;

        EnsureStorage();
        CleanupExpired();
        ulong token;
        if (!CreateUniqueTransferToken(out token)) return -5;

        s_guard.Enter();
        SecureObject* item = ResolveObject(objectToken);
        int grant = FindFreeTransfer();
        if (item == null || grant < 0)
        {
            s_guard.Exit();
            return item == null ? -9 : -11;
        }
        item->ReferenceCount++;
        PendingTransfer* transfer = &s_transfers[grant];
        *transfer = default;
        transfer->Used = 1;
        transfer->Rights = rights;
        transfer->ObjectToken = objectToken;
        transfer->SourceProcessId = process->ProcessId;
        transfer->TargetProcessId = targetProcessId;
        transfer->Token = token;
        ulong now = Kernel.ClockTicks;
        transfer->ExpiresAtTick = now > ulong.MaxValue - TransferLifetimeTicks
            ? ulong.MaxValue : now + TransferLifetimeTicks;
        s_guard.Exit();

        SecureHandleOffer offer = default;
        offer.TransferToken = token;
        offer.TargetProcessId = targetProcessId;
        offer.Rights = rights;
        offer.ExpiresAtTick = now > ulong.MaxValue - TransferLifetimeTicks
            ? ulong.MaxValue : now + TransferLifetimeTicks;
        if (!UserMemoryAccess.CopyToUser(process, offerPointer, &offer, (nuint)sizeof(SecureHandleOffer)))
        {
            CancelTransfer(token, process->ProcessId, targetProcessId);
            return -14;
        }
        return 0;
    }

    internal static long Accept(UserProcess* process, ulong transferToken, ulong descriptorPointer)
    {
        if (process == null || transferToken == 0) return -22;
        if (!ChromiumSandboxManager.HasCapability(process, ProcessCapability.SharedMemory) ||
            !ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc)) return -13;
        if (!UserAddressSpaceManager.IsMapped(process, descriptorPointer,
            (nuint)sizeof(SecureSharedMemoryDescriptor), true)) return -14;
        EnsureStorage();
        CleanupExpired();
        uint objectToken = 0;
        uint expiredObjectToken = 0;
        ushort rights = 0;
        ulong length = 0;
        uint generation = 0;
        ulong now = Kernel.ClockTicks;

        // Consume the single-use grant atomically before mapping it. The grant's
        // reference is retained and becomes the accepted descriptor reference on
        // success; on failure it is explicitly released. This prevents replay and
        // avoids a cancellation race that could decrement the source descriptor.
        s_guard.Enter();
        for (int i = 0; i < MaximumPendingTransfers; i++)
        {
            PendingTransfer* transfer = &s_transfers[i];
            if (transfer->Used == 0 || transfer->Token != transferToken ||
                transfer->TargetProcessId != process->ProcessId) continue;
            if (transfer->ExpiresAtTick < now)
            {
                expiredObjectToken = transfer->ObjectToken;
                *transfer = default;
                break;
            }
            SecureObject* item = ResolveObject(transfer->ObjectToken);
            if (item != null)
            {
                objectToken = transfer->ObjectToken;
                rights = transfer->Rights;
                length = item->Length;
                generation = item->Generation;
                *transfer = default;
            }
            break;
        }
        s_guard.Exit();
        if (expiredObjectToken != 0) ReleaseObjectReference(expiredObjectToken);
        if (objectToken == 0) return -2;

        if (!MapIntoProcess(process, objectToken, rights, out int descriptor, out ulong address))
        {
            ReleaseObjectReference(objectToken);
            return -24;
        }

        SecureSharedMemoryDescriptor result = default;
        result.Descriptor = descriptor;
        result.ObjectToken = objectToken;
        result.Address = address;
        result.Length = length;
        result.Rights = rights;
        result.Generation = generation;
        if (!UserMemoryAccess.CopyToUser(process, descriptorPointer, &result,
            (nuint)sizeof(SecureSharedMemoryDescriptor)))
        {
            UserDescriptorTable.Close(process, descriptor);
            return -14;
        }
        return descriptor;
    }

    internal static bool TryDescribe(UserProcess* process, int descriptor, out uint objectToken,
        out ulong address, out ulong length, out ushort rights, out uint generation)
    {
        objectToken = 0;
        address = 0;
        length = 0;
        rights = 0;
        generation = 0;
        if (!UserDescriptorTable.TryGetCapability(process, descriptor, out objectToken,
            out address, out rights) || (rights & (ushort)SecureHandleRights.Inspect) == 0) return false;
        bool found = false;
        s_guard.Enter();
        SecureObject* item = ResolveObject(objectToken);
        if (item != null && item->Type == SecureObjectType.SharedMemory)
        {
            length = item->Length;
            generation = item->Generation;
            found = true;
        }
        s_guard.Exit();
        return found;
    }

    internal static long Describe(UserProcess* process, int descriptor, ulong descriptorPointer)
    {
        if (!TryDescribe(process, descriptor, out uint objectToken, out ulong address,
            out ulong length, out ushort rights, out uint generation)) return -9;
        SecureSharedMemoryDescriptor result = default;
        result.Descriptor = descriptor;
        result.ObjectToken = objectToken;
        result.Address = address;
        result.Length = length;
        result.Rights = rights;
        result.Generation = generation;
        return UserMemoryAccess.CopyToUser(process, descriptorPointer, &result,
            (nuint)sizeof(SecureSharedMemoryDescriptor)) ? 0 : -14;
    }

    internal static bool RetainForDescriptorTransfer(UserProcess* source, int descriptor,
        out uint objectToken, out ulong address, out ushort rights)
    {
        objectToken = 0;
        address = 0;
        rights = 0;
        if (source == null || !UserDescriptorTable.TryGetCapability(source, descriptor,
            out objectToken, out address, out rights)) return false;
        if ((rights & (ushort)SecureHandleRights.Transfer) == 0) return false;
        s_guard.Enter();
        SecureObject* item = ResolveObject(objectToken);
        if (item == null || item->ReferenceCount == uint.MaxValue)
        {
            s_guard.Exit();
            return false;
        }
        item->ReferenceCount++;
        s_guard.Exit();
        return true;
    }

    internal static bool InstallTransferredDescriptor(UserProcess* destination, int descriptor,
        uint objectToken, ulong preferredAddress, ushort rights)
    {
        if (destination == null || descriptor < 3 ||
            descriptor >= UserDescriptorTable.DescriptorCount) return false;
        s_guard.Enter();
        SecureObject* item = ResolveObject(objectToken);
        if (item == null)
        {
            s_guard.Exit();
            return false;
        }
        ulong physical = item->PhysicalAddress;
        ulong length = item->Length;
        s_guard.Exit();

        bool writable = (rights & (ushort)SecureHandleRights.Write) != 0;
        ulong address = preferredAddress;
        bool mappingPresent = address != 0 &&
            UserAddressSpaceManager.IsMapped(destination, address, (nuint)length, writable);
        if (!mappingPresent)
        {
            if (address == 0 || !UserAddressSpaceManager.IsRangeFree(destination, address, length))
                address = FindMappingAddress(destination, length);
            if (address == 0 || !UserAddressSpaceManager.MapPhysicalRange(destination,
                address, physical, length, writable)) return false;
        }
        int allocated = UserDescriptorTable.AllocateCapabilityAt(destination, descriptor,
            objectToken, address, rights);
        if (allocated < 0)
        {
            if (!mappingPresent) UserAddressSpaceManager.RevokeRange(destination, address, length, false);
            return false;
        }
        return true;
    }

    internal static void ReleaseTransferredDescriptor(uint objectToken)
    {
        if (objectToken != 0) ReleaseObjectReference(objectToken);
    }

    internal static bool CloneForFork(UserProcess* source, UserProcess* destination,
        int sourceDescriptor, int destinationDescriptor)
    {
        if (source == null || destination == null || destinationDescriptor < 3 ||
            destinationDescriptor >= UserDescriptorTable.DescriptorCount) return false;
        if (!TryDescribe(source, sourceDescriptor, out uint objectToken, out ulong sourceAddress,
            out ulong length, out ushort rights, out uint generation)) return false;
        _ = generation;
        s_guard.Enter();
        SecureObject* item = ResolveObject(objectToken);
        if (item == null || item->ReferenceCount == uint.MaxValue)
        {
            s_guard.Exit();
            return false;
        }
        item->ReferenceCount++;
        ulong physical = item->PhysicalAddress;
        s_guard.Exit();
        ulong address = sourceAddress;
        bool writable = (rights & (ushort)SecureHandleRights.Write) != 0;
        // Fork already clones non-owned shared mappings into the child address
        // space. Re-map only when this helper is used for a descriptor transfer
        // into an unrelated process.
        bool mappingPresent = address != 0 && length != 0 &&
            UserAddressSpaceManager.IsMapped(destination, address, (nuint)length, writable);
        if (!mappingPresent && !UserAddressSpaceManager.MapPhysicalRange(destination,
            address, physical, length, writable))
        {
            ReleaseObjectReference(objectToken);
            return false;
        }
        int descriptor = UserDescriptorTable.AllocateCapabilityAt(destination, destinationDescriptor,
            objectToken, address, rights);
        if (descriptor < 0)
        {
            if (!mappingPresent) UserAddressSpaceManager.RevokeRange(destination, address, length, false);
            ReleaseObjectReference(objectToken);
            return false;
        }
        return true;
    }

    internal static bool Close(UserProcess* process, uint objectToken, ulong address, ushort rights)
    {
        if (process == null) return false;
        EnsureStorage();
        if (!TryGetObjectLength(objectToken, out ulong length)) return false;
        if (address != 0 && length != 0) UserAddressSpaceManager.RevokeRange(process, address, length, false);
        ReleaseObjectReference(objectToken);
        return true;
    }

    internal static void ReleaseProcess(UserProcess* process)
    {
        if (process == null || process->ProcessId <= 0 || s_transfers == null) return;
        uint* released = stackalloc uint[MaximumPendingTransfers];
        int releasedCount = 0;
        s_guard.Enter();
        for (int i = 0; i < MaximumPendingTransfers; i++)
        {
            PendingTransfer* transfer = &s_transfers[i];
            if (transfer->Used == 0 || (transfer->SourceProcessId != process->ProcessId &&
                transfer->TargetProcessId != process->ProcessId)) continue;
            released[releasedCount++] = transfer->ObjectToken;
            *transfer = default;
        }
        s_guard.Exit();
        for (int i = 0; i < releasedCount; i++) ReleaseObjectReference(released[i]);
    }

    internal static void EnforceCapabilities(UserProcess* process)
    {
        if (process == null ||
            ChromiumSandboxManager.HasCapability(process, ProcessCapability.SharedMemory) &&
            ChromiumSandboxManager.HasCapability(process, ProcessCapability.Ipc)) return;
        for (int descriptor = 3; descriptor < UserDescriptorTable.DescriptorCount; descriptor++)
            if (UserDescriptorTable.GetType(process, descriptor) == UserDescriptorTable.CapabilityHandleFlag)
                UserDescriptorTable.Close(process, descriptor);
    }

    internal static bool IntersectsProcessMapping(UserProcess* process, ulong address, ulong length)
    {
        if (process == null || length == 0 || address + length < address) return false;
        ulong end = address + length;
        for (int descriptor = 3; descriptor < UserDescriptorTable.DescriptorCount; descriptor++)
        {
            if (!UserDescriptorTable.TryGetCapability(process, descriptor, out uint objectToken,
                out ulong mapping, out _)) continue;
            if (!TryGetObjectLength(objectToken, out ulong objectLength) || objectLength == 0 ||
                mapping + objectLength < mapping) continue;
            ulong objectEnd = mapping + objectLength;
            if (address < objectEnd && mapping < end) return true;
        }
        return false;
    }

    private static bool MapIntoProcess(UserProcess* process, uint objectToken, ushort rights,
        out int descriptor, out ulong address)
    {
        descriptor = -1;
        address = 0;
        ushort requiredMappingRights = (ushort)(SecureHandleRights.Read | SecureHandleRights.Map);
        if ((rights & requiredMappingRights) != requiredMappingRights) return false;
        s_guard.Enter();
        SecureObject* item = ResolveObject(objectToken);
        if (item == null)
        {
            s_guard.Exit();
            return false;
        }
        ulong physical = item->PhysicalAddress;
        ulong length = item->Length;
        s_guard.Exit();

        address = FindMappingAddress(process, length);
        if (address == 0) return false;
        bool writable = (rights & (ushort)SecureHandleRights.Write) != 0;
        if (!UserAddressSpaceManager.MapPhysicalRange(process, address, physical, length, writable)) return false;
        descriptor = UserDescriptorTable.AllocateCapability(process, objectToken, address, rights);
        if (descriptor < 0)
        {
            UserAddressSpaceManager.RevokeRange(process, address, length, false);
            return false;
        }
        return true;
    }

    private static ulong FindMappingAddress(UserProcess* process, ulong length)
    {
        ulong candidate = AlignUp(process->PosixMapCursor, PageSize);
        for (int attempt = 0; attempt < 128; attempt++)
        {
            if (candidate < UserPointerValidator.UserMinimum || candidate > UserPointerValidator.UserMaximum ||
                candidate + length < candidate || candidate + length > UserPointerValidator.UserMaximum) return 0;
            if (UserAddressSpaceManager.IsRangeFree(process, candidate, length))
            {
                process->PosixMapCursor = candidate + length + PageSize;
                return candidate;
            }
            candidate += length + PageSize;
        }
        return 0;
    }

    private static void CleanupExpired()
    {
        if (s_transfers == null) return;
        ulong now = Kernel.ClockTicks;
        uint* released = stackalloc uint[MaximumPendingTransfers];
        int releasedCount = 0;
        s_guard.Enter();
        for (int i = 0; i < MaximumPendingTransfers; i++)
        {
            PendingTransfer* transfer = &s_transfers[i];
            if (transfer->Used == 0 || transfer->ExpiresAtTick >= now) continue;
            released[releasedCount++] = transfer->ObjectToken;
            *transfer = default;
        }
        s_guard.Exit();
        for (int i = 0; i < releasedCount; i++) ReleaseObjectReference(released[i]);
    }

    private static void CancelTransfer(ulong token, int sourceProcessId, int targetProcessId)
    {
        uint objectToken = 0;
        s_guard.Enter();
        for (int i = 0; i < MaximumPendingTransfers; i++)
        {
            PendingTransfer* transfer = &s_transfers[i];
            if (transfer->Used == 0 || transfer->Token != token ||
                transfer->SourceProcessId != sourceProcessId || transfer->TargetProcessId != targetProcessId) continue;
            objectToken = transfer->ObjectToken;
            *transfer = default;
            break;
        }
        s_guard.Exit();
        if (objectToken != 0) ReleaseObjectReference(objectToken);
    }

    private static bool TryGetObjectLength(uint objectToken, out ulong length)
    {
        length = 0;
        s_guard.Enter();
        SecureObject* item = ResolveObject(objectToken);
        if (item != null) length = item->Length;
        s_guard.Exit();
        return length != 0;
    }

    private static void ReleaseObjectReference(uint objectToken)
    {
        ulong physical = 0;
        ulong length = 0;
        s_guard.Enter();
        SecureObject* item = ResolveObject(objectToken);
        if (item != null && item->ReferenceCount != 0)
        {
            item->ReferenceCount--;
            if (item->ReferenceCount == 0)
            {
                physical = item->PhysicalAddress;
                length = item->Length;
                *item = default;
            }
        }
        s_guard.Exit();
        if (physical != 0 && length != 0) Scrub(physical, length);
    }

    private static bool CreateUniqueTransferToken(out ulong token)
    {
        token = 0;
        for (int attempt = 0; attempt < 16; attempt++)
        {
            if (!CryptographicEntropy.TryGetUInt64(out token) || token == 0) continue;
            bool duplicate = false;
            s_guard.Enter();
            for (int i = 0; i < MaximumPendingTransfers; i++)
                if (s_transfers[i].Used != 0 && s_transfers[i].Token == token) { duplicate = true; break; }
            s_guard.Exit();
            if (!duplicate) return true;
        }
        token = 0;
        return false;
    }

    private static void EnsureStorage()
    {
        if (s_objects != null && s_transfers != null) return;
        s_guard.Enter();
        if (s_objects == null)
        {
            s_objects = (SecureObject*)Kernel.AllocateKernelMemory(
                (nuint)(MaximumObjects * sizeof(SecureObject)), 16);
            if (s_objects != null)
                for (int i = 0; i < MaximumObjects; i++) s_objects[i] = default;
        }
        if (s_transfers == null)
        {
            s_transfers = (PendingTransfer*)Kernel.AllocateKernelMemory(
                (nuint)(MaximumPendingTransfers * sizeof(PendingTransfer)), 16);
            if (s_transfers != null)
                for (int i = 0; i < MaximumPendingTransfers; i++) s_transfers[i] = default;
        }
        s_guard.Exit();
    }

    private static int FindFreeObject()
    {
        for (int i = 0; i < MaximumObjects; i++) if (s_objects[i].Used == 0) return i;
        return -1;
    }

    private static int FindFreeTransfer()
    {
        for (int i = 0; i < MaximumPendingTransfers; i++) if (s_transfers[i].Used == 0) return i;
        return -1;
    }

    private static SecureObject* ResolveObject(uint objectToken)
    {
        if (s_objects == null) return null;
        int index = (int)(objectToken & 0xFFU);
        uint generation = objectToken >> 8;
        if (index < 0 || index >= MaximumObjects) return null;
        SecureObject* item = &s_objects[index];
        return item->Used != 0 && item->Generation == generation ? item : null;
    }

    private static uint EncodeObjectToken(int index, uint generation) =>
        ((generation & 0x00FFFFFFU) << 8) | (uint)index;

    private static uint NextGeneration()
    {
        uint generation = s_nextGeneration & 0x00FFFFFFU;
        if (generation == 0) generation = 1;
        s_nextGeneration = (generation + 1U) & 0x00FFFFFFU;
        if (s_nextGeneration == 0) s_nextGeneration = 1;
        return generation;
    }

    private static ulong AlignUp(ulong value, ulong alignment)
    {
        ulong mask = alignment - 1;
        if (value > 0xFFFFFFFFFFFFFFFFUL - mask) return 0;
        return (value + mask) & ~mask;
    }

    private static void Scrub(ulong physicalAddress, ulong length)
    {
        if (physicalAddress == 0 || length == 0) return;
        byte* bytes = (byte*)physicalAddress;
        for (ulong i = 0; i < length; i++) bytes[i] = 0;
    }
}

internal static unsafe class StrictBrokerProtocol
{
    private const ushort ProtocolVersion = 1;

    internal static long Dispatch(UserProcess* process, ulong requestPointer, ulong responsePointer,
        ulong responseCapacity)
    {
        if (process == null || responseCapacity < (ulong)sizeof(BrokerResponse)) return -28;
        // Validate the response sink before performing any operation that can
        // transfer ownership or consume a single-use grant.
        if (!UserAddressSpaceManager.IsMapped(process, responsePointer,
            (nuint)sizeof(BrokerResponse), true)) return -14;
        BrokerRequest request;
        if (!UserMemoryAccess.CopyFromUser(process, &request, requestPointer, (nuint)sizeof(BrokerRequest))) return -14;
        if (request.Version != ProtocolVersion || request.StructureSize != (uint)sizeof(BrokerRequest) ||
            request.PayloadLength > 256 || request.Reserved != 0) return -22;
        if (request.SourceProcessId != 0 && request.SourceProcessId != process->ProcessId) return -13;
        if (request.TargetProcessId != 0 && ProtectedExecution.FindProcessById(request.TargetProcessId) == null) return -3;
        if (!IsRouteAllowed(process, request)) return -13;

        BrokerResponse response = default;
        response.Version = ProtocolVersion;
        response.StructureSize = (uint)sizeof(BrokerResponse);
        response.CorrelationId = request.CorrelationId;
        long result;
        switch (request.Operation)
        {
            case BrokerOperation.DescribeHandle:
                result = Describe(process, request.Descriptor, &response);
                break;
            case BrokerOperation.OfferHandle:
                result = Offer(process, request, &response);
                break;
            case BrokerOperation.AcceptHandle:
                result = Accept(process, request, &response);
                break;
            case BrokerOperation.QueryEntropy:
                response.ObjectToken = CryptographicEntropy.Ready ? 1UL : 0UL;
                response.Rights = CryptographicEntropy.HardwareRdseedAvailable ? 2U :
                    CryptographicEntropy.HardwareRdrandAvailable ? 1U : 0U;
                result = 0;
                break;
            case BrokerOperation.QueryThreadPolicy:
                response.ObjectToken = UserThreadContainment.NativeExecutionReady ? 1UL : 0UL;
                response.Rights = process->ThreadLimit;
                response.Length = process->LiveThreadCount;
                result = 0;
                break;
            default:
                result = -38;
                break;
        }
        response.Result = result;
        response.StatusClass = result < 0 ? (ushort)1 : (ushort)0;
        return UserMemoryAccess.CopyToUser(process, responsePointer, &response, (nuint)sizeof(BrokerResponse))
            ? result : -14;
    }

    private static long Describe(UserProcess* process, int descriptor, BrokerResponse* response)
    {
        // Descriptor ownership and rights are resolved from the caller's table;
        // request fields cannot nominate a different source process.
        if (!SecureHandleManager.TryDescribe(process, descriptor, out uint objectToken,
            out ulong mapping, out ulong length, out ushort rights, out uint generation)) return -9;
        response->ObjectToken = objectToken;
        response->Address = mapping;
        response->Length = length;
        response->Rights = rights;
        response->Reserved = generation;
        return 0;
    }

    private static long Offer(UserProcess* process, BrokerRequest request, BrokerResponse* response)
    {
        SecureHandleOffer offer = default;
        if (!UserDescriptorTable.TryGetCapability(process, request.Descriptor, out uint objectToken,
            out ulong mapping, out ushort heldRights)) return -9;
        ushort requested = (ushort)request.Rights;
        if (requested == 0 || (requested & ~heldRights) != 0 ||
            (heldRights & (ushort)SecureHandleRights.Transfer) == 0) return -13;
        // The canonical offer syscall performs the state transition and writes a
        // user result. The broker protocol therefore requires the caller to
        // provide a writable payload buffer for the offer result.
        if (request.PayloadPointer == 0 || request.PayloadLength < (uint)sizeof(SecureHandleOffer)) return -22;
        long result = SecureHandleManager.Offer(process, request.Descriptor, request.TargetProcessId,
            request.Rights, request.PayloadPointer);
        if (result == 0 && UserMemoryAccess.CopyFromUser(process, &offer, request.PayloadPointer,
            (nuint)sizeof(SecureHandleOffer)))
        {
            response->ObjectToken = objectToken;
            response->Address = mapping;
            response->Rights = offer.Rights;
            response->Length = offer.ExpiresAtTick;
        }
        return result;
    }

    private static long Accept(UserProcess* process, BrokerRequest request, BrokerResponse* response)
    {
        if (request.TransferToken == 0 || request.PayloadPointer == 0 ||
            request.PayloadLength < (uint)sizeof(SecureSharedMemoryDescriptor)) return -22;
        long result = SecureHandleManager.Accept(process, request.TransferToken, request.PayloadPointer);
        if (result < 0) return result;
        SecureSharedMemoryDescriptor description;
        if (!UserMemoryAccess.CopyFromUser(process, &description, request.PayloadPointer,
            (nuint)sizeof(SecureSharedMemoryDescriptor))) return -14;
        response->ObjectToken = description.ObjectToken;
        response->Address = description.Address;
        response->Length = description.Length;
        response->Rights = description.Rights;
        response->Reserved = description.Generation;
        return result;
    }

    private static bool IsRouteAllowed(UserProcess* source, BrokerRequest request)
    {
        if (request.Operation == BrokerOperation.QueryEntropy ||
            request.Operation == BrokerOperation.QueryThreadPolicy ||
            request.Operation == BrokerOperation.DescribeHandle ||
            request.Operation == BrokerOperation.AcceptHandle)
            return request.TargetProcessId == 0 || request.TargetProcessId == source->ProcessId;
        if (request.Operation != BrokerOperation.OfferHandle || request.TargetProcessId <= 0) return false;
        UserProcess* target = ProtectedExecution.FindProcessById(request.TargetProcessId);
        if (target == null || target->SandboxRole == ChromiumProcessRole.None) return false;
        ChromiumProcessRole sourceRole = source->SandboxRole;
        ChromiumProcessRole targetRole = target->SandboxRole;
        if (sourceRole == ChromiumProcessRole.Browser) return targetRole != ChromiumProcessRole.Browser;
        if (sourceRole == ChromiumProcessRole.Renderer) return targetRole == ChromiumProcessRole.Browser;
        if (sourceRole == ChromiumProcessRole.SecureShellService)
            return targetRole == ChromiumProcessRole.StorageService || targetRole == ChromiumProcessRole.Browser;
        if (sourceRole == ChromiumProcessRole.MediaService)
            return targetRole == ChromiumProcessRole.StorageService || targetRole == ChromiumProcessRole.Gpu ||
                targetRole == ChromiumProcessRole.Browser;
        if (sourceRole == ChromiumProcessRole.StorageService)
            return targetRole == ChromiumProcessRole.Browser || targetRole == ChromiumProcessRole.SecureShellService ||
                targetRole == ChromiumProcessRole.MediaService;
        if (IsUniversalServiceRole(sourceRole))
            return IsUniversalServiceRole(targetRole) || targetRole == ChromiumProcessRole.StorageService ||
                targetRole == ChromiumProcessRole.NetworkService || targetRole == ChromiumProcessRole.Browser;
        return targetRole == ChromiumProcessRole.Browser;
    }

    private static bool IsUniversalServiceRole(ChromiumProcessRole role)
    {
        return role == ChromiumProcessRole.LinuxApplication ||
            role == ChromiumProcessRole.NetworkDiscoveryService ||
            role == ChromiumProcessRole.FileSharingService ||
            role == ChromiumProcessRole.FileTransferService ||
            role == ChromiumProcessRole.PrintService ||
            role == ChromiumProcessRole.WindowsRuntimeService ||
            role == ChromiumProcessRole.MacRuntimeService ||
            role == ChromiumProcessRole.AndroidRuntimeService ||
            role == ChromiumProcessRole.DarwinRuntimeService ||
            role == ChromiumProcessRole.CompatibilityService ||
            role == ChromiumProcessRole.GraphicsRuntimeService ||
            role == ChromiumProcessRole.AudioRuntimeService ||
            role == ChromiumProcessRole.CameraRuntimeService ||
            role == ChromiumProcessRole.UsbRuntimeService ||
            role == ChromiumProcessRole.EnterpriseIdentityService;
    }
}
