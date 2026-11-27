using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal struct DriverCatalogSnapshot
{
    internal uint Generation;
    internal uint RecordCount;
    internal byte ActiveSlot;
    internal byte PendingSlot;
    internal byte PreviousSlot;
    internal byte BootAttempts;
    internal byte MaximumBootAttempts;
    internal byte BootConfirmed;
    internal byte RollbackReason;
    internal byte Reserved;
}

internal static unsafe class DriverCatalogRuntime
{
    private const int StateBytes = 4096;
    private const int AuthenticationBytes = 32;
    private const int AuthenticatedBytes = StateBytes - AuthenticationBytes;
    private const int HeaderBytes = 64;
    private const int RecordBytes = 16;
    private const int MaximumRecords = (AuthenticatedBytes - HeaderBytes) / RecordBytes;
    private const uint Version = 1;
    private const string CopyZeroPath = "CONFIG/DRIVER0.BIN";
    private const string CopyOnePath = "CONFIG/DRIVER1.BIN";

    private static byte* s_state;
    private static byte* s_candidate;
    private static byte* s_key;
    private static byte s_activeCopy;
    private static bool s_ready;
    private static KernelMutex s_mutex;

    internal static bool Ready => s_ready;

    internal static bool Initialize()
    {
        if (s_ready) return true;
        if (!StorageStack.IsMounted || !StorageStack.IsWritable ||
            !BlockDeviceManager.PrimarySupportsFlush) return false;

        s_state = (byte*)Kernel.AllocateKernelMemory(StateBytes, 16);
        s_candidate = (byte*)Kernel.AllocateKernelMemory(StateBytes, 16);
        s_key = (byte*)Kernel.AllocateKernelMemory(AuthenticationBytes, 16);
        if (s_state == null || s_candidate == null || s_key == null)
        {
            ReleaseResources();
            return false;
        }
        Zero(s_state, StateBytes);
        Zero(s_candidate, StateBytes);
        Zero(s_key, AuthenticationBytes);

        byte* keyPath = stackalloc byte[32];
        int keyPathLength = PlatformText.Copy(keyPath, 32, "CONFIG/TRUSTKEY.BIN");
        if (!StorageStack.ReadFile(keyPath, keyPathLength, s_key, AuthenticationBytes,
            out int keyRead) || keyRead != AuthenticationBytes)
        {
            ReleaseResources();
            return false;
        }

        bool readZero = ReadCopy(CopyZeroPath, s_state);
        bool readOne = ReadCopy(CopyOnePath, s_candidate);
        bool zeroZero = readZero && IsAllZero(s_state, StateBytes);
        bool zeroOne = readOne && IsAllZero(s_candidate, StateBytes);
        bool validZero = readZero && !zeroZero && ValidateState(s_state);
        bool validOne = readOne && !zeroOne && ValidateState(s_candidate);

        if (zeroZero && zeroOne)
        {
            WriteInitialState(s_state);
            if (!PersistCopy(0, s_state) || !PersistCopy(1, s_state))
            {
                ReleaseResources();
                return false;
            }
            s_activeCopy = 0;
        }
        else if (validZero || validOne)
        {
            if (validOne && (!validZero || GenerationIsNewer(
                Read32(s_candidate + 12), Read32(s_state + 12))))
            {
                Copy(s_state, s_candidate, StateBytes);
                s_activeCopy = 1;
            }
            else
            {
                s_activeCopy = 0;
            }

            // Repair one invalid or missing mirror from the authenticated winner.
            if (!validZero) _ = PersistCopy(0, s_state);
            if (!validOne) _ = PersistCopy(1, s_state);
        }
        else
        {
            // Nonempty state without a valid HMAC is treated as tampered or
            // corrupt. Never overwrite both unauthenticated copies automatically.
            ReleaseResources();
            return false;
        }

        Zero(s_candidate, StateBytes);
        s_ready = true;
        return true;
    }

    internal static bool TryGetDriverState(ushort vendorId, ushort deviceId,
        out bool pending, out bool rollbackAvailable)
    {
        pending = false;
        rollbackAvailable = false;
        if (!s_ready) return false;
        s_mutex.Acquire();
        int record = FindRecord(vendorId, deviceId);
        if (record >= 0)
        {
            byte* entry = s_state + HeaderBytes + record * RecordBytes;
            pending = (entry[4] & 1) != 0;
            rollbackAvailable = (entry[4] & 2) != 0;
        }
        s_mutex.Release();
        return record >= 0;
    }

    internal static bool Stage(ushort vendorId, ushort deviceId)
    {
        if (!s_ready) return false;
        s_mutex.Acquire();
        BeginMutation();
        int record = FindRecord(vendorId, deviceId);
        if (record < 0) record = AddRecord(vendorId, deviceId);
        bool result = false;
        if (record >= 0)
        {
            byte* entry = s_state + HeaderBytes + record * RecordBytes;
            entry[4] = 3;
            Write32(entry + 8, Read32(s_state + 12) + 1);
            IncrementGeneration();
            result = Persist();
        }
        if (!result) RestoreMutation();
        EndMutation();
        s_mutex.Release();
        return result;
    }

    internal static bool Rollback(ushort vendorId, ushort deviceId)
    {
        if (!s_ready) return false;
        s_mutex.Acquire();
        BeginMutation();
        int record = FindRecord(vendorId, deviceId);
        bool result = false;
        if (record >= 0)
        {
            byte* entry = s_state + HeaderBytes + record * RecordBytes;
            entry[4] = 0;
            IncrementGeneration();
            result = Persist();
        }
        if (!result) RestoreMutation();
        EndMutation();
        s_mutex.Release();
        return result;
    }

    internal static bool StageBootSlot(byte slot)
    {
        if (!s_ready || slot > 1) return false;
        s_mutex.Acquire();
        byte active = s_state[20];
        if (slot == active)
        {
            s_mutex.Release();
            return false;
        }
        BeginMutation();
        s_state[22] = active;
        s_state[21] = slot;
        s_state[23] = 0;
        s_state[25] = 0;
        s_state[26] = 0;
        IncrementGeneration();
        bool result = Persist();
        if (!result) RestoreMutation();
        EndMutation();
        s_mutex.Release();
        return result;
    }

    internal static bool ConfirmBootHealthy()
    {
        if (!s_ready) return false;
        s_mutex.Acquire();
        BeginMutation();
        if (s_state[21] <= 1) s_state[20] = s_state[21];
        s_state[21] = 0xFF;
        s_state[22] = s_state[20];
        s_state[23] = 0;
        s_state[25] = 1;
        s_state[26] = 0;
        IncrementGeneration();
        bool result = Persist();
        if (!result) RestoreMutation();
        EndMutation();
        s_mutex.Release();
        return result;
    }

    internal static bool GetSnapshot(out DriverCatalogSnapshot snapshot)
    {
        snapshot = default;
        if (!s_ready) return false;
        s_mutex.Acquire();
        snapshot.Generation = Read32(s_state + 12);
        snapshot.RecordCount = Read32(s_state + 16);
        snapshot.ActiveSlot = s_state[20];
        snapshot.PendingSlot = s_state[21];
        snapshot.PreviousSlot = s_state[22];
        snapshot.BootAttempts = s_state[23];
        snapshot.MaximumBootAttempts = s_state[24];
        snapshot.BootConfirmed = s_state[25];
        snapshot.RollbackReason = s_state[26];
        snapshot.Reserved = s_activeCopy;
        s_mutex.Release();
        return true;
    }

    private static bool ReadCopy(string pathText, byte* destination)
    {
        byte* path = stackalloc byte[32];
        int length = PlatformText.Copy(path, 32, pathText);
        Zero(destination, StateBytes);
        return StorageStack.ReadFile(path, length, destination, StateBytes, out int read) &&
            read == StateBytes;
    }

    private static void WriteInitialState(byte* state)
    {
        Zero(state, StateBytes);
        WriteMagic(state);
        Write32(state + 8, Version);
        Write32(state + 12, 1);
        Write32(state + 16, 0);
        state[20] = 0;      // active slot A
        state[21] = 0xFF;   // no pending slot
        state[22] = 0;
        state[23] = 0;
        state[24] = 3;
        state[25] = 1;
    }

    private static void BeginMutation() => Copy(s_candidate, s_state, StateBytes);
    private static void RestoreMutation() => Copy(s_state, s_candidate, StateBytes);
    private static void EndMutation() => Zero(s_candidate, StateBytes);

    private static bool IsAllZero(byte* source, int length)
    {
        byte value = 0;
        for (int index = 0; index < length; index++) value |= source[index];
        return value == 0;
    }

    private static void ReleaseResources()
    {
        s_ready = false;
        if (s_state != null)
        {
            Zero(s_state, StateBytes);
            Kernel.FreeKernelMemory(s_state);
            s_state = null;
        }
        if (s_candidate != null)
        {
            Zero(s_candidate, StateBytes);
            Kernel.FreeKernelMemory(s_candidate);
            s_candidate = null;
        }
        if (s_key != null)
        {
            Zero(s_key, AuthenticationBytes);
            Kernel.FreeKernelMemory(s_key);
            s_key = null;
        }
    }

    private static int FindRecord(ushort vendorId, ushort deviceId)
    {
        uint count = Read32(s_state + 16);
        if (count > MaximumRecords) return -1;
        for (uint index = 0; index < count; index++)
        {
            byte* entry = s_state + HeaderBytes + index * RecordBytes;
            if (Read16(entry) == vendorId && Read16(entry + 2) == deviceId) return (int)index;
        }
        return -1;
    }

    private static int AddRecord(ushort vendorId, ushort deviceId)
    {
        uint count = Read32(s_state + 16);
        if (count >= MaximumRecords) return -1;
        byte* entry = s_state + HeaderBytes + count * RecordBytes;
        Zero(entry, RecordBytes);
        Write16(entry, vendorId);
        Write16(entry + 2, deviceId);
        Write32(s_state + 16, count + 1);
        return (int)count;
    }

    private static bool ValidateState(byte* state)
    {
        if (!MagicMatches(state) || Read32(state + 8) != Version ||
            Read32(state + 16) > MaximumRecords) return false;
        byte* expected = stackalloc byte[AuthenticationBytes];
        ComputeAuthentication(state, expected);
        return DefenderCrypto.ConstantTimeEquals(expected, state + AuthenticatedBytes,
            AuthenticationBytes);
    }

    private static bool Persist()
    {
        byte target = s_activeCopy == 0 ? (byte)1 : (byte)0;
        if (!PersistCopy(target, s_state))
        {
            // Once a catalog write cannot be durably completed, further update
            // staging is disabled until reboot and mirror selection.
            s_ready = false;
            return false;
        }
        s_activeCopy = target;
        return true;
    }

    private static bool PersistCopy(byte copy, byte* state)
    {
        ComputeAuthentication(state, state + AuthenticatedBytes);
        byte* path = stackalloc byte[32];
        int length = PlatformText.Copy(path, 32, copy == 0 ? CopyZeroPath : CopyOnePath);
        return StorageStack.WriteExistingFile(path, length, state, StateBytes) &&
            BlockDeviceManager.FlushPrimary();
    }

    private static void ComputeAuthentication(byte* state, byte* digest)
    {
        byte* outerPad = stackalloc byte[64];
        Sha256Context hmac = default;
        DefenderCrypto.HmacSha256Initialize(&hmac, s_key, AuthenticationBytes, outerPad);
        DefenderCrypto.Sha256Update(&hmac, state, AuthenticatedBytes);
        DefenderCrypto.HmacSha256Finalize(&hmac, outerPad, digest);
    }

    private static void IncrementGeneration()
    {
        uint value = Read32(s_state + 12);
        Write32(s_state + 12, value == uint.MaxValue ? 1U : value + 1U);
    }

    private static bool GenerationIsNewer(uint candidate, uint current) =>
        unchecked((int)(candidate - current)) > 0;

    private static void WriteMagic(byte* state)
    {
        state[0] = (byte)'D'; state[1] = (byte)'R'; state[2] = (byte)'V';
        state[3] = (byte)'S'; state[4] = (byte)'T'; state[5] = (byte)'0';
        state[6] = (byte)'3'; state[7] = (byte)'9';
    }

    private static bool MagicMatches(byte* state) =>
        state[0] == (byte)'D' && state[1] == (byte)'R' && state[2] == (byte)'V' &&
        state[3] == (byte)'S' && state[4] == (byte)'T' && state[5] == (byte)'0' &&
        state[6] == (byte)'3' && state[7] == (byte)'9';

    private static ushort Read16(byte* p) => (ushort)(p[0] | (p[1] << 8));
    private static uint Read32(byte* p) => (uint)(p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24));
    private static void Write16(byte* p, ushort value) { p[0]=(byte)value; p[1]=(byte)(value>>8); }
    private static void Write32(byte* p, uint value)
    { p[0]=(byte)value; p[1]=(byte)(value>>8); p[2]=(byte)(value>>16); p[3]=(byte)(value>>24); }
    private static void Zero(byte* p, int length) { for (int i=0;i<length;i++) p[i]=0; }
    private static void Copy(byte* destination, byte* source, int length)
    { for (int i=0;i<length;i++) destination[i]=source[i]; }
}
