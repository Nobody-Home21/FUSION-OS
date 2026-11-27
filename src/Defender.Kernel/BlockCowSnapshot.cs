using System;

// Experimental, opt-in raw-block copy-on-write snapshot backed by a DIFFERENT
// writable, flush-capable 512-byte-sector block device. Never use a mounted
// filesystem, ESP, or the source device as the backing store. Not a substitute
// for an authenticated filesystem snapshot, fsck or backup.
//
// A source sector's original contents are written and flushed to backing media
// before the source write is dispatched. A torn record fails closed on reopen.
// No allocation or filesystem writes occur in the write interception path.
// This engine must be armed while the source volume is quiescent, BEFORE it is
// exposed for writes; it cannot create a consistent snapshot of a live mount.
internal static unsafe class BlockCowSnapshot
{
    private const uint SuperMagic = 0x31534344U; // DCS1
    private const uint EntryMagic = 0x31454344U; // DCE1
    private const uint Format = 1;
    private const int SectorBytes = 512;
    internal const int MaxCapturedSectors = 2048;
    private static ulong* s_sectors;
    private static int s_source = -1;
    private static int s_backing = -1;
    private static int s_count;
    private static ulong s_sourceDeviceId;
    private static ulong s_backingDeviceId;
    private static bool s_active;
    private static bool s_faulted;
    private static KernelMutex s_mutex;

    internal static bool Active => s_active;
    internal static bool Faulted => s_faulted;
    internal static int Captured => s_count;
    internal static int SourceIndex => s_source;
    internal static int BackingIndex => s_backing;

    private static uint Read32(byte* p) => (uint)(p[0] | p[1] << 8 | p[2] << 16 | p[3] << 24);
    private static ulong Read64(byte* p) => (ulong)Read32(p) | ((ulong)Read32(p + 4) << 32);
    private static void Write32(byte* p, uint x)
    {
        for (int i = 0; i < 4; i++) p[i] = (byte)(x >> (8 * i));
    }
    private static void Write64(byte* p, ulong x)
    {
        for (int i = 0; i < 8; i++) p[i] = (byte)(x >> (8 * i));
    }
    private static void Zero(byte* p)
    {
        for (int i = 0; i < SectorBytes; i++) p[i] = 0;
    }
    private static bool IsEmpty(byte* p)
    {
        for (int i = 0; i < SectorBytes; i++) if (p[i] != 0) return false;
        return true;
    }
    private static bool SameDigest(byte* p, byte* q)
    {
        return DefenderCrypto.ConstantTimeEquals(p, q, 32);
    }
    private static void Digest(byte* data, byte* result, int length)
    {
        Sha256Context hash = default;
        DefenderCrypto.Sha256Initialize(&hash);
        DefenderCrypto.Sha256Update(&hash, data, length);
        DefenderCrypto.Sha256Finalize(&hash, result);
    }
    private static bool Eligible(int source, int backing, out BlockDeviceSnapshot src,
        out BlockDeviceSnapshot dest)
    {
        src = default; dest = default;
        if (source == backing || source < 0 || backing < 0) return false;
        // C# cannot take the address of an out parameter outside a fixed block.
        // Probe stack-owned snapshots and assign the validated results to the outs.
        BlockDeviceSnapshot sourceSnapshot = default;
        BlockDeviceSnapshot backingSnapshot = default;
        if (!BlockDeviceManager.GetSnapshot(source, &sourceSnapshot) ||
            !BlockDeviceManager.GetSnapshot(backing, &backingSnapshot)) return false;
        src = sourceSnapshot;
        dest = backingSnapshot;
        BlockDeviceCapabilities needed = BlockDeviceCapabilities.Read |
            BlockDeviceCapabilities.Write | BlockDeviceCapabilities.Flush;
        return src.State == BlockDeviceState.Active && dest.State == BlockDeviceState.Active &&
            src.DeviceId != dest.DeviceId && src.SectorSize == SectorBytes &&
            dest.SectorSize == SectorBytes && dest.CapacitySectors >= 2UL * MaxCapturedSectors + 2 &&
            (src.Capabilities & needed) == needed && (dest.Capabilities & needed) == needed;
    }
    private static bool EnsureIndex()
    {
        if(s_sectors != null) return true;
        s_sectors = (ulong*)Kernel.AllocateKernelMemory((nuint)(MaxCapturedSectors * sizeof(ulong)), 16);
        return s_sectors != null;
    }
    // Destructive: overwrites the backing device's snapshot metadata. This is
    // intentionally not connected to an end-user command without a volume
    // exclusivity controller and independent confirmation.
    internal static bool CreateForOfflineVolume(int source, int backing)
    {
        if (s_active) return false;
        if (!Eligible(source, backing, out BlockDeviceSnapshot src,
            out BlockDeviceSnapshot dest) || !EnsureIndex()) return false;
        byte* super = stackalloc byte[SectorBytes];
        byte* empty = stackalloc byte[SectorBytes];
        Zero(super);Zero(empty);
        Write32(super,SuperMagic);Write32(super + 4,Format);
        Write64(super + 8,src.DeviceId);Write64(super + 16,dest.DeviceId);
        Write64(super + 24,src.CapacitySectors);
        // Sentinel first. A failed metadata write must never arm snapshots.
        if (!BlockDeviceManager.WriteSnapshotBackingSector(backing,1,empty) ||
            !BlockDeviceManager.WriteSnapshotBackingSector(backing,0,super) ||
            !BlockDeviceManager.FlushDevice(backing)) return false;
        s_source=source;s_backing=backing;s_count=0;
        s_sourceDeviceId=src.DeviceId;s_backingDeviceId=dest.DeviceId;
        s_faulted=false;s_active=true;
        return true;
    }
    // Restore the exact original sector mapping after a reboot, with the same
    // independently validated source/backing device identities. On corruption,
    // refuse to arm rather than silently losing an original sector image.
    internal static bool OpenExistingOfflineVolume(int source, int backing)
    {
        if (s_active) return false;
        if (!Eligible(source,backing,out BlockDeviceSnapshot src,
            out BlockDeviceSnapshot dest) || !EnsureIndex()) return false;
        byte* super = stackalloc byte[SectorBytes];
        if (!BlockDeviceManager.ReadSector(backing,0,super) ||
            Read32(super)!=SuperMagic || Read32(super+4)!=Format ||
            Read64(super+8)!=src.DeviceId || Read64(super+16)!=dest.DeviceId ||
            Read64(super+24)!=src.CapacitySectors) return false;
        byte* header = stackalloc byte[SectorBytes];
        byte* data = stackalloc byte[SectorBytes];
        byte* digest = stackalloc byte[32];
        int count=0;
        for(; count < MaxCapturedSectors; count++)
        {
            ulong entryLba=1UL+2UL*(uint)count;
            if (!BlockDeviceManager.ReadSector(backing,entryLba,header)) return false;
            if (IsEmpty(header)) break;
            ulong sector=Read64(header+8);
            if(Read32(header)!=EntryMagic || Read32(header+4)!=(uint)count+1 ||
                sector>=src.CapacitySectors) return false;
            for(int i=0;i<count;i++) if(s_sectors[i]==sector) return false;
            if(!BlockDeviceManager.ReadSector(backing,entryLba+1,data)) return false;
            Digest(data,digest,SectorBytes);
            if(!SameDigest(digest,header+16)) return false;
            s_sectors[count]=sector;
        }
        if(count==MaxCapturedSectors) return false; // no free sentinel or log space
        s_source=source;s_backing=backing;s_count=count;
        s_sourceDeviceId=src.DeviceId;s_backingDeviceId=dest.DeviceId;
        s_faulted=false;s_active=true;
        return true;
    }
    internal static bool IsReservedBacking(int index) => s_active && index==s_backing;
    internal static bool BeforeSourceWrite(int index, ulong sector)
    {
        if(!s_active || index!=s_source) return true;
        s_mutex.Acquire();
        if(s_faulted) {s_mutex.Release();return false;}
        // Hot unplug or index reuse must NEVER redirect a snapshot write to an
        // unrelated device. Treat changes as a hard fault requiring maintenance.
        BlockDeviceSnapshot src = default, back = default;
        if(!BlockDeviceManager.GetSnapshot(s_source,&src) ||
           !BlockDeviceManager.GetSnapshot(s_backing,&back) ||
           src.DeviceId != s_sourceDeviceId || back.DeviceId != s_backingDeviceId ||
           src.State != BlockDeviceState.Active || back.State != BlockDeviceState.Active)
        {s_faulted=true;s_mutex.Release();return false;}
        for(int i=0;i<s_count;i++)
            if(s_sectors[i]==sector) {s_mutex.Release();return true;}
        if(s_count>=MaxCapturedSectors-1) {s_faulted=true;s_mutex.Release();return false;}
        byte* original=stackalloc byte[SectorBytes];
        byte* header=stackalloc byte[SectorBytes];
        byte* sentinel=stackalloc byte[SectorBytes];
        if(!BlockDeviceManager.ReadSector(s_source,sector,original))
        {s_faulted=true;s_mutex.Release();return false;}
        Zero(header);Zero(sentinel);
        ulong headerLba=1UL+2UL*(uint)s_count;
        Write32(header,EntryMagic);Write32(header+4,(uint)s_count+1);
        Write64(header+8,sector);
        Digest(original,header+16,SectorBytes);
        // 1. Erase next sentinel and persist it.
        // 2. Write original data and persist it.
        // 3. Commit record header and persist it, THEN permit source write.
        // A power cut before step 3 can leave an orphan backing sector but
        // must not permit a source change. Store fill or flush failure blocks
        // every further source write until explicit maintenance.
        bool saved=BlockDeviceManager.WriteSnapshotBackingSector(s_backing,headerLba+2,sentinel) &&
            BlockDeviceManager.FlushDevice(s_backing) &&
            BlockDeviceManager.WriteSnapshotBackingSector(s_backing,headerLba+1,original) &&
            BlockDeviceManager.FlushDevice(s_backing) &&
            BlockDeviceManager.WriteSnapshotBackingSector(s_backing,headerLba,header) &&
            BlockDeviceManager.FlushDevice(s_backing);
        if(saved) s_sectors[s_count++]=sector;
        else s_faulted=true;
        s_mutex.Release();
        return saved;
    }
    // Read a point-in-time sector. Caller must quiesce both source and backing
    // for an image-consistent read; no in-place mounted-volume restore is offered.
    internal static bool ReadOfflineSnapshotSector(ulong sector, byte* destination)
    {
        if(!s_active || s_faulted || destination==null) return false;
        s_mutex.Acquire();
        bool ok=false;
        for(int i=0;i<s_count;i++)
            if(s_sectors[i]==sector)
            {
                byte* header = stackalloc byte[SectorBytes];
                byte* digest = stackalloc byte[32];
                ok = BlockDeviceManager.ReadSector(s_backing,1UL+2UL*(uint)i,header) &&
                     BlockDeviceManager.ReadSector(s_backing,2UL+2UL*(uint)i,destination);
                if (ok) {Digest(destination,digest,SectorBytes);ok=SameDigest(digest,header+16);}
                if (!ok) s_faulted=true;
                s_mutex.Release();return ok;
            }
        ok=BlockDeviceManager.ReadSector(s_source,sector,destination);
        s_mutex.Release();return ok;
    }
    internal static bool Close()
    {
        if(!s_active) return true;
        s_mutex.Acquire();
        bool flushed=BlockDeviceManager.FlushDevice(s_source) && BlockDeviceManager.FlushDevice(s_backing);
        if(flushed) {s_active=false;s_source=-1;s_backing=-1;s_count=0;
            s_sourceDeviceId=0;s_backingDeviceId=0;s_faulted=false;}
        s_mutex.Release();
        return flushed;
    }
    internal static void PrintStatus()
    {
        Kernel.ConsoleWrite("Raw COW snapshot: ");
        Kernel.ConsoleWriteLine(!s_active ? "DISABLED" : s_faulted ? "FAULTED / WRITES BLOCKED" : "ARMED");
        Kernel.ConsoleWrite("Protected sectors: ");Kernel.ConsoleWriteUnsigned((ulong)s_count);
        Kernel.ConsoleWrite(" / ");Kernel.ConsoleWriteUnsigned(MaxCapturedSectors);Kernel.ConsoleWriteLine("");
        Kernel.ConsoleWriteLine("Requires distinct dedicated flush-capable 512-byte backup device and offline source quiescence.");
    }
}
