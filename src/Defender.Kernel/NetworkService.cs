using System;
using System.Runtime.InteropServices;

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DnsCacheEntry
{
    internal byte Used;
    internal byte Family;
    internal ushort NameLength;
    internal uint AddressV4;
    internal ulong ExpiresTick;
    internal fixed byte AddressV6[16];
    internal fixed byte Name[64];
}

/// <summary>
/// Bounded kernel-side service boundary shared by native and compatibility
/// personalities. It deliberately contains policy-neutral cache and interface
/// discovery only; protocol parsing remains in the packet stack and TLS remains
/// a future Ring-3 service.
/// </summary>
internal static unsafe class NetworkServiceRuntime
{
    private const int MaximumDnsEntries = 16;
    private const int MaximumNameBytes = 63;
    private static DnsCacheEntry* s_dnsEntries;
    private static ulong s_cacheHits;
    private static ulong s_cacheMisses;

    internal static bool Initialize()
    {
        s_dnsEntries = (DnsCacheEntry*)Kernel.AllocateKernelMemory(
            (nuint)(sizeof(DnsCacheEntry) * MaximumDnsEntries), 16);
        if (s_dnsEntries == null) return false;
        Zero((byte*)s_dnsEntries, (nuint)(sizeof(DnsCacheEntry) * MaximumDnsEntries));
        Kernel.ConsoleWriteLine("[NETSVC] Bounded DNS cache and Ring-3 network service ABI initialized.");
        return true;
    }

    internal static bool TryGetIpv4(byte* name, int length, out uint address)
    {
        address = 0;
        if (s_dnsEntries == null || name == null || length <= 0 || length > MaximumNameBytes)
            return false;
        ulong now = Kernel.ClockTicks;
        for (int index = 0; index < MaximumDnsEntries; index++)
        {
            DnsCacheEntry* entry = &s_dnsEntries[index];
            if (entry->Used == 0 || entry->Family != 4 || entry->NameLength != length) continue;
            if (now >= entry->ExpiresTick) { ZeroEntry(entry); continue; }
            { byte* stored = entry->Name; {
                bool equal = true;
                for (int offset = 0; offset < length; offset++)
                {
                    byte left = name[offset];
                    byte right = stored[offset];
                    if (left >= (byte)'A' && left <= (byte)'Z') left = (byte)(left + 32);
                    if (right >= (byte)'A' && right <= (byte)'Z') right = (byte)(right + 32);
                    if (left != right) { equal = false; break; }
                }
                if (!equal) continue;
            } }
            address = entry->AddressV4;
            entry->ExpiresTick = now + 30000;
            s_cacheHits++;
            return address != 0;
        }
        s_cacheMisses++;
        return false;
    }

    internal static void StoreIpv4(byte* name, int length, uint address, uint ttlSeconds)
    {
        if (s_dnsEntries == null || name == null || length <= 0 || length > MaximumNameBytes || address == 0)
            return;
        DnsCacheEntry* slot = null;
        ulong oldest = 0xFFFFFFFFFFFFFFFFUL;
        for (int index = 0; index < MaximumDnsEntries; index++)
        {
            DnsCacheEntry* entry = &s_dnsEntries[index];
            if (entry->Used == 0) { slot = entry; break; }
            if (entry->ExpiresTick < oldest) { oldest = entry->ExpiresTick; slot = entry; }
        }
        if (slot == null) return;
        ZeroEntry(slot);
        slot->Used = 1;
        slot->Family = 4;
        slot->NameLength = (ushort)length;
        slot->AddressV4 = address;
        ulong ttlTicks = ttlSeconds == 0 ? 6000UL : (ulong)ttlSeconds * 100UL;
        if (ttlTicks > 8640000UL) ttlTicks = 8640000UL;
        slot->ExpiresTick = Kernel.ClockTicks + ttlTicks;
        { byte* stored = slot->Name; for (int index = 0; index < length; index++) stored[index] = name[index]; }
    }

    internal static void FlushDnsCache()
    {
        if (s_dnsEntries != null)
            Zero((byte*)s_dnsEntries, (nuint)(sizeof(DnsCacheEntry) * MaximumDnsEntries));
    }

    internal static void PrintStatus()
    {
        int entries = 0;
        if (s_dnsEntries != null)
            for (int index = 0; index < MaximumDnsEntries; index++)
                if (s_dnsEntries[index].Used != 0 && Kernel.ClockTicks < s_dnsEntries[index].ExpiresTick) entries++;
        Kernel.ConsoleWrite("DNS cache entries: "); Kernel.ConsoleWriteUnsigned((ulong)entries);
        Kernel.ConsoleWrite(" hits: "); Kernel.ConsoleWriteUnsigned(s_cacheHits);
        Kernel.ConsoleWrite(" misses: "); Kernel.ConsoleWriteUnsigned(s_cacheMisses);
        Kernel.ConsoleWriteLine("");
    }

    private static void ZeroEntry(DnsCacheEntry* entry)
    {
        if (entry == null) return;
        Zero((byte*)entry, (nuint)sizeof(DnsCacheEntry));
    }

    private static void Zero(byte* pointer, nuint count)
    {
        for (nuint index = 0; index < count; index++) pointer[index] = 0;
    }
}

/// <summary>
/// Minimal service-oriented native ABI. Applications can resolve names and
/// query interface state without parsing DHCP, DNS, NDP, or routing data in
/// every process. The structures are fixed and versioned for ABI stability.
/// </summary>
internal static unsafe class UserNetworkServiceApi
{
    internal static long ResolveIpv4(UserProcess* process, ulong namePointer, ulong nameLength,
        ulong outputPointer)
    {
        if (process == null || namePointer == 0 || outputPointer == 0 || nameLength == 0 || nameLength > 63)
            return -22;
        byte* name = stackalloc byte[64];
        if (!UserMemoryAccess.CopyFromUser(process, name, namePointer, (nuint)nameLength)) return -14;
        uint address;
        if (!NetworkStack.ResolveName(name, (int)nameLength, out address, 300)) return -2;
        byte* result = stackalloc byte[8];
        result[0] = 1; // ABI version
        result[1] = 4; // IPv4
        result[2] = 0;
        result[3] = 0;
        result[4] = (byte)(address >> 24);
        result[5] = (byte)(address >> 16);
        result[6] = (byte)(address >> 8);
        result[7] = (byte)address;
        return UserMemoryAccess.CopyToUser(process, outputPointer, result, (nuint)8) ? 0 : -14;
    }

    internal static long GetInterfaceInfo(UserProcess* process, ulong outputPointer, ulong capacity)
    {
        if (process == null || outputPointer == 0 || capacity < 64) return -22;
        byte* result = stackalloc byte[64];
        for (int index = 0; index < 64; index++) result[index] = 0;
        result[0] = 1; // ABI version
        result[1] = NetworkStack.IsInitialized ? (byte)1 : (byte)0;
        result[2] = NetworkStack.IsConfigured ? (byte)1 : (byte)0;
        result[3] = Ipv6NetworkStack.IsInitialized ? (byte)1 : (byte)0;
        Write32(result + 4, NetworkStack.Address);
        Write32(result + 8, NetworkStack.Netmask);
        Write32(result + 12, NetworkStack.Gateway);
        Write32(result + 16, NetworkStack.DnsServer);
        result[20] = NetworkPolicyEngine.Ipv4ForwardingEnabled ? (byte)1 : (byte)0;
        result[21] = NetworkPolicyEngine.Ipv6ForwardingEnabled ? (byte)1 : (byte)0;
        Ipv6NetworkStack.CopyLinkLocal(result + 24);
        Ipv6NetworkStack.CopyGlobal(result + 40);
        return UserMemoryAccess.CopyToUser(process, outputPointer, result, (nuint)64) ? 64 : -14;
    }

    private static void Write32(byte* destination, uint value)
    {
        destination[0] = (byte)(value >> 24);
        destination[1] = (byte)(value >> 16);
        destination[2] = (byte)(value >> 8);
        destination[3] = (byte)value;
    }
}
