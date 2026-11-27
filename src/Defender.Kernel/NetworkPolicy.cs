using System;
using System.Runtime.InteropServices;

internal enum NetworkProtocolFamily : byte
{
    Any = 0,
    IPv4 = 4,
    IPv6 = 6
}

internal enum FirewallTable : byte
{
    Filter = 0,
    Nat = 1,
    Mangle = 2
}

internal enum FirewallChain : byte
{
    Input = 0,
    Forward = 1,
    Output = 2,
    PreRouting = 3,
    PostRouting = 4
}

internal enum FirewallAction : byte
{
    Accept = 0,
    Drop = 1,
    Reject = 2,
    Log = 3,
    Dnat = 4,
    Snat = 5,
    Masquerade = 6,
    Mark = 7
}

internal enum ConnectionStateMask : byte
{
    None = 0,
    New = 1,
    Established = 2,
    Related = 4,
    Invalid = 8,
    Any = 15
}

internal enum FirewallVerdict : byte
{
    Accept,
    Drop,
    Reject
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct NetworkPacketContext
{
    internal NetworkProtocolFamily Family;
    internal FirewallChain Chain;
    internal byte Protocol;
    internal byte TcpFlags;
    internal uint SourceAddress;
    internal uint DestinationAddress;
    internal ushort SourcePort;
    internal ushort DestinationPort;
    internal int OwnerProcessId;
    internal byte OwnerPersonality;
    internal byte IncomingInterface;
    internal byte OutgoingInterface;
    internal byte IsFragment;
    internal int PacketLength;
    internal uint Mark;
    internal ConnectionStateMask State;
    internal fixed byte SourceAddressV6[16];
    internal fixed byte DestinationAddressV6[16];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct FirewallRule
{
    internal byte Used;
    internal FirewallTable Table;
    internal FirewallChain Chain;
    internal NetworkProtocolFamily Family;
    internal byte Protocol;
    internal FirewallAction Action;
    internal ConnectionStateMask StateMask;
    internal byte InInterface;
    internal byte OutInterface;
    internal byte TcpFlagsMask;
    internal byte TcpFlagsValue;
    internal byte LogEnabled;
    internal byte Reserved;
    internal int OwnerProcessId;
    internal uint SourceAddress;
    internal uint SourceMask;
    internal uint DestinationAddress;
    internal uint DestinationMask;
    internal ushort SourcePortStart;
    internal ushort SourcePortEnd;
    internal ushort DestinationPortStart;
    internal ushort DestinationPortEnd;
    internal uint NatAddress;
    internal ushort NatPort;
    internal ushort ReservedNat;
    internal uint SetMark;
    internal ulong Packets;
    internal ulong Bytes;
    internal fixed byte SourceAddressV6[16];
    internal fixed byte SourceMaskV6[16];
    internal fixed byte DestinationAddressV6[16];
    internal fixed byte DestinationMaskV6[16];
    internal fixed byte NatAddressV6[16];
    internal fixed byte LogPrefix[24];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct NetworkRouteEntry
{
    internal byte Used;
    internal NetworkProtocolFamily Family;
    internal byte PrefixLength;
    internal byte InterfaceIndex;
    internal uint Destination;
    internal uint Gateway;
    internal uint Metric;
    internal uint Flags;
    internal fixed byte DestinationV6[16];
    internal fixed byte GatewayV6[16];
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct ConnectionTrackingEntry
{
    internal byte Used;
    internal NetworkProtocolFamily Family;
    internal byte Protocol;
    internal ConnectionStateMask State;
    internal uint SourceAddress;
    internal uint DestinationAddress;
    internal ushort SourcePort;
    internal ushort DestinationPort;
    internal uint TranslatedSourceAddress;
    internal uint TranslatedDestinationAddress;
    internal ushort TranslatedSourcePort;
    internal ushort TranslatedDestinationPort;
    internal ulong LastSeenTick;
    internal ulong ExpiresTick;
    internal uint Mark;
    internal byte SeenReply;
    internal byte TcpState;
    internal ushort Reserved;
    internal fixed byte SourceAddressV6[16];
    internal fixed byte DestinationAddressV6[16];
    internal fixed byte TranslatedSourceAddressV6[16];
    internal fixed byte TranslatedDestinationAddressV6[16];
}

internal static unsafe class Ipv6AddressUtility
{
    internal static void Clear(byte* address)
    {
        if (address == null) return;
        for (int index = 0; index < 16; index++) address[index] = 0;
    }

    internal static void Copy(byte* destination, byte* source)
    {
        if (destination == null || source == null) return;
        for (int index = 0; index < 16; index++) destination[index] = source[index];
    }

    internal static bool Equals(byte* left, byte* right)
    {
        if (left == null || right == null) return false;
        byte difference = 0;
        for (int index = 0; index < 16; index++) difference |= (byte)(left[index] ^ right[index]);
        return difference == 0;
    }

    internal static bool IsZero(byte* address)
    {
        if (address == null) return true;
        byte value = 0;
        for (int index = 0; index < 16; index++) value |= address[index];
        return value == 0;
    }

    internal static bool IsMulticast(byte* address) => address != null && address[0] == 0xFF;

    internal static bool IsLinkLocal(byte* address) =>
        address != null && address[0] == 0xFE && (address[1] & 0xC0) == 0x80;

    internal static bool PrefixMatches(byte* address, byte* prefix, byte prefixLength)
    {
        if (address == null || prefix == null || prefixLength > 128) return false;
        int wholeBytes = prefixLength >> 3;
        int remaining = prefixLength & 7;
        for (int index = 0; index < wholeBytes; index++)
            if (address[index] != prefix[index]) return false;
        if (remaining == 0) return true;
        byte mask = (byte)(0xFF << (8 - remaining));
        return (address[wholeBytes] & mask) == (prefix[wholeBytes] & mask);
    }

    internal static bool TryParse(byte* text, int length, byte* address)
    {
        Clear(address);
        if (text == null || address == null || length <= 0 || length > 63) return false;
        ushort* groups = stackalloc ushort[8];
        for (int index = 0; index < 8; index++) groups[index] = 0;
        int groupCount = 0;
        int compression = -1;
        int position = 0;
        if (length >= 2 && text[0] == (byte)':' && text[1] == (byte)':')
        {
            compression = 0;
            position = 2;
            if (position == length) return true;
        }
        while (position < length)
        {
            if (groupCount >= 8) return false;
            if (text[position] == (byte)':')
            {
                if (compression >= 0 || position + 1 >= length || text[position + 1] != (byte)':') return false;
                compression = groupCount;
                position += 2;
                if (position == length) break;
                continue;
            }
            uint value = 0;
            int digits = 0;
            while (position < length && text[position] != (byte)':')
            {
                int digit = HexValue(text[position]);
                if (digit < 0 || digits >= 4) return false;
                value = (value << 4) | (uint)digit;
                digits++;
                position++;
            }
            if (digits == 0) return false;
            groups[groupCount++] = (ushort)value;
            if (position < length)
            {
                position++;
                if (position == length) return false;
                if (text[position] == (byte)':')
                {
                    if (compression >= 0) return false;
                    compression = groupCount;
                    position++;
                    if (position == length) break;
                }
            }
        }
        if (compression < 0 && groupCount != 8) return false;
        if (compression >= 0)
        {
            int omitted = 8 - groupCount;
            if (omitted <= 0) return false;
            for (int index = groupCount - 1; index >= compression; index--)
                groups[index + omitted] = groups[index];
            for (int index = 0; index < omitted; index++) groups[compression + index] = 0;
            groupCount = 8;
        }
        for (int index = 0; index < 8; index++)
        {
            address[index * 2] = (byte)(groups[index] >> 8);
            address[index * 2 + 1] = (byte)groups[index];
        }
        return true;
    }

    internal static bool TryParsePrefix(byte* text, int length, byte* address, out byte prefixLength)
    {
        prefixLength = 128;
        int slash = -1;
        for (int index = 0; index < length; index++)
            if (text[index] == (byte)'/') { slash = index; break; }
        int addressLength = slash < 0 ? length : slash;
        if (!TryParse(text, addressLength, address)) return false;
        if (slash < 0) return true;
        uint value = 0;
        if (slash + 1 >= length) return false;
        for (int index = slash + 1; index < length; index++)
        {
            byte character = text[index];
            if (character < (byte)'0' || character > (byte)'9') return false;
            value = value * 10 + (uint)(character - (byte)'0');
            if (value > 128) return false;
        }
        prefixLength = (byte)value;
        return true;
    }

    internal static int Format(byte* address, byte* destination, int capacity)
    {
        if (destination == null || capacity <= 0) return 0;
        if (address == null)
        {
            if (capacity > 0) destination[0] = (byte)':';
            if (capacity > 1) destination[1] = (byte)':';
            return capacity > 1 ? 2 : 1;
        }
        int bestStart = -1;
        int bestLength = 0;
        for (int start = 0; start < 8;)
        {
            if (Read16(address + start * 2) != 0) { start++; continue; }
            int end = start;
            while (end < 8 && Read16(address + end * 2) == 0) end++;
            int count = end - start;
            if (count > bestLength && count >= 2) { bestStart = start; bestLength = count; }
            start = end;
        }
        int position = 0;
        bool emitted = false;
        for (int index = 0; index < 8; index++)
        {
            if (index == bestStart)
            {
                if (position < capacity) destination[position++] = (byte)':';
                if (position < capacity) destination[position++] = (byte)':';
                emitted = true;
                index += bestLength - 1;
                continue;
            }
            if ((emitted && index != bestStart + bestLength) || (!emitted && index > 0))
                if (position < capacity) destination[position++] = (byte)':';
            AppendHex16(destination, capacity, ref position, Read16(address + index * 2));
            emitted = true;
        }
        if (!emitted)
        {
            if (position < capacity) destination[position++] = (byte)':';
            if (position < capacity) destination[position++] = (byte)':';
        }
        return position;
    }

    internal static void Print(byte* address)
    {
        if (address == null) { Kernel.ConsoleWrite("::"); return; }
        int bestStart = -1;
        int bestLength = 0;
        for (int start = 0; start < 8;)
        {
            if (Read16(address + start * 2) != 0) { start++; continue; }
            int end = start;
            while (end < 8 && Read16(address + end * 2) == 0) end++;
            int count = end - start;
            if (count > bestLength && count >= 2) { bestStart = start; bestLength = count; }
            start = end;
        }
        bool emitted = false;
        for (int index = 0; index < 8; index++)
        {
            if (index == bestStart)
            {
                Kernel.ConsoleWrite("::");
                emitted = true;
                index += bestLength - 1;
                continue;
            }
            if (emitted && index != bestStart + bestLength) Kernel.ConsoleWrite(":");
            else if (!emitted && index > 0) Kernel.ConsoleWrite(":");
            PrintHex16(Read16(address + index * 2));
            emitted = true;
        }
        if (!emitted) Kernel.ConsoleWrite("::");
    }

    private static int HexValue(byte value)
    {
        if (value >= (byte)'0' && value <= (byte)'9') return value - (byte)'0';
        if (value >= (byte)'a' && value <= (byte)'f') return value - (byte)'a' + 10;
        if (value >= (byte)'A' && value <= (byte)'F') return value - (byte)'A' + 10;
        return -1;
    }

    private static ushort Read16(byte* value) => (ushort)((value[0] << 8) | value[1]);

    private static void AppendHex16(byte* destination, int capacity, ref int position, ushort value)
    {
        bool started = false;
        for (int shift = 12; shift >= 0; shift -= 4)
        {
            byte digit = (byte)((value >> shift) & 0x0F);
            if (!started && digit == 0 && shift != 0) continue;
            started = true;
            if (position < capacity)
                destination[position++] = (byte)(digit < 10 ? '0' + digit : 'a' + digit - 10);
        }
    }

    private static void PrintHex16(ushort value)
    {
        bool started = false;
        for (int shift = 12; shift >= 0; shift -= 4)
        {
            byte digit = (byte)((value >> shift) & 0x0F);
            if (!started && digit == 0 && shift != 0) continue;
            started = true;
            Kernel.ConsoleWriteCharacter((byte)(digit < 10 ? '0' + digit : 'a' + digit - 10));
        }
    }
}

internal static unsafe class NetworkPolicyEngine
{
    private const int MaximumRules = 128;
    private const int MaximumRoutes = 64;
    private const int MaximumConnections = 256;
    private const int RuleConfigCapacity = 65536;
    private const int RouteConfigCapacity = 16384;
    private const byte InterfaceAny = 0;
    private const byte InterfaceLoopback = 1;
    private const byte InterfaceEthernet0 = 2;
    private const byte ProtocolTcp = 6;
    private const byte ProtocolUdp = 17;
    private const byte ProtocolIcmp = 1;
    private const byte ProtocolIcmpV6 = 58;

    private static FirewallRule* s_rules;
    private static NetworkRouteEntry* s_routes;
    private static ConnectionTrackingEntry* s_connections;
    private static int s_ruleCount;
    private static int s_routeCount;
    private static FirewallAction s_inputPolicyV4;
    private static FirewallAction s_forwardPolicyV4;
    private static FirewallAction s_outputPolicyV4;
    private static FirewallAction s_inputPolicyV6;
    private static FirewallAction s_forwardPolicyV6;
    private static FirewallAction s_outputPolicyV6;
    private static bool s_ipv4Forwarding;
    private static bool s_ipv6Forwarding;
    private static uint s_interfaceAddress;
    private static uint s_interfaceMask;
    private static uint s_interfaceGateway;
    private static ulong s_acceptedPackets;
    private static ulong s_droppedPackets;
    private static ulong s_rejectedPackets;
    private static ulong s_forwardedPackets;
    private static KernelMutex s_mutex;
    private static bool s_loadingFirewall;
    private static bool s_loadingRoutes;

    internal static int FirewallRuleCount => s_ruleCount;
    internal static bool Ipv4ForwardingEnabled => s_ipv4Forwarding;
    internal static bool Ipv6ForwardingEnabled => s_ipv6Forwarding;
    internal static ulong AcceptedPackets => s_acceptedPackets;
    internal static ulong DroppedPackets => s_droppedPackets;
    internal static ulong RejectedPackets => s_rejectedPackets;
    internal static ulong ForwardedPackets => s_forwardedPackets;

    internal static bool Initialize()
    {
        nuint ruleBytes = (nuint)(sizeof(FirewallRule) * MaximumRules);
        nuint routeBytes = (nuint)(sizeof(NetworkRouteEntry) * MaximumRoutes);
        nuint connectionBytes = (nuint)(sizeof(ConnectionTrackingEntry) * MaximumConnections);
        s_rules = (FirewallRule*)Kernel.AllocateKernelMemory(ruleBytes, 16);
        s_routes = (NetworkRouteEntry*)Kernel.AllocateKernelMemory(routeBytes, 16);
        s_connections = (ConnectionTrackingEntry*)Kernel.AllocateKernelMemory(connectionBytes, 16);
        if (s_rules == null || s_routes == null || s_connections == null) return false;
        Zero((byte*)s_rules, ruleBytes);
        Zero((byte*)s_routes, routeBytes);
        Zero((byte*)s_connections, connectionBytes);
        ResetDefaults(false);
        LoadRoutes();
        LoadFirewall();
        Kernel.ConsoleWriteLine("[FW] Stateful IPv4/IPv6 filter, conntrack, NAT, and route policy initialized.");
        return true;
    }

    internal static void ConfigureIpv4Interface(uint address, uint mask, uint gateway)
    {
        s_interfaceAddress = address;
        s_interfaceMask = mask;
        s_interfaceGateway = gateway;
        RemoveAutomaticIpv4Routes();
        if (address != 0 && mask != 0)
            AddIpv4Route(address & mask, PrefixLengthFromMask(mask), 0, 0, InterfaceEthernet0, 1, true);
        if (gateway != 0)
            AddIpv4Route(0, 0, gateway, 100, InterfaceEthernet0, 1, true);
    }

    internal static FirewallVerdict Evaluate(NetworkPacketContext* context)
    {
        if (context == null) return FirewallVerdict.Drop;
        if (context->Chain == FirewallChain.PreRouting) ApplyReverseNat(context);
        context->State = ClassifyConnection(context);

        FirewallVerdict verdict = EvaluateTable(FirewallTable.Mangle, context);
        if (verdict == FirewallVerdict.Accept)
        {
            if (context->Chain == FirewallChain.PreRouting || context->Chain == FirewallChain.PostRouting)
                verdict = EvaluateTable(FirewallTable.Nat, context);
            else if (context->Chain == FirewallChain.Output)
            {
                verdict = EvaluateTable(FirewallTable.Nat, context);
                if (verdict == FirewallVerdict.Accept)
                {
                    verdict = EvaluateTable(FirewallTable.Filter, context);
                    if (verdict == FirewallVerdict.Accept) TrackAcceptedConnection(context);
                }
            }
            else
            {
                verdict = EvaluateTable(FirewallTable.Filter, context);
                if (verdict == FirewallVerdict.Accept) TrackAcceptedConnection(context);
            }
        }
        if (verdict == FirewallVerdict.Accept) s_acceptedPackets++;
        else if (verdict == FirewallVerdict.Reject) s_rejectedPackets++;
        else s_droppedPackets++;
        return verdict;
    }

    internal static bool EvaluatePreRouting(NetworkPacketContext* context) =>
        Evaluate(context) == FirewallVerdict.Accept;

    internal static bool EvaluateInput(NetworkPacketContext* context)
    {
        context->Chain = FirewallChain.Input;
        return Evaluate(context) == FirewallVerdict.Accept;
    }

    internal static bool EvaluateOutput(NetworkPacketContext* context)
    {
        context->Chain = FirewallChain.Output;
        if (Evaluate(context) != FirewallVerdict.Accept) return false;
        context->Chain = FirewallChain.PostRouting;
        return Evaluate(context) == FirewallVerdict.Accept;
    }

    internal static bool EvaluateForward(NetworkPacketContext* context)
    {
        if ((context->Family == NetworkProtocolFamily.IPv4 && !s_ipv4Forwarding) ||
            (context->Family == NetworkProtocolFamily.IPv6 && !s_ipv6Forwarding)) return false;
        context->Chain = FirewallChain.Forward;
        if (Evaluate(context) != FirewallVerdict.Accept) return false;
        context->Chain = FirewallChain.PostRouting;
        if (Evaluate(context) != FirewallVerdict.Accept) return false;
        s_forwardedPackets++;
        return true;
    }

    internal static void Tick()
    {
        if (s_connections == null) return;
        ulong now = Kernel.ClockTicks;
        for (int index = 0; index < MaximumConnections; index++)
        {
            ConnectionTrackingEntry* entry = &s_connections[index];
            if (entry->Used != 0 && now >= entry->ExpiresTick) ZeroConnection(entry);
        }
    }

    internal static bool TryResolveIpv4Route(uint destination, out uint nextHop, out byte interfaceIndex)
    {
        nextHop = 0;
        interfaceIndex = 0;
        if (destination == 0xFFFFFFFFU)
        {
            nextHop = destination;
            interfaceIndex = InterfaceEthernet0;
            return true;
        }
        int bestPrefix = -1;
        uint bestMetric = 0xFFFFFFFFU;
        NetworkRouteEntry* best = null;
        for (int index = 0; index < MaximumRoutes; index++)
        {
            NetworkRouteEntry* route = &s_routes[index];
            if (route->Used == 0 || route->Family != NetworkProtocolFamily.IPv4) continue;
            uint mask = MaskFromPrefix(route->PrefixLength);
            if ((destination & mask) != (route->Destination & mask)) continue;
            if (route->PrefixLength > bestPrefix ||
                (route->PrefixLength == bestPrefix && route->Metric < bestMetric))
            {
                best = route;
                bestPrefix = route->PrefixLength;
                bestMetric = route->Metric;
            }
        }
        if (best == null)
        {
            if (s_interfaceMask != 0 && (destination & s_interfaceMask) == (s_interfaceAddress & s_interfaceMask))
            {
                nextHop = destination;
                interfaceIndex = InterfaceEthernet0;
                return true;
            }
            if (s_interfaceGateway == 0) return false;
            nextHop = s_interfaceGateway;
            interfaceIndex = InterfaceEthernet0;
            return true;
        }
        nextHop = best->Gateway == 0 ? destination : best->Gateway;
        interfaceIndex = best->InterfaceIndex;
        return true;
    }

    internal static bool TryResolveIpv6Route(byte* destination, byte* nextHop, out byte interfaceIndex)
    {
        interfaceIndex = 0;
        if (destination == null || nextHop == null) return false;
        int bestPrefix = -1;
        uint bestMetric = 0xFFFFFFFFU;
        NetworkRouteEntry* best = null;
        for (int index = 0; index < MaximumRoutes; index++)
        {
            NetworkRouteEntry* route = &s_routes[index];
            if (route->Used == 0 || route->Family != NetworkProtocolFamily.IPv6) continue;
            { byte* prefix = route->DestinationV6; {
                if (!Ipv6AddressUtility.PrefixMatches(destination, prefix, route->PrefixLength)) continue;
            } }
            if (route->PrefixLength > bestPrefix ||
                (route->PrefixLength == bestPrefix && route->Metric < bestMetric))
            {
                best = route;
                bestPrefix = route->PrefixLength;
                bestMetric = route->Metric;
            }
        }
        if (best == null) return false;
        { byte* gateway = best->GatewayV6; {
            if (Ipv6AddressUtility.IsZero(gateway)) Ipv6AddressUtility.Copy(nextHop, destination);
            else Ipv6AddressUtility.Copy(nextHop, gateway);
        } }
        interfaceIndex = best->InterfaceIndex;
        return true;
    }

    internal static bool AddIpv4Route(uint destination, byte prefixLength, uint gateway,
        uint metric, byte interfaceIndex, uint flags, bool automatic)
    {
        if (prefixLength > 32 || interfaceIndex > InterfaceEthernet0) return false;
        s_mutex.Acquire();
        int slot = FindRouteSlot(NetworkProtocolFamily.IPv4, destination, prefixLength, gateway);
        if (slot < 0) slot = FreeRouteSlot();
        if (slot < 0) { s_mutex.Release(); return false; }
        NetworkRouteEntry* route = &s_routes[slot];
        ZeroRoute(route);
        route->Used = 1;
        route->Family = NetworkProtocolFamily.IPv4;
        route->PrefixLength = prefixLength;
        route->InterfaceIndex = interfaceIndex;
        route->Destination = destination & MaskFromPrefix(prefixLength);
        route->Gateway = gateway;
        route->Metric = metric;
        route->Flags = flags | (automatic ? 0x80000000U : 0U);
        RecountRoutes();
        s_mutex.Release();
        return true;
    }

    internal static bool AddIpv6Route(byte* destination, byte prefixLength, byte* gateway,
        uint metric, byte interfaceIndex, uint flags, bool automatic)
    {
        if (destination == null || prefixLength > 128 || interfaceIndex > InterfaceEthernet0) return false;
        s_mutex.Acquire();
        int slot = FindIpv6RouteSlot(destination, prefixLength, gateway);
        if (slot < 0) slot = FreeRouteSlot();
        if (slot < 0) { s_mutex.Release(); return false; }
        NetworkRouteEntry* route = &s_routes[slot];
        ZeroRoute(route);
        route->Used = 1;
        route->Family = NetworkProtocolFamily.IPv6;
        route->PrefixLength = prefixLength;
        route->InterfaceIndex = interfaceIndex;
        route->Metric = metric;
        route->Flags = flags | (automatic ? 0x80000000U : 0U);
        { byte* routeDestination = route->DestinationV6; Ipv6AddressUtility.Copy(routeDestination, destination); }
        if (gateway != null)
            { byte* routeGateway = route->GatewayV6; Ipv6AddressUtility.Copy(routeGateway, gateway); }
        RecountRoutes();
        s_mutex.Release();
        return true;
    }

    internal static bool DeleteIpv4Route(uint destination, byte prefixLength, uint gateway)
    {
        int slot = FindRouteSlot(NetworkProtocolFamily.IPv4, destination, prefixLength, gateway);
        if (slot < 0 || (s_routes[slot].Flags & 0x80000000U) != 0) return false;
        ZeroRoute(&s_routes[slot]);
        RecountRoutes();
        return SaveRoutes();
    }

    internal static bool DeleteIpv6Route(byte* destination, byte prefixLength, byte* gateway)
    {
        int slot = FindIpv6RouteSlot(destination, prefixLength, gateway);
        if (slot < 0 || (s_routes[slot].Flags & 0x80000000U) != 0) return false;
        ZeroRoute(&s_routes[slot]);
        RecountRoutes();
        return SaveRoutes();
    }

    internal static int CopyRouteSnapshots(NativeRouteInfo* destination, int capacity)
    {
        if (destination == null || capacity <= 0) return 0;
        int count = 0;
        s_mutex.Acquire();
        for (int index = 0; index < MaximumRoutes && count < capacity; index++)
        {
            NetworkRouteEntry* route = &s_routes[index];
            if (route->Used == 0) continue;
            NativeRouteInfo* snapshot = &destination[count++];
            *snapshot = default;
            snapshot->AbiVersion = 1;
            snapshot->Family = (byte)route->Family;
            snapshot->PrefixLength = route->PrefixLength;
            snapshot->InterfaceIndex = route->InterfaceIndex;
            snapshot->Destination = route->Destination;
            snapshot->Gateway = route->Gateway;
            snapshot->Metric = route->Metric;
            snapshot->Flags = route->Flags;
            { byte* source = route->DestinationV6; { byte* target = snapshot->DestinationV6; for (int n = 0; n < 16; n++) target[n] = source[n]; } }
            { byte* source = route->GatewayV6; { byte* target = snapshot->GatewayV6; for (int n = 0; n < 16; n++) target[n] = source[n]; } }
        }
        s_mutex.Release();
        return count;
    }

    internal static void PrintRoutes(bool ipv6)
    {
        Kernel.ConsoleWriteLine(ipv6 ? "IPv6 ROUTING TABLE" : "IPv4 ROUTING TABLE");
        Kernel.ConsoleWriteLine("PREFIX                         GATEWAY                        METRIC IFACE");
        for (int index = 0; index < MaximumRoutes; index++)
        {
            NetworkRouteEntry* route = &s_routes[index];
            if (route->Used == 0 || (ipv6 && route->Family != NetworkProtocolFamily.IPv6) ||
                (!ipv6 && route->Family != NetworkProtocolFamily.IPv4)) continue;
            if (ipv6)
            {
                { byte* destination = route->DestinationV6; Ipv6AddressUtility.Print(destination); }
                Kernel.ConsoleWrite("/"); Kernel.ConsoleWriteUnsigned(route->PrefixLength);
                Kernel.ConsoleWrite(" via ");
                { byte* gateway = route->GatewayV6; {
                    if (Ipv6AddressUtility.IsZero(gateway)) Kernel.ConsoleWrite("on-link");
                    else Ipv6AddressUtility.Print(gateway);
                } }
            }
            else
            {
                NetworkStack.PrintAddress(route->Destination);
                Kernel.ConsoleWrite("/"); Kernel.ConsoleWriteUnsigned(route->PrefixLength);
                Kernel.ConsoleWrite(" via ");
                if (route->Gateway == 0) Kernel.ConsoleWrite("on-link");
                else NetworkStack.PrintAddress(route->Gateway);
            }
            Kernel.ConsoleWrite(" metric "); Kernel.ConsoleWriteUnsigned(route->Metric);
            Kernel.ConsoleWrite(route->InterfaceIndex == InterfaceLoopback ? " lo" : " eth0");
            if ((route->Flags & 0x80000000U) != 0) Kernel.ConsoleWrite(" proto kernel");
            Kernel.ConsoleWriteLine("");
        }
    }

    internal static void PrintRules(bool ipv6, FirewallTable table)
    {
        NetworkProtocolFamily family = ipv6 ? NetworkProtocolFamily.IPv6 : NetworkProtocolFamily.IPv4;
        Kernel.ConsoleWrite("Chain INPUT (policy "); Kernel.ConsoleWrite(ActionName(GetPolicy(family, FirewallChain.Input))); Kernel.ConsoleWriteLine(")");
        PrintChain(FirewallChain.Input, ipv6, table);
        Kernel.ConsoleWrite("Chain FORWARD (policy "); Kernel.ConsoleWrite(ActionName(GetPolicy(family, FirewallChain.Forward))); Kernel.ConsoleWriteLine(")");
        PrintChain(FirewallChain.Forward, ipv6, table);
        Kernel.ConsoleWrite("Chain OUTPUT (policy "); Kernel.ConsoleWrite(ActionName(GetPolicy(family, FirewallChain.Output))); Kernel.ConsoleWriteLine(")");
        PrintChain(FirewallChain.Output, ipv6, table);
        if (table == FirewallTable.Nat)
        {
            Kernel.ConsoleWriteLine("Chain PREROUTING"); PrintChain(FirewallChain.PreRouting, ipv6, table);
            Kernel.ConsoleWriteLine("Chain POSTROUTING"); PrintChain(FirewallChain.PostRouting, ipv6, table);
        }
    }

    private static void PrintSelectedChain(NetworkProtocolFamily family, FirewallChain chain,
        FirewallTable table)
    {
        Kernel.ConsoleWrite("Chain "); Kernel.ConsoleWrite(ChainName(chain));
        if (chain == FirewallChain.Input || chain == FirewallChain.Forward || chain == FirewallChain.Output)
        {
            Kernel.ConsoleWrite(" (policy "); Kernel.ConsoleWrite(ActionName(GetPolicy(family, chain)));
            Kernel.ConsoleWrite(")");
        }
        Kernel.ConsoleWriteLine("");
        PrintChain(chain, family == NetworkProtocolFamily.IPv6, table);
    }

    internal static void PrintConnectionTracking()
    {
        Kernel.ConsoleWriteLine("FAMILY PROTO STATE SOURCE -> DESTINATION EXPIRES MARK");
        ulong now = Kernel.ClockTicks;
        for (int index = 0; index < MaximumConnections; index++)
        {
            ConnectionTrackingEntry* entry = &s_connections[index];
            if (entry->Used == 0) continue;
            Kernel.ConsoleWrite(entry->Family == NetworkProtocolFamily.IPv6 ? "ipv6 " : "ipv4 ");
            Kernel.ConsoleWrite(ProtocolName(entry->Protocol)); Kernel.ConsoleWrite(" ");
            Kernel.ConsoleWrite(StateName(entry->State)); Kernel.ConsoleWrite(" ");
            if (entry->Family == NetworkProtocolFamily.IPv4)
            {
                NetworkStack.PrintAddress(entry->SourceAddress); Kernel.ConsoleWrite(":");
                Kernel.ConsoleWriteUnsigned(entry->SourcePort); Kernel.ConsoleWrite(" -> ");
                NetworkStack.PrintAddress(entry->DestinationAddress); Kernel.ConsoleWrite(":");
                Kernel.ConsoleWriteUnsigned(entry->DestinationPort);
            }
            else
            {
                { byte* source = entry->SourceAddressV6; Ipv6AddressUtility.Print(source); }
                Kernel.ConsoleWrite(":"); Kernel.ConsoleWriteUnsigned(entry->SourcePort); Kernel.ConsoleWrite(" -> ");
                { byte* destination = entry->DestinationAddressV6; Ipv6AddressUtility.Print(destination); }
                Kernel.ConsoleWrite(":"); Kernel.ConsoleWriteUnsigned(entry->DestinationPort);
            }
            Kernel.ConsoleWrite(" expires ");
            Kernel.ConsoleWriteUnsigned(entry->ExpiresTick > now ? entry->ExpiresTick - now : 0);
            Kernel.ConsoleWrite(" mark 0x"); Kernel.ConsoleWriteHex(entry->Mark);
            Kernel.ConsoleWriteLine("");
        }
    }

    internal static void PrintStatus()
    {
        Kernel.ConsoleWriteLine("STATEFUL FIREWALL / ROUTER");
        Kernel.ConsoleWrite("IPv4 forwarding: "); Kernel.ConsoleWriteLine(s_ipv4Forwarding ? "enabled" : "disabled");
        Kernel.ConsoleWrite("IPv6 forwarding: "); Kernel.ConsoleWriteLine(s_ipv6Forwarding ? "enabled" : "disabled");
        Kernel.ConsoleWrite("Rules: "); Kernel.ConsoleWriteUnsigned((ulong)s_ruleCount); Kernel.ConsoleWriteLine("");
        Kernel.ConsoleWrite("Routes: "); Kernel.ConsoleWriteUnsigned((ulong)s_routeCount); Kernel.ConsoleWriteLine("");
        Kernel.ConsoleWrite("Accepted: "); Kernel.ConsoleWriteUnsigned(s_acceptedPackets);
        Kernel.ConsoleWrite(" dropped: "); Kernel.ConsoleWriteUnsigned(s_droppedPackets);
        Kernel.ConsoleWrite(" rejected: "); Kernel.ConsoleWriteUnsigned(s_rejectedPackets);
        Kernel.ConsoleWrite(" forwarded: "); Kernel.ConsoleWriteUnsigned(s_forwardedPackets);
        Kernel.ConsoleWriteLine("");
    }

    internal static bool IsReadOnlyIptablesCommand(byte* arguments, int length)
    {
        CommandToken* tokens = stackalloc CommandToken[48];
        int tokenCount = Tokenize(arguments, length, tokens, 48);
        bool list = false;
        for (int index = 0; index < tokenCount; index++)
        {
            CommandToken token = tokens[index];
            if (TokenEquals(token, "-L") || TokenEquals(token, "--list")) list = true;
            else if (TokenEquals(token, "-A") || TokenEquals(token, "--append") ||
                TokenEquals(token, "-I") || TokenEquals(token, "--insert") ||
                TokenEquals(token, "-D") || TokenEquals(token, "--delete") ||
                TokenEquals(token, "-F") || TokenEquals(token, "--flush") ||
                TokenEquals(token, "-Z") || TokenEquals(token, "--zero") ||
                TokenEquals(token, "-P")) return false;
        }
        return list;
    }

    internal static bool IsReadOnlyRouteCommand(byte* arguments, int length)
    {
        CommandToken* tokens = stackalloc CommandToken[2];
        int count = Tokenize(arguments, length, tokens, 2);
        return count == 0 || TokenEquals(tokens[0], "show") || TokenEquals(tokens[0], "list");
    }

    internal static bool IsReadOnlySysctlCommand(byte* arguments, int length)
    {
        CommandToken* tokens = stackalloc CommandToken[2];
        int count = Tokenize(arguments, length, tokens, 2);
        return count == 0 || (count == 1 && FindCharacter(tokens[0], (byte)'=') < 0);
    }

    internal static bool ExecuteIptables(byte* arguments, int length, bool ipv6)
    {
        CommandToken* tokens = stackalloc CommandToken[48];
        int tokenCount = Tokenize(arguments, length, tokens, 48);
        FirewallTable table = FirewallTable.Filter;
        FirewallChain chain = FirewallChain.Input;
        NetworkProtocolFamily family = ipv6 ? NetworkProtocolFamily.IPv6 : NetworkProtocolFamily.IPv4;
        bool append = false;
        bool insert = false;
        bool delete = false;
        bool flush = false;
        bool list = false;
        bool zeroCounters = false;
        bool setPolicy = false;
        bool chainSpecified = false;
        bool targetSpecified = false;
        int operationCount = 0;
        uint ruleNumber = 0;
        FirewallAction policy = FirewallAction.Accept;
        FirewallRule rule = default;
        rule.Used = 1;
        rule.Family = family;
        rule.StateMask = ConnectionStateMask.Any;
        rule.SourcePortEnd = 65535;
        rule.DestinationPortEnd = 65535;
        for (int index = 0; index < tokenCount; index++)
        {
            CommandToken token = tokens[index];
            if (TokenEquals(token, "-t") && index + 1 < tokenCount)
            {
                CommandToken value = tokens[++index];
                if (TokenEquals(value, "nat")) table = FirewallTable.Nat;
                else if (TokenEquals(value, "mangle")) table = FirewallTable.Mangle;
                else if (TokenEquals(value, "filter")) table = FirewallTable.Filter;
                else return CommandError("invalid table");
            }
            else if ((TokenEquals(token, "-A") || TokenEquals(token, "--append")) && index + 1 < tokenCount)
            {
                operationCount++;
                append = true;
                chainSpecified = true;
                if (!TryParseChain(tokens[++index], out chain)) return CommandError("invalid chain");
            }
            else if ((TokenEquals(token, "-I") || TokenEquals(token, "--insert")) && index + 1 < tokenCount)
            {
                operationCount++;
                insert = true;
                chainSpecified = true;
                ruleNumber = 1;
                if (!TryParseChain(tokens[++index], out chain)) return CommandError("invalid chain");
                if (index + 1 < tokenCount && TryParseUnsigned(tokens[index + 1], out uint parsedNumber))
                {
                    if (parsedNumber == 0) return CommandError("rule number starts at 1");
                    ruleNumber = parsedNumber;
                    index++;
                }
            }
            else if ((TokenEquals(token, "-D") || TokenEquals(token, "--delete")) && index + 2 < tokenCount)
            {
                operationCount++;
                delete = true;
                chainSpecified = true;
                if (!TryParseChain(tokens[++index], out chain) ||
                    !TryParseUnsigned(tokens[++index], out ruleNumber) || ruleNumber == 0)
                    return CommandError("delete requires CHAIN and rule number");
            }
            else if (TokenEquals(token, "-F") || TokenEquals(token, "--flush"))
            {
                operationCount++;
                flush = true;
                if (index + 1 < tokenCount && TryParseChain(tokens[index + 1], out FirewallChain parsed))
                { chain = parsed; chainSpecified = true; index++; }
            }
            else if (TokenEquals(token, "-Z") || TokenEquals(token, "--zero"))
            {
                operationCount++;
                zeroCounters = true;
                if (index + 1 < tokenCount && TryParseChain(tokens[index + 1], out FirewallChain parsed))
                { chain = parsed; chainSpecified = true; index++; }
            }
            else if (TokenEquals(token, "-L") || TokenEquals(token, "--list"))
            {
                operationCount++;
                list = true;
                if (index + 1 < tokenCount && TryParseChain(tokens[index + 1], out FirewallChain parsed))
                { chain = parsed; chainSpecified = true; index++; }
            }
            else if (TokenEquals(token, "-P") && index + 2 < tokenCount)
            {
                operationCount++;
                setPolicy = true;
                chainSpecified = true;
                if (!TryParseChain(tokens[++index], out chain) || !TryParseAction(tokens[++index], out policy))
                    return CommandError("invalid policy");
                if (policy != FirewallAction.Accept && policy != FirewallAction.Drop)
                    return CommandError("policy target must be ACCEPT or DROP");
            }
            else if (TokenEquals(token, "-p") && index + 1 < tokenCount)
            {
                if (!TryParseProtocol(tokens[++index], out rule.Protocol)) return CommandError("invalid protocol");
            }
            else if (TokenEquals(token, "-s") && index + 1 < tokenCount)
            {
                if (ipv6)
                {
                    { byte* address = rule.SourceAddressV6; { byte* mask = rule.SourceMaskV6; {
                        if (!TryParseIpv6RulePrefix(tokens[++index], address, mask)) return CommandError("invalid IPv6 source");
                    } } }
                }
                else if (!TryParseIpv4RulePrefix(tokens[++index], out rule.SourceAddress, out rule.SourceMask))
                    return CommandError("invalid IPv4 source");
            }
            else if (TokenEquals(token, "-d") && index + 1 < tokenCount)
            {
                if (ipv6)
                {
                    { byte* address = rule.DestinationAddressV6; { byte* mask = rule.DestinationMaskV6; {
                        if (!TryParseIpv6RulePrefix(tokens[++index], address, mask)) return CommandError("invalid IPv6 destination");
                    } } }
                }
                else if (!TryParseIpv4RulePrefix(tokens[++index], out rule.DestinationAddress, out rule.DestinationMask))
                    return CommandError("invalid IPv4 destination");
            }
            else if ((TokenEquals(token, "--sport") || TokenEquals(token, "--source-port")) && index + 1 < tokenCount)
            {
                if (!TryParsePortRange(tokens[++index], out rule.SourcePortStart, out rule.SourcePortEnd))
                    return CommandError("invalid source port");
            }
            else if ((TokenEquals(token, "--dport") || TokenEquals(token, "--destination-port")) && index + 1 < tokenCount)
            {
                if (!TryParsePortRange(tokens[++index], out rule.DestinationPortStart, out rule.DestinationPortEnd))
                    return CommandError("invalid destination port");
            }
            else if (TokenEquals(token, "--ctstate") && index + 1 < tokenCount)
            {
                if (!TryParseStates(tokens[++index], out rule.StateMask)) return CommandError("invalid connection state");
            }
            else if (TokenEquals(token, "--uid-owner") && index + 1 < tokenCount)
            {
                if (!TryParseSigned(tokens[++index], out rule.OwnerProcessId)) return CommandError("invalid owner process id");
            }
            else if (TokenEquals(token, "-i") && index + 1 < tokenCount)
            {
                if (!TryParseInterface(tokens[++index], out rule.InInterface)) return CommandError("invalid input interface");
            }
            else if (TokenEquals(token, "-o") && index + 1 < tokenCount)
            {
                if (!TryParseInterface(tokens[++index], out rule.OutInterface)) return CommandError("invalid output interface");
            }
            else if (TokenEquals(token, "--tcp-flags") && index + 2 < tokenCount)
            {
                if (!TryParseTcpFlags(tokens[++index], out rule.TcpFlagsMask) ||
                    !TryParseTcpFlags(tokens[++index], out rule.TcpFlagsValue)) return CommandError("invalid TCP flags");
            }
            else if (TokenEquals(token, "-j") && index + 1 < tokenCount)
            {
                targetSpecified = true;
                if (!TryParseAction(tokens[++index], out rule.Action)) return CommandError("invalid target");
            }
            else if (TokenEquals(token, "--to-destination") && index + 1 < tokenCount)
            {
                if (!TryParseNatTarget(tokens[++index], ipv6, &rule, true)) return CommandError("invalid DNAT target");
            }
            else if (TokenEquals(token, "--to-source") && index + 1 < tokenCount)
            {
                if (!TryParseNatTarget(tokens[++index], ipv6, &rule, false)) return CommandError("invalid SNAT target");
            }
            else if (TokenEquals(token, "--set-mark") && index + 1 < tokenCount)
            {
                if (!TryParseUnsigned(tokens[++index], out rule.SetMark)) return CommandError("invalid mark");
            }
            else if (TokenEquals(token, "--log-prefix") && index + 1 < tokenCount)
            {
                CommandToken value = tokens[++index];
                { byte* prefix = rule.LogPrefix; CopyToken(prefix, 24, value); }
                rule.LogEnabled = 1;
            }
            else if (TokenEquals(token, "-n") || TokenEquals(token, "-v") ||
                TokenEquals(token, "--numeric") || TokenEquals(token, "--verbose") ||
                TokenEquals(token, "--line-numbers"))
            {
                // Accepted display modifiers; output is always numeric and includes line numbers.
            }
            else return CommandError("unknown or incomplete iptables option");
        }
        if (operationCount > 1) return CommandError("exactly one iptables operation is allowed per command");
        if (list)
        {
            if (!chainSpecified) PrintRules(ipv6, table);
            else PrintSelectedChain(family, chain, table);
            return true;
        }
        if (flush)
        {
            FlushRules(table, chain, !chainSpecified, family);
            return s_loadingFirewall || SaveFirewall();
        }
        if (zeroCounters)
        {
            ZeroRuleCounters(table, chain, !chainSpecified, family);
            return s_loadingFirewall || SaveFirewall();
        }
        if (setPolicy)
        {
            if (table != FirewallTable.Filter) return CommandError("default policy is valid only in the filter table");
            if (chain != FirewallChain.Input && chain != FirewallChain.Forward && chain != FirewallChain.Output)
                return CommandError("policy is valid only for INPUT, FORWARD, or OUTPUT");
            SetPolicy(family, chain, policy);
            return s_loadingFirewall || SaveFirewall();
        }
        if (delete)
        {
            if (!DeleteRule(table, chain, family, ruleNumber)) return CommandError("rule number not found");
            return s_loadingFirewall || SaveFirewall();
        }
        if (!append && !insert)
            return CommandError("usage: iptables [-t filter|nat|mangle] -A|-I|-D|-F|-L|-Z|-P ...");
        if (!targetSpecified) return CommandError("append and insert require an explicit -j target");
        rule.Table = table;
        rule.Chain = chain;
        if (!ValidateRule(&rule)) return CommandError("rule is not valid for the selected table/chain");
        bool added = insert ? InsertRule(&rule, ruleNumber) : AppendRule(&rule);
        if (!added) return CommandError("rule table is full or insert position is invalid");
        return s_loadingFirewall || SaveFirewall();
    }

    internal static bool ExecuteIpRoute(byte* arguments, int length, bool ipv6)
    {
        CommandToken* tokens = stackalloc CommandToken[20];
        int count = Tokenize(arguments, length, tokens, 20);
        if (count == 0 || TokenEquals(tokens[0], "show") || TokenEquals(tokens[0], "list"))
        { PrintRoutes(ipv6); return true; }
        bool add = TokenEquals(tokens[0], "add") || TokenEquals(tokens[0], "replace");
        bool delete = TokenEquals(tokens[0], "del") || TokenEquals(tokens[0], "delete");
        if ((!add && !delete) || count < 2) return CommandError("usage: ip route add|del PREFIX [via GATEWAY] [metric N]");
        uint metric = 100;
        byte interfaceIndex = InterfaceEthernet0;
        CommandToken prefix = tokens[1];
        CommandToken gateway = default;
        bool hasGateway = false;
        for (int index = 2; index < count; index++)
        {
            if (TokenEquals(tokens[index], "via") && index + 1 < count) { gateway = tokens[++index]; hasGateway = true; }
            else if (TokenEquals(tokens[index], "metric") && index + 1 < count)
            { if (!TryParseUnsigned(tokens[++index], out metric)) return CommandError("invalid route metric"); }
            else if (TokenEquals(tokens[index], "dev") && index + 1 < count)
            { if (!TryParseInterface(tokens[++index], out interfaceIndex)) return CommandError("invalid interface"); }
        }
        if (!ipv6)
        {
            if (!TryParseIpv4Prefix(prefix, out uint destination, out byte prefixLength)) return CommandError("invalid IPv4 prefix");
            uint gatewayAddress = 0;
            if (hasGateway && !TryParseIpv4Token(gateway, out gatewayAddress)) return CommandError("invalid IPv4 gateway");
            bool ok = add ? AddIpv4Route(destination, prefixLength, gatewayAddress, metric, interfaceIndex, 1, false) :
                DeleteIpv4Route(destination, prefixLength, gatewayAddress);
            if (ok && !s_loadingRoutes) ok = SaveRoutes();
            if (!ok) return CommandError("route operation failed");
            return true;
        }
        byte* destinationV6 = stackalloc byte[16];
        byte prefixV6;
        if (!Ipv6AddressUtility.TryParsePrefix(prefix.Start, prefix.Length, destinationV6, out prefixV6))
            return CommandError("invalid IPv6 prefix");
        byte* gatewayV6 = stackalloc byte[16];
        Ipv6AddressUtility.Clear(gatewayV6);
        if (hasGateway && !Ipv6AddressUtility.TryParse(gateway.Start, gateway.Length, gatewayV6))
            return CommandError("invalid IPv6 gateway");
        bool ipv6Ok = add
            ? AddIpv6Route(destinationV6, prefixV6, gatewayV6, metric, interfaceIndex, 1, false)
            : DeleteIpv6Route(destinationV6, prefixV6, gatewayV6);
        if (ipv6Ok && !s_loadingRoutes) ipv6Ok = SaveRoutes();
        if (!ipv6Ok) return CommandError("route operation failed");
        return true;
    }

    internal static bool ExecuteSysctl(byte* arguments, int length)
    {
        CommandToken* tokens = stackalloc CommandToken[4];
        int count = Tokenize(arguments, length, tokens, 4);
        if (count == 0)
        {
            Kernel.ConsoleWrite("net.ipv4.ip_forward = "); Kernel.ConsoleWriteLine(s_ipv4Forwarding ? "1" : "0");
            Kernel.ConsoleWrite("net.ipv6.conf.all.forwarding = "); Kernel.ConsoleWriteLine(s_ipv6Forwarding ? "1" : "0");
            return true;
        }
        CommandToken setting = tokens[0];
        int equals = FindCharacter(setting, (byte)'=');
        CommandToken key = setting;
        CommandToken value = default;
        if (equals < 0 && count == 1)
        {
            if (TokenEquals(key, "net.ipv4.ip_forward"))
            {
                Kernel.ConsoleWrite("net.ipv4.ip_forward = "); Kernel.ConsoleWriteLine(s_ipv4Forwarding ? "1" : "0");
                return true;
            }
            if (TokenEquals(key, "net.ipv6.conf.all.forwarding"))
            {
                Kernel.ConsoleWrite("net.ipv6.conf.all.forwarding = "); Kernel.ConsoleWriteLine(s_ipv6Forwarding ? "1" : "0");
                return true;
            }
            return CommandError("unsupported sysctl");
        }
        if (equals >= 0)
        {
            key.Length = equals;
            value.Start = setting.Start + equals + 1;
            value.Length = setting.Length - equals - 1;
        }
        else if (count >= 2) value = tokens[1];
        else return CommandError("usage: sysctl NAME=0|1");
        bool enabled = TokenEquals(value, "1") || TokenEquals(value, "true");
        if (TokenEquals(key, "net.ipv4.ip_forward")) s_ipv4Forwarding = enabled;
        else if (TokenEquals(key, "net.ipv6.conf.all.forwarding")) s_ipv6Forwarding = enabled;
        else return CommandError("unsupported sysctl");
        return SaveFirewall();
    }

    internal static void ResetDefaults(bool persist)
    {
        if (s_rules != null) Zero((byte*)s_rules, (nuint)(sizeof(FirewallRule) * MaximumRules));
        s_ruleCount = 0;
        s_inputPolicyV4 = FirewallAction.Accept;
        s_forwardPolicyV4 = FirewallAction.Drop;
        s_outputPolicyV4 = FirewallAction.Accept;
        s_inputPolicyV6 = FirewallAction.Accept;
        s_forwardPolicyV6 = FirewallAction.Drop;
        s_outputPolicyV6 = FirewallAction.Accept;
        s_ipv4Forwarding = false;
        s_ipv6Forwarding = false;
        AddEstablishedRule(NetworkProtocolFamily.IPv4, FirewallChain.Input);
        AddEstablishedRule(NetworkProtocolFamily.IPv6, FirewallChain.Input);
        AddLoopbackRule(NetworkProtocolFamily.IPv4);
        AddLoopbackRule(NetworkProtocolFamily.IPv6);
        if (persist) SaveFirewall();
    }

    private static FirewallAction GetPolicy(NetworkProtocolFamily family, FirewallChain chain)
    {
        bool ipv6 = family == NetworkProtocolFamily.IPv6;
        if (chain == FirewallChain.Input) return ipv6 ? s_inputPolicyV6 : s_inputPolicyV4;
        if (chain == FirewallChain.Forward) return ipv6 ? s_forwardPolicyV6 : s_forwardPolicyV4;
        return ipv6 ? s_outputPolicyV6 : s_outputPolicyV4;
    }

    private static void SetPolicy(NetworkProtocolFamily family, FirewallChain chain, FirewallAction action)
    {
        bool ipv6 = family == NetworkProtocolFamily.IPv6;
        if (chain == FirewallChain.Input)
        {
            if (ipv6) s_inputPolicyV6 = action; else s_inputPolicyV4 = action;
        }
        else if (chain == FirewallChain.Forward)
        {
            if (ipv6) s_forwardPolicyV6 = action; else s_forwardPolicyV4 = action;
        }
        else if (chain == FirewallChain.Output)
        {
            if (ipv6) s_outputPolicyV6 = action; else s_outputPolicyV4 = action;
        }
    }

    private static FirewallVerdict EvaluateTable(FirewallTable table, NetworkPacketContext* context)
    {
        for (int index = 0; index < MaximumRules; index++)
        {
            FirewallRule* rule = &s_rules[index];
            if (rule->Used == 0 || rule->Table != table || rule->Chain != context->Chain) continue;
            if (!RuleMatches(rule, context)) continue;
            rule->Packets++;
            rule->Bytes += (ulong)(context->PacketLength < 0 ? 0 : context->PacketLength);
            if (rule->LogEnabled != 0 || rule->Action == FirewallAction.Log) LogPacket(rule, context);
            switch (rule->Action)
            {
                case FirewallAction.Accept: return FirewallVerdict.Accept;
                case FirewallAction.Drop: return FirewallVerdict.Drop;
                case FirewallAction.Reject: return FirewallVerdict.Reject;
                case FirewallAction.Mark: context->Mark = rule->SetMark; continue;
                case FirewallAction.Dnat: ApplyDnat(rule, context); continue;
                case FirewallAction.Snat: ApplySnat(rule, context); continue;
                case FirewallAction.Masquerade:
                    ApplyMasquerade(context);
                    continue;
                case FirewallAction.Log: continue;
            }
        }
        if (table == FirewallTable.Nat || table == FirewallTable.Mangle) return FirewallVerdict.Accept;
        FirewallAction policy = GetPolicy(context->Family, context->Chain);
        return policy == FirewallAction.Accept ? FirewallVerdict.Accept :
            policy == FirewallAction.Reject ? FirewallVerdict.Reject : FirewallVerdict.Drop;
    }

    private static bool RuleMatches(FirewallRule* rule, NetworkPacketContext* context)
    {
        if (rule->Family != NetworkProtocolFamily.Any && rule->Family != context->Family) return false;
        if (rule->Protocol != 0 && rule->Protocol != context->Protocol) return false;
        if (rule->InInterface != 0 && rule->InInterface != context->IncomingInterface) return false;
        if (rule->OutInterface != 0 && rule->OutInterface != context->OutgoingInterface) return false;
        if (rule->OwnerProcessId != 0 && rule->OwnerProcessId != context->OwnerProcessId) return false;
        if ((rule->StateMask & context->State) == 0) return false;
        if (rule->TcpFlagsMask != 0 && (context->TcpFlags & rule->TcpFlagsMask) != rule->TcpFlagsValue) return false;
        if (context->Family == NetworkProtocolFamily.IPv4)
        {
            if (rule->SourceMask != 0 && (context->SourceAddress & rule->SourceMask) !=
                (rule->SourceAddress & rule->SourceMask)) return false;
            if (rule->DestinationMask != 0 && (context->DestinationAddress & rule->DestinationMask) !=
                (rule->DestinationAddress & rule->DestinationMask)) return false;
        }
        else
        {
            { byte* contextSource = context->SourceAddressV6; { byte* contextDestination = context->DestinationAddressV6; { byte* ruleSource = rule->SourceAddressV6; { byte* ruleSourceMask = rule->SourceMaskV6; { byte* ruleDestination = rule->DestinationAddressV6; { byte* ruleDestinationMask = rule->DestinationMaskV6; {
                if (!MaskedIpv6Match(contextSource, ruleSource, ruleSourceMask) ||
                    !MaskedIpv6Match(contextDestination, ruleDestination, ruleDestinationMask)) return false;
            } } } } } } }
        }
        if ((context->Protocol == ProtocolTcp || context->Protocol == ProtocolUdp) &&
            (context->SourcePort < rule->SourcePortStart || context->SourcePort > rule->SourcePortEnd ||
             context->DestinationPort < rule->DestinationPortStart || context->DestinationPort > rule->DestinationPortEnd))
            return false;
        return true;
    }

    private static ConnectionStateMask ClassifyConnection(NetworkPacketContext* context)
    {
        if (context->IsFragment != 0) return ConnectionStateMask.Invalid;
        ConnectionTrackingEntry* entry = FindConnection(context, out bool reverse);
        if (entry == null) return ConnectionStateMask.New;
        entry->LastSeenTick = Kernel.ClockTicks;
        entry->ExpiresTick = Kernel.ClockTicks + ConnectionTimeout(context->Protocol, entry->State);
        if (reverse) { entry->SeenReply = 1; entry->State = ConnectionStateMask.Established; }
        context->Mark = entry->Mark;
        return entry->State;
    }

    private static void TrackAcceptedConnection(NetworkPacketContext* context)
    {
        if (context->Protocol != ProtocolTcp && context->Protocol != ProtocolUdp &&
            context->Protocol != ProtocolIcmp && context->Protocol != ProtocolIcmpV6) return;
        ConnectionTrackingEntry* entry = FindConnection(context, out _);
        if (entry == null)
        {
            entry = AllocateConnection();
            if (entry == null) return;
            entry->Used = 1;
            entry->Family = context->Family;
            entry->Protocol = context->Protocol;
            entry->State = ConnectionStateMask.New;
            entry->SourceAddress = context->SourceAddress;
            entry->DestinationAddress = context->DestinationAddress;
            entry->SourcePort = context->SourcePort;
            entry->DestinationPort = context->DestinationPort;
            { byte* source = context->SourceAddressV6; { byte* destination = context->DestinationAddressV6; { byte* storedSource = entry->SourceAddressV6; { byte* storedDestination = entry->DestinationAddressV6; {
                Ipv6AddressUtility.Copy(storedSource, source);
                Ipv6AddressUtility.Copy(storedDestination, destination);
            } } } } }
        }
        if (context->Protocol == ProtocolTcp && (context->TcpFlags & 0x10) != 0)
            entry->State = ConnectionStateMask.Established;
        entry->Mark = context->Mark;
        entry->LastSeenTick = Kernel.ClockTicks;
        entry->ExpiresTick = Kernel.ClockTicks + ConnectionTimeout(context->Protocol, entry->State);
    }

    private static ConnectionTrackingEntry* FindConnection(NetworkPacketContext* context, out bool reverse)
    {
        reverse = false;
        for (int index = 0; index < MaximumConnections; index++)
        {
            ConnectionTrackingEntry* entry = &s_connections[index];
            if (entry->Used == 0 || entry->Family != context->Family || entry->Protocol != context->Protocol) continue;
            if (context->Family == NetworkProtocolFamily.IPv4)
            {
                uint translatedSource = entry->TranslatedSourceAddress == 0 ? entry->SourceAddress : entry->TranslatedSourceAddress;
                uint translatedDestination = entry->TranslatedDestinationAddress == 0 ? entry->DestinationAddress : entry->TranslatedDestinationAddress;
                ushort translatedSourcePort = entry->TranslatedSourcePort == 0 ? entry->SourcePort : entry->TranslatedSourcePort;
                ushort translatedDestinationPort = entry->TranslatedDestinationPort == 0 ? entry->DestinationPort : entry->TranslatedDestinationPort;
                bool forward = (entry->SourceAddress == context->SourceAddress &&
                    entry->DestinationAddress == context->DestinationAddress &&
                    entry->SourcePort == context->SourcePort && entry->DestinationPort == context->DestinationPort) ||
                    (translatedSource == context->SourceAddress && translatedDestination == context->DestinationAddress &&
                     translatedSourcePort == context->SourcePort && translatedDestinationPort == context->DestinationPort);
                bool backward = translatedSource == context->DestinationAddress &&
                    translatedDestination == context->SourceAddress &&
                    translatedSourcePort == context->DestinationPort && translatedDestinationPort == context->SourcePort;
                if (forward) return entry;
                if (backward) { reverse = true; return entry; }
            }
            else
            {
                { byte* source = context->SourceAddressV6; { byte* destination = context->DestinationAddressV6; { byte* entrySource = entry->SourceAddressV6; { byte* entryDestination = entry->DestinationAddressV6; { byte* translatedSource = entry->TranslatedSourceAddressV6; { byte* translatedDestination = entry->TranslatedDestinationAddressV6; {
                    ushort translatedSourcePort = entry->TranslatedSourcePort == 0 ? entry->SourcePort : entry->TranslatedSourcePort;
                    ushort translatedDestinationPort = entry->TranslatedDestinationPort == 0 ? entry->DestinationPort : entry->TranslatedDestinationPort;
                    bool originalForward = Ipv6AddressUtility.Equals(source, entrySource) &&
                        Ipv6AddressUtility.Equals(destination, entryDestination) &&
                        entry->SourcePort == context->SourcePort && entry->DestinationPort == context->DestinationPort;
                    bool translatedForward = Ipv6AddressUtility.Equals(source, translatedSource) &&
                        Ipv6AddressUtility.Equals(destination, translatedDestination) &&
                        translatedSourcePort == context->SourcePort && translatedDestinationPort == context->DestinationPort;
                    bool backward = Ipv6AddressUtility.Equals(source, translatedDestination) &&
                        Ipv6AddressUtility.Equals(destination, translatedSource) &&
                        translatedSourcePort == context->DestinationPort && translatedDestinationPort == context->SourcePort;
                    bool forward = originalForward || translatedForward;
                    if (forward) return entry;
                    if (backward) { reverse = true; return entry; }
                } } } } } } }
            }
        }
        return null;
    }

    private static ConnectionTrackingEntry* AllocateConnection()
    {
        ConnectionTrackingEntry* oldest = null;
        ulong oldestTick = 0xFFFFFFFFFFFFFFFFUL;
        for (int index = 0; index < MaximumConnections; index++)
        {
            ConnectionTrackingEntry* entry = &s_connections[index];
            if (entry->Used == 0) { ZeroConnection(entry); return entry; }
            if (entry->LastSeenTick < oldestTick) { oldest = entry; oldestTick = entry->LastSeenTick; }
        }
        if (oldest != null) ZeroConnection(oldest);
        return oldest;
    }

    private static ulong ConnectionTimeout(byte protocol, ConnectionStateMask state)
    {
        if (protocol == ProtocolTcp) return state == ConnectionStateMask.Established ? 30000UL : 600UL;
        if (protocol == ProtocolUdp) return 3000UL;
        return 300UL;
    }

    private static void ApplyDnat(FirewallRule* rule, NetworkPacketContext* context)
    {
        ConnectionTrackingEntry* entry = EnsureNatConnection(context);
        if (context->Family == NetworkProtocolFamily.IPv4)
        {
            if (rule->NatAddress != 0) context->DestinationAddress = rule->NatAddress;
            if (rule->NatPort != 0) context->DestinationPort = rule->NatPort;
            if (entry != null)
            {
                entry->TranslatedDestinationAddress = context->DestinationAddress;
                entry->TranslatedDestinationPort = context->DestinationPort;
            }
        }
        else
        {
            { byte* nat = rule->NatAddressV6; { byte* destination = context->DestinationAddressV6; {
                if (!Ipv6AddressUtility.IsZero(nat)) Ipv6AddressUtility.Copy(destination, nat);
                if (entry != null)
                    { byte* translated = entry->TranslatedDestinationAddressV6; Ipv6AddressUtility.Copy(translated, destination); }
            } } }
            if (rule->NatPort != 0) context->DestinationPort = rule->NatPort;
            if (entry != null) entry->TranslatedDestinationPort = context->DestinationPort;
        }
    }

    private static void ApplySnat(FirewallRule* rule, NetworkPacketContext* context)
    {
        ConnectionTrackingEntry* entry = EnsureNatConnection(context);
        if (context->Family == NetworkProtocolFamily.IPv4)
        {
            if (rule->NatAddress != 0) context->SourceAddress = rule->NatAddress;
            if (rule->NatPort != 0) context->SourcePort = rule->NatPort;
            if (entry != null)
            {
                entry->TranslatedSourceAddress = context->SourceAddress;
                entry->TranslatedSourcePort = context->SourcePort;
            }
        }
        else
        {
            { byte* nat = rule->NatAddressV6; { byte* source = context->SourceAddressV6; {
                if (!Ipv6AddressUtility.IsZero(nat)) Ipv6AddressUtility.Copy(source, nat);
                if (entry != null)
                    { byte* translated = entry->TranslatedSourceAddressV6; Ipv6AddressUtility.Copy(translated, source); }
            } } }
            if (rule->NatPort != 0) context->SourcePort = rule->NatPort;
            if (entry != null) entry->TranslatedSourcePort = context->SourcePort;
        }
    }

    private static void ApplyMasquerade(NetworkPacketContext* context)
    {
        if (context == null) return;
        ConnectionTrackingEntry* entry = EnsureNatConnection(context);
        if (context->Family == NetworkProtocolFamily.IPv4)
        {
            if (s_interfaceAddress == 0) return;
            context->SourceAddress = s_interfaceAddress;
            if (entry != null)
            {
                entry->TranslatedSourceAddress = context->SourceAddress;
                entry->TranslatedSourcePort = context->SourcePort;
            }
            return;
        }
        if (context->Family != NetworkProtocolFamily.IPv6 || !Ipv6NetworkStack.HasGlobalAddress) return;
        { byte* source = context->SourceAddressV6; {
            Ipv6NetworkStack.CopyGlobal(source);
            if (entry != null)
                { byte* translated = entry->TranslatedSourceAddressV6; Ipv6AddressUtility.Copy(translated, source); }
        } }
        if (entry != null) entry->TranslatedSourcePort = context->SourcePort;
    }

    private static ConnectionTrackingEntry* EnsureNatConnection(NetworkPacketContext* context)
    {
        if (context == null) return null;
        ConnectionTrackingEntry* entry = FindConnection(context, out _);
        if (entry != null) return entry;
        entry = AllocateConnection();
        if (entry == null) return null;
        entry->Used = 1;
        entry->Family = context->Family;
        entry->Protocol = context->Protocol;
        entry->State = ConnectionStateMask.New;
        entry->SourceAddress = context->SourceAddress;
        entry->DestinationAddress = context->DestinationAddress;
        entry->SourcePort = context->SourcePort;
        entry->DestinationPort = context->DestinationPort;
        entry->TranslatedSourceAddress = context->SourceAddress;
        entry->TranslatedDestinationAddress = context->DestinationAddress;
        entry->TranslatedSourcePort = context->SourcePort;
        entry->TranslatedDestinationPort = context->DestinationPort;
        { byte* source = context->SourceAddressV6; { byte* destination = context->DestinationAddressV6; { byte* storedSource = entry->SourceAddressV6; { byte* storedDestination = entry->DestinationAddressV6; { byte* translatedSource = entry->TranslatedSourceAddressV6; { byte* translatedDestination = entry->TranslatedDestinationAddressV6; {
            Ipv6AddressUtility.Copy(storedSource, source);
            Ipv6AddressUtility.Copy(storedDestination, destination);
            Ipv6AddressUtility.Copy(translatedSource, source);
            Ipv6AddressUtility.Copy(translatedDestination, destination);
        } } } } } } }
        entry->LastSeenTick = Kernel.ClockTicks;
        entry->ExpiresTick = Kernel.ClockTicks + ConnectionTimeout(context->Protocol, entry->State);
        return entry;
    }

    private static void ApplyReverseNat(NetworkPacketContext* context)
    {
        if (context == null || s_connections == null) return;
        for (int index = 0; index < MaximumConnections; index++)
        {
            ConnectionTrackingEntry* entry = &s_connections[index];
            if (entry->Used == 0 || entry->Family != context->Family || entry->Protocol != context->Protocol) continue;
            if (context->Family == NetworkProtocolFamily.IPv4)
            {
                uint translatedSource = entry->TranslatedSourceAddress == 0 ? entry->SourceAddress : entry->TranslatedSourceAddress;
                uint translatedDestination = entry->TranslatedDestinationAddress == 0 ? entry->DestinationAddress : entry->TranslatedDestinationAddress;
                ushort translatedSourcePort = entry->TranslatedSourcePort == 0 ? entry->SourcePort : entry->TranslatedSourcePort;
                ushort translatedDestinationPort = entry->TranslatedDestinationPort == 0 ? entry->DestinationPort : entry->TranslatedDestinationPort;
                if (context->SourceAddress != translatedDestination || context->DestinationAddress != translatedSource ||
                    context->SourcePort != translatedDestinationPort || context->DestinationPort != translatedSourcePort) continue;
                context->SourceAddress = entry->DestinationAddress;
                context->DestinationAddress = entry->SourceAddress;
                context->SourcePort = entry->DestinationPort;
                context->DestinationPort = entry->SourcePort;
                entry->SeenReply = 1;
                entry->State = ConnectionStateMask.Established;
                return;
            }
            { byte* source = context->SourceAddressV6; { byte* destination = context->DestinationAddressV6; { byte* translatedSource = entry->TranslatedSourceAddressV6; { byte* translatedDestination = entry->TranslatedDestinationAddressV6; {
                ushort translatedSourcePort = entry->TranslatedSourcePort == 0 ? entry->SourcePort : entry->TranslatedSourcePort;
                ushort translatedDestinationPort = entry->TranslatedDestinationPort == 0 ? entry->DestinationPort : entry->TranslatedDestinationPort;
                if (!Ipv6AddressUtility.Equals(source, translatedDestination) ||
                    !Ipv6AddressUtility.Equals(destination, translatedSource) ||
                    context->SourcePort != translatedDestinationPort || context->DestinationPort != translatedSourcePort) continue;
                { byte* originalSource = entry->SourceAddressV6; { byte* originalDestination = entry->DestinationAddressV6; {
                    Ipv6AddressUtility.Copy(source, originalDestination);
                    Ipv6AddressUtility.Copy(destination, originalSource);
                } } }
                context->SourcePort = entry->DestinationPort;
                context->DestinationPort = entry->SourcePort;
                entry->SeenReply = 1;
                entry->State = ConnectionStateMask.Established;
                return;
            } } } } }
        }
    }

    private static void LogPacket(FirewallRule* rule, NetworkPacketContext* context)
    {
        Kernel.ConsoleWrite("[FW] ");
        { byte* prefix = rule->LogPrefix; {
            for (int index = 0; index < 24 && prefix[index] != 0; index++) Kernel.ConsoleWriteCharacter(prefix[index]);
        } }
        Kernel.ConsoleWrite(" "); Kernel.ConsoleWrite(ChainName(context->Chain));
        Kernel.ConsoleWrite(" "); Kernel.ConsoleWrite(ProtocolName(context->Protocol)); Kernel.ConsoleWrite(" ");
        if (context->Family == NetworkProtocolFamily.IPv4)
        {
            NetworkStack.PrintAddress(context->SourceAddress); Kernel.ConsoleWrite(":"); Kernel.ConsoleWriteUnsigned(context->SourcePort);
            Kernel.ConsoleWrite(" -> "); NetworkStack.PrintAddress(context->DestinationAddress); Kernel.ConsoleWrite(":");
            Kernel.ConsoleWriteUnsigned(context->DestinationPort);
        }
        else
        {
            { byte* source = context->SourceAddressV6; Ipv6AddressUtility.Print(source); }
            Kernel.ConsoleWrite(":"); Kernel.ConsoleWriteUnsigned(context->SourcePort); Kernel.ConsoleWrite(" -> ");
            { byte* destination = context->DestinationAddressV6; Ipv6AddressUtility.Print(destination); }
            Kernel.ConsoleWrite(":"); Kernel.ConsoleWriteUnsigned(context->DestinationPort);
        }
        Kernel.ConsoleWriteLine("");
    }

    private static bool ValidateRule(FirewallRule* rule)
    {
        if (rule->Table == FirewallTable.Filter)
        {
            if (rule->Chain == FirewallChain.PreRouting || rule->Chain == FirewallChain.PostRouting) return false;
            if (rule->Action != FirewallAction.Accept && rule->Action != FirewallAction.Drop &&
                rule->Action != FirewallAction.Reject && rule->Action != FirewallAction.Log) return false;
        }
        else if (rule->Table == FirewallTable.Nat)
        {
            if (rule->Chain != FirewallChain.PreRouting && rule->Chain != FirewallChain.Output &&
                rule->Chain != FirewallChain.PostRouting) return false;
            if (rule->Action != FirewallAction.Dnat && rule->Action != FirewallAction.Snat &&
                rule->Action != FirewallAction.Masquerade && rule->Action != FirewallAction.Accept &&
                rule->Action != FirewallAction.Log) return false;
        }
        else if (rule->Table == FirewallTable.Mangle)
        {
            if (rule->Action != FirewallAction.Mark && rule->Action != FirewallAction.Accept &&
                rule->Action != FirewallAction.Drop && rule->Action != FirewallAction.Reject &&
                rule->Action != FirewallAction.Log) return false;
        }
        if (rule->Action == FirewallAction.Dnat && rule->Chain != FirewallChain.PreRouting &&
            rule->Chain != FirewallChain.Output) return false;
        if ((rule->Action == FirewallAction.Snat || rule->Action == FirewallAction.Masquerade) &&
            rule->Chain != FirewallChain.PostRouting) return false;
        return true;
    }

    private static bool AppendRule(FirewallRule* rule)
    {
        for (int index = 0; index < MaximumRules; index++)
        {
            if (s_rules[index].Used != 0) continue;
            s_rules[index] = *rule;
            RecountRules();
            return true;
        }
        return false;
    }

    private static void FlushRules(FirewallTable table, FirewallChain chain, bool allChains,
        NetworkProtocolFamily family)
    {
        for (int index = 0; index < MaximumRules; index++)
        {
            FirewallRule* rule = &s_rules[index];
            if (rule->Used == 0 || rule->Table != table || rule->Family != family) continue;
            if (!allChains && rule->Chain != chain) continue;
            ZeroRule(rule);
        }
        CompactRules();
        RecountRules();
    }

    private static void ZeroRuleCounters(FirewallTable table, FirewallChain chain, bool allChains,
        NetworkProtocolFamily family)
    {
        for (int index = 0; index < MaximumRules; index++)
        {
            FirewallRule* rule = &s_rules[index];
            if (rule->Used == 0 || rule->Table != table || rule->Family != family) continue;
            if (!allChains && rule->Chain != chain) continue;
            rule->Packets = 0;
            rule->Bytes = 0;
        }
    }

    private static bool DeleteRule(FirewallTable table, FirewallChain chain,
        NetworkProtocolFamily family, uint ruleNumber)
    {
        if (ruleNumber == 0) return false;
        uint current = 0;
        for (int index = 0; index < MaximumRules; index++)
        {
            FirewallRule* rule = &s_rules[index];
            if (rule->Used == 0 || rule->Table != table || rule->Chain != chain || rule->Family != family) continue;
            current++;
            if (current != ruleNumber) continue;
            ZeroRule(rule);
            CompactRules();
            RecountRules();
            return true;
        }
        return false;
    }

    private static bool InsertRule(FirewallRule* rule, uint ruleNumber)
    {
        if (rule == null || ruleNumber == 0 || s_ruleCount >= MaximumRules) return false;
        CompactRules();
        int target = s_ruleCount;
        uint current = 0;
        for (int index = 0; index < s_ruleCount; index++)
        {
            FirewallRule* existing = &s_rules[index];
            if (existing->Table != rule->Table || existing->Chain != rule->Chain ||
                existing->Family != rule->Family) continue;
            current++;
            if (current == ruleNumber) { target = index; break; }
        }
        for (int index = s_ruleCount; index > target; index--) s_rules[index] = s_rules[index - 1];
        s_rules[target] = *rule;
        RecountRules();
        return true;
    }

    private static void CompactRules()
    {
        int write = 0;
        for (int read = 0; read < MaximumRules; read++)
        {
            if (s_rules[read].Used == 0) continue;
            if (write != read) s_rules[write] = s_rules[read];
            write++;
        }
        for (int index = write; index < MaximumRules; index++) ZeroRule(&s_rules[index]);
    }

    private static void AddEstablishedRule(NetworkProtocolFamily family, FirewallChain chain)
    {
        FirewallRule rule = default;
        rule.Used = 1;
        rule.Table = FirewallTable.Filter;
        rule.Chain = chain;
        rule.Family = family;
        rule.Action = FirewallAction.Accept;
        rule.StateMask = ConnectionStateMask.Established | ConnectionStateMask.Related;
        rule.SourcePortEnd = 65535;
        rule.DestinationPortEnd = 65535;
        AppendRule(&rule);
    }

    private static void AddLoopbackRule(NetworkProtocolFamily family)
    {
        FirewallRule rule = default;
        rule.Used = 1;
        rule.Table = FirewallTable.Filter;
        rule.Chain = FirewallChain.Input;
        rule.Family = family;
        rule.Action = FirewallAction.Accept;
        rule.StateMask = ConnectionStateMask.Any;
        rule.InInterface = InterfaceLoopback;
        rule.SourcePortEnd = 65535;
        rule.DestinationPortEnd = 65535;
        AppendRule(&rule);
    }

    private static void PrintChain(FirewallChain chain, bool ipv6, FirewallTable table)
    {
        Kernel.ConsoleWriteLine("NUM PKTS BYTES TARGET PROTO SOURCE DESTINATION PORTS STATE OWNER");
        uint number = 0;
        for (int index = 0; index < MaximumRules; index++)
        {
            FirewallRule* rule = &s_rules[index];
            if (rule->Used == 0 || rule->Table != table || rule->Chain != chain ||
                (ipv6 && rule->Family != NetworkProtocolFamily.IPv6) ||
                (!ipv6 && rule->Family != NetworkProtocolFamily.IPv4)) continue;
            number++;
            Kernel.ConsoleWriteUnsigned(number); Kernel.ConsoleWrite(" ");
            Kernel.ConsoleWriteUnsigned(rule->Packets); Kernel.ConsoleWrite(" ");
            Kernel.ConsoleWriteUnsigned(rule->Bytes); Kernel.ConsoleWrite(" ");
            Kernel.ConsoleWrite(ActionName(rule->Action)); Kernel.ConsoleWrite(" ");
            Kernel.ConsoleWrite(ProtocolName(rule->Protocol)); Kernel.ConsoleWrite(" ");
            if (ipv6)
            {
                { byte* source = rule->SourceAddressV6; Ipv6AddressUtility.Print(source); }
                Kernel.ConsoleWrite(" -> ");
                { byte* destination = rule->DestinationAddressV6; Ipv6AddressUtility.Print(destination); }
            }
            else
            {
                if (rule->SourceMask == 0) Kernel.ConsoleWrite("any"); else NetworkStack.PrintAddress(rule->SourceAddress);
                Kernel.ConsoleWrite(" -> ");
                if (rule->DestinationMask == 0) Kernel.ConsoleWrite("any"); else NetworkStack.PrintAddress(rule->DestinationAddress);
            }
            Kernel.ConsoleWrite(" "); Kernel.ConsoleWriteUnsigned(rule->SourcePortStart);
            Kernel.ConsoleWrite(":"); Kernel.ConsoleWriteUnsigned(rule->SourcePortEnd);
            Kernel.ConsoleWrite(" -> "); Kernel.ConsoleWriteUnsigned(rule->DestinationPortStart);
            Kernel.ConsoleWrite(":"); Kernel.ConsoleWriteUnsigned(rule->DestinationPortEnd);
            Kernel.ConsoleWrite(" "); Kernel.ConsoleWrite(StateName(rule->StateMask));
            Kernel.ConsoleWrite(" "); Kernel.ConsoleWriteUnsigned((ulong)(rule->OwnerProcessId < 0 ? 0 : rule->OwnerProcessId));
            Kernel.ConsoleWriteLine("");
        }
    }

    private static bool LoadFirewall()
    {
        byte* path = stackalloc byte[32];
        int pathLength = CopyAscii(path, 32, "CONFIG/FIREWALL.CFG");
        byte* content = (byte*)Kernel.AllocateKernelMemory(RuleConfigCapacity, 16);
        if (content == null) return false;
        if (!StorageStack.ReadFile(path, pathLength, content, RuleConfigCapacity, out int read) || read <= 0) return false;
        s_loadingFirewall = true;
        Zero((byte*)s_rules, (nuint)(sizeof(FirewallRule) * MaximumRules));
        s_ruleCount = 0;
        ParsePersistentFirewall(content, read);
        s_loadingFirewall = false;
        if (s_ruleCount == 0)
        {
            AddEstablishedRule(NetworkProtocolFamily.IPv4, FirewallChain.Input);
            AddEstablishedRule(NetworkProtocolFamily.IPv6, FirewallChain.Input);
            AddLoopbackRule(NetworkProtocolFamily.IPv4);
            AddLoopbackRule(NetworkProtocolFamily.IPv6);
        }
        return true;
    }

    private static bool SaveFirewall()
    {
        byte* content = (byte*)Kernel.AllocateKernelMemory(RuleConfigCapacity, 16);
        if (content == null) return false;
        Zero(content, RuleConfigCapacity);
        int position = 0;
        AppendAscii(content, RuleConfigCapacity, ref position, "DEFENDER-FIREWALL-V2\r\n");
        AppendAscii(content, RuleConfigCapacity, ref position, "IPV4_FORWARD=");
        AppendAscii(content, RuleConfigCapacity, ref position, s_ipv4Forwarding ? "1\r\n" : "0\r\n");
        AppendAscii(content, RuleConfigCapacity, ref position, "IPV6_FORWARD=");
        AppendAscii(content, RuleConfigCapacity, ref position, s_ipv6Forwarding ? "1\r\n" : "0\r\n");
        AppendPolicy(content, RuleConfigCapacity, ref position, "POLICY4 ", NetworkProtocolFamily.IPv4, FirewallChain.Input);
        AppendPolicy(content, RuleConfigCapacity, ref position, "POLICY4 ", NetworkProtocolFamily.IPv4, FirewallChain.Forward);
        AppendPolicy(content, RuleConfigCapacity, ref position, "POLICY4 ", NetworkProtocolFamily.IPv4, FirewallChain.Output);
        AppendPolicy(content, RuleConfigCapacity, ref position, "POLICY6 ", NetworkProtocolFamily.IPv6, FirewallChain.Input);
        AppendPolicy(content, RuleConfigCapacity, ref position, "POLICY6 ", NetworkProtocolFamily.IPv6, FirewallChain.Forward);
        AppendPolicy(content, RuleConfigCapacity, ref position, "POLICY6 ", NetworkProtocolFamily.IPv6, FirewallChain.Output);
        for (int index = 0; index < MaximumRules; index++)
        {
            FirewallRule* rule = &s_rules[index];
            if (rule->Used == 0) continue;
            AppendSerializedRule(content, RuleConfigCapacity, ref position, rule);
        }
        byte* path = stackalloc byte[32];
        int pathLength = CopyAscii(path, 32, "CONFIG/FIREWALL.CFG");
        return StorageStack.WriteFileInPlace(path, pathLength, content, position);
    }

    private static void ParsePersistentFirewall(byte* content, int length)
    {
        int position = 0;
        while (position < length && content[position] != 0)
        {
            int start = position;
            while (position < length && content[position] != 0 && content[position] != (byte)'\n') position++;
            int lineLength = position - start;
            if (lineLength > 0 && content[start + lineLength - 1] == (byte)'\r') lineLength--;
            if (lineLength > 0)
            {
                if (StartsWith(content + start, lineLength, "IPV4_FORWARD="))
                    s_ipv4Forwarding = content[start + 13] == (byte)'1';
                else if (StartsWith(content + start, lineLength, "IPV6_FORWARD="))
                    s_ipv6Forwarding = content[start + 13] == (byte)'1';
                else if (StartsWith(content + start, lineLength, "POLICY4 ")) ParsePolicyLine(content + start + 8, lineLength - 8, NetworkProtocolFamily.IPv4);
                else if (StartsWith(content + start, lineLength, "POLICY6 ")) ParsePolicyLine(content + start + 8, lineLength - 8, NetworkProtocolFamily.IPv6);
                else if (StartsWith(content + start, lineLength, "POLICY "))
                {
                    ParsePolicyLine(content + start + 7, lineLength - 7, NetworkProtocolFamily.IPv4);
                    ParsePolicyLine(content + start + 7, lineLength - 7, NetworkProtocolFamily.IPv6);
                }
                else if (StartsWith(content + start, lineLength, "RULE ")) ParseRuleLine(content + start + 5, lineLength - 5);
            }
            if (position < length && content[position] == (byte)'\n') position++;
        }
    }

    private static void ParsePolicyLine(byte* line, int length, NetworkProtocolFamily family)
    {
        CommandToken* tokens = stackalloc CommandToken[3];
        int count = Tokenize(line, length, tokens, 3);
        if (count != 2 || !TryParseChain(tokens[0], out FirewallChain chain) ||
            !TryParseAction(tokens[1], out FirewallAction action)) return;
        SetPolicy(family, chain, action);
    }

    private static void AppendPolicy(byte* destination, int capacity, ref int position, string prefix,
        NetworkProtocolFamily family, FirewallChain chain)
    {
        AppendAscii(destination, capacity, ref position, prefix);
        AppendAscii(destination, capacity, ref position, ChainName(chain));
        AppendAscii(destination, capacity, ref position, " ");
        AppendAscii(destination, capacity, ref position, ActionName(GetPolicy(family, chain)));
        AppendAscii(destination, capacity, ref position, "\r\n");
    }

    private static void ParseRuleLine(byte* line, int length)
    {
        // Persisted rules use the same parser as the interactive command. The
        // first token identifies IPv4/IPV6 and the remainder is an iptables-like
        // append command, keeping one auditable control-plane grammar.
        CommandToken* tokens = stackalloc CommandToken[2];
        int count = Tokenize(line, length, tokens, 2);
        if (count < 2) return;
        bool ipv6 = TokenEquals(tokens[0], "IPV6");
        int offset = (int)(tokens[1].Start - line);
        ExecuteIptables(line + offset, length - offset, ipv6);
    }

    private static void AppendSerializedRule(byte* destination, int capacity, ref int position, FirewallRule* rule)
    {
        AppendAscii(destination, capacity, ref position, "RULE ");
        AppendAscii(destination, capacity, ref position, rule->Family == NetworkProtocolFamily.IPv6 ? "IPV6 " : "IPV4 ");
        AppendAscii(destination, capacity, ref position, "-t "); AppendAscii(destination, capacity, ref position, TableName(rule->Table));
        AppendAscii(destination, capacity, ref position, " -A "); AppendAscii(destination, capacity, ref position, ChainName(rule->Chain));
        if (rule->Protocol != 0) { AppendAscii(destination, capacity, ref position, " -p "); AppendAscii(destination, capacity, ref position, ProtocolName(rule->Protocol)); }
        if (rule->Family == NetworkProtocolFamily.IPv4)
        {
            if (rule->SourceMask != 0)
            {
                AppendAscii(destination, capacity, ref position, " -s "); AppendIpv4(destination, capacity, ref position, rule->SourceAddress);
                AppendAscii(destination, capacity, ref position, "/"); AppendUnsigned(destination, capacity, ref position, PrefixLengthFromMask(rule->SourceMask));
            }
            if (rule->DestinationMask != 0)
            {
                AppendAscii(destination, capacity, ref position, " -d "); AppendIpv4(destination, capacity, ref position, rule->DestinationAddress);
                AppendAscii(destination, capacity, ref position, "/"); AppendUnsigned(destination, capacity, ref position, PrefixLengthFromMask(rule->DestinationMask));
            }
        }
        else
        {
            { byte* source = rule->SourceAddressV6; { byte* sourceMask = rule->SourceMaskV6; { byte* destinationAddress = rule->DestinationAddressV6; { byte* destinationMask = rule->DestinationMaskV6; {
                int sourcePrefix = Ipv6PrefixFromMask(sourceMask);
                int destinationPrefix = Ipv6PrefixFromMask(destinationMask);
                if (sourcePrefix >= 0)
                {
                    AppendAscii(destination, capacity, ref position, " -s "); AppendIpv6Expanded(destination, capacity, ref position, source);
                    AppendAscii(destination, capacity, ref position, "/"); AppendUnsigned(destination, capacity, ref position, (uint)sourcePrefix);
                }
                if (destinationPrefix >= 0)
                {
                    AppendAscii(destination, capacity, ref position, " -d "); AppendIpv6Expanded(destination, capacity, ref position, destinationAddress);
                    AppendAscii(destination, capacity, ref position, "/"); AppendUnsigned(destination, capacity, ref position, (uint)destinationPrefix);
                }
            } } } } }
        }
        if (rule->InInterface != 0) { AppendAscii(destination, capacity, ref position, " -i "); AppendInterface(destination, capacity, ref position, rule->InInterface); }
        if (rule->OutInterface != 0) { AppendAscii(destination, capacity, ref position, " -o "); AppendInterface(destination, capacity, ref position, rule->OutInterface); }
        if (rule->StateMask != ConnectionStateMask.Any) { AppendAscii(destination, capacity, ref position, " --ctstate "); AppendStateMask(destination, capacity, ref position, rule->StateMask); }
        if (rule->SourcePortStart != 0 || rule->SourcePortEnd != 65535)
        { AppendAscii(destination, capacity, ref position, " --sport "); AppendUnsigned(destination, capacity, ref position, rule->SourcePortStart); AppendAscii(destination, capacity, ref position, ":"); AppendUnsigned(destination, capacity, ref position, rule->SourcePortEnd); }
        if (rule->DestinationPortStart != 0 || rule->DestinationPortEnd != 65535)
        { AppendAscii(destination, capacity, ref position, " --dport "); AppendUnsigned(destination, capacity, ref position, rule->DestinationPortStart); AppendAscii(destination, capacity, ref position, ":"); AppendUnsigned(destination, capacity, ref position, rule->DestinationPortEnd); }
        if (rule->OwnerProcessId != 0) { AppendAscii(destination, capacity, ref position, " --uid-owner "); AppendUnsigned(destination, capacity, ref position, (uint)rule->OwnerProcessId); }
        if (rule->TcpFlagsMask != 0)
        {
            AppendAscii(destination, capacity, ref position, " --tcp-flags "); AppendTcpFlags(destination, capacity, ref position, rule->TcpFlagsMask);
            AppendAscii(destination, capacity, ref position, " "); AppendTcpFlags(destination, capacity, ref position, rule->TcpFlagsValue);
        }
        AppendAscii(destination, capacity, ref position, " -j "); AppendAscii(destination, capacity, ref position, ActionName(rule->Action));
        if (rule->Action == FirewallAction.Dnat || rule->Action == FirewallAction.Snat)
        {
            AppendAscii(destination, capacity, ref position, rule->Action == FirewallAction.Dnat ? " --to-destination " : " --to-source ");
            if (rule->Family == NetworkProtocolFamily.IPv4) AppendIpv4(destination, capacity, ref position, rule->NatAddress);
            else { byte* nat = rule->NatAddressV6; AppendIpv6Expanded(destination, capacity, ref position, nat); }
            if (rule->NatPort != 0) { AppendAscii(destination, capacity, ref position, ":"); AppendUnsigned(destination, capacity, ref position, rule->NatPort); }
        }
        if (rule->Action == FirewallAction.Mark)
        { AppendAscii(destination, capacity, ref position, " --set-mark "); AppendUnsigned(destination, capacity, ref position, rule->SetMark); }
        AppendAscii(destination, capacity, ref position, "\r\n");
    }

    private static void AppendStateMask(byte* destination, int capacity, ref int position, ConnectionStateMask mask)
    {
        bool first = true;
        if ((mask & ConnectionStateMask.New) != 0) { AppendAscii(destination, capacity, ref position, "NEW"); first = false; }
        if ((mask & ConnectionStateMask.Established) != 0) { if (!first) AppendAscii(destination, capacity, ref position, ","); AppendAscii(destination, capacity, ref position, "ESTABLISHED"); first = false; }
        if ((mask & ConnectionStateMask.Related) != 0) { if (!first) AppendAscii(destination, capacity, ref position, ","); AppendAscii(destination, capacity, ref position, "RELATED"); first = false; }
        if ((mask & ConnectionStateMask.Invalid) != 0) { if (!first) AppendAscii(destination, capacity, ref position, ","); AppendAscii(destination, capacity, ref position, "INVALID"); }
    }

    private static void AppendInterface(byte* destination, int capacity, ref int position, byte interfaceIndex) =>
        AppendAscii(destination, capacity, ref position, interfaceIndex == InterfaceLoopback ? "lo" : "eth0");

    private static void AppendTcpFlags(byte* destination, int capacity, ref int position, byte flags)
    {
        bool first = true;
        if ((flags & 0x01) != 0) { AppendAscii(destination, capacity, ref position, "FIN"); first = false; }
        if ((flags & 0x02) != 0) { if (!first) AppendAscii(destination, capacity, ref position, ","); AppendAscii(destination, capacity, ref position, "SYN"); first = false; }
        if ((flags & 0x04) != 0) { if (!first) AppendAscii(destination, capacity, ref position, ","); AppendAscii(destination, capacity, ref position, "RST"); first = false; }
        if ((flags & 0x08) != 0) { if (!first) AppendAscii(destination, capacity, ref position, ","); AppendAscii(destination, capacity, ref position, "PSH"); first = false; }
        if ((flags & 0x10) != 0) { if (!first) AppendAscii(destination, capacity, ref position, ","); AppendAscii(destination, capacity, ref position, "ACK"); first = false; }
        if ((flags & 0x20) != 0) { if (!first) AppendAscii(destination, capacity, ref position, ","); AppendAscii(destination, capacity, ref position, "URG"); }
        if (first) AppendAscii(destination, capacity, ref position, "NONE");
    }

    private static int Ipv6PrefixFromMask(byte* mask)
    {
        if (mask == null) return -1;
        int prefix = 0;
        bool zeroSeen = false;
        for (int index = 0; index < 16; index++)
        {
            for (int bit = 7; bit >= 0; bit--)
            {
                bool set = (mask[index] & (1 << bit)) != 0;
                if (set && zeroSeen) return -1;
                if (set) prefix++; else zeroSeen = true;
            }
        }
        return prefix == 0 ? -1 : prefix;
    }

    private static bool LoadRoutes()
    {
        byte* path = stackalloc byte[32];
        int pathLength = CopyAscii(path, 32, "CONFIG/ROUTES.CFG");
        byte* content = (byte*)Kernel.AllocateKernelMemory(RouteConfigCapacity, 16);
        if (content == null) return false;
        if (!StorageStack.ReadFile(path, pathLength, content, RouteConfigCapacity, out int read) || read <= 0) return false;
        s_loadingRoutes = true;
        int position = 0;
        while (position < read && content[position] != 0)
        {
            int start = position;
            while (position < read && content[position] != 0 && content[position] != (byte)'\n') position++;
            int lineLength = position - start;
            if (lineLength > 0 && content[start + lineLength - 1] == (byte)'\r') lineLength--;
            if (StartsWith(content + start, lineLength, "IP4 ")) ExecuteIpRoute(content + start + 4, lineLength - 4, false);
            else if (StartsWith(content + start, lineLength, "IP6 ")) ExecuteIpRoute(content + start + 4, lineLength - 4, true);
            if (position < read && content[position] == (byte)'\n') position++;
        }
        s_loadingRoutes = false;
        return true;
    }

    private static bool SaveRoutes()
    {
        byte* content = (byte*)Kernel.AllocateKernelMemory(RouteConfigCapacity, 16);
        if (content == null) return false;
        Zero(content, RouteConfigCapacity);
        int position = 0;
        AppendAscii(content, RouteConfigCapacity, ref position, "DEFENDER-ROUTES-V1\r\n");
        for (int index = 0; index < MaximumRoutes; index++)
        {
            NetworkRouteEntry* route = &s_routes[index];
            if (route->Used == 0 || (route->Flags & 0x80000000U) != 0) continue;
            AppendAscii(content, RouteConfigCapacity, ref position, route->Family == NetworkProtocolFamily.IPv6 ? "IP6 add " : "IP4 add ");
            if (route->Family == NetworkProtocolFamily.IPv4)
            {
                AppendIpv4(content, RouteConfigCapacity, ref position, route->Destination);
                AppendAscii(content, RouteConfigCapacity, ref position, "/"); AppendUnsigned(content, RouteConfigCapacity, ref position, route->PrefixLength);
                if (route->Gateway != 0) { AppendAscii(content, RouteConfigCapacity, ref position, " via "); AppendIpv4(content, RouteConfigCapacity, ref position, route->Gateway); }
            }
            else
            {
                // IPv6 persistent route serialization is deliberately expanded
                // rather than compressed, making the parser deterministic.
                { byte* destination = route->DestinationV6; AppendIpv6Expanded(content, RouteConfigCapacity, ref position, destination); }
                AppendAscii(content, RouteConfigCapacity, ref position, "/"); AppendUnsigned(content, RouteConfigCapacity, ref position, route->PrefixLength);
                { byte* gateway = route->GatewayV6; if (!Ipv6AddressUtility.IsZero(gateway)) { AppendAscii(content, RouteConfigCapacity, ref position, " via "); AppendIpv6Expanded(content, RouteConfigCapacity, ref position, gateway); } }
            }
            AppendAscii(content, RouteConfigCapacity, ref position, " metric "); AppendUnsigned(content, RouteConfigCapacity, ref position, route->Metric);
            AppendAscii(content, RouteConfigCapacity, ref position, " dev eth0\r\n");
        }
        byte* path = stackalloc byte[32];
        int pathLength = CopyAscii(path, 32, "CONFIG/ROUTES.CFG");
        return StorageStack.WriteFileInPlace(path, pathLength, content, position);
    }

    private static void RemoveAutomaticIpv4Routes()
    {
        for (int index = 0; index < MaximumRoutes; index++)
            if (s_routes[index].Used != 0 && s_routes[index].Family == NetworkProtocolFamily.IPv4 &&
                (s_routes[index].Flags & 0x80000000U) != 0) ZeroRoute(&s_routes[index]);
        RecountRoutes();
    }

    private static int FindRouteSlot(NetworkProtocolFamily family, uint destination, byte prefixLength, uint gateway)
    {
        for (int index = 0; index < MaximumRoutes; index++)
        {
            NetworkRouteEntry* route = &s_routes[index];
            if (route->Used != 0 && route->Family == family && route->Destination == (destination & MaskFromPrefix(prefixLength)) &&
                route->PrefixLength == prefixLength && route->Gateway == gateway) return index;
        }
        return -1;
    }

    private static int FindIpv6RouteSlot(byte* destination, byte prefixLength, byte* gateway)
    {
        if (destination == null) return -1;
        for (int index = 0; index < MaximumRoutes; index++)
        {
            NetworkRouteEntry* route = &s_routes[index];
            if (route->Used == 0 || route->Family != NetworkProtocolFamily.IPv6 ||
                route->PrefixLength != prefixLength) continue;
            { byte* storedDestination = route->DestinationV6; { byte* storedGateway = route->GatewayV6; {
                if (!Ipv6AddressUtility.Equals(storedDestination, destination)) continue;
                bool gatewayMatches = gateway == null
                    ? Ipv6AddressUtility.IsZero(storedGateway)
                    : Ipv6AddressUtility.Equals(storedGateway, gateway);
                if (gatewayMatches) return index;
            } } }
        }
        return -1;
    }

    private static int FreeRouteSlot()
    {
        for (int index = 0; index < MaximumRoutes; index++) if (s_routes[index].Used == 0) return index;
        return -1;
    }

    private static byte PrefixLengthFromMask(uint mask)
    {
        byte count = 0;
        bool zeroSeen = false;
        for (int bit = 31; bit >= 0; bit--)
        {
            bool one = (mask & (1U << bit)) != 0;
            if (one && zeroSeen) return 0;
            if (one) count++; else zeroSeen = true;
        }
        return count;
    }

    private static uint MaskFromPrefix(byte prefixLength)
    {
        if (prefixLength == 0) return 0;
        if (prefixLength >= 32) return 0xFFFFFFFFU;
        return 0xFFFFFFFFU << (32 - prefixLength);
    }

    private static bool MaskedIpv6Match(byte* address, byte* ruleAddress, byte* mask)
    {
        for (int index = 0; index < 16; index++)
            if ((address[index] & mask[index]) != (ruleAddress[index] & mask[index])) return false;
        return true;
    }

    private static bool TryParseIpv4RulePrefix(CommandToken token, out uint address, out uint mask)
    {
        address = 0; mask = 0;
        if (TokenEquals(token, "any") || TokenEquals(token, "0.0.0.0/0")) return true;
        if (!TryParseIpv4Prefix(token, out address, out byte prefix)) return false;
        mask = MaskFromPrefix(prefix);
        address &= mask;
        return true;
    }

    private static bool TryParseIpv6RulePrefix(CommandToken token, byte* address, byte* mask)
    {
        Ipv6AddressUtility.Clear(address); Ipv6AddressUtility.Clear(mask);
        if (TokenEquals(token, "any") || TokenEquals(token, "::/0")) return true;
        if (!Ipv6AddressUtility.TryParsePrefix(token.Start, token.Length, address, out byte prefix)) return false;
        int whole = prefix >> 3;
        int remaining = prefix & 7;
        for (int index = 0; index < whole; index++) mask[index] = 0xFF;
        if (remaining != 0) mask[whole] = (byte)(0xFF << (8 - remaining));
        return true;
    }

    private static bool TryParseIpv4Prefix(CommandToken token, out uint address, out byte prefixLength)
    {
        prefixLength = 32;
        int slash = FindCharacter(token, (byte)'/');
        CommandToken addressToken = token;
        if (slash >= 0)
        {
            addressToken.Length = slash;
            CommandToken prefix = new CommandToken { Start = token.Start + slash + 1, Length = token.Length - slash - 1 };
            if (!TryParseUnsigned(prefix, out uint value) || value > 32) { address = 0; return false; }
            prefixLength = (byte)value;
        }
        if (!TryParseIpv4Token(addressToken, out address)) return false;
        address &= MaskFromPrefix(prefixLength);
        return true;
    }

    private static bool TryParseIpv4Token(CommandToken token, out uint address) =>
        NetworkStack.TryParseAddress(token.Start, token.Length, out address);

    private static bool TryParseNatTarget(CommandToken token, bool ipv6, FirewallRule* rule, bool destination)
    {
        int separator = FindLastCharacter(token, (byte)':');
        CommandToken addressToken = token;
        ushort port = 0;
        if (separator > 0 && (!ipv6 || CountCharacter(token, (byte)':') > 1))
        {
            // Bracketed IPv6 is required when a port is supplied: [2001:db8::1]:443.
            if (ipv6 && token.Start[0] == (byte)'[')
            {
                int close = FindCharacter(token, (byte)']');
                if (close <= 1 || close + 1 >= token.Length || token.Start[close + 1] != (byte)':') return false;
                addressToken.Start = token.Start + 1; addressToken.Length = close - 1;
                CommandToken portToken = new CommandToken { Start = token.Start + close + 2, Length = token.Length - close - 2 };
                if (!TryParsePort(portToken, out port)) return false;
            }
            else if (!ipv6)
            {
                addressToken.Length = separator;
                CommandToken portToken = new CommandToken { Start = token.Start + separator + 1, Length = token.Length - separator - 1 };
                if (!TryParsePort(portToken, out port)) return false;
            }
        }
        if (ipv6)
        {
            { byte* address = rule->NatAddressV6; if (!Ipv6AddressUtility.TryParse(addressToken.Start, addressToken.Length, address)) return false; }
        }
        else if (!TryParseIpv4Token(addressToken, out rule->NatAddress)) return false;
        rule->NatPort = port;
        rule->Action = destination ? FirewallAction.Dnat : FirewallAction.Snat;
        return true;
    }

    private static bool TryParsePortRange(CommandToken token, out ushort start, out ushort end)
    {
        start = 0; end = 65535;
        int separator = FindCharacter(token, (byte)':');
        if (separator < 0)
        {
            if (!TryParsePort(token, out start)) return false;
            end = start;
            return true;
        }
        if (separator > 0)
        {
            CommandToken first = new CommandToken { Start = token.Start, Length = separator };
            if (!TryParsePort(first, out start)) return false;
        }
        if (separator + 1 < token.Length)
        {
            CommandToken second = new CommandToken { Start = token.Start + separator + 1, Length = token.Length - separator - 1 };
            if (!TryParsePort(second, out end)) return false;
        }
        return start <= end;
    }

    private static bool TryParsePort(CommandToken token, out ushort port)
    {
        port = 0;
        if (!TryParseUnsigned(token, out uint value) || value > 65535) return false;
        port = (ushort)value;
        return true;
    }

    private static bool TryParseProtocol(CommandToken token, out byte protocol)
    {
        protocol = 0;
        if (TokenEquals(token, "all") || TokenEquals(token, "any")) return true;
        if (TokenEquals(token, "tcp")) { protocol = ProtocolTcp; return true; }
        if (TokenEquals(token, "udp")) { protocol = ProtocolUdp; return true; }
        if (TokenEquals(token, "icmp")) { protocol = ProtocolIcmp; return true; }
        if (TokenEquals(token, "icmpv6") || TokenEquals(token, "ipv6-icmp")) { protocol = ProtocolIcmpV6; return true; }
        if (!TryParseUnsigned(token, out uint value) || value > 255) return false;
        protocol = (byte)value;
        return true;
    }

    private static bool TryParseStates(CommandToken token, out ConnectionStateMask states)
    {
        states = ConnectionStateMask.None;
        int start = 0;
        for (int index = 0; index <= token.Length; index++)
        {
            if (index != token.Length && token.Start[index] != (byte)',') continue;
            CommandToken state = new CommandToken { Start = token.Start + start, Length = index - start };
            if (TokenEquals(state, "NEW")) states |= ConnectionStateMask.New;
            else if (TokenEquals(state, "ESTABLISHED")) states |= ConnectionStateMask.Established;
            else if (TokenEquals(state, "RELATED")) states |= ConnectionStateMask.Related;
            else if (TokenEquals(state, "INVALID")) states |= ConnectionStateMask.Invalid;
            else return false;
            start = index + 1;
        }
        return states != ConnectionStateMask.None;
    }

    private static bool TryParseTcpFlags(CommandToken token, out byte flags)
    {
        flags = 0;
        int start = 0;
        for (int index = 0; index <= token.Length; index++)
        {
            if (index != token.Length && token.Start[index] != (byte)',') continue;
            CommandToken flag = new CommandToken { Start = token.Start + start, Length = index - start };
            if (TokenEquals(flag, "FIN")) flags |= 0x01;
            else if (TokenEquals(flag, "SYN")) flags |= 0x02;
            else if (TokenEquals(flag, "RST")) flags |= 0x04;
            else if (TokenEquals(flag, "PSH")) flags |= 0x08;
            else if (TokenEquals(flag, "ACK")) flags |= 0x10;
            else if (TokenEquals(flag, "URG")) flags |= 0x20;
            else if (TokenEquals(flag, "ALL")) flags = 0x3F;
            else if (!TokenEquals(flag, "NONE")) return false;
            start = index + 1;
        }
        return true;
    }

    private static bool TryParseAction(CommandToken token, out FirewallAction action)
    {
        action = FirewallAction.Accept;
        if (TokenEquals(token, "ACCEPT")) return true;
        if (TokenEquals(token, "DROP")) { action = FirewallAction.Drop; return true; }
        if (TokenEquals(token, "REJECT")) { action = FirewallAction.Reject; return true; }
        if (TokenEquals(token, "LOG")) { action = FirewallAction.Log; return true; }
        if (TokenEquals(token, "DNAT")) { action = FirewallAction.Dnat; return true; }
        if (TokenEquals(token, "SNAT")) { action = FirewallAction.Snat; return true; }
        if (TokenEquals(token, "MASQUERADE")) { action = FirewallAction.Masquerade; return true; }
        if (TokenEquals(token, "MARK")) { action = FirewallAction.Mark; return true; }
        return false;
    }

    private static bool TryParseChain(CommandToken token, out FirewallChain chain)
    {
        chain = FirewallChain.Input;
        if (TokenEquals(token, "INPUT")) return true;
        if (TokenEquals(token, "FORWARD")) { chain = FirewallChain.Forward; return true; }
        if (TokenEquals(token, "OUTPUT")) { chain = FirewallChain.Output; return true; }
        if (TokenEquals(token, "PREROUTING")) { chain = FirewallChain.PreRouting; return true; }
        if (TokenEquals(token, "POSTROUTING")) { chain = FirewallChain.PostRouting; return true; }
        return false;
    }

    private static bool TryParseInterface(CommandToken token, out byte interfaceIndex)
    {
        interfaceIndex = 0;
        if (TokenEquals(token, "lo")) return true;
        if (TokenEquals(token, "eth0") || TokenEquals(token, "e1000")) { interfaceIndex = InterfaceEthernet0; return true; }
        return false;
    }

    private static bool TryParseUnsigned(CommandToken token, out uint value)
    {
        value = 0;
        if (token.Length <= 0) return false;
        int position = 0;
        int radix = 10;
        if (token.Length > 2 && token.Start[0] == (byte)'0' &&
            (token.Start[1] == (byte)'x' || token.Start[1] == (byte)'X')) { radix = 16; position = 2; }
        if (position == token.Length) return false;
        for (; position < token.Length; position++)
        {
            byte character = token.Start[position];
            int digit;
            if (character >= (byte)'0' && character <= (byte)'9') digit = character - (byte)'0';
            else if (radix == 16 && character >= (byte)'a' && character <= (byte)'f') digit = character - (byte)'a' + 10;
            else if (radix == 16 && character >= (byte)'A' && character <= (byte)'F') digit = character - (byte)'A' + 10;
            else return false;
            if (digit >= radix || value > (0xFFFFFFFFU - (uint)digit) / (uint)radix) return false;
            value = value * (uint)radix + (uint)digit;
        }
        return true;
    }

    private static bool TryParseSigned(CommandToken token, out int value)
    {
        value = 0;
        bool negative = token.Length > 0 && token.Start[0] == (byte)'-';
        CommandToken magnitude = token;
        if (negative) { magnitude.Start++; magnitude.Length--; }
        if (!TryParseUnsigned(magnitude, out uint parsed) || parsed > 0x7FFFFFFF) return false;
        value = negative ? -(int)parsed : (int)parsed;
        return true;
    }

    private static bool CommandError(string message)
    {
        Kernel.ConsoleWrite("network policy: "); Kernel.ConsoleWriteLine(message);
        return false;
    }

    private static void RecountRules()
    {
        s_ruleCount = 0;
        for (int index = 0; index < MaximumRules; index++) if (s_rules[index].Used != 0) s_ruleCount++;
    }

    private static void RecountRoutes()
    {
        s_routeCount = 0;
        for (int index = 0; index < MaximumRoutes; index++) if (s_routes[index].Used != 0) s_routeCount++;
    }

    private static void Zero(byte* bytes, nuint length)
    {
        for (nuint index = 0; index < length; index++) bytes[index] = 0;
    }

    private static void ZeroRule(FirewallRule* rule) => Zero((byte*)rule, (nuint)sizeof(FirewallRule));
    private static void ZeroRoute(NetworkRouteEntry* route) => Zero((byte*)route, (nuint)sizeof(NetworkRouteEntry));
    private static void ZeroConnection(ConnectionTrackingEntry* connection) => Zero((byte*)connection, (nuint)sizeof(ConnectionTrackingEntry));

    private static string ActionName(FirewallAction action) => action switch
    {
        FirewallAction.Drop => "DROP",
        FirewallAction.Reject => "REJECT",
        FirewallAction.Log => "LOG",
        FirewallAction.Dnat => "DNAT",
        FirewallAction.Snat => "SNAT",
        FirewallAction.Masquerade => "MASQUERADE",
        FirewallAction.Mark => "MARK",
        _ => "ACCEPT"
    };

    private static string ChainName(FirewallChain chain) => chain switch
    {
        FirewallChain.Forward => "FORWARD",
        FirewallChain.Output => "OUTPUT",
        FirewallChain.PreRouting => "PREROUTING",
        FirewallChain.PostRouting => "POSTROUTING",
        _ => "INPUT"
    };

    private static string TableName(FirewallTable table) => table switch
    {
        FirewallTable.Nat => "nat",
        FirewallTable.Mangle => "mangle",
        _ => "filter"
    };

    private static string ProtocolName(byte protocol) => protocol switch
    {
        ProtocolTcp => "tcp",
        ProtocolUdp => "udp",
        ProtocolIcmp => "icmp",
        ProtocolIcmpV6 => "icmpv6",
        _ => "all"
    };

    private static string StateName(ConnectionStateMask state)
    {
        if (state == ConnectionStateMask.Any) return "ANY";
        if (state == ConnectionStateMask.New) return "NEW";
        if (state == ConnectionStateMask.Established) return "ESTABLISHED";
        if (state == ConnectionStateMask.Related) return "RELATED";
        if (state == ConnectionStateMask.Invalid) return "INVALID";
        return "MULTI";
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CommandToken
    {
        internal byte* Start;
        internal int Length;
    }

    private static int Tokenize(byte* input, int length, CommandToken* tokens, int capacity)
    {
        int count = 0;
        int position = 0;
        while (position < length && count < capacity)
        {
            while (position < length && (input[position] == (byte)' ' || input[position] == (byte)'\t')) position++;
            if (position >= length) break;
            bool quoted = input[position] == (byte)'"';
            if (quoted) position++;
            int start = position;
            while (position < length)
            {
                byte value = input[position];
                if ((quoted && value == (byte)'"') || (!quoted && (value == (byte)' ' || value == (byte)'\t'))) break;
                position++;
            }
            tokens[count].Start = input + start;
            tokens[count].Length = position - start;
            count++;
            if (quoted && position < length && input[position] == (byte)'"') position++;
        }
        return count;
    }

    private static bool TokenEquals(CommandToken token, string value)
    {
        fixed (char* characters = value)
        {
            int expected = value.Length;
            if (token.Length != expected) return false;
            for (int index = 0; index < expected; index++)
            {
                byte left = token.Start[index];
                byte right = (byte)characters[index];
                if (left >= (byte)'a' && left <= (byte)'z') left = (byte)(left - 32);
                if (right >= (byte)'a' && right <= (byte)'z') right = (byte)(right - 32);
                if (left != right) return false;
            }
            return true;
        }
    }

    private static bool StartsWith(byte* input, int length, string value)
    {
        fixed (char* characters = value)
        {
            int expected = value.Length;
            if (length < expected) return false;
            for (int index = 0; index < expected; index++) if (input[index] != (byte)characters[index]) return false;
            return true;
        }
    }

    private static int FindCharacter(CommandToken token, byte value)
    {
        for (int index = 0; index < token.Length; index++) if (token.Start[index] == value) return index;
        return -1;
    }

    private static int FindLastCharacter(CommandToken token, byte value)
    {
        for (int index = token.Length - 1; index >= 0; index--) if (token.Start[index] == value) return index;
        return -1;
    }

    private static int CountCharacter(CommandToken token, byte value)
    {
        int count = 0;
        for (int index = 0; index < token.Length; index++) if (token.Start[index] == value) count++;
        return count;
    }

    private static void CopyToken(byte* destination, int capacity, CommandToken token)
    {
        int length = token.Length < capacity - 1 ? token.Length : capacity - 1;
        for (int index = 0; index < length; index++) destination[index] = token.Start[index];
        destination[length] = 0;
    }

    private static int CopyAscii(byte* destination, int capacity, string value)
    {
        int position = 0;
        AppendAscii(destination, capacity, ref position, value);
        if (position < capacity) destination[position] = 0;
        return position;
    }

    private static void AppendAscii(byte* destination, int capacity, ref int position, string value)
    {
        fixed (char* characters = value)
        {
            int length = value.Length;
            for (int index = 0; index < length && position < capacity; index++) destination[position++] = (byte)characters[index];
        }
    }

    private static void AppendUnsigned(byte* destination, int capacity, ref int position, uint value)
    {
        byte* digits = stackalloc byte[10];
        int count = 0;
        do { digits[count++] = (byte)('0' + value % 10); value /= 10; } while (value != 0 && count < 10);
        while (count > 0 && position < capacity) destination[position++] = digits[--count];
    }

    private static void AppendIpv4(byte* destination, int capacity, ref int position, uint address)
    {
        AppendUnsigned(destination, capacity, ref position, address >> 24);
        if (position < capacity) destination[position++] = (byte)'.';
        AppendUnsigned(destination, capacity, ref position, (address >> 16) & 0xFF);
        if (position < capacity) destination[position++] = (byte)'.';
        AppendUnsigned(destination, capacity, ref position, (address >> 8) & 0xFF);
        if (position < capacity) destination[position++] = (byte)'.';
        AppendUnsigned(destination, capacity, ref position, address & 0xFF);
    }

    private static void AppendIpv6Expanded(byte* destination, int capacity, ref int position, byte* address)
    {
        for (int group = 0; group < 8; group++)
        {
            if (group > 0 && position < capacity) destination[position++] = (byte)':';
            ushort value = (ushort)((address[group * 2] << 8) | address[group * 2 + 1]);
            for (int shift = 12; shift >= 0; shift -= 4)
            {
                byte digit = (byte)((value >> shift) & 0x0F);
                if (position < capacity) destination[position++] = (byte)(digit < 10 ? '0' + digit : 'a' + digit - 10);
            }
        }
    }
}
